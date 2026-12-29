#!/usr/bin/env python3
"""omr-geoban with IP2Location LITE, served by a local HTTP server."""
import csv
import gzip
import io
import ipaddress
import datetime
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import threading
import unittest
import urllib.parse
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "omr-geoban"
TOKEN = "TestToken123"

def archive(code, broken=False):
    if broken:
        return b"invalid token"
    v6 = code.endswith("IPV6")
    asn = code.startswith("DBASNLITE")
    if not v6:
        ranges = [
            ("0.0.0.0", "1.255.255.255", "-", "-"),
            ("2.0.0.0", "2.0.0.255", "FR", "100"),
            ("2.0.1.0", "2.0.1.255", "DE", "200"),
            ("2.0.2.0", "255.255.255.255", "FR", "300"),
        ]
    else:
        ranges = [
            ("::", "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "-", "-"),
            ("2000::", "2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "FR", "100"),
            ("2001::", "2001::1", "DE", "200"),
            ("2001::2", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "FR", "300"),
        ]
    text = io.StringIO()
    w = csv.writer(text, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    for start, end, country, number in ranges:
        a, b = int(ipaddress.ip_address(start)), int(ipaddress.ip_address(end))
        if asn:
            w.writerow([a, b, "", number, "-" if number == "-" else "Network, Inc."])
        else:
            w.writerow([a, b, country, "-" if country == "-" else "Country, name"])
    name = ("IP2LOCATION-LITE-ASN" if asn else "IP2LOCATION-LITE-DB1") + (".IPV6" if v6 else "") + ".CSV"
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(zipfile.ZipInfo(name, (2026, 12, 15, 8, 0, 0)), text.getvalue())
    return out.getvalue()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        data = urllib.parse.parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        self.server.requests.append((self.path, data))
        code = data.get("file", [""])[0]
        status = self.server.status
        if status != 200:
            self.send_response(status)
            self.end_headers()
            return
        body = archive(code, broken=data.get("token", [""])[0] != TOKEN or code == self.server.broken)
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class IP2LocationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.conf = self.root / "etc/openmptcprouter-vps-admin/omr-geoban.conf"
        self.state = self.root / "var/lib/omr-geoban"
        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.server.requests = []
        self.server.status = 200
        self.server.broken = ""
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.env = dict(os.environ)
        self.env.update({
            "OMR_GEOBAN_ROOT": str(self.root),
            "OMR_GEOBAN_MIN_ROWS": "1",
            "OMR_GEOBAN_IP2LOCATION_URL": "http://127.0.0.1:%d/download" % self.server.server_port,
            "OMR_GEOBAN_URL": (self.root / "mirror").as_uri(),
            "NO_PROXY": "127.0.0.1",
            "no_proxy": "127.0.0.1",
        })
        (self.root / "mirror").mkdir()
        month = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m")
        for kind, line in (("country", "0.0.0.0,255.255.255.255,US\n"), ("asn", '0.0.0.0,255.255.255.255,400,"Other"\n')):
            with gzip.open(self.root / "mirror" / ("dbip-%s-lite-%s.csv.gz" % (kind, month)), "wt") as f:
                f.write(line)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.tmp.cleanup()

    def run_cmd(self, *args, ok=True):
        p = subprocess.run(["sh", str(SCRIPT)] + list(args), env=self.env, text=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        if ok:
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        else:
            self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertNotIn(TOKEN, p.stdout + p.stderr)
        return p

    def saved(self):
        return self.conf.read_text() if self.conf.exists() else ""

    def test_switch_lookup_update_and_return(self):
        self.assertEqual(self.run_cmd("ranges", "as400").stdout.strip(), "0.0.0.0-255.255.255.255")
        self.run_cmd("source", "ip2location", ok=False)
        self.run_cmd("source", "ip2location", "bad;token", ok=False)
        self.assertEqual(self.server.requests, [])

        p = self.run_cmd("source", "ip2location", TOKEN)
        self.assertIn("OpenMPTCProuter uses the IP2Location LITE database for IP geolocation", p.stderr)
        self.assertIn('SOURCE="ip2location"', self.saved())
        self.assertIn('IP2LOCATION_TOKEN="%s"' % TOKEN, self.saved())
        self.assertEqual(stat.S_IMODE(self.conf.stat().st_mode), 0o600)
        self.assertEqual(
            [d["file"][0] for _, d in self.server.requests],
            ["DB1LITECSV", "DB1LITECSVIPV6", "DBASNLITECSV", "DBASNLITECSVIPV6"])
        self.assertTrue(all(path == "/download" for path, _ in self.server.requests))
        self.assertFalse(list(self.state.glob("dbip-*")))
        self.assertTrue(self.run_cmd("status").stdout.splitlines()[1].startswith("Source: ip2location"))

        country = self.run_cmd("ranges", "de").stdout.splitlines()
        self.assertEqual([x.lower() for x in country], ["2.0.1.0-2.0.1.255", "2001:0000:0000:0000:0000:0000:0000:0000-2001:0000:0000:0000:0000:0000:0000:0001"])
        asn = self.run_cmd("ranges", "as200").stdout.splitlines()
        self.assertEqual(asn, country)
        self.assertIn("Network, Inc.", gzip.open(self.state / "ip2location-asn.csv.gz", "rt").read())
        with gzip.open(self.state / "ip2location-country.csv.gz", "rt") as f:
            self.assertEqual(f.readline().strip(), "0.0.0.0,1.255.255.255,ZZ")

        before = len(self.server.requests)
        self.run_cmd("update")
        self.assertEqual(len(self.server.requests), before)

    def test_refresh_and_failures_keep_previous_lists(self):
        self.run_cmd("source", "ip2location", TOKEN)
        country = self.state / "ip2location-country.csv.gz"
        original = country.read_bytes()
        version = self.state / "ip2location-country-version"

        # Same content is not downloaded again while fresh.
        self.run_cmd("source", "ip2location")
        self.assertEqual(len(self.server.requests), 2)

        for status in (403, 429):
            self.server.status = status
            p = self.run_cmd("update", "--force", ok=False)
            self.assertIn(str(status), p.stderr)
            self.assertEqual(country.read_bytes(), original)

        self.server.status = 200
        self.server.broken = "DB1LITECSVIPV6"
        self.run_cmd("update", "--force", ok=False)
        self.assertEqual(country.read_bytes(), original)
        self.server.broken = ""

        self.run_cmd("source", "ip2location", "WrongToken", ok=False)
        self.assertIn('IP2LOCATION_TOKEN="%s"' % TOKEN, self.saved())
        self.assertEqual(country.read_bytes(), original)

        self.run_cmd("update", "--force")
        self.run_cmd("source", "dbip")
        self.assertFalse(list(self.state.glob("ip2location-*")))
        self.assertIn("IP2LOCATION_TOKEN", self.saved())
        self.run_cmd("source", "ip2location")
        self.assertTrue(version.exists())
        self.assertFalse(list(self.state.glob("download.tmp*")))

    def test_weekly_refresh(self):
        self.run_cmd("source", "ip2location", TOKEN)
        # Run only the download functions so the test never changes host firewall rules.
        script = SCRIPT.read_text().split('\ncmd="${1:-status}"')[0]
        version = self.state / "ip2location-country-version"
        command = script + """
SOURCE=ip2location
use_source ip2location
download country
echo $?
"""
        def download():
            p = subprocess.run(["sh", "-s"], input=command, env=self.env, text=True,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            return p.stdout.strip()
        self.assertEqual(download(), "2")
        version.write_text("2026-12-15 1\n")
        self.assertEqual(download(), "0")
        self.assertEqual(len(self.server.requests), 4)


if __name__ == "__main__":
    missing = [c for c in ("sh", "curl", "gzip", "awk") if not shutil.which(c)]
    if missing:
        print("SKIP missing: " + ", ".join(missing))
        raise SystemExit(77)
    unittest.main()
