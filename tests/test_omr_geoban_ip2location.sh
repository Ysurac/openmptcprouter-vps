#!/bin/bash
# omr-geoban with IP2Location LITE as its data source.
for c in python3 curl gzip awk; do
    command -v "$c" > /dev/null 2>&1 || { echo "SKIP $c is not installed"; exit 77; }
done
exec python3 "$(dirname "$0")/test_omr_geoban_ip2location.py"
