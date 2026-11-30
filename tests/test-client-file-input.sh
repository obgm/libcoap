#!/bin/bash
# Run from the build directory containing coap-client and coap-server.
set -euo pipefail

tmpdir=$(mktemp -d)
./coap-server -A 127.0.0.1 -p 56830 -U coap+tcp &
server=$!
trap 'kill "$server"; rm -rf "$tmpdir"' EXIT
timeout 5 bash -c 'until (: </dev/tcp/127.0.0.1/56830) 2>/dev/null; do sleep 0.1; done'
uri=coap+tcp://127.0.0.1:56830/example_data

# Upload from stdin and read back on stdout.
head -c 65536 /dev/urandom > "$tmpdir/payload"
cat "$tmpdir/payload" | ./coap-client -B 5 -m put -f - "$uri"
./coap-client -B 5 -o - "$uri" | cmp "$tmpdir/payload" -

if ./coap-client -B 5 -m put -f "$tmpdir/missing-file" "$uri" >/dev/null 2>&1; then
  echo "PUT succeeded with a missing input file" >&2
  exit 1
fi
./coap-client -B 5 -o - "$uri" | cmp "$tmpdir/payload" -

# Use a different payload so the GET verifies the file upload.
head -c 65535 "$tmpdir/payload" > "$tmpdir/file-payload"
./coap-client -B 5 -m put -f "$tmpdir/file-payload" "$uri"
./coap-client -B 5 -o "$tmpdir/payload-get" "$uri"
cmp "$tmpdir/file-payload" "$tmpdir/payload-get"
