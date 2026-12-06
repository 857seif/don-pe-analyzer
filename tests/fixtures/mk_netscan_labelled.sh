#!/usr/bin/env bash
# Builds netscan-labelled.exe: the t64 fixture with endpoint literals appended, one of each
# family the scanner knows, plus an address that must not be counted because 256 is not an
# octet. The appended bytes are an overlay, which the endpoint scan names as a region.
set -eu
cd "$(dirname "$0")"
cp t64.exe netscan-labelled.exe
printf 'http://a.example.com/path\n203.0.113.9\nbare-domain.org\nuser@mail.example.com\n10.0.0.256\n' >> netscan-labelled.exe
echo "netscan-labelled.exe"
