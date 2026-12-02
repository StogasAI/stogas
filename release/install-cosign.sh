#!/bin/sh
# Installs the cosign that releases sign and check Sigstore bundles with as DIR/cosign.
set -eu
curl --fail --location --silent --show-error --retry 5 --retry-all-errors --output "$1/cosign" \
	https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-linux-amd64
echo "318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6  $1/cosign" | sha256sum -c -
chmod 755 "$1/cosign"
