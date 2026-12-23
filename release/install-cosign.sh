#!/bin/sh
# Installs the cosign that releases sign and check Sigstore bundles with as DIR/cosign.
set -eu
curl --fail --location --silent --show-error --retry 5 --retry-all-errors --output "$1/cosign" \
	https://github.com/sigstore/cosign/releases/download/v3.1.7/cosign-linux-amd64
echo "51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe  $1/cosign" | sha256sum -c -
chmod 755 "$1/cosign"
