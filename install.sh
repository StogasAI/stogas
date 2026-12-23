#!/bin/sh
# Install the stogas CLI on Linux or macOS:
#
#   curl -fsSL https://raw.githubusercontent.com/StogasAI/stogas/main/install.sh | sh
#
# Options: --version <version> installs another release than the one named below, and
# --dir <directory> installs into that directory instead of ~/.local/bin. STOGAS_VERSION and
# STOGAS_INSTALL_DIR set the same.
#
# The script names one release and the SHA-256 of each of its archives, so whoever replaces an
# archive or publishes a release in our name changes nothing that it installs. We write both here,
# in a signed commit, after we checked the release's build proofs. Another release is checked
# against its own manifest, which only catches a damaged download.
#
# A script can't prove itself. https://stogas.ai/docs/cli#install shows how to check an archive
# with a tool that you already trust.
set -eu

REPOSITORY="https://github.com/StogasAI/stogas"
# `release/publish.py scripts` writes these.
VERSION="0.1.0-alpha.17"
SHA256="
darwin-amd64 f2d2b8bc1c101fdb87a3093ae48392649045b7a69109cec2952699e30184d20b
darwin-arm64 c5004fccee3aea9b6da2ec220eadd607e880bf1c92ade063d7d70ccfd51f1532
linux-amd64 5a47a87d70ae454c36ab75b7921e0fad63c02aaf7b111e1a9665fc1033e1f617
linux-arm64 63097bf1ab32aa20a54e1bc1add3ff7839a2e2d222b9e5d886639b1cd950bb80
linux-musl-amd64 f489883df67897537ef43434c82d9d84538e5ebea294f302506602bf21c80ec3
linux-musl-arm64 61a70a5af302d31dd1f75fdc3d5d4aee55182c17f5a61da8a79844120e630176
"

fail() {
	echo "stogas install: $*" >&2
	exit 1
}

fetch() {
	if command -v curl >/dev/null 2>&1; then
		curl --proto '=https' --tlsv1.2 --connect-timeout 30 --speed-limit 1 --speed-time 30 -fsSL "$1"
	else
		wget --tries=1 -T 30 -qO- "$1"
	fi
}

# Writes a file of the release into the working directory. GitHub sends a download on to a signed
# link, which it caches and can still hand out once the link has expired (status 618). A new query
# gets a new link.
download() {
	query=
	for pause in 1 2 4 ''; do
		# A curl that a snap installed can write to a pipe, but not to this file. Since a pipe hides
		# whether its first command failed, a complete download leaves a mark.
		{ fetch "$release/$1$query" && : >"$work/$1.complete"; } | cat >"$work/$1"
		[ ! -e "$work/$1.complete" ] || return 0
		[ -n "$pause" ] || fail "cannot download $1 of release v$version"
		echo "stogas install: the download failed, trying again in ${pause}s" >&2
		sleep "$pause"
		query="?retry=$pause"
	done
}

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d ' ' -f 1
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | cut -d ' ' -f 1
	else
		fail "sha256sum or shasum is required"
	fi
}

platform() {
	case "$(uname -m)" in
		x86_64 | amd64) arch=amd64 ;;
		aarch64 | arm64) arch=arm64 ;;
		*) fail "no release for $(uname -m) processors" ;;
	esac
	case "$(uname -s)" in
		Darwin)
			# A shell under Rosetta reports x86_64 on an Apple silicon Mac.
			if [ "$arch" = amd64 ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" = 1 ]; then
				arch=arm64
			fi
			echo "darwin-$arch"
			;;
		Linux)
			if ls /lib/ld-musl-* >/dev/null 2>&1; then
				echo "linux-musl-$arch"
			else
				echo "linux-$arch"
			fi
			;;
		*) fail "use install.ps1 on Windows, or a release archive on $(uname -s)" ;;
	esac
}

main() {
	version="${STOGAS_VERSION:-}"
	directory="${STOGAS_INSTALL_DIR:-}"
	while [ $# -gt 0 ]; do
		case "$1" in
			--version) version="${2:-}" ;;
			--dir) directory="${2:-}" ;;
			*) fail "unknown option $1" ;;
		esac
		[ -n "${2:-}" ] || fail "$1 needs a value"
		shift 2
	done
	directory="${directory:-${HOME:+$HOME/.local/bin}}"
	[ -n "$directory" ] || fail "HOME is not set, so name a directory with --dir"
	version="${version#v}"
	version="${version:-$VERSION}"
	# The version goes into file names and addresses.
	case "$version" in
		*[!0-9A-Za-z.-]* | [!0-9]*) fail "$version is not a version, such as 1.2.3" ;;
	esac
	platform=$(platform)
	name="stogas-cli-v$version-$platform"
	archive="$name.tar.gz"
	release="$REPOSITORY/releases/download/v$version"
	command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || fail "curl or wget is required"
	for tool in tar gzip; do
		command -v "$tool" >/dev/null 2>&1 || fail "$tool is required"
	done

	# The mktemp of macOS only follows TMPDIR when the name holds it.
	work=$(mktemp -d "${TMPDIR:-/tmp}/stogas.XXXXXX")
	new=
	trap 'rm -rf "$work" ${new:+"$new"}' EXIT
	# Some shells run the EXIT trap only on a normal exit, so a signal exits through it.
	trap 'exit 1' HUP INT TERM
	if [ "$version" = "$VERSION" ]; then
		expected=$(echo "$SHA256" | sed -n "s/^$platform //p")
	else
		download release-manifest.json
		expected=$(sed -n "s/.*\"name\":\"$archive\",\"sha256\":\"\([0-9a-f]*\)\".*/\1/p" \
			"$work/release-manifest.json")
	fi
	[ -n "$expected" ] || fail "found no $platform archive of release v$version"
	download "$archive"
	actual=$(sha256 "$work/$archive")
	[ "$actual" = "$expected" ] || fail "$archive does not match its SHA-256, so it was not installed"
	tar -xzf "$work/$archive" -C "$work"

	mkdir -p "$directory"
	directory=$(CDPATH='' cd -- "$directory" && pwd)
	[ ! -d "$directory/stogas" ] || fail "$directory/stogas is a directory"
	new="$directory/.stogas.$$"
	cp "$work/$name/stogas" "$new"
	chmod 755 "$new"
	# A program that this system can't run replaces none that it can.
	installed=$("$new" --version) || fail "stogas $version does not run on this system"
	mv -f "$new" "$directory/stogas"
	echo "Installed $installed in $directory"

	case ":$PATH:" in
		*":$directory:"*)
			first=$(command -v stogas)
			[ "$first" = "$directory/stogas" ] || echo "Your PATH finds another stogas first: $first"
			;;
		*)
			if [ -n "${GITHUB_PATH:-}" ]; then
				# The later steps of a GitHub Actions job take their PATH from this file.
				echo "$directory" >>"$GITHUB_PATH"
			else
				echo "To run stogas, add this line to your shell's profile:"
				echo "  export PATH=\"$directory:\$PATH\""
			fi
			;;
	esac
}

main "$@"
