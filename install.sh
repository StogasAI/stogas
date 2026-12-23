#!/bin/sh
# Install the stogas CLI on Linux or macOS:
#
#   curl -fsSL https://raw.githubusercontent.com/StogasAI/stogas/main/install.sh | sh
#
# Options: --version <version> installs another release than the one named below, and
# --dir <directory> installs into that directory instead of ~/.local/bin. STOGAS_VERSION and
# STOGAS_INSTALL_DIR set the same.
#
# The script names one release and the SHA-512 of each of its archives, so whoever replaces an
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
SHA512="
darwin-amd64 3d1e71623ff874851de01f74a868bdc4a34ba3a4e6ffa79172fe0cc8ed92760dec14b5344d3a452d146acacafe9c44bb3afdda6f9e4dada820ac5bfc080be17b
darwin-arm64 74713f212fe411fc5491b4c9737f28f6ead16edee730faf039b5d3171e9d0b81e3d27856afc29ebb8eabe966f64919ab693c513e46f5c3195cbefffa87267a26
linux-amd64 c045717106e698e138fc4aa3b951cd346a50243e4ec4414a1c1975ade020460722b8b54a69277d0779ccce892e1e8d59d36f532ed8f0ecf412f62688c6c6cfdc
linux-arm64 99860fbb398fdcdc9b1c6423a8540389271ef21143483771cf8518d8eee1c88690c410a8a97664b940e0289332136bbb0e7e077aba79f1e4da53020b79fb11dd
linux-musl-amd64 8488f2f9a2c2ca9210901a6f102a98a941e963bbb0d6bf207f550032cb8dad1eec503e519297f48c42ea28dfa2256544c9869fa1f020e40b9c3a6b1444eba269
linux-musl-arm64 a7df2e13231e27b59c181b7466e2dfdf45127656fb62001eb93c21912f8d641ef2ba9a48a86a05f367f0c8679c78439dc429fe0e1b6b009bd14f7a55276bc574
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

sha512() {
	if command -v sha512sum >/dev/null 2>&1; then
		sha512sum <"$1" | cut -d ' ' -f 1
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 512 <"$1" | cut -d ' ' -f 1
	else
		fail "sha512sum or shasum is required"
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
		expected=$(echo "$SHA512" | sed -n "s/^$platform //p")
	else
		download release-manifest.json
		expected=$(sed -n \
			"s/.*\"name\":\"$archive\",\"sha256\":\"[0-9a-f]*\",\"sha512\":\"\([0-9a-f]*\)\".*/\1/p" \
			"$work/release-manifest.json")
	fi
	[ -n "$expected" ] || fail "release v$version names no $platform archive with its SHA-512"
	download "$archive"
	actual=$(sha512 "$work/$archive")
	[ "$actual" = "$expected" ] || fail "$archive does not match its SHA-512, so it was not installed"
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
