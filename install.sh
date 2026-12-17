#!/bin/sh
# Install the stogas CLI on Linux or macOS:
#
#   curl -fsSL https://raw.githubusercontent.com/StogasAI/stogas/main/install.sh | sh
#
# Options: --version <version> installs that release instead of the newest, and --dir <directory>
# installs into that directory instead of ~/.local/bin. STOGAS_VERSION and STOGAS_INSTALL_DIR set
# the same.
#
# The archive must match the SHA-256 that the release manifest lists for it, which catches a
# damaged download. The manifest comes from the release, so it does not show who built the archive.
# The release's build proofs do: GitHub and GitLab each build a release from its tag, and each
# signs a proof of the files that it built. An installed stogas checks both proofs and our signature
# of a full release itself, so every update is checked by the version before it. Otherwise GitHub's
# CLI (gh) checks GitHub's proof and cosign checks GitLab's, where they are installed.
# --proof require (STOGAS_PROOF=require) stops unless every proof of the release was checked, and
# --proof skip leaves the checks out.
set -eu

REPOSITORY="StogasAI/stogas"

fail() {
	echo "stogas install: $*" >&2
	exit 1
}

fetch() {
	if command -v curl >/dev/null 2>&1; then
		curl --proto '=https' --tlsv1.2 -fsSL --retry 3 "$1"
	elif command -v wget >/dev/null 2>&1; then
		https_wget -qO- "$1"
	else
		fail "curl or wget is required"
	fi
}

download() {
	if command -v curl >/dev/null 2>&1; then
		curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$2" "$1"
	else
		https_wget -qO "$2" "$1"
	fi
}

# GNU wget can refuse a redirect that leaves HTTPS, as curl's --proto does; BusyBox's cannot.
https_wget() {
	if wget --help 2>&1 | grep -q -- --https-only; then
		wget --https-only "$@"
	else
		wget "$@"
	fi
}

# Whether this repository's release workflow on GitHub built the archive from the version's tag, as
# GitHub's build proof says. gh checks the proof against Sigstore's keys, which it fetches itself,
# so a replaced release cannot pass. It needs no GitHub sign-in.
github_built() {
	gh attestation verify "$1" --bundle "$2" --repo "$REPOSITORY" \
		--signer-workflow "$REPOSITORY/.github/workflows/release.yml" \
		--source-ref "refs/tags/v$version" --deny-self-hosted-runners >/dev/null
}

# Whether the repository's GitLab mirror built the archive from the version's tag, as GitLab's
# build proof says. cosign checks it against Sigstore's keys, which it fetches itself.
gitlab_built() {
	cosign verify-blob-attestation "$1" --bundle "$2" --type https://slsa.dev/provenance/v1 \
		--certificate-oidc-issuer https://gitlab.com \
		--certificate-identity "https://gitlab.com/stogasai/stogas//.gitlab-ci.yml@refs/tags/v$version" \
		>/dev/null 2>&1
}

# GitLab's proofs are in Rekor's second log, which cosign reads from version 3 on.
has_cosign() {
	major=$(cosign version 2>/dev/null | sed -n 's/^GitVersion:[[:space:]]*v\{0,1\}\([0-9]*\)\..*/\1/p')
	[ -n "$major" ] && [ "$major" -ge 3 ]
}

# The stogas that this install replaces, or else the one on the PATH, if it checks releases.
checker() {
	for candidate in "$directory/stogas" "$(command -v stogas 2>/dev/null || true)"; do
		if [ -n "$candidate" ] && [ -x "$candidate" ] && "$candidate" verify-release --help >/dev/null 2>&1; then
			echo "$candidate"
			return 0
		fi
	done
	return 1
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

# The newest full release, or before the first one, the newest preview. GitHub's API refuses an
# address after 60 requests in an hour, which a shared address soon makes, so the release pages
# answer: the newest full release's manifest, then the feed of tags, newest first. The feed lists
# a tag before its release is public, and only a public release serves its manifest.
newest() {
	tag=$(fetch "https://github.com/$REPOSITORY/releases/latest/download/release-manifest.json" 2>/dev/null | sed -n 's/.*"version":"\([^"]*\)"}$/\1/p') || true
	if [ -z "$tag" ]; then
		for candidate in $(fetch "https://github.com/$REPOSITORY/releases.atom" | sed -n 's|.*<id>tag:github\.com,2008:Repository/[0-9]*/v\([0-9A-Za-z.-]*\)</id>.*|\1|p'); do
			if fetch "https://github.com/$REPOSITORY/releases/download/v$candidate/release-manifest.json" >/dev/null 2>&1; then
				tag=$candidate
				break
			fi
		done
	fi
	[ -n "$tag" ] || fail "cannot find a release of $REPOSITORY"
	echo "$tag"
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
	directory="${STOGAS_INSTALL_DIR:-${HOME:?}/.local/bin}"
	proof="${STOGAS_PROOF:-}"
	while [ $# -gt 0 ]; do
		case "$1" in
			--version) version="${2:?--version needs a value}"; shift 2 ;;
			--dir) directory="${2:?--dir needs a value}"; shift 2 ;;
			--proof) proof="${2:?--proof needs require or skip}"; shift 2 ;;
			*) fail "unknown option $1" ;;
		esac
	done
	case "$proof" in
		"" | require | skip) ;;
		*) fail "--proof takes require or skip" ;;
	esac
	version="${version#v}"
	[ -n "$version" ] || version=$(newest)
	# The version goes into file names and addresses.
	case "$version" in
		*[!0-9A-Za-z.-]* | [!0-9]* | "") fail "$version is not a version, such as 1.2.3" ;;
	esac
	name="stogas-cli-v$version-$(platform)"
	base="https://github.com/$REPOSITORY/releases/download/v$version"

	work=$(mktemp -d)
	trap 'rm -rf "$work"' EXIT
	# Some shells run the EXIT trap only on a normal exit, so a signal exits through it.
	trap 'exit 1' HUP INT TERM
	# The release's files, which `stogas verify-release` reads as a directory with nothing else in it.
	release="$work/release"
	mkdir "$release"
	archive="$release/$name.tar.gz"
	download "$base/$name.tar.gz" "$archive" || fail "cannot download $name.tar.gz from release v$version"
	download "$base/release-manifest.json" "$release/release-manifest.json" || fail "cannot download the manifest of release v$version"
	expected=$(grep -o "\"name\":\"$name\.tar\.gz\",\"sha256\":\"[0-9a-f]\{64\}\"" "$release/release-manifest.json" | sed 's/.*"sha256":"//; s/"$//')
	[ -n "$expected" ] || fail "the manifest of release v$version lists no $name.tar.gz"
	[ "$(sha256 "$archive")" = "$expected" ] || fail "$name.tar.gz does not match its SHA-256 in the release manifest"

	# A full release carries our signature, GitLab's proof and the test report beside GitHub's proof.
	# A preview has GitHub's proof, and GitLab's only when GitLab built it too.
	case "$version" in
		*-*) full= ;;
		*) full=1 ;;
	esac
	if [ "$proof" = skip ]; then
		checked="Its build proofs were not checked."
	elif [ -n "$full" ] && current=$(checker); then
		for file in github-attestation.jsonl gitlab-attestation.jsonl qualification.json stogas-signature.json; do
			download "$base/$file" "$release/$file" || fail "cannot download $file of release v$version"
		done
		"$current" verify-release "$release" >"$work/verified" 2>&1 || fail "$current refused release v$version: $(cat "$work/verified")"
		checked="The installed stogas checked the build proofs of GitHub and GitLab and our signature."
	else
		download "$base/github-attestation.jsonl" "$release/github-attestation.jsonl" || fail "cannot download GitHub's build proof of release v$version"
		if [ -n "$full" ]; then
			download "$base/gitlab-attestation.jsonl" "$release/gitlab-attestation.jsonl" || fail "cannot download GitLab's build proof of release v$version"
		elif ! download "$base/gitlab-attestation.jsonl" "$release/gitlab-attestation.jsonl" 2>/dev/null; then
			rm -f "$release/gitlab-attestation.jsonl"
		fi
		github=
		gitlab=
		unchecked=
		if gh attestation verify --help >/dev/null 2>&1; then
			github_built "$archive" "$release/github-attestation.jsonl" || fail "$name.tar.gz does not match GitHub's build proof of release v$version"
			github=1
		else
			unchecked="GitHub's build proof was not checked, which needs GitHub's CLI (gh) 2.49 or later."
			[ "$proof" != require ] || fail "checking GitHub's build proof needs GitHub's CLI (gh) 2.49 or later"
		fi
		if [ -f "$release/gitlab-attestation.jsonl" ]; then
			if has_cosign; then
				gitlab_built "$archive" "$release/gitlab-attestation.jsonl" || fail "$name.tar.gz does not match GitLab's build proof of release v$version"
				gitlab=1
			else
				unchecked="${unchecked:+$unchecked
}GitLab's build proof was not checked, which needs cosign 3 or later."
				[ "$proof" != require ] || fail "checking GitLab's build proof needs cosign 3 or later"
			fi
		fi
		if [ -n "$github" ] && [ -n "$gitlab" ]; then
			checked="GitHub and GitLab each built it from tag v$version."
		elif [ -n "$github" ]; then
			checked="GitHub built it from tag v$version."
		elif [ -n "$gitlab" ]; then
			checked="GitLab built it from tag v$version."
		else
			checked=
		fi
		checked="$checked${checked:+${unchecked:+
}}$unchecked"
	fi

	tar -xzf "$archive" -C "$work"
	mkdir -p "$directory"
	cp "$work/$name/stogas" "$directory/.stogas.$$"
	chmod 755 "$directory/.stogas.$$"
	mv -f "$directory/.stogas.$$" "$directory/stogas"
	echo "Installed stogas $version in $directory"
	echo "$checked"
	case ":$PATH:" in
		*":$directory:"*) ;;
		*) echo "Add $directory to your PATH to run stogas." ;;
	esac
}

main "$@"
