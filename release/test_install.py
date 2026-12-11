"""Run install.sh against release pages that a stand-in for curl serves from a directory."""

import hashlib
import io
import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

from artifacts import canonical

ROOT = Path(__file__).resolve().parent.parent
PLATFORMS = (
    "darwin-amd64",
    "darwin-arm64",
    "linux-amd64",
    "linux-arm64",
    "linux-musl-amd64",
    "linux-musl-arm64",
)
# The last argument is the address, and `-o` names the file to write. A page that the directory
# lacks fails as curl does for a 404.
CURL = """#!/bin/sh
output=
while [ $# -gt 1 ]; do
	[ "$1" != -o ] || output=$2
	shift
done
page="$PAGES/${1#https://github.com/StogasAI/stogas/}"
[ -f "$page" ] || exit 22
if [ -n "$output" ]; then cp "$page" "$output"; else cat "$page"; fi
"""
# Stands in for GitHub's CLI. A build proof here is a list of lines, each the SHA-256 of an archive
# and the tag that it was built from. `GH=old` is a gh from before `attestation verify`.
GH = """#!/bin/sh
[ "${GH:-}" != old ] || exit 1
[ "$1 $2" = "attestation verify" ] || exit 1
[ "$3" != --help ] || exit 0
archive=$3
shift 3
hosted=
while [ $# -gt 0 ]; do
	case "$1" in
		--deny-self-hosted-runners) hosted=1; shift; continue ;;
		--bundle) bundle=$2 ;;
		--source-ref) ref=$2 ;;
		--repo) [ "$2" = StogasAI/stogas ] || exit 1 ;;
		--signer-workflow) [ "$2" = StogasAI/stogas/.github/workflows/release.yml ] || exit 1 ;;
	esac
	shift 2
done
[ -n "$hosted" ] || exit 1
digest=$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$archive")
grep -qx "$digest $ref" "$bundle"
"""


class NewestReleaseTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.pages = self.root / "pages"
        tools = self.root / "tools"
        tools.mkdir()
        for name, script in (("curl", CURL), ("gh", GH)):
            (tools / name).write_text(script)
            (tools / name).chmod(0o755)
        self.environment = {
            "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
            "PAGES": str(self.pages),
            "HOME": str(self.root),
        }

    def page(self, path, content):
        target = self.pages / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)

    def release(self, version, latest=False, built_from=None):
        """Serve a release whose manifest has the shape and encoding that a real one has, with a
        build proof that says its archives were built from the tag `built_from`."""
        script = f"#!/bin/sh\necho stogas {version}\n".encode()
        artifacts = []
        for platform in PLATFORMS:
            name = f"stogas-cli-v{version}-{platform}"
            archive = io.BytesIO()
            with tarfile.open(fileobj=archive, mode="w:gz") as tar:
                member = tarfile.TarInfo(f"{name}/stogas")
                member.size = len(script)
                tar.addfile(member, io.BytesIO(script))
            self.page(f"releases/download/v{version}/{name}.tar.gz", archive.getvalue())
            artifacts.append(
                {
                    "name": f"{name}.tar.gz",
                    "sha256": hashlib.sha256(archive.getvalue()).hexdigest(),
                }
            )
        manifest = canonical(
            {
                "artifacts": artifacts,
                "environment": {},
                "schema": 1,
                "source": {"commit": "0" * 40},
                "targets": list(PLATFORMS),
                "version": version,
            }
        )
        self.page(f"releases/download/v{version}/release-manifest.json", manifest)
        proof = "".join(
            f"{artifact['sha256']} refs/tags/v{built_from or version}\n" for artifact in artifacts
        )
        self.page(f"releases/download/v{version}/github-attestation.jsonl", proof.encode())
        if latest:
            self.page("releases/latest/download/release-manifest.json", manifest)

    def feed(self, *versions):
        entries = "".join(
            f"<entry>\n    <id>tag:github.com,2008:Repository/1304295727/v{version}</id>\n</entry>\n"
            for version in versions
        )
        self.page("releases.atom", f"<feed>\n{entries}</feed>\n".encode())

    def install(self, *options, **environment):
        return subprocess.run(
            ["sh", str(ROOT / "install.sh"), "--dir", str(self.root / "bin"), *options],
            env={**self.environment, **environment},
            capture_output=True,
            text=True,
        )

    def installed(self):
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        return subprocess.run(
            [str(self.root / "bin/stogas")], capture_output=True, text=True, check=True
        ).stdout.strip()

    def test_the_newest_full_release_is_installed_although_a_preview_is_newer(self):
        self.release("1.2.3", latest=True)
        self.release("1.3.0-alpha.1")
        self.feed("1.3.0-alpha.1", "1.2.3")
        self.assertEqual(self.installed(), "stogas 1.2.3")

    def test_before_a_full_release_the_newest_public_preview_is_installed(self):
        # The feed lists 0.1.0-alpha.3 from the moment its tag exists, while its release is a draft.
        self.release("0.1.0-alpha.2")
        self.release("0.1.0-alpha.1")
        self.feed("0.1.0-alpha.3", "0.1.0-alpha.2", "0.1.0-alpha.1")
        self.assertEqual(self.installed(), "stogas 0.1.0-alpha.2")

    def test_no_public_release_installs_nothing(self):
        self.feed("0.1.0-alpha.1")
        result = self.install()
        self.assertEqual(result.returncode, 1)
        self.assertIn("cannot find a release of StogasAI/stogas", result.stderr)
        self.assertFalse((self.root / "bin").exists())

    def test_an_archive_that_the_build_proof_covers_is_installed(self):
        self.release("1.2.3", latest=True)
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            "The release workflow of StogasAI/stogas built it from tag v1.2.3.", result.stdout
        )

    def test_a_release_with_another_version_s_archives_installs_nothing(self):
        # Whoever can replace a release can serve an older, weaker build under the newer version,
        # with a manifest that matches it. The proof still names the tag that the archive came from.
        self.release("1.2.3", latest=True, built_from="1.0.0")
        result = self.install()
        self.assertEqual(result.returncode, 1)
        self.assertIn("does not match the build proof of release v1.2.3", result.stderr)
        self.assertFalse((self.root / "bin").exists())

    def test_a_release_without_a_build_proof_installs_nothing(self):
        self.release("1.2.3", latest=True)
        (self.pages / "releases/download/v1.2.3/github-attestation.jsonl").unlink()
        result = self.install()
        self.assertEqual(result.returncode, 1)
        self.assertIn("cannot download the build proof of release v1.2.3", result.stderr)
        self.assertFalse((self.root / "bin").exists())

    def test_without_a_gh_that_checks_proofs_the_install_says_what_was_left_out(self):
        self.release("1.2.3", latest=True, built_from="1.0.0")
        result = self.install(GH="old")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Its build proof was not checked, which needs GitHub's CLI", result.stdout)
        required = self.install("--proof", "require", GH="old")
        self.assertEqual(required.returncode, 1)
        self.assertIn("checking the build proof needs GitHub's CLI", required.stderr)

    def test_the_proof_check_can_be_left_out_or_required(self):
        self.release("1.2.3", latest=True, built_from="1.0.0")
        skipped = self.install("--proof", "skip")
        self.assertEqual(skipped.returncode, 0, skipped.stderr)
        self.assertIn("Its build proof was not checked.", skipped.stdout)
        self.assertEqual(self.install(STOGAS_PROOF="require").returncode, 1)
        self.assertEqual(self.install("--proof", "sometimes").returncode, 1)


if __name__ == "__main__":
    unittest.main()
