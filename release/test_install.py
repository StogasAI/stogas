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


class NewestReleaseTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.pages = self.root / "pages"
        tools = self.root / "tools"
        tools.mkdir()
        (tools / "curl").write_text(CURL)
        (tools / "curl").chmod(0o755)
        self.environment = {
            "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
            "PAGES": str(self.pages),
            "HOME": str(self.root),
        }

    def page(self, path, content):
        target = self.pages / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)

    def release(self, version, latest=False):
        """Serve a release whose manifest has the shape and encoding that a real one has."""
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
        if latest:
            self.page("releases/latest/download/release-manifest.json", manifest)

    def feed(self, *versions):
        entries = "".join(
            f"<entry>\n    <id>tag:github.com,2008:Repository/1304295727/v{version}</id>\n</entry>\n"
            for version in versions
        )
        self.page("releases.atom", f"<feed>\n{entries}</feed>\n".encode())

    def installed(self):
        result = subprocess.run(
            ["sh", str(ROOT / "install.sh"), "--dir", str(self.root / "bin")],
            env=self.environment,
            capture_output=True,
            text=True,
        )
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
        result = subprocess.run(
            ["sh", str(ROOT / "install.sh"), "--dir", str(self.root / "bin")],
            env=self.environment,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("cannot find a release of StogasAI/stogas", result.stderr)
        self.assertFalse((self.root / "bin").exists())


if __name__ == "__main__":
    unittest.main()
