"""Run install.sh and install.ps1 against release pages that stand-ins for curl and
Invoke-WebRequest serve from a directory."""

import hashlib
import io
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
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
# Stands in for cosign. GitLab's proof here is a list of lines, each the SHA-256 of an archive and
# the identity of the GitLab job that built it. COSIGN sets the version that it reports.
COSIGN = """#!/bin/sh
case "$1" in
	version) echo "GitVersion:    v${COSIGN:-3.1.6}"; exit 0 ;;
	verify-blob-attestation) ;;
	*) exit 1 ;;
esac
archive=$2
shift 2
while [ $# -gt 0 ]; do
	case "$1" in
		--bundle) bundle=$2 ;;
		--type) [ "$2" = https://slsa.dev/provenance/v1 ] || exit 1 ;;
		--certificate-oidc-issuer) [ "$2" = https://gitlab.com ] || exit 1 ;;
		--certificate-identity) identity=$2 ;;
	esac
	shift 2
done
digest=$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$archive")
grep -qx "$digest $identity" "$bundle"
"""
# Stands in for an installed stogas that checks releases. It saves the names of the files that it
# was given in CHECKED, and refuses the release when REFUSE names a reason.
CHECKER = """#!/bin/sh
[ "$1" = verify-release ] || exit 2
[ "$2" != --help ] || exit 0
ls "$2" > "$CHECKED"
[ -z "${REFUSE:-}" ] || { echo "$REFUSE" >&2; exit 1; }
echo "Verified"
"""
# Runs install.ps1 with stand-ins for the cmdlets that reach the network and the Windows registry,
# and writes a refusal's message alone, as install.sh does.
POWERSHELL = """
function Invoke-WebRequest([string]$Uri, [string]$OutFile, [switch]$UseBasicParsing) {
	$page = Join-Path $env:PAGES ($Uri -replace '^https://github\\.com/StogasAI/stogas/', '')
	if (-not (Test-Path -LiteralPath $page -PathType Leaf)) { throw "404 Not Found: $Uri" }
	Copy-Item -LiteralPath $page $OutFile
}
# The user PATH already holds the install directory.
function Get-Item {
	[pscustomobject]@{} | Add-Member -PassThru -MemberType ScriptMethod -Name GetValue -Value { $env:STOGAS_INSTALL_DIR }
}
try { & $env:INSTALLER } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
"""


class InstallTests(unittest.TestCase):
    """Cases for install.sh."""

    platforms = PLATFORMS
    suffix = ".tar.gz"
    program = "stogas"

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.pages = self.root / "pages"
        tools = self.root / "tools"
        tools.mkdir()
        # A stogas that checks no release shadows any that the machine has installed.
        for name, script in (
            ("curl", CURL),
            ("gh", GH),
            ("cosign", COSIGN),
            ("stogas", "#!/bin/sh\nexit 2\n"),
        ):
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

    def release(self, version, latest=False, built_from=None, gitlab_built_from=None, gitlab=None):
        """Serve a release whose manifest has the shape and encoding that a real one has, with
        build proofs that say GitHub built its archives from the tag `built_from` and GitLab from
        `gitlab_built_from`. A full release, or a preview with `gitlab`, has GitLab's proof, and a
        full release has our signature and the test report."""
        script = f"#!/bin/sh\n[ $# -eq 0 ] || exit 2\necho stogas {version}\n".encode()
        artifacts = []
        for platform in self.platforms:
            name = f"stogas-cli-v{version}-{platform}"
            archive = self.archive(name, script)
            self.page(f"releases/download/v{version}/{name}{self.suffix}", archive)
            artifacts.append(
                {
                    "name": f"{name}{self.suffix}",
                    "sha256": hashlib.sha256(archive).hexdigest(),
                    "sha512": hashlib.sha512(archive).hexdigest(),
                    "size": len(archive),
                }
            )
        manifest = canonical(
            {
                "artifacts": artifacts,
                "environment": {},
                "schema": 1,
                "source": {"commit": "0" * 40},
                "targets": list(self.platforms),
                "version": version,
            }
        )
        self.page(f"releases/download/v{version}/release-manifest.json", manifest)
        proof = "".join(
            f"{artifact['sha256']} refs/tags/v{built_from or version}\n" for artifact in artifacts
        )
        self.page(f"releases/download/v{version}/github-attestation.jsonl", proof.encode())
        full = "-" not in version
        if gitlab if gitlab is not None else full:
            identity = "https://gitlab.com/stogasai/stogas//.gitlab-ci.yml@refs/tags/v"
            tag = gitlab_built_from or version
            self.page(
                f"releases/download/v{version}/gitlab-attestation.jsonl",
                "".join(
                    f"{artifact['sha256']} {identity}{tag}\n" for artifact in artifacts
                ).encode(),
            )
        if full:
            self.page(f"releases/download/v{version}/stogas-signature.json", b"{}")
            self.page(f"releases/download/v{version}/qualification.json", b"{}")
        if latest:
            self.page("releases/latest/download/release-manifest.json", manifest)

    def archive(self, name, script):
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w:gz") as tar:
            member = tarfile.TarInfo(f"{name}/stogas")
            member.size = len(script)
            tar.addfile(member, io.BytesIO(script))
        return archive.getvalue()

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
            check=False,
            capture_output=True,
            text=True,
        )

    def installed(self):
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        return subprocess.run(
            [str(self.root / "bin" / self.program)], capture_output=True, text=True, check=True
        ).stdout.strip()

    def assertRefused(self, result, message):
        """The install failed with the message, which install.ps1 starts with a capital letter."""
        self.assertEqual(result.returncode, 1)
        self.assertIn(message.casefold(), result.stderr.casefold())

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
        self.assertRefused(self.install(), "cannot find a release of StogasAI/stogas")
        self.assertFalse((self.root / "bin").exists())

    def test_an_archive_that_both_build_proofs_cover_is_installed(self):
        self.release("1.2.3", latest=True)
        result = self.install("--proof", "require")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("GitHub and GitLab each built it from tag v1.2.3.", result.stdout)

    def test_a_preview_has_the_proofs_of_the_builders_that_built_it(self):
        self.release("0.1.0-alpha.1", latest=True)
        result = self.install("--proof", "require")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines()[1], "GitHub built it from tag v0.1.0-alpha.1.")
        self.release("0.1.0-alpha.2", latest=True, gitlab=True)
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("GitHub and GitLab each built it from tag v0.1.0-alpha.2.", result.stdout)

    def test_a_release_with_another_version_s_archives_installs_nothing(self):
        # Whoever can replace a release can serve an older, weaker build under the newer version,
        # with a manifest that matches it. The proof still names the tag that the archive came from.
        self.release("1.2.3", latest=True, built_from="1.0.0")
        self.assertRefused(self.install(), "does not match GitHub's build proof of release v1.2.3")
        self.assertFalse((self.root / "bin").exists())

    def test_an_archive_that_gitlab_built_from_another_tag_installs_nothing(self):
        # A second builder catches a first one that built something else under the tag.
        self.release("1.2.3", latest=True, gitlab_built_from="1.0.0")
        self.assertRefused(self.install(), "does not match GitLab's build proof of release v1.2.3")
        self.assertFalse((self.root / "bin").exists())

    def test_a_full_release_without_a_build_proof_installs_nothing(self):
        for proof, builder in (
            ("github-attestation.jsonl", "GitHub"),
            ("gitlab-attestation.jsonl", "GitLab"),
        ):
            with self.subTest(proof=proof):
                self.release("1.2.3", latest=True)
                (self.pages / f"releases/download/v1.2.3/{proof}").unlink()
                self.assertRefused(
                    self.install(), f"cannot download {builder}'s build proof of release v1.2.3"
                )
                self.assertFalse((self.root / "bin").exists())

    def test_without_the_tools_that_check_proofs_the_install_says_what_was_left_out(self):
        self.release("1.2.3", latest=True, built_from="1.0.0", gitlab_built_from="1.0.0")
        result = self.install(GH="old", COSIGN="2.4.1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.splitlines()[1:3],
            [
                "GitHub's build proof was not checked, which needs GitHub's CLI (gh) 2.49 or later.",
                "GitLab's build proof was not checked, which needs cosign 3 or later.",
            ],
        )
        self.release("1.2.4", latest=True)
        result = self.install(COSIGN="2.4.1")
        self.assertEqual(
            result.stdout.splitlines()[1:3],
            [
                "GitHub built it from tag v1.2.4.",
                "GitLab's build proof was not checked, which needs cosign 3 or later.",
            ],
        )
        for environment, message in (
            ({"GH": "old"}, "checking GitHub's build proof needs GitHub's CLI (gh) 2.49 or later"),
            ({"COSIGN": "2.4.1"}, "checking GitLab's build proof needs cosign 3 or later"),
        ):
            self.assertRefused(self.install("--proof", "require", **environment), message)

    def test_the_proof_checks_can_be_left_out_or_required(self):
        self.release("1.2.3", latest=True, built_from="1.0.0")
        skipped = self.install("--proof", "skip")
        self.assertEqual(skipped.returncode, 0, skipped.stderr)
        self.assertIn("Its build proofs were not checked.", skipped.stdout)
        self.assertEqual(self.install(STOGAS_PROOF="require").returncode, 1)
        self.assertEqual(self.install("--proof", "sometimes").returncode, 1)

    def test_an_installed_stogas_checks_a_full_release_before_it_is_replaced(self):
        self.release("1.2.3", latest=True, built_from="1.0.0", gitlab_built_from="1.0.0")
        bin = self.root / "bin"
        bin.mkdir()
        (bin / self.program).write_text(CHECKER)
        (bin / self.program).chmod(0o755)
        checked = self.root / "checked"
        # It checks both proofs and our signature, so gh and cosign are not asked.
        result = self.install(GH="old", COSIGN="2.4.1", CHECKED=str(checked))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            "The installed stogas checked the build proofs of GitHub and GitLab and our signature.",
            result.stdout,
        )
        self.assertEqual(
            checked.read_text().split(),
            [
                "github-attestation.jsonl",
                "gitlab-attestation.jsonl",
                "qualification.json",
                "release-manifest.json",
                f"stogas-cli-v1.2.3-{self.platform()}{self.suffix}",
                "stogas-signature.json",
            ],
        )

    def test_a_release_that_the_installed_stogas_refuses_installs_nothing(self):
        self.release("1.2.3", latest=True)
        bin = self.root / "bin"
        bin.mkdir()
        (bin / self.program).write_text(CHECKER)
        (bin / self.program).chmod(0o755)
        result = self.install(
            CHECKED=str(self.root / "checked"), REFUSE="the Stogas signature is invalid"
        )
        self.assertRefused(result, "refused release v1.2.3: the Stogas signature is invalid")
        self.assertEqual((bin / self.program).read_text(), CHECKER)
        # A full release that lacks our signature is refused too, rather than checked with less.
        (self.pages / "releases/download/v1.2.3/stogas-signature.json").unlink()
        self.assertRefused(
            self.install(CHECKED=str(self.root / "checked")),
            "cannot download stogas-signature.json of release v1.2.3",
        )

    def platform(self):
        machine = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[
            os.uname().machine
        ]
        system = os.uname().sysname
        if system == "Darwin":
            return f"darwin-{machine}"
        musl = any(Path("/lib").glob("ld-musl-*"))
        return f"linux-musl-{machine}" if musl else f"linux-{machine}"


# CI's Linux runners have PowerShell 7, which runs install.ps1 outside Windows too.
@unittest.skipUnless(shutil.which("pwsh"), "install.ps1 needs PowerShell 7 (pwsh)")
class WindowsInstallTests(InstallTests):
    """The same cases for install.ps1."""

    platforms = ("windows-amd64", "windows-arm64")
    suffix = ".zip"
    program = "stogas.exe"

    def archive(self, name, script):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as files:
            # Executable, so that the system that runs the tests can run the installed program.
            member = zipfile.ZipInfo(f"{name}/stogas.exe")
            member.external_attr = 0o100755 << 16
            files.writestr(member, script)
        return archive.getvalue()

    def install(self, *options, **environment):
        # install.ps1 takes its options from the environment only.
        for flag, value in zip(options[::2], options[1::2], strict=True):
            environment[{"--proof": "STOGAS_PROOF"}[flag]] = value
        return subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-Command", POWERSHELL],
            env={
                **self.environment,
                "INSTALLER": str(ROOT / "install.ps1"),
                "STOGAS_INSTALL_DIR": str(self.root / "bin"),
                "POWERSHELL_TELEMETRY_OPTOUT": "1",
                "POWERSHELL_UPDATECHECK": "Off",
                **environment,
            },
            check=False,
            capture_output=True,
            text=True,
        )

    def platform(self):
        machine = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
        return f"windows-{machine[os.uname().machine]}"


if __name__ == "__main__":
    unittest.main()
