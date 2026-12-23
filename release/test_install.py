"""Run install.sh and install.ps1 as users do, against releases that stand-ins for curl, wget and
Invoke-WebRequest serve from a directory. Everything else is the system's own: the shell and its
tools, and on Windows both PowerShells, the file system and the registry."""

import base64
import contextlib
import hashlib
import io
import json
import os
import platform
import shutil
import signal
import subprocess
import tarfile
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

import channels
from artifacts import canonical

ROOT = Path(__file__).resolve().parent.parent
WINDOWS = os.name == "nt"
# Stands in for curl and wget: the page on standard output, or curl's exit code for a 404 or for a
# connection that broke off half-way. A curl that a snap installed can write to a pipe, but to no
# file of ours.
DOWNLOADER = """#!/bin/sh
for address; do :; done
page=${address#https://github.com/StogasAI/stogas/releases/download/}
file=$PAGES/${page%%\\?*}
echo "$page" >>"$REQUESTS"
[ -p /dev/stdout ] || exit 23
[ "$page" != "${BLOCKED:-}" ] || exec /bin/sleep 60
[ -f "$file" ] || exit 22
case " ${BROKEN:-} " in
	*" $page "*) head -c 100 "$file"; exit 56 ;;
esac
cat "$file"
"""
PROGRAM = """#!/bin/sh
case "$1" in
	--version) echo "stogas VERSION" ;;
	serve) echo ready; read -r _ ;;
esac
"""
# The same program for Windows, which reads its version from the end of its own file.
WINDOWS_PROGRAM = r"""
using System;
using System.IO;
using System.Reflection;
using System.Text;
public static class Program {
	public static int Main(string[] arguments) {
		string file = File.ReadAllText(Assembly.GetExecutingAssembly().Location, Encoding.GetEncoding(28591));
		string version = file.Substring(file.LastIndexOf('\n') + 1);
		if (version == "broken") return 3;
		if (arguments[0] == "serve") {
			Console.WriteLine("ready");
			Console.ReadLine();
		} else {
			Console.WriteLine("stogas " + version);
		}
		return 0;
	}
}
"""
# Runs install.ps1 as `irm <address> | iex` does, in the session of a user who likes it strict. It
# writes a refusal's message alone, as install.sh does. Outside Windows, functions stand in for the
# registry.
POWERSHELL = r"""
Set-StrictMode -Version Latest
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
function Invoke-WebRequest([string]$Uri, [string]$OutFile, [int]$TimeoutSec, [int]$OperationTimeoutSeconds, [switch]$UseBasicParsing) {
	$page = $Uri -replace '^https://github\.com/StogasAI/stogas/releases/download/', ''
	Add-Content -LiteralPath $env:REQUESTS -Value $page
	$file = Join-Path $env:PAGES ($page -replace '\?.*')
	if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw '404 (Not Found)' }
	Copy-Item -LiteralPath $file $OutFile
	if (" $env:BROKEN ".Contains(" $page ")) {
		$stream = [IO.File]::OpenWrite($OutFile)
		$stream.SetLength(100)
		$stream.Dispose()
		throw 'The connection was closed'
	}
	# As a virus scanner does, which lets others only read a file until it has scanned it.
	if ($env:SCANNED) { $global:scan = [IO.File]::Open($OutFile, 'Open', 'Read', 'Read') }
}
function Start-Sleep([int]$Seconds) { Add-Content -LiteralPath $env:WAITS -Value $Seconds }
if ($env:USER_PATH) {
	function Get-ItemProperty { [pscustomobject]@{ PROCESSOR_ARCHITECTURE = $env:PROCESSOR } }
	function Get-Item {
		[pscustomobject]@{} | Add-Member -PassThru -MemberType ScriptMethod -Name GetValue -Value {
			[IO.File]::ReadAllText($env:USER_PATH)
		}
	}
	function Set-ItemProperty($LiteralPath, $Name, $Type, $Value) {
		[IO.File]::WriteAllText($env:USER_PATH, $Value)
	}
}
try {
	Get-Content -Raw -LiteralPath $env:INSTALLER | Invoke-Expression
} catch {
	[Console]::Error.WriteLine($_.Exception.Message)
	exit 1
}
"""


def inherited():
    """The variables that programs on Windows need, without those that a test sets itself. One
    PowerShell's PSModulePath would lead the other to modules that it can't load."""
    return {
        name: value
        for name, value in (os.environ if WINDOWS else {}).items()
        if name.upper() not in ("GITHUB_PATH", "PSMODULEPATH")
        and not name.upper().startswith("STOGAS_")
    }


class Installs:
    """The cases of both scripts. The subclasses say how each one runs."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        # A path that the system may shorten or link, as on Windows and macOS.
        self.root = Path(directory.name).resolve()
        self.pages = self.root / "pages"
        self.temporary = self.root / "temporary"
        self.tools = self.root / "tools"
        for path in (self.pages, self.temporary, self.tools):
            path.mkdir()
        self.requests = self.root / "requests"
        self.waits = self.root / "waits"
        for path in (self.requests, self.waits):
            path.touch()
        self.directory = self.root / "bin"
        self.environment = {
            "PAGES": str(self.pages),
            "REQUESTS": str(self.requests),
            "WAITS": str(self.waits),
            "PATH": os.pathsep.join((str(self.tools), os.environ["PATH"])),
        }

    def serve(self, version, program=None, platforms=None):
        """Serves a release, whose manifest has the shape and encoding of a real one."""
        program = self.program(version) if program is None else program
        artifacts = []
        for name in platforms or self.platforms:
            archive = f"stogas-cli-v{version}-{name}"
            content = self.archive(f"{archive}/{self.executable}", program)
            self.page(f"v{version}/{archive}.{self.extension}", content)
            artifacts.append(
                {
                    "name": f"{archive}.{self.extension}",
                    "sha256": hashlib.sha256(content).hexdigest(),
                    "sha512": hashlib.sha512(content).hexdigest(),
                    "size": len(content),
                }
            )
        manifest = {"artifacts": artifacts, "environment": "prod", "version": version}
        self.page(f"v{version}/release-manifest.json", canonical(manifest))
        return manifest

    def page(self, path, content):
        page = self.pages / path
        page.parent.mkdir(exist_ok=True)
        page.write_bytes(content)

    def pin(self, manifest):
        """Makes the script under test the one that names this release."""
        text = channels.install_script((ROOT / self.script).read_text(), manifest, self.extension)
        (self.root / self.script).write_text(text)

    def installed(self):
        return subprocess.run(
            [str(self.directory / self.executable), "--version"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

    def requested(self):
        return self.requests.read_text().split()

    def assertInstalled(self, result, version):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"Installed stogas {version} in {self.directory}", result.stdout)
        self.assertEqual(self.installed(), f"stogas {version}")
        self.assertNothingLeft([self.executable])

    def assertRefused(self, result, message, kept=None):
        """The install failed with the message, which install.ps1 starts with a capital letter, and
        left the installed version as it was."""
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(message.casefold(), result.stderr.casefold())
        if kept:
            self.assertEqual(self.installed(), f"stogas {kept}")
        self.assertNothingLeft([self.executable] if kept else [])

    def assertNothingLeft(self, program):
        installed = sorted(os.listdir(self.directory)) if self.directory.exists() else []
        self.assertEqual(installed, program)
        self.assertEqual(list(self.temporary.rglob("*stogas*")), [])

    def test_the_release_that_the_script_names_is_installed(self):
        self.pin(self.serve("1.2.3"))
        self.serve("1.3.0")
        self.assertInstalled(self.install(), "1.2.3")
        # Its manifest could only repeat what the script knows.
        archive = f"v1.2.3/stogas-cli-v1.2.3-{self.platform()}.{self.extension}"
        self.assertEqual(self.requested(), [archive])
        self.assertInstalled(self.install(STOGAS_VERSION="v1.2.3"), "1.2.3")
        self.assertEqual(self.requested(), [archive] * 2)

    def test_a_release_that_someone_replaced_installs_nothing(self):
        self.pin(self.serve("1.2.3"))
        # Its new manifest matches its archives, as whoever can replace one can replace the other.
        self.serve("1.2.3", self.program("6.6.6"))
        message = "does not match its SHA-512, so it was not installed"
        self.assertRefused(self.install(), message)
        self.pin(self.serve("1.2.4"))
        self.assertInstalled(self.install(), "1.2.4")
        self.serve("1.2.4", self.program("6.6.6"))
        self.assertRefused(self.install(), message, kept="1.2.4")

    def test_another_version_is_checked_against_its_own_manifest(self):
        self.pin(self.serve("1.2.3"))
        self.serve("1.3.0-alpha.1")
        for version in ("1.3.0-alpha.1", "v1.3.0-alpha.1"):
            self.assertInstalled(self.install(STOGAS_VERSION=version), "1.3.0-alpha.1")
        archive = f"v1.3.0-alpha.1/stogas-cli-v1.3.0-alpha.1-{self.platform()}.{self.extension}"
        self.page(archive, b"damaged")
        self.assertRefused(
            self.install(STOGAS_VERSION="1.3.0-alpha.1"),
            "does not match its SHA-512, so it was not installed",
            kept="1.3.0-alpha.1",
        )

    def test_a_missing_release_or_archive_installs_nothing(self):
        self.pin(self.serve("1.2.3"))
        archive = f"stogas-cli-v1.2.3-{self.platform()}.{self.extension}"
        (self.pages / "v1.2.3" / archive).unlink()
        self.assertRefused(self.install(), f"cannot download {archive}")
        self.assertRefused(self.install(STOGAS_VERSION="1.2.4"), "release v1.2.4")
        others = [name for name in self.platforms if name != self.platform()]
        self.serve("1.2.5", platforms=others)
        # The first previews list their files by SHA-256 alone.
        manifest = self.serve("1.2.6")
        for artifact in manifest["artifacts"]:
            del artifact["sha512"]
        self.page("v1.2.6/release-manifest.json", canonical(manifest))
        for version in ("1.2.5", "1.2.6"):
            self.assertRefused(
                self.install(STOGAS_VERSION=version),
                f"release v{version} names no {self.platform()} archive with its SHA-512",
            )

    def test_a_download_that_fails_starts_again(self):
        self.pin(self.serve("1.2.3"))
        self.serve("1.3.0")
        for version, names in (("1.2.3", ()), ("1.3.0", ("release-manifest.json",))):
            archive = f"stogas-cli-v{version}-{self.platform()}.{self.extension}"
            # GitHub keeps the link that it answers an address with, so each request has its own.
            requests = [
                f"v{version}/{name}{query}"
                for name in (*names, archive)
                for query in ("", "?retry=1", "?retry=2", "?retry=4")
            ]
            broken = [request for request in requests if not request.endswith("=4")]
            with self.subTest(version=version):
                self.requests.write_text("")
                self.waits.write_text("")
                result = self.install(STOGAS_VERSION=version, BROKEN=" ".join(broken))
                self.assertInstalled(result, version)
                self.assertEqual(self.requested(), requests)
                self.assertEqual(self.waits.read_text().split(), ["1", "2", "4"] * len((*names, 0)))
                # Half an archive is no one's attempt to replace it.
                self.assertRefused(
                    self.install(STOGAS_VERSION=version, BROKEN=" ".join(requests[-4:])),
                    f"cannot download {archive} of release v{version}",
                    kept=version,
                )

    def test_a_value_that_is_no_version_reaches_no_address(self):
        self.pin(self.serve("1.2.3"))
        for version in ("latest", "../1.2.3", "1.2.3/..", "1.2.3;x"):
            with self.subTest(version=version):
                self.assertRefused(
                    self.install(STOGAS_VERSION=version),
                    f"{version} is not a version, such as 1.2.3",
                )
        self.assertEqual(self.requested(), [])

    def test_a_program_that_the_system_cannot_run_replaces_none(self):
        self.pin(self.serve("1.2.3"))
        self.assertInstalled(self.install(), "1.2.3")
        self.pin(self.serve("1.2.4", self.program("broken")))
        self.assertRefused(self.install(), "stogas 1.2.4 does not run on this system", kept="1.2.3")

    def test_an_update_leaves_a_running_program_alone(self):
        self.pin(self.serve("1.2.3"))
        self.assertInstalled(self.install(), "1.2.3")
        with subprocess.Popen(
            [str(self.directory / self.executable), "serve"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        ) as running:
            self.assertEqual(running.stdout.readline().strip(), "ready")
            # The second update finds the file that the first one moved still in use.
            for version in ("1.2.4", "1.2.5"):
                self.pin(self.serve(version))
                result = self.install()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.installed(), f"stogas {version}")
            self.assertIsNone(running.poll())
            running.communicate("\n", timeout=30)
            self.assertEqual(running.returncode, 0)
        self.assertInstalled(self.install(), "1.2.5")

    def test_the_directory_may_be_relative_and_hold_any_character(self):
        self.pin(self.serve("1.2.3"))
        self.directory = self.root / "Program Files [x86] é"
        for directory in (str(self.directory), os.path.join(".", self.directory.name)):
            self.assertInstalled(self.install(STOGAS_INSTALL_DIR=directory), "1.2.3")

    def test_later_steps_of_a_github_actions_job_find_it(self):
        self.pin(self.serve("1.2.3"))
        path = self.root / "github-path"
        path.write_text("/earlier\n")
        self.assertInstalled(self.install(GITHUB_PATH=str(path)), "1.2.3")
        self.assertEqual(
            path.read_text(encoding="utf-8-sig").splitlines(), ["/earlier", str(self.directory)]
        )

    def test_the_script_names_every_platform_that_a_release_builds_the_cli_for(self):
        targets = json.loads((ROOT / "release/targets.json").read_text())["targets"]
        names = {
            name
            for name, target in targets.items()
            if "cli" in target["packages"]
            and name.startswith("windows-") == (self.extension == "zip")
        }
        self.assertEqual(set(self.platforms), names)
        # The writer refuses a manifest that lacks one of the script's platforms.
        for name in self.platforms:
            others = [other for other in self.platforms if other != name]
            with self.assertRaisesRegex(ValueError, f"-{name}\\."):
                self.pin(self.serve("1.2.3", platforms=others))


@unittest.skipIf(WINDOWS, "install.sh is for Linux and macOS")
class ShellInstallTests(Installs, unittest.TestCase):
    script = "install.sh"
    extension = "tar.gz"
    executable = "stogas"
    platforms = (
        "darwin-amd64",
        "darwin-arm64",
        "linux-amd64",
        "linux-arm64",
        "linux-musl-amd64",
        "linux-musl-arm64",
    )

    def setUp(self):
        super().setUp()
        self.tool("curl", DOWNLOADER)
        self.tool("sleep", '#!/bin/sh\necho "$1" >>"$WAITS"\n')
        self.environment |= {"HOME": str(self.root), "TMPDIR": str(self.temporary)}

    def tool(self, name, text):
        tool = self.tools / name
        tool.write_text(text)
        tool.chmod(0o755)

    def program(self, version):
        return (
            "#!/bin/sh\nexit 3\n" if version == "broken" else PROGRAM.replace("VERSION", version)
        ).encode()

    def archive(self, name, program):
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w:gz") as files:
            member = tarfile.TarInfo(name)
            member.size = len(program)
            files.addfile(member, io.BytesIO(program))
        return archive.getvalue()

    def platform(self):
        machine = {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[platform.machine()]
        if platform.system() == "Darwin":
            return f"darwin-{machine}"
        return (
            f"linux-musl-{machine}" if list(Path("/lib").glob("ld-musl-*")) else f"linux-{machine}"
        )

    def command(self, *options, **environment):
        """What `curl <address> | sh -s -- <options>` runs, and how."""
        return ["sh", "-s", "--", *options], {
            "env": {
                **self.environment,
                "STOGAS_INSTALL_DIR": str(self.directory),
                **environment,
            },
            "cwd": self.root,
            "text": True,
        }

    def install(self, *options, **environment):
        command, settings = self.command(*options, **environment)
        return subprocess.run(
            command,
            input=(self.root / self.script).read_text(),
            capture_output=True,
            check=False,
            **settings,
        )

    def test_options_set_the_version_and_the_directory(self):
        self.pin(self.serve("1.2.3"))
        self.serve("1.3.0")
        chosen = self.root / "chosen"
        result = self.install("--version", "1.3.0", "--dir", str(chosen), STOGAS_VERSION="1.2.3")
        self.directory, given = chosen, self.directory
        self.assertInstalled(result, "1.3.0")
        self.assertFalse(given.exists())
        for options, message in (
            (("--version",), "--version needs a value"),
            (("--dir", ""), "--dir needs a value"),
            (("--proof", "require"), "unknown option --proof"),
            (("1.3.0",), "unknown option 1.3.0"),
        ):
            with self.subTest(options=options):
                self.assertRefused(self.install(*options), message, kept="1.3.0")

    def test_it_goes_into_the_home_directory_unless_another_is_named(self):
        self.pin(self.serve("1.2.3"))
        self.directory = self.root / ".local/bin"
        self.assertInstalled(self.install(STOGAS_INSTALL_DIR=""), "1.2.3")
        self.assertRefused(self.install(STOGAS_INSTALL_DIR="", HOME=""), "HOME", kept="1.2.3")

    def test_it_says_how_a_shell_finds_the_program(self):
        self.pin(self.serve("1.2.3"))
        self.assertEqual(
            self.install().stdout.splitlines()[1:],
            [
                "To run stogas, add this line to your shell's profile:",
                f'  export PATH="{self.directory}:$PATH"',
            ],
        )
        path = self.environment["PATH"]
        result = self.install(PATH=f"{self.directory}:{path}")
        self.assertInstalled(result, "1.2.3")
        self.assertEqual(len(result.stdout.splitlines()), 1)
        # As when another package manager installed one before.
        self.tool("stogas", "#!/bin/sh\n")
        self.assertEqual(
            self.install(PATH=f"{path}:{self.directory}").stdout.splitlines()[1:],
            [f"Your PATH finds another stogas first: {self.tools / 'stogas'}"],
        )

    def test_a_directory_named_stogas_is_no_program_to_replace(self):
        self.pin(self.serve("1.2.3"))
        (self.directory / "stogas").mkdir(parents=True)
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f"{self.directory / 'stogas'} is a directory", result.stderr)
        self.assertNothingLeft(["stogas"])

    def test_each_system_gets_its_own_archive(self):
        self.pin(self.serve("1.2.3"))
        self.tool("uname", '#!/bin/sh\n[ "$1" = -m ] && echo "$MACHINE" || echo "$SYSTEM"\n')
        self.tool("sysctl", '#!/bin/sh\necho "${APPLE_SILICON:?}"\n')
        self.tool("ls", '#!/bin/sh\n[ -n "${MUSL:-}" ]\n')
        for name, settings in (
            ("linux-amd64", {"SYSTEM": "Linux", "MACHINE": "x86_64"}),
            ("linux-arm64", {"SYSTEM": "Linux", "MACHINE": "aarch64"}),
            ("linux-musl-amd64", {"SYSTEM": "Linux", "MACHINE": "x86_64", "MUSL": "1"}),
            ("linux-musl-arm64", {"SYSTEM": "Linux", "MACHINE": "aarch64", "MUSL": "1"}),
            ("darwin-arm64", {"SYSTEM": "Darwin", "MACHINE": "arm64"}),
            # An Intel Mac knows no such setting, or says 0.
            ("darwin-amd64", {"SYSTEM": "Darwin", "MACHINE": "x86_64"}),
            ("darwin-amd64", {"SYSTEM": "Darwin", "MACHINE": "x86_64", "APPLE_SILICON": "0"}),
            # A shell under Rosetta.
            ("darwin-arm64", {"SYSTEM": "Darwin", "MACHINE": "x86_64", "APPLE_SILICON": "1"}),
        ):
            with self.subTest(name=name, settings=settings):
                self.requests.write_text("")
                self.assertInstalled(self.install(**settings), "1.2.3")
                self.assertEqual(self.requested(), [f"v1.2.3/stogas-cli-v1.2.3-{name}.tar.gz"])
        for settings, message in (
            ({"SYSTEM": "Linux", "MACHINE": "riscv64"}, "no release for riscv64 processors"),
            ({"SYSTEM": "MINGW64_NT", "MACHINE": "x86_64"}, "use install.ps1 on Windows"),
        ):
            self.assertRefused(self.install(**settings), message, kept="1.2.3")

    def test_it_needs_only_common_tools(self):
        self.pin(self.serve("1.2.3"))
        (self.tools / "curl").unlink()
        self.tool("wget", DOWNLOADER)
        common = "cat chmod cp cut gzip ls mkdir mktemp mv rm sed sh sysctl tar uname".split()
        digests = [name for name in ("sha512sum", "shasum") if shutil.which(name)]
        for name in (*common, *digests):
            if found := shutil.which(name):
                (self.tools / name).symlink_to(found)
        only = {"PATH": str(self.tools)}
        for digest in digests:
            for other in digests:
                (self.tools / other).unlink(missing_ok=True)
            (self.tools / digest).symlink_to(shutil.which(digest))
            with self.subTest(digest=digest):
                self.assertInstalled(self.install(**only), "1.2.3")
        for name, message in (
            (digest, "sha512sum or shasum is required"),
            ("tar", "tar is required"),
            ("wget", "curl or wget is required"),
        ):
            (self.tools / name).unlink()
            self.assertRefused(self.install(**only), message, kept="1.2.3")

    def test_a_stopped_install_leaves_nothing_behind(self):
        self.pin(self.serve("1.2.3"))
        archive = f"v1.2.3/stogas-cli-v1.2.3-{self.platform()}.tar.gz"
        command, settings = self.command(BLOCKED=archive)
        # A session of its own receives the signal as one, as a terminal's Ctrl-C does.
        with subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            **settings,
        ) as running:
            running.stdin.write((self.root / self.script).read_text())
            running.stdin.close()
            deadline = time.monotonic() + 30
            while not self.requested():
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.05)
            self.assertTrue(list(self.temporary.iterdir()))
            os.killpg(running.pid, signal.SIGINT)
            self.assertNotEqual(running.wait(timeout=30), 0)
        self.assertEqual(list(self.temporary.iterdir()), [])
        self.assertNothingLeft([])


class PowerShellInstalls(Installs):
    script = "install.ps1"
    extension = "zip"
    executable = "stogas.exe"
    platforms = ("windows-amd64", "windows-arm64")

    @classmethod
    def setUpClass(cls):
        if WINDOWS:
            directory = tempfile.TemporaryDirectory()
            cls.addClassCleanup(directory.cleanup)
            compiled = Path(directory.name) / "stogas.exe"
            subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Add-Type -OutputType ConsoleApplication -OutputAssembly $env:OUTPUT -TypeDefinition $env:SOURCE",
                ],
                env=inherited() | {"OUTPUT": str(compiled), "SOURCE": WINDOWS_PROGRAM},
                check=True,
            )
            cls.compiled = compiled.read_bytes()

    def setUp(self):
        super().setUp()
        self.environment |= {
            "INSTALLER": str(self.root / self.script),
            "LOCALAPPDATA": str(self.root / "local"),
            "POWERSHELL_TELEMETRY_OPTOUT": "1",
            "POWERSHELL_UPDATECHECK": "Off",
        }
        # The user PATH holds an entry with a variable, which must keep following it.
        self.entries = [r"%USERPROFILE%\bin", r"C:\tools"]
        if WINDOWS:
            self.environment |= {"TEMP": str(self.temporary), "TMP": str(self.temporary)}
            self.addCleanup(self.write_user_path, *self.read_user_path())
            self.write_user_path(";".join(self.entries), 2)
        else:
            registry = self.root / "user-path"
            registry.write_text(";".join(self.entries))
            self.environment |= {
                "HOME": str(self.root),
                "TMPDIR": str(self.temporary),
                "USER_PATH": str(registry),
                "PROCESSOR": "AMD64",
            }

    def read_user_path(self):
        """The value and its type, which is 2 for one whose variables Windows expands."""
        if not WINDOWS:
            return (self.root / "user-path").read_text(), 2
        import winreg

        with (
            winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key,
            contextlib.suppress(FileNotFoundError),
        ):
            return winreg.QueryValueEx(key, "Path")
        return None, None

    def write_user_path(self, value, kind):
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE
        ) as key:
            if value is None:
                winreg.DeleteValue(key, "Path")
            else:
                winreg.SetValueEx(key, "Path", 0, kind, value)

    def program(self, version):
        if WINDOWS:
            return self.compiled + f"\n{version}".encode()
        return ShellInstallTests.program(self, version)

    def archive(self, name, program):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as files:
            # Executable, so that the system that runs the tests can run the program.
            member = zipfile.ZipInfo(name)
            member.external_attr = 0o100755 << 16
            files.writestr(member, program)
        return archive.getvalue()

    def platform(self):
        return f"windows-{platform.machine().lower()}" if WINDOWS else "windows-amd64"

    def install(self, **environment):
        encoded = base64.b64encode(POWERSHELL.encode("utf-16-le")).decode()
        return subprocess.run(
            [self.shell, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
            env={
                **inherited(),
                **self.environment,
                "STOGAS_INSTALL_DIR": str(self.directory),
                **environment,
            },
            cwd=self.root,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    def test_the_user_path_gains_the_directory_once(self):
        self.pin(self.serve("1.2.3"))
        result = self.install()
        self.assertInstalled(result, "1.2.3")
        self.assertIn(
            f"Added {self.directory} to your user PATH. Open a new terminal to run stogas.",
            result.stdout,
        )
        value, kind = self.read_user_path()
        self.assertEqual(value.split(";"), [*self.entries, str(self.directory)])
        self.assertEqual(kind, 2)
        result = self.install()
        self.assertInstalled(result, "1.2.3")
        self.assertNotIn("user PATH", result.stdout)
        self.assertEqual(self.read_user_path(), (value, kind))

    def test_it_goes_into_the_programs_of_the_user_unless_another_directory_is_named(self):
        self.pin(self.serve("1.2.3"))
        self.directory = self.root / "local" / "Programs" / "stogas"
        self.assertInstalled(self.install(STOGAS_INSTALL_DIR=""), "1.2.3")

    @unittest.skipUnless(WINDOWS, "Only Windows keeps a file that a program has open")
    def test_a_virus_scanner_that_still_reads_the_download_stops_no_install(self):
        self.pin(self.serve("1.2.3"))
        result = self.install(SCANNED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.installed(), "stogas 1.2.3")
        self.assertIn(f"Added {self.directory} to your user PATH", result.stdout)

    def test_it_names_another_stogas_that_the_path_finds_first(self):
        self.pin(self.serve("1.2.3"))
        # Windows finds a program by its extension.
        other = self.tools / (self.executable if WINDOWS else "stogas")
        other.write_bytes(self.program("1.0.0"))
        other.chmod(0o755)
        self.assertIn(f"Your PATH finds another stogas first: {other}", self.install().stdout)

    @unittest.skipIf(WINDOWS, "The registry names this machine's processor")
    def test_each_processor_gets_its_own_archive(self):
        self.pin(self.serve("1.2.3"))
        self.assertInstalled(self.install(PROCESSOR="ARM64"), "1.2.3")
        self.assertEqual(self.requested(), ["v1.2.3/stogas-cli-v1.2.3-windows-arm64.zip"])
        self.assertRefused(
            self.install(PROCESSOR="x86"), "no release for x86 processors", kept="1.2.3"
        )


# PowerShell 7 runs install.ps1 outside Windows too.
@unittest.skipUnless(shutil.which("pwsh"), "needs PowerShell 7 (pwsh)")
class PowerShellInstallTests(PowerShellInstalls, unittest.TestCase):
    shell = "pwsh"


@unittest.skipUnless(WINDOWS, "Windows PowerShell is part of Windows")
class WindowsPowerShellInstallTests(PowerShellInstalls, unittest.TestCase):
    shell = "powershell"

    def setUp(self):
        super().setUp()
        # Windows PowerShell gets this from a program that PowerShell 7 started, and finds modules
        # there that it can't load.
        if pwsh := shutil.which("pwsh"):
            modules = Path(os.environ["SystemRoot"], "System32/WindowsPowerShell/v1.0/Modules")
            self.environment["PSModulePath"] = f"{Path(pwsh).parent / 'Modules'};{modules}"


if __name__ == "__main__":
    unittest.main()
