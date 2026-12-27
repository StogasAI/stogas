"""Check the package manager files and the container image without the network."""

import base64
import contextlib
import copy
import functools
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile
import unittest
import urllib.error
import urllib.parse
import zlib
from pathlib import Path
from unittest import mock

import channels
import publish
from artifacts import LICENSES, tar_gz, write_json

VERSION = "0.1.0-alpha.1"
PLATFORMS = (
    "darwin-amd64",
    "darwin-arm64",
    "linux-amd64",
    "linux-arm64",
    "linux-musl-amd64",
    "linux-musl-arm64",
    "windows-amd64",
    "windows-arm64",
)


def manifest(version=VERSION, platforms=PLATFORMS):
    return {
        "version": version,
        "source": {"commit": "a" * 40, "dirty": False, "epoch": 1793664000, "sha512": "b" * 128},
        "artifacts": sorted(
            (
                {
                    "name": f"stogas-cli-v{version}-{platform}.{'zip' if platform.startswith('windows') else 'tar.gz'}",
                    "sha512": hashlib.sha512(platform.encode()).hexdigest(),
                    "size": 1,
                }
                for platform in platforms
            ),
            key=lambda artifact: artifact["name"],
        ),
    }


def homebrew(value):
    """The formula of a manifest whose archives each hold their platform's name."""
    for platform, file in archives(value):
        file["sha256"] = hashlib.sha256(platform.encode()).hexdigest()
    return channels.formula(value)


def archives(value):
    """The platform of each archive that a manifest names, and what the manifest says of it."""
    for file in value["artifacts"]:
        yield re.search(rf"-v{re.escape(value['version'])}-([^.]+)\.", file["name"])[1], file


def release(tag, draft=False):
    return {"tag_name": tag, "draft": draft}


class VersionTests(unittest.TestCase):
    def test_semantic_versioning_order(self):
        # Semantic Versioning 2.0.0's own example, then the forms that Stogas releases use.
        ordered = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
        ]
        self.assertEqual(sorted(reversed(ordered), key=channels.precedence), ordered)
        ordered = [
            "0.1.0-alpha.1",
            "0.1.0-alpha.2",
            "0.1.0-alpha.10",
            "0.1.0-rc.1",
            "0.1.0",
            "0.1.1",
            "0.10.0",
            "1.0.0-0",
            "1.0.0",
        ]
        self.assertEqual(sorted(reversed(ordered), key=channels.precedence), ordered)
        for version in ("01.0.0", "1.0", "1.0.0-01", "1.0.0-", "1.0.0+build", "v1.0.0"):
            with self.assertRaises(ValueError):
                channels.precedence(version)

    def test_channels_offer_the_newest_full_release_or_preview(self):
        self.assertIsNone(channels.offered([]))
        previews = [
            release("v0.1.0-alpha.1"),
            release("v0.1.0-alpha.10"),
            release("v0.1.0-alpha.2"),
            release("v0.1.0-rc.1", draft=True),
        ]
        self.assertEqual(channels.offered(previews), "0.1.0-alpha.10")
        # Once a full release exists, a newer preview does not replace it.
        full = [*previews, release("v0.1.0"), release("v0.2.0-alpha.1")]
        self.assertEqual(channels.offered(full), "0.1.0")
        # Other tags, such as the Go module's, are not SDK releases.
        self.assertEqual(
            channels.offered(
                [*full, release("go/v9.0.0"), release("v9"), release("v1.0.0", draft=True)]
            ),
            "0.1.0",
        )

    def test_aur_versions_sort_as_releases_do(self):
        ladder = [
            "0.1.0-alpha",
            "0.1.0-alpha.1",
            "0.1.0-alpha.2",
            "0.1.0-alpha.10",
            "0.1.0-beta",
            "0.1.0-beta.1",
            "0.1.0-rc.1",
            "0.1.0",
            "0.1.1-alpha.1",
            "0.1.1",
            "0.10.0",
            "1.0.0",
        ]
        self.assertEqual(sorted(reversed(ladder), key=channels.precedence), ladder)
        pkgvers = [channels.aur_version(version) for version in reversed(ladder)]
        self.assertEqual(
            sorted(pkgvers, key=functools.cmp_to_key(rpmvercmp)),
            [channels.aur_version(version) for version in ladder],
        )
        self.assertEqual(channels.aur_version("0.1.0-alpha.1"), "0.1.0alpha.1")
        # vercmp orders these unlike Semantic Versioning: 1.0.00 equals 1.0.0, and alpha.1 follows alpha.beta.
        for version in (
            "1.0.0-0",
            "1.0.0-alpha.beta",
            "1.0.0-alpha1",
            "1.0.0-preview.1",
            "1.0.0-alpha.1.2",
        ):
            with self.assertRaises(ValueError):
                channels.aur_version(version)

    def test_rpmvercmp_agrees_with_pacmans_vercmp(self):
        # Recorded with vercmp from pacman in archlinux:latest on November 5, 2026, with the order
        # in vercmp(8).
        recorded = [
            ("0.1.0_alpha.1", "0.1.0", 1),
            ("0.1.0alpha.1", "0.1.0", -1),
            ("0.1.0alpha.2", "0.1.0alpha.10", -1),
            ("0.1.0alpha.10", "0.1.0beta.1", -1),
            ("0.1.0rc.1", "0.1.0", -1),
            ("0.1.0alpha", "0.1.0alpha.1", -1),
            ("1.0.0alpha.1", "1.0.0alpha.beta", 1),
            ("1.0.00", "1.0.0", 0),
            ("0.1.1alpha.1", "0.1.0", 1),
            ("0.1.1alpha.1", "0.1.1", -1),
            ("1.0a", "1.0b", -1),
            ("1.0rc", "1.0", -1),
            ("1.0", "1.0.a", -1),
            ("1.0.a", "1.0.1", -1),
            ("1.1", "1.1.1", -1),
        ]
        for a, b, expected in recorded:
            self.assertEqual((rpmvercmp(a, b), rpmvercmp(b, a)), (expected, -expected), (a, b))
        ordered = ["1.0a", "1.0b", "1.0beta", "1.0p", "1.0pre", "1.0rc", "1.0", "1.0.a", "1.0.1"]
        self.assertEqual(sorted(reversed(ordered), key=functools.cmp_to_key(rpmvercmp)), ordered)


def rpmvercmp(a, b):
    """pacman's pkgver order, from rpmvercmp in lib/libalpm/version.c."""

    def run(text, start, kind):
        end = start
        while end < len(text) and text[end].isascii() and kind(text[end]):
            end += 1
        return end

    if a == b:
        return 0
    i = j = 0
    while i < len(a) and j < len(b):
        separator_i, separator_j = (
            run(a, i, lambda c: not c.isalnum()),
            run(b, j, lambda c: not c.isalnum()),
        )
        if separator_i == len(a) or separator_j == len(b):
            i, j = separator_i, separator_j
            break
        if separator_i - i != separator_j - j:
            return -1 if separator_i - i < separator_j - j else 1
        i, j = separator_i, separator_j
        numeric = a[i].isdigit()
        kind = str.isdigit if numeric else str.isalpha
        end_i, end_j = run(a, i, kind), run(b, j, kind)
        one, two = a[i:end_i], b[j:end_j]
        if not two:
            # A numeric segment is newer than an alphabetic one.
            return 1 if numeric else -1
        if numeric:
            one, two = one.lstrip("0"), two.lstrip("0")
            if len(one) != len(two):
                return 1 if len(one) > len(two) else -1
        if one != two:
            return -1 if one < two else 1
        i, j = end_i, end_j
    rest_a, rest_b = a[i:], b[j:]
    if not rest_a and not rest_b:
        return 0
    # A remaining alphabetic segment never beats an empty one.
    if (not rest_a and not rest_b[:1].isalpha()) or rest_a[:1].isalpha():
        return -1
    return 1


class ManifestTests(unittest.TestCase):
    def test_homebrew_formula_names_each_archive_by_digest(self):
        formula = homebrew(manifest())
        for platform in ("darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64"):
            name = f"stogas-cli-v{VERSION}-{platform}.tar.gz"
            self.assertIn(
                f'url "https://github.com/StogasAI/stogas/releases/download/v{VERSION}/{name}"',
                formula,
            )
            self.assertIn(f'sha256 "{hashlib.sha256(platform.encode()).hexdigest()}"', formula)
        # Homebrew reads the version from the archive names, and its audit refuses a repeat.
        self.assertNotIn("version", formula.split("def install")[0])
        # Homebrew on Linux refuses a macOS requirement outside on_macos.
        macos = formula[formula.index("  on_macos do\n") : formula.index("  on_linux do\n")]
        self.assertEqual(formula.count("depends_on"), 1)
        self.assertIn(f"    depends_on macos: :{channels.MACOS}\n", macos)
        install = formula[formula.index("  def install\n") : formula.index("  test do\n")]
        self.assertIn('generate_completions_from_executable(bin/"stogas", "completion")', install)
        self.assertLessEqual(len(channels.DESCRIPTION), 80)
        self.assertFalse(channels.DESCRIPTION.endswith("."))
        self.assertNotRegex(channels.DESCRIPTION, r"^(A|An|The|Stogas)\b")
        with self.assertRaisesRegex(ValueError, "darwin-arm64"):
            homebrew(manifest(platforms=[p for p in PLATFORMS if p != "darwin-arm64"]))

    def test_scoop_manifest(self):
        value = json.loads(channels.scoop(manifest()))
        self.assertEqual(value["version"], VERSION)
        self.assertEqual(value["bin"], "stogas.exe")
        for key, platform in (("64bit", "windows-amd64"), ("arm64", "windows-arm64")):
            self.assertEqual(
                value["architecture"][key],
                {
                    "url": f"https://github.com/StogasAI/stogas/releases/download/v{VERSION}/stogas-cli-v{VERSION}-{platform}.zip",
                    "hash": f"sha512:{hashlib.sha512(platform.encode()).hexdigest()}",
                    "extract_dir": f"stogas-cli-v{VERSION}-{platform}",
                },
            )

    def test_aur_package_and_its_metadata_agree(self):
        value = manifest()
        pkgbuild = channels.pkgbuild(value)
        srcinfo = channels.srcinfo(value)
        self.assertIn("pkgver=0.1.0alpha.1\npkgrel=1\n", pkgbuild)
        self.assertIn("\tpkgver = 0.1.0alpha.1\n\tpkgrel = 1\n", srcinfo)
        for arch, platform in (("x86_64", "linux-amd64"), ("aarch64", "linux-arm64")):
            url = f"https://github.com/StogasAI/stogas/releases/download/v{VERSION}/stogas-cli-v{VERSION}-{platform}.tar.gz"
            sha512 = hashlib.sha512(platform.encode()).hexdigest()
            self.assertIn(f"source_{arch}=('{url}')\nsha512sums_{arch}=('{sha512}')\n", pkgbuild)
            self.assertIn(f"\tsource_{arch} = {url}\n\tsha512sums_{arch} = {sha512}\n", srcinfo)
        self.assertTrue(srcinfo.endswith("\npkgname = stogas-bin\n"))

    @unittest.skipUnless(shutil.which("bash"), "bash runs a PKGBUILD")
    def test_aur_package_installs_the_cli_its_completions_and_licenses(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            unpacked = root / f"stogas-cli-v{VERSION}-linux-amd64"
            unpacked.mkdir()
            for name in channels.LICENSES:
                (unpacked / name).write_text(name)
            cli = unpacked / "stogas"
            cli.write_text('#!/bin/sh\necho "$@"\n')
            cli.chmod(0o755)
            (root / "PKGBUILD").write_text(channels.pkgbuild(manifest()))
            subprocess.run(
                ["bash", "-euc", 'source ./PKGBUILD; pkgdir="$PWD/pkg"; package'],
                cwd=root,
                check=True,
            )
            package = root / "pkg/usr"
            self.assertEqual((package / "bin/stogas").read_bytes(), cli.read_bytes())
            for shell, path in channels.COMPLETIONS.items():
                self.assertEqual(
                    (package / "share" / path).read_text(), f"completion {shell}\n", shell
                )
            for name in channels.LICENSES:
                self.assertEqual((package / "share/licenses/stogas-bin" / name).read_text(), name)

    def test_pkgrel_changes_only_with_the_package(self):
        value = manifest()
        self.assertEqual(channels.pkgrel(None, value), 1)
        self.assertEqual(channels.pkgrel(channels.srcinfo(value, 1), value), 1)
        self.assertEqual(channels.pkgrel(channels.srcinfo(value, 3), value), 3)
        changed = channels.srcinfo(value, 3).replace("pkgdesc = ", "pkgdesc = Old ")
        self.assertEqual(channels.pkgrel(changed, value), 4)
        self.assertEqual(channels.pkgrel(channels.srcinfo(manifest("0.0.9"), 5), value), 1)


def cli(*crates, comment=b"Linker: LLD 21.1.0\0rustc version 1.97.1 (8bab26f4f 2026-07-14)\0"):
    """A 64-bit ELF file whose only content is what the dependency list reads: the compiler's
    note, and the crate list that cargo-auditable writes, with the CLI as its root and `crates`
    as (name, version, kind, source) that it uses."""
    packages = [
        {"name": name, "version": version, "kind": kind, "source": source}
        for name, version, kind, source in crates
    ]
    packages.append(
        {
            "name": "stogas-cli",
            "version": VERSION,
            "source": "local",
            "root": True,
            "dependencies": list(range(len(crates))),
        }
    )
    crate_list = zlib.compress(json.dumps({"packages": packages}).encode())
    names = b"\0.dep-v0\0.comment\0.shstrtab\0"
    contents = (crate_list, comment, names)
    offsets = [64 + sum(map(len, contents[:number])) for number in range(len(contents) + 1)]
    header = (
        b"\x7fELF\x02\x01\x01"
        + bytes(9)
        + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0, 0, offsets[3], 0, 64, 0, 0, 64, 4, 3)
    )
    sections = b"".join(
        struct.pack("<IIQQQQIIQQ", name, kind, 0, 0, offset, size, 0, 0, 1, 0)
        for name, kind, offset, size in (
            (0, 0, 0, 0),
            (names.index(b".dep-v0"), 1, offsets[0], len(crate_list)),
            (names.index(b".comment"), 1, offsets[1], len(comment)),
            (names.index(b".shstrtab"), 3, offsets[2], len(names)),
        )
    )
    return header + b"".join(contents) + sections


AMD64_CLI = cli(
    ("toml", "1.1.2+spec-1.1.0", "runtime", "crates.io"),
    ("subtle", "2.6.1", "runtime", "crates.io"),
    ("stogas-core", VERSION, "runtime", "local"),
    ("cc", "1.2.0", "build", "crates.io"),
)
ARM64_CLI = cli(("toml", "1.1.2+spec-1.1.0", "runtime", "crates.io"))


def lock(*crates):
    """A Cargo.lock that gives each crates.io crate, as (name, version), a hash of its own."""
    return "version = 4\n" + "".join(
        f'\n[[package]]\nname = "{name}"\nversion = "{version}"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        f'checksum = "{hashlib.sha256(f"{name} {version}".encode()).hexdigest()}"\n'
        for name, version in crates
    )


LOCK = lock(("cc", "1.2.0"), ("subtle", "2.6.1"), ("toml", "1.1.2+spec-1.1.0"))


def described(*crates):
    """What `cargo metadata` prints about each crate, as (name, version, source, license,
    authors, repository). A workspace crate has no source."""
    return {
        "packages": [
            {
                "authors": authors,
                "license": license,
                "name": name,
                "repository": repository,
                "source": source,
                "version": v,
            }
            for name, v, source, license, authors, repository in crates
        ]
    }


METADATA = described(
    (
        "cc",
        "1.2.0",
        channels.CRATES_IO,
        "MIT OR Apache-2.0",
        ["Ada Example <ada@example.com>"],
        "https://github.com/rust-lang/cc-rs",
    ),
    (
        "subtle",
        "2.6.1",
        channels.CRATES_IO,
        "MIT/Apache-2.0",
        ["Ada Example <ada@example.com>", "RustCrypto Developers"],
        "https://github.com/dalek-cryptography/subtle",
    ),
    ("toml", "1.1.2+spec-1.1.0", channels.CRATES_IO, None, [], "https://github.com/toml-rs/toml"),
    ("stogas-cli", VERSION, None, "Apache-2.0", [], "https://github.com/StogasAI/stogas"),
    ("stogas-core", VERSION, None, "Apache-2.0", [], "https://github.com/StogasAI/stogas"),
)
# The hashes of the workspace crates' archives in the release.
ARCHIVES = {
    (name, VERSION): hashlib.sha256(f"{name} archive".encode()).hexdigest()
    for name in ("stogas-cli", "stogas-core")
}


def image_list(built, lock=LOCK, metadata=METADATA, archives=ARCHIVES):
    return channels.sbom(built, lock, metadata, archives)


def built_image(version=VERSION, clis=(AMD64_CLI, ARM64_CLI)):
    layers = {}
    for (architecture, _), cli in zip(channels.ARCHITECTURES, clis):
        tar = channels.layer(
            cli, {text: text.encode() for text in LICENSES}, manifest()["source"]["epoch"]
        )
        layers[architecture] = (tar, channels.compress(tar))
    return channels.image(version, manifest()["source"], layers)


def write_release_image(packages, version, clis=(AMD64_CLI, ARM64_CLI)):
    """The CLI archives, the container image and its dependency list that a release holds for
    linux-musl."""
    epoch = manifest()["source"]["epoch"]
    with tempfile.TemporaryDirectory() as temporary:
        for (architecture, _), cli in zip(channels.ARCHITECTURES, clis):
            name = f"stogas-cli-v{version}-linux-musl-{architecture}"
            root = Path(temporary) / architecture
            root.mkdir()
            (root / "stogas").write_bytes(cli)
            (root / "stogas").chmod(0o755)
            for text in LICENSES:
                (root / text).write_bytes(text.encode())
            tar_gz(Path(packages) / f"{name}.tar.gz", root, epoch, name)
    write_image(packages, version, built_image(version, clis))


def write_image(packages, version, built):
    (Path(packages) / channels.container_archive(version)).write_bytes(
        channels.oci_archive(version, built, manifest()["source"]["epoch"])
    )
    write_json(Path(packages) / channels.container_list(version), image_list(built))


class ImageTests(unittest.TestCase):
    def test_image_is_the_same_every_time(self):
        self.assertEqual(built_image(), built_image())
        self.assertNotEqual(
            built_image()["index"], built_image(clis=(ARM64_CLI, ARM64_CLI))["index"]
        )

    def test_index_names_both_platforms_and_the_release(self):
        built = built_image()
        index = json.loads(built["index"])
        self.assertEqual(index["mediaType"], channels.OCI_INDEX)
        self.assertEqual(index["annotations"]["org.opencontainers.image.version"], VERSION)
        self.assertEqual(index["annotations"]["org.opencontainers.image.revision"], "a" * 40)
        self.assertEqual(
            index["annotations"]["org.opencontainers.image.source"],
            "https://github.com/StogasAI/stogas",
        )
        self.assertEqual(
            index["annotations"]["org.opencontainers.image.created"], "2026-11-03T00:00:00Z"
        )
        platforms = [item["platform"] for item in index["manifests"]]
        self.assertEqual(
            platforms,
            [
                {"architecture": "amd64", "os": "linux"},
                {"architecture": "arm64", "os": "linux", "variant": "v8"},
            ],
        )
        for item, binary in zip(index["manifests"], (AMD64_CLI, ARM64_CLI)):
            data = built["manifests"][item["digest"]]
            self.assertEqual(item["digest"], "sha256:" + hashlib.sha256(data).hexdigest())
            self.assertEqual(item["size"], len(data))
            image = json.loads(data)
            config = json.loads(built["blobs"][image["config"]["digest"]])
            self.assertEqual(config["config"]["Entrypoint"], ["/usr/local/bin/stogas"])
            self.assertEqual(config["config"]["User"], "65532:65532")
            [layer] = image["layers"]
            compressed = built["blobs"][layer["digest"]]
            self.assertEqual(layer["size"], len(compressed))
            tar = gzip.decompress(compressed)
            self.assertEqual(
                config["rootfs"]["diff_ids"], ["sha256:" + hashlib.sha256(tar).hexdigest()]
            )
            with tarfile.open(fileobj=io.BytesIO(tar)) as archive:
                entries = {entry.name: entry for entry in archive}
                self.assertEqual(archive.extractfile("usr/local/bin/stogas").read(), binary)
                for name in LICENSES:
                    self.assertEqual(
                        archive.extractfile(f"usr/local/share/doc/stogas/{name}").read(),
                        name.encode(),
                    )
            self.assertEqual(entries["usr/local/bin/stogas"].mode, 0o755)
            self.assertEqual(entries["tmp"].mode, 0o1777)
            self.assertTrue(
                all(entry.mtime == 1793664000 and entry.uid == 0 for entry in entries.values())
            )

    def test_layout_archive_holds_the_image_and_names_its_digest(self):
        built = built_image()
        data = channels.oci_archive(VERSION, built, 1793664000)
        self.assertEqual(data, channels.oci_archive(VERSION, built, 1793664000))
        self.assertEqual(channels.read_oci_archive(data), built)
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            self.assertEqual(
                json.loads(archive.extractfile("oci-layout").read()),
                {"imageLayoutVersion": "1.0.0"},
            )
            [top] = json.loads(archive.extractfile("index.json").read())["manifests"]
            files = {entry.name for entry in archive if entry.isfile()}
        self.assertEqual(top["digest"], "sha256:" + hashlib.sha256(built["index"]).hexdigest())
        self.assertEqual(
            top["annotations"],
            {
                "io.containerd.image.name": f"ghcr.io/stogasai/stogas:{VERSION}",
                "org.opencontainers.image.ref.name": VERSION,
            },
        )
        self.assertEqual(len(files), 2 + 1 + len(built["manifests"]) + len(built["blobs"]))
        # A blob whose bytes differ from its digest is refused.
        layer_digest = json.loads(
            built["manifests"][json.loads(built["index"])["manifests"][0]["digest"]]
        )["layers"][0]["digest"]
        original = built["blobs"][layer_digest]
        tampered = data.replace(original, original[:-1] + bytes([original[-1] ^ 1]))
        with self.assertRaisesRegex(
            ValueError, "lacks the application/vnd.oci.image.layer.v1.tar\\+gzip"
        ):
            channels.read_oci_archive(tampered)


class DependencyListTests(unittest.TestCase):
    def test_the_list_names_every_crate_that_either_platform_runs(self):
        built = built_image()
        document = image_list(built)
        self.assertEqual(document, image_list(built_image()))
        self.assertEqual((document["bomFormat"], document["specVersion"]), ("CycloneDX", "1.6"))
        digest = hashlib.sha256(built["index"]).hexdigest()
        image = (
            f"pkg:oci/stogas@sha256%3A{digest}"
            f"?repository_url=ghcr.io%2Fstogasai%2Fstogas&tag={VERSION}"
        )
        # The serial number is a name-based UUID, so it names this image alone.
        self.assertRegex(
            document["serialNumber"],
            r"\Aurn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z",
        )
        other = image_list(built_image(clis=(ARM64_CLI, ARM64_CLI)))
        self.assertNotEqual(document["serialNumber"], other["serialNumber"])
        stogas_llc = {"name": "Stogas LLC", "url": ["https://stogas.ai"]}
        # Who wrote the list, who produced the image, from what and with which tool.
        self.assertEqual(
            document["metadata"],
            {
                "authors": [{"name": "Stogas LLC"}],
                "component": {
                    "bom-ref": image,
                    "hashes": [{"alg": "SHA-256", "content": digest}],
                    "licenses": [{"acknowledgement": "declared", "expression": "Apache-2.0"}],
                    "manufacturer": stogas_llc,
                    "name": "ghcr.io/stogasai/stogas",
                    "purl": image,
                    "type": "container",
                    "version": VERSION,
                },
                "licenses": [{"license": {"id": "CC0-1.0"}}],
                "lifecycles": [{"phase": "post-build"}],
                "manufacturer": stogas_llc,
                "supplier": stogas_llc,
                "timestamp": json.loads(built["index"])["annotations"][
                    "org.opencontainers.image.created"
                ],
                "tools": {
                    "components": [
                        {
                            "name": "Stogas SDK release tools",
                            "type": "application",
                            "version": VERSION,
                        }
                    ]
                },
            },
        )

        def crate(name, version, **fields):
            reference = f"pkg:cargo/{name}@{version}"
            return {
                "bom-ref": reference,
                "name": name,
                "purl": reference,
                "type": "library",
                "version": version.replace("%2B", "+"),
                **fields,
            }

        def sha256(text):
            return [{"alg": "SHA-256", "content": hashlib.sha256(text.encode()).hexdigest()}]

        def license(expression):
            return [{"acknowledgement": "declared", "expression": expression}]

        def vcs(repository):
            return [{"type": "vcs", "url": f"https://github.com/{repository}"}]

        stogas = {
            "externalReferences": vcs("StogasAI/stogas"),
            "licenses": license("Apache-2.0"),
            "manufacturer": stogas_llc,
        }
        rust = "pkg:generic/rust@1.97.1"
        # A crate of one platform is listed, a build crate is not, and a version's `+` is
        # escaped as package URLs require. The workspace's crates have the hashes of the
        # release's archives, crates.io's those that Cargo.lock gives, and each has the license,
        # the authors and the repository that its Cargo.toml names. A crate that names no author
        # has the repository's holder as its producer. The standard library has the name that
        # the NVD files its advisories under.
        self.assertEqual(
            document["components"],
            [
                crate(
                    "stogas-cli",
                    VERSION,
                    type="application",
                    hashes=sha256("stogas-cli archive"),
                    **stogas,
                ),
                crate("stogas-core", VERSION, hashes=sha256("stogas-core archive"), **stogas),
                crate(
                    "subtle",
                    "2.6.1",
                    authors=[
                        {"email": "ada@example.com", "name": "Ada Example"},
                        {"name": "RustCrypto Developers"},
                    ],
                    externalReferences=vcs("dalek-cryptography/subtle"),
                    hashes=sha256("subtle 2.6.1"),
                    licenses=license("MIT OR Apache-2.0"),
                ),
                crate(
                    "toml",
                    "1.1.2%2Bspec-1.1.0",
                    externalReferences=vcs("toml-rs/toml"),
                    hashes=sha256("toml 1.1.2+spec-1.1.0"),
                    manufacturer={"name": "toml-rs", "url": ["https://github.com/toml-rs"]},
                ),
                {
                    "bom-ref": rust,
                    "cpe": "cpe:2.3:a:rust-lang:rust:1.97.1:*:*:*:*:*:*:*",
                    "licenses": license("(MIT OR Apache-2.0) AND Unicode-3.0"),
                    "manufacturer": {"name": "Rust project"},
                    "name": "rust",
                    "purl": rust,
                    "type": "library",
                    "version": "1.97.1",
                },
            ],
        )
        cli_crate, core, subtle, toml = (item["bom-ref"] for item in document["components"][:4])
        self.assertEqual(
            document["dependencies"],
            [
                {"ref": image, "dependsOn": [cli_crate]},
                {"ref": cli_crate, "dependsOn": [core, subtle, toml, rust]},
                {"ref": core, "dependsOn": []},
                {"ref": subtle, "dependsOn": []},
                {"ref": toml, "dependsOn": []},
            ],
        )
        # The CLI also holds the C library and the compiler's runtime, which the list does not
        # name, and nothing names what the standard library holds.
        self.assertEqual(
            document["compositions"],
            [
                {"aggregate": "complete", "dependencies": [core, subtle, toml, image]},
                {"aggregate": "incomplete", "dependencies": [cli_crate]},
                {"aggregate": "unknown", "dependencies": [rust]},
            ],
        )

    def test_the_workspace_crates_have_the_hashes_of_the_releases_archives(self):
        built = built_image()
        with tempfile.TemporaryDirectory() as temporary:
            packages, source = Path(temporary) / "packages", Path(temporary) / "source"
            packages.mkdir()
            source.mkdir()
            (source / "Cargo.lock").write_text(LOCK)
            archives = {}
            for name in ("stogas-cli", "stogas-core"):
                path = packages / f"{name}-{VERSION}.crate"
                path.write_bytes(f"the {name} archive".encode())
                archives[name, VERSION] = hashlib.sha256(path.read_bytes()).hexdigest()
            printed = mock.Mock(stdout=json.dumps(METADATA).encode())
            with mock.patch.object(channels.subprocess, "run", return_value=printed) as run:
                listed = channels.dependency_list(built, packages, source)
        run.assert_called_once_with(
            [
                "cargo",
                "metadata",
                "--format-version",
                "1",
                "--locked",
                "--manifest-path",
                str(source.resolve() / "Cargo.toml"),
            ],
            check=True,
            stdout=subprocess.PIPE,
        )
        self.assertEqual(listed, image_list(built, archives=archives))

    def test_a_crate_has_no_producer_when_neither_its_authors_nor_its_repository_name_one(self):
        def toml(repository):
            metadata = copy.deepcopy(METADATA)
            metadata["packages"][2].update(authors=[" "], repository=repository)
            components = image_list(built_image(), metadata=metadata)["components"]
            return next(item for item in components if item["name"] == "toml")

        # No repository, one that is not a URL, and a code host without an account.
        for repository in (None, "github.com/toml-rs/toml", "https://github.com/"):
            listed = toml(repository)
            self.assertNotIn("authors", listed)
            self.assertNotIn("manufacturer", listed)
        self.assertNotIn("externalReferences", toml("github.com/toml-rs/toml"))
        # A domain that serves its own repositories produced what they hold.
        self.assertEqual(
            toml("https://gitlab.redox-os.org/redox-os/toml")["manufacturer"],
            {"name": "gitlab.redox-os.org", "url": ["https://gitlab.redox-os.org"]},
        )

    def test_a_crate_that_the_list_cannot_describe_is_refused(self):
        with self.assertRaisesRegex(ValueError, "not a 64-bit little-endian ELF file"):
            image_list(built_image(clis=(b"not a program", ARM64_CLI)))
        stripped = AMD64_CLI.replace(b".dep-v0", b".dep-v1")
        with self.assertRaisesRegex(ValueError, "has no .dep-v0 section"):
            image_list(built_image(clis=(stripped, ARM64_CLI)))
        forked = cli(("toml", "1.1.2", "runtime", "git"))
        with self.assertRaisesRegex(ValueError, "toml comes from git, not crates.io"):
            image_list(built_image(clis=(forked, ARM64_CLI)))
        unnamed = cli(("toml", "1.1.2+spec-1.1.0", "runtime", "crates.io"), comment=b"GCC: 9.4.0\0")
        with self.assertRaisesRegex(ValueError, "does not name its Rust compiler"):
            image_list(built_image(clis=(unnamed, ARM64_CLI)))
        without = lock(("cc", "1.2.0"), ("toml", "1.1.2+spec-1.1.0"))
        with self.assertRaisesRegex(ValueError, "Cargo.lock has no hash of subtle 2.6.1"):
            image_list(built_image(), lock=without)
        undescribed = {"packages": METADATA["packages"][:2] + METADATA["packages"][3:]}
        with self.assertRaisesRegex(
            ValueError, "cargo metadata does not describe toml 1.1.2\\+spec-1.1.0"
        ):
            image_list(built_image(), metadata=undescribed)
        unpublished = {("stogas-cli", VERSION): ARCHIVES["stogas-cli", VERSION]}
        with self.assertRaisesRegex(
            ValueError, f"The release has no archive of stogas-core {VERSION}"
        ):
            image_list(built_image(), archives=unpublished)


# The tests of publication replace it, since it asks GitHub.
RELEASE_PROOF = publish.release_proof


def proof_bundle(index, kind=channels.PROVENANCE, predicate=None):
    """A Sigstore bundle whose statement names the image index, as release.yml's proofs do."""
    statement = {
        "predicate": predicate,
        "predicateType": kind,
        "subject": [
            {"name": channels.IMAGE, "digest": {"sha256": hashlib.sha256(index).hexdigest()}}
        ],
    }
    return {
        "mediaType": channels.SIGSTORE_BUNDLE,
        "dsseEnvelope": {"payload": base64.b64encode(json.dumps(statement).encode()).decode()},
        "verificationMaterial": {},
    }


def signed(index, version, kind):
    """What release.yml signs for the image: its build proof and its dependency list."""
    listed = None
    if kind == channels.CYCLONEDX:
        listed = image_list(built_image(version))
    return proof_bundle(index, kind, listed)


def proofs(built, version=VERSION):
    """Both signed statements as the registry holds them."""
    return [
        channels.proof_artifact(signed(built["index"], version, kind), built["index"], kind)
        for kind in (channels.PROVENANCE, channels.CYCLONEDX)
    ]


class FakeRegistry:
    """The OCI distribution API's upload and read paths, for one repository."""

    def __init__(self, public=True, referrers=False):
        self.blobs, self.manifests, self.public, self.uploads = {}, {}, public, 0
        self.referrers = referrers

    def __call__(self, request, timeout=None):
        url = urllib.parse.urlsplit(request.full_url)
        method = request.get_method()
        authorization = request.get_header("Authorization") or ""

        def respond(status=200, body=b"", headers=None):
            if status >= 400:
                raise urllib.error.HTTPError(
                    request.full_url, status, "error", headers or {}, io.BytesIO(body)
                )
            response = mock.MagicMock()
            response.status, response.headers = status, headers or {}
            response.read.return_value = body
            response.__enter__.return_value = response
            return response

        if url.path == "/token":
            scope = urllib.parse.parse_qs(url.query)["scope"][0]
            self.last_scope = scope
            token = "push" if authorization.startswith("Basic ") else "anonymous"
            return respond(body=json.dumps({"token": token}).encode())
        if authorization == "Bearer anonymous" and not self.public:
            return respond(401)
        prefix = "/v2/stogasai/stogas"
        self.assert_path(url.path.startswith(prefix))
        path = url.path[len(prefix) :]
        if path.startswith("/blobs/uploads/"):
            if method == "POST":
                self.uploads += 1
                return respond(
                    202, headers={"Location": f"{prefix}/blobs/uploads/{self.uploads}?state=x"}
                )
            blob_digest = urllib.parse.parse_qs(url.query)["digest"][0]
            if "sha256:" + hashlib.sha256(request.data).hexdigest() != blob_digest:
                return respond(400)
            self.blobs[blob_digest] = request.data
            return respond(201)
        if path.startswith("/blobs/"):
            return respond(200) if path[len("/blobs/") :] in self.blobs else respond(404)
        reference = path[len("/manifests/") :]
        if method == "PUT":
            self.manifests[reference] = (request.get_header("Content-type"), request.data)
            subject = json.loads(request.data).get("subject") if self.referrers else None
            return respond(201, headers={"OCI-Subject": subject["digest"]} if subject else None)
        if reference not in self.manifests:
            return respond(404)
        return respond(body=self.manifests[reference][1])

    def assert_path(self, condition):
        if not condition:
            raise AssertionError("unexpected registry path")


class PublisherTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.packages = self.work / "packages"
        self.packages.mkdir()
        write_release_image(self.packages, VERSION)
        (self.packages / "release-manifest.json").write_text(json.dumps(manifest()))
        self.releases = [release(f"v{VERSION}")]
        for target, name, fake in (
            (publish, "releases", lambda: self.releases),
            (publish, "release_proof", signed),
        ):
            patcher = mock.patch.object(target, name, fake)
            patcher.start()
            self.addCleanup(patcher.stop)

    def bare(self, name):
        remote = self.work / name
        subprocess.run(["git", "init", "--quiet", "--bare", str(remote)], check=True)
        return str(remote)

    def show(self, remote, branch, path):
        return subprocess.run(
            ["git", "--git-dir", remote, "show", f"{branch}:{path}"],
            check=True,
            stdout=subprocess.PIPE,
        ).stdout.decode()

    def count(self, remote, branch):
        return int(
            subprocess.run(
                ["git", "--git-dir", remote, "rev-list", "--count", branch],
                check=True,
                stdout=subprocess.PIPE,
            ).stdout
        )

    def quiet(self):
        return contextlib.redirect_stdout(io.StringIO())

    def test_tap_commits_once_and_skips_older_releases(self):
        remote = self.bare("tap.git")
        for platform, file in archives(manifest()):
            (self.packages / file["name"]).write_text(platform)
        with self.quiet():
            publish.tap(self.packages, VERSION, remote)
            publish.tap(self.packages, VERSION, remote)
        self.assertEqual(self.show(remote, "main", "Formula/stogas.rb"), homebrew(manifest()))
        self.assertEqual(
            json.loads(self.show(remote, "main", "bucket/stogas.json"))["version"], VERSION
        )
        self.assertEqual(self.count(remote, "main"), 1)
        self.releases.append(release("v0.1.0-alpha.2"))
        with self.quiet() as output:
            publish.tap(self.packages, VERSION, remote)
        self.assertIn("keeps offering 0.1.0-alpha.2 rather than 0.1.0-alpha.1", output.getvalue())
        self.assertEqual(self.count(remote, "main"), 1)

    def test_aur_starts_a_new_package_and_raises_pkgrel_on_change(self):
        remote = self.bare("aur.git")
        with self.quiet():
            publish.aur(self.packages, VERSION, remote)
            publish.aur(self.packages, VERSION, remote)
        self.assertEqual(self.show(remote, "master", ".SRCINFO"), channels.srcinfo(manifest(), 1))
        self.assertEqual(self.count(remote, "master"), 1)
        with mock.patch.object(channels, "DESCRIPTION", "Another description"), self.quiet():
            publish.aur(self.packages, VERSION, remote)
            self.assertEqual(
                self.show(remote, "master", ".SRCINFO"), channels.srcinfo(manifest(), 2)
            )
        self.assertIn("pkgrel=2\n", self.show(remote, "master", "PKGBUILD"))

    def test_the_install_scripts_name_the_newest_release(self):
        checkout = self.work / "checkout"
        checkout.mkdir()
        scripts = {"install.sh": PLATFORMS[:6], "install.ps1": PLATFORMS[6:]}
        for name in scripts:
            shutil.copy(Path(publish.SOURCE, name), checkout)
        with self.quiet():
            publish.scripts(self.packages, VERSION, checkout)
        named = {name: (checkout / name).read_text() for name in scripts}
        for name, platforms in scripts.items():
            self.assertEqual(named[name].count(VERSION), 1)
            self.assertEqual(
                re.findall(r"\b[0-9a-f]{64,}\b", named[name]),
                [hashlib.sha512(platform.encode()).hexdigest() for platform in platforms],
            )
        # The same release again changes nothing, and neither does an older one.
        write_json(self.packages / "release-manifest.json", manifest("0.1.0-alpha.0"))
        with self.quiet() as output:
            publish.scripts(self.packages, "0.1.0-alpha.0", checkout)
        self.assertIn(f"keeps offering {VERSION} rather than 0.1.0-alpha.0", output.getvalue())
        write_json(self.packages / "release-manifest.json", manifest())
        with self.quiet():
            publish.scripts(self.packages, VERSION, checkout)
        self.assertEqual({name: (checkout / name).read_text() for name in scripts}, named)
        # A script that says it in another way would keep its old release unnoticed.
        for text in ("#!/bin/sh\n", named["install.sh"].replace("VERSION=", "RELEASE=")):
            with self.assertRaisesRegex(ValueError, "names no release"):
                channels.install_script(text, manifest(), "tar.gz")

    def test_channels_wait_for_their_keys(self):
        with (
            mock.patch.dict(os.environ, {"AUR_SSH_KEY": "", "TAP_DEPLOY_KEY": ""}),
            self.quiet() as output,
        ):
            publish.aur(self.packages, VERSION)
            publish.tap(self.packages, VERSION)
        self.assertIn("AUR_SSH_KEY is not set", output.getvalue())
        self.assertIn("TAP_DEPLOY_KEY is not set", output.getvalue())

    def test_aur_waits_while_its_account_lacks_the_key(self):
        # An ssh that the AUR refuses, as it refuses a key that no account has added.
        bin_directory = self.work / "bin"
        bin_directory.mkdir()
        (bin_directory / "ssh").write_text(
            "#!/bin/sh\necho 'aur@aur.archlinux.org: Permission denied (publickey).' >&2\nexit 255\n"
        )
        (bin_directory / "ssh").chmod(0o755)
        environment = {
            "AUR_SSH_KEY": "not a key",
            "PATH": f"{bin_directory}{os.pathsep}{os.environ['PATH']}",
        }
        with mock.patch.dict(os.environ, environment), self.quiet() as output:
            publish.aur(self.packages, VERSION)
        self.assertIn("The AUR refused AUR_SSH_KEY", output.getvalue())
        # Any other failure to reach a remote stops the step.
        with self.quiet(), self.assertRaisesRegex(RuntimeError, "git clone failed"):
            publish.aur(self.packages, VERSION, str(self.work / "missing.git"))

    def test_container_pushes_reads_back_and_keeps_versions_immutable(self):
        registry = FakeRegistry(public=False)
        built = built_image()
        index_digest = "sha256:" + hashlib.sha256(built["index"]).hexdigest()
        listing = index_digest.replace(":", "-")
        # The image already has an artifact, which the list keeps.
        other = {"digest": "sha256:" + "b" * 64, "mediaType": channels.OCI_MANIFEST, "size": 2}
        registry.manifests[listing] = (
            channels.OCI_INDEX,
            json.dumps({"manifests": [other]}).encode(),
        )
        with (
            mock.patch.dict(os.environ, {"GH_TOKEN": "token"}),
            mock.patch("urllib.request.urlopen", registry),
            self.quiet() as output,
        ):
            publish.container(self.packages, VERSION)
            publish.container(self.packages, VERSION)
        proof, crates = proofs(built)
        self.assertEqual(registry.manifests[VERSION], (channels.OCI_INDEX, built["index"]))
        # Before the first full release, the newest preview is latest, as every channel offers it.
        self.assertEqual(registry.manifests["latest"], registry.manifests[VERSION])
        self.assertEqual(registry.blobs, built["blobs"] | proof["blobs"] | crates["blobs"])
        self.assertEqual(
            {
                reference: data
                for reference, (_, data) in registry.manifests.items()
                if reference.startswith("sha256:")
            },
            built["manifests"]
            | {item["descriptor"]["digest"]: item["manifest"] for item in (proof, crates)},
        )
        # The registry has no referrers API, so the tag that the image's digest names lists the
        # release's build proof and dependency list once, however often publication runs.
        self.assertEqual(
            json.loads(registry.manifests[listing][1])["manifests"],
            [other, proof["descriptor"], crates["descriptor"]],
        )
        self.assertIn("is private", output.getvalue())
        registry.manifests[VERSION] = (channels.OCI_INDEX, b"{}")
        with (
            mock.patch.dict(os.environ, {"GH_TOKEN": "token"}),
            mock.patch("urllib.request.urlopen", registry),
            self.quiet(),
        ):
            with self.assertRaisesRegex(ValueError, "different image"):
                publish.container(self.packages, VERSION)

    def test_a_registry_with_the_referrers_api_lists_the_proofs_itself(self):
        registry = FakeRegistry(referrers=True)
        with (
            mock.patch.dict(os.environ, {"GH_TOKEN": "token"}),
            mock.patch("urllib.request.urlopen", registry),
            self.quiet(),
        ):
            publish.container(self.packages, VERSION)
        self.assertFalse([name for name in registry.manifests if name.startswith("sha256-")])

    def test_the_proof_is_release_ymls_for_the_tag(self):
        index = built_image()["index"]
        seen = []

        def gh(arguments, **_):
            seen.append((arguments, Path(arguments[3]).read_bytes()))
            return json.dumps([{"attestation": {"bundle": proof_bundle(index)}}]).encode()

        with mock.patch.object(publish, "run", gh):
            self.assertEqual(RELEASE_PROOF(index, VERSION, channels.CYCLONEDX), proof_bundle(index))
        ((arguments, checked),) = seen
        self.assertEqual(checked, index)
        self.assertEqual(arguments[:3], ["gh", "attestation", "verify"])
        for flag, value in (
            ("--repo", "StogasAI/stogas"),
            ("--signer-workflow", "StogasAI/stogas/.github/workflows/release.yml"),
            ("--source-ref", f"refs/tags/v{VERSION}"),
            ("--predicate-type", channels.CYCLONEDX),
        ):
            self.assertEqual(arguments[arguments.index(flag) + 1], value)
        self.assertIn("--deny-self-hosted-runners", arguments)

    def test_the_registry_receives_only_a_proof_of_this_image(self):
        index = built_image()["index"]
        proof = channels.proof_artifact(proof_bundle(index), index, channels.PROVENANCE)
        manifest = json.loads(proof["manifest"])
        self.assertEqual(
            manifest["subject"]["digest"], "sha256:" + hashlib.sha256(index).hexdigest()
        )
        self.assertEqual(manifest["artifactType"], channels.SIGSTORE_BUNDLE)
        self.assertEqual(
            json.loads(proof["blobs"][manifest["layers"][0]["digest"]]), proof_bundle(index)
        )
        self.assertEqual(
            proof["descriptor"]["annotations"]["dev.sigstore.bundle.predicateType"],
            "https://slsa.dev/provenance/v1",
        )
        with self.assertRaisesRegex(ValueError, "does not name the container image"):
            channels.proof_artifact(proof_bundle(b"another image"), index, channels.PROVENANCE)
        with self.assertRaisesRegex(ValueError, "is not a application/vnd.dev.sigstore.bundle"):
            channels.proof_artifact(
                {**proof_bundle(index), "mediaType": "text/plain"}, index, channels.PROVENANCE
            )
        with self.assertRaisesRegex(ValueError, "signs https://slsa.dev/provenance/v1, not"):
            channels.proof_artifact(proof_bundle(index), index, channels.CYCLONEDX)

    def test_the_registry_receives_only_the_images_own_dependency_list(self):
        # GitHub serves a signed list that names this image and lists another image's crates.
        other = image_list(built_image(clis=(ARM64_CLI, ARM64_CLI)))

        def fake(index, version, kind):
            return proof_bundle(index, kind, other)

        registry = FakeRegistry()
        with (
            mock.patch.object(publish, "release_proof", fake),
            mock.patch.dict(os.environ, {"GH_TOKEN": "token"}),
            mock.patch("urllib.request.urlopen", registry),
            self.quiet(),
            self.assertRaisesRegex(ValueError, "differs from the image's own"),
        ):
            publish.container(self.packages, VERSION)
        self.assertFalse(registry.manifests)

    def test_a_full_release_becomes_latest_while_newest(self):
        write_release_image(self.packages, "0.1.0")
        (self.packages / "release-manifest.json").write_text(json.dumps(manifest("0.1.0")))
        self.releases[:] = [release("v0.1.0")]
        registry = FakeRegistry()
        with (
            mock.patch.dict(os.environ, {"GH_TOKEN": "token"}),
            mock.patch("urllib.request.urlopen", registry),
            self.quiet() as output,
        ):
            publish.container(self.packages, "0.1.0")
        self.assertEqual(registry.manifests["latest"], registry.manifests["0.1.0"])
        self.assertNotIn("is private", output.getvalue())
        # A later preview leaves latest at the full release.
        write_release_image(self.packages, "0.2.0-alpha.1")
        self.releases.append(release("v0.2.0-alpha.1"))
        with (
            mock.patch.dict(os.environ, {"GH_TOKEN": "token"}),
            mock.patch("urllib.request.urlopen", registry),
            self.quiet(),
        ):
            publish.container(self.packages, "0.2.0-alpha.1")
        self.assertIn("0.2.0-alpha.1", registry.manifests)
        self.assertEqual(registry.manifests["latest"], registry.manifests["0.1.0"])
        self.releases.append(release("v0.2.0"))
        del registry.manifests["latest"]
        with (
            mock.patch.dict(os.environ, {"GH_TOKEN": "token"}),
            mock.patch("urllib.request.urlopen", registry),
            self.quiet(),
        ):
            publish.container(self.packages, "0.1.0")
        self.assertNotIn("latest", registry.manifests)


if __name__ == "__main__":
    unittest.main()
