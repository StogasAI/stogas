"""Require a complete, production-only release before signing or publication.

A preview is a pre-release that passes every offline case, runs no live case and carries
no Stogas signature. Every other release passes every case."""

import gzip
import hashlib
import json
import re
import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path, PurePosixPath

import channels
from artifacts import (
    LICENSES,
    canonical,
    function_names,
    release_source,
    verify_inventory,
    wheel,
    without_names,
    write_json,
)

METADATA = {
    "github-attestation.jsonl",
    "gitlab-attestation.jsonl",
    "stogas-signature.json",
    "qualification.json",
}
HEX = re.compile(r"[0-9a-f]{64}\Z")
# Offline cases test installed bytes without a network. Live cases send
# requests through production attested TLS and E2EE and verify its evidence.
CASES = ("offline", "live")
PREVIEW_CASES = ("offline",)
NPM_RUNTIMES = ("node", "node-minimum", "bun", "deno", "worker", "chromium", "firefox", "webkit")
# In dependency order, which crates.io requires for a first upload.
CRATES = ("stogas-sev-snp", "stogas-sigstore", "stogas-core", "stogas", "stogas-cli")
# Each npm package's archive name and the path of its WebAssembly inside the package.
NPM_MODULES = (
    ("stogas", "pkg/browser/stogas_bg.wasm"),
    ("stogas-sev-snp", "pkg/browser/stogas_sev_snp_bg.wasm"),
    ("stogas-sigstore", "pkg/browser/stogas_sigstore_bg.wasm"),
)
# crates.io reads a crate's keywords and categories from its archive's Cargo.toml, and its
# publish.rs refuses more than 5 of either, a keyword over 20 bytes or of another form, and a
# category missing from https://crates.io/api/v1/category_slugs, as listed on November 5, 2026.
CRATE_KEYWORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9_+-]*\Z")
CRATE_CATEGORIES = frozenset(
    Path(__file__).with_name("crates-io-category-slugs.txt").read_text().split()
)


def attempt(name, action):
    """Run one qualification case and return its outcome, so a failure does not hide later cases."""
    try:
        action()
    except Exception as error:
        print(f"{name} failed: {error}", file=sys.stderr, flush=True)
        return "failed"
    return "passed"


def read_document(path):
    encoded = Path(path).read_bytes()
    if len(encoded) > 2 * 1024**2:
        raise ValueError("Release metadata exceeds its size limit")
    document = json.loads(encoded)
    if canonical(document) + b"\n" != encoded:
        raise ValueError(f"Release metadata is not canonical: {Path(path).name}")
    return document


def cases(preview):
    return PREVIEW_CASES if preview else CASES


def prerelease(version):
    return "-" in version


def required_checks(targets, preview=False):
    checks = set()
    for platform, target in targets.items():
        # Android also runs every test on a 16 KB page-size device.
        for package in target["packages"]:
            for case in cases(preview) + (("16k",) if target["os"] == "android" else ()):
                checks.add((platform, package, case))
    for case in cases(preview):
        checks.add(("portable", "rust", case))
        for runtime in NPM_RUNTIMES:
            checks.add(("portable", "npm", f"{runtime}-{case}"))
    return checks


def check_qualification(report, manifest_sha256, targets, version):
    """Return whether the report qualifies a preview, which only a pre-release version may be."""
    if (
        set(report) != {"schema", "environment", "manifest_sha256", "checks"}
        or report["schema"] != "stogas.sdk-qualification.v1"
        or report["environment"] != "prod"
        or report["manifest_sha256"] != manifest_sha256
    ):
        raise ValueError("Qualification does not identify this production artifact set")
    found = set()
    for check in report["checks"]:
        if (
            set(check) != {"platform", "package", "case", "runtime", "outcome"}
            or check["outcome"] != "passed"
            or not isinstance(check["runtime"], str)
            or not check["runtime"].strip()
        ):
            raise ValueError("Every required qualification must have a recorded runtime and pass")
        identity = (check["platform"], check["package"], check["case"])
        if identity in found:
            raise ValueError("Duplicate qualification result")
        found.add(identity)
    preview = prerelease(version) and found <= required_checks(targets, preview=True)
    expected = required_checks(targets, preview)
    if found != expected:
        missing = ["/".join(check) for check in sorted(expected - found)]
        extra = ["/".join(check) for check in sorted(found - expected)]
        raise ValueError(f"Qualification is incomplete: missing={missing}, extra={extra}")
    return preview


def check_release(directory, *, reports=True):
    """Validate a self-contained release directory against its recorded source, and return its
    manifest and whether its qualification makes it a preview."""
    directory = Path(directory)
    manifest = read_document(directory / "release-manifest.json")
    if (
        set(manifest) != {"schema", "environment", "version", "source", "targets", "artifacts"}
        or manifest["schema"] != "stogas.sdk-release.v1"
        or manifest["environment"] != "prod"
    ):
        raise ValueError("Invalid production release manifest")
    if not isinstance(manifest["version"], str) or not re.fullmatch(
        r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?", manifest["version"]
    ):
        raise ValueError("Invalid release version")
    identity = manifest["source"]
    if (
        set(identity) != {"commit", "sha256", "epoch", "dirty"}
        or identity["dirty"] is not False
        or not re.fullmatch(r"[0-9a-f]{40}", identity["commit"])
        or not HEX.fullmatch(identity["sha256"])
    ):
        raise ValueError("Release source must have an immutable production identity")
    if type(identity["epoch"]) is not int or not 315532800 <= identity["epoch"] <= 0xFFFFFFFF:
        raise ValueError("Invalid source timestamp")
    names = {artifact["name"] for artifact in manifest["artifacts"]}
    if names & (METADATA | {"release-manifest.json"}):
        raise ValueError("Artifact name collides with release metadata")
    for artifact in manifest["artifacts"]:
        if (
            set(artifact) != {"name", "sha256", "size"}
            or not HEX.fullmatch(artifact["sha256"])
            or type(artifact["size"]) is not int
            or not 0 < artifact["size"] <= 2 * 1024**3
        ):
            raise ValueError("Invalid release artifact")
    present_metadata = METADATA & {path.name for path in directory.iterdir()}
    manifest_sha256 = verify_inventory(directory, manifest, present_metadata)
    with release_source(directory, manifest) as source:
        targets = json.loads((source / "release/targets.json").read_text())["targets"]
        if manifest["version"] != json.loads((source / "package.json").read_text())["version"]:
            raise ValueError("Release version differs from its source")
    if manifest["targets"] != sorted([*targets, "portable"]):
        raise ValueError("Release does not include every declared platform and portable package")
    check_artifact_families(names, targets, manifest["version"])
    check_crates(directory, manifest["version"])
    check_wasm_debug(directory, manifest["version"])
    check_wheel_cli(directory, targets, manifest["version"])
    if channels.IMAGE_TARGETS <= targets.keys():
        check_container(directory, manifest)
    preview = reports and check_qualification(
        read_document(directory / "qualification.json"),
        manifest_sha256,
        targets,
        manifest["version"],
    )
    return manifest, preview


def crate_refusals(package):
    """What crates.io would refuse in a crate's [package] table."""
    keywords, categories = package.get("keywords", []), package.get("categories", [])
    refusals = [f"{len(keywords)} keywords"] if len(keywords) > 5 else []
    refusals += [
        f"keyword {keyword!r}"
        for keyword in keywords
        if len(keyword.encode()) > 20 or not CRATE_KEYWORD.match(keyword)
    ]
    refusals += [f"{len(categories)} categories"] if len(categories) > 5 else []
    refusals += [
        f"category {category!r}" for category in categories if category not in CRATE_CATEGORIES
    ]
    return refusals


def check_crates(directory, version):
    """Refuse a release whose crates crates.io would refuse, since signed bytes never change."""
    for name in CRATES:
        path = Path(directory) / f"{name}-{version}.crate"
        with tarfile.open(path) as archive:
            package = tomllib.loads(
                archive.extractfile(f"{name}-{version}/Cargo.toml").read().decode()
            )["package"]
        if refusals := crate_refusals(package):
            raise ValueError(f"crates.io would refuse {path.name}: {', '.join(refusals)}")


def read_member(archive, name):
    try:
        member = archive.getmember(name)
    except KeyError:
        raise ValueError(f"Release archive lacks {name}") from None
    if not member.isfile() or member.size > 64 * 1024**2:
        raise ValueError(f"Release archive entry is not a file of at most 64 MiB: {name}")
    return archive.extractfile(member).read()


def check_wasm_debug(directory, version):
    """Refuse npm WebAssembly that keeps its function names, and a debug archive that does not hold
    exactly those modules with their names, and their symbol maps."""
    prefix = f"stogas-v{version}-wasm32-debug"
    modules = [(package, path, PurePosixPath(path).name) for package, path in NPM_MODULES]
    expected = sorted(
        [
            *(f"{prefix}/{name}" for name in LICENSES),
            *(f"{prefix}/{name}{suffix}" for *_, name in modules for suffix in ("", ".symbols")),
        ]
    )
    with tarfile.open(Path(directory) / f"{prefix}.tar.gz") as debug:
        if sorted(member.name for member in debug.getmembers()) != expected:
            raise ValueError(f"{prefix}.tar.gz must hold exactly {', '.join(expected)}")
        for package, path, name in modules:
            with tarfile.open(Path(directory) / f"{package}-{version}.tgz") as archive:
                shipped = read_member(archive, f"package/{path}")
            named = read_member(debug, f"{prefix}/{name}")
            if named == shipped or without_names(named) != shipped:
                raise ValueError(
                    f"{prefix}.tar.gz must hold the {name} of {package}-{version}.tgz with the function names that it leaves out"
                )
            if read_member(debug, f"{prefix}/{name}.symbols") != function_names(named):
                raise ValueError(
                    f"{prefix}.tar.gz holds a symbol map that differs from the names in {name}"
                )


def check_wheel_cli(directory, targets, version):
    """Refuse a wheel whose `stogas` script is not the CLI in its platform's CLI archive, which
    qualification runs, or that holds another script."""
    names = {path.name for path in Path(directory).iterdir()}
    for platform, target in targets.items():
        if "python" not in target["packages"]:
            continue
        windows = target["os"] == "windows"
        executable = "stogas.exe" if windows else "stogas"
        prefix = f"stogas-cli-v{version}-{platform}"
        if windows:
            with zipfile.ZipFile(Path(directory) / f"{prefix}.zip") as archive:
                cli = archive.read(f"{prefix}/{executable}")
        else:
            with tarfile.open(Path(directory) / f"{prefix}.tar.gz") as archive:
                cli = read_member(archive, f"{prefix}/{executable}")
        name = wheel(names, target)
        with zipfile.ZipFile(Path(directory) / name) as archive:
            scripts = [
                entry
                for entry in archive.namelist()
                if PurePosixPath(entry).parent.match("*.data/scripts")
            ]
            if [PurePosixPath(entry).name for entry in scripts] != [executable] or archive.read(
                scripts[0]
            ) != cli:
                raise ValueError(
                    f"{name} must install exactly the CLI of {prefix} as its {executable} script"
                )
            if archive.getinfo(scripts[0]).external_attr >> 16 & 0o111 == 0:
                raise ValueError(f"{name} installs a {executable} script that cannot run")


def check_container(directory, manifest):
    """Refuse a container image that is not the release's static musl CLIs in the image that
    channels.py writes, or a dependency list of another image. Only the layers' compression depends
    on the zlib that wrote them, so the check takes each from the archive once it expands to the
    expected layer."""
    version, source = manifest["version"], manifest["source"]
    name = channels.container_archive(version)
    data = (Path(directory) / name).read_bytes()
    try:
        found = channels.read_oci_archive(data)
        layers = {}
        for item in json.loads(found["index"])["manifests"]:
            architecture = item["platform"]["architecture"]
            (layer,) = json.loads(found["manifests"][item["digest"]])["layers"]
            compressed = found["blobs"][layer["digest"]]
            tar = channels.layer(
                *channels.cli_files(directory, version, architecture), source["epoch"]
            )
            if gzip.decompress(compressed) != tar:
                raise ValueError(f"the {architecture} layer holds other files")
            layers[architecture] = (tar, compressed)
        expected = channels.oci_archive(
            version, channels.image(version, source, layers), source["epoch"]
        )
    except (KeyError, IndexError, TypeError, ValueError, OSError, tarfile.TarError) as error:
        raise ValueError(f"{name} is not the image of the release's musl CLIs: {error}") from None
    if expected != data:
        raise ValueError(f"{name} is not the image of the release's musl CLIs")
    listed = channels.container_list(version)
    image = read_document(Path(directory) / listed)["metadata"]["component"]
    if image["hashes"] != [
        {"alg": "SHA-256", "content": hashlib.sha256(found["index"]).hexdigest()}
    ]:
        raise ValueError(f"{listed} is not the dependency list of {name}")


def check_artifact_families(names, targets, version):
    expected = {
        *[f"{package}-{version}.tgz" for package, _ in NPM_MODULES],
        f"stogas-v{version}-wasm32-debug.tar.gz",
        *[f"{crate}-{version}.crate" for crate in CRATES],
        f"stogas-go-v{version}.tar.gz",
        f"stogas-swift-v{version}.tar.gz",
        f"stogas-xcframework-v{version}.zip",
        f"stogas-source-v{version}.tar.gz",
        f"stogas-{version}.jar",
        f"stogas-{version}.pom",
        f"Stogas.{version}.nupkg",
        f"stogas-android-{version}.aar",
        f"stogas-android-{version}.pom",
        f"stogas-android-{version}.module",
        *[
            f"{name}-{version}-{classifier}.jar"
            for name in ("stogas", "stogas-android")
            for classifier in ("sources", "javadoc")
        ],
    }
    if channels.IMAGE_TARGETS <= targets.keys():
        expected |= {channels.container_archive(version), channels.container_list(version)}
    for platform, target in targets.items():
        extension = "zip" if target["os"] == "windows" else "tar.gz"
        expected |= {
            f"stogas-v{version}-{platform}.{extension}",
            f"stogas-v{version}-{platform}-debug.{extension}",
        }
        if "cli" in target["packages"]:
            expected.add(f"stogas-cli-v{version}-{platform}.{extension}")
        if "ruby" in target:
            expected.add(f"stogas-{version.replace('-', '.')}-{target['ruby']}.gem")
    if missing := expected - names:
        raise ValueError(f"Release is missing {', '.join(sorted(missing))}")
    wheels = {wheel(names, target) for target in targets.values() if "python" in target["packages"]}
    if unexpected := names - expected - wheels:
        raise ValueError(f"Release contains unexpected {', '.join(sorted(unexpected))}")
    if {name.split("-")[1] for name in wheels} - {python_version(version)}:
        raise ValueError(f"Release wheels must have version {python_version(version)}")


def python_version(version):
    """The normalized PEP 440 version that a wheel carries, such as 0.1.0a1 for 0.1.0-alpha.1."""
    release, _, pre = version.partition("-")
    if not pre:
        return release
    # The pre-release forms that scripts/package-versions.py allows; PEP 440 numbers a bare one 0.
    if not (match := re.fullmatch(r"(alpha|beta|rc)(?:\.([0-9]+))?", pre)):
        raise ValueError(f"No Python version for {version}")
    return f"{release}{ {'alpha': 'a', 'beta': 'b', 'rc': 'rc'}[match[1]] }{int(match[2] or 0)}"


def combine_reports(paths, destination, manifest_sha256, targets, version):
    checks = []
    for path in paths:
        report = read_document(path)
        if report.get("manifest_sha256") != manifest_sha256 or report.get("environment") != "prod":
            raise ValueError("Cannot combine qualifications from different artifacts")
        checks.extend(report["checks"])
    report = {
        "schema": "stogas.sdk-qualification.v1",
        "environment": "prod",
        "manifest_sha256": manifest_sha256,
        "checks": sorted(
            checks, key=lambda check: (check["platform"], check["package"], check["case"])
        ),
    }
    preview = check_qualification(report, manifest_sha256, targets, version)
    write_json(destination, report)
    return preview
