#!/usr/bin/env python3
"""Build, package, qualify and compare SDK artifacts from a fixed source snapshot."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
if sys.version_info < (3, 11):
    raise SystemExit("Release tooling requires Python 3.11 or later")

import channels
from artifacts import (
    BUILD_PLATFORM,
    digest,
    inventory,
    release_source,
    source_digest,
    tar_gz,
    unpack,
    verify_inventory,
    wheel,
    write_json,
)
from gate import METADATA, check_release, combine_reports, read_document
from package_bindings import package

ROOT = Path(__file__).resolve().parents[1]
TARGETS = json.loads((ROOT / "release/targets.json").read_text())["targets"]
BUILD_TARGETS = {**TARGETS, "portable": {"os": "portable"}}


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args])


def require_executable_bits(directory):
    # Packages record which files are executable, and a rebuild otherwise fails only at the end.
    with tempfile.NamedTemporaryFile(dir=directory) as probe:
        bits = []
        for mode in (0o644, 0o755):
            os.chmod(probe.name, mode)
            bits.append(os.stat(probe.name).st_mode & 0o111)
    if bits != [0, 0o111]:
        raise ValueError(
            f"{directory} doesn't keep files' executable bits. Use a directory on a Linux or macOS file system, such as your home directory in WSL on Windows."
        )


def capture(destination, allow_dirty):
    dirty = bool(git("status", "--porcelain", "--untracked-files=all").strip())
    if dirty and not allow_dirty:
        raise ValueError(
            "Release source has uncommitted changes; use --allow-dirty for local qualification only"
        )
    commit = git("rev-parse", "HEAD").decode().strip()
    epoch = int(git("show", "-s", "--format=%ct", commit))
    if not dirty:
        # A clean release comes from Git's immutable objects, avoiding a mixed
        # snapshot when another editor changes and restores a working-tree file.
        with tempfile.TemporaryDirectory(prefix="stogas-source-") as temporary:
            archive = Path(temporary) / "source.tar.gz"
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(ROOT),
                    "archive",
                    "--format=tar.gz",
                    "--output",
                    str(archive),
                    commit,
                ],
                check=True,
            )
            unpack(archive, destination)
    else:
        destination.mkdir()
        for name in sorted(
            set(git("ls-files", "--cached", "--others", "--exclude-standard", "-z").split(b"\0"))
            - {b""}
        ):
            relative = os.fsdecode(name)
            source = ROOT / relative
            if source.is_symlink():
                raise ValueError(f"Release source contains a symlink: {relative}")
            if not source.exists():
                continue  # A deliberate deletion in an explicitly dirty snapshot.
            if not source.is_file():
                raise ValueError(f"Release source is not a regular file: {relative}")
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            target.chmod(0o755 if source.stat().st_mode & 0o111 else 0o644)
    return {"commit": commit, "dirty": dirty, "epoch": epoch, "sha256": source_digest(destination)}


def build(platforms, output, allow_dirty, archive=None):
    if output.exists() or (archive and (archive.exists() or archive.is_relative_to(output))):
        raise ValueError("Build output and archive must be new and separate")
    if output.is_relative_to(ROOT):
        raise ValueError("Build output must be outside the source checkout")
    output.mkdir(parents=True)
    require_executable_bits(output)
    snapshot = output / "source"
    source = capture(snapshot, allow_dirty)
    build_targets = {
        **json.loads((snapshot / "release/targets.json").read_text())["targets"],
        "portable": {"os": "portable"},
    }
    apple = {name for name, target in build_targets.items() if target["os"] in {"macos", "ios"}}
    platforms = [
        name
        for platform in platforms
        for name in (sorted(apple) if platform == "apple" else [platform])
    ]
    if len(set(platforms)) != len(platforms):
        raise ValueError("A platform was requested more than once")
    bundles = ["apple"] if apple <= set(platforms) else []
    write_json(
        output / "build.json",
        {
            "schema": "stogas.sdk-build-set.v1",
            "environment": "prod",
            "source": source,
            "platforms": sorted(platforms),
            "bundles": bundles,
            "compiler_recipe_sha256": digest(snapshot / "release/Dockerfile"),
        },
    )
    try:
        images = {}
        for operating_system in sorted({build_targets[platform]["os"] for platform in platforms}):
            if operating_system in {"macos", "ios"}:
                continue
            # BuildKit writes the immutable ID directly, avoiding a mutable tag
            # race with another local build.
            identity = output / f".{operating_system}-image"
            subprocess.run(
                [
                    "docker",
                    "build",
                    "--platform",
                    BUILD_PLATFORM,
                    "--target",
                    operating_system,
                    "--iidfile",
                    str(identity),
                    "--file",
                    str(snapshot / "release/Dockerfile"),
                    str(snapshot / "release"),
                ],
                check=True,
            )
            images[operating_system] = identity.read_text().strip()
            identity.unlink()
        for platform in platforms:
            destination = output / platform
            destination.mkdir()
            if build_targets[platform]["os"] in {"macos", "ios"}:
                subprocess.run(
                    [
                        "python3",
                        "-B",
                        str(snapshot / "release/build_native.py"),
                        "--platform",
                        platform,
                        "--out",
                        str(destination),
                        "--epoch",
                        str(source["epoch"]),
                    ],
                    check=True,
                )
                continue
            subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--init",
                    "--platform",
                    BUILD_PLATFORM,
                    "--memory",
                    "8g",
                    "--cpus",
                    "4",
                    # Unlike --mount, --volume can relabel the files for SELinux hosts such as Fedora.
                    "--volume",
                    f"{snapshot}:/build/source:ro,z",
                    "--volume",
                    f"{destination}:/out:z",
                    images[build_targets[platform]["os"]],
                    *([] if platform == "portable" else ["--platform", platform]),
                    "--out",
                    "/out",
                    "--epoch",
                    str(source["epoch"]),
                ],
                check=True,
            )
        if "apple" in bundles:
            subprocess.run(
                [sys.executable, "-B", str(snapshot / "release/build_apple.py"), str(output)],
                check=True,
            )
    finally:
        if source_digest(snapshot) != source["sha256"]:
            raise ValueError("Source snapshot changed during the build")
    if archive:
        # File transfers between machines drop modes; the archive keeps them.
        tar_gz(archive, output, source["epoch"])


def collect(builds, output, complete):
    if output.exists():
        raise ValueError("Collected output must be a new directory")
    output.parent.mkdir(parents=True, exist_ok=True)
    require_executable_bits(output.parent)
    with tempfile.TemporaryDirectory(prefix="stogas-builds-", dir=output.parent) as temporary:
        directories = []
        for index, build in enumerate(builds):
            if build.is_file():
                unpack(build, Path(temporary) / str(index))
                build = Path(temporary) / str(index)
            directories.append(build)
        combine(directories, output, complete)


def combine(builds, output, complete):
    metadata = [json.loads((directory / "build.json").read_text()) for directory in builds]
    first = metadata[0]
    platforms = [platform for item in metadata for platform in item["platforms"]]
    bundles = [bundle for item in metadata for bundle in item["bundles"]]
    if len(set(platforms)) != len(platforms):
        raise ValueError("A platform was built more than once")
    if len(set(bundles)) != len(bundles):
        raise ValueError("A bundle was built more than once")
    for directory, item in zip(builds, metadata):
        if (
            item["schema"] != "stogas.sdk-build-set.v1"
            or item["environment"] != "prod"
            or item["source"] != first["source"]
            or item["compiler_recipe_sha256"] != first["compiler_recipe_sha256"]
            or source_digest(directory / "source") != first["source"]["sha256"]
        ):
            raise ValueError("Cannot combine builds from different source or compiler recipes")
    declared = json.loads((builds[0] / "source/release/targets.json").read_text())["targets"]
    if complete and set(platforms) != {*declared, "portable"}:
        raise ValueError(
            "Complete collection requires every declared platform and portable package"
        )
    if complete and bundles != ["apple"]:
        raise ValueError("Complete collection requires the Xcode-built Apple bundle")
    output.mkdir(parents=True)
    shutil.copytree(builds[0] / "source", output / "source")
    for directory, item in zip(builds, metadata):
        for platform in [*item["platforms"], *item["bundles"]]:
            shutil.copytree(directory / platform, output / platform)
    write_json(
        output / "build.json", {**first, "platforms": sorted(platforms), "bundles": sorted(bundles)}
    )


def apple_files(names, version):
    """The Apple compiler outputs of a release, by build shard. Xcode runs only on Apple
    hardware, so a rebuild elsewhere takes these files from the release."""
    shards = {"apple": [f"stogas-xcframework-v{version}.zip"]}
    for platform, target in TARGETS.items():
        if target["os"] not in {"macos", "ios"}:
            continue
        shards[platform] = [
            f"stogas-v{version}-{platform}.tar.gz",
            f"stogas-v{version}-{platform}-debug.tar.gz",
        ]
        if "cli" in target["packages"]:
            shards[platform].append(f"stogas-cli-v{version}-{platform}.tar.gz")
        if "python" in target["packages"]:
            shards[platform].append(wheel(names, target))
    return shards


def apple(release, output):
    """Copy a release's Apple compiler outputs into a new directory, for a rebuild elsewhere."""
    if output.exists():
        raise ValueError("Apple output must be a new directory")
    version = json.loads((ROOT / "package.json").read_text())["version"]
    files = [
        file
        for files in apple_files([path.name for path in release.iterdir()], version).values()
        for file in files
    ]
    output.mkdir(parents=True)
    for file in files:
        shutil.copyfile(release / file, output / file)


def rebuild(inputs, output, builds):
    """Build every platform except Apple again from HEAD and package every release file.

    Xcode runs only on Apple hardware, so the Apple compiler outputs come from the inputs: a
    release, or the files that `apple` copied from one. Packaging repacks each Apple archive with
    the pinned packer, which reproduces the released bytes. The other platforms can come from
    builds on other machines instead, since one disk may not hold every compiler image."""
    if output.exists():
        raise ValueError("Rebuild output must be a new directory")
    version = json.loads((ROOT / "package.json").read_text())["version"]
    shards = apple_files([path.name for path in inputs.iterdir()], version)
    platforms = sorted(set(shards) - {"apple"})
    native = output / "native"
    if builds:
        collect(builds, native, complete=False)
    else:
        build(sorted(set(BUILD_TARGETS) - set(platforms)), native, False)
    metadata = json.loads((native / "build.json").read_text())
    imported = output / "apple"
    imported.mkdir()
    shutil.copytree(native / "source", imported / "source")
    for name, files in shards.items():
        (imported / name).mkdir()
        for file in files:
            shutil.copyfile(inputs / file, imported / name / file)
        write_json(
            imported / name / f"{name}.json",
            {
                "schema": "stogas.sdk-build.v1",
                "platform": name,
                "environment": "prod",
                "artifacts": inventory(imported / name, files),
            },
        )
    write_json(imported / "build.json", {**metadata, "platforms": platforms, "bundles": ["apple"]})
    collect([native, imported], output / "release", complete=True)
    subprocess.run(
        [
            sys.executable,
            "-B",
            str(output / "release/source/release/release.py"),
            "package",
            str(output / "release"),
        ],
        check=True,
    )


def compare(first, second):
    if first == second:
        raise ValueError("Compare two different package directories")
    manifests = [
        read_document(directory / "release-manifest.json") for directory in (first, second)
    ]
    if manifests[0] != manifests[1]:
        a, b = (
            {artifact["name"]: artifact for artifact in manifest["artifacts"]}
            for manifest in manifests
        )
        changed = sorted(name for name in a.keys() | b.keys() if a.get(name) != b.get(name))
        raise ValueError(
            "Independent package builds differ: "
            + (", ".join(changed) or "source identity or targets")
        )
    for directory, manifest in zip((first, second), manifests):
        verify_inventory(
            directory, manifest, METADATA & {path.name for path in directory.iterdir()}
        )
    for artifact in manifests[0]["artifacts"]:
        if (first / artifact["name"]).samefile(second / artifact["name"]):
            raise ValueError("Compared artifacts must not share the same underlying file")


if __name__ == "__main__":
    # Packages record file permissions, so every host creates files alike.
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build_parser = commands.add_parser(
        "build", help="Build production artifacts; staging packages do not exist"
    )
    build_parser.add_argument(
        "--platform",
        action="append",
        choices=[*BUILD_TARGETS, "apple"],
        required=True,
        help="apple builds all Apple slices and their XCFramework together",
    )
    build_parser.add_argument("--out", type=Path, required=True)
    build_parser.add_argument("--allow-dirty", action="store_true")
    build_parser.add_argument(
        "--archive",
        type=Path,
        help="Also write the build as one archive that keeps file modes, for collection on another machine",
    )
    compare_parser = commands.add_parser(
        "compare",
        help="Require two complete package directories to hold identical release artifacts",
    )
    compare_parser.add_argument("first", type=Path)
    compare_parser.add_argument("second", type=Path)
    collect_parser = commands.add_parser(
        "collect", help="Combine platform builds or build archives from the same captured source"
    )
    collect_parser.add_argument("builds", type=Path, nargs="+")
    collect_parser.add_argument("--out", type=Path, required=True)
    collect_parser.add_argument("--complete", action="store_true")
    apple_parser = commands.add_parser(
        "apple",
        help="Copy a release's Apple compiler outputs, which only Apple hardware builds, for a rebuild elsewhere",
    )
    apple_parser.add_argument("release", type=Path)
    apple_parser.add_argument("--out", type=Path, required=True)
    rebuild_parser = commands.add_parser(
        "rebuild",
        help="Build every platform except Apple again from HEAD and package every release file",
    )
    rebuild_parser.add_argument(
        "inputs", type=Path, help="A release, or the files that apple copied from one"
    )
    rebuild_parser.add_argument("--out", type=Path, required=True)
    rebuild_parser.add_argument(
        "--builds",
        type=Path,
        nargs="+",
        default=[],
        help="Builds, or the archives that build --archive wrote, of every platform except Apple, instead of building here",
    )
    package_parser = commands.add_parser(
        "package", help="Assemble language packages from a captured build"
    )
    package_parser.add_argument("build", type=Path)
    qualify_parser = commands.add_parser(
        "qualify", help="Run the release's own offline and live tests on its installed packages"
    )
    qualify_parser.add_argument("packages", type=Path)
    qualify_parser.add_argument("--platform", required=True)
    qualify_parser.add_argument("--out", type=Path, required=True)
    qualify_parser.add_argument(
        "--package",
        action="append",
        default=[],
        help="Qualify a subset; release approval still requires every declared package",
    )
    qualify_parser.add_argument(
        "--device", help="Explicit Android adb serial or iOS destination UDID"
    )
    qualify_parser.add_argument(
        "--device-farm", help="AWS Device Farm project ARN for tests on a real phone"
    )
    qualify_parser.add_argument(
        "--preview",
        action="store_true",
        help="Run only the offline cases, for a pre-release that Stogas does not sign",
    )
    gate_parser = commands.add_parser(
        "gate", help="Require complete packages and their qualification"
    )
    gate_parser.add_argument("directory", type=Path)
    gate_parser.add_argument(
        "--packages-only",
        action="store_true",
        help="Validate a draft's complete artifacts before post-build qualification",
    )
    reports_parser = commands.add_parser(
        "reports", help="Combine complete qualification reports for one artifact set"
    )
    reports_parser.add_argument("paths", type=Path, nargs="+")
    reports_parser.add_argument("--packages", type=Path, required=True)
    sbom_parser = commands.add_parser(
        "sbom", help="Write the dependency list of a release's container image as CycloneDX"
    )
    sbom_parser.add_argument("packages", type=Path, help="The release's files")
    sbom_parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "build":
        build(
            args.platform,
            args.out.resolve(),
            args.allow_dirty,
            args.archive.resolve() if args.archive else None,
        )
    elif args.command == "compare":
        compare(args.first.resolve(), args.second.resolve())
        print("Package directories contain identical release artifacts")
    elif args.command == "collect":
        collect(
            [directory.resolve() for directory in args.builds], args.out.resolve(), args.complete
        )
    elif args.command == "apple":
        apple(args.release.resolve(), args.out.resolve())
    elif args.command == "rebuild":
        rebuild(
            args.inputs.resolve(), args.out.resolve(), [build.resolve() for build in args.builds]
        )
        print(f"Packaged every release file in {args.out.resolve() / 'release/packages'}")
    elif args.command == "gate":
        _, preview = check_release(args.directory.resolve(), reports=not args.packages_only)
        print(
            "Preview release gate passed: every offline case, no live case"
            if preview
            else "Complete production release gate passed"
        )
    elif args.command == "reports":
        packages = args.packages.resolve()
        manifest, _ = check_release(packages, reports=False)
        with release_source(packages, manifest) as source:
            targets = json.loads((source / "release/targets.json").read_text())["targets"]
        if combine_reports(
            args.paths,
            packages / "qualification.json",
            digest(packages / "release-manifest.json"),
            targets,
            manifest["version"],
        ):
            print("Qualified a preview: every offline case passed, and no live case ran")
    elif args.command == "sbom":
        packages = args.packages.resolve()
        version = read_document(packages / "release-manifest.json")["version"]
        built = channels.read_oci_archive(
            (packages / channels.container_archive(version)).read_bytes()
        )
        with args.out.open("xb") as output:
            output.write(channels.dependency_list(built, packages, ROOT))
    elif args.command == "qualify":
        packages = args.packages.resolve()
        with release_source(packages, read_document(packages / "release-manifest.json")) as source:
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(source / "release/qualify.py"),
                    str(packages),
                    "--platform",
                    args.platform,
                    "--out",
                    str(args.out.resolve()),
                    *[part for package in args.package for part in ("--package", package)],
                    *(["--device", args.device] if args.device else []),
                    *(["--device-farm", args.device_farm] if args.device_farm else []),
                    *(["--preview"] if args.preview else []),
                ],
                check=True,
            )
    else:
        recorded = args.build.resolve() / "source/release/release.py"
        if recorded.resolve() != Path(__file__).resolve():
            subprocess.run(
                [sys.executable, "-B", str(recorded), "package", str(args.build.resolve())],
                check=True,
            )
        else:
            package(args.build.resolve())
