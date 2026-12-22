"""Package language adapters around the exact native build artifacts."""

import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import channels
from artifacts import (
    BUILD_PLATFORM,
    LICENSES,
    MANIFEST,
    MAVEN_ARGS,
    digest,
    regular_files,
    source_digest,
    unpack,
    write_json,
)

MAVEN = "maven:3.10.2-eclipse-temurin-17@sha256:57ea536092d3bfaa7c1889c544e2428f39b7b115cddecfe4fe2b401bded0fd58"
DOTNET = "mcr.microsoft.com/dotnet/sdk:10.0@sha256:90e7fd8e883c907d946b623372587fbca8c4f89e10823881f38409610c907fde"
RUBY = "ruby:3.4.9-bookworm@sha256:83c7e4fb558ab6c73fbc89bbdd577dbe882fd8c9b9fdf562ccd009785153d8e1"
PACKER = (
    "rust:1.100.1-trixie@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2"
)


def container(image, source, arguments, epoch, environment=()):
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--init",
            "--platform",
            BUILD_PLATFORM,
            "--memory",
            "4g",
            "--cpus",
            "4",
            "--user",
            f"{os.getuid()}:{os.getgid()}",
            # Unlike --mount, --volume can relabel the files for SELinux hosts such as Fedora.
            "--volume",
            f"{source}:/build:z",
            "--workdir",
            "/build",
            "--env",
            f"SOURCE_DATE_EPOCH={epoch}",
            "--env",
            "TZ=UTC",
            "--env",
            "HOME=/build",
            "--env",
            "MAVEN_OPTS=-Duser.home=/build",
            "--env",
            "MAVEN_CONFIG=/build/.m2",
            "--env",
            f"MAVEN_ARGS={MAVEN_ARGS}",
            "--env",
            "DOTNET_CLI_HOME=/build/.dotnet",
            "--env",
            "GEM_HOME=/build/.gem",
            *[part for entry in environment for part in ("--env", entry)],
            image,
            *arguments,
        ],
        check=True,
    )


def package(build_directory):
    destination = build_directory / "packages"
    if destination.exists():
        raise ValueError("Package output already exists")
    with tempfile.TemporaryDirectory(prefix=".packages-", dir=build_directory) as temporary:
        output = Path(temporary) / "packages"
        output.mkdir()
        assemble(build_directory, output)
        output.rename(destination)


def assemble(build_directory, output):
    metadata = json.loads((build_directory / "build.json").read_text())
    source = build_directory / "source"
    if metadata["source"]["sha256"] != source_digest(source):
        raise ValueError("Build source has changed")
    version = json.loads((source / "package.json").read_text())["version"]
    targets = json.loads((source / "release/targets.json").read_text())["targets"]
    platforms = metadata["platforms"]
    epoch = metadata["source"]["epoch"]
    with tempfile.TemporaryDirectory(prefix="stogas-bindings-") as temporary:
        work = Path(temporary)
        shutil.copytree(source / "bindings", work / "bindings")
        shutil.copytree(source / "include", work / "include")
        for name in LICENSES:
            shutil.copyfile(source / name, work / name)
        shutil.copyfile(source / "package.json", work / "package.json")
        shutil.copytree(source / "release", work / "release")
        shutil.copytree(source, work / "source")
        shutil.copytree(source / "go", work / "go")
        for name in LICENSES:
            shutil.copyfile(source / name, work / "go" / name)
        spec = importlib.util.spec_from_file_location(
            "stage_native", source / "scripts/stage-native-bindings.py"
        )
        stage = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(stage)
        for platform in [*platforms, *metadata["bundles"]]:
            shard = build_directory / platform
            description = json.loads((shard / f"{platform}.json").read_text())
            if description["environment"] != "prod" or description["platform"] != platform:
                raise ValueError("Native build identity mismatch")
            apple = platform == "apple" or targets.get(platform, {}).get("os") in {"macos", "ios"}
            for artifact in description["artifacts"]:
                path = shard / artifact["name"]
                if (
                    path.name != artifact["name"]
                    or not path.is_file()
                    or path.is_symlink()
                    or path.stat().st_size != artifact["size"]
                    or digest(path) != artifact["sha256"]
                ):
                    raise ValueError("Native artifact differs from its recorded bytes")
                if apple:
                    # Apple compilation needs Xcode, but final archive bytes use
                    # the same pinned Python/zlib as every other release host.
                    with tempfile.TemporaryDirectory(
                        prefix="apple-archive-", dir=work
                    ) as temporary:
                        tree = Path(temporary) / "tree"
                        unpack(path, tree)
                        pack_archive(work, tree, claim(output, path.name), epoch)
                else:
                    shutil.copyfile(path, claim(output, path.name))
            if platform == "portable":
                continue
            if platform == "apple":
                unpack(shard / f"stogas-xcframework-v{version}.zip", work / "apple")
                shutil.copytree(
                    work / "apple/CStogas.xcframework", work / "bindings/swift/CStogas.xcframework"
                )
                continue
            target = targets[platform]
            name = f"stogas-v{version}-{platform}"
            suffix = "zip" if target["os"] == "windows" else "tar.gz"
            unpack(shard / f"{name}.{suffix}", work / platform)
            native = work / platform / name
            # Each Ruby gem holds only its own platform's library.
            ruby = work / "bindings/ruby/lib/stogas/native"
            if ruby.exists():
                shutil.rmtree(ruby)
            stage.stage(platform, native, work / "bindings", version, apple_swift=False)
            if "go" in target["packages"]:
                archive = native / "libstogas_ffi.a"
                destination = work / "go/native" / platform
                destination.mkdir(parents=True)
                shutil.copyfile(archive, destination / archive.name)
            if "ruby" in target:
                for name in LICENSES:
                    shutil.copyfile(source / name, work / "bindings/ruby" / name)
                gem = f"stogas-{version.replace('-', '.')}-{target['ruby']}.gem"
                container(
                    RUBY,
                    work,
                    [
                        "gem",
                        "-C",
                        "bindings/ruby",
                        "build",
                        "stogas.gemspec",
                        "--output",
                        f"/build/{gem}",
                    ],
                    epoch,
                    [f"STOGAS_RUBY_PLATFORM={target['ruby']}"],
                )
                shutil.copyfile(work / gem, claim(output, gem))
        if channels.IMAGE_TARGETS | {"portable"} <= set(platforms):
            # The container image holds the static musl CLIs, and its dependency list names the
            # crates' archives. The pinned packer image writes both, like every other archive.
            (work / "image").mkdir()
            for name in (
                *(
                    f"stogas-cli-v{version}-{platform}.tar.gz"
                    for platform in channels.IMAGE_TARGETS
                ),
                *(path.name for path in output.glob("*.crate")),
            ):
                shutil.copyfile(output / name, work / "image" / name)
            container(
                PACKER,
                work,
                [
                    "python3",
                    "release/channels.py",
                    "image",
                    "source",
                    "--version",
                    version,
                    "--commit",
                    metadata["source"]["commit"],
                    "--epoch",
                    str(epoch),
                ],
                epoch,
                # The workflow's number of retries, when it sets one.
                ["CARGO_NET_RETRY"],
            )
            for name in (channels.container_archive(version), channels.container_list(version)):
                shutil.copyfile(work / "image" / name, claim(output, name))
        packages = {
            kind
            for platform in platforms
            if platform != "portable"
            for kind in targets[platform]["packages"]
        }
        if "java" in packages:
            container(
                MAVEN,
                work,
                [
                    "mvn",
                    "-B",
                    "-ntp",
                    "-f",
                    "bindings/java/pom.xml",
                    f"-Dproject.build.outputTimestamp={epoch}",
                    "-DskipTests",
                    "package",
                ],
                epoch,
            )
            jar = work / "bindings/java/target" / f"stogas-{version}.jar"
            shutil.copyfile(jar, claim(output, jar.name))
            for classifier in ("sources", "javadoc"):
                jar = work / "bindings/java/target" / f"stogas-{version}-{classifier}.jar"
                shutil.copyfile(jar, claim(output, jar.name))
            shutil.copyfile(
                source / "bindings/java/pom.xml", claim(output, f"stogas-{version}.pom")
            )
        if "android" in packages:
            identity = work / ".android-image"
            subprocess.run(
                [
                    "docker",
                    "build",
                    "--platform",
                    BUILD_PLATFORM,
                    "--iidfile",
                    str(identity),
                    "--file",
                    str(source / "release/android.Dockerfile"),
                    str(source / "release"),
                ],
                check=True,
            )
            container(
                identity.read_text().strip(),
                work,
                [
                    "gradle",
                    "--no-daemon",
                    "--project-dir",
                    "bindings/android",
                    "publishReleasePublicationToSdkRepository",
                ],
                epoch,
            )
            repository = (
                work / "bindings/android/build/repository/ai/stogas/stogas-android" / version
            )
            # Gradle normalizes its archives and publishes their exact digests in
            # module metadata. Preserve that complete publication unchanged.
            for suffix in (".aar", ".pom", ".module", "-sources.jar", "-javadoc.jar"):
                artifact = repository / f"stogas-android-{version}{suffix}"
                shutil.copyfile(artifact, claim(output, artifact.name))
        if "dotnet" in packages:
            container(
                DOTNET,
                work,
                [
                    "dotnet",
                    "pack",
                    "bindings/dotnet/Stogas",
                    "--output",
                    "/build/nuget",
                    "-p:ContinuousIntegrationBuild=true",
                    "-p:Deterministic=true",
                    f"-p:RepositoryCommit={metadata['source']['commit']}",
                    "-p:PathMap=/build=/stogas",
                ],
                epoch,
            )
            for archive in (work / "nuget").glob("*.nupkg"):
                tree = work / "nuget-unpacked"
                unpack(archive, tree)
                pack_archive(work, tree, claim(output, archive.name), epoch)
        if "swift" in packages:
            swift = work / "bindings/swift"
            if (
                any(
                    targets[name]["os"] in {"macos", "ios"}
                    for name in platforms
                    if name != "portable"
                )
                and not (swift / "CStogas.xcframework").is_dir()
            ):
                raise ValueError("Apple Swift packaging requires build --platform apple")
            for name in LICENSES:
                shutil.copyfile(source / name, swift / name)
            pack_archive(
                work, swift, claim(output, f"stogas-swift-v{version}.tar.gz"), epoch, "Stogas"
            )
        if "go" in packages:
            # The Go proxy accepts at most 500 MiB both compressed and expanded.
            # Keep the complete self-contained module below that public limit.
            if sum(path.stat().st_size for path in regular_files(work / "go")) > 500 * 1024**2:
                raise ValueError("The Go module exceeds the Go proxy's expanded archive limit")
            pack_archive(
                work, work / "go", claim(output, f"stogas-go-v{version}.tar.gz"), epoch, "go"
            )
        pack_archive(
            work,
            work / "source",
            claim(output, f"stogas-source-v{version}.tar.gz"),
            epoch,
            f"stogas-v{version}",
        )
        write_json(
            claim(output, MANIFEST),
            {
                "schema": "stogas.sdk-release.v1",
                "environment": "prod",
                "version": version,
                "source": metadata["source"],
                "targets": platforms,
                "artifacts": [
                    {"name": path.name, "sha256": digest(path), "size": path.stat().st_size}
                    for path in sorted(output.iterdir())
                ],
            },
        )
    print(f"Packaged {len(platforms)} native targets; qualification is required before approval")


def claim(output, name):
    """Where an artifact goes. Every artifact has its own name, so none replaces another."""
    destination = output / name
    if destination.exists():
        raise ValueError(f"Two release artifacts are named {name}")
    return destination


def pack_archive(work, source, destination, epoch, prefix=""):
    """Use one pinned Python/zlib pair on every build host."""
    relative = source.relative_to(work).as_posix()
    temporary = work / destination.name
    container(
        PACKER,
        work,
        [
            "python3",
            "release/artifacts.py",
            "tar.gz" if destination.name.endswith(".tar.gz") else "zip",
            relative,
            destination.name,
            "--epoch",
            str(epoch),
            "--prefix",
            prefix,
        ],
        epoch,
    )
    shutil.copyfile(temporary, destination)
