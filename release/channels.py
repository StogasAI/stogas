"""What package managers that install a release's own files receive: a Homebrew formula and a
Scoop manifest for the StogasAI/homebrew-tap repository, an Arch User Repository package and a
container image. Each takes the CLI from the release's CLI archives and names them by digest, so they
install exactly the files that the release's build proof covers, and so do install.sh and
install.ps1. The container image and its dependency list are release files themselves, written here
when the release is packaged."""

import argparse
import base64
import gzip
import hashlib
import io
import json
import re
import struct
import subprocess
import tarfile
import time
import tomllib
import uuid
import zlib
from pathlib import Path
from urllib.parse import quote, urlsplit

from artifacts import LICENSES, REPOSITORY, digest, write_json

HOMEPAGE = "https://stogas.ai"
# Homebrew's limit is 80 characters, with no leading article and no final period.
DESCRIPTION = "Verify Stogas gateways, send AI requests to them and manage your account"
IMAGE = "ghcr.io/stogasai/stogas"
VERSION = re.compile(
    r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?\Z"
)
# Every macOS that the release supports is Ventura or later.
MACOS = "ventura"
# A container's user when it names none: distroless's nonroot.
NONROOT = 65532
OCI_INDEX = "application/vnd.oci.image.index.v1+json"
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
OCI_LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
OCI_EMPTY = "application/vnd.oci.empty.v1+json"
SIGSTORE_BUNDLE = "application/vnd.dev.sigstore.bundle.v0.3+json"
# What release.yml signs for the image: how it was built, and its dependency list.
PROVENANCE = "https://slsa.dev/provenance/v1"
CYCLONEDX = "https://cyclonedx.org/bom"
# Who produces the image and writes its dependency list, as CycloneDX names an organization.
PRODUCER = {"name": "Stogas LLC", "url": [HOMEPAGE]}
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
# Code hosts that give each account a path of its own, under which it keeps its repositories.
CODE_HOSTS = frozenset(
    ("bitbucket.org", "codeberg.org", "git.sr.ht", "github.com", "gitlab.com", "hg.sr.ht")
)
# The image's platforms, in the order of its index. Each runs the static musl CLI of its
# architecture.
ARCHITECTURES = (("amd64", None), ("arm64", "v8"))
IMAGE_TARGETS = frozenset(f"linux-musl-{architecture}" for architecture, _ in ARCHITECTURES)


def precedence(version):
    """Semantic Versioning's order: a pre-release comes before its release, numeric identifiers
    before others, and a longer list of equal identifiers last."""
    match = VERSION.fullmatch(version)
    if not match:
        raise ValueError(f"Not a release version: {version}")
    major, minor, patch, pre = match.groups()
    core = (int(major), int(minor), int(patch))
    if pre is None:
        return core, 1, ()
    return (
        core,
        0,
        tuple((0, int(part), "") if part.isdigit() else (1, 0, part) for part in pre.split(".")),
    )


def preview(version):
    return precedence(version)[1] == 0


def offered(releases):
    """The version that package managers offer, from GitHub's releases: the newest full release,
    or before the first one, the newest preview. A rerun for an older release changes nothing."""
    versions = [
        release["tag_name"][1:]
        for release in releases
        if not release["draft"]
        and release["tag_name"].startswith("v")
        and VERSION.fullmatch(release["tag_name"][1:])
    ]
    full = [version for version in versions if not preview(version)]
    return max(full or versions, key=precedence, default=None)


def archive(manifest, platform, extension):
    """The URL of a platform's CLI archive, and what the manifest says of it. Every channel names it
    by SHA-512, which is as strong as our signatures, except Homebrew, which takes only SHA-256."""
    version = manifest["version"]
    name = f"stogas-cli-v{version}-{platform}.{extension}"
    matches = [artifact for artifact in manifest["artifacts"] if artifact["name"] == name]
    if len(matches) != 1:
        raise ValueError(f"The release has no {name}")
    return f"{REPOSITORY}/releases/download/v{version}/{name}", matches[0]


def install_script(text, manifest, extension):
    """`text`, which is install.sh or install.ps1, naming this release and the SHA-512 of its
    archives for the platforms that the script lists."""
    text, versions = re.subn(
        r"""^(VERSION=|\t\$pinned = )(["'])[^"'\n]*\2$""",
        lambda match: f"{match[1]}{match[2]}{manifest['version']}{match[2]}",
        text,
        flags=re.MULTILINE,
    )
    text, archives = re.subn(
        r"""^((?:\t\t')?([a-z0-9-]+)(?:' = '| ))[0-9a-f]{128}('?)$""",
        lambda match: f"{match[1]}{archive(manifest, match[2], extension)[1]['sha512']}{match[3]}",
        text,
        flags=re.MULTILINE,
    )
    if versions != 1 or not archives:
        raise ValueError("The install script names no release that this can replace")
    return text


def formula(manifest):
    """Homebrew unpacks the archive into its single directory, where the CLI is, and reads the
    version from the archive's name. The macOS requirement stays inside `on_macos`: Homebrew on
    Linux refuses a formula that names one anywhere else. It knows no digest but SHA-256, so the
    caller adds that of each archive to the manifest."""

    def files(platform):
        url, file = archive(manifest, platform, "tar.gz")
        return f'      url "{url}"\n      sha256 "{file["sha256"]}"\n'

    return (
        f"# Generated from each {REPOSITORY} release; edits here are overwritten.\n"
        "class Stogas < Formula\n"
        f'  desc "{DESCRIPTION}"\n'
        f'  homepage "{HOMEPAGE}"\n'
        '  license "Apache-2.0"\n'
        "\n"
        "  on_macos do\n"
        f"    depends_on macos: :{MACOS}\n"
        "\n"
        "    on_arm do\n"
        f"{files('darwin-arm64')}"
        "    end\n"
        "    on_intel do\n"
        f"{files('darwin-amd64')}"
        "    end\n"
        "  end\n"
        "\n"
        "  on_linux do\n"
        "    on_arm do\n"
        f"{files('linux-arm64')}"
        "    end\n"
        "    on_intel do\n"
        f"{files('linux-amd64')}"
        "    end\n"
        "  end\n"
        "\n"
        "  def install\n"
        '    bin.install "stogas"\n'
        '    generate_completions_from_executable(bin/"stogas", "completion")\n'
        "  end\n"
        "\n"
        "  test do\n"
        '    assert_match version.to_s, shell_output("#{bin}/stogas --version")\n'
        "  end\n"
        "end\n"
    )


def scoop(manifest):
    version = manifest["version"]

    def files(platform):
        url, file = archive(manifest, platform, "zip")
        return {
            "url": url,
            "hash": f"sha512:{file['sha512']}",
            "extract_dir": f"stogas-cli-v{version}-{platform}",
        }

    return (
        json.dumps(
            {
                "version": version,
                "description": DESCRIPTION,
                "homepage": HOMEPAGE,
                "license": "Apache-2.0",
                "architecture": {"64bit": files("windows-amd64"), "arm64": files("windows-arm64")},
                "bin": "stogas.exe",
            },
            indent=4,
        )
        + "\n"
    )


# Where Arch Linux keeps the completion scripts of each shell.
COMPLETIONS = {
    "bash": "bash-completion/completions/stogas",
    "fish": "fish/vendor_completions.d/stogas.fish",
    "zsh": "zsh/site-functions/_stogas",
}

# The release forms whose pkgver pacman orders as Semantic Versioning does. vercmp ranks a version
# followed by letters below the bare version (0.1.0alpha.1 < 0.1.0), but one followed by "_", "."
# or "~" above it, so the hyphen goes rather than becoming another separator.
AUR_FORM = re.compile(r"(\d+\.\d+\.\d+)(?:-((?:alpha|beta|rc)(?:\.\d+)?))?\Z")


def aur_version(version):
    """pacman's pkgver, which allows no hyphen."""
    precedence(version)
    match = AUR_FORM.match(version)
    if not match:
        raise ValueError(f"pacman orders no pkgver for {version} as Semantic Versioning does")
    return match[1] + (match[2] or "")


def pkgbuild(manifest, pkgrel=1):
    """An AUR package of the glibc CLI, kept byte for byte as released, because makepkg neither
    strips it nor splits its debug information."""
    sources = {
        arch: archive(manifest, platform, "tar.gz")
        for arch, platform in (("x86_64", "linux-amd64"), ("aarch64", "linux-arm64"))
    }
    return (
        "# Maintainer: Stogas <devops@stogas.ai>\n"
        f"# Generated from each {REPOSITORY} release; edits here are overwritten.\n"
        "pkgname=stogas-bin\n"
        f"pkgver={aur_version(manifest['version'])}\n"
        f"pkgrel={pkgrel}\n"
        f"pkgdesc='{DESCRIPTION}'\n"
        "arch=('x86_64' 'aarch64')\n"
        f"url='{HOMEPAGE}'\n"
        "license=('Apache-2.0')\n"
        "depends=('gcc-libs' 'glibc')\n"
        "provides=('stogas')\n"
        "conflicts=('stogas')\n"
        "options=('!strip' '!debug')\n"
        + "".join(
            f"source_{arch}=('{url}')\nsha512sums_{arch}=('{file['sha512']}')\n"
            for arch, (url, file) in sources.items()
        )
        + "\n"
        "package() {\n"
        '\tinstall -Dm755 stogas-cli-v*/stogas "$pkgdir/usr/bin/stogas"\n'
        + "".join(
            f'\tinstall -Dm644 <(stogas-cli-v*/stogas completion {shell}) "$pkgdir/usr/share/{path}"\n'
            for shell, path in COMPLETIONS.items()
        )
        + "".join(
            f'\tinstall -Dm644 stogas-cli-v*/{name} "$pkgdir/usr/share/licenses/$pkgname/{name}"\n'
            for name in LICENSES
        )
        + "}\n"
    )


def srcinfo(manifest, pkgrel=1):
    """The metadata that the AUR reads, as `makepkg --printsrcinfo` writes it for pkgbuild()."""
    lines = [
        "pkgbase = stogas-bin",
        f"\tpkgdesc = {DESCRIPTION}",
        f"\tpkgver = {aur_version(manifest['version'])}",
        f"\tpkgrel = {pkgrel}",
        f"\turl = {HOMEPAGE}",
        "\tarch = x86_64",
        "\tarch = aarch64",
        "\tlicense = Apache-2.0",
        "\tdepends = gcc-libs",
        "\tdepends = glibc",
        "\tprovides = stogas",
        "\tconflicts = stogas",
        "\toptions = !strip",
        "\toptions = !debug",
    ]
    for arch, platform in (("x86_64", "linux-amd64"), ("aarch64", "linux-arm64")):
        url, file = archive(manifest, platform, "tar.gz")
        lines += [f"\tsource_{arch} = {url}", f"\tsha512sums_{arch} = {file['sha512']}"]
    return "\n".join([*lines, "", "pkgname = stogas-bin", ""])


def pkgrel(current, manifest):
    """The pkgrel for this release: 1 for a new version, the same while nothing changes, and one
    more when the package changes without a new version."""
    fields = (
        dict(line.strip().split(" = ", 1) for line in current.splitlines() if " = " in line)
        if current
        else {}
    )
    if fields.get("pkgver") != aur_version(manifest["version"]):
        return 1
    release = int(fields["pkgrel"])
    return release if srcinfo(manifest, release) == current else release + 1


def container_archive(version):
    return f"stogas-container-v{version}.tar"


def container_list(version):
    """The file of the image's dependency list, whose ending CycloneDX recommends."""
    return f"stogas-container-v{version}.cdx.json"


def cli_files(packages, version, architecture):
    """The static musl CLI and its license from the release's CLI archive for `architecture`."""
    name = f"stogas-cli-v{version}-linux-musl-{architecture}"
    with tarfile.open(Path(packages) / f"{name}.tar.gz") as archive:

        def read(member):
            entry = archive.getmember(f"{name}/{member}")
            if not entry.isfile():
                raise ValueError(f"{name}/{member} is not a file")
            return archive.extractfile(entry).read()

        return read("stogas"), {name: read(name) for name in LICENSES}


def layer(cli, licenses, epoch):
    """The image's one layer, uncompressed and written the same way every time: the CLI in
    /usr/local/bin, its license, and a /tmp that every user can write."""
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w", format=tarfile.PAX_FORMAT) as tar:

        def add(name, mode, content=None):
            entry = tarfile.TarInfo(name)
            entry.mtime = epoch
            entry.mode = mode
            entry.uname = entry.gname = ""
            if content is None:
                entry.type = tarfile.DIRTYPE
                tar.addfile(entry)
            else:
                entry.size = len(content)
                tar.addfile(entry, io.BytesIO(content))

        add("tmp/", 0o1777)
        for directory in (
            "usr/",
            "usr/local/",
            "usr/local/bin/",
            "usr/local/share/",
            "usr/local/share/doc/",
            "usr/local/share/doc/stogas/",
        ):
            add(directory, 0o755)
        add("usr/local/bin/stogas", 0o755, cli)
        for name, text in licenses.items():
            add(f"usr/local/share/doc/stogas/{name}", 0o644, text)
    return data.getvalue()


def compress(tar):
    compressed = io.BytesIO()
    with gzip.GzipFile(
        fileobj=compressed, filename="", mode="wb", mtime=0, compresslevel=9
    ) as output:
        output.write(tar)
    return compressed.getvalue()


def _blob(value):
    return f"sha256:{hashlib.sha256(value).hexdigest()}"


def _json(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def image(version, source, layers):
    """An OCI image index for linux/amd64 and linux/arm64, the same every time for the same layers.
    `layers` maps each architecture to its layer and that layer compressed. Returns the index and
    every manifest and blob it names, by digest."""
    created = _created(source["epoch"])
    labels = {
        "org.opencontainers.image.created": created,
        "org.opencontainers.image.description": DESCRIPTION,
        "org.opencontainers.image.documentation": f"{HOMEPAGE}/docs/cli",
        "org.opencontainers.image.licenses": "Apache-2.0",
        "org.opencontainers.image.revision": source["commit"],
        "org.opencontainers.image.source": REPOSITORY,
        "org.opencontainers.image.title": "stogas",
        "org.opencontainers.image.url": HOMEPAGE,
        "org.opencontainers.image.vendor": PRODUCER["name"],
        "org.opencontainers.image.version": version,
    }
    blobs = {}
    platforms = []
    for architecture, variant in ARCHITECTURES:
        tar, compressed = layers[architecture]
        platform = {
            "architecture": architecture,
            "os": "linux",
            **({"variant": variant} if variant else {}),
        }
        config = _json(
            {
                **platform,
                "config": {
                    "Entrypoint": ["/usr/local/bin/stogas"],
                    "Env": ["PATH=/usr/local/bin"],
                    "Labels": labels,
                    "User": f"{NONROOT}:{NONROOT}",
                    "WorkingDir": "/tmp",
                },
                "created": created,
                "history": [{"created": created, "created_by": f"stogas release v{version}"}],
                "rootfs": {"diff_ids": [_blob(tar)], "type": "layers"},
            }
        )
        image_manifest = _json(
            {
                "config": {"digest": _blob(config), "mediaType": OCI_CONFIG, "size": len(config)},
                "layers": [
                    {"digest": _blob(compressed), "mediaType": OCI_LAYER, "size": len(compressed)}
                ],
                "mediaType": OCI_MANIFEST,
                "schemaVersion": 2,
            }
        )
        blobs[_blob(config)] = config
        blobs[_blob(compressed)] = compressed
        platforms.append(
            {
                "digest": _blob(image_manifest),
                "mediaType": OCI_MANIFEST,
                "platform": platform,
                "size": len(image_manifest),
                "manifest": image_manifest,
            }
        )
    index = _json(
        {
            "annotations": labels,
            "manifests": [
                {key: value for key, value in item.items() if key != "manifest"}
                for item in platforms
            ],
            "mediaType": OCI_INDEX,
            "schemaVersion": 2,
        }
    )
    return {
        "index": index,
        "manifests": {item["digest"]: item["manifest"] for item in platforms},
        "blobs": blobs,
    }


def oci_archive(version, built, epoch):
    """The image as an OCI image layout in one tar, which `skopeo copy oci-archive:`, `crane push`,
    `podman load` and `docker load` read. Its index names the image index, which is the digest that
    the registry serves."""
    layout = _json(
        {
            "manifests": [
                {
                    "annotations": {
                        "io.containerd.image.name": f"{IMAGE}:{version}",
                        "org.opencontainers.image.ref.name": version,
                    },
                    "digest": _blob(built["index"]),
                    "mediaType": OCI_INDEX,
                    "size": len(built["index"]),
                }
            ],
            "mediaType": OCI_INDEX,
            "schemaVersion": 2,
        }
    )
    blobs = {_blob(built["index"]): built["index"], **built["manifests"], **built["blobs"]}
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w", format=tarfile.PAX_FORMAT) as tar:

        def add(name, content=None):
            entry = tarfile.TarInfo(name)
            entry.mtime = epoch
            entry.uname = entry.gname = ""
            if content is None:
                entry.type, entry.mode = tarfile.DIRTYPE, 0o755
                tar.addfile(entry)
            else:
                entry.size, entry.mode = len(content), 0o644
                tar.addfile(entry, io.BytesIO(content))

        add("blobs/")
        add("blobs/sha256/")
        for name in sorted(blobs):
            add(f"blobs/sha256/{name.removeprefix('sha256:')}", blobs[name])
        add("index.json", layout)
        add("oci-layout", _json({"imageLayoutVersion": "1.0.0"}))
    return data.getvalue()


def proof_artifact(bundle, index, kind, predicate=None):
    """A Sigstore bundle as the OCI artifact that names the image index as its subject, in the
    form that cosign, `gh attestation verify --bundle-from-oci` and admission controllers read
    from a registry. The same bundle gives the same artifact. `kind` is the predicate type that
    the bundle must sign, and `predicate` what it must say, when the caller knows. Returns its
    blobs, its manifest and the descriptor that lists it."""
    if bundle.get("mediaType") != SIGSTORE_BUNDLE:
        raise ValueError(f"The build proof is not a {SIGSTORE_BUNDLE}")
    statement = json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))
    if not any(
        _blob(index) == f"sha256:{subject['digest'].get('sha256')}"
        for subject in statement["subject"]
    ):
        raise ValueError("The build proof does not name the container image")
    if statement["predicateType"] != kind:
        raise ValueError(f"The build proof signs {statement['predicateType']}, not {kind}")
    if predicate is not None and statement["predicate"] != predicate:
        raise ValueError(f"The signed {kind} differs from the image's own")
    data, empty = _json(bundle), b"{}"
    annotations = {
        "dev.sigstore.bundle.content": "dsse-envelope",
        "dev.sigstore.bundle.predicateType": statement["predicateType"],
    }
    manifest = _json(
        {
            "annotations": annotations,
            "artifactType": SIGSTORE_BUNDLE,
            "config": {"digest": _blob(empty), "mediaType": OCI_EMPTY, "size": len(empty)},
            "layers": [{"digest": _blob(data), "mediaType": SIGSTORE_BUNDLE, "size": len(data)}],
            "mediaType": OCI_MANIFEST,
            "schemaVersion": 2,
            "subject": {"digest": _blob(index), "mediaType": OCI_INDEX, "size": len(index)},
        }
    )
    return {
        "blobs": {_blob(empty): empty, _blob(data): data},
        "manifest": manifest,
        "descriptor": {
            "annotations": annotations,
            "artifactType": SIGSTORE_BUNDLE,
            "digest": _blob(manifest),
            "mediaType": OCI_MANIFEST,
            "size": len(manifest),
        },
    }


def referrers(listed, descriptors):
    """The list of an image's artifacts with `descriptors` in it, which a registry without the
    referrers API keeps under the tag `sha256-<the image's digest>`. `listed` is the list that
    the registry holds, or None."""
    manifests = json.loads(listed)["manifests"] if listed else []
    for descriptor in descriptors:
        if all(manifest["digest"] != descriptor["digest"] for manifest in manifests):
            manifests.append(descriptor)
    return _json({"manifests": manifests, "mediaType": OCI_INDEX, "schemaVersion": 2})


def read_oci_archive(data):
    """The image in an OCI image layout archive: its index, and every manifest and blob that the
    index names, each checked against its digest."""
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        for entry in tar:
            if entry.isfile():
                files[entry.name] = tar.extractfile(entry).read()
            elif not entry.isdir():
                raise ValueError(f"The image archive holds {entry.name}, which is not a file")

    def blob(descriptor, media_type):
        content = files.get(f"blobs/sha256/{descriptor['digest'].removeprefix('sha256:')}")
        if (
            descriptor.get("mediaType") != media_type
            or content is None
            or _blob(content) != descriptor["digest"]
            or len(content) != descriptor["size"]
        ):
            raise ValueError(f"The image archive lacks the {media_type} {descriptor['digest']}")
        return content

    (top,) = json.loads(files["index.json"])["manifests"]
    index = blob(top, OCI_INDEX)
    manifests, blobs = {}, {}
    for item in json.loads(index)["manifests"]:
        manifests[item["digest"]] = blob(item, OCI_MANIFEST)
        image_manifest = json.loads(manifests[item["digest"]])
        for descriptor, media_type in (
            (image_manifest["config"], OCI_CONFIG),
            *((layer_descriptor, OCI_LAYER) for layer_descriptor in image_manifest["layers"]),
        ):
            blobs[descriptor["digest"]] = blob(descriptor, media_type)
    return {"index": index, "manifests": manifests, "blobs": blobs}


def _elf_section(binary, name):
    """A section of a 64-bit little-endian ELF file, which both of the image's CLIs are."""
    if binary[:6] != b"\x7fELF\x02\x01":
        raise ValueError("The image's CLI is not a 64-bit little-endian ELF file")
    (table,) = struct.unpack_from("<Q", binary, 0x28)
    size, count, names = struct.unpack_from("<HHH", binary, 0x3A)

    def header(number):
        return struct.unpack_from("<I20xQQ", binary, table + number * size)

    _, strings, _ = header(names)
    for number in range(count):
        label, offset, length = header(number)
        start = strings + label
        if binary[start : binary.index(b"\0", start)] == name:
            return binary[offset : offset + length]
    raise ValueError(f"The image's CLI has no {name.decode()} section")


def _crate(package):
    """A crate's package URL, which is also its reference in the dependency list. Git and other
    registries would need another form, and the release publishes the workspace's own crates on
    crates.io."""
    if package["source"] not in ("crates.io", "local"):
        raise ValueError(f"{package['name']} comes from {package['source']}, not crates.io")
    return f"pkg:cargo/{package['name']}@{quote(package['version'], safe='')}"


def _author(text):
    """A crate's author, whom Cargo.toml names as `Name <email>`, as a CycloneDX contact."""
    name, email = re.fullmatch(r"(.*?)\s*(?:<([^>]*)>)?", text.strip()).groups()
    return {key: value for key, value in (("email", email), ("name", name)) if value}


def _url(text):
    """The parts of an absolute URL, or None for anything else."""
    try:
        parts = urlsplit(text or "")
    except ValueError:
        return None
    return parts if parts.scheme and parts.hostname else None


def _holder(repository):
    """The producer of a crate whose Cargo.toml names no author, which the 2026 minimum elements
    ask for as the project or organization that maintains it. It is the account that holds the
    repository on a code host, or else the domain that serves the repository."""
    parts = _url(repository)
    if parts is None:
        return None
    if parts.hostname not in CODE_HOSTS:
        return {"name": parts.hostname, "url": [f"https://{parts.hostname}"]}
    account = parts.path.partition("/")[2].partition("/")[0]
    return {"name": account, "url": [f"https://{parts.hostname}/{account}"]} if account else None


def _compiler(cli):
    """The version of the Rust compiler that built a CLI, which rustc writes into the file."""
    found = re.search(rb"rustc version (\d+\.\d+\.\d+) ", _elf_section(cli, b".comment"))
    if not found:
        raise ValueError("The image's CLI does not name its Rust compiler")
    return found[1].decode()


def sbom(built, lock, metadata, archives):
    """The image's dependency list as a CycloneDX document with the 2026 minimum elements that
    CISA and its partners published. It lists each crate that either platform's CLI runs, as the
    CLI's cargo-auditable section names them, which is where scanners read the crates from the
    image itself, and the Rust standard library, which that section leaves out. `metadata`, what
    `cargo metadata` prints for the release's source, gives each crate's license, authors and
    repository, whose holder is the producer of a crate that names no author.
    `lock`, the release's Cargo.lock, gives the hash of each crates.io crate's archive, and
    `archives` that of each of the workspace's own crates by name and version. The same image
    gives the same document."""
    index = json.loads(built["index"])
    labels = index["annotations"]
    version = labels["org.opencontainers.image.version"]
    checksums = {
        (package["name"], package["version"]): package["checksum"]
        for package in tomllib.loads(lock)["package"]
        if package.get("source") == CRATES_IO
    }
    # cargo metadata gives a workspace crate no source.
    sources = {CRATES_IO: "crates.io", None: "local"}
    described = {
        (package["name"], package["version"], sources[package["source"]]): package
        for package in metadata["packages"]
        if package["source"] in sources
    }
    components, uses, roots, standards = {}, {}, set(), set()
    for item in index["manifests"]:
        (descriptor,) = json.loads(built["manifests"][item["digest"]])["layers"]
        with tarfile.open(fileobj=io.BytesIO(built["blobs"][descriptor["digest"]])) as tar:
            cli = tar.extractfile("usr/local/bin/stogas").read()
        packages = json.loads(zlib.decompress(_elf_section(cli, b".dep-v0")))["packages"]
        compiler = _compiler(cli)
        # Syft's name for the standard library, and the name that the NVD files its advisories
        # under.
        standard = f"pkg:generic/rust@{compiler}"
        standards.add(standard)
        components[standard] = {
            "bom-ref": standard,
            "cpe": f"cpe:2.3:a:rust-lang:rust:{compiler}:*:*:*:*:*:*:*",
            # Its Unicode tables are under the Unicode License, the rest under either license.
            "licenses": [
                {
                    "acknowledgement": "declared",
                    "expression": "(MIT OR Apache-2.0) AND Unicode-3.0",
                }
            ],
            "manufacturer": {"name": "Rust project"},
            "name": "rust",
            "purl": standard,
            "type": "library",
            "version": compiler,
        }
        # The section also names the crates that only build scripts and macros use, which are
        # not in the CLI.
        runs = [package.get("kind", "runtime") == "runtime" for package in packages]
        for package in (package for package, runtime in zip(packages, runs) if runtime):
            name, crate_version, source = package["name"], package["version"], package["source"]
            reference = _crate(package)
            about = described.get((name, crate_version, source))
            if about is None:
                raise ValueError(f"cargo metadata does not describe {name} {crate_version}")
            if source == "local":
                checksum = archives.get((name, crate_version))
                producer = {"manufacturer": PRODUCER}
                if checksum is None:
                    raise ValueError(f"The release has no archive of {name} {crate_version}")
            else:
                checksum = checksums.get((name, crate_version))
                authors = [author for author in map(_author, about["authors"]) if author]
                holder = _holder(about.get("repository"))
                producer = (
                    {"authors": authors} if authors else {"manufacturer": holder} if holder else {}
                )
                if checksum is None:
                    raise ValueError(f"Cargo.lock has no hash of {name} {crate_version}")
            components[reference] = {
                "bom-ref": reference,
                **(
                    {"externalReferences": [{"type": "vcs", "url": about["repository"]}]}
                    if _url(about.get("repository"))
                    else {}
                ),
                "hashes": [{"alg": "SHA-256", "content": checksum}],
                **producer,
                # Old crates separate alternatives with a slash.
                **(
                    {
                        "licenses": [
                            {
                                "acknowledgement": "declared",
                                "expression": re.sub(r"\s*/\s*", " OR ", about["license"]),
                            }
                        ]
                    }
                    if about["license"]
                    else {}
                ),
                "name": name,
                "purl": reference,
                "type": "application" if package.get("root") else "library",
                "version": crate_version,
            }
            uses.setdefault(reference, set()).update(
                _crate(packages[number])
                for number in package.get("dependencies", ())
                if runs[number]
            )
            if package.get("root"):
                roots.add(reference)
                uses[reference].add(standard)
    index_digest = _blob(built["index"])
    image_reference = (
        f"pkg:oci/{IMAGE.rsplit('/', 1)[1]}@{quote(index_digest, safe='')}"
        f"?repository_url={quote(IMAGE, safe='')}&tag={quote(version, safe='')}"
    )
    return {
        "bomFormat": "CycloneDX",
        "components": [components[reference] for reference in sorted(components)],
        "compositions": [
            {
                "aggregate": "complete",
                "dependencies": sorted({image_reference, *uses} - roots),
            },
            # The C library and the compiler's runtime are also in each CLI, and neither the CLI
            # nor its source names their versions.
            {"aggregate": "incomplete", "dependencies": sorted(roots)},
            # The standard library holds crates and code of other projects that no file of the
            # release names.
            {"aggregate": "unknown", "dependencies": sorted(standards)},
        ],
        "dependencies": [
            {"dependsOn": sorted(roots), "ref": image_reference},
            *(
                {"dependsOn": sorted(uses[reference]), "ref": reference}
                for reference in sorted(uses)
            ),
        ],
        "metadata": {
            "component": {
                "bom-ref": image_reference,
                "hashes": [{"alg": "SHA-256", "content": index_digest.removeprefix("sha256:")}],
                "licenses": [
                    {
                        "acknowledgement": "declared",
                        "expression": labels["org.opencontainers.image.licenses"],
                    }
                ],
                "manufacturer": PRODUCER,
                "name": IMAGE,
                "purl": image_reference,
                "type": "container",
                "version": version,
            },
            # The list is read from the built CLIs, not from their source.
            "lifecycles": [{"phase": "post-build"}],
            # The list's author. CycloneDX names an organization in `manufacturer`, and tools
            # that check for an author read `authors`.
            "authors": [{"name": PRODUCER["name"]}],
            # Anyone may reuse the list itself.
            "licenses": [{"license": {"id": "CC0-1.0"}}],
            "manufacturer": PRODUCER,
            "supplier": PRODUCER,
            "timestamp": labels["org.opencontainers.image.created"],
            "tools": {
                "components": [
                    {
                        "name": "Stogas SDK release tools",
                        "type": "application",
                        "version": version,
                    }
                ]
            },
        },
        # GitHub signs no CycloneDX file without a serial number. One that names the image stays
        # the same when the list is written again.
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, image_reference)}",
        "specVersion": "1.6",
        "version": 1,
    }


def dependency_list(built, packages, source):
    """`sbom` for the image of the release whose files are in `packages`, which hold the
    archives of the workspace's own crates, and whose source is in `source`. Cargo reads each
    crate's license and authors from crates.io."""
    version = json.loads(built["index"])["annotations"]["org.opencontainers.image.version"]
    suffix = f"-{version}.crate"
    archives = {
        (path.name.removesuffix(suffix), version): digest(path)
        for path in Path(packages).glob(f"*{suffix}")
    }
    # Outside the source, whose rust-toolchain.toml would make rustup install more than Cargo.
    manifest = str(Path(source).resolve() / "Cargo.toml")
    metadata = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--manifest-path", manifest],
        check=True,
        stdout=subprocess.PIPE,
    ).stdout
    return sbom(built, (Path(source) / "Cargo.lock").read_text(), json.loads(metadata), archives)


def _created(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


if __name__ == "__main__":
    # Packaging writes both files in its pinned packer image, so every machine compresses the
    # layers with the same zlib.
    parser = argparse.ArgumentParser(
        description="Write the container image of a release's static musl CLIs and its dependency list"
    )
    parser.add_argument(
        "packages",
        type=Path,
        help="A directory that holds both linux-musl CLI archives and every crate, and takes both files",
    )
    parser.add_argument("source", type=Path, help="The release's source")
    parser.add_argument("--version", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--epoch", type=int, required=True)
    args = parser.parse_args()
    layers = {}
    for architecture, _ in ARCHITECTURES:
        tar = layer(*cli_files(args.packages, args.version, architecture), args.epoch)
        layers[architecture] = (tar, compress(tar))
    built = image(args.version, {"commit": args.commit, "epoch": args.epoch}, layers)
    (args.packages / container_archive(args.version)).write_bytes(
        oci_archive(args.version, built, args.epoch)
    )
    write_json(
        args.packages / container_list(args.version),
        dependency_list(built, args.packages, args.source),
    )
