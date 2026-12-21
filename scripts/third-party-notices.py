#!/usr/bin/env python3
"""Write THIRD-PARTY-NOTICES, the license and notice texts of the Rust standard library and every
crate that the packages compile in, or with --check fail when the file no longer matches Cargo.lock.

A crate counts when a crate in SHIPPED runs with it on a release target, with any of the
features. Procedural macros run only while compiling, so neither they nor what only they need
count. Each text appears once, after the crates whose packages ship it.
"""

import argparse
import json
import re
import subprocess
import sys
import textwrap
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NOTICES = ROOT / "THIRD-PARTY-NOTICES"
# The CLI, the C library, the Python module and the WebAssembly modules.
SHIPPED = (
    "stogas-cli",
    "stogas-ffi",
    "stogas-python",
    "stogas-sev-snp-wasm",
    "stogas-sigstore-wasm",
    "stogas-wasm",
)
LICENSE_FILE = re.compile(r"(LICEN[CS]E|COPYING|COPYRIGHT|NOTICE|UNLICENSE)([-_.].*)?", re.I)
# A crate whose package ships no license file of its own takes the text of another crate from
# the same repository and copyright holder, or, when it offers the Apache License, that license's
# text, which names no copyright holder.
SAME_REPOSITORY = {"alloc-stdlib": "alloc-no-stdlib"}
# The standard library offers the Apache License beside the MIT License, except for its Unicode
# tables, which are under the Unicode License. The toolchain ships both texts.
STANDARD_LIBRARY = ("(MIT OR Apache-2.0) AND Unicode-3.0", ("Apache-2.0.txt", "Unicode-3.0.txt"))
RULE = "=" * 100


def cargo(*arguments):
    return subprocess.run(
        ["cargo", *arguments, "--locked", "--all-features"],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    ).stdout


def shipped(tree, metadata):
    """The third-party packages that `tree`, what cargo tree prints with `--format {p}` and no
    prefix, names. cargo tree resolves features as builds do; cargo metadata also counts those
    that only tests enable."""
    packages = {
        (package["name"], package["version"]): package
        for package in metadata["packages"]
        if package["source"]
    }
    found = {key for key in re.findall(r"^(\S+) v(\S+)", tree, re.M) if key in packages}
    return [packages[key] for key in sorted(found)]


def normalized(text):
    return "\n".join(line.rstrip() for line in text.splitlines()).strip()


def license_texts(directory):
    return [
        normalized(path.read_text(encoding="utf-8"))
        for path in sorted(directory.iterdir(), key=lambda path: path.name)
        if path.is_file() and LICENSE_FILE.fullmatch(path.name)
    ]


def notices(crates, metadata, rust, apache, unicode):
    by_name = {package["name"]: package for package in metadata["packages"]}
    holders = {}

    def hold(text, name):
        # Copies of one license differ in line breaks and indentation, so the first crate's copy
        # stands for the rest.
        holders.setdefault(" ".join(text.split()), (text, []))[1].append(name)

    for package in crates:
        texts = license_texts(Path(package["manifest_path"]).parent)
        if not texts and package["name"] in SAME_REPOSITORY:
            same = by_name[SAME_REPOSITORY[package["name"]]]
            texts = license_texts(Path(same["manifest_path"]).parent)
        if not texts and "Apache-2.0" in re.split(r"[\s()/]+", package["license"] or ""):
            texts = [apache]
        if not texts:
            raise ValueError(f"{package['name']} {package['version']} ships no license file")
        for text in texts:
            hold(text, f"{package['name']} {package['version']}")
    # The standard library is in every build.
    standard_library = f"Rust standard library {rust}"
    hold(apache, standard_library)
    hold(unicode, standard_library)
    width = max(len(package["name"]) + len(package["version"]) for package in crates) + 3
    lines = [
        "Third-party notices",
        "",
        "The Stogas SDK packages include the software below. Its license and notice texts follow,",
        "each after the software whose packages ship it.",
        "",
        f"{standard_library:<{width}}{STANDARD_LIBRARY[0]}",
        *(
            f"{package['name'] + ' ' + package['version']:<{width}}{package['license']}"
            for package in crates
        ),
    ]
    for text, names in sorted(holders.values(), key=lambda holder: (holder[1][0], holder[0])):
        lines += ["", RULE, *textwrap.wrap(", ".join(names), 100, break_on_hyphens=False), "", text]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Fail when the file is stale")
    args = parser.parse_args()
    targets = json.loads((ROOT / "release/targets.json").read_text())["targets"].values()
    tree = cargo(
        "tree",
        "--edges=normal,no-proc-macro",
        "--prefix=none",
        "--format={p}",
        *(f"--package={name}" for name in SHIPPED),
        *(
            f"--target={triple}"
            for triple in sorted(
                {target["triple"] for target in targets} | {"wasm32-unknown-unknown"}
            )
        ),
    )
    metadata = json.loads(cargo("metadata", "--format-version=1"))
    rust = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    sysroot = subprocess.run(
        ["rustc", "--print=sysroot"], cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True
    ).stdout.strip()
    apache, unicode = (
        normalized(Path(sysroot, "share/doc/rust/licenses", name).read_text(encoding="utf-8"))
        for name in STANDARD_LIBRARY[1]
    )
    text = notices(shipped(tree, metadata), metadata, rust, apache, unicode)
    if not args.check:
        NOTICES.write_text(text, encoding="utf-8")
    elif not NOTICES.exists() or NOTICES.read_text(encoding="utf-8") != text:
        sys.exit(
            "THIRD-PARTY-NOTICES does not match Cargo.lock. Run scripts/third-party-notices.py."
        )


if __name__ == "__main__":
    main()
