"""Install approved npm and Rust archives in independent consumer projects."""

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from artifacts import unpack
from gate import attempt

# The image carries the browsers of exactly one Playwright version, the one package-lock.json locks.
PLAYWRIGHT = "mcr.microsoft.com/playwright:v1.64.1-noble@sha256:2f05f8a734509a7b3f26a912639488ee08f58a7b292d14d62271bcff9038768f"
RUST = "rust:1.100.1-trixie@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2"
BUN = "oven/bun:1.4.5@sha256:3aa040e5445efa09d75bb428a64ba50db13e2b3ac9b6b0c7f145615f62b2ee18"
DENO = "denoland/deno:2.9.9@sha256:e67caa938875cd44bfa65eb1eca61b5a3f8468da63180d0bdbec293523af3458"
NODE_MINIMUM = "node:20.20.2-bookworm-slim@sha256:2cf067cfed83d5ea958367df9f966191a942351a2df77d6f0193e162b5febfc0"


BROWSERS = ("chromium", "firefox", "webkit")
# Playwright's WebKit sometimes stops a page for good inside JavaScriptCore's collector on four
# cores; one marking thread avoids it, as in tests/browser/playwright.config.ts.
RELEASE_CONFIG = """import {defineConfig} from '@playwright/test';
export default defineConfig({testDir:'.',testMatch:['verifier.spec.ts','live.spec.ts'],forbidOnly:true,retries:0,workers:2,reporter:[['line'],['json',{outputFile:'/work/browser-results.json'}]],projects:['chromium','firefox','webkit'].map(name=>({name,use:{browserName:name,headless:true,...(name==='webkit'?{launchOptions:{env:{...process.env,JSC_numberOfGCMarkers:'1'}}}:{})}}))});
"""


def release_browser_tests(directory):
    """How many browser tests release qualification runs, and how many of them are live."""
    text = "".join(path.read_text() for path in sorted(Path(directory).glob("*.spec.ts")))
    tags = re.findall(r"tag: (\[[^\]]*\]|'[^']*')", text)
    release = [tag for tag in tags if "'@release'" in tag]
    return len(release), sum("'@live'" in tag for tag in release)


def browser_outcomes(report, case, expected):
    """Each engine's outcome from Playwright's JSON report: passed only when it ran every release
    test and all passed, except that an offline case skips the live ones."""
    total, live = expected
    results = {runtime: [] for runtime in BROWSERS}

    def walk(suite):
        for spec in suite.get("specs", []):
            for test in spec.get("tests", []):
                if test.get("projectName") in results:
                    # The report names tags without their @.
                    results[test["projectName"]].append(
                        ("live" in spec.get("tags", []), test.get("status"))
                    )
        for child in suite.get("suites", []):
            walk(child)

    for suite in report.get("suites", []):
        walk(suite)
    outcomes = {}
    for runtime, tests in results.items():
        skipped = live if case == "offline" else 0
        complete = (
            len(tests) == total
            and sum(status == "skipped" and is_live for is_live, status in tests) == skipped
        )
        passed = complete and all(
            status == "expected"
            for is_live, status in tests
            if not (status == "skipped" and is_live)
        )
        outcomes[runtime] = "passed" if passed and total > live else "failed"
    return outcomes


def qualify(source, packages, version, requested, cases):
    selected = set(requested or ("npm", "rust"))
    if not selected <= {"npm", "rust"}:
        raise ValueError("Portable qualification supports npm and Rust")
    checks = []
    with tempfile.TemporaryDirectory(prefix="stogas-portable-consumer-") as temporary:
        work = Path(temporary)
        shutil.copytree(packages, work / "packages")
        shutil.copytree(source / "tests", work / "tests")

        # Setup steps use the network. Offline cases have none; live cases use
        # the production gateways.
        def run(image, arguments, case=None, check=True):
            subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--init",
                    "--memory",
                    "4g",
                    "--cpus",
                    "4",
                    "--shm-size",
                    "1g",
                    "--platform",
                    "linux/amd64",
                    "--user",
                    f"{os.getuid()}:{os.getgid()}",
                    "--mount",
                    f"type=bind,source={work},target=/work",
                    "--workdir",
                    "/work",
                    "--env",
                    "HOME=/work",
                    "--env",
                    "CARGO_HOME=/work/.cargo",
                    "--env",
                    "CARGO_BUILD_JOBS=4",
                    *(["--network", "none"] if case == "offline" else []),
                    *(["--env", "STOGAS_LIVE=prod"] if case == "live" else []),
                    "--entrypoint",
                    arguments[0],
                    image,
                    *arguments[1:],
                ],
                check=check,
            )

        def record(package, case, runtime, outcome):
            checks.append(
                {
                    "platform": "portable",
                    "package": package,
                    "case": case,
                    "runtime": runtime,
                    "outcome": outcome,
                }
            )

        if "npm" in selected:
            package = json.loads((source / "package.json").read_text())
            (work / "package.json").write_text(
                json.dumps(
                    {
                        "name": "stogas-release-consumer",
                        "private": True,
                        "type": "module",
                        "devDependencies": package["devDependencies"],
                    }
                )
            )
            shutil.copyfile(source / "package-lock.json", work / "package-lock.json")
            run(PLAYWRIGHT, ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"])
            run(
                PLAYWRIGHT,
                [
                    "npm",
                    "install",
                    "--no-save",
                    "--ignore-scripts",
                    "--no-audit",
                    "--no-fund",
                    f"/work/packages/stogas-{version}.tgz",
                    f"/work/packages/stogas-sev-snp-{version}.tgz",
                    f"/work/packages/stogas-sigstore-{version}.tgz",
                ],
            )
            # Existing adapter tests use repository-relative module paths. Their
            # inputs here come exclusively from npm's installed package bytes.
            installed = work / "node_modules/stogas"
            for name in ("bindings", "pkg"):
                shutil.copytree(installed / name, work / name)
            for name in ("sev-snp", "sigstore"):
                shutil.copytree(work / f"node_modules/@stogas/{name}", work / f"packages/{name}")
            shutil.copytree(installed / "pkg/browser", work / "target/browser")
            tests = [
                "tests/node/" + path.name
                for path in sorted((work / "tests/node").glob("*.test.mjs"))
            ]
            # Resolves each entry point by package name from the installed packages.
            tests.append("tests/package/exports.test.mjs")
            (work / "tests/browser/release.config.mjs").write_text(RELEASE_CONFIG)
            # The tests tagged @release run on the installed production packages; the others need
            # the staging trust profile.
            browsers = [
                "npx",
                "--no-install",
                "playwright",
                "test",
                "--config",
                "tests/browser/release.config.mjs",
                "--grep",
                "@release",
            ]
            expected = release_browser_tests(work / "tests/browser")
            for case in cases:
                for runtime, image, arguments in (
                    ("node", PLAYWRIGHT, ["node", "--test", *tests]),
                    ("node-minimum", NODE_MINIMUM, ["node", "--test", *tests]),
                    ("bun", BUN, ["bun", "test", *tests]),
                    ("deno", DENO, ["deno", "test", "--allow-all", "--no-check", *tests]),
                    (
                        "worker",
                        PLAYWRIGHT,
                        [
                            "node",
                            "--test",
                            "tests/worker/transport.test.mjs",
                            "tests/worker/packages.test.mjs",
                        ],
                    ),
                ):
                    record(
                        "npm",
                        f"{runtime}-{case}",
                        image,
                        attempt(f"npm/{runtime}-{case}", lambda: run(image, arguments, case)),
                    )
                # Playwright fails when any test does; each engine's own results decide its outcome.
                (work / "browser-results.json").unlink(missing_ok=True)
                attempt(
                    f"npm/browsers-{case}", lambda: run(PLAYWRIGHT, browsers, case, check=False)
                )
                results = work / "browser-results.json"
                outcomes = browser_outcomes(
                    json.loads(results.read_text()) if results.exists() else {}, case, expected
                )
                for runtime in BROWSERS:
                    record("npm", f"{runtime}-{case}", PLAYWRIGHT, outcomes[runtime])
        if "rust" in selected:
            crates = ("stogas-sev-snp", "stogas-sigstore", "stogas-core", "stogas")
            for name in crates:
                unpack(packages / f"{name}-{version}.crate", work / name)
            (work / "src").mkdir()
            paths = {name: f"{name}/{name}-{version}" for name in crates}
            manifest = '[package]\nname="stogas-release-consumer"\nversion="0.0.0"\nedition="2024"\n[dependencies]\n'
            manifest += "\n".join(f'{name}={{path="{path}"}}' for name, path in paths.items())
            # The consumer reads its offline root from the shipped lock's serde_json.
            manifest += '\nserde_json="1"'
            manifest += (
                "\n[patch.crates-io]\n"
                + "\n".join(f'{name}={{path="{path}"}}' for name, path in paths.items())
                + "\n"
            )
            (work / "Cargo.toml").write_text(manifest)
            shutil.copyfile(work / paths["stogas"] / "Cargo.lock", work / "Cargo.lock")
            shutil.copyfile(source / "release/consumers/rust.rs", work / "src/main.rs")
            # Cargo retains the shipped lock's dependency versions, adding the
            # consumer and local overrides for the four unpublished archives.
            run(RUST, ["cargo", "build", "--release"])
            for case in cases:
                record(
                    "rust",
                    case,
                    RUST,
                    attempt(
                        f"rust/{case}",
                        lambda: run(
                            RUST, ["cargo", "run", "--release", "--locked", "--offline"], case
                        ),
                    ),
                )
    return checks
