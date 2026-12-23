import re
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github/workflows"


def jobs(workflow):
    """Each top-level job's name and text."""
    body = (WORKFLOWS / workflow).read_text().split("\njobs:\n", 1)[1]
    return dict(re.findall(r"^  ([a-z-]+):\n(.*?)(?=^  [a-z-]+:\n|\Z)", body, flags=re.M | re.S))


class ReleaseWorkflowTests(unittest.TestCase):
    def test_only_the_phone_targets_can_mint_tokens_during_qualification(self):
        # A qualification step runs third-party build tools. Only the Device Farm sign-in needs a
        # token, and the called workflow's identity keeps it from passing for a release attestation.
        release = jobs("release.yml")
        self.assertEqual(
            {name for name, job in release.items() if "id-token: write" in job},
            {"qualify-phones", "release"},
        )
        phones = re.findall(r"^          - \{.*?\}$", release["qualify-phones"], flags=re.M | re.S)
        self.assertEqual(len(phones), 2)
        self.assertTrue(all("device-farm: true" in target for target in phones))
        self.assertNotIn("device-farm", release["qualify"])
        for name in ("qualify", "qualify-phones"):
            self.assertIn("uses: $/.github/workflows/qualify.yml\n", release[name])
        called = (WORKFLOWS / "qualify.yml").read_text()
        self.assertNotIn("permissions:", called)
        self.assertNotIn("id-token", called)

    def test_apple_builds_use_the_cargo_auditable_of_the_release_image(self):
        root = WORKFLOWS.parents[1]
        image, workflow = (
            (root / "release/Dockerfile").read_text(),
            (WORKFLOWS / "release.yml").read_text(),
        )
        archive = r"/cargo-auditable-([0-9.]+)\.crate"
        self.assertEqual(re.findall(archive, image), re.findall(archive, workflow))
        digest = re.search(r"sha256:([0-9a-f]{64}) \S+/cargo-auditable-", image)[1]
        self.assertIn(f'echo "{digest}  $RUNNER_TEMP/cargo-auditable.crate"', workflow)

    def test_every_release_image_has_the_repository_rust(self):
        # build_native.py refuses another Rust only once a tagged release builds.
        root = WORKFLOWS.parents[1]
        channel = re.search(
            r'^channel = "(.+)"$', (root / "rust-toolchain.toml").read_text(), re.M
        )[1]
        recipes = [
            path
            for pattern in ("release/*Dockerfile", "release/*.py")
            for path in root.glob(pattern)
            if not path.name.startswith("test_")
        ]
        pins = {
            pin for path in recipes for pin in re.findall(r"\brust:([0-9.]+)-", path.read_text())
        }
        self.assertEqual(pins, {channel})

    def test_a_version_is_attested_once_at_its_tagged_commit(self):
        job = jobs("release.yml")["release"]
        self.assertLess(
            job.index("name: Require the tag at this commit and no release for it"),
            job.index("uses: actions/attest@"),
        )


class CiWorkflowTests(unittest.TestCase):
    def test_wheels_are_built_with_the_maturin_that_releases_use(self):
        release = WORKFLOWS.parents[1] / "release"
        pins = re.findall(
            r"maturin(?:==|-)([0-9]+\.[0-9]+\.[0-9]+)\b",
            (release / "Dockerfile").read_text() + (release / "apple-requirements.txt").read_text(),
        )
        self.assertEqual(len(pins), 2)
        ci = (WORKFLOWS / "ci.yml").read_text()
        builds = re.findall(
            r"uses: PyO3/maturin-action@[0-9a-f]+ # v\S+\n        with:\n(?:          #.*\n)?          maturin-version: v(\S+)\n",
            ci,
        )
        self.assertEqual(len(builds), ci.count("PyO3/maturin-action@"))
        self.assertEqual(set(pins) | set(builds), {pins[0]})

    def test_wasm_bindgen_runs_at_the_version_of_its_locked_library(self):
        # wasm-bindgen refuses a module that another version of its library built.
        root = WORKFLOWS.parents[1]
        locked = re.search(
            r'\[\[package\]\]\nname = "wasm-bindgen"\nversion = "([^"]+)"',
            (root / "Cargo.lock").read_text(),
        )[1]
        pins = re.findall(
            r"wasm-bindgen-cli(?: --version =|-)([0-9.]+[0-9])",
            (root / "release" / "Dockerfile").read_text() + (WORKFLOWS / "ci.yml").read_text(),
        )
        self.assertEqual(len(pins), 2)
        self.assertEqual(set(pins), {locked})


class PublishWorkflowTests(unittest.TestCase):
    def test_each_registry_job_publishes_only_checked_files_with_its_own_credentials(self):
        publish = jobs("publish.yml")
        check, installs = publish.pop("verify"), publish.pop("installs")
        # Building the CLI runs every locked dependency's build scripts.
        for forbidden in (": write", "secrets.", "environment:"):
            self.assertNotIn(forbidden, check)
        self.assertEqual(
            set(re.findall(r"[a-z]+", re.search(r"needs: \[(.*)\]", installs)[1])),
            {"verify", *publish},
        )
        for name, job in publish.items():
            with self.subTest(job=name):
                self.assertIn("    needs: verify\n", job)
                self.assertIn("          digest: ${{ needs.verify.outputs.digest }}\n", job)
                # A stored secret shares a job with the token that registries trust only where
                # one registry needs both: Central takes a Sigstore signature of this workflow.
                self.assertEqual("secrets." in job and "id-token: write" in job, name == "maven")

    def test_publication_ends_by_installing_from_every_channel_without_credentials(self):
        self.assertIn("uses: $/.github/workflows/installs.yml\n", jobs("publish.yml")["installs"])
        installs = (WORKFLOWS / "installs.yml").read_text()
        self.assertEqual(
            set(jobs("installs.yml")),
            {
                "offered",
                "homebrew",
                "scoop",
                "aur",
                "script",
                "mise",
                "pypi",
                "binstall",
                "container",
            },
        )
        for forbidden in (": write", "secrets.", "id-token"):
            self.assertNotIn(forbidden, installs)


if __name__ == "__main__":
    unittest.main()
