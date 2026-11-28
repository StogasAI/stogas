"""The Android package compiles the Java package's sources, so it ships the same dependencies,
and packaging gives every artifact its own name."""

import re
import tempfile
import unittest
import xml.etree.ElementTree as ElementTree
from pathlib import Path

from package_bindings import claim

ROOT = Path(__file__).resolve().parents[1]
POM = "{http://maven.apache.org/POM/4.0.0}"


class BindingTests(unittest.TestCase):
    def test_java_and_android_ship_the_same_dependency_versions(self):
        project = ElementTree.parse(ROOT / "bindings/java/pom.xml").getroot()
        java = {
            f"{dependency.findtext(f'{POM}groupId')}:{dependency.findtext(f'{POM}artifactId')}": dependency.findtext(
                f"{POM}version"
            )
            for dependency in project.iter(f"{POM}dependency")
            if dependency.findtext(f"{POM}scope") not in {"test", "provided"}
        }
        # gradle.lockfile lists what the Android package's consumers install, transitive
        # dependencies included, which scanners read.
        lines = (ROOT / "bindings/android/gradle.lockfile").read_text().splitlines()
        android = dict(
            line.split("=", 1)[0].rsplit(":", 1)
            for line in lines
            if line and not line.startswith("#") and not line.startswith("empty=")
        )
        self.assertTrue(java)
        for name, version in java.items():
            with self.subTest(name=name):
                self.assertEqual(android.get(name), version)
        # The build declares what the lockfile pins.
        build = (ROOT / "bindings/android/build.gradle.kts").read_text()
        for name, version in re.findall(
            r'(?:api|implementation)\("([\w.-]+:[\w.-]+):([\w.-]+)(?:@\w+)?"\)', build
        ):
            with self.subTest(declared=name):
                self.assertEqual(android.get(name), version)

    def test_every_declared_dependency_has_a_listed_hash(self):
        # Maven and Gradle refuse a downloaded file without a listed SHA-256, and only a release
        # builds the Android package, so this finds a version that changed without its list on
        # the push that changes it.
        project = ElementTree.parse(ROOT / "bindings/java/pom.xml").getroot()
        listed = (ROOT / "bindings/java/.mvn/checksums/checksums-central.sha256").read_text()
        for declared in (*project.iter(f"{POM}dependency"), *project.iter(f"{POM}plugin")):
            group, name, version = (
                declared.findtext(f"{POM}{field}") for field in ("groupId", "artifactId", "version")
            )
            with self.subTest(java=name):
                path = f"{group.replace('.', '/')}/{name}/{version}/{name}-{version}.jar"
                self.assertIn(f"  {path}\n", listed)
        metadata = (ROOT / "bindings/android/gradle/verification-metadata.xml").read_text()
        build = (ROOT / "bindings/android/build.gradle.kts").read_text()
        plugins = [
            (plugin, f"{plugin}.gradle.plugin", version)
            for plugin, version in re.findall(r'id\("([\w.-]+)"\) version "([\w.-]+)"', build)
        ]
        locked = [
            line.split("=", 1)[0].split(":")
            for line in (ROOT / "bindings/android/gradle.lockfile").read_text().splitlines()
            if line and not line.startswith("#") and not line.startswith("empty=")
        ]
        self.assertTrue(plugins and locked)
        for group, name, version in (*plugins, *locked):
            with self.subTest(android=name):
                self.assertIn(
                    f'<component group="{group}" name="{name}" version="{version}">', metadata
                )


class AssembleTests(unittest.TestCase):
    def test_no_artifact_replaces_another_with_its_name(self):
        # Shards and packages write into one directory, and the manifest lists what is there.
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            claim(output, "stogas-v1.0.0-linux-amd64.tar.gz").write_bytes(b"first")
            with self.assertRaisesRegex(
                ValueError, "Two release artifacts are named stogas-v1.0.0-linux-amd64.tar.gz"
            ):
                claim(output, "stogas-v1.0.0-linux-amd64.tar.gz")
            self.assertEqual(
                claim(output, "stogas-v1.0.0-linux-arm64.tar.gz"),
                output / "stogas-v1.0.0-linux-arm64.tar.gz",
            )


if __name__ == "__main__":
    unittest.main()
