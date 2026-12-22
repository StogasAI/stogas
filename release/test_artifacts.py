"""Archive and manifest regressions at the release trust boundary."""

import io
import os
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from artifacts import (
    MANIFEST,
    canonical,
    describe,
    digest,
    function_names,
    inventory,
    source_digest,
    tar_gz,
    unpack,
    verify_inventory,
    verify_source,
    without_names,
    write_json,
    write_record,
    zip_archive,
)


def wasm_section(identifier, payload):
    return bytes([identifier, len(payload)]) + payload


def wasm_custom(name, payload):
    return wasm_section(0, bytes([len(name)]) + name.encode() + payload)


def wasm_code(count):
    """A module of `count` functions that return nothing, which Node accepts."""
    return (
        b"\0asm\x01\0\0\0"
        + wasm_section(1, b"\x01\x60\x00\x00")
        + wasm_section(3, bytes([count]) + b"\x00" * count)
        + wasm_section(10, bytes([count]) + b"\x02\x00\x0b" * count)
    )


WASM_PRODUCERS = wasm_custom("producers", b"\x00")


def wasm_names(*functions):
    """A name section with a module name, the given function names and empty local names."""
    names = bytes([len(functions)]) + b"".join(
        bytes([index, len(name)]) + name.encode() for index, name in enumerate(functions)
    )
    return wasm_custom(
        "name", b"\x00\x05\x04demo" + wasm_section(1, names) + b"\x02\x03\x01\x00\x00"
    )


def named_wasm(*functions):
    """A module of one function for each name, with its names and DWARF, then a producers section."""
    return (
        wasm_code(len(functions))
        + wasm_names(*functions)
        + wasm_custom(".debug_info", b"dwarf")
        + WASM_PRODUCERS
    )


class WasmTests(unittest.TestCase):
    def test_removing_names_keeps_every_other_byte(self):
        self.assertEqual(without_names(named_wasm("run")), wasm_code(1) + WASM_PRODUCERS)
        self.assertEqual(without_names(wasm_code(2)), wasm_code(2))

    def test_symbol_maps_number_each_named_function(self):
        self.assertEqual(function_names(named_wasm("run")), b"0:run\n")
        self.assertEqual(
            function_names(named_wasm("run", "stogas::verify")), b"0:run\n1:stogas::verify\n"
        )
        self.assertEqual(function_names(wasm_code(1)), b"")

    def test_refuses_names_before_code_and_malformed_modules(self):
        header, sections = wasm_code(1)[:8], wasm_code(1)[8:]
        cases = {
            "before code": header + wasm_names("run") + sections,
            "not wasm": b"\0asm\x02\0\0\0" + sections,
            "truncated section": wasm_code(1)[:-1],
            "integer over 32 bits": header + b"\x01\xff\xff\xff\xff\x7f",
            "unterminated integer": header + b"\x01\xff\xff\xff\xff\xff",
            "custom name past its section": header + b"\x00\x01\x05",
        }
        for case, module in cases.items():
            with self.subTest(case=case), self.assertRaises(ValueError):
                without_names(module)
        names = {
            "line break": named_wasm("run\n"),
            "truncated name": wasm_code(1) + wasm_custom("name", b"\x01\x04\x01\x00\x09run"),
            "bytes after the names": wasm_code(1)
            + wasm_custom("name", b"\x01\x07\x01\x00\x03run\x00"),
            "subsection past its section": wasm_code(1)
            + wasm_custom("name", b"\x02\x09\x01\x00\x00"),
            "index over 32 bits": wasm_code(1)
            + wasm_custom("name", b"\x01\x0a\x01\xff\xff\xff\xff\x7f\x03run"),
        }
        for case, module in names.items():
            with self.subTest(case=case), self.assertRaises(ValueError):
                function_names(module)


class ArtifactsTests(unittest.TestCase):
    def test_wheel_record_cannot_reference_files_outside_its_inventory(self):
        for entries in (
            "../outside,,\n",
            "/outside,,\n",
            "module.py,,\nmodule.py,,\n",
            "",
            "module.py,,\nsdk.data/data/extra,,\n",
        ):
            with self.subTest(entries=entries), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                tree = root / "wheel"
                info = tree / "sdk.dist-info"
                info.mkdir(parents=True)
                (root / "outside").write_text("outside the wheel")
                (tree / "module.py").write_text("pass\n")
                (info / "RECORD").write_text(entries + "sdk.dist-info/RECORD,,\n")
                with self.assertRaises(ValueError):
                    write_record(tree)

    def test_wheel_record_names_added_scripts_and_licenses_and_every_file_by_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Path(temporary)
            (tree / "sdk.dist-info/licenses").mkdir(parents=True)
            (tree / "sdk.data/scripts").mkdir(parents=True)
            (tree / "module.py").write_text("pass\n")
            (tree / "sdk.data/scripts/sdk").write_bytes(b"\x7fELF")
            (tree / "sdk.dist-info/licenses/LICENSE").write_bytes(b"license")
            (tree / "sdk.dist-info/RECORD").write_text(
                "module.py,sha256=old,1\nsdk.dist-info/RECORD,,\n"
            )
            write_record(tree)
            self.assertEqual(
                (tree / "sdk.dist-info/RECORD").read_text(),
                (
                    "module.py,sha256=n1bnYdeb_bNDBKASWGywTRa0Ne9hMAkal3AuVZJgovI,5\n"
                    "sdk.data/scripts/sdk,sha256=O9u0_oOXzSuEJDCznM_wGoZjx1GUXvXpoJ4mf7ix01k,4\n"
                    "sdk.dist-info/licenses/LICENSE,"
                    "sha256=zB07AjSEZxSwrtpsw0sFe0MFu4PdRH-4j4Fu_rWaTpY,7\n"
                    "sdk.dist-info/RECORD,,\n"
                ),
            )

    def test_source_digest_matches_the_shared_release_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "dir").mkdir()
            (root / "empty").mkdir()
            (root / "a").write_bytes(b"first")
            (root / "a").chmod(0o755)
            (root / "dir.txt").write_bytes(b"")
            (root / "dir" / "z").write_bytes(b"payload\0\xff")
            # The same value the gateway and catalog release tooling compute.
            self.assertEqual(
                source_digest(root),
                "41d7b8c11761f825987c64c70ed21ce6babd9eeabc4d63a9a812d5e5d8a60934"
                "7895c59545518c5ce87355451889dcadfcdfdffab462d95b6142e49e7b471ce1",
            )

    def test_consumer_source_cannot_drift_from_packaged_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            fixture = source / "fixture"
            fixture.write_bytes(b"expected")
            fixture.chmod(0o755)
            expected = source_digest(source)
            archive = root / "source.tar.gz"
            tar_gz(archive, source, 1700000000, "sdk")
            # NTFS copies need not preserve Unix executable bits.
            fixture.chmod(0o644)
            verify_source(source, archive, expected, "sdk")
            fixture.write_bytes(b"modified")
            with self.assertRaises(ValueError):
                verify_source(source, archive, expected, "sdk")
            fixture.write_bytes(b"expected")
            (source / "unbound-fixture").write_bytes(b"extra")
            with self.assertRaises(ValueError):
                verify_source(source, archive, expected, "sdk")
            (source / "unbound-fixture").unlink()
            with self.assertRaises(ValueError):
                verify_source(source, archive, "0" * 128, "sdk")

    def test_archives_ignore_input_time_and_permission_noise(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            (source / "z").write_bytes(b"payload\0\xff")
            (source / "a").write_text("first")
            (source / "a").chmod(0o755)
            for pack, suffix in ((tar_gz, ".tar.gz"), (zip_archive, ".zip")):
                with self.subTest(suffix=suffix):
                    first, second = root / ("first" + suffix), root / ("second" + suffix)
                    pack(first, source, 1700000000, "package")
                    os.utime(source / "z", (1800000000, 1800000000))
                    (source / "z").chmod(0o600)
                    pack(second, source, 1700000000, "package")
                    self.assertEqual(first.read_bytes(), second.read_bytes())
                    unpack(first, root / ("unpacked" + suffix))
                    actual = root / ("unpacked" + suffix) / "package"
                    self.assertEqual((actual / "z").read_bytes(), b"payload\0\xff")
                    self.assertEqual((actual / "a").stat().st_mode & 0o777, 0o755)

    def test_extraction_rejects_traversal_links_duplicates_and_total_expansion(self):
        for attack in (
            "../escape",
            "a/../escape",
            "/escape",
            "a\\escape",
            "C:/escape",
            "./escape",
            "a//escape",
            "duplicate",
            "link",
            "oversize",
        ):
            with self.subTest(attack=attack), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                archive = root / "input.tar.gz"
                with tarfile.open(archive, "w:gz") as output:
                    names = (
                        ["same", "same"]
                        if attack == "duplicate"
                        else ["first", "second"]
                        if attack == "oversize"
                        else [attack]
                    )
                    for name in names:
                        member = tarfile.TarInfo(name)
                        member.size = 4
                        if attack == "link":
                            member.type = tarfile.SYMTYPE
                            member.linkname = "../escape"
                        output.addfile(member, io.BytesIO(b"data"))
                with self.assertRaises(ValueError):
                    unpack(archive, root / "output", max_bytes=7)
                self.assertFalse((root / "escape").exists())

    def test_zip_symlinks_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with zipfile.ZipFile(root / "input.zip", "w") as archive:
                entry = zipfile.ZipInfo("link")
                entry.create_system = 3
                entry.external_attr = 0o120777 << 16
                archive.writestr(entry, "../escape")
            with self.assertRaises(ValueError):
                unpack(root / "input.zip", root / "output")

    def test_a_file_is_listed_by_two_digests_and_its_size(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "sdk.zip"
            path.write_bytes(b"abc")
            # The digests that FIPS 180-4's examples give for this message.
            self.assertEqual(
                describe(path),
                {
                    "name": "sdk.zip",
                    "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                    "sha512": "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                    "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
                    "size": 3,
                },
            )

    def test_manifest_rejects_extra_missing_and_changed_artifacts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "sdk.zip").write_bytes(b"sdk")
            manifest = {"artifacts": inventory(root, ["sdk.zip"])}
            for field, value in {"sha256": "0" * 64, "sha512": "0" * 128, "size": 4}.items():
                changed = {"artifacts": [{**manifest["artifacts"][0], field: value}]}
                write_json(root / MANIFEST, changed)
                with self.subTest(field), self.assertRaisesRegex(ValueError, "bytes differ"):
                    verify_inventory(root, changed)
            write_json(root / MANIFEST, manifest)
            self.assertEqual(verify_inventory(root, manifest), digest(root / MANIFEST))
            (root / "extra").write_bytes(b"extra")
            with self.assertRaises(ValueError):
                verify_inventory(root, manifest)
            (root / "extra").unlink()
            (root / "sdk.zip").write_bytes(b"bad")
            with self.assertRaises(ValueError):
                verify_inventory(root, manifest)
            (root / "sdk.zip").unlink()
            with self.assertRaises(ValueError):
                verify_inventory(root, manifest)

    def test_canonical_json_matches_the_supported_rfc8785_subset(self):
        self.assertEqual(
            canonical({"z": [True, None, "é"], "a": 1}), b'{"a":1,"z":[true,null,"\xc3\xa9"]}'
        )
        for value in (1.5, float("nan"), 2**53, {"é": 1}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                canonical(value)


if __name__ == "__main__":
    unittest.main()
