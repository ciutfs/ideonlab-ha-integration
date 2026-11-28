"""Verify that local ignored secrets cannot enter the installation ZIP."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from native_source import check_parity, source_digest
spec = importlib.util.spec_from_file_location("package_release", ROOT / "scripts/package_release.py")
packager = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packager)


class PackageReleaseTests(unittest.TestCase):
    def test_release_excludes_local_secrets_and_contains_verified_binaries(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "custom_components/ideonlab_connect"
            for name in packager.COMPONENT_FILES:
                target = source / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("public fixture\n")
            (source / "manifest.json").write_text('{"version":"0.2.2"}')
            for name in [".env", "transport.key", "smtp.credentials.json", ".DS_Store"]:
                (source / name).write_text("PRIVATE_TEST_MARKER")
            version = root / "go/agent/edge/version.go"
            version.parent.mkdir(parents=True)
            version.write_text('const Version = "0.2.2"\n')
            for name in ("go.mod", "go.sum", "service.mk", "agent/Makefile", "agent/main.go"):
                (root / "go" / name).write_text("build fixture\n")
            native = root / "dist/v0.2.2/native"
            native.mkdir(parents=True)
            hashes = {}
            for arch, machine in [("amd64", 62), ("arm64", 183)]:
                binary = native / f"ideonlab-agent-{arch}"
                header = bytearray(64)
                header[:6] = b"\x7fELF\x02\x01"
                header[18:20] = machine.to_bytes(2, "little")
                binary.write_bytes(header)
                hashes[binary.name] = hashlib.sha256(header).hexdigest()
            (native / "build.json").write_text(json.dumps({"version": "0.2.2", "source_sha256": source_digest(root / "go"), "binaries": hashes}))
            with patch.object(packager, "ROOT", root), patch.object(sys, "argv", ["package_release.py", "v0.2.2"]), contextlib.redirect_stdout(io.StringIO()):
                packager.main()
            with zipfile.ZipFile(root / "dist/v0.2.2/ideonlab_connect.zip") as archive:
                expected = set(packager.COMPONENT_FILES) | {"bin/ideonlab-agent-amd64", "bin/ideonlab-agent-arm64", "bin/sha256.json", "bin/build.json"}
                self.assertEqual(set(archive.namelist()), expected)
                self.assertIsNone(archive.testzip())
                self.assertTrue(all(b"PRIVATE_TEST_MARKER" not in archive.read(name) for name in archive.namelist()))
                for name, digest in json.loads(archive.read("bin/sha256.json")).items():
                    self.assertEqual(hashlib.sha256(archive.read("bin/" + name)).hexdigest(), digest)
            # Stale binaries must never be repackaged under an unchanged source/version.
            (native / "ideonlab-agent-amd64").write_bytes(b"changed")
            with patch.object(packager, "ROOT", root), patch.object(sys, "argv", ["package_release.py"]):
                with self.assertRaisesRegex(SystemExit, "changed since build"):
                    packager.main()

    def test_native_snapshot_matches_workspace_when_available(self):
        workspace = ROOT.parents[1] / "go"
        if workspace.is_dir():
            check_parity(ROOT / "go", workspace)

    def test_built_release_zip_matches_current_sources(self):
        # Regression: a component edit after packaging left a stale agent.py in the ZIP.
        version = json.loads((ROOT / "custom_components/ideonlab_connect/manifest.json").read_text())["version"]
        archive_path = ROOT / "dist" / f"v{version}" / "ideonlab_connect.zip"
        if not archive_path.is_file():
            self.skipTest("release ZIP has not been built")
        source = ROOT / "custom_components/ideonlab_connect"
        with zipfile.ZipFile(archive_path) as archive:
            expected = set(packager.COMPONENT_FILES) | {"bin/ideonlab-agent-amd64", "bin/ideonlab-agent-arm64", "bin/sha256.json", "bin/build.json"}
            self.assertEqual(set(archive.namelist()), expected)
            self.assertIsNone(archive.testzip())
            for name in packager.COMPONENT_FILES:
                self.assertEqual(archive.read(name), (source / name).read_bytes(), name)
            for name, digest in json.loads(archive.read("bin/sha256.json")).items():
                self.assertEqual(hashlib.sha256(archive.read("bin/" + name)).hexdigest(), digest)

    def test_metadata_and_translations_agree(self):
        source = ROOT / "custom_components/ideonlab_connect"
        manifest = json.loads((source / "manifest.json").read_text())
        hacs = json.loads((ROOT / "hacs.json").read_text())
        self.assertEqual(manifest["domain"], "ideonlab_connect")
        self.assertTrue(manifest["config_flow"])
        self.assertTrue(manifest["single_config_entry"])
        self.assertIn("http", manifest["dependencies"])
        self.assertEqual(hacs["filename"], "ideonlab_connect.zip")
        self.assertTrue(hacs["zip_release"])
        english = json.loads((source / "translations/en.json").read_text())
        self.assertEqual(json.loads((source / "strings.json").read_text()), english)

        def keys(value, prefix=""):
            return {prefix + key for key in value} | set().union(*(
                keys(item, prefix + key + ".") for key, item in value.items() if isinstance(item, dict)
            ))

        self.assertEqual(keys(english), keys(json.loads((source / "translations/ru.json").read_text())))


if __name__ == "__main__":
    unittest.main()
