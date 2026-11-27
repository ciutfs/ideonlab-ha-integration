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
            (source / "manifest.json").write_text('{"version":"0.2.1"}')
            for name in [".env", "transport.key", "smtp.credentials.json", ".DS_Store"]:
                (source / name).write_text("PRIVATE_TEST_MARKER")
            version = root / "go/agent/edge/version.go"
            version.parent.mkdir(parents=True)
            version.write_text('const Version = "0.2.1"\n')
            for arch, machine in [("amd64", 62), ("arm64", 183)]:
                binary = root / "go/agent/dist" / f"linux-{arch}" / "ideonlab-agent"
                binary.parent.mkdir(parents=True)
                header = bytearray(64)
                header[:6] = b"\x7fELF\x02\x01"
                header[18:20] = machine.to_bytes(2, "little")
                binary.write_bytes(header)
            with patch.object(packager, "ROOT", root), patch.object(sys, "argv", ["package_release.py", "v0.2.1"]), contextlib.redirect_stdout(io.StringIO()):
                packager.main()
            with zipfile.ZipFile(root / "dist/ideonlab_connect.zip") as archive:
                expected = set(packager.COMPONENT_FILES) | {"bin/ideonlab-agent-amd64", "bin/ideonlab-agent-arm64", "bin/sha256.json"}
                self.assertEqual(set(archive.namelist()), expected)
                self.assertIsNone(archive.testzip())
                self.assertTrue(all(b"PRIVATE_TEST_MARKER" not in archive.read(name) for name in archive.namelist()))
                for name, digest in json.loads(archive.read("bin/sha256.json")).items():
                    self.assertEqual(hashlib.sha256(archive.read("bin/" + name)).hexdigest(), digest)


if __name__ == "__main__":
    unittest.main()
