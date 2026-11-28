"""Verify snapshot generation, strict parity and drift rejection."""
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from native_source import CLIENT_PACKAGES, SERVER_DEPENDENT_TESTS, source_files
spec = importlib.util.spec_from_file_location("sync_native_snapshot", ROOT / "scripts/sync_native_snapshot.py")
syncer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(syncer)


def make_workspace(root: Path) -> Path:
    workspace = root / "go"
    for name in ("go.mod", "go.sum", "service.mk", "agent/Makefile", "agent/main.go"):
        target = workspace / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("build fixture\n")
    for folder in CLIENT_PACKAGES:
        target = workspace / folder / "sample.go"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f"package fixture // {folder}\n")
    for name in SERVER_DEPENDENT_TESTS:
        target = workspace / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("package fixture // server-dependent test\n")
    for folder in ("gateway/server", "shared/store", "shared/testpg", "api"):
        target = workspace / folder / "sample.go"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f"package fixture // {folder}\n")
    migration = workspace / "shared/store/migrations/00001_init.sql"
    migration.parent.mkdir(parents=True, exist_ok=True)
    migration.write_text("SELECT 1;\n")
    for name in ("agent/INSTALL.md", "Dockerfile", "agent/dist/linux-amd64/ideonlab-agent"):
        target = workspace / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("outside allowlist\n")
    return workspace


def snapshot_entries(root: Path) -> set:
    return {
        Path(directory, name).relative_to(root)
        for directory, _, files in os.walk(root)
        for name in files
    }


class SyncNativeSnapshotTests(unittest.TestCase):
    def test_sync_generates_exact_allowlist_and_removes_extras(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workspace = make_workspace(root)
            snapshot = root / "snapshot"
            stale = snapshot / "api/old.go"
            stale.parent.mkdir(parents=True)
            stale.write_text("stale fork\n")
            (snapshot / "agent/dist").mkdir(parents=True)
            (snapshot / "agent/dist/old-agent").write_text("stale binary\n")
            (snapshot / "README.md").write_text("stale readme\n")
            edge = snapshot / "agent/edge/sample.go"
            edge.parent.mkdir(parents=True)
            edge.write_text("diverged content\n")
            syncer.sync(snapshot, workspace)
            expected = set(source_files(workspace))
            self.assertEqual(snapshot_entries(snapshot), expected)
            for name in expected:
                self.assertEqual((snapshot / name).read_bytes(), (workspace / name).read_bytes(), name)
            self.assertFalse((snapshot / "api").exists())
            self.assertFalse((snapshot / "agent/dist").exists())
            self.assertFalse((snapshot / "README.md").exists())
            self.assertFalse((snapshot / "gateway").exists())
            self.assertFalse((snapshot / "shared/store").exists())
            self.assertFalse((snapshot / "shared/testpg").exists())
            for name in SERVER_DEPENDENT_TESTS:
                self.assertFalse((snapshot / name).exists())
            syncer.check(snapshot, workspace)
            syncer.sync(snapshot, workspace)
            syncer.check(snapshot, workspace)

    def test_check_rejects_content_drift(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workspace = make_workspace(root)
            snapshot = root / "snapshot"
            syncer.sync(snapshot, workspace)
            (snapshot / "agent/edge/sample.go").write_text("hand edited\n")
            with self.assertRaisesRegex(SystemExit, "differs from workspace"):
                syncer.check(snapshot, workspace)
            syncer.sync(snapshot, workspace)
            (workspace / "shared/observ/sample.go").write_text("workspace moved on\n")
            with self.assertRaisesRegex(SystemExit, "differs from workspace"):
                syncer.check(snapshot, workspace)

    def test_check_rejects_missing_and_extra_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workspace = make_workspace(root)
            snapshot = root / "snapshot"
            syncer.sync(snapshot, workspace)
            extra = snapshot / "shared/transport/extra.go"
            extra.write_text("extra\n")
            with self.assertRaisesRegex(SystemExit, "file set differs"):
                syncer.check(snapshot, workspace)
            extra.unlink()
            (snapshot / "agent/ha/sample.go").unlink()
            with self.assertRaisesRegex(SystemExit, "file set differs"):
                syncer.check(snapshot, workspace)

    def test_sync_replaces_symlinks_with_real_copies(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workspace = make_workspace(root)
            snapshot = root / "snapshot"
            syncer.sync(snapshot, workspace)
            outside = root / "outside"
            outside.mkdir()
            (outside / "payload.go").write_text("outside payload\n")
            (snapshot / "agent/edge/sample.go").unlink()
            (snapshot / "agent/edge/sample.go").symlink_to(outside / "payload.go")
            (snapshot / "shared/observ/sample.go").unlink()
            (snapshot / "shared/observ").rmdir()
            (snapshot / "shared/observ").symlink_to(outside, target_is_directory=True)
            with self.assertRaisesRegex(SystemExit, "symlinks"):
                syncer.check(snapshot, workspace)
            syncer.sync(snapshot, workspace)
            self.assertFalse((snapshot / "agent/edge/sample.go").is_symlink())
            self.assertFalse((snapshot / "shared/observ").is_symlink())
            self.assertEqual(snapshot_entries(snapshot), set(source_files(workspace)))
            syncer.check(snapshot, workspace)

    def test_sync_rejects_unsafe_snapshot_and_self_reference(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workspace = make_workspace(root)
            real = root / "real"
            real.mkdir()
            link = root / "snapshot"
            link.symlink_to(real, target_is_directory=True)
            with self.assertRaisesRegex(SystemExit, "Unsafe"):
                syncer.sync(link, workspace)
            with self.assertRaisesRegex(SystemExit, "must differ"):
                syncer.sync(workspace, workspace)

    def test_workspace_snapshot_matches_strictly(self):
        workspace = ROOT.parents[1] / "go"
        if not workspace.is_dir():
            self.skipTest("workspace go/ not available")
        syncer.check(ROOT / "go", workspace)


if __name__ == "__main__":
    unittest.main()
