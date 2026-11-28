"""Verify the public-release gate blocks forbidden content and artifacts."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from native_source import source_digest
from package_release import COMPONENT_FILES
spec = importlib.util.spec_from_file_location("check_public_release", ROOT / "scripts/check_public_release.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def make_zip(root: Path, version: str = "0.2.2") -> Path:
    source = root / "custom_components/ideonlab_connect"
    for name in COMPONENT_FILES:
        target = source / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("public fixture\n")
    (source / "manifest.json").write_text(json.dumps({"version": version}))
    (source / "agent.py").write_text('IDEONLAB_ENV="production"\n')
    for name in ("go.mod", "go.sum", "service.mk", "agent/Makefile", "agent/main.go"):
        target = root / "go" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("build fixture\n")
    native = root / "dist" / f"v{version}"
    native.mkdir(parents=True)
    hashes = {}
    members = {}
    for arch, machine in (("amd64", 62), ("arm64", 183)):
        header = bytearray(64)
        header[:6] = b"\x7fELF\x02\x01"
        header[18:20] = machine.to_bytes(2, "little")
        name = f"ideonlab-agent-{arch}"
        hashes[name] = hashlib.sha256(header).hexdigest()
        members[f"bin/{name}"] = bytes(header)
    metadata = {"version": version, "source_sha256": source_digest(root / "go"), "binaries": hashes}
    members["bin/sha256.json"] = json.dumps(hashes).encode()
    members["bin/build.json"] = json.dumps(metadata).encode()
    for name in COMPONENT_FILES:
        members[name] = (source / name).read_bytes()
    archive_path = native / "ideonlab_connect.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        for name, blob in members.items():
            archive.writestr(name, blob)
    return archive_path


class ForbiddenPathTests(unittest.TestCase):
    def test_internal_and_runtime_paths_are_forbidden(self):
        for name in (
            "AGENTS.md", "CLAUDE.md", "TODO.md", "SECURITY_AUDIT.md",
            "prompts/17.md", "completed/01.md", "internal/notes.md",
            ".env", ".env.production", "transport.key", "ca.pem",
            "logs/run.log", ".storage/http", "dist/v0.2.2/ideonlab_connect.zip",
            "opencode.json", ".DS_Store", "dump.sql.dump", "db.sqlite3",
            "nested/credential", "enrollment.token",
        ):
            self.assertTrue(gate.forbidden_path(name), name)

    def test_public_paths_are_allowed(self):
        for name in (
            "README.md", "README.ru.md", "CHANGELOG.md", "SECURITY.md",
            "THIRD_PARTY_NOTICES.md", "licenses/github.com_hashicorp_yamux.LICENSE",
            "custom_components/ideonlab_connect/manifest.json",
            "go/agent/edge/agent.go", "scripts/package_release.py",
            ".github/workflows/check.yml", ".gitignore", "hacs.json",
        ):
            self.assertFalse(gate.forbidden_path(name), name)


class ContentScanTests(unittest.TestCase):
    def scan(self, name: str, blob: bytes) -> list[str]:
        report = gate.Report()
        gate.scan_content(report, "test", name, blob)
        return report.errors

    def test_detects_secrets_and_personal_data(self):
        cases = {
            "file.go": b"-----BEGIN EC PRIVATE KEY-----\n" + b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n" * 3,
            "file.py": b'token = "idl_enroll_' + b"a" * 43 + b'"',
            "file.py": b'cred = "idl_agent_' + b"b" * 30 + b'"',
            "notes.md": b"contact someone@gmail.com for details",
            "notes.md": b"built at /Users/developer/ideonlab-kit",
            "notes.md": b"fixed per ChatGPT review",
            "notes.md": b"see AUD-014 and SEC-02",
        }
        for name, blob in cases.items():
            self.assertTrue(self.scan(name, blob), (name, blob))

    def test_allows_fixtures_and_public_contacts(self):
        cases = {
            "go/agent/edge/enroll_test.go": rb'in := "token idl_enroll_supersecret and -----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"',
            "custom_components/ideonlab_connect/settings.py": rb'CODE_PATTERN = re.compile(r"idl_enroll_[A-Za-z0-9_-]{43}\Z")',
            "tests/test_agent.py": b'"test@example.com"',
            "go/agent/edge/proxy_test.go": b'req.Header.Set("X-Real-IP", "10.0.0.8")',
            "README.md": b"account at https://ha.ideonlab.ru/",
        }
        for name, blob in cases.items():
            self.assertFalse(self.scan(name, blob), (name, blob))

    def test_internal_ip_allowed_in_tests_not_in_production_files(self):
        self.assertFalse(self.scan("go/agent/ha/panel_test.go", b"172.17.0.2"))
        self.assertTrue(self.scan("go/agent/ha/panel.go", b"172.17.0.2"))

    def test_gate_files_are_exempt(self):
        self.assertFalse(self.scan("scripts/check_public_release.py", b"ChatGPT AUD-014"))


class GitTreeTests(unittest.TestCase):
    def init_repo(self, root: Path) -> None:
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        subprocess.run(["git", "config", "user.email", "fixture@example.com"], cwd=root, check=True)
        subprocess.run(["git", "config", "user.name", "Fixture"], cwd=root, check=True)

    def test_forbidden_tracked_file_blocks(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.init_repo(root)
            (root / "AGENTS.md").write_text("internal rules\n")
            (root / "README.md").write_text("public\n")
            subprocess.run(["git", "add", "-A"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-qm", "fixture"], cwd=root, check=True)
            report = gate.Report()
            original = gate.ROOT
            gate.ROOT = root
            try:
                gate.check_git_tree(report)
            finally:
                gate.ROOT = original
            self.assertTrue(any("AGENTS.md" in error for error in report.errors))

    def test_clean_tree_passes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.init_repo(root)
            (root / "README.md").write_text("public documentation\n")
            subprocess.run(["git", "add", "-A"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-qm", "fixture"], cwd=root, check=True)
            report = gate.Report()
            original = gate.ROOT
            gate.ROOT = root
            try:
                gate.check_git_tree(report)
            finally:
                gate.ROOT = original
            self.assertFalse(report.errors)


class ZipGateTests(unittest.TestCase):
    def run_gate(self, root: Path) -> gate.Report:
        report = gate.Report()
        original = gate.ROOT
        gate.ROOT = root
        try:
            gate.check_zip(report, "0.2.2")
        finally:
            gate.ROOT = original
        return report

    def test_valid_zip_passes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            make_zip(root)
            self.assertFalse(self.run_gate(root).errors)

    def test_extra_file_blocks(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive_path = make_zip(root)
            with zipfile.ZipFile(archive_path, "a") as archive:
                archive.writestr("AGENTS.md", "internal rules\n")
            errors = self.run_gate(root).errors
            self.assertTrue(any("unexpected file" in error for error in errors))

    def test_tampered_binary_blocks(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive_path = make_zip(root)
            with zipfile.ZipFile(archive_path) as archive:
                members = {name: archive.read(name) for name in archive.namelist()}
            members["bin/ideonlab-agent-amd64"] = b"\x7fELF\x02\x01" + b"\0" * 58
            with zipfile.ZipFile(archive_path, "w") as archive:
                for name, blob in members.items():
                    archive.writestr(name, blob)
            errors = self.run_gate(root).errors
            self.assertTrue(any("sha256.json mismatch" in error for error in errors))

    def test_debug_stub_blocks(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive_path = make_zip(root)
            with zipfile.ZipFile(archive_path) as archive:
                members = {name: archive.read(name) for name in archive.namelist()}
            members["agent.py"] += b"\nDEBUG = True\n"
            with zipfile.ZipFile(archive_path, "w") as archive:
                for name, blob in members.items():
                    archive.writestr(name, blob)
            errors = self.run_gate(root).errors
            self.assertTrue(any("debug mode" in error for error in errors))


if __name__ == "__main__":
    unittest.main()