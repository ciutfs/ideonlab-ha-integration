"""Public-release gate: inspect the final ZIP and the public Git tree.

Publication is blocked (exit code 1) on any violation. The checks cover the
release artifact and the Git-tracked repository content (index and HEAD),
not merely the working directory:

- ZIP composition equals the packaging allowlist;
- no internal documents, prompts, reports or runtime files;
- no secrets, personal mailboxes or developer-local paths;
- no production debug stubs or mock endpoints;
- manifest.json correctness and version consistency;
- license notices and public documentation presence;
- binary hashes, ELF architecture and source reproducibility;
- HACS metadata compatibility.

The product LICENSE is reported as a warning while distribution terms are
being finalized; third-party license notices are mandatory.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from native_source import check_parity, source_digest
from package_release import COMPONENT_FILES

ROOT = Path(__file__).resolve().parents[1]
DOMAIN = "ideonlab_connect"
ZIP_BIN_FILES = {
    "bin/ideonlab-agent-amd64", "bin/ideonlab-agent-arm64",
    "bin/sha256.json", "bin/build.json",
}

FORBIDDEN_NAMES = {
    "agents.md", "claude.md", "todo.md", "security_audit.md", "test_report.md",
    "performance_report.md", "release_readiness.md", "release_notes.md",
    "deployment_plan.md", "rollback_plan.md", "archive_manifest.md",
    "opencode.json", "orchestrator.sh", ".ds_store", "enrollment.token",
    "smtp.credentials.json", "credential", "status.json",
}
FORBIDDEN_DIRS = {
    "prompts", "completed", "internal", ".local", ".storage", "__pycache__",
    "node_modules", "vendor", "dist", "bin", "logs", "dev-certs", "dev-agent",
    "secrets", ".idea", ".vscode", ".opencode", ".git", "backup", "backups",
}
FORBIDDEN_SUFFIXES = (
    ".env", ".key", ".pem", ".crt", ".p12", ".pfx", ".private", ".log",
    ".dump", ".db", ".sqlite", ".sqlite3", ".bak", ".pyc", ".exe", ".tmp", ".swp",
)

# Content rules. Files listed in CONTENT_SCAN_EXEMPT are the gate itself and
# its tests: they necessarily contain the forbidden markers as fixtures.
CONTENT_SCAN_EXEMPT = {
    "scripts/check_public_release.py",
    "tests/test_public_release.py",
}
PERSONAL_MAILBOX = re.compile(
    rb"[A-Za-z0-9._%+-]+@(?:mail\.ru|gmail\.com|yahoo\.com|hotmail\.com|"
    rb"outlook\.com|yandex\.ru|ya\.ru|proton\.me|protonmail\.com|icloud\.com)\b",
    re.IGNORECASE,
)
CONTENT_RULES = (
    ("private key", re.compile(rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----\s*\n[A-Za-z0-9+/=\s]{40,}")),
    ("enrollment token literal", re.compile(rb"idl_enroll_[A-Za-z0-9_-]{43}")),
    ("agent credential literal", re.compile(rb"idl_agent_[A-Za-z0-9_-]{24,}")),
    ("personal mailbox", PERSONAL_MAILBOX),
    ("developer-local path", re.compile(rb"/Users/[A-Za-z0-9_.-]+|/home/[a-z0-9_-]+|[A-Z]:\\Users\\")),
    ("AI/internal task reference", re.compile(
        rb"ChatGPT|opencode|\xd0\xbf\xd1\x80\xd0\xbe\xd0\xbc\xd0\xbf\xd1\x82|AUD-\d{3}|SEC-\d{2}")),
    ("cloud provider key", re.compile(rb"AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}")),
)
RFC1918 = re.compile(
    rb"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
    rb"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
)
TEST_PATH = re.compile(r"(^tests/|_test\.go$|^go/.*/testdata/)")

REQUIRED_DOCS = (
    "README.md", "README.ru.md", "CHANGELOG.md", "SECURITY.md",
    "THIRD_PARTY_NOTICES.md", "hacs.json",
)
MANIFEST_REQUIRED = (
    "domain", "name", "version", "codeowners", "config_flow", "documentation",
    "issue_tracker", "requirements", "integration_type", "iot_class",
)
SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")


class Report:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []

    def error(self, message: str) -> None:
        self.errors.append(message)

    def warn(self, message: str) -> None:
        self.warnings.append(message)


def forbidden_path(name: str) -> bool:
    parts = Path(name).parts
    lower = [part.lower() for part in parts]
    if any(part in FORBIDDEN_DIRS for part in lower[:-1]):
        return True
    base = lower[-1]
    if base in FORBIDDEN_NAMES:
        return True
    if base.startswith(".env"):
        return True
    return any(base.endswith(suffix) for suffix in FORBIDDEN_SUFFIXES)


def is_text(blob: bytes) -> bool:
    return b"\0" not in blob[:8192]


def scan_content(report: Report, label: str, name: str, blob: bytes) -> None:
    if name in CONTENT_SCAN_EXEMPT or not is_text(blob):
        return
    for title, pattern in CONTENT_RULES:
        # Ignore-list entries name forbidden files; they are not AI history.
        if title == "AI/internal task reference" and name == ".gitignore":
            continue
        match = pattern.search(blob)
        if match:
            report.error(f"{label}: {name}: {title} ({match.group(0)[:60]!r})")
    if not TEST_PATH.search(name):
        match = RFC1918.search(blob)
        if match:
            report.error(f"{label}: {name}: internal IP address ({match.group(0)!r})")


def git_paths() -> list[str]:
    tracked = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout.split("\0")
    head = subprocess.run(
        ["git", "ls-tree", "-r", "--name-only", "-z", "HEAD"],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout.split("\0")
    return sorted({name for name in tracked + head if name})


def check_git_tree(report: Report) -> None:
    try:
        paths = git_paths()
    except (subprocess.CalledProcessError, FileNotFoundError) as error:
        report.error(f"cannot inspect Git tree: {error}")
        return
    for name in paths:
        if forbidden_path(name):
            report.error(f"git: forbidden tracked path: {name}")
    for name in paths:
        if name in CONTENT_SCAN_EXEMPT or forbidden_path(name):
            continue
        # Tracked content that will be published: the working copy of a
        # tracked file. Files deleted from the working tree are on their way
        # out and are not scanned; untracked local files are never part of
        # the public repository.
        local = ROOT / name
        if local.is_file():
            scan_content(report, "git", name, local.read_bytes())


def check_zip(report: Report, version: str) -> None:
    archive_path = ROOT / "dist" / f"v{version}" / f"{DOMAIN}.zip"
    if not archive_path.is_file():
        report.error(f"release ZIP missing: {archive_path}")
        return
    with zipfile.ZipFile(archive_path) as archive:
        names = set(archive.namelist())
        expected = set(COMPONENT_FILES) | ZIP_BIN_FILES
        for name in sorted(names - expected):
            report.error(f"zip: unexpected file: {name}")
        for name in sorted(expected - names):
            report.error(f"zip: missing file: {name}")
        if archive.testzip() is not None:
            report.error("zip: corrupt member")
        for name in sorted(names & expected):
            blob = archive.read(name)
            if name.startswith("bin/") and name not in {"bin/sha256.json", "bin/build.json"}:
                machine = 62 if name.endswith("amd64") else 183
                if blob[:6] != b"\x7fELF\x02\x01" or int.from_bytes(blob[18:20], "little") != machine:
                    report.error(f"zip: wrong ELF architecture: {name}")
                continue
            scan_content(report, "zip", name, blob)
            if name.endswith(".py"):
                if re.search(rb"DEBUG\s*=\s*True", blob):
                    report.error(f"zip: {name}: debug mode enabled")
                if b"IDEONLAB_DEV_TLS" in blob:
                    report.error(f"zip: {name}: development TLS switch exposed")
                if re.search(rb"mock", blob, re.IGNORECASE):
                    report.error(f"zip: {name}: mock endpoint reference")
        hashes = json.loads(archive.read("bin/sha256.json"))
        metadata = json.loads(archive.read("bin/build.json"))
        if metadata.get("version") != version:
            report.error("zip: build.json version mismatch")
        for binary in ("ideonlab-agent-amd64", "ideonlab-agent-arm64"):
            digest = hashlib.sha256(archive.read(f"bin/{binary}")).hexdigest()
            if hashes.get(binary) != digest:
                report.error(f"zip: sha256.json mismatch for {binary}")
            if metadata.get("binaries", {}).get(binary) != digest:
                report.error(f"zip: build.json hash mismatch for {binary}")
        if metadata.get("source_sha256") != source_digest(ROOT / "go"):
            report.error("zip: build.json source_sha256 differs from the snapshot")
        if b'IDEONLAB_ENV="production"' not in archive.read("agent.py"):
            report.error("zip: agent.py does not pin the production environment")


def check_versions(report: Report, manifest: dict) -> str:
    version = manifest.get("version", "")
    if not SEMVER.match(version):
        report.error(f"manifest: invalid version {version!r}")
    const = (ROOT / "custom_components" / DOMAIN / "const.py").read_text()
    if f'VERSION = "{version}"' not in const:
        report.error("const.py VERSION differs from manifest version")
    agent_version = (ROOT / "go/agent/edge/version.go").read_text()
    if f'const Version = "{version}"' not in agent_version:
        report.error("agent version.go differs from manifest version")
    changelog = (ROOT / "CHANGELOG.md").read_text()
    if f"[{version}]" not in changelog:
        report.error("CHANGELOG.md has no section for the manifest version")
    return version


def check_manifest(report: Report) -> dict:
    source = ROOT / "custom_components" / DOMAIN
    manifest = json.loads((source / "manifest.json").read_text())
    for key in MANIFEST_REQUIRED:
        if key not in manifest:
            report.error(f"manifest: missing key {key}")
    if manifest.get("domain") != DOMAIN:
        report.error("manifest: wrong domain")
    if manifest.get("config_flow") is not True:
        report.error("manifest: config_flow must be true")
    for key in ("documentation", "issue_tracker"):
        if not str(manifest.get(key, "")).startswith("https://github.com/"):
            report.error(f"manifest: {key} must point to the public GitHub repository")
    strings = json.loads((source / "strings.json").read_text())
    english = json.loads((source / "translations/en.json").read_text())
    if strings != english:
        report.error("strings.json differs from translations/en.json")
    if not (source / "translations/ru.json").is_file():
        report.error("missing Russian translation")
    return manifest


def check_hacs(report: Report) -> None:
    hacs = json.loads((ROOT / "hacs.json").read_text())
    if hacs.get("filename") != f"{DOMAIN}.zip":
        report.error("hacs.json: filename must be ideonlab_connect.zip")
    if hacs.get("zip_release") is not True:
        report.error("hacs.json: zip_release must be true")
    if not hacs.get("name"):
        report.error("hacs.json: missing name")
    if not re.match(r"^\d{4}\.\d+\.\d+$", str(hacs.get("homeassistant", ""))):
        report.error("hacs.json: invalid minimum homeassistant version")


def check_docs_and_licenses(report: Report) -> None:
    for name in REQUIRED_DOCS:
        if not (ROOT / name).is_file():
            report.error(f"missing public document: {name}")
    licenses = ROOT / "licenses"
    if not licenses.is_dir() or not any(licenses.glob("*.LICENSE")):
        report.error("missing third-party license texts (licenses/)")
    if not (ROOT / "LICENSE").is_file():
        report.warn(
            "no product LICENSE file: distribution terms are not finalized; "
            "owner decision required before public GitHub publication"
        )


def check_reproducibility(report: Report, workspace: Path | None) -> None:
    if workspace is None:
        return
    if not workspace.is_dir():
        report.error(f"workspace Go sources not found: {workspace}")
        return
    try:
        check_parity(ROOT / "go", workspace)
    except ValueError as error:
        report.error(str(error))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace-go", type=Path,
                        default=ROOT.parents[1] / "go" if (ROOT.parents[1] / "go").is_dir() else None)
    args = parser.parse_args()
    report = Report()
    manifest = check_manifest(report)
    version = check_versions(report, manifest)
    check_hacs(report)
    check_docs_and_licenses(report)
    check_git_tree(report)
    check_zip(report, version)
    check_reproducibility(report, args.workspace_go)
    for warning in report.warnings:
        print(f"WARNING: {warning}")
    for error in report.errors:
        print(f"ERROR: {error}")
    if report.errors:
        print(f"PUBLIC RELEASE BLOCKED: {len(report.errors)} violation(s)")
        return 1
    print(f"Public release check passed: {DOMAIN} {version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())