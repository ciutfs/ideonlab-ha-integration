"""Identify native build inputs and reject divergence from the workspace source.

The snapshot is client-only: the transitive package closure of ./agent plus
its self-contained tests. Server packages (api, gateway, shared/store, ...)
stay in the internal workspace and are never published through HACS.
"""
import hashlib
from pathlib import Path

# Package closure required to build and unit-test the native client agent.
CLIENT_PACKAGES = (
    "agent/edge",
    "agent/ha",
    "shared/observ",
    "shared/pki",
    "shared/protocol",
    "shared/transport",
    "shared/tunnelclient",
)

# Agent tests that exercise the full server stack (gateway/server,
# shared/store, disposable PostgreSQL). They run in the internal workspace
# only; publishing them would require shipping server-side components.
SERVER_DEPENDENT_TESTS = frozenset({
    Path("agent/edge/e2e_test.go"),
    Path("agent/edge/profile_test.go"),
})


def source_files(root: Path) -> list[Path]:
    files = [Path(name) for name in ("go.mod", "go.sum", "service.mk", "agent/Makefile", "agent/main.go")]
    for folder in CLIENT_PACKAGES:
        files.extend(
            p.relative_to(root)
            for p in (root / folder).rglob("*.go")
            if p.relative_to(root) not in SERVER_DEPENDENT_TESTS
        )
    return sorted(set(files))


def source_digest(root: Path) -> str:
    digest = hashlib.sha256()
    for name in source_files(root):
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Missing or unsafe native source: {name}")
        digest.update(name.as_posix().encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


def check_parity(snapshot: Path, workspace: Path) -> None:
    if source_digest(snapshot) != source_digest(workspace):
        raise ValueError("Native source snapshot differs from workspace Go sources")
