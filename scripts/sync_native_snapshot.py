"""Generate the HACS native source snapshot from the canonical workspace Go tree.

The snapshot is a build artefact: it must contain exactly the parity allowlist
from native_source.source_files and nothing else. Never edit it by hand; run
this script (or `make sync-native`) after changing the workspace sources.
"""
import argparse
import os
from pathlib import Path
import shutil

from native_source import check_parity, source_digest, source_files

ROOT = Path(__file__).resolve().parents[1]


def existing_entries(root: Path) -> set:
    found = set()
    for directory, dirs, files in os.walk(root, followlinks=False):
        for name in list(dirs):
            path = Path(directory) / name
            if path.is_symlink():
                found.add(path.relative_to(root))
                dirs.remove(name)
        for name in files:
            found.add((Path(directory) / name).relative_to(root))
    return found


def prune_empty_dirs(root: Path) -> None:
    for directory, _, _ in os.walk(root, topdown=False):
        path = Path(directory)
        if path != root and not any(path.iterdir()):
            path.rmdir()


def sync(snapshot: Path, workspace: Path) -> None:
    if snapshot.is_symlink() or (snapshot.exists() and not snapshot.is_dir()):
        raise SystemExit(f"Unsafe native snapshot directory: {snapshot}")
    if workspace.resolve() == snapshot.resolve():
        raise SystemExit("Workspace Go sources must differ from the snapshot")
    expected = source_files(workspace)
    source_digest(workspace)
    snapshot.mkdir(parents=True, exist_ok=True)
    existing = existing_entries(snapshot)
    for name in existing:
        path = snapshot / name
        if path.is_symlink():
            path.unlink()
    for name in expected:
        target = snapshot / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(workspace / name, target)
    for name in sorted(existing - set(expected), key=str, reverse=True):
        path = snapshot / name
        if path.is_file() or path.is_symlink():
            path.unlink()
    prune_empty_dirs(snapshot)


def check(snapshot: Path, workspace: Path) -> None:
    if snapshot.is_symlink() or not snapshot.is_dir():
        raise SystemExit(f"Native snapshot directory missing or unsafe: {snapshot}")
    expected = set(source_files(workspace))
    source_digest(workspace)
    actual = existing_entries(snapshot)
    if any((snapshot / name).is_symlink() for name in actual):
        raise SystemExit("Native snapshot contains symlinks")
    missing = sorted(expected - actual, key=str)
    extra = sorted(actual - expected, key=str)
    if missing or extra:
        raise SystemExit(
            "Native snapshot file set differs from workspace allowlist; "
            f"missing={missing}, extra={extra}"
        )
    try:
        check_parity(snapshot, workspace)
    except ValueError as error:
        raise SystemExit(str(error))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace-go", type=Path, default=ROOT.parents[1] / "go")
    parser.add_argument("--check", action="store_true", help="only verify parity, do not modify the snapshot")
    args = parser.parse_args()
    workspace = args.workspace_go.resolve()
    if not workspace.is_dir():
        raise SystemExit(f"Workspace Go sources not found: {workspace}")
    snapshot = ROOT / "go"
    if args.check:
        check(snapshot, workspace)
        print(f"Native snapshot matches workspace: {workspace}")
    else:
        sync(snapshot, workspace)
        check(snapshot, workspace)
        print(f"Native snapshot synced from {workspace}")


if __name__ == "__main__":
    main()
