"""Package a release ZIP with both native agents and pinned hashes."""
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import zipfile

from native_source import check_parity, source_digest

ROOT = Path(__file__).resolve().parents[1]
DOMAIN = "ideonlab_connect"
COMPONENT_FILES = (
    "__init__.py", "agent.py", "binary_sensor.py", "button.py", "config_flow.py",
    "const.py", "entity.py", "manifest.json", "sensor.py", "settings.py", "strings.json",
    "translations/en.json", "translations/ru.json", "brand/icon.png", "brand/logo.png",
)


def main():
    source = ROOT / "custom_components" / DOMAIN
    manifest = json.loads((source / "manifest.json").read_text())
    version = manifest["version"]
    if len(sys.argv) > 1 and sys.argv[1].removeprefix("v") != version:
        raise SystemExit("Git tag must equal manifest version")
    if f'const Version = "{version}"' not in (ROOT / "go/agent/edge/version.go").read_text():
        raise SystemExit("Agent version must equal manifest version")
    workspace = ROOT.parents[1] / "go"
    if workspace.is_dir():
        try:
            check_parity(ROOT / "go", workspace)
        except ValueError as error:
            raise SystemExit(str(error))
    output = ROOT / "dist" / f"v{version}"
    native = output / "native"
    metadata = json.loads((native / "build.json").read_text())
    if metadata["version"] != version or metadata["source_sha256"] != source_digest(ROOT / "go"):
        raise SystemExit("Native build metadata is stale; rebuild the agents")
    out = output / f"{DOMAIN}.zip"
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as temp:
        stage = Path(temp) / DOMAIN
        # Publish only reviewed integration files, never ignored local state or secrets.
        stage.mkdir()
        for name in COMPONENT_FILES:
            original = source / name
            if original.is_symlink() or not original.is_file() or not original.resolve().is_relative_to(source.resolve()):
                raise SystemExit(f"Missing or unsafe integration file: {name}")
            target = stage / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(original, target)
        binaries = stage / "bin"
        binaries.mkdir()
        hashes = {}
        for arch, machine in (("amd64", 62), ("arm64", 183)):
            src = native / f"ideonlab-agent-{arch}"
            if src.is_symlink() or not src.is_file():
                raise SystemExit(f"Missing or unsafe agent binary: {src}")
            blob = src.read_bytes()
            if metadata["binaries"].get(src.name) != hashlib.sha256(blob).hexdigest():
                raise SystemExit(f"Native binary changed since build: {src.name}")
            if blob[:6] != b"\x7fELF\x02\x01" or int.from_bytes(blob[18:20], "little") != machine:
                raise SystemExit(f"Wrong ELF architecture: {src}")
            target = binaries / f"ideonlab-agent-{arch}"
            shutil.copyfile(src, target)
            target.chmod(0o755)
            hashes[target.name] = hashlib.sha256(blob).hexdigest()
        (binaries / "sha256.json").write_text(json.dumps(hashes, indent=2) + "\n")
        (binaries / "build.json").write_text(json.dumps(metadata, indent=2) + "\n")
        temporary = Path(temp) / out.name
        with zipfile.ZipFile(temporary, "w", zipfile.ZIP_DEFLATED) as archive:
            for file in sorted(stage.rglob("*")):
                if file.is_file():
                    archive.write(file, file.relative_to(stage))
        shutil.copyfile(temporary, out.with_suffix(".zip.tmp"))
        out.with_suffix(".zip.tmp").replace(out)
    print(out)


if __name__ == "__main__":
    main()
