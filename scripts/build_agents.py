"""Build fresh Linux agents and bind their hashes to the reviewed source snapshot."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from native_source import check_parity, source_digest

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace-go", type=Path)
    args = parser.parse_args()
    source = ROOT / "go"
    if args.workspace_go:
        check_parity(source, args.workspace_go.resolve())
    digest = source_digest(source)
    version = json.loads((ROOT / "custom_components/ideonlab_connect/manifest.json").read_text())["version"]
    if f'const Version = "{version}"' not in (source / "agent/edge/version.go").read_text():
        raise SystemExit("Native agent version differs from integration version")
    output = ROOT / "dist" / f"v{version}" / "native"
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as temp:
        stage = Path(temp)
        hashes = {}
        for arch in ("amd64", "arm64"):
            binary = stage / f"ideonlab-agent-{arch}"
            env = dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH=arch)
            subprocess.run([
                "go", "build", "-buildvcs=false", "-trimpath", "-ldflags=-s -w", "-o", str(binary), "./agent",
            ], cwd=source, env=env, check=True)
            hashes[binary.name] = hashlib.sha256(binary.read_bytes()).hexdigest()
        if digest != source_digest(source):
            raise SystemExit("Native sources changed during build")
        metadata = {"version": version, "source_sha256": digest, "binaries": hashes}
        for name in hashes:
            (stage / name).replace(output / name)
        (stage / "build.json").write_text(json.dumps(metadata, indent=2) + "\n")
        (stage / "build.json").replace(output / "build.json")
    print(output)


if __name__ == "__main__":
    main()
