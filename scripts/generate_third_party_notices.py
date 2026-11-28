"""Generate THIRD_PARTY_NOTICES.md and licenses/ from the pinned Go module graph.

Run from the repository root after `go mod download` inside go/. The output is
derived solely from go.mod/go.sum and the module cache, so it is reproducible
for a given dependency set.
"""
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
GO = ROOT / "go"

LICENSE_NAMES = ("LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "COPYING", "COPYING.md")
NOTICE_NAMES = ("NOTICE", "NOTICE.md", "NOTICE.txt")

PATTERNS = (
    ("MPL-2.0", "Mozilla Public License"),
    ("Apache-2.0", "Apache License"),
    ("MIT", "MIT License"),
    ("MIT", "Permission is hereby granted, free of charge"),
    ("BSD-3-Clause", "Redistribution and use in source and binary forms"),
    ("BSD-2-Clause", "Redistribution and use in source and binary forms"),
    ("ISC", "Permission to use, copy, modify, and/or distribute"),
)


def detect(text: str) -> str:
    if "Mozilla Public License" in text and "v. 2.0" in text:
        return "MPL-2.0"
    if "Apache License" in text and "Version 2.0" in text:
        return "Apache-2.0"
    if "MIT License" in text or "Permission is hereby granted, free of charge" in text:
        return "MIT"
    if "Redistribution and use in source and binary forms" in text:
        if "Neither the name" in text or "nor the names" in text:
            return "BSD-3-Clause"
        return "BSD-2-Clause"
    if "Permission to use, copy, modify, and/or distribute" in text:
        return "ISC"
    if "GNU GENERAL PUBLIC LICENSE" in text:
        return "GPL"
    if "GNU LESSER GENERAL PUBLIC LICENSE" in text:
        return "LGPL"
    return "SEE-LICENSE-FILE"


def copyright_lines(text: str) -> str:
    lines = [
        line.strip() for line in text.splitlines()
        if re.match(r"\s*Copyright", line) and "[yyyy]" not in line and "[name of copyright owner]" not in line
    ]
    seen = []
    for line in lines:
        if line not in seen:
            seen.append(line)
    return " ".join(seen[:4])


def main():
    modcache = Path(subprocess.run(
        ["go", "env", "GOMODCACHE"], cwd=GO, capture_output=True, text=True, check=True,
    ).stdout.strip())
    listing = subprocess.run(
        ["go", "list", "-deps", "-f",
         "{{if .Module}}{{.Module.Path}}|{{.Module.Version}}|{{.Module.Dir}}{{end}}", "./agent"],
        cwd=GO, capture_output=True, text=True, check=True,
    ).stdout.strip().splitlines()
    licenses_dir = ROOT / "licenses"
    licenses_dir.mkdir(exist_ok=True)
    for old in licenses_dir.iterdir():
        if old.is_file():
            old.unlink()
    rows = []
    seen = set()
    for line in listing:
        parts = line.split("|")
        if len(parts) < 2 or not parts[1] or parts[0] in seen:
            continue
        seen.add(parts[0])
        path, version = parts[0], parts[1]
        directory = Path(parts[2]) if len(parts) > 2 and parts[2] else modcache / f"{path}@{version}"
        if not directory.is_dir():
            rows.append((path, version, "NOT-AVAILABLE", "", ""))
            continue
        license_file = next((directory / name for name in LICENSE_NAMES if (directory / name).is_file()), None)
        notice_file = next((directory / name for name in NOTICE_NAMES if (directory / name).is_file()), None)
        if license_file is None:
            rows.append((path, version, "UNKNOWN", "", ""))
            continue
        text = license_file.read_text(errors="replace")
        kind = detect(text)
        holder = copyright_lines(text)
        if notice_file is not None:
            holder = (holder + " " + copyright_lines(notice_file.read_text(errors="replace"))).strip()
        slug = path.replace("/", "_") + ".LICENSE"
        (licenses_dir / slug).write_text(text if text.endswith("\n") else text + "\n")
        rows.append((path, version, kind, holder, slug))
    lines = [
        "# Third-Party Notices",
        "",
        "IdeonLab Connect includes unmodified third-party open-source components.",
        "They remain the property of their original authors and are governed by",
        "their own licenses, reproduced in the [`licenses/`](licenses/) directory.",
        "The table covers every third-party module compiled into the native Go",
        "agent (`go list -deps ./agent`), at the exact versions pinned by",
        "`go/go.mod` / `go/go.sum` and distributed in release binaries.",
        "",
        "The Mozilla Public License 2.0 (hashicorp/yamux) is file-level copyleft:",
        "the corresponding source is available from the upstream repository at the",
        "pinned version, and the license text is included here.",
        "",
        "| Module | Version | License | Copyright |",
        "| --- | --- | --- | --- |",
    ]
    for path, version, kind, holder, slug in sorted(rows):
        link = f"[{kind}](licenses/{slug})" if slug else kind
        holder = holder.replace("|", "\\|")
        lines.append(f"| {path} | {version} | {link} | {holder} |")
    lines += [
        "",
        "Home Assistant itself is a separate Apache-2.0 project; this integration",
        "only uses its public Python APIs and does not bundle Home Assistant code.",
        "",
    ]
    (ROOT / "THIRD_PARTY_NOTICES.md").write_text("\n".join(lines))
    print(f"THIRD_PARTY_NOTICES.md: {len(rows)} modules")


if __name__ == "__main__":
    main()