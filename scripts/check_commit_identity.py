#!/usr/bin/env python3
"""Verify the public release identity of commits and annotated tags.

Every commit in the given revision range must be authored AND committed by
ciutfs <361878640+ciutfs@users.noreply.github.com>; annotated tags must also
be tagged by that identity. Used by CI on every push/PR so a personal or
misconfigured identity can never reach the public repository again.

Usage:
  python3 scripts/check_commit_identity.py [REV_RANGE]   # default: HEAD
  python3 scripts/check_commit_identity.py --tag v0.2.3
"""
import subprocess
import sys

NAME = "ciutfs"
EMAIL = "361878640+ciutfs@users.noreply.github.com"


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True)


def commit_problems(sha: str) -> list[str]:
    fmt = "%an%x00%ae%x00%cn%x00%ce"
    an, ae, cn, ce = git("show", "-s", f"--format={fmt}", sha).strip().split("\0")
    problems = []
    if (an, ae) != (NAME, EMAIL):
        problems.append(f"author {an} <{ae}>")
    if (cn, ce) != (NAME, EMAIL):
        problems.append(f"committer {cn} <{ce}>")
    return problems


def tag_problems(name: str) -> list[str]:
    kind = git("cat-file", "-t", f"refs/tags/{name}").strip()
    if kind != "tag":
        return commit_problems(git("rev-list", "-n", "1", f"refs/tags/{name}").strip())
    problems = []
    target = ""
    for line in git("cat-file", "-p", f"refs/tags/{name}").splitlines():
        if line.startswith("object "):
            target = line.split()[1]
        if line.startswith("tagger "):
            ident = line[len("tagger "):].rsplit(" ", 2)[0]
            if ident != f"{NAME} <{EMAIL}>":
                problems.append(f"tagger {ident}")
    problems.extend(commit_problems(target))
    return problems


def main(argv: list[str]) -> int:
    failures = []
    if argv and argv[0] == "--tag":
        for name in argv[1:]:
            for problem in tag_problems(name):
                failures.append(f"tag {name}: {problem}")
    else:
        rev = argv[0] if argv else "HEAD"
        for sha in git("rev-list", rev).split():
            for problem in commit_problems(sha):
                failures.append(f"commit {sha[:12]}: {problem}")
    if failures:
        print("COMMIT IDENTITY CHECK FAILED (expected ciutfs <" + EMAIL + ">):")
        for failure in failures:
            print("  " + failure)
        return 1
    print("Commit identity check passed: " + NAME + " <" + EMAIL + ">")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))