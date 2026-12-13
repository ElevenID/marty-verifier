"""Classify the exact tested Verifier diff for routine CI."""

import os
from pathlib import Path
import subprocess


def git(*args: str) -> bytes:
    return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL)


def scope(base: str, head: str, event: str) -> str:
    if event not in {"pull_request", "merge_group"} or not base or not head:
        return "full"
    try:
        if git("rev-parse", "HEAD").strip().decode() != head:
            return "full"
        if git("rev-parse", "HEAD^1").strip().decode() != base:
            return "full"
        changes = git("diff", "--raw", "--no-renames", "-z", base, head, "--")
    except subprocess.CalledProcessError:
        return "full"
    if not changes:
        return "full"

    mode = "docs"
    entries = changes.rstrip(b"\0").split(b"\0")
    for change, path in zip(entries[::2], entries[1::2], strict=True):
        old_mode, new_mode, _, _, status = change.split()
        file_change = (old_mode, new_mode, status)
        markdown = path == b"README.md" or (path.startswith(b"docs/") and path.endswith(b".md"))
        if markdown and file_change == (b":100644", b"100644", b"M"):
            continue

        frontend = (
            path.startswith(b"ui/src/") and path.endswith((b".ts", b".tsx", b".css"))
            or path.startswith(b"ui/playwright/") and path.endswith(b".ts")
        )
        if event == "pull_request" and frontend and file_change in {
            (b":100644", b"100644", b"M"),
            (b":000000", b"100644", b"A"),
            (b":100644", b"000000", b"D"),
        }:
            mode = "frontend"
            continue
        return "full"
    return mode


if __name__ == "__main__":
    mode = scope(os.environ.get("BASE_SHA", ""), os.environ.get("HEAD_SHA", ""),
                 os.environ.get("EVENT_NAME", ""))
    print(f"Verifier CI scope: {mode}")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        print(f"mode={mode}", file=output)
