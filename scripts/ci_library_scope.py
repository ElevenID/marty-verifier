"""Select library tests only for a proven Rust-only PR merge."""

import os
from pathlib import Path
import subprocess

import ci_scope


LIBRARIES = {"marty-entitlements", "marty-reporting", "marty-app-storage", "marty-sync"}


def libraries(base: str, head: str, source: str, event: str) -> list[str]:
    if event != "pull_request" or not (base and head and source):
        return []
    try:
        actual = ci_scope.git("rev-list", "--parents", "-n", "1", "HEAD").decode().split()
        if actual != [head, base, source]:
            return []
        changes = ci_scope.git("diff", "--raw", "--no-renames", "-z", base, head, "--")
    except subprocess.CalledProcessError:
        return []
    if not changes:
        return []
    entries = changes.rstrip(b"\0").split(b"\0")
    selected = set()
    for change, path in zip(entries[::2], entries[1::2], strict=True):
        old, new, _, _, status = change.split()
        if (old, new, status) not in {
            (b":100644", b"100644", b"M"),
            (b":000000", b"100644", b"A"),
            (b":100644", b"000000", b"D"),
        }:
            return []
        parts = os.fsdecode(path).split("/")
        if (len(parts) < 4 or parts[0] != "crates" or parts[1] not in LIBRARIES
                or parts[2] not in {"src", "tests"} or not path.endswith(b".rs")):
            return []
        selected.add(parts[1])
    # The desktop consumer always runs in the merge queue.
    if "marty-sync" in selected:
        selected.add("marty-app-storage")
    return sorted(selected)


if __name__ == "__main__":
    packages = libraries(os.getenv("BASE_SHA"), os.getenv("GITHUB_SHA"),
                         os.getenv("SOURCE_SHA"), os.getenv("GITHUB_EVENT_NAME"))
    print("Rust PR libraries:", packages or "full workspace")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        print("packages=" + " ".join(packages), file=output)
