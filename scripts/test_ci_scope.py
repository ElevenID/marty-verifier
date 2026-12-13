"""Verify CI scope against real Git candidate history."""

from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import ci_scope


class ScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.repo = Path(scratch.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Scope fixture")
        self.git("config", "user.email", "scope@example.invalid")
        self.write("README.md")
        self.write("docs/Guide with spaces.md")
        self.write("ui/src/demo.ts")
        self.base = self.commit()
        mocking = patch.object(ci_scope, "git", self.git)
        mocking.start()
        self.addCleanup(mocking.stop)

    def git(self, *args: str) -> bytes:
        return subprocess.check_output(["git", "-C", str(self.repo), *args])

    def write(self, filename: str, value: str = "old") -> None:
        path = self.repo / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")

    def commit(self) -> str:
        self.git("add", "--all")
        self.git("commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD").decode().strip()

    def test_existing_markdown_is_scoped_on_both_paths(self) -> None:
        self.write("docs/Guide with spaces.md", "edited")
        candidate = self.commit()
        for event in ("pull_request", "merge_group"):
            with self.subTest(event=event):
                self.assertEqual(ci_scope.scope(self.base, candidate, event), "docs")
        self.assertEqual(ci_scope.scope("", candidate, "pull_request"), "full")
        self.assertEqual(ci_scope.scope(candidate, candidate, "pull_request"), "full")
        self.assertEqual(ci_scope.scope(self.base, candidate, "workflow_dispatch"), "full")

    def test_frontend_scope_keeps_protected_native_tests(self) -> None:
        self.write("README.md", "edited")
        self.write("ui/src/App.tsx")
        self.write("ui/playwright/tests/verification.spec.ts")
        (self.repo / "ui/src/demo.ts").unlink()
        candidate = self.commit()
        self.assertEqual(ci_scope.scope(self.base, candidate, "pull_request"), "frontend")
        self.assertEqual(ci_scope.scope(self.base, candidate, "merge_group"), "full")

    def test_dependency_or_native_change_uses_full_plan(self) -> None:
        for path in ("ui/pnpm-lock.yaml", "src-tauri/src/main.rs", ".github/workflows/ci.yml"):
            with self.subTest(path=path):
                self.write("ui/src/demo.ts", "edited")
                self.write(path)
                candidate = self.commit()
                self.assertEqual(ci_scope.scope(self.base, candidate, "pull_request"), "full")
                self.git("reset", "--hard", self.base)

    def test_executable_mode_changes_use_full_plan(self) -> None:
        self.git("update-index", "--chmod=+x", "README.md")
        self.git("commit", "-qm", "mode change")
        head = self.git("rev-parse", "HEAD").decode().strip()
        self.assertEqual(ci_scope.scope(self.base, head, "pull_request"), "full")

    def test_frontend_symlink_never_selects_scope(self) -> None:
        blob = self.git("rev-parse", "HEAD:README.md").decode().strip()
        self.git("update-index", "--add", "--cacheinfo", "120000", blob, "ui/src/redirect.ts")
        self.git("commit", "-qm", "symlink")
        head = self.git("rev-parse", "HEAD").decode().strip()
        self.assertEqual(ci_scope.scope(self.base, head, "pull_request"), "full")


if __name__ == "__main__":
    unittest.main()
