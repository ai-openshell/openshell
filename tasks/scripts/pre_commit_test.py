# SPDX-License-Identifier: Apache-2.0

"""Exercise pre-commit selection against real Git indexes."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("pre_commit.py")


class PreCommitTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.env = os.environ.copy()
        # A hook can run these tests with its own repository/index in the env.
        for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
            self.env.pop(name, None)
        self.git("init", "-q")

    def git(self, *args):
        return subprocess.run(
            ["git", *args],
            cwd=self.root,
            env=self.env,
            check=True,
            capture_output=True,
        )

    def stage(self, path):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("example\n")
        self.git("add", "--", path)

    def commit(self):
        self.git(
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
            "commit",
            "-qm",
            "test fixture",
        )

    def run_selector(self, *args):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            text=True,
        )

    def selected(self, *args):
        result = self.run_selector("--dry-run", *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return set(result.stdout.removeprefix("Pre-commit tasks: ").split())

    def test_markdown_only_initial_commit_skips_other_languages(self):
        self.stage("rfc/design with spaces.md")
        self.env["STAGED"] = "crates/example/src/lib.rs"
        self.assertEqual(self.selected(), {"markdown:format", "markdown:lint"})

    @unittest.skipIf(os.name == "nt", "Windows filenames cannot contain newlines")
    def test_newline_in_filename_preserves_path_boundaries(self):
        self.stage("rfc/design\nwith newline.md")
        self.assertEqual(self.selected(), {"markdown:format", "markdown:lint"})

    def test_rust_source_selects_rust_checks(self):
        self.stage("crates/example/src/lib.rs")
        self.assertEqual(
            self.selected(),
            {
                "license:check",
                "rust:format",
                "rust:format:check",
                "rust:lockfiles:check",
                "rust:lint",
            },
        )

    def test_manifests_and_lockfiles_select_rust_checks(self):
        for path in ("Cargo.toml", "Cargo.lock", "tests/testkit/Cargo.toml"):
            with self.subTest(path=path):
                self.stage(path)
                self.assertIn("rust:lint", self.selected())
                self.assertNotIn("pre-commit:full", self.selected())

    def test_mixed_python_and_markdown_selects_union(self):
        self.stage("tasks/scripts/example.py")
        self.stage("docs/example.mdx")
        self.assertEqual(
            self.selected(),
            {
                "license:check",
                "python:format",
                "python:format:check",
                "python:lint",
                "markdown:format",
                "markdown:lint",
            },
        )

    def test_chart_readme_also_requires_helm_checks(self):
        self.stage("deploy/helm/openshell/README.md")
        self.assertEqual(
            self.selected(),
            {
                "license:check",
                "helm:lint",
                "helm:docs:check",
                "markdown:format",
                "markdown:lint",
            },
        )

    def test_chart_template_selects_helm_checks(self):
        self.stage("deploy/helm/openshell/templates/deployment.yaml")
        self.assertEqual(
            self.selected(),
            {
                "license:check",
                "helm:lint",
                "helm:docs:check",
            },
        )

    def test_proto_selects_generated_code_consumers(self):
        self.stage("proto/openshell.proto")
        self.assertEqual(
            self.selected(),
            {
                "license:check",
                "proto:lint",
                "rust:format",
                "rust:format:check",
                "rust:lockfiles:check",
                "rust:lint",
                "python:format",
                "python:format:check",
                "python:lint",
            },
        )

    def test_shared_and_unknown_inputs_fall_back_to_full(self):
        for path in (
            "tasks/ci.toml",
            "mise.toml",
            "rust-toolchain.toml",
            ".cargo/config.toml",
            "pyproject.toml",
            ".markdownlint-cli2.jsonc",
            "tasks/scripts/pre_commit.py",
            "scripts/update_license_headers.py",
            "tasks/scripts/check_cargo_lockfile_alignment.py",
            "scripts/lint-mermaid/lint-mermaid.mjs",
            "buf.yaml",
            "unknown.xyz",
        ):
            with self.subTest(path=path):
                self.git("read-tree", "--empty")
                self.stage(path)
                self.assertEqual(self.selected(), {"pre-commit:full"})

    def test_rename_considers_old_and_new_paths(self):
        self.stage("old.rs")
        self.commit()
        self.git("mv", "old.rs", "new.md")
        self.assertIn("rust:lint", self.selected())
        self.assertIn("markdown:lint", self.selected())

    def test_deleted_file_still_selects_its_area(self):
        self.stage("deleted.rs")
        self.commit()
        self.git("rm", "deleted.rs")
        self.assertIn("rust:lint", self.selected())

    def test_unstaged_changes_do_not_select_checks(self):
        self.stage("README.md")
        (self.root / "unstaged.rs").write_text("example\n")
        self.assertEqual(self.selected(), {"markdown:format", "markdown:lint"})

    def test_empty_index_runs_no_checks(self):
        result = self.run_selector()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("No staged changes", result.stdout)

    def test_full_override_even_with_empty_index(self):
        self.assertEqual(self.selected("--full"), {"pre-commit:full"})

    def test_git_failure_does_not_silently_skip_checks(self):
        self.env["GIT_INDEX_FILE"] = str(self.root / "bad-index")
        (self.root / "bad-index").write_text("not a Git index")
        result = self.run_selector("--dry-run")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("index", result.stderr)

    @unittest.skipUnless(shutil.which("mise"), "mise is required for task execution")
    def test_selected_tasks_execute_through_mise_and_failures_propagate(self):
        self.stage("README.md")
        self.env["MISE_TRUSTED_CONFIG_PATHS"] = str(self.root)
        config = self.root / "mise.toml"
        config.write_text("""
[tasks."markdown:format"]
run = "git config --file format-ran fixture.ran yes"
[tasks."markdown:lint"]
run = "git config --file lint-ran fixture.ran yes"
""")
        result = self.run_selector()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.git("config", "--file", "format-ran", "fixture.ran").stdout,
            b"yes\n",
        )
        self.assertEqual(
            self.git("config", "--file", "lint-ran", "fixture.ran").stdout,
            b"yes\n",
        )

        config.write_text("""
[tasks."markdown:format"]
run = "git config --file format-ran fixture.ran yes"
[tasks."markdown:lint"]
run = "exit 7"
""")
        result = self.run_selector()
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
