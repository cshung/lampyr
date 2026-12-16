#!/usr/bin/env python3
"""Check when documentation and workflow changes can avoid application tests."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]


class CodeChangesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.jobs = yaml.safe_load(
            (ROOT / ".github/workflows/ci.yml").read_text()
        )["jobs"]
        cls.script = next(
            step["run"] for step in cls.jobs["changes"]["steps"]
            if step.get("id") == "filter"
        )

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name) / "repo"
        self.repo.mkdir()
        self.output = Path(self.temp.name) / "output"
        self.git("init", "--quiet")
        self.git("config", "gc.auto", "0")
        self.git("config", "maintenance.auto", "false")
        self.git("config", "user.name", "CI test")
        self.git("config", "user.email", "ci@example.invalid")
        self.write("tracked.txt")
        self.base = self.commit()

    def git(self, *args):
        return subprocess.check_output(
            ["git", *args], cwd=self.repo, text=True, stderr=subprocess.PIPE
        ).strip()

    def write(self, name):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("fixture\n")

    def commit(self):
        self.git("add", "--all")
        self.git(
            "-c", "commit.gpgsign=false", "commit",
            "--quiet", "--allow-empty", "-m", "fixture",
        )
        return self.git("rev-parse", "HEAD")

    def merge(self):
        parent = self.git("rev-parse", "HEAD")
        head = self.commit()
        self.git("checkout", "--quiet", "--detach", parent)
        self.git(
            "-c", "commit.gpgsign=false", "merge",
            "--quiet", "--no-ff", "--no-edit", head,
        )

    def check(self, expected, event="pull_request"):
        self.output.write_text("")
        result = subprocess.run(
            ["bash", "-euo", "pipefail", "-c", self.script],
            cwd=self.repo,
            env={
                **os.environ, "EVENT_NAME": event, "BASE_SHA": self.base,
                "GITHUB_OUTPUT": str(self.output),
            },
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.output.read_text(), f"code={str(expected).lower()}\n"
        )
        return result

    def test_agentic_files_do_not_run_full_ci(self):
        for name in (
            ".github/workflows/unbloat-docs.md",
            ".github/workflows/unbloat-docs.lock.yml",
            ".github/workflows/agentics-maintenance.yml",
            ".github/workflows/shared/common.md",
            ".github/workflows/page with spaces\nand a newline.md",
            ".github/aw/actions-lock.json",
        ):
            self.write(name)
        self.merge()
        self.check(False)

    def test_code_and_mixed_changes_run_full_ci(self):
        for name in (
            "app.go", ".github/workflows/ci.yml",
            ".github/workflows/release.yml",
            ".github/workflows/ordinary-maintenance.yml",
        ):
            with self.subTest(name=name):
                self.write(name)
                self.write("docs/guide.md")
                self.write(".github/workflows/unbloat-docs.md")
                self.merge()
                self.check(True)

    def test_markdown_only_changes_do_not_run_full_ci(self):
        for name in (
            "README.md", "docs/cli/scaffold.md", "helper/README.md",
            "docs/page with spaces\nand a newline.md",
        ):
            with self.subTest(name=name):
                self.write(name)
                self.merge()
                self.check(False)

    def test_executable_markdown_and_test_fixtures_run_full_ci(self):
        for name in (
            "docs/walkthrough.md", "tests/cli/runtime.md", "cli/tests/fixture.md",
        ):
            with self.subTest(name=name):
                self.write(name)
                self.merge()
                self.check(True)

    def test_deletions_check_the_removed_path(self):
        for name, expected in (("docs/guide.md", False), ("old.go", True)):
            with self.subTest(name=name):
                self.write(name)
                self.commit()
                (self.repo / name).unlink()
                self.merge()
                self.check(expected)

    def test_renames_check_both_paths(self):
        for old, new, expected in (
            ("app.go", ".github/workflows/app.md", True),
            (".github/workflows/before.md", "docs/after.md", False),
            (".github/workflows/old.md", ".github/workflows/new.md", False),
            ("docs/guide.md", "guide.go", True),
            ("tests/cli/intent.md", "docs/intent.md", True),
            ("docs/old.md", "docs/new.md", False),
        ):
            with self.subTest(old=old, new=new):
                self.write(old)
                self.commit()
                (self.repo / new).parent.mkdir(parents=True, exist_ok=True)
                (self.repo / old).rename(self.repo / new)
                self.merge()
                self.check(expected)

    def test_pr_merge_excludes_changes_already_in_the_tested_base(self):
        self.write("unrelated.go")
        self.commit()
        self.write(".github/workflows/unbloat-docs.md")
        self.merge()
        shallow = Path(self.temp.name) / "shallow"
        self.git("clone", "--quiet", "--depth=2", self.repo.as_uri(), str(shallow))
        self.repo = shallow
        self.check(False)

    def test_pushes_and_manual_runs_always_run_full_ci(self):
        self.write(".github/workflows/unbloat-docs.md")
        self.merge()
        for event in ("push", "workflow_dispatch"):
            with self.subTest(event=event):
                self.check(True, event)

    def test_missing_merge_empty_diff_and_git_errors_run_full_ci(self):
        self.assertIn("::warning::", self.check(True).stdout)
        self.merge()
        self.check(True)
        tree = self.git("rev-parse", "HEAD^1^{tree}")
        (self.repo / ".git/objects" / tree[:2] / tree[2:]).unlink()
        self.assertIn("::warning::", self.check(True).stdout)

    def test_all_heavy_jobs_are_gated_and_required(self):
        gate = self.jobs["ci-passed"]
        self.assertEqual(gate["if"], "always()")
        self.assertCountEqual(gate["needs"], self.jobs.keys() - {"ci-passed"})

        def gated(name):
            job = self.jobs[name]
            needs = job.get("needs", [])
            if needs == "changes":
                self.assertEqual(job["if"], "needs.changes.outputs.code == 'true'")
                return True
            self.assertNotIn("if", job)
            return any(gated(parent) for parent in needs)

        for name in self.jobs.keys() - {
            "changes", "no-skipped-tests", "typos", "ci-passed"
        }:
            with self.subTest(job=name):
                self.assertTrue(gated(name))

    def test_required_gate_checks_results_for_both_paths(self):
        script = self.jobs["ci-passed"]["steps"][0]["run"]
        light = {"changes", "no-skipped-tests", "typos"}
        for code, heavy_result, failed, expected in (
            ("false", "skipped", None, True),
            ("true", "success", None, True),
            ("true", "skipped", None, False),
            ("false", "success", None, False),
            ("false", "cancelled", None, False),
            ("true", "failure", None, False),
            ("false", "skipped", "changes", False),
            ("false", "skipped", "typos", False),
            ("true", "success", "no-skipped-tests", False),
            ("true", "success", "azure-guest", False),
            ("", "skipped", None, False),
        ):
            with self.subTest(code=code, heavy=heavy_result, failed=failed):
                needs = {
                    name: {"result": "success" if name in light else heavy_result}
                    for name in self.jobs["ci-passed"]["needs"]
                }
                needs["changes"]["outputs"] = {"code": code}
                if failed:
                    needs[failed]["result"] = "failure"
                result = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", script],
                    env={**os.environ, "NEEDS": json.dumps(needs)},
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode == 0, expected, result.stderr)


if __name__ == "__main__":
    unittest.main()
