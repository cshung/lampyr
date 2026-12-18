#!/usr/bin/env python3
"""Check the small A-Bot PR selector and trusted tool-setup boundary."""

import json
import os
from pathlib import Path
import shlex
import subprocess
import unittest

import yaml

from test_a_bot_queue import RUNNER


ROOT = Path(__file__).resolve().parents[2]


def pull(number=143):
    return {
        "number": number, "state": "open", "draft": True, "auto_merge": None,
        "title": "[a-bot] Fix a reproduced bug",
        "user": {"login": "github-actions[bot]", "type": "Bot"},
        "labels": [{"name": "a-bot-fix"}, {"name": "automation"}],
        "head": {
            "sha": "a" * 40, "ref": f"a-bot/issue-{number}",
            "repo": {"full_name": "hyperlight-dev/lampyr"},
        },
        "base": {"ref": "main"},
    }


class FinisherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = (ROOT / ".github/workflows/a-bot-pr-finisher.md").read_text()
        workflow = yaml.safe_load(source.split("---", 2)[1])
        cls.script = workflow["jobs"]["preflight"]["steps"][0]["with"]["script"]

    def run_selector(self, pulls=None, requested="", run_number=1, api_error=False, error=None):
        result = subprocess.run(
            ["node", "-e", RUNNER],
            input=json.dumps({
                "script": self.script,
                "data": {"pulls": [pull()] if pulls is None else pulls,
                         "error": "pulls.list" if api_error else None},
                "context": {
                    "repo": {"owner": "hyperlight-dev", "repo": "lampyr"},
                    "runNumber": run_number,
                },
            }),
            env={**os.environ, "PR_NUMBER": requested},
            capture_output=True, text=True,
        )
        if error:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_selects_and_pins_an_a_bot_draft_using_only_the_pr_list(self):
        result = self.run_selector()
        self.assertEqual(result["outputs"], {
            "pr_number": "143", "head_sha": "a" * 40, "head_ref": "a-bot/issue-143",
        })
        self.assertEqual([c["endpoint"] for c in result["calls"]], ["pulls.list"])

    def test_automatic_runs_rotate_without_review_scanning_or_checkpoints(self):
        for run, expected in ((1, "143"), (2, "144"), (3, "143")):
            with self.subTest(run=run):
                result = self.run_selector([pull(), pull(144)], run_number=run)
                self.assertEqual(result["outputs"]["pr_number"], expected)
        result = self.run_selector([])
        self.assertEqual(result["outputs"]["pr_number"], "")
        self.assertTrue(result["notices"])

    def test_manual_selection_still_requires_an_eligible_a_bot_pr(self):
        result = self.run_selector([pull(), pull(144)], requested="144")
        self.assertEqual(result["outputs"]["pr_number"], "144")
        self.run_selector(requested="144", error="not an eligible")
        for value in ("0", "-1", "143; unsafe", "1.5", "9007199254740992"):
            with self.subTest(value=value):
                self.run_selector(requested=value, error="positive, safe PR number")

    def test_unrelated_paused_or_automerging_prs_are_not_selected(self):
        for field, value in (
            ("state", "closed"), ("user", {"login": "other-person", "type": "User"}),
            ("title", "An unrelated PR"), ("labels", [{"name": "a-bot-fix"}]),
            ("labels", [{"name": n} for n in ("a-bot-fix", "automation", "needs-info")]),
            ("auto_merge", {"enabled_by": "maintainer"}), ("base", {"ref": "release"}),
            ("head", {"ref": "a-bot/issue-143", "repo": {"full_name": "fork/lampyr"}}),
            ("head", {"ref": "another-branch", "repo": {"full_name": "hyperlight-dev/lampyr"}}),
        ):
            with self.subTest(field=field):
                candidate = pull()
                candidate[field] = value
                self.assertEqual(self.run_selector([candidate])["outputs"]["pr_number"], "")

    def test_api_errors_are_not_reported_as_an_empty_queue(self):
        self.run_selector(api_error=True, error="API unavailable")

    def test_compiled_repair_permissions_allow_guarded_commits(self):
        for name in ("a-bot-pr-finisher", "dependabot-fixer"):
            with self.subTest(workflow=name):
                lock = yaml.safe_load(
                    (ROOT / f".github/workflows/{name}.lock.yml").read_text()
                )
                run = next(s["run"] for s in lock["jobs"]["agent"]["steps"]
                           if "copilot_harness.cjs" in s.get("run", ""))
                command = next(token for token in shlex.split(run, comments=True)
                               if "copilot_harness.cjs" in token)
                args = shlex.split(command, comments=True)
                allowed = {value for flag, value in zip(args, args[1:])
                           if flag == "--allow-tool"}
                self.assertIn("shell(test)", allowed)
                self.assertIn("shell(git commit:*)", allowed)
                self.assertNotIn("shell(*)", allowed)
                self.assertNotIn("--allow-all-tools", args)

    def test_native_integrity_filter_trusts_copilot_review_identities(self):
        lock = yaml.safe_load(
            (ROOT / ".github/workflows/a-bot-pr-finisher.lock.yml").read_text()
        )
        steps = lock["jobs"]["agent"]["steps"]
        parser = next(s for s in steps if s.get("id") == "parse-guard-vars")
        self.assertEqual(set(parser["env"]["GH_AW_TRUSTED_USERS_EXTRA"].split(",")), {
            "copilot-pull-request-reviewer", "copilot-pull-request-reviewer[bot]",
        })
        gateway = next(s for s in steps if s.get("id") == "start-mcp-gateway")
        policy = " ".join(gateway["run"].split())
        self.assertIn('"min-integrity": "approved"', policy)
        self.assertIn('"repos": "public"', policy)
        self.assertIn('"trusted-users": ${GH_AW_GUARD_TRUSTED_USERS}', policy)

    def test_publication_allows_only_the_requested_readme_exceptions(self):
        lock = yaml.safe_load(
            (ROOT / ".github/workflows/a-bot-pr-finisher.lock.yml").read_text()
        )
        step = next(s for s in lock["jobs"]["safe_outputs"]["steps"]
                    if s.get("id") == "process_safe_outputs")
        config = json.loads(step["env"]["GH_AW_SAFE_OUTPUTS_HANDLER_CONFIG"])[
            "push_to_pull_request_branch"]
        self.assertEqual(config.get("protected_files_path_exclude"),
                         ["README.md", "tests/router-e2e/README.md"])
        self.assertEqual(config["protected_files_policy"], "blocked")
        self.assertTrue(config["protect_top_level_dot_folders"])
        self.assertTrue({"README.md", "go.mod", "AGENTS.md"} <= set(config["protected_files"]))

    def test_native_failure_issues_use_default_footers(self):
        lock = yaml.safe_load(
            (ROOT / ".github/workflows/a-bot-pr-finisher.lock.yml").read_text()
        )
        conclusion = lock["jobs"]["conclusion"]
        step = next(s for s in conclusion["steps"] if s.get("name") == "Handle agent failure")
        env = {**lock.get("env", {}), **conclusion.get("env", {}), **step.get("env", {})}
        self.assertEqual(env["GH_AW_FAILURE_REPORT_AS_ISSUE"], "true")
        self.assertEqual(env["GH_AW_CODE_PUSH_FAILURE_COUNT"],
                         "${{ needs.safe_outputs.outputs.code_push_failure_count }}")
        messages = json.loads(env.get("GH_AW_SAFE_OUTPUT_MESSAGES", "{}"))
        for kind in ("agentFailureIssue", "agentFailureComment"):
            with self.subTest(kind=kind):
                self.assertNotIn(kind, messages)

    def test_publication_cannot_use_an_extra_ci_trigger_token(self):
        lock = yaml.safe_load(
            (ROOT / ".github/workflows/a-bot-pr-finisher.lock.yml").read_text()
        )
        publisher = lock["jobs"]["safe_outputs"]
        step = next(s for s in publisher["steps"] if s.get("id") == "process_safe_outputs")
        env = {**lock.get("env", {}), **publisher.get("env", {}), **step.get("env", {})}
        self.assertFalse(env.get("GH_AW_CI_TRIGGER_TOKEN"),
                         "Finisher publication must not receive a CI-trigger token")

    def test_compiled_setup_uses_trusted_files_before_attaching_pr_code(self):
        lock = yaml.safe_load(
            (ROOT / ".github/workflows/a-bot-pr-finisher.lock.yml").read_text()
        )
        agent = lock["jobs"]["agent"]
        steps = agent["steps"]
        checkout = next(s for s in steps if "actions/checkout@" in s.get("uses", ""))
        self.assertEqual(checkout["with"]["ref"], "${{ github.sha }}")
        self.assertFalse(checkout["with"]["persist-credentials"])
        setup = next(s for s in steps if s.get("name") == "Install Python test dependencies")
        attach = next(s for s in steps if s.get("name") ==
                      "Attach the selected PR branch at its pinned revision")
        self.assertLess(steps.index(setup), steps.index(attach))
        fetch = next(s for s in steps if s.get("name") == "Fetch additional refs")
        self.assertIn("+refs/heads/${{ needs.preflight.outputs.head_ref }}:",
                      "\n".join(fetch["env"].values()))
        self.assertFalse(any(value == "write" for scope, value in agent["permissions"].items()
                             if scope != "copilot-requests"))


if __name__ == "__main__":
    unittest.main()
