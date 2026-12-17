#!/usr/bin/env python3
"""Exercise the small Dependabot PR selector and native publication boundary."""

import json
import os
from pathlib import Path
import subprocess
import unittest

import yaml

from test_a_bot_queue import RUNNER


ROOT = Path(__file__).resolve().parents[2]
SHA_A = "a" * 40
SHA_B = "b" * 40


def dep_pr(number=131, sha=SHA_A):
    return {
        "number": number, "state": "open", "draft": False, "auto_merge": None,
        "user": {"login": "dependabot[bot]", "type": "Bot"},
        "labels": [{"name": "dependencies"}],
        "head": {
            "ref": f"dependabot/npm_and_yarn/update-{number}", "sha": sha,
            "repo": {"owner": {"login": "hyperlight-dev"},
                     "full_name": "hyperlight-dev/lampyr"},
        },
        "base": {"ref": "main"},
    }


def ci_run(run_id=9001, sha=SHA_A, status="completed", conclusion="failure",
           path=".github/workflows/ci.yml"):
    return {
        "id": run_id, "head_sha": sha, "path": path,
        "status": status, "conclusion": conclusion,
    }


class DependabotFixerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = (ROOT / ".github/workflows/dependabot-fixer.md").read_text()
        cls.workflow = yaml.safe_load(source.split("---", 2)[1])
        cls.script = cls.workflow["jobs"]["preflight"]["steps"][0]["with"]["script"]

    def setUp(self):
        self.data = {"pulls": [dep_pr()], "runs": [ci_run()]}
        self.context = {
            "repo": {"owner": "hyperlight-dev", "repo": "lampyr"},
            "eventName": "schedule", "runNumber": 1, "payload": {},
        }

    def run_selector(self, requested="", error=None):
        result = subprocess.run(
            ["node", "-e", RUNNER],
            input=json.dumps({
                "script": self.script, "data": self.data, "context": self.context,
            }),
            env={**os.environ, "PR_NUMBER": requested},
            capture_output=True, text=True, timeout=15,
        )
        if error:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_selects_failing_ci_at_the_current_pr_head_without_scanning_comments(self):
        self.data["pulls"] = [dep_pr(130, SHA_B), dep_pr()]
        self.data["runs"] += [ci_run(9002, SHA_B, conclusion="success")]
        result = self.run_selector()
        self.assertEqual(result["outputs"], {
            "pr_number": "131", "head_ref": dep_pr()["head"]["ref"],
            "head_sha": SHA_A, "failed_run_id": "9001",
        })
        self.assertEqual([c["endpoint"] for c in result["calls"]],
                         ["pulls.list", "actions.listWorkflowRuns", "actions.listWorkflowRuns"])

    def test_automatic_runs_rotate_between_failing_prs(self):
        self.data["pulls"] = [dep_pr(), dep_pr(132, SHA_B)]
        self.data["runs"] += [ci_run(9002, SHA_B)]
        for run, expected in ((1, "131"), (2, "132"), (3, "131")):
            with self.subTest(run=run):
                self.context["runNumber"] = run
                self.assertEqual(self.run_selector()["outputs"]["pr_number"], expected)

    def test_workflow_run_requires_the_triggering_branch_and_sha(self):
        self.context["eventName"] = "workflow_run"
        self.context["payload"] = {"workflow_run": {
            "head_branch": dep_pr(132)["head"]["ref"], "head_sha": SHA_B,
        }}
        self.data["pulls"] += [dep_pr(132, SHA_B)]
        self.data["runs"] += [ci_run(9002, SHA_B)]
        self.assertEqual(self.run_selector()["outputs"]["pr_number"], "132")
        self.context["payload"]["workflow_run"]["head_sha"] = "c" * 40
        self.assertEqual(self.run_selector()["outputs"]["pr_number"], "")

    def test_excludes_unrelated_paused_or_automerging_prs(self):
        for field, value in (
            ("state", "closed"), ("draft", True),
            ("user", {"login": "other-person", "type": "User"}),
            ("user", {"login": "dependabot[bot]", "type": "User"}),
            ("labels", []),
            ("labels", [{"name": n} for n in ("dependencies", "needs-info")]),
            ("auto_merge", {"enabled_by": "maintainer"}), ("base", {"ref": "release"}),
            ("head", {"ref": "dependabot/update", "sha": SHA_A,
                      "repo": {"full_name": "fork/lampyr"}}),
            ("head", {"ref": "unrelated", "sha": SHA_A,
                      "repo": {"full_name": "hyperlight-dev/lampyr"}}),
        ):
            with self.subTest(field=field, value=value):
                pr = dep_pr()
                pr[field] = value
                self.data["pulls"] = [pr]
                self.assertEqual(self.run_selector()["outputs"]["pr_number"], "")

    def test_ignores_missing_stale_passing_or_in_progress_ci(self):
        for runs in (
            [], [ci_run(sha=SHA_B)],
            [ci_run(path=".github/workflows/other.yml")],
            [ci_run(), ci_run(9002, conclusion="success")],
            [ci_run(), ci_run(9002, status="in_progress", conclusion=None)],
        ):
            with self.subTest(runs=runs):
                self.data["runs"] = runs
                self.assertEqual(self.run_selector()["outputs"]["pr_number"], "")
        self.data["runs"] = [ci_run(conclusion="timed_out")]
        self.assertEqual(self.run_selector()["outputs"]["pr_number"], "131")

    def test_manual_selection_accepts_a_failed_job_while_other_jobs_run(self):
        self.data["runs"] = [ci_run(status="in_progress", conclusion=None)]
        self.data["jobs"] = {"9001": [{"status": "completed", "conclusion": "failure"}]}
        self.assertEqual(self.run_selector(requested="131")["outputs"]["pr_number"], "131")
        self.data["jobs"] = {}
        self.assertEqual(self.run_selector(requested="131")["outputs"]["pr_number"], "")
        self.run_selector(requested="132", error="not an eligible")
        for requested in ("0", "-1", "131; unsafe", "1.5", "9007199254740992"):
            with self.subTest(requested=requested):
                self.run_selector(requested=requested, error="positive, safe PR number")

    def test_api_errors_are_not_reported_as_an_empty_queue(self):
        for endpoint in ("pulls.list", "actions.listWorkflowRuns"):
            with self.subTest(endpoint=endpoint):
                self.data["error"] = endpoint
                self.run_selector(error="API unavailable")

    def test_native_github_policy_allows_ci_logs_without_private_reads_or_writes(self):
        lock = yaml.safe_load(
            (ROOT / ".github/workflows/dependabot-fixer.lock.yml").read_text()
        )
        gateway = next(s for s in lock["jobs"]["agent"]["steps"]
                       if s.get("id") == "start-mcp-gateway")
        policy = " ".join(gateway["run"].split())
        self.assertIn('"min-integrity": "none"', policy)
        self.assertIn('"repos": "public"', policy)
        self.assertIn('"GITHUB_READ_ONLY": "1"', policy)
        self.assertNotIn('"forcePublicRepos": false', policy)

    def test_native_publication_replaces_custom_publish_and_checkpoint_jobs(self):
        lock = yaml.safe_load(
            (ROOT / ".github/workflows/dependabot-fixer.lock.yml").read_text()
        )
        self.assertNotIn("no_change", lock["jobs"])
        publisher = lock["jobs"]["safe_outputs"]
        self.assertIn("preflight", publisher["needs"])
        self.assertIn("needs.detection.result == 'success'", publisher["if"])
        self.assertFalse(any(s.get("name") == "Recheck PR before publishing"
                             for s in publisher["steps"]))
        step = next(s for s in publisher["steps"] if s.get("id") == "process_safe_outputs")
        config = json.loads(step["env"]["GH_AW_SAFE_OUTPUTS_HANDLER_CONFIG"])[
            "push_to_pull_request_branch"]
        self.assertEqual(config["target"], "${{ needs.preflight.outputs.pr_number }}")
        self.assertEqual(config["required_author"], "app/dependabot")
        self.assertEqual(config["required_labels"], ["dependencies"])
        self.assertEqual(config["protected_files_policy"], "allowed")
        self.assertIn("scripts/tests/test_preview_workflow.py", config["allowed_files"])
        self.assertFalse(config.get("allow_workflows", False))
        env = {**lock.get("env", {}), **publisher.get("env", {}), **step.get("env", {})}
        self.assertFalse(env.get("GH_AW_CI_TRIGGER_TOKEN"))

    def test_trusted_setup_precedes_the_pinned_pr_checkout(self):
        lock = yaml.safe_load(
            (ROOT / ".github/workflows/dependabot-fixer.lock.yml").read_text()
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
        self.assertFalse(any(value == "write" for scope, value in agent["permissions"].items()
                             if scope != "copilot-requests"))


if __name__ == "__main__":
    unittest.main()
