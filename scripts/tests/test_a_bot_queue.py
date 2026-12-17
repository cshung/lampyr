#!/usr/bin/env python3
"""Exercise the actual queue selector and publisher gate without GitHub writes."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
RUNNER = r"""
const fs = require("node:fs");
const input = JSON.parse(fs.readFileSync(0, "utf8"));
const data = input.data;
const calls = [];
const outputs = {};
const notices = [];
const warnings = [];
const method = name => Object.assign(() => {
  throw new Error("Expected paginated API: " + name);
}, { endpoint: name });
const getCounts = {};
const github = {
  rest: {
    issues: {
      listForRepo: method("issues.listForRepo"),
      listComments: method("issues.listComments"),
      createComment: async params => {
        calls.push({ endpoint: "issues.createComment", ...params });
        if (data.error === "issues.createComment") throw new Error("API unavailable");
        const comment = { body: params.body, user: { login: "github-actions[bot]" } };
        (data.comments ??= []).push(comment);
        return { data: comment };
      },
      removeLabel: async params => {
        calls.push({ endpoint: "issues.removeLabel", ...params });
        if (data.error === "issues.removeLabel") throw new Error("API unavailable");
        const issue = data.issues.find(i => i.number === params.issue_number);
        issue.labels = issue.labels.filter(l => (l.name ?? l) !== params.name);
        return { data: issue.labels };
      },
      get: async params => {
        calls.push({ endpoint: "issues.get", ...params });
        if (data.error === "issues.get") throw new Error("API unavailable");
        const n = params.issue_number;
        const count = getCounts[n] ?? 0;
        getCounts[n] = count + 1;
        const issue = count && data.fresh?.[n] ||
          data.issues.find(i => i.number === n);
        if (!issue) throw new Error("Issue not found");
        return { data: issue };
      }
    },
    pulls: { list: method("pulls.list") },
    actions: {
      listJobsForWorkflowRun: method("actions.listJobsForWorkflowRun"),
      listWorkflowRuns: async params => {
        calls.push({ endpoint: "actions.listWorkflowRuns", ...params });
        if (data.error === "actions.listWorkflowRuns") throw new Error("API unavailable");
        const runs = (data.runs ?? []).filter(r =>
          r.head_sha === params.head_sha && r.path === `.github/workflows/${params.workflow_id}`);
        return { data: { workflow_runs: runs.sort((a, b) => b.id - a.id).slice(0, params.per_page) } };
      }
    },
    repos: {
      getBranch: async params => {
        calls.push({ endpoint: "repos.getBranch", ...params });
        if (data.error === "repos.getBranch") throw new Error("API unavailable");
        if ((data.branches ?? []).includes(params.branch)) return { data: {} };
        throw Object.assign(new Error("Not found"), { status: 404 });
      }
    }
  },
  paginate: async (method, params) => {
    calls.push({ endpoint: method.endpoint, ...params });
    if (data.error === method.endpoint) throw new Error("API unavailable");
    switch (method.endpoint) {
      case "pulls.list":
        return data.pulls.filter(pr =>
          (params.state === "all" || pr.state === params.state) &&
          (!params.head ||
            params.head === `${pr.head.repo.owner.login}:${pr.head.ref}`));
      case "issues.listForRepo": return data.issues;
      case "issues.listComments": return data.comments ?? [];
      case "actions.listJobsForWorkflowRun": return (data.jobs ?? {})[params.run_id] ?? [];
      default: throw new Error("Unexpected API");
    }
  }
};
const core = {
  setOutput: (name, value) => { outputs[name] = value; },
  notice: message => notices.push(message),
  warning: message => warnings.push(message)
};
const AsyncFunction = Object.getPrototypeOf(async function(){}).constructor;
const result = () => JSON.stringify({ outputs, notices, warnings, calls, data });
new AsyncFunction("github", "context", "core", "require", input.script)(
  github, input.context, core, require
).then(
  () => console.log(result()),
  error => { console.log(result()); console.error(error.message); process.exitCode = 1; }
);
"""


def issue(number=7, labels=("a-bot",), **kwargs):
    return {
        "number": number, "state": "open",
        "labels": [{"name": label} for label in labels], **kwargs,
    }


def pull(branch="a-bot/issue-7", labels=(), state="open", owner="hyperlight-dev"):
    return {
        "state": state, "labels": [{"name": label} for label in labels],
        "head": {
            "ref": branch,
            "repo": {"owner": {"login": owner}, "full_name": f"{owner}/lampyr"},
        },
    }


class QueueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = (ROOT / ".github/workflows/a-bot-issues.md").read_text()
        cls.workflow = yaml.safe_load(source.split("---", 2)[1])
        cls.script = cls.workflow["jobs"]["issue_queue"]["steps"][0]["with"]["script"]
        cls.publisher = cls.workflow["safe-outputs"]["steps"][0]["with"]["script"]
        completion = cls.workflow["jobs"].get("no_change", {}).get("steps", [])
        cls.completion = completion[0]["with"]["script"] if completion else "return;"

    def setUp(self):
        self.data = {
            "issues": [issue()], "pulls": [],
        }
        self.context = {
            "repo": {"owner": "hyperlight-dev", "repo": "lampyr"},
            "actor": "jsturtevant", "eventName": "schedule", "payload": {}, "runId": 123,
        }

    def run_queue(self, phase="select", selected="7", error=None):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "agent_output.json"
            output.write_text(json.dumps(self.data.get("output", {"items": []})))
            result = subprocess.run(
                ["node", "-e", RUNNER],
                input=json.dumps({
                    "script": self.completion if phase == "complete" else (
                        self.publisher if phase == "publish" else self.script
                    ),
                    "data": self.data, "context": self.context,
                }),
                env={
                    **os.environ, "QUEUE_PHASE": phase,
                    "QUEUE_ISSUE": selected if phase in ("publish", "complete") else str(
                        self.context["payload"].get("issue", {}).get("number") or
                        self.context["payload"].get("inputs", {}).get("issue_number", "")
                    ),
                    "GH_AW_AGENT_OUTPUT": "" if self.data.get("missing_output") else str(output),
                    "AGENT_OUTPUT": output.read_text(),
                },
                capture_output=True, text=True,
            )
        state = json.loads(result.stdout)
        self.data = state["data"]
        if error:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        return state

    def selected(self, expected, **kwargs):
        result = self.run_queue(**kwargs)
        self.assertEqual(result["outputs"]["issue_number"], expected)
        return result

    def test_schedule_selects_oldest_eligible_issue(self):
        self.data["issues"] = [
            issue(1, ("a-bot", "needs-info")), issue(2, ()), issue(3), issue(),
        ]
        self.data["pulls"] = [pull("a-bot/issue-3", state="closed")]
        self.selected("7")

    def test_completed_noop_advances_the_queue_and_can_be_requeued(self):
        self.data["issues"].append(issue(8))
        self.selected("7")
        self.data["output"] = {
            "items": [{"type": "noop", "message": "The requested behavior is already covered."}],
        }
        self.selected("7", phase="publish")
        self.run_queue(phase="complete")
        self.selected("8")
        self.assertIn("already covered", self.data["comments"][0]["body"])
        self.assertEqual(len(self.data["comments"]), 1)
        self.data["issues"][0]["labels"].append({"name": "a-bot"})
        self.selected("7")

    def test_completion_retries_without_duplicating_its_comment(self):
        self.data["output"] = {"items": [{"type": "noop", "message": "Already implemented."}]}
        self.data["comments"] = [{
            "body": "<!-- a-bot-no-change:123 -->", "user": {"login": "outside-contributor"},
        }]
        self.data["error"] = "issues.removeLabel"
        self.run_queue(phase="complete", error="API unavailable")
        self.assertIn({"name": "a-bot"}, self.data["issues"][0]["labels"])
        self.assertEqual(len(self.data["comments"]), 2)
        del self.data["error"]
        result = self.run_queue(phase="complete")
        self.assertEqual(len(self.data["comments"]), 2)
        self.assertEqual(self.data["issues"][0]["labels"], [])
        self.assertFalse(any(c["endpoint"] == "issues.createComment" for c in result["calls"]))

    def test_completion_errors_leave_the_issue_queued(self):
        for endpoint in ("issues.get", "issues.listComments", "issues.createComment"):
            with self.subTest(endpoint=endpoint):
                self.data["output"] = {"items": [{"type": "noop", "message": "Already implemented."}]}
                self.data["error"] = endpoint
                self.run_queue(phase="complete", error="API unavailable")
                self.assertIn({"name": "a-bot"}, self.data["issues"][0]["labels"])
                self.assertFalse(self.data.get("comments"))

    def test_completion_preserves_changed_issue_eligibility(self):
        self.data["output"] = {"items": [{"type": "noop", "message": "Already implemented."}]}
        for candidate in (
            issue(labels=("a-bot", "needs-info")), issue(state="closed"),
            issue(labels=()), issue(pull_request={"url": "untrusted"}),
        ):
            with self.subTest(candidate=candidate):
                self.data["issues"] = [candidate]
                result = self.run_queue(phase="complete")
                self.assertEqual(self.data["issues"][0], candidate)
                self.assertFalse(self.data.get("comments"))
                self.assertTrue(result["notices"])

    def test_completion_requires_an_exclusive_noop_and_reason(self):
        for items in (
            [], [{"type": "noop"}], [{"type": "noop", "message": " "}],
            [{"type": "noop", "message": "Done"}, {"type": "add_labels"}],
        ):
            with self.subTest(items=items):
                self.data["output"] = {"items": items}
                self.run_queue(phase="complete", error="requires one noop with a reason")
                self.assertIn({"name": "a-bot"}, self.data["issues"][0]["labels"])

    def test_completion_only_runs_after_successful_agent_and_publication(self):
        lock = yaml.safe_load(
            (ROOT / ".github/workflows/a-bot-issues.lock.yml").read_text()
        )
        completion = lock["jobs"]["no_change"]
        self.assertTrue({"issue_queue", "agent", "safe_outputs"}.issubset(completion["needs"]))
        condition = completion["if"]
        self.assertIn("needs.agent.result == 'success' &&", condition)
        self.assertIn("needs.safe_outputs.result == 'success' &&", condition)
        self.assertIn("needs.agent.outputs.output_types == 'noop'", condition)
        step = next(s for s in completion["steps"] if s.get("name") == "Complete a no-change issue")
        self.assertEqual(step["with"]["script"], self.completion)
        self.assertEqual(step["env"], {
            "QUEUE_ISSUE": "${{ needs.issue_queue.outputs.issue_number }}",
            "AGENT_OUTPUT": "${{ needs.agent.outputs.output }}",
        })

    def test_label_events_require_the_right_change(self):
        condition = (
            "github.event_name != 'issues' || "
            "(github.event.action == 'labeled' && github.event.label.name == 'a-bot') || "
            "(github.event.action == 'unlabeled' && github.event.label.name == 'needs-info')"
        )
        self.assertEqual(self.workflow["jobs"]["issue_queue"]["if"], condition)
        lock = yaml.safe_load(
            (ROOT / ".github/workflows/a-bot-issues.lock.yml").read_text()
        )
        self.assertIn(condition, lock["jobs"]["issue_queue"]["if"])
        self.context.update(eventName="issues", payload={
            "action": "labeled", "label": {"name": "a-bot"}, "issue": issue(),
        })
        self.selected("7")

    def test_dispatch_validates_input_and_cannot_bypass_authorization(self):
        self.context.update(eventName="workflow_dispatch", payload={
            "inputs": {"issue_number": "7"},
        })
        self.selected("7")
        for value in ("0", "-1", "7; echo unsafe", "1.5", "9007199254740992"):
            with self.subTest(value=value):
                self.context["payload"]["inputs"]["issue_number"] = value
                self.run_queue(error="Expected a positive, safe issue number")
        self.context["payload"]["inputs"]["issue_number"] = ""
        self.selected("7")
        self.data["issues"][0] = issue(labels=())
        self.selected("")

    def test_cap_counts_labels_and_branch_prefix_and_gates_publication(self):
        self.data["pulls"] = [
            pull("renamed-one", ("a-bot-fix",)), pull("a-bot/issue-2"),
        ]
        self.selected("7")
        self.data["pulls"].append(pull("a-bot/issue-3", ("a-bot-fix",)))
        self.selected("")
        self.run_queue(phase="publish", error="three-PR queue is full")
        self.data["pulls"][-1]["state"] = "closed"
        self.selected("7", phase="publish")

    def test_unrelated_fork_branches_do_not_exhaust_the_queue(self):
        self.data["pulls"] = [
            pull(f"a-bot/issue-{n}", owner="outside-contributor")
            for n in range(1, 4)
        ]
        self.selected("7")
        self.selected("7", phase="publish")

    def test_failures_cannot_publish_unrelated_tracking_issues(self):
        lock = yaml.safe_load(
            (ROOT / ".github/workflows/a-bot-issues.lock.yml").read_text()
        )
        conclusion = lock["jobs"]["conclusion"]
        self.assertNotEqual(conclusion["permissions"].get("issues"), "write")
        report_flags = [
            step["env"]["GH_AW_FAILURE_REPORT_AS_ISSUE"]
            for step in conclusion["steps"]
            if "GH_AW_FAILURE_REPORT_AS_ISSUE" in step.get("env", {})
        ]
        self.assertTrue(report_flags)
        self.assertEqual(set(report_flags), {"false"})

    def test_blocked_compiler_cannot_publish_unrelated_tracking_issues(self):
        lock = yaml.safe_load(
            (ROOT / ".github/workflows/a-bot-issues.lock.yml").read_text()
        )
        activation = lock["jobs"]["activation"]
        self.assertNotEqual(activation["permissions"].get("issues"), "write")
        flags = [
            step["env"]["GH_AW_BLOCKED_VERSION_REPORT_AS_ISSUE"]
            for step in activation["steps"]
            if "GH_AW_BLOCKED_VERSION_REPORT_AS_ISSUE" in step.get("env", {})
        ]
        self.assertTrue(flags)
        self.assertEqual(set(flags), {"false"})

    def test_partial_publication_reserves_branch_without_starving_next_issue(self):
        self.data["branches"] = ["a-bot/issue-7"]
        self.data["issues"].append(issue(8))
        result = self.selected("8")
        self.assertTrue(any("a-bot/issue-7" in warning for warning in result["warnings"]))
        self.run_queue(phase="publish", error="No eligible")
        self.selected("8", phase="publish", selected="8")

    def test_paused_closed_unlabeled_and_pull_requests_are_never_selected(self):
        for candidate in (
            issue(labels=("a-bot", "needs-info")), issue(state="closed"),
            issue(labels=()), issue(pull_request={"url": "untrusted"}),
        ):
            with self.subTest(candidate=candidate):
                self.data["issues"] = [candidate]
                self.selected("")
                self.run_queue(phase="publish", error="No eligible")

    def test_maintainer_unpause_returns_issue_to_queue(self):
        self.context.update(actor="another-maintainer", eventName="issues", payload={
            "action": "unlabeled", "label": {"name": "needs-info"}, "issue": issue(),
        })
        self.data["issues"][0] = issue(labels=("a-bot", "needs-info"))
        self.selected("")
        self.run_queue(phase="publish", error="No eligible")
        self.data["issues"][0] = issue()
        self.selected("7")
        self.selected("7", phase="publish")

    def test_previous_open_closed_or_merged_proposal_is_not_recreated(self):
        for state in ("open", "closed"):
            with self.subTest(state=state):
                self.data["pulls"] = [pull(state=state)]
                self.selected("")
                self.run_queue(phase="publish", error="No eligible")

    def test_fresh_reads_and_publisher_catch_changed_eligibility(self):
        self.selected("7")
        for changed in (
            issue(labels=("a-bot", "needs-info")), issue(state="closed"),
            issue(labels=()),
        ):
            with self.subTest(changed=changed):
                self.data["fresh"] = {"7": changed}
                self.selected("")
                self.run_queue(phase="publish", error="No eligible")

    def test_publisher_requires_a_pinned_issue_and_never_switches_to_another(self):
        self.data["issues"].append(issue(8))
        self.data["issues"][0] = issue(labels=("a-bot", "needs-info"))
        self.selected("8")
        self.run_queue(phase="publish", error="No eligible")
        self.run_queue(phase="publish", selected="", error="Expected a positive")

    def test_api_errors_fail_instead_of_appearing_as_an_empty_queue(self):
        for endpoint in (
            "pulls.list", "issues.listForRepo", "issues.get",
            "repos.getBranch",
        ):
            with self.subTest(endpoint=endpoint):
                self.data["error"] = endpoint
                self.run_queue(error="API unavailable")

    def test_publisher_rejects_artifact_branch_for_another_issue(self):
        for kind in ("create_pull_request", "create-pull-request"):
            for branch in ("a-bot/issue-8", "a-bot/issue-7-extra", None):
                with self.subTest(kind=kind, branch=branch):
                    self.data["output"] = {"items": [{"type": kind, "branch": branch}]}
                    self.run_queue(phase="publish", error="does not match selected issue")
            self.data["output"] = {
                "items": [{"type": kind, "branch": "a-bot/issue-7"}],
            }
            self.selected("7", phase="publish")

    def test_publisher_rejects_unconfigured_output_types(self):
        for kind in (
            "create_report_incomplete_issue", "create-report-incomplete-issue",
            "report_missing_data", "create_issue", None,
        ):
            with self.subTest(kind=kind):
                self.data["output"] = {"items": [{"type": kind}]}
                self.run_queue(phase="publish", error="Unsupported safe-output type")

    def test_publisher_accepts_only_the_intended_actions(self):
        for separator in ("_", "-"):
            with self.subTest(separator=separator):
                self.data["output"] = {
                    "items": [
                        {"type": kind.replace("_", separator), "branch": "a-bot/issue-7"}
                        for kind in ("create_pull_request", "add_labels", "add_comment", "noop")
                    ],
                }
                self.selected("7", phase="publish")

    def test_publisher_fails_explicitly_when_agent_artifact_is_missing(self):
        self.data["missing_output"] = True
        self.run_queue(phase="publish", error="Missing agent output; refusing publication")

    def test_maintenance_cannot_replay_around_queue_checks(self):
        maintenance = yaml.safe_load(
            (ROOT / ".github/workflows/agentics-maintenance.yml").read_text()
        )
        self.assertNotIn("apply_safe_outputs", maintenance["jobs"].keys())
        self.assertNotIn("label_apply_safe_outputs", maintenance["jobs"].keys())
        self.assertNotIn("apply_safe_outputs_replay.cjs", yaml.safe_dump(maintenance))

    def test_publisher_validates_the_same_artifact_the_handler_reads(self):
        lock = yaml.safe_load(
            (ROOT / ".github/workflows/a-bot-issues.lock.yml").read_text()
        )
        steps = lock["jobs"]["safe_outputs"]["steps"]
        setup = next(s for s in steps if s.get("id") == "setup-agent-output-env")
        gate = next(s for s in steps if s.get("name") == "Recheck queue before publishing")
        handler = next(s for s in steps if s.get("id") == "process_safe_outputs")
        self.assertLess(steps.index(setup), steps.index(gate))
        self.assertLess(steps.index(gate), steps.index(handler))
        self.assertEqual(gate["env"]["GH_AW_AGENT_OUTPUT"],
                         handler["env"]["GH_AW_AGENT_OUTPUT"])
        self.assertEqual(gate["with"]["script"], self.publisher)

    def test_other_maintainers_can_enqueue_issues(self):
        self.context.update(actor="another-maintainer", eventName="issues", payload={
            "action": "labeled", "label": {"name": "a-bot"}, "issue": issue(),
        })
        self.selected("7")
        self.selected("7", phase="publish")
        self.context.update(eventName="schedule", payload={})
        self.selected("7")

    def test_native_activation_does_not_reject_triage_labelers(self):
        lock = yaml.safe_load(
            (ROOT / ".github/workflows/a-bot-issues.lock.yml").read_text()
        )
        membership = [
            s["env"]["GH_AW_REQUIRED_ROLES"]
            for s in lock["jobs"]["pre_activation"]["steps"]
            if "GH_AW_REQUIRED_ROLES" in s.get("env", {})
        ]
        self.assertTrue(membership)
        for roles in membership:
            self.assertIn("triage", roles.split(","))


if __name__ == "__main__":
    unittest.main()
