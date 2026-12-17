import contextlib
import importlib.util
import io
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


spec = importlib.util.spec_from_file_location("router_e2e", Path(__file__).with_name("run.py"))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class RunnerTest(unittest.TestCase):
    def test_readme_goes_from_diagram_to_run_instructions(self):
        readme = Path(__file__).with_name("README.md").read_text()
        diagram = readme.split("```mermaid\n", 1)[1]
        after_diagram = diagram.split("```", 1)[1]
        self.assertTrue(after_diagram.lstrip().startswith("## Run\n"))

    def test_fault_recovery_requires_ten_correct_responses(self):
        recovered = [{"status": 200, "instance": "new"}] * 10
        self.assertFalse(runner.recovery_complete(recovered[:9], "old"))
        self.assertTrue(runner.recovery_complete(recovered, "old"))
        self.assertFalse(runner.recovery_complete(
            recovered[:9] + [{"status": 503}], "old"))
        self.assertFalse(runner.recovery_complete(
            recovered[:9] + [{"status": 200, "error": "body read timeout"}], "old"))
        with self.assertRaisesRegex(RuntimeError, "dead guest"):
            runner.recovery_complete([{"status": 200, "instance": "old"}], "old")

    def test_revoked_route_must_return_503_not_timeout_or_success(self):
        denied = [{"status": 503}] * 10
        self.assertTrue(runner.recovery_complete(denied, revoked=True))
        self.assertFalse(runner.recovery_complete(
            denied[:9] + [{"error": "timeout"}], revoked=True))
        with self.assertRaisesRegex(RuntimeError, "revoked"):
            runner.recovery_complete([{"status": 200, "instance": "guest"}], revoked=True)

    def test_control_fault_removes_only_its_rules_even_after_partial_install(self):
        for fail_input in (False, True):
            with self.subTest(fail_input=fail_input):
                suite = runner.Suite.__new__(runner.Suite)
                suite.router_container = "router"
                suite.pid = Mock(return_value="42")
                calls = []

                def node_command(*args):
                    calls.append(args)
                    if fail_input and args[6:8] == ("-I", "INPUT"):
                        raise RuntimeError("rule install failed")

                suite.node_command = node_command
                home = {"status": {"podIP": "10.2.3.4"}}
                if fail_input:
                    with self.assertRaisesRegex(RuntimeError, "rule install failed"):
                        with runner.cleanup_scope() as cleanup:
                            suite.block_control(home, {}, cleanup)
                else:
                    with runner.cleanup_scope() as cleanup:
                        unblock = suite.block_control(home, {}, cleanup)
                        unblock()
                inserted = [args for args in calls if "-I" in args]
                removed = [args for args in calls if "-D" in args]
                self.assertEqual(len(inserted), 2)
                self.assertEqual(len(removed), 1 if fail_input else 2)
                for args in inserted:
                    self.assertIn("10.2.3.4", args)
                    self.assertIn("8484", args)
                    self.assertIn("--comment", args)
                self.assertEqual({args[7] for args in inserted}, {"INPUT", "OUTPUT"})
                for args in removed:
                    original = next(row for row in inserted if row[7] == args[7])
                    self.assertEqual(args[8:], original[9:])

    def test_one_way_control_fault_drops_forwarded_requests_only(self):
        suite = runner.Suite.__new__(runner.Suite)
        suite.node_command = Mock()
        home = {"status": {"podIP": "10.2.3.4"}}
        with runner.cleanup_scope() as cleanup:
            unblock = suite.block_control(home, {}, cleanup, one_way=True)
            unblock()
        inserted, removed = [call.args for call in suite.node_command.call_args_list]
        self.assertEqual(inserted[:5], ("iptables", "-w", "-I", "FORWARD", "1"))
        self.assertEqual(removed[:4], ("iptables", "-w", "-D", "FORWARD"))
        self.assertEqual(inserted[5:], removed[4:])
        self.assertIn("10.2.3.4", inserted)
        self.assertIn("--dport", inserted)
        self.assertNotIn("--sport", inserted)

    def test_recovery_rejects_restarted_or_replaced_home(self):
        def pod(uid="uid-1", cid="container-1", restarts=0):
            return {"metadata": {"uid": uid}, "status": {"containerStatuses": [
                {"name": "fiberd", "containerID": cid, "restartCount": restarts}]}}
        runner.same_home(pod(), pod())
        for changed in (pod(uid="uid-2"), pod(cid="container-2"), pod(restarts=1)):
            with self.subTest(changed=changed), self.assertRaisesRegex(RuntimeError, "restarted"):
                runner.same_home(pod(), changed)

    def test_cache_counter_is_scoped_to_revision_and_namespace(self):
        metrics = (
            'lampyr_router_reuse_cache_total{namespace="default",result="hit",revision="other"} 90\n'
            'lampyr_router_reuse_cache_total{revision="a-1",namespace="default",result="hit"} 12\n'
            'lampyr_router_reuse_cache_total{namespace="elsewhere",result="hit",revision="a-1"} 80\n'
        )
        self.assertEqual(runner.cache_counter(metrics, "default", "a-1", "hit"), 12)
        self.assertEqual(runner.cache_counter(metrics, "default", "a-1", "reverify"), 0)

    def test_home_restoration_waits_for_route_after_pod_readiness(self):
        suite = runner.Suite.__new__(runner.Suite)
        suite.args = SimpleNamespace(namespace="default", replacement=[("b-1", "B")],
                                     source_revision="a-1", source_marker="A",
                                     connection_revision="connections-1", connection_marker="connections")
        suite.kube = Mock()
        suite.home = Mock()
        suite.routed = Mock(side_effect=[
            {"status": 503, "body": "no Fiber is available for this Revision\n"},
            {"status": 200, "body": '{"workload":"A","id":"home-ready"}'},
        ])
        with patch.object(runner.time, "sleep"):
            suite.restore_home("a-1")
        self.assertEqual(suite.routed.call_count, 2)

    def test_modes_preserve_other_flags_and_replace_existing_override(self):
        original = ["-listen", ":8080", "--cache-reuse-endpoints=false", "-max-inflight", "4"]
        self.assertEqual(runner.cache_args(original, True),
                         ["-listen", ":8080", "-max-inflight", "4", "-cache-reuse-endpoints=true"])
        self.assertEqual(original[2], "--cache-reuse-endpoints=false")
        self.assertEqual(runner.cache_args(["-cache-reuse-endpoints", "true", "-debug"], False),
                         ["-debug", "-cache-reuse-endpoints=false"])

    def test_cleanup_continues_after_an_error(self):
        called = []

        def fail():
            called.append("failure")
            raise RuntimeError("restore failed")

        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError, "cleanup failed"):
                with runner.cleanup_scope() as cleanup:
                    cleanup(called.append, "last")
                    cleanup(fail)
                    cleanup(called.append, "first")
        self.assertEqual(called, ["first", "failure", "last"])

    def test_start_traffic_allows_revision_unready_only_when_affected_and_requested(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            suite = runner.Suite.__new__(runner.Suite)
            suite.args = SimpleNamespace(namespace="default")
            suite.output = Path(directory)
            suite.node = "kind-node"
            suite.remote = "/var/lib/probe"
            suite.stop_fixture = Mock()
            router = {"status": {"podIP": "10.0.0.9"}}
            for affected, allow_unready, want_flag in (
                (True, True, True),
                (True, False, False),
                (False, True, False),
            ):
                with patch.object(runner.subprocess, "Popen", return_value=Mock()) as popen:
                    with runner.cleanup_scope() as cleanup:
                        suite.start_traffic(cleanup, "case", "rev-1", "A", router,
                                            "/var/lib/probe/phase", affected, allow_unready)
                cmd = popen.call_args.args[0]
                self.assertEqual("-allow-unavailable" in cmd, affected)
                self.assertEqual("-allow-revision-unready" in cmd, want_flag)

    def test_cleanup_runs_on_case_failure(self):
        called = []
        with self.assertRaisesRegex(RuntimeError, "case failed"):
            with runner.cleanup_scope() as cleanup:
                cleanup(called.append, "restored")
                raise RuntimeError("case failed")
        self.assertEqual(called, ["restored"])

    def test_requires_context_kubeconfig_and_consent(self):
        flags = ["--kubeconfig", "config", "--context", "kind-disposable",
                 "--connection-revision", "connections-1", "--connection-marker", "connections",
                 "--source-revision", "app-a-1", "--source-marker", "A1",
                 "--replacement", "app-a-2=A2", "--replacement", "app-b-1=B1",
                 "--artifacts", "artifacts/e2e", "--allow-disposable-workload-mutation"]
        for missing in ("--context", "--kubeconfig", "--allow-disposable-workload-mutation"):
            args = flags.copy()
            i = args.index(missing)
            del args[i:i + (1 if missing.endswith("mutation") else 2)]
            with self.subTest(missing=missing), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    runner.parse_args(args)
        self.assertEqual(len(runner.parse_args(flags).replacement), 2)


if __name__ == "__main__":
    unittest.main()
