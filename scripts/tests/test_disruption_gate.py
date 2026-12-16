#!/usr/bin/env python3

import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError


ROOT = Path(__file__).resolve().parents[2]
# The gate imports its sibling fiberd_grants, as python3 scripts/... finds it.
sys.path.insert(0, str(ROOT / "scripts"))
SPEC = importlib.util.spec_from_file_location(
    "disruption_gate",
    ROOT / "scripts" / "disruption-gate.py",
)
disruption_gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(disruption_gate)


class DisruptionGateTest(unittest.TestCase):
    def test_websocket_setup_waits_for_revision_readiness(self):
        connection = object()
        unavailable = HTTPError("http://service.localhost", 503, "not ready", None, None)
        with patch.object(disruption_gate, "open_websocket",
                          side_effect=[unavailable, connection]) as open_socket, \
                patch.object(disruption_gate.time, "sleep") as sleep:
            self.assertIs(disruption_gate.wait_websocket("http://service.localhost"), connection)
        self.assertEqual(open_socket.call_count, 2)
        sleep.assert_called_once_with(1)

    def test_websocket_setup_does_not_retry_other_upgrade_failures(self):
        rejected = HTTPError("http://service.localhost", 400, "bad request", None, None)
        with patch.object(disruption_gate, "open_websocket", side_effect=rejected) as open_socket, \
                patch.object(disruption_gate.time, "sleep") as sleep:
            with self.assertRaises(HTTPError) as caught:
                disruption_gate.wait_websocket("http://service.localhost")
        self.assertIs(caught.exception, rejected)
        open_socket.assert_called_once()
        sleep.assert_not_called()

    def test_websocket_setup_stops_waiting_for_an_unready_revision(self):
        unavailable = HTTPError("http://service.localhost", 503, "not ready", None, None)
        with patch.object(disruption_gate, "open_websocket", side_effect=unavailable) as open_socket, \
                patch.object(disruption_gate.time, "monotonic", side_effect=[0, 0, 1, 2, 120]), \
                patch.object(disruption_gate.time, "sleep") as sleep:
            with self.assertRaises(HTTPError) as caught:
                disruption_gate.wait_websocket("http://service.localhost", timeout=120)
        self.assertIs(caught.exception, unavailable)
        self.assertEqual(open_socket.call_count, 2)
        sleep.assert_called_once_with(1)

    def test_websocket_setup_does_not_start_another_attempt_after_deadline(self):
        unavailable = HTTPError("http://service.localhost", 503, "not ready", None, None)
        with patch.object(disruption_gate, "open_websocket", side_effect=unavailable) as open_socket, \
                patch.object(disruption_gate.time, "monotonic", side_effect=[0, 0, 119.5, 120.1]), \
                patch.object(disruption_gate.time, "sleep") as sleep:
            with self.assertRaises(HTTPError) as caught:
                disruption_gate.wait_websocket("http://service.localhost", timeout=120)
        self.assertIs(caught.exception, unavailable)
        open_socket.assert_called_once()
        sleep.assert_called_once_with(0.5)

    def test_failed_upgrade_reports_status_and_closes_the_socket(self):
        connection = Mock()
        connection.recv.return_value = b"HTTP/1.1 503 Service Unavailable\r\n\r\n"
        with patch.object(disruption_gate.socket, "create_connection", return_value=connection):
            with self.assertRaises(HTTPError) as caught:
                disruption_gate.open_websocket("http://service.localhost")
        self.assertEqual(caught.exception.code, 503)
        connection.close.assert_called_once()

    def test_oversized_upgrade_headers_are_rejected_and_close_the_socket(self):
        connection = Mock()
        connection.recv.return_value = b"X-Header: " + b"a" * 4096
        with patch.object(disruption_gate.socket, "create_connection", return_value=connection):
            with self.assertRaisesRegex(RuntimeError, "exceeded 64 KiB"):
                disruption_gate.open_websocket("http://service.localhost")
        connection.close.assert_called_once()

    def test_upgrade_enforces_total_deadline_across_reads(self):
        connection = Mock()
        connection.recv.return_value = b"HTTP/1.1 101 Switching"
        with patch.object(disruption_gate.socket, "create_connection", return_value=connection), \
                patch.object(disruption_gate.time, "monotonic", side_effect=[0, 1, 2, 3, 20]):
            with self.assertRaises(TimeoutError):
                disruption_gate.open_websocket("http://service.localhost", timeout=15)
        connection.close.assert_called_once()

    def test_active_revision_uses_resolved_traffic(self):
        service = {"status": {"traffic": [
            {"revisionName": "demo-00001", "percent": 100},
        ]}}
        self.assertEqual(disruption_gate.active_revision(service), "demo-00001")
        service["status"]["traffic"].append(
            {"revisionName": "demo-00002", "percent": 10}
        )
        with self.assertRaisesRegex(RuntimeError, "exactly one"):
            disruption_gate.active_revision(service)

    def test_outage_stops_only_the_active_serving_control_plane(self):
        self.assertEqual(
            disruption_gate.CONTROL_PLANE_DEPLOYMENTS,
            (
                "lampyr-serving-controller",
                "webhook",
            ),
        )
        self.assertNotIn("controller", disruption_gate.CONTROL_PLANE_DEPLOYMENTS)
        self.assertNotIn("autoscaler", disruption_gate.CONTROL_PLANE_DEPLOYMENTS)

    def test_the_policy_probe_breaks_only_the_image_rule(self):
        resource = {
            "apiVersion": "fiberd.io/v1alpha1",
            "kind": "CapacityGrant",
            "metadata": {
                "name": "demo-00001", "namespace": "default", "uid": "uid-1",
                "ownerReferences": [{"kind": "Revision", "name": "demo-00001"}],
            },
            "spec": {
                "fibers": {"max": 100},
                "podTemplate": {"spec": {"containers": [
                    {"name": "fiberd", "image": "ghcr.io/example/fiberd@sha256:" + "1" * 64},
                ]}},
            },
            "status": {"conditions": []},
        }
        probe = disruption_gate.policy_probe(resource, disruption_gate.POLICY_PROBE_IMAGE)
        self.assertEqual(
            probe["metadata"], {"generateName": "policy-probe-", "namespace": "default"}
        )
        self.assertNotIn("status", probe)
        self.assertEqual(
            probe["spec"]["podTemplate"]["spec"]["containers"][0]["image"],
            disruption_gate.POLICY_PROBE_IMAGE,
        )
        self.assertEqual(probe["spec"]["fibers"], {"max": 100})
        # The active grant is left as it was.
        self.assertTrue(
            resource["spec"]["podTemplate"]["spec"]["containers"][0]["image"].startswith(
                "ghcr.io/example/"
            )
        )


if __name__ == "__main__":
    unittest.main()
