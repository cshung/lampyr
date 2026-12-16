#!/usr/bin/env python3

import pathlib
import unittest

import yaml


ROOT = pathlib.Path(__file__).resolve().parents[2]


def controller_container(path, deployment, container):
    documents = yaml.safe_load_all(path.read_text())
    for document in documents:
        if document and document["kind"] == "Deployment" and document["metadata"]["name"] == deployment:
            containers = document["spec"]["template"]["spec"]["containers"]
            return next(item for item in containers if item["name"] == container)
    raise AssertionError(f"{deployment} is missing from {path}")


class ServingControllerProbeTests(unittest.TestCase):
    def test_probes_match_the_knative_controller_it_replaces(self):
        ours = controller_container(
            ROOT / "k8s/serving-controller.yaml", "lampyr-serving-controller", "controller"
        )
        upstream = controller_container(
            ROOT / "k8s/upstream/serving-core.yaml", "controller", "controller"
        )
        for probe in ("livenessProbe", "readinessProbe"):
            with self.subTest(probe=probe):
                self.assertEqual(ours[probe]["httpGet"]["path"], upstream[probe]["httpGet"]["path"])
                self.assertEqual(ours[probe]["periodSeconds"], upstream[probe]["periodSeconds"])
                self.assertEqual(ours[probe]["failureThreshold"], upstream[probe]["failureThreshold"])

    def test_probes_use_a_declared_port(self):
        ours = controller_container(
            ROOT / "k8s/serving-controller.yaml", "lampyr-serving-controller", "controller"
        )
        declared = {port["name"]: port["containerPort"] for port in ours["ports"]}
        # knative.dev/pkg serves its default probes on 8080.
        self.assertEqual(declared.get("probes"), 8080)
        for probe in ("livenessProbe", "readinessProbe"):
            self.assertIn(ours[probe]["httpGet"]["port"], declared)

    def test_grant_role_allows_recovering_unverified_grant_pods(self):
        documents = [
            doc for doc in yaml.safe_load_all((ROOT / "k8s/serving-controller.yaml").read_text())
            if doc
        ]
        role = next(
            doc for doc in documents
            if doc["kind"] == "Role" and doc["metadata"]["name"] == "lampyr-serving-controller-grants"
        )
        self.assertEqual(role["metadata"]["namespace"], "default")
        verbs_by_resource = {
            (tuple(rule.get("apiGroups", [])), tuple(rule.get("resources", []))): set(rule.get("verbs", []))
            for rule in role["rules"]
        }
        self.assertEqual(verbs_by_resource[(("apps",), ("deployments", "replicasets"))], {"get"})
        self.assertEqual(verbs_by_resource[(("",), ("pods",))], {"get", "list", "delete"})
        self.assertEqual(verbs_by_resource[(("",), ("pods/log",))], {"get"})


if __name__ == "__main__":
    unittest.main()
