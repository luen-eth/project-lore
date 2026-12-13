"""Local provider doubles. No remote hosts, repositories or system changes."""
import hashlib
import importlib.util
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def module(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


images = module("security-rollout")
packages = module("security-update-helper")
OLD = "sha256:" + "a" * 64
NEW = "sha256:" + "b" * 64
REPO = "registry.example.invalid/demo/product"
V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N"
V3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


class Provider:
    def __init__(self, outcomes, previous=OLD):
        self.ref = previous
        self.changes = []
        self.outcomes = iter(outcomes)

    def configured(self):
        return self.ref

    def change(self, expected, image):
        if expected != self.ref:
            raise images.Stop("concurrent_change")
        self.ref = image
        self.changes.append(image)

    def healthy(self, image, local):
        return self.ref == image and local == "old"

    def wait(self, image, local):
        return next(self.outcomes)


class ImageUpdates(unittest.TestCase):
    def setUp(self):
        self.request = dict(kind="docker_image", resource=REPO, current_ref=OLD, candidate_ref=NEW)
        self.cfg = dict(self.request, project="demo", image=REPO, service="web", replicas=1)

    def test_enrollment_binds_current_and_new_image(self):
        self.assertIs(images.choose_target(self.request, [self.cfg]), self.cfg)
        for change in [dict(current_ref=NEW), dict(candidate_ref="latest"), dict(resource="unlisted")]:
            with self.assertRaises(images.Stop):
                images.choose_target(dict(self.request, **change), [self.cfg])

    def test_only_unique_owner_target_is_used(self):
        for configs in [[], [self.cfg, self.cfg]]:
            with self.assertRaises(images.Stop):
                images.choose_target(self.request, configs)

    def test_success(self):
        host = Provider([True])
        self.assertEqual(images.transition(host, OLD, NEW, "old", "new"), "deployed")
        self.assertEqual(host.changes, [NEW])

    def test_rollback_also_needs_healthy_version(self):
        for result, expected in [(True, "rolled_back"), (False, "rollback_failed")]:
            host = Provider([False, result])
            self.assertEqual(images.transition(host, OLD, NEW, "old", "new"), expected)
            self.assertEqual(host.changes, [NEW, OLD])

    def test_changed_or_unhealthy_baseline_does_not_deploy(self):
        host = Provider([], previous="another")
        with self.assertRaises(images.Stop):
            images.transition(host, OLD, NEW, "old", "new")
        self.assertEqual(host.changes, [])

    def test_third_version_is_never_overwritten(self):
        host = Provider([])

        def other_release(*args):
            host.ref = "another"
            raise TimeoutError()

        host.wait = other_release
        self.assertEqual(images.transition(host, OLD, NEW, "old", "new"), "rollout_unknown")
        self.assertEqual(host.changes, [NEW])

    def test_catalog_verifies_before_inventory_and_preserves_nested_components(self):
        raw = {"bomFormat": "CycloneDX", "components": [
            {"name": "lib", "description": "discard", "components": [{"name": "child"}]}]}
        with patch.object(images, "command", side_effect=["ok", OLD, json.dumps(raw)]) as run:
            catalog, image = images.catalog(REPO + "@" + OLD, "key")
        self.assertEqual(image, OLD)
        self.assertEqual(run.call_args_list[0].args[1], "verify")
        self.assertEqual(catalog["components"], [{"name": "child"}, {"name": "lib"}])
        with patch.object(images, "command", side_effect=images.Stop("unsigned")) as run:
            with self.assertRaises(images.Stop):
                images.catalog(REPO + "@" + NEW, "key")
            self.assertEqual(run.call_count, 1)

    def test_collection_does_not_apply_and_drift_blocks_deployment(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / "release.pub"
            key.write_text("release-key")
            config = Path(tmp) / "targets.json"
            config.write_text(json.dumps([dict(self.cfg, public_key=str(key), allow_rollout=True)]))
            inventories = [({"components": [1]}, OLD), ({"components": [2]}, NEW)]
            with patch.object(images, "CONFIG", config), patch.object(images, "Target") as host, \
                    patch.object(images, "private_file", side_effect=Path), patch.object(images.os, "geteuid", return_value=0), \
                    patch.object(images, "catalog", side_effect=inventories * 2), patch.object(images, "transition") as transition:
                host.return_value.configured.return_value = REPO + "@" + OLD
                host.return_value.configuration_id.return_value = "config"
                got = images.run(dict(self.request, action="inventory"))
                self.assertEqual(got["status"], "inventory")
                key.write_text("new-key")
                with self.assertRaisesRegex(images.Stop, "approval_changed"):
                    images.run(dict(self.request, action="deploy", binding=got["binding"], not_after=time.time() + 60))
                transition.assert_not_called()

    def test_compose_override_only_changes_selected_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "compose.yml"
            override = Path(tmp) / "lore-web.override.json"
            override.write_text(json.dumps({"services": {"web": {"image": OLD}}}))
            with patch.object(images, "private_file", side_effect=Path), patch.object(images, "command") as execute:
                target = images.Target(dict(self.cfg, compose_file=str(file)))
                target.change(OLD, NEW)
                self.assertEqual(target.configured(), NEW)
                self.assertIn("--no-build", execute.call_args.args)
                self.assertIn("--no-deps", execute.call_args.args)
                self.assertEqual(execute.call_args.args[-1], "web")

    def test_dokploy_updates_only_bound_provider(self):
        target = object.__new__(images.Target)
        target.cfg = {"resource": "demo"}
        target.compose = False
        target.service = "web"
        state = dict(applicationId="demo", appName="web", sourceType="docker", dockerImage=OLD)
        with patch.object(target, "provider", return_value=state) as call:
            target.change(OLD, NEW)
            self.assertEqual([c.args[0] for c in call.call_args_list], ["one", "saveDockerProvider", "deploy"])
        with patch.object(target, "provider", return_value=dict(state, appName="other")) as call:
            with self.assertRaises(images.Stop):
                target.change(OLD, NEW)
            self.assertEqual(call.call_count, 1)


class PackageUpdates(unittest.TestCase):
    @unittest.skipUnless(importlib.util.find_spec("cvss"), "optional Python cvss package")
    def test_v4_known_score_and_mixed_versions(self):
        record = {"severity": [{"type": "CVSS_V4", "score": V4}, {"type": "CVSS_V3", "score": V3}]}
        self.assertEqual(packages.severity(record), (9.9, V4))

    def test_unavailable_or_bad_score_is_not_zero(self):
        self.assertIsNone(packages.cvss4("CVSS:4.0/AV:N"))
        with patch.dict("sys.modules", {"cvss": None}):
            self.assertIsNone(packages.cvss4(V4))
            self.assertEqual(packages.severity({"severity": [{"type": "CVSS_V3", "score": V3}]}), (9.8, V3))

    def test_rpm_family_is_explicit(self):
        for name in ["rocky", "almalinux", "rhel"]:
            with patch.object(Path, "read_text", return_value="ID=" + name + "\nVERSION_ID=9.5"):
                self.assertEqual(packages.distro()["backend"], "rpm")
        with patch.object(Path, "read_text", return_value="ID=rocky\nVERSION_ID=8"):
            with self.assertRaises(packages.Refused):
                packages.distro()

    def test_approved_bundle_respects_package_list_threshold_and_expiry(self):
        row = dict(name="sample", advisory="UPDATE-1", version="sample x86_64 0:1-1", candidate="sample x86_64 0:2-1",
                   severity=[{"type": "CVSS_V3", "score": V3}])
        plan = dict(packages=[row], distribution="rocky:9", expires_at=int(time.time()) + 300)
        system = {"ecosystem": plan["distribution"]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plan.json"
            path.write_text(json.dumps(plan))
            with patch.object(packages, "trusted_rpm_file", return_value=path), patch.object(packages, "rpm_item", return_value=row):
                for names, threshold, count in [([], 8, 0), (["sample"], 10, 0), (["sample"], 8, 1)]:
                    report = packages.rpm_report(dict(packages=names, threshold=threshold), system)
                    self.assertEqual(len(report["targets"]), count)
                    self.assertEqual(report["bundle_id"], hashlib.sha256(path.read_bytes()).hexdigest())
                path.write_text(json.dumps(dict(plan, expires_at=0)))
                with self.assertRaises(packages.Refused):
                    packages.rpm_report({}, system)

    def test_rpm_apply_revalidates_approval_and_runs_preflight_first(self):
        target = dict(name="demo", candidate="demo x86_64 0:2-1", sha256="a" * 64)
        report = dict(targets=[target], bundle_id="approved", expires_at=1200, services={"web.service": True})
        request = dict(system={}, targets=[target], bundle_id="changed", not_after=1100)
        with patch.object(packages.os, "geteuid", return_value=0), patch.object(packages.os, "open", return_value=99), \
                patch.object(packages.os, "close"), patch.object(packages.fcntl, "flock"), \
                patch.object(packages.time, "time", return_value=1000), patch.object(packages.signal, "signal"), \
                patch.object(packages, "rpm_report", return_value=report), patch.object(packages, "rpm_command") as run, \
                patch.object(packages, "service_health", return_value=report["services"]), \
                patch.object(packages, "rpm_installed", return_value=target["candidate"]):
            with self.assertRaisesRegex(packages.Refused, "plan_changed"):
                packages.rpm_apply(request, {})
            run.assert_not_called()
            request["bundle_id"] = "approved"
            self.assertEqual(packages.rpm_apply(request, {})["status"], "updated")
            self.assertEqual(run.call_args_list[0].args[:2], ("-U", "--test"))
            self.assertEqual(run.call_args_list[1].args, ("-U", run.call_args_list[0].args[-1]))

    def test_changed_or_unsigned_rpm_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.rpm"
            path.write_bytes(b"sample")
            row = dict(name="sample", sha256="1" * 64)
            with patch.object(packages, "trusted_rpm_file", return_value=path), patch.object(packages, "rpm_command", return_value="digest OK"):
                with self.assertRaisesRegex(packages.Refused, "changed"):
                    packages.rpm_item(row)
                row["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
                with self.assertRaisesRegex(packages.Refused, "signed_rpm_required"):
                    packages.rpm_item(row)


if __name__ == "__main__":
    unittest.main()
