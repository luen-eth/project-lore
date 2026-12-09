"""Offline maintenance boundary tests; no network, SSH or package changes."""
import importlib.util
import os
import re
import sqlite3
import subprocess
import types
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("maintenance", ROOT / "scripts/security-update-helper.py")
helper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(helper)


def compare(left, right):
    def relation(op):
        return subprocess.run(["dpkg", "--compare-versions", left, op, right], check=False).returncode == 0
    return -1 if relation("lt") else 1 if relation("gt") else 0


SYSTEM = {"id": "debian", "version": "12", "codename": "bookworm", "ecosystem": "Debian:12"}
TARGET = {"name": "libexample:amd64", "version": "1.0-1", "source": "example", "source_version": "1.0-1",
          "candidate": "1.0-1+deb12u1", "candidate_source_version": "1.0-1+deb12u1", "fixed": "1.0-1+deb12u1"}
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


class ScoringAndMatching(unittest.TestCase):
    def test_first_cvss_reference_scores(self):
        self.assertEqual(helper.cvss3(VECTOR), 9.8)
        self.assertEqual(helper.cvss3("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"), 8.1)
        self.assertEqual(helper.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0)
        self.assertEqual(helper.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10)

    def test_unknown_vectors_are_not_invented_as_zero(self):
        for vector in [None, "", "CVSS:4.0/AV:N", "CVSS:3.1/AV:N/AC:L", VECTOR + "/AV:P"]:
            self.assertIsNone(helper.cvss3(vector))

    def test_backport_and_epoch_follow_dpkg_versioning(self):
        affected = {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:1.0-1+deb12u2"}]}]}
        self.assertEqual(helper.affected_fix(affected, "1:1.0-1+deb12u1", compare), (True, "1:1.0-1+deb12u2"))
        self.assertEqual(helper.affected_fix(affected, "1:1.0-1+deb12u2", compare), (False, None))
        self.assertEqual(helper.affected_fix(affected, "2:0.1", compare), (False, None))

    def test_open_and_inclusive_ranges_stay_without_a_fix(self):
        self.assertEqual(helper.affected_fix({"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}, "1.0", compare), (True, None))
        self.assertEqual(helper.affected_fix({"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "1.0"}]}]}, "1.0", compare), (True, None))

    def fixture(self, severity=True, fixed=True, origin=True, selected=True, pagination=False, withdrawn=False):
        package = dict(TARGET, trusted_security=origin)
        events = [{"introduced": "0"}] + ([{"fixed": TARGET["fixed"]}] if fixed else [])
        record = {"id": "DEBIAN-CVE-2099-1000", "affected": [{"package": {"name": "example", "ecosystem": "Debian:12"},
                  "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}
        if severity: record["severity"] = [{"type": "CVSS_V3", "score": VECTOR}]
        if withdrawn: record["withdrawn"] = "2099-01-01T00:00:00Z"
        def query(path, body=None):
            if path == "/v1/querybatch":
                self.assertEqual(body["queries"][0]["version"], TARGET["source_version"])
                return {"results": [{"vulns": [{"id": record["id"]}], "next_page_token": "more" if pagination else None}]}
            return record
        return helper.findings_for([package], SYSTEM, 8, ["libexample"] if selected else [], query, compare)

    def test_only_explicitly_selected_trusted_fix_becomes_target(self):
        findings, targets = self.fixture()
        self.assertEqual(findings[0]["status"], "eligible")
        self.assertEqual(targets[0]["candidate"], TARGET["fixed"])
        for kwargs in [{"origin": False}, {"selected": False}]:
            with self.subTest(kwargs=kwargs):
                findings, targets = self.fixture(**kwargs)
                self.assertFalse(targets)
                self.assertEqual(findings[0]["status"], "package_or_origin_review")

    def test_missing_severity_or_patch_never_meets_threshold(self):
        for kwargs, status in [({"severity": False}, "severity_unavailable"), ({"fixed": False}, "no_patch")]:
            findings, targets = self.fixture(**kwargs)
            self.assertFalse(targets)
            self.assertEqual(findings[0]["status"], status)

    def test_incomplete_feed_never_yields_a_complete_clean_report(self):
        with self.assertRaisesRegex(helper.Refused, "pagination"):
            self.fixture(pagination=True)

    def test_withdrawn_advisory_is_not_an_update_instruction(self):
        self.assertEqual(self.fixture(withdrawn=True), ([], []))

    def test_repository_origin_and_signature_both_required(self):
        origin = types.SimpleNamespace(trusted=True, origin="Debian", label="Debian-Security", archive="oldstable-security")
        version = types.SimpleNamespace(origins=[origin])
        self.assertTrue(helper.security_origin(version, SYSTEM))
        origin.trusted = False
        self.assertFalse(helper.security_origin(version, SYSTEM))
        origin.trusted = True; origin.archive = "oldstable"
        self.assertFalse(helper.security_origin(version, SYSTEM))

    def test_shell_fragments_and_package_flags_are_rejected(self):
        for value in ["--allow-unauthenticated", "lib; id", "$(id)", "../../etc", "name\nother"]:
            with self.assertRaises(helper.Refused): helper.check_names([value], helper.NAME, 128)
        for value in ["ssh.service;id", "*.service", "--all", "ssh"]:
            with self.assertRaises(helper.Refused): helper.check_names([value], helper.SERVICE, 32)


class FakePackage:
    def __init__(self, name=TARGET["name"]):
        self.fullname = name
        self.installed = types.SimpleNamespace(version=TARGET["version"], source_name="example", source_version=TARGET["source_version"])
        self.candidate = types.SimpleNamespace(version=TARGET["candidate"], source_name="example", source_version=TARGET["candidate_source_version"], origins=[
            types.SimpleNamespace(trusted=True, origin="Debian", label="Debian-Security", archive="oldstable-security")])
        self._pkg = types.SimpleNamespace(selected_state=0)
        self.is_inst_broken = False
        self.is_installed = True
        self.marked_delete = False
        self.marked_downgrade = False
        self.marked_upgrade = True

    def mark_install(self, **kwargs):
        assert kwargs == {"auto_fix": False, "auto_inst": False, "from_user": False}


class FakeCache(dict):
    def __init__(self):
        super().__init__({TARGET["name"]: FakePackage()})
        self.broken_count = 0
        self.committed = False
        self.refresh = True

    def update(self): return self.refresh
    def open(self, _): pass
    def get_changes(self): return list(self.values())
    def commit(self, allow_unauthenticated):
        assert allow_unauthenticated is False
        self.committed = True
        for pkg in self.values(): pkg.installed = pkg.candidate
        return True


class ApplyBoundary(unittest.TestCase):
    def run_apply(self, cache, modify=None, health=True):
        payload = {"system": SYSTEM, "targets": [TARGET.copy()], "services": ["ssh.service"], "not_after": 1500}
        if modify: modify(payload)
        pkg = types.SimpleNamespace(version_compare=compare, SELSTATE_HOLD=2, config=types.SimpleNamespace(set=lambda *args: None))
        fake_os = types.SimpleNamespace(geteuid=lambda: 0, open=lambda *args: 98, close=lambda *args: None,
            O_RDWR=os.O_RDWR, O_CREAT=os.O_CREAT, O_NOFOLLOW=os.O_NOFOLLOW, environ={})
        with patch.object(helper, "os", fake_os), patch.object(helper.fcntl, "flock"), patch.object(helper.signal, "signal"), patch.object(helper.time, "time", return_value=1000), \
             patch.object(helper, "secure_apt"), patch.object(helper, "service_health", return_value={"ssh.service": health}):
            return helper.apply_updates(payload, types.SimpleNamespace(Cache=lambda: cache), pkg, SYSTEM)

    def test_exact_trusted_upgrade_checks_installed_version_and_service(self):
        cache = FakeCache()
        result = self.run_apply(cache)
        self.assertTrue(cache.committed)
        self.assertEqual(result["status"], "updated")
        self.assertTrue(result["checks"]["exact_versions"])

    def test_solver_cannot_add_unapproved_dependency(self):
        cache = FakeCache(); cache["extra:amd64"] = FakePackage("extra:amd64")
        with self.assertRaisesRegex(helper.Refused, "dependency"):
            self.run_apply(cache)
        self.assertFalse(cache.committed)

    def test_changed_package_or_unsigned_candidate_aborts(self):
        for field in ["installed", "candidate", "signature", "hold"]:
            cache = FakeCache(); package = cache[TARGET["name"]]
            if field == "installed": package.installed.version = "1.0-2"
            if field == "candidate": package.candidate.version = "1.0-3"
            if field == "signature": package.candidate.origins[0].trusted = False
            if field == "hold": package._pkg.selected_state = 2
            with self.subTest(field=field), self.assertRaises(helper.Refused): self.run_apply(cache)
            self.assertFalse(cache.committed)

    def test_downgrade_deletion_and_new_package_aborted(self):
        for flag in ["marked_downgrade", "marked_delete", "is_installed"]:
            cache = FakeCache(); setattr(cache[TARGET["name"]], flag, flag != "is_installed")
            with self.subTest(flag=flag), self.assertRaisesRegex(helper.Refused, "unapproved"):
                self.run_apply(cache)
            self.assertFalse(cache.committed)

    def test_bad_health_or_expired_window_never_commits(self):
        cache = FakeCache()
        with self.assertRaisesRegex(helper.Refused, "health"):
            self.run_apply(cache, health=False)
        with self.assertRaisesRegex(helper.Refused, "window"):
            self.run_apply(cache, modify=lambda p: p.update(not_after=999))
        self.assertFalse(cache.committed)

    def test_failed_authenticated_refresh_never_commits(self):
        cache = FakeCache(); cache.refresh = False
        with self.assertRaisesRegex(helper.Refused, "metadata"):
            self.run_apply(cache)
        self.assertFalse(cache.committed)


class StorageBoundary(unittest.TestCase):
    def test_candidate_update_uses_current_generation_and_state(self):
        source = (ROOT / "src/db/security_candidates.rs").read_text()
        schema = source.split('const SCHEMA: &str = r#"', 1)[1].split('"#;', 1)[0]
        update = re.search(r'let changed\s*=\s*self\.lock\(\)\.execute\("([^"]+)"', source).group(1)
        db = sqlite3.connect(":memory:")
        db.executescript(schema)
        db.execute("INSERT INTO security_update_candidates (generation,status,candidate_json,updated_at) VALUES (1,'draft','{}',0)")
        self.assertEqual(db.execute(update, ("analyzing", "{}", 1, 1, 1, "draft")).rowcount, 1)
        self.assertEqual(db.execute(update, ("reviewed_manual_rollout", "{}", 2, 1, 1, "analysis_ready")).rowcount, 0)
        self.assertEqual(db.execute(update, ("analysis_ready", "{}", 3, 1, 2, "analyzing")).rowcount, 1)
        self.assertEqual(db.execute(update, ("reviewed_manual_rollout", "{}", 4, 1, 3, "analysis_ready")).rowcount, 1)
        self.assertEqual(db.execute(update, ("manual_rollout_recorded", "{}", 5, 1, 3, "reviewed_manual_rollout")).rowcount, 0)

    def test_two_requests_cannot_claim_same_server_and_migration_is_additive(self):
        source = (ROOT / "src/db/security_updates.rs").read_text()
        schema = source.split('const SCHEMA: &str = r#"', 1)[1].split('"#;', 1)[0]
        db = sqlite3.connect(":memory:")
        db.executescript(schema); db.executescript(schema)
        insert = "INSERT INTO security_update_runs (server_id,generation,actor,mode,status,started_at) VALUES (1,1,'fixture','report','running',0)"
        db.execute(insert)
        with self.assertRaises(sqlite3.IntegrityError): db.execute(insert)
        db.execute("UPDATE security_update_runs SET status='report',finished_at=1 WHERE id=1")
        db.execute(insert)
        self.assertEqual(db.execute("SELECT count(*) FROM security_update_runs").fetchone()[0], 2)


if __name__ == "__main__":
    unittest.main()
