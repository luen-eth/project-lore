#!/usr/bin/env python3
"""Small real-shell checks; no container, application build or real credentials.

Run: python3 tests/service-secrets.test.py
UID overrides let the same initializer run in a private unprivileged temporary
directory. Cross-UID access must still be verified when the stack is deployed.
"""

import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "init-service-secrets.sh"
AGENTS = ("claude", "codex", "deepseek", "opencode", "gemini")
FIXTURE_A = "fixture-service-credential-" + "a" * 32
FIXTURE_B = "fixture-service-credential-" + "b" * 32
FIXTURE_C = "fixture-service-credential-" + "c" * 32


class ServiceSecretsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="lore-service-secrets-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "secrets"
        self.root.mkdir(mode=0o700)
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("LORE_")}
        self.env.update({
            "LORE_SERVICE_SECRETS_DIR": str(self.root),
            "LORE_SERVICE_SECRETS_RUNNER_UID": str(os.getuid()),
            "LORE_SERVICE_SECRETS_LORE_UID": str(os.getuid()),
            "LORE_SERVICE_SECRETS_BROWSER_UID": str(os.getuid()),
        })

    def run_initializer(self, success=True, **values):
        result = subprocess.run(
            ["/bin/sh", str(SCRIPT)], env=self.env | values,
            text=True, capture_output=True, timeout=10,
        )
        output = result.stdout + result.stderr
        # Even a failing test does not print generated credentials.
        self.assertTrue((result.returncode == 0) == success,
                        "unexpected initializer result: " + re.sub(r"[A-Za-z0-9._~+/=-]{24,}", "[value]", output))
        for value in (FIXTURE_A, FIXTURE_B, FIXTURE_C):
            self.assertFalse(value in output, "a fixture credential reached the log")
        for agent in AGENTS:
            token = self.root / agent / "token"
            if token.is_file() and not token.is_symlink():
                value = token.read_text(errors="replace").strip()
                if len(value) >= 24:
                    self.assertFalse(value in output, "a generated credential reached the log")
        return result

    def snapshot(self):
        return {str(path.relative_to(self.root)): path.read_bytes()
                for path in self.root.rglob("*") if path.is_file() and not path.is_symlink()}

    def write_private(self, relative, content):
        path = self.root / relative
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(content)
        path.chmod(0o600)
        return path

    def test_generates_distinct_private_tokens_and_reuses_them(self):
        self.run_initializer(LORE_VAULT_KEY="this-value-is-not-consumed")
        before = self.snapshot()
        self.assertEqual(len(before), 8)
        tokens = [before[f"{agent}/token"] for agent in AGENTS]
        tokens.append(before["browser/token"])
        self.assertEqual(len(set(tokens)), 6)
        self.assertTrue(all(re.fullmatch(rb"[0-9a-f]{64}\n", value) for value in tokens))
        self.assertTrue(before["lore/browser-token"] == before["browser/token"])
        manifest = dict(entry.split(":", 1) for entry in before["lore/runner-tokens"].decode().strip().split(","))
        self.assertEqual(set(manifest), {f"{agent}-builtin" for agent in AGENTS})
        self.assertTrue(all(manifest[f"{agent}-builtin"] == before[f"{agent}/token"].decode().strip()
                            for agent in AGENTS))
        for path in self.root.rglob("*"):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700 if path.is_dir() else 0o600)
        self.run_initializer()
        self.assertTrue(self.snapshot() == before, "a restart rotated a credential")
        self.assertFalse(list(self.root.rglob(".secret.*")))
        self.assertFalse(list(self.root.rglob(".manifest.*")))

    def test_imports_matching_legacy_values_and_preserves_them(self):
        self.run_initializer(
            LORE_RUNNER_TOKENS=f" Claude-Builtin : claude/anthropic : {FIXTURE_A},codex-builtin:{FIXTURE_B}",
            LORE_RUNNER_TOKEN_CLAUDE=FIXTURE_A,
            LORE_BROWSER_TOKEN=FIXTURE_C,
        )
        before = self.snapshot()
        self.assertTrue(before["claude/token"].decode().strip() == FIXTURE_A)
        self.assertTrue(before["codex/token"].decode().strip() == FIXTURE_B)
        self.assertTrue(before["browser/token"].decode().strip() == FIXTURE_C)
        self.run_initializer()
        self.assertTrue(self.snapshot() == before)

    def test_legacy_manifest_conflicts_fail_before_token_creation(self):
        self.run_initializer(False, LORE_RUNNER_TOKENS=f"claude-builtin:{FIXTURE_A}",
                             LORE_RUNNER_TOKEN_CLAUDE=FIXTURE_B)
        self.assertFalse(self.snapshot())

    def test_saved_values_cannot_be_silently_rotated_by_environment(self):
        self.run_initializer(LORE_RUNNER_TOKEN_CLAUDE=FIXTURE_A)
        before = self.snapshot()
        self.run_initializer(False, LORE_RUNNER_TOKEN_CLAUDE=FIXTURE_B)
        self.assertTrue(self.snapshot() == before)
        self.run_initializer(False, LORE_BROWSER_TOKEN=FIXTURE_C)
        self.assertTrue(self.snapshot() == before)

    def test_missing_copy_is_recovered_without_rotation(self):
        self.run_initializer()
        before = self.snapshot()
        (self.root / "claude/token").unlink()
        (self.root / "lore/browser-token").unlink()
        self.run_initializer()
        self.assertTrue(self.snapshot() == before)
        (self.root / "lore/runner-tokens").unlink()
        (self.root / "browser/token").unlink()
        self.run_initializer()
        self.assertTrue(self.snapshot() == before)

    def test_disagreeing_saved_browser_copies_are_refused(self):
        self.run_initializer()
        self.write_private("browser/token", (FIXTURE_A + "\n").encode())
        before = self.snapshot()
        self.run_initializer(False)
        self.assertTrue(self.snapshot() == before)

    def test_symbolic_link_is_not_followed(self):
        outside = Path(self.temporary.name) / "outside"
        outside.write_text(FIXTURE_A + "\n")
        outside.chmod(0o600)
        (self.root / "claude").mkdir(mode=0o700)
        (self.root / "claude/token").symlink_to(outside)
        self.run_initializer(False)
        self.assertTrue(outside.read_text() == FIXTURE_A + "\n")

    def test_symbolic_directory_is_not_followed(self):
        outside = Path(self.temporary.name) / "outside"
        outside.mkdir(mode=0o700)
        (self.root / "claude").symlink_to(outside, target_is_directory=True)
        self.run_initializer(False)
        self.assertFalse(list(outside.iterdir()))

    def test_hard_link_and_open_permissions_are_refused(self):
        path = self.write_private("claude/token", (FIXTURE_A + "\n").encode())
        link = Path(self.temporary.name) / "second-link"
        os.link(path, link)
        self.run_initializer(False)
        link.unlink()
        path.chmod(0o644)
        self.run_initializer(False)
        self.assertTrue(path.read_text() == FIXTURE_A + "\n")

    def test_fifo_is_rejected_without_waiting_for_a_writer(self):
        (self.root / "claude").mkdir(mode=0o700)
        os.mkfifo(self.root / "claude/token", 0o600)
        self.run_initializer(False)

    def test_damaged_tokens_are_rejected_without_replacement(self):
        for content in (b"", b"short\n", b"x" * 8194, (FIXTURE_A + "\n\n").encode(),
                        (FIXTURE_A + "\x00").encode(), (FIXTURE_A + "\x00\n").encode()):
            with self.subTest(length=len(content)):
                path = self.write_private("claude/token", content)
                self.run_initializer(False)
                self.assertTrue(path.read_bytes() == content)

    def test_bad_manifests_are_rejected_without_secret_output(self):
        for value in (
            "missing-separator", f"unknown-builtin:{FIXTURE_A}",
            f"claude-builtin:{FIXTURE_A},claude-builtin:{FIXTURE_A}",
            f"claude-builtin:codex:{FIXTURE_A}", f"opencode-builtin:opencode:{FIXTURE_A}",
        ):
            with self.subTest(case=value.split(":", 1)[0]):
                self.run_initializer(False, LORE_RUNNER_TOKENS=value)
        self.assertFalse(self.snapshot())
        self.write_private("lore/runner-tokens", f"claude-builtin:{FIXTURE_A}\n".encode())
        self.run_initializer(False)
        self.assertEqual(set(self.snapshot()), {"lore/runner-tokens"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
