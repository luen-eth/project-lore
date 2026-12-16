"""Exercise the offline Windows/Linux build helper without Docker or network access."""
import importlib.util
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
SPEC = importlib.util.spec_from_file_location("builder", SCRIPTS / "build-vault-release.py")
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)


class VaultPublishTest(unittest.TestCase):
    def test_builds_from_one_revision_and_emits_portable_checksums(self):
        sha = "a" * 40
        epoch = 1700000000

        def run(cmd, cwd, check, stdin=None):
            self.assertTrue(check)
            if cmd[:2] == ["git", "diff"]:
                self.assertIn(sha, cmd)
            elif cmd[:2] == ["git", "archive"]:
                self.assertEqual(cmd[-1], sha)
                Path(cmd[-2]).write_bytes(b"committed tree")
            else:
                self.assertEqual(cmd[:3], ["docker", "buildx", "build"])
                self.assertEqual(stdin.read(), b"committed tree")
                self.assertIn(f"LORE_BUILD_SHA={sha[:12]}", cmd)
                self.assertIn(f"LORE_BUILD_EPOCH={epoch}", cmd)
                arch = cmd[cmd.index("--platform") + 1].split("/")[-1]
                self.assertIn(f"type=local,dest={arch}", cmd)
                out = cwd / arch
                out.mkdir()
                for name in ("lore", "lore-whatsapp"):
                    binary = bytearray(128)
                    binary[:6] = b"\x7fELF\x02\x01"
                    struct.pack_into("<H", binary, 18, {"amd64": 62, "arm64": 183}[arch])
                    (out / name).write_bytes(binary)

        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(builder.subprocess, "check_output", side_effect=[sha, str(epoch)]), \
                patch.object(builder.subprocess, "run", side_effect=run):
            dest = Path(tmp) / "build output"
            manifest = builder.build(dest)
            self.assertEqual(manifest["tag"], "build-" + sha[:12])
            self.assertEqual(manifest["target_sha"], sha)
            self.assertEqual(len(manifest["files"]), 4)
            for path in dest.glob("*.sha256"):
                self.assertNotIn(b"\r", path.read_bytes())

    def test_does_not_overwrite_existing_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            name = dest / "project-lore-linux-amd64.tar.gz"
            name.write_bytes(b"keep")
            with self.assertRaises(FileExistsError):
                builder.package(dest, dest, "amd64", 123)
            self.assertEqual(name.read_bytes(), b"keep")


if __name__ == "__main__":
    unittest.main()
