"""Offline checks of the release artifact and publication boundaries."""
import importlib.util
import io
import os
from pathlib import Path
import struct
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("lore_release", ROOT / "scripts/release.py")
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)
EPOCH = 1_700_000_000
SHA = "1" * 40


def artifact(directory, machine=62, symlink=False):
    archive = Path(directory) / "project-lore-linux-amd64.tar.gz"
    binary = bytearray(128)
    binary[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", binary, 18, machine)
    with tarfile.open(archive, "w:gz") as tar:
        for name in ("lore", "lore-whatsapp"):
            member = tarfile.TarInfo(name)
            member.mode = 0o755
            member.mtime = EPOCH
            member.size = len(binary)
            if symlink and name == "lore":
                member.type = tarfile.SYMTYPE
                member.linkname = "/tmp/untrusted"
                tar.addfile(member)
            else:
                tar.addfile(member, io.BytesIO(binary))
    checksum = archive.with_name(archive.name + ".sha256")
    checksum.write_text(f"{release.digest(archive)}  {archive.name}\n")
    return archive, checksum


def workflow_environment():
    return {
        "GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REF": "refs/heads/main", "GITHUB_REPOSITORY": release.REPOSITORY,
        "GITHUB_SHA": SHA, "SOURCE_SHA": SHA, "EXPECTED_SHA": SHA,
        "GH_TOKEN": "unit-ci-token",
    }


class ReleaseBoundaries(unittest.TestCase):
    def test_valid_archive_has_only_expected_architecture_and_members(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact(directory)
            result = release.verify_assets(directory, ("amd64",), EPOCH)
            self.assertEqual(len(result), 2)

    def test_mislabeled_architecture_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact(directory, machine=183)
            with self.assertRaisesRegex(ValueError, "architecture"):
                release.verify_assets(directory, ("amd64",), EPOCH)

    def test_links_are_refused_before_extraction(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact(directory, symlink=True)
            with self.assertRaisesRegex(ValueError, "regular files"):
                release.verify_assets(directory, ("amd64",), EPOCH)

    def test_checksum_cannot_name_another_path(self):
        with tempfile.TemporaryDirectory() as directory:
            archive, checksum = artifact(directory)
            checksum.write_text(f"{release.digest(archive)}  ../another-file\n")
            with self.assertRaisesRegex(ValueError, "checksum"):
                release.verify_assets(directory, ("amd64",), EPOCH)

    def test_unexpected_files_and_wrong_commit_timestamps_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact(directory)
            with self.assertRaisesRegex(ValueError, "timestamp"):
                release.verify_assets(directory, ("amd64",), EPOCH + 1)
            (Path(directory) / "extra.txt").write_text("unreviewed")
            with self.assertRaisesRegex(ValueError, "exactly"):
                release.verify_assets(directory, ("amd64",), EPOCH)

    def test_branch_push_and_mismatched_expected_sha_cannot_publish(self):
        env = workflow_environment()
        for field, value in (("GITHUB_EVENT_NAME", "push"), ("GITHUB_REF", "refs/heads/review"), ("EXPECTED_SHA", "2" * 40)):
            with self.subTest(field=field), patch.dict(os.environ, {**env, field: value}, clear=True):
                with self.assertRaisesRegex(ValueError, "main workflow dispatch"):
                    release.publication_context(SHA)

    def test_main_movement_prevents_any_release_write(self):
        with patch.dict(os.environ, workflow_environment(), clear=True), \
                patch.object(release, "api", return_value={"object": {"sha": "2" * 40}}), \
                patch.object(release, "run") as command:
            with self.assertRaisesRegex(ValueError, "main moved"):
                release.publish(Path("unused"), SHA, {})
            command.assert_not_called()

    def test_missing_or_mismatched_remote_asset_digest_blocks_publication(self):
        metadata = {"asset": {"sha256": "a" * 64, "size": 10}}
        for digest in (None, "sha256:" + "b" * 64):
            with self.subTest(digest=digest), self.assertRaisesRegex(ValueError, "digest"):
                release.verify_uploaded({"assets": [{"name": "asset", "state": "uploaded", "size": 10, "digest": digest}]}, metadata, True)
        with self.assertRaisesRegex(ValueError, "missing"):
            release.verify_uploaded({"assets": []}, metadata, True)

    def test_existing_tag_cannot_select_a_different_commit(self):
        tag = "build-" + SHA[:12]
        with patch.object(release, "api", return_value=[{
            "ref": "refs/tags/" + tag, "object": {"type": "commit", "sha": "2" * 40}
        }]):
            with self.assertRaisesRegex(ValueError, "another commit"):
                release.require_tag_source(tag, SHA)


if __name__ == "__main__":
    unittest.main()
