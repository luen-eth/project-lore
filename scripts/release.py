#!/usr/bin/env python3
"""Verify committed release archives, then publish a verified main-only draft.

Publication is used only by the manually dispatched release workflow. GitHub's
short-lived job token stays in gh's environment; this script never reads a vault.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tarfile
import tempfile


REPOSITORY = "luen-eth/project-lore"
ARCHITECTURES = {"amd64": 62, "arm64": 183}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def verify_assets(directory, architectures, epoch):
    directory = Path(directory)
    expected = {
        f"project-lore-linux-{arch}.tar.gz{suffix}"
        for arch in architectures for suffix in ("", ".sha256")
    }
    require(directory.is_dir(), "release directory is missing")
    require({path.name for path in directory.iterdir()} == expected,
            "release directory must contain exactly the expected archives and checksums")
    metadata = {}
    for arch in architectures:
        name = f"project-lore-linux-{arch}.tar.gz"
        archive, checksum = directory / name, directory / (name + ".sha256")
        require(not archive.is_symlink() and not checksum.is_symlink(), "release files must not be symlinks")
        value = digest(archive)
        require(checksum.read_text() == f"{value}  {name}\n", "archive checksum does not match")
        with tarfile.open(archive, "r:gz") as tar:
            members = tar.getmembers()
            require([entry.name for entry in members] == ["lore", "lore-whatsapp"],
                    "an archive must contain only lore and lore-whatsapp")
            for entry in members:
                require(entry.isfile() and entry.size > 64 and entry.mode & 0o111,
                        "release members must be nonempty executable regular files")
                require(entry.uid == 0 and entry.gid == 0 and entry.mtime == epoch,
                        "archive ownership or timestamp differs from the committed build")
                header = tar.extractfile(entry).read(64)
                require(header[:6] == b"\x7fELF\x02\x01" and
                        struct.unpack_from("<H", header, 18)[0] == ARCHITECTURES[arch],
                        "release binary has the wrong ELF architecture")
        for path in (archive, checksum):
            metadata[path.name] = {"sha256": digest(path), "size": path.stat().st_size}
    return metadata


def run(*arguments):
    return subprocess.run(arguments, check=True, capture_output=True, text=True).stdout.strip()


def api(path):
    return json.loads(run("gh", "api", path))


def require_main(sha):
    require(api(f"repos/{REPOSITORY}/git/ref/heads/main")["object"]["sha"] == sha,
            "main moved; validate the new commit before publishing")


def require_tag_source(tag, sha):
    refs = api(f"repos/{REPOSITORY}/git/matching-refs/tags/{tag}")
    match = next((entry for entry in refs if entry["ref"] == f"refs/tags/{tag}"), None)
    if match is None:
        return
    obj = match["object"]
    for _ in range(5):
        if obj["type"] == "commit":
            require(obj["sha"] == sha, "an existing release tag names another commit")
            return
        require(obj["type"] == "tag", "release tag does not name a commit")
        obj = api(f"repos/{REPOSITORY}/git/tags/{obj['sha']}")["object"]
    raise ValueError("release tag has too many indirections")


def verify_uploaded(release, metadata, complete):
    assets = release.get("assets", [])
    names = [asset["name"] for asset in assets]
    require(len(names) == len(set(names)) and set(names) <= set(metadata),
            "release has unexpected or duplicate assets")
    if complete:
        require(set(names) == set(metadata), "release is missing an architecture or checksum")
    for asset in assets:
        expected = metadata[asset["name"]]
        require(asset.get("state") == "uploaded" and
                asset.get("digest") == "sha256:" + expected["sha256"] and
                asset.get("size") == expected["size"],
                "GitHub asset digest, size or upload state does not match the validated artifact")


def publication_context(sha):
    require(os.environ.get("GITHUB_ACTIONS") == "true" and
            os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch" and
            os.environ.get("GITHUB_REF") == "refs/heads/main" and
            os.environ.get("GITHUB_REPOSITORY") == REPOSITORY and
            os.environ.get("GITHUB_SHA") == sha and
            os.environ.get("SOURCE_SHA") == sha and
            os.environ.get("EXPECTED_SHA") == sha,
            "publication requires a main workflow dispatch with the exact expected SHA")
    require(bool(os.environ.get("GH_TOKEN")), "the release job token is unavailable")


def publish(directory, sha, metadata):
    publication_context(sha)
    require_main(sha)
    tag = "build-" + sha[:12]
    require_tag_source(tag, sha)
    releases = api(f"repos/{REPOSITORY}/releases?per_page=100")
    release = next((entry for entry in releases if entry["tag_name"] == tag), None)
    if release is not None:
        require(release["target_commitish"] == sha, "existing release has a different source target")
        verify_uploaded(release, metadata, complete=not release["draft"])
        if not release["draft"]:
            require(api(f"repos/{REPOSITORY}/releases/latest")["id"] == release["id"],
                    "this release is already published but is not Latest; it was not changed")
            print(release["html_url"])
            return
    with tempfile.TemporaryDirectory(prefix="lore-release-") as work_name:
        work = Path(work_name)
        if release is None:
            notes = work / "notes.md"
            notes.write_text(
                f"Source: `{sha}`. Native Linux amd64 and arm64 archives contain `lore` and `lore-whatsapp`.\n\n"
                "## Changes\n\n"
                "- Source-aware agent usage reports and shared encrypted model API keys.\n"
                "- Revocable Gateway permission packages and isolated Claude API-mode tasks.\n"
                "- Opt-in Ubuntu/Debian security maintenance and reviewed image/dependency candidates.\n\n"
                "## Validation\n\n"
                "Both native architectures passed the normal Rust suite, their applicable privileged "
                "isolation tests, JavaScript/Python checks, Go bridge tests, archive validation and offline startup smoke. "
                "The x86-64-specific vfork test runs on amd64 only. "
                "The PID-exhaustion stress case, two external-model tests and two owner-database fixture tests "
                "are excluded from this release gate.\n\n"
                "## Upgrade\n\n"
                "Upgrade Lore and all runner containers together: this release uses runner protocol 3. "
                "Remote Gateway tasks currently require Claude Code 2.1.328+ in API mode. "
                "OS maintenance starts disabled/report-only; image, Dokploy and dependency rollout remains manual. "
                "Publishing this release does not deploy an existing service.\n"
            )
            run("gh", "release", "create", tag, "--repo", REPOSITORY,
                "--target", sha, "--draft", "--title", "Project Lore " + tag,
                "--notes-file", str(notes))
            releases = api(f"repos/{REPOSITORY}/releases?per_page=100")
            release = next(entry for entry in releases if entry["tag_name"] == tag)
        require(release["draft"] and release["target_commitish"] == sha, "release draft changed")
        verify_uploaded(release, metadata, complete=False)
        uploaded = {asset["name"] for asset in release["assets"]}
        missing = [str(Path(directory) / name) for name in sorted(set(metadata) - uploaded)]
        if missing:
            run("gh", "release", "upload", tag, "--repo", REPOSITORY, *missing)
        release = api(f"repos/{REPOSITORY}/releases/{release['id']}")
        require(release["draft"] and release["target_commitish"] == sha, "release draft changed during upload")
        verify_uploaded(release, metadata, complete=True)
        downloaded = work / "downloaded"
        downloaded.mkdir()
        run("gh", "release", "download", tag, "--repo", REPOSITORY,
            "--dir", str(downloaded), "--pattern", "project-lore-linux-*.tar.gz*")
        require({path.name for path in downloaded.iterdir()} == set(metadata), "downloaded asset set differs")
        for name, expected in metadata.items():
            require(digest(downloaded / name) == expected["sha256"], "downloaded asset checksum differs")
        # Compare the checksum files themselves before trusting their paths.
        for arch in ARCHITECTURES:
            name = f"project-lore-linux-{arch}.tar.gz.sha256"
            require((downloaded / name).read_bytes() == (Path(directory) / name).read_bytes(),
                    "downloaded checksum file differs")
        require_main(sha)
        require_tag_source(tag, sha)
        current = api(f"repos/{REPOSITORY}/releases/{release['id']}")
        require(current["draft"] and current["target_commitish"] == sha, "release draft changed before publication")
        verify_uploaded(current, metadata, complete=True)
        run("gh", "release", "edit", tag, "--repo", REPOSITORY, "--draft=false", "--latest")
        latest = api(f"repos/{REPOSITORY}/releases/latest")
        require(latest["id"] == release["id"] and latest["tag_name"] == tag and not latest["draft"],
                "published release could not be verified as Latest")
        verify_uploaded(latest, metadata, complete=True)
        require_tag_source(tag, sha)
        print(latest["html_url"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("verify", "publish"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("sha")
    parser.add_argument("--arch", choices=tuple(ARCHITECTURES))
    args = parser.parse_args()
    require(re.fullmatch(r"[0-9a-f]{40}", args.sha), "a full lowercase commit SHA is required")
    require(run("git", "rev-parse", "HEAD") == args.sha, "checkout differs from the validated source")
    require(not (args.command == "publish" and args.arch), "publication requires both architectures")
    epoch = int(run("git", "show", "-s", "--format=%ct", args.sha))
    metadata = verify_assets(args.directory, (args.arch,) if args.arch else tuple(ARCHITECTURES), epoch)
    if args.command == "verify":
        print(json.dumps(metadata, sort_keys=True))
    else:
        publish(args.directory, args.sha, metadata)


if __name__ == "__main__":
    main()
