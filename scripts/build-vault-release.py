"""Build both Linux archives and print the file metadata needed for Lore uploads."""

import argparse
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile

import release

ROOT = Path(__file__).resolve().parents[1]


def package(binaries, dest, arch, epoch):
    archive = dest / f"project-lore-linux-{arch}.tar.gz"
    with tarfile.open(archive, "x:gz", format=tarfile.USTAR_FORMAT) as tar:
        for name in ("lore", "lore-whatsapp"):
            path = binaries / name
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"Expected a regular file named {name}")
            member = tarfile.TarInfo(name)
            member.size = path.stat().st_size
            member.mode = 0o755
            member.mtime = epoch
            with path.open("rb") as source:
                tar.addfile(member, source)
    checksum = archive.with_name(archive.name + ".sha256")
    checksum.write_bytes(f"{release.digest(archive)}  {archive.name}\n".encode("ascii"))


def build(dest):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()

    sha = git("rev-parse", "HEAD")
    epoch = int(git("show", "-s", "--format=%ct", sha))
    subprocess.run(["git", "diff", "--quiet", sha, "--"], cwd=ROOT, check=True)
    dest.mkdir(parents=True, exist_ok=True)
    if any(dest.iterdir()):
        raise ValueError("Choose an empty output directory")
    with tempfile.TemporaryDirectory(prefix="lore-build-") as tmp:
        work = Path(tmp)
        src = work / "source.tar"
        subprocess.run(["git", "archive", "--format=tar", "-o", str(src), sha],
                       cwd=ROOT, check=True)
        for arch in release.ARCHITECTURES:
            with src.open("rb") as source:
                subprocess.run([
                    "docker", "buildx", "build", "--platform", f"linux/{arch}",
                    "--target", "source-binaries", "--output", f"type=local,dest={arch}",
                    "--build-arg", f"LORE_BUILD_SHA={sha[:12]}",
                    "--build-arg", f"LORE_BUILD_EPOCH={epoch}", "-",
                ], cwd=work, stdin=source, check=True)
            package(work / arch, dest, arch, epoch)
    files = release.verify_assets(dest, release.ARCHITECTURES, epoch)
    return dict(target_sha=sha, tag="build-" + sha[:12], files=files)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path)
    print(json.dumps(build(cli.parse_args().output.resolve()), indent=2))
