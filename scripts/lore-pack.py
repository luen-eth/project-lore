"""Write a self-contained fast-forward pack without a remote or credentials."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


def prepare(base, head, output_dir=None):
    def commit(ref):
        return subprocess.check_output(
            ["git", "rev-parse", "--verify", "--end-of-options", ref + "^{commit}"],
            text=True,
        ).strip()

    old, new = commit(base), commit(head)
    if old == new or len(old) != 40 or len(new) != 40:
        raise ValueError("Expected two distinct SHA-1 commits")
    subprocess.run(["git", "merge-base", "--is-ancestor", old, new], check=True)
    fd, name = tempfile.mkstemp(prefix="lore-", suffix=".pack", dir=output_dir)
    path = Path(name)
    try:
        with os.fdopen(fd, "wb") as out:
            subprocess.run(
                ["git", "pack-objects", "--revs", "--stdout", "--no-reuse-delta"],
                input=f"{new}\n^{old}\n".encode("ascii"), stdout=out, check=True,
            )
        size = path.stat().st_size
        if size > 64 * 1024 * 1024:
            raise ValueError("Pack exceeds 64 MiB. Push a shorter range first.")
        return dict(expected_head=old, head=new, path=str(path), size=size,
                    sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", help="Current remote SHA or freshly fetched tracking ref")
    parser.add_argument("head", nargs="?", default="HEAD")
    parser.add_argument("--output-dir", type=Path)
    options = parser.parse_args()
    print(json.dumps(prepare(options.base, options.head, options.output_dir)))
