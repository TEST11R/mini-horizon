#!/usr/bin/env python3
"""Install current Mini Horizon binaries from a trusted, exact local checkout.

Locked offline source build; no downloaded unsigned executable, production
activation, or remote authorization. Use an unprivileged dedicated account.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

BINARIES = ("horizon-central", "horizon-peer", "horizon-mcp", "horizon-visible-guest")


def protected_directory(path):
    path = Path(path).absolute()
    if path.resolve(strict=True) != path:
        raise ValueError("canonical directory required: " + str(path))
    for part in (path, *path.parents):
        m = part.lstat()
        if not stat.S_ISDIR(m.st_mode) or m.st_uid not in (0, os.geteuid()) or m.st_mode & 0o022:
            raise ValueError("untrusted directory chain: " + str(part))
    return path


def output(args, cwd):
    return subprocess.check_output(args, cwd=cwd, text=True, timeout=30).strip()


def source_identity(source, revision):
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("independently verified full Git revision required")
    if Path(output(["git", "rev-parse", "--show-toplevel"], source)) != source:
        raise ValueError("source must be a Git checkout root")
    if output(["git", "rev-parse", "HEAD"], source) != revision:
        raise ValueError("source revision mismatch")
    if output(["git", "status", "--porcelain", "--untracked-files=normal"], source):
        raise ValueError("source checkout must be clean")


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for data in iter(lambda: f.read(1024 * 1024), b""):
            h.update(data)
    return h.hexdigest()


def stage_binaries(target, stage, revision):
    directory = stage / "bin"
    directory.mkdir(mode=0o700)
    files = {}
    for name in BINARIES:
        src = target / "release" / name
        m = src.lstat()
        if not stat.S_ISREG(m.st_mode) or m.st_uid != os.geteuid() or not m.st_mode & 0o100:
            raise ValueError("expected caller-owned regular executable: " + name)
        dest = directory / name
        with src.open("rb") as inp, dest.open("xb") as out:
            shutil.copyfileobj(inp, out)
            os.fchmod(out.fileno(), 0o700)
            out.flush()
            os.fsync(out.fileno())
        files[name] = digest(dest)
    status = output([str(directory / "horizon-central")], stage)
    for required in ("production-constructor refused", "zero-permit false", "anp-binding not-wired"):
        if required not in status.splitlines():
            raise ValueError("unexpected laboratory runtime status")
    with (stage / "manifest.json").open("x", encoding="utf-8") as out:
        json.dump({"format": 1, "source_revision": revision, "qualification": "lab-only",
                   "installation": "trusted-local-source-build", "services_started": False,
                   "files": files}, out, sort_keys=True)
        out.write("\n")
        out.flush()
        os.fsync(out.fileno())
    for path in (directory, stage):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--revision", required=True)
    p.add_argument("--prefix", required=True, type=Path)
    p.add_argument("--target-dir", required=True, type=Path,
                   help="private existing build-cache directory outside the checkout")
    p.add_argument("--vendor-config", type=Path, help="trusted existing Cargo directory-source config")
    args = p.parse_args()
    try:
        if os.uname().sysname != "Linux" or os.uname().machine != "x86_64" or os.geteuid() == 0:
            raise ValueError("Linux x86_64 and non-root account required")
        source = protected_directory(Path(__file__).resolve().parents[1])
        target = protected_directory(args.target_dir)
        prefix = args.prefix.absolute()
        parent = protected_directory(prefix.parent)
        if (prefix.is_relative_to(source) or source.is_relative_to(prefix)
                or prefix.is_relative_to(target) or target.is_relative_to(prefix)
                or target.is_relative_to(source) or source.is_relative_to(target)):
            raise ValueError("source, build cache and installation must be separate")
        if target.stat().st_uid != os.geteuid() or target.stat().st_mode & 0o077:
            raise ValueError("private caller-owned target directory required")
        source_identity(source, args.revision)
        fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        cache_fd = None
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            cache_fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            fcntl.flock(cache_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if prefix.exists() or prefix.is_symlink():
                raise ValueError("fresh prefix required; existing installation untouched")
            command = ["cargo"]
            if args.vendor_config:
                config = args.vendor_config.absolute()
                protected_directory(config.parent)
                m = config.lstat()
                if not stat.S_ISREG(m.st_mode) or m.st_uid not in (0, os.geteuid()) or m.st_mode & 0o022:
                    raise ValueError("trusted regular Cargo config required")
                command += ["--config", str(config)]
            command += ["build", "--locked", "--offline", "--release", "--target-dir", str(target)]
            for name in BINARIES:
                command += ["--bin", name]
            subprocess.run(command, cwd=source, check=True)
            source_identity(source, args.revision)
            with tempfile.TemporaryDirectory(prefix=".horizon-stage-", dir=parent) as temporary:
                stage = Path(temporary) / "release"
                stage.mkdir(mode=0o700)
                stage_binaries(target, stage, args.revision)
                if prefix.exists() or prefix.is_symlink():
                    raise ValueError("installation destination appeared; refusing replacement")
                os.rename(stage, prefix)
                os.fsync(fd)
            print("Mini Horizon laboratory installed:", prefix)
            print("Run", prefix / "bin" / "horizon-central", "to inspect runtime status.")
            print("No remote execution or production service activated.")
        finally:
            if cache_fd is not None:
                os.close(cache_fd)
            os.close(fd)
        return 0
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        p.exit(1, "Mini Horizon installation refused: " + str(exc) + "\n")


if __name__ == "__main__":
    sys.exit(main())
