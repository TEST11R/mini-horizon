#!/usr/bin/env python3
"""Offline ML-DSA-65 signed Mini Horizon binary distribution (laboratory only)."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from install import BINARIES, protected_directory

# Canonical DER SubjectPublicKeyInfo header for ML-DSA-65 (OID
# 2.16.840.1.101.3.4.3.18, absent parameters, 1952-byte public key).
SPKI_HEADER = bytes.fromhex("308207b2300b0609608648016503040312038207a100")
SIGNATURE_BYTES = 3309
DOMAIN = b"MH-BUNDLE1\n"
LIMIT = 65536


def regular(path, private=False):
    path = Path(path).absolute()
    protected_directory(path.parent)
    m = path.lstat()
    if (not stat.S_ISREG(m.st_mode) or m.st_uid not in (0, os.geteuid())
            or m.st_mode & 0o022 or (private and m.st_mode & 0o077)):
        raise ValueError("protected regular file required: " + path.name)
    return path


def bounded(path, limit):
    path = regular(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ValueError("nonregular bundle member")
        raw = f.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("oversized bundle metadata")
    return raw


def openssl(executable, *args):
    return subprocess.run([str(executable), *map(str, args)], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=60).stdout


def require_key(executable, key, private=False):
    key = regular(key, private)
    args = ["pkey", "-in", key, "-pubout", "-outform", "DER"]
    if not private:
        args.insert(1, "-pubin")
    der = openssl(executable, *args)
    if len(der) != len(SPKI_HEADER) + 1952 or not der.startswith(SPKI_HEADER):
        raise ValueError("ML-DSA-65 public key required")
    return key


def revision(value):
    if not re.fullmatch(r"[0-9a-f]{40}", value):
        raise ValueError("independently verified full source revision required")
    return value


def manifest(raw, expected, signed):
    doc = json.loads(raw)
    fields = {"format", "source_revision", "qualification", "installation",
              "services_started", "files"}
    if not isinstance(doc, dict) or set(doc) != fields or type(doc["format"]) is not int:
        raise ValueError("invalid Mini Horizon manifest")
    if (doc["format"] != 1 or doc["source_revision"] != revision(expected)
            or doc["qualification"] != "lab-only" or doc["services_started"] is not False
            or doc["installation"] != ("signed-binary-distribution" if signed else
                                       "trusted-local-source-build")):
        raise ValueError("wrong release revision or scope")
    files = doc["files"]
    if (not isinstance(files, dict) or set(files) != set(BINARIES)
            or any(not isinstance(h, str) or not re.fullmatch(r"[0-9a-f]{64}", h)
                   for h in files.values())):
        raise ValueError("invalid binary inventory")
    return doc


def transfer(src, dest=None):
    src = regular(src)
    fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    h = hashlib.sha256()
    with os.fdopen(fd, "rb") as inp:
        m = os.fstat(inp.fileno())
        if not stat.S_ISREG(m.st_mode) or not m.st_mode & 0o100:
            raise ValueError("expected regular executable: " + src.name)
        if dest is None:
            for chunk in iter(lambda: inp.read(1024 * 1024), b""):
                h.update(chunk)
        else:
            with dest.open("xb") as out:
                for chunk in iter(lambda: inp.read(1024 * 1024), b""):
                    h.update(chunk)
                    out.write(chunk)
                os.fchmod(out.fileno(), 0o700)
                out.flush()
                os.fsync(out.fileno())
    return h.hexdigest()


def verify_files(source, doc, stage=None):
    directory = protected_directory(source / "bin")
    if set(p.name for p in directory.iterdir()) != set(BINARIES):
        raise ValueError("unexpected binary directory contents")
    if stage is not None:
        (stage / "bin").mkdir(mode=0o700)
    for name in BINARIES:
        if transfer(directory / name, None if stage is None else stage / "bin" / name) != doc["files"][name]:
            raise ValueError("binary digest mismatch: " + name)


def write(path, raw):
    with path.open("xb") as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def verify_signature(executable, key, raw, signature):
    key = require_key(executable, key)
    if len(signature) != SIGNATURE_BYTES:
        raise ValueError("invalid ML-DSA-65 signature size")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        write(tmp / "message", DOMAIN + raw)
        write(tmp / "signature", signature)
        openssl(executable, "pkeyutl", "-verify", "-pubin", "-inkey", key,
                "-rawin", "-in", tmp / "message", "-sigfile", tmp / "signature")


def sign(executable, key, raw):
    key = require_key(executable, key, private=True)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        write(tmp / "message", DOMAIN + raw)
        sig = openssl(executable, "pkeyutl", "-sign", "-inkey", key,
                      "-rawin", "-in", tmp / "message")
    if len(sig) != SIGNATURE_BYTES:
        raise ValueError("invalid ML-DSA-65 signature size")
    return sig


def signed_inputs(executable, source, key, expected):
    raw = bounded(source / "manifest.json", LIMIT)
    sig = bounded(source / "manifest.sig", SIGNATURE_BYTES)
    verify_signature(executable, key, raw, sig)
    return manifest(raw, expected, True), raw, sig


def select_release(executable, root, key, expected, target):
    """Select an installed release for the next start, with compare-and-swap."""
    root = protected_directory(root)
    info = root.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("private caller-owned release directory required")
    key = regular(key)
    if key.is_relative_to(root):
        raise ValueError("independently stored verification key required")
    target = revision(target)
    expected = None if expected == "none" else revision(expected)
    current = root / "current"
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            active = revision(os.readlink(current))
        except FileNotFoundError:
            active = None
        if active not in (expected, target):
            raise ValueError("selected revision differs from expected revision")
        prefix = protected_directory(root / target)
        doc, _, _ = signed_inputs(executable, prefix, key, target)
        verify_files(prefix, doc)
        if active != target:
            with tempfile.TemporaryDirectory(prefix=".horizon-selection-", dir=root) as tmp:
                candidate = Path(tmp) / "current"
                candidate.symlink_to(target)
                os.replace(candidate, current)
        try:
            os.fsync(fd)
        except OSError as exc:
            raise RuntimeError("selection durability uncertain; repeat the exact selection") from exc
    finally:
        os.close(fd)


def publish(executable, source, dest, key, expected, packing):
    source = protected_directory(source)
    dest = Path(dest).absolute()
    parent = protected_directory(dest.parent)
    if dest.is_relative_to(source) or source.is_relative_to(dest):
        raise ValueError("source and destination must be separate")
    key = regular(key, private=packing)
    if key.is_relative_to(source) or key.is_relative_to(dest):
        raise ValueError("independently stored signing or verification key required")
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if os.path.lexists(dest):
            raise ValueError("fresh destination required")
        with tempfile.TemporaryDirectory(prefix=".horizon-bundle-", dir=parent) as tmp:
            stage = Path(tmp) / "release"
            stage.mkdir(mode=0o700)
            if packing:
                doc = manifest(bounded(source / "manifest.json", LIMIT), expected, False)
                verify_files(source, doc, stage)
                doc["installation"] = "signed-binary-distribution"
                raw = (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode()
                sig = sign(executable, key, raw)
            else:
                doc, raw, sig = signed_inputs(executable, source, key, expected)
                verify_files(source, doc, stage)
            write(stage / "manifest.json", raw)
            write(stage / "manifest.sig", sig)
            sync_dir(stage / "bin")
            sync_dir(stage)
            if os.path.lexists(dest):
                raise ValueError("destination appeared; refusing replacement")
            os.rename(stage, dest)
            try:
                os.fsync(fd)
            except OSError as exc:
                raise RuntimeError("publication durability uncertain; verify visible destination before retry") from exc
    finally:
        os.close(fd)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", type=Path, default=Path("/usr/bin/openssl"),
                        help="trusted OpenSSL 3.5+ with ML-DSA-65")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("pack", "install", "verify"):
        p = sub.add_parser(command)
        p.add_argument("source", type=Path)
        if command != "verify":
            p.add_argument("destination", type=Path)
        p.add_argument("key", type=Path, help="private signing key for pack; independent public key otherwise")
        p.add_argument("--revision", required=True)
    select = sub.add_parser("select", help="select an installed release for the next lab start")
    select.add_argument("root", type=Path, help="private directory containing signed revision slots")
    select.add_argument("key", type=Path, help="independent public verification key")
    select.add_argument("--expected", required=True, help="current revision, or 'none' for first selection")
    select.add_argument("--revision", required=True, help="revision to select")
    args = parser.parse_args()
    try:
        if os.uname().sysname != "Linux" or os.uname().machine != "x86_64" or os.geteuid() == 0:
            raise ValueError("Linux x86_64 and dedicated non-root account required")
        executable = regular(args.openssl.resolve(strict=True))
        if args.command == "select":
            select_release(executable, args.root, args.key, args.expected, args.revision)
            print("Signed Mini Horizon laboratory release selected for the next start:", args.revision)
            return 0
        source = protected_directory(args.source)
        if args.command == "verify":
            key = regular(args.key)
            if key.is_relative_to(source):
                raise ValueError("independent verification key required")
            doc, _, _ = signed_inputs(executable, source, key, args.revision)
            verify_files(source, doc)
            print("Signed Mini Horizon laboratory binaries verified.")
        else:
            publish(executable, source, args.destination, args.key, args.revision,
                    args.command == "pack")
            print("Signed Mini Horizon laboratory release published:", args.destination)
        return 0
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        parser.exit(1, "Mini Horizon bundle refused: " + str(exc) + "\n")


if __name__ == "__main__":
    raise SystemExit(main())
