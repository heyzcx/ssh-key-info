#!/usr/bin/env python3
"""Inspect an OpenSSH public key: type, size, fingerprints, comment.

Reads keys in the one-line authorized_keys format, e.g.
    ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... user@host

Fingerprints match `ssh-keygen -lf <key.pub>` (SHA256) and
`ssh-keygen -E md5 -lf <key.pub>` (MD5). Zero dependencies.
"""

import argparse
import base64
import binascii
import hashlib
import json
import struct
import sys

# Friendly names and nominal sizes for common key types.
KEY_TYPES = {
    "ssh-rsa": "RSA",
    "ssh-dss": "DSA",
    "ssh-ed25519": "ED25519",
    "ecdsa-sha2-nistp256": "ECDSA",
    "ecdsa-sha2-nistp384": "ECDSA",
    "ecdsa-sha2-nistp521": "ECDSA",
    "sk-ssh-ed25519@openssh.com": "ED25519-SK",
    "sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA-SK",
    "ssh-rsa-cert-v01@openssh.com": "RSA-CERT",
    "ssh-ed25519-cert-v01@openssh.com": "ED25519-CERT",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com": "ECDSA-CERT",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com": "ECDSA-CERT",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com": "ECDSA-CERT",
}

ECDSA_BITS = {"nistp256": 256, "nistp384": 384, "nistp521": 521}


def read_fields(blob):
    """Split an OpenSSH wire-format blob into its length-prefixed fields."""
    fields = []
    offset = 0
    while offset < len(blob):
        if offset + 4 > len(blob):
            raise ValueError("truncated field length")
        (length,) = struct.unpack(">I", blob[offset : offset + 4])
        offset += 4
        if offset + length > len(blob):
            raise ValueError("truncated field data")
        fields.append(blob[offset : offset + length])
        offset += length
    return fields


def mpint_bits(data):
    """Bit length of an SSH mpint (two's complement, big-endian)."""
    value = int.from_bytes(data, "big", signed=True)
    return value.bit_length()


def key_bits(key_type, fields):
    """Best-effort key size in bits, or None when it cannot be derived."""
    try:
        if key_type == "ssh-rsa":
            # fields: type, e, n
            return mpint_bits(fields[2])
        if key_type == "ssh-dss":
            # fields: type, p, q, g, y
            return mpint_bits(fields[1])
        if key_type.startswith("ecdsa-sha2-"):
            # fields: type, curve name, public point
            curve = fields[1].decode("ascii", "replace")
            return ECDSA_BITS.get(curve)
        if key_type in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
            return 256
        if key_type == "sk-ecdsa-sha2-nistp256@openssh.com":
            return 256
    except (IndexError, ValueError):
        return None
    return None


def parse_key_line(line):
    """Parse one authorized_keys-style line into a dict of key facts."""
    parts = line.strip().split()
    if len(parts) < 2:
        raise ValueError("expected '<type> <base64> [comment]'")
    key_type, encoded = parts[0], parts[1]
    comment = " ".join(parts[2:])
    try:
        blob = base64.b64decode(encoded, validate=True)
    except binascii.Error as exc:
        raise ValueError(f"invalid base64 key data: {exc}") from exc
    fields = read_fields(blob)
    if not fields:
        raise ValueError("empty key blob")
    embedded_type = fields[0].decode("ascii", "replace")
    if embedded_type != key_type:
        raise ValueError(
            f"type mismatch: line says {key_type!r}, blob says {embedded_type!r}"
        )
    sha256 = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    md5 = ":".join(f"{byte:02x}" for byte in hashlib.md5(blob).digest())
    return {
        "type": key_type,
        "algorithm": KEY_TYPES.get(key_type, key_type),
        "bits": key_bits(key_type, fields),
        "sha256_fingerprint": f"SHA256:{sha256}",
        "md5_fingerprint": f"MD5:{md5}",
        "comment": comment,
    }


def collect_lines(args):
    lines = []
    if args.key:
        lines.append(args.key)
    for path in args.files:
        if path == "-":
            lines.extend(sys.stdin.read().splitlines())
        else:
            with open(path, encoding="utf-8") as handle:
                lines.extend(handle.read().splitlines())
    # Skip blanks and comments so an authorized_keys file can be fed in whole.
    return [ln for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Show type, size and fingerprints of OpenSSH public keys."
    )
    parser.add_argument("files", nargs="*", help="public key files ('-' for stdin)")
    parser.add_argument("-k", "--key", help="a single key line given inline")
    parser.add_argument("--json", action="store_true", help="emit JSON")
    args = parser.parse_args(argv)
    if not args.files and not args.key:
        parser.error("give at least one key file or --key")

    results, errors = [], []
    for line in collect_lines(args):
        try:
            results.append(parse_key_line(line))
        except ValueError as exc:
            errors.append(str(exc))

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for info in results:
            bits = info["bits"] if info["bits"] is not None else "?"
            print(f"{bits} {info['sha256_fingerprint']} {info['comment']} ({info['algorithm']})".rstrip())
            print(f"    type: {info['type']}")
            print(f"    md5:  {info['md5_fingerprint']}")
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
