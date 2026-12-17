#!/usr/bin/env python3
"""Tests for ssh_key_info. Run: python3 -m unittest test_ssh_key_info -v"""

import base64
import hashlib
import struct
import unittest

from ssh_key_info import parse_key_line


def field(data):
    return struct.pack(">I", len(data)) + data


def make_line(key_type, *fields, comment="user@host"):
    blob = field(key_type.encode()) + b"".join(field(f) for f in fields)
    return f"{key_type} {base64.b64encode(blob).decode()} {comment}", blob


class ParseKeyLineTest(unittest.TestCase):
    def test_ed25519(self):
        line, blob = make_line("ssh-ed25519", bytes(range(32)))
        info = parse_key_line(line)
        self.assertEqual(info["algorithm"], "ED25519")
        self.assertEqual(info["bits"], 256)
        self.assertEqual(info["comment"], "user@host")
        expected = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        self.assertEqual(info["sha256_fingerprint"], f"SHA256:{expected}")
        expected_md5 = ":".join(f"{b:02x}" for b in hashlib.md5(blob).digest())
        self.assertEqual(info["md5_fingerprint"], f"MD5:{expected_md5}")

    def test_rsa_bits_from_modulus(self):
        # e = 65537, n = a 2048-bit integer (top bit set, leading zero byte
        # in mpint encoding to keep it positive).
        modulus = (1 << 2047).to_bytes(256, "big")
        line, _ = make_line("ssh-rsa", (65537).to_bytes(3, "big"), b"\x00" + modulus)
        info = parse_key_line(line)
        self.assertEqual(info["algorithm"], "RSA")
        self.assertEqual(info["bits"], 2048)

    def test_ecdsa_bits_from_curve(self):
        line, _ = make_line(
            "ecdsa-sha2-nistp384", b"nistp384", b"\x04" + bytes(96)
        )
        info = parse_key_line(line)
        self.assertEqual(info["algorithm"], "ECDSA")
        self.assertEqual(info["bits"], 384)

    def test_type_mismatch_rejected(self):
        line, _ = make_line("ssh-ed25519", bytes(32))
        with self.assertRaises(ValueError):
            parse_key_line(line.replace("ssh-ed25519", "ssh-rsa", 1))

    def test_bad_base64_rejected(self):
        with self.assertRaises(ValueError):
            parse_key_line("ssh-ed25519 not!!base64 user@host")

    def test_truncated_blob_rejected(self):
        blob = field(b"ssh-ed25519") + struct.pack(">I", 32) + b"\x01\x02"
        line = f"ssh-ed25519 {base64.b64encode(blob).decode()} user@host"
        with self.assertRaises(ValueError):
            parse_key_line(line)


if __name__ == "__main__":
    unittest.main()
