#!/usr/bin/env python3
"""Validate the single public Tesla key payload without external packages."""

from __future__ import annotations

import argparse
import base64
import sys
from pathlib import Path

KEY_RELATIVE = Path(".well-known/appspecific/com.tesla.3p.public-key.pem")
ALLOWED_FILES = {Path(".nojekyll"), KEY_RELATIVE, Path("CNAME")}
EC_PUBLIC_KEY_OID = bytes.fromhex("2a8648ce3d0201")
PRIME256V1_OID = bytes.fromhex("2a8648ce3d030107")
P256_P = int("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
P256_A = P256_P - 3
P256_B = int("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)


class ValidationError(ValueError):
    pass


def read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset + 2 > len(data):
        raise ValidationError("Truncated DER value")
    tag = data[offset]
    first_length = data[offset + 1]
    cursor = offset + 2
    if first_length & 0x80:
        count = first_length & 0x7F
        if count == 0 or count > 4 or cursor + count > len(data):
            raise ValidationError("Invalid DER length")
        length = int.from_bytes(data[cursor : cursor + count], "big")
        cursor += count
        if length < 128:
            raise ValidationError("Non-canonical DER length")
    else:
        length = first_length
    end = cursor + length
    if end > len(data):
        raise ValidationError("Truncated DER payload")
    return tag, data[cursor:end], end


def require_tlv(data: bytes, offset: int, expected_tag: int) -> tuple[bytes, int]:
    tag, value, end = read_tlv(data, offset)
    if tag != expected_tag:
        raise ValidationError(f"Expected DER tag 0x{expected_tag:02x}, got 0x{tag:02x}")
    return value, end


def parse_public_key(pem: bytes) -> tuple[int, int]:
    try:
        text = pem.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValidationError("PEM must contain ASCII text") from exc
    begin = "-----BEGIN PUBLIC KEY-----"
    end = "-----END PUBLIC KEY-----"
    if text.count(begin) != 1 or text.count(end) != 1:
        raise ValidationError("Expected exactly one SubjectPublicKeyInfo PUBLIC KEY PEM block")
    if "PRIVATE KEY" in text:
        raise ValidationError("Private key material is forbidden")
    body = text.split(begin, 1)[1].split(end, 1)[0]
    try:
        der = base64.b64decode("".join(body.split()), validate=True)
    except Exception as exc:  # noqa: BLE001 - convert malformed input to a concise validation error
        raise ValidationError("PEM body is not valid base64") from exc

    outer, outer_end = require_tlv(der, 0, 0x30)
    if outer_end != len(der):
        raise ValidationError("Trailing bytes after SubjectPublicKeyInfo")
    algorithm, cursor = require_tlv(outer, 0, 0x30)
    oid, algorithm_cursor = require_tlv(algorithm, 0, 0x06)
    curve_oid, algorithm_cursor = require_tlv(algorithm, algorithm_cursor, 0x06)
    if algorithm_cursor != len(algorithm):
        raise ValidationError("Unexpected AlgorithmIdentifier fields")
    if oid != EC_PUBLIC_KEY_OID:
        raise ValidationError("Public key algorithm is not id-ecPublicKey")
    if curve_oid != PRIME256V1_OID:
        raise ValidationError("Tesla requires the prime256v1 / secp256r1 curve")

    bit_string, cursor = require_tlv(outer, cursor, 0x03)
    if cursor != len(outer) or len(bit_string) != 66 or bit_string[0] != 0:
        raise ValidationError("Expected one uncompressed P-256 point in the public key")
    point = bit_string[1:]
    if point[0] != 0x04:
        raise ValidationError("Expected an uncompressed P-256 point")
    x = int.from_bytes(point[1:33], "big")
    y = int.from_bytes(point[33:65], "big")
    if x >= P256_P or y >= P256_P:
        raise ValidationError("P-256 point coordinate is outside the field")
    if pow(y, 2, P256_P) != (pow(x, 3, P256_P) + P256_A * x + P256_B) % P256_P:
        raise ValidationError("Public point is not on the P-256 curve")
    return x, y


def validate_site(root: Path) -> None:
    if root.is_symlink() or not root.is_dir():
        raise ValidationError("Site root must be a real directory, not a symlink")
    files: set[Path] = set()
    for path in root.rglob("*"):
        if path.is_symlink():
            raise ValidationError(f"Symlink is forbidden: {path.relative_to(root)}")
        if path.is_file():
            relative = path.relative_to(root)
            files.add(relative)
            data = path.read_bytes()
            if any(marker in data for marker in (b"BEGIN PRIVATE KEY", b"BEGIN EC PRIVATE KEY", b"BEGIN RSA PRIVATE KEY")):
                raise ValidationError(f"Private key material is forbidden: {relative}")
    if files - ALLOWED_FILES:
        extras = ", ".join(sorted(path.as_posix() for path in files - ALLOWED_FILES))
        raise ValidationError(f"Unexpected public payload(s): {extras}")
    missing = {Path(".nojekyll"), KEY_RELATIVE} - files
    if missing:
        raise ValidationError("Required site file(s) missing: " + ", ".join(sorted(p.as_posix() for p in missing)))
    if (root / ".nojekyll").stat().st_size != 0:
        raise ValidationError(".nojekyll must be an empty marker file")
    cname = root / "CNAME"
    if cname.exists() and cname.read_text(encoding="ascii").strip() != "tesla.cai-techniek.nl":
        raise ValidationError("CNAME must be exactly tesla.cai-techniek.nl")
    key_path = root / KEY_RELATIVE
    key_data = key_path.read_bytes()
    if not key_data.endswith(b"\n"):
        raise ValidationError("Public key PEM must end with a newline")
    if len(key_data) > 1024:
        raise ValidationError("Public key PEM exceeds the 1 KiB safety limit")
    parse_public_key(key_data)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path("site"))
    args = parser.parse_args()
    try:
        validate_site(args.root.resolve(strict=True))
    except (OSError, ValidationError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print(f"PASS: {args.root} contains one valid public P-256 key and no private payloads")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
