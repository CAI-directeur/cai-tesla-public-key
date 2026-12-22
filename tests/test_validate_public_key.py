import base64
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "validate_public_key.py"
KEY_RELATIVE = Path(".well-known/appspecific/com.tesla.3p.public-key.pem")
EC_PUBLIC_KEY_OID = bytes.fromhex("2a8648ce3d0201")
P256_OID = bytes.fromhex("2a8648ce3d030107")
P384_OID = bytes.fromhex("2b81040022")
P256_P = int("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
P256_A = P256_P - 3
P256_B = int("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)


def tlv(tag: int, payload: bytes) -> bytes:
    size = len(payload)
    length = bytes([size]) if size < 128 else b"\x81" + bytes([size])
    return bytes([tag]) + length + payload


def oid(payload: bytes) -> bytes:
    return tlv(0x06, payload)


def test_p256_point() -> bytes:
    # Construct a valid synthetic point by trying small x values.
    for x in range(2, 1000):
        rhs = (pow(x, 3, P256_P) + P256_A * x + P256_B) % P256_P
        y = pow(rhs, (P256_P + 1) // 4, P256_P)
        if pow(y, 2, P256_P) == rhs:
            return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")
    raise AssertionError("could not find test point")


def test_spki(curve_oid: bytes = P256_OID) -> bytes:
    algorithm = tlv(0x30, oid(EC_PUBLIC_KEY_OID) + oid(curve_oid))
    return tlv(0x30, algorithm + tlv(0x03, b"\x00" + test_p256_point()))


def pem(der: bytes) -> bytes:
    encoded = base64.b64encode(der).decode("ascii")
    return ("-----BEGIN PUBLIC KEY-----\n" + "\n".join(encoded[i : i + 64] for i in range(0, len(encoded), 64)) + "\n-----END PUBLIC KEY-----\n").encode("ascii")


class PublicKeyValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "site"
        key_path = self.root / KEY_RELATIVE
        key_path.parent.mkdir(parents=True)
        key_path.write_bytes(pem(test_spki()))
        (self.root / ".nojekyll").write_bytes(b"")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def run_validator(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, str(SCRIPT), "--root", str(self.root)], text=True, capture_output=True, check=False)

    def test_valid_hidden_path_and_p256_key_pass(self) -> None:
        result = self.run_validator()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PASS:", result.stdout)

    def test_wrong_curve_is_rejected(self) -> None:
        key_path = self.root / KEY_RELATIVE
        key_path.write_bytes(pem(test_spki(P384_OID)))
        result = self.run_validator()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("prime256v1", result.stderr)

    def test_private_key_file_is_rejected(self) -> None:
        (self.root / "private.pem").write_text("-----BEGIN PRIVATE KEY-----\nsynthetic\n", encoding="ascii")
        result = self.run_validator()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Private key material", result.stderr)

    def test_unexpected_site_payload_is_rejected(self) -> None:
        (self.root / "index.html").write_text("not part of this endpoint", encoding="utf-8")
        result = self.run_validator()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unexpected public payload", result.stderr)

    def test_wrong_cname_is_rejected(self) -> None:
        (self.root / "CNAME").write_text("cai-techniek.nl\n", encoding="ascii")
        result = self.run_validator()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("CNAME must be exactly", result.stderr)


if __name__ == "__main__":
    unittest.main()
