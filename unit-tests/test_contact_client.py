"""Client encoding boundaries, using only the Python standard library."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from application_client.contacts import contact_body, ContactReceipt


class ContactClientTest(unittest.TestCase):
    def test_roundtrip(self):
        for chain, name in ((1, "Alice"), (2**256 - 1, "A" * 24)):
            body = contact_body(chain, b"\x11" * 64, name)
            self.assertEqual(body[0], 1)
            self.assertEqual(body[1:33], chain.to_bytes(32, "big"))
            self.assertEqual(body[33:97], b"\x11" * 64)
            self.assertEqual(body[97], len(name))
            self.assertEqual(body[98:], name.encode())
            self.assertEqual(ContactReceipt(body, bytes(32)).payload(), body + bytes(32))

    def test_invalid_fields(self):
        for name in ("", "A" * 25, " Alice", "Alice ", "_Alice", "Alice_", "A\nB", "A\0B", "Zażółć"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                contact_body(1, bytes(64), name)
        for chain in (0, -1, 2**256):
            with self.subTest(chain=chain), self.assertRaises(ValueError):
                contact_body(chain, bytes(64), "Alice")
        for length in (0, 20, 63, 65):
            with self.subTest(length=length), self.assertRaises(ValueError):
                contact_body(1, bytes(length), "Alice")

    def test_invalid_receipt(self):
        body = contact_body(1, bytes(64), "Alice")
        malformed = [b"", body[:-1], body + b"\0", bytes([2]) + body[1:],
                     body[:97] + b"\x06" + body[98:], body[:98] + b"Ali\nc"]
        for value in malformed:
            with self.subTest(value=value), self.assertRaises(ValueError):
                ContactReceipt(value, bytes(32)).payload()
        for n in (0, 31, 33):
            with self.subTest(n=n), self.assertRaises(ValueError):
                ContactReceipt(body, bytes(n)).payload()


if __name__ == "__main__":
    unittest.main()
