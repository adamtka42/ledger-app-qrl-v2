"""The new display-format authority is independent and has no production fallback."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest
from test_token_metadata_key import ISSUER, TEST_ISSUER, P256_P

REPO = Path(__file__).resolve().parents[1]


class FilterIssuerBuildTests(unittest.TestCase):
    def run_config(self, *settings):
        with tempfile.TemporaryDirectory() as sdk:
            Path(sdk, "Makefile.standard_app").write_text(
                ".PHONY: print_issuer\nprint_issuer:\n\t@printf '%s' '$(DEFINES)'\n")
            env = {k: v for k, v in os.environ.items()
                   if not k.startswith(("TYPED_FILTER_", "TOKEN_METADATA_")) and
                   k not in ("MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES")}
            return subprocess.run(["make", "--no-print-directory", "print_issuer",
                                   f"BOLOS_SDK={sdk}", *settings], cwd=REPO,
                                  env=env, text=True, capture_output=True)

    def test_default_and_production(self):
        result = self.run_config()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("TYPED_FILTER", result.stdout)
        expected = ",".join(f"0x{byte:02x}" for byte in bytes.fromhex(ISSUER))
        for key in (ISSUER, ISSUER.upper()):
            result = self.run_config(f"TYPED_FILTER_PUBLIC_KEY={key}")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, f"TYPED_FILTER_PUBLIC_KEY_BYTES={expected}")

    def test_independent_authorities(self):
        # Reflect the valid issuer's y coordinate to get a distinct public point.
        other = ISSUER[:66] + f"{P256_P - int(ISSUER[66:], 16):064x}"
        result = self.run_config(f"TOKEN_METADATA_PUBLIC_KEY={ISSUER}",
                                 f"TYPED_FILTER_PUBLIC_KEY={other}")
        self.assertEqual(result.returncode, 0, result.stderr)
        for prefix, key in (("TOKEN_METADATA", ISSUER), ("TYPED_FILTER", other)):
            expected = ",".join(f"0x{byte:02x}" for byte in bytes.fromhex(key))
            self.assertIn(f"{prefix}_PUBLIC_KEY_BYTES={expected}", result.stdout.split())

    def test_debug_only_test_authority(self):
        result = self.run_config("DEBUG=1", "TYPED_FILTER_TEST_KEY=1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "TYPED_FILTER_TEST_KEY")
        for settings in [("TYPED_FILTER_TEST_KEY=1",),
                         ("DEBUG=0", "TYPED_FILTER_TEST_KEY=1"),
                         ("DEBUG=1", "TYPED_FILTER_TEST_KEY=1", f"TYPED_FILTER_PUBLIC_KEY={ISSUER}"),
                         (f"TYPED_FILTER_PUBLIC_KEY={TEST_ISSUER}",),
                         (f"TYPED_FILTER_PUBLIC_KEY={TEST_ISSUER.upper()}",)]:
            result = self.run_config(*settings)
            self.assertNotEqual(result.returncode, 0, settings)
            self.assertIn("TYPED_FILTER", result.stderr)

    def test_malformed_and_invalid_points(self):
        for key in ("04", "0x" + ISSUER, ISSUER + "00", "'", "04" + "00" * 64, ISSUER[:-1] + "0"):
            result = self.run_config(f"TYPED_FILTER_PUBLIC_KEY={key}")
            self.assertNotEqual(result.returncode, 0, key)
            self.assertIn("TYPED_FILTER_PUBLIC_KEY", result.stderr)


if __name__ == "__main__":
    unittest.main()
