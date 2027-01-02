import shutil
import tempfile
import time
import unittest

from services import totp
from services.settings_service import SettingsService
from services.user_service import UserService
from tests._test_db import init_temp_db


class TestTotp(unittest.TestCase):
    def test_rfc6238_sha1_vectors(self):
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        cases = [
            (59, "94287082"),
            (1111111109, "07081804"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
            (20000000000, "65353130"),
        ]
        for timestamp, expected in cases:
            self.assertEqual(totp.totp(secret, timestamp=timestamp, digits=8), expected)
            self.assertTrue(totp.verify_totp(secret, expected, digits=8, timestamp=timestamp))

    def test_qr_data_url(self):
        uri = totp.provisioning_uri(totp.generate_secret(), "alice")
        svg = totp.qr_svg(uri)
        self.assertIn("<svg", svg)
        self.assertTrue(totp.qr_data_url(uri).startswith("data:image/svg+xml;base64,"))

    def test_window_and_invalid_code(self):
        secret = totp.generate_secret()
        code = totp.totp(secret, timestamp=1000)
        self.assertTrue(totp.verify_totp(secret, code, timestamp=1000))
        self.assertTrue(totp.verify_totp(secret, code, timestamp=1030))
        self.assertFalse(totp.verify_totp(secret, code, timestamp=1100))
        self.assertFalse(totp.verify_totp(secret, "abcdef", timestamp=1000))


class TestUserMfa(unittest.TestCase):
    def setUp(self):
        init_temp_db("pdav-totp-")
        UserService._instance = None
        SettingsService._instance = None
        SettingsService._cache.clear()
        self.tmp = tempfile.mkdtemp(prefix="pdav-totp-")
        SettingsService().set_setting("data_dir", self.tmp)
        self.user = UserService().create_user("admin", "secret123", "admin")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_enable_verify_recovery_and_disable(self):
        us = UserService()
        self.assertEqual(us.mfa_status(self.user["id"]), {"enabled": False, "configured": False})
        setup = us.setup_totp(self.user["id"])
        self.assertIn("otpauth://totp/", setup["uri"])
        with self.assertRaises(ValueError):
            us.enable_totp(self.user["id"], "000000")
        current = totp.totp(setup["secret"], timestamp=time.time())
        codes = us.enable_totp(self.user["id"], current)
        self.assertEqual(len(codes), 8)
        self.assertTrue(us.mfa_status(self.user["id"])["enabled"])
        self.assertTrue(us.verify_mfa_code(self.user["id"], current))
        self.assertTrue(us.verify_mfa_code(self.user["id"], codes[0]))
        self.assertFalse(us.verify_mfa_code(self.user["id"], codes[0]))
        with self.assertRaises(ValueError):
            us.disable_totp(self.user["id"], "wrong")
        us.disable_totp(self.user["id"], "secret123")
        self.assertFalse(us.mfa_status(self.user["id"])["enabled"])


if __name__ == "__main__":
    unittest.main()
