import json
import shutil
import tempfile
import unittest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from services import webauthn as wa
from services.settings_service import SettingsService
from services.user_service import UserService
from tests._test_db import init_temp_db


def _make_key():
    private_key = ec.generate_private_key(ec.SECP256R1())
    numbers = private_key.public_key().public_numbers()
    cose = {
        1: 2, 3: -7, -1: 1,
        -2: numbers.x.to_bytes(32, "big"),
        -3: numbers.y.to_bytes(32, "big"),
    }
    return private_key, cose


class TestWebAuthn(unittest.TestCase):
    def setUp(self):
        init_temp_db("pdav-wa-")
        UserService._instance = None
        SettingsService._instance = None
        SettingsService._cache.clear()
        self.tmp = tempfile.mkdtemp(prefix="pdav-wa-")
        SettingsService().set_setting("data_dir", self.tmp)
        self.user = UserService().create_user("admin", "secret123", "admin")
        self.rp_id, self.origin = "127.0.0.1", "http://127.0.0.1:8000"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _register(self):
        private_key, cose = _make_key()
        cred_id = b"cred-" + b"x" * 10
        options = wa.registration_options(self.user, self.rp_id, self.origin, [])
        client_data = json.dumps({
            "type": "webauthn.create", "challenge": options["challenge"],
            "origin": self.origin,
        }).encode("utf-8")
        auth_data = (
            wa.hashlib.sha256(self.rp_id.encode()).digest()
            + bytes([0x41])
            + (0).to_bytes(4, "big")
            + b"\x00" * 16
            + len(cred_id).to_bytes(2, "big")
            + cred_id
            + wa.cbor_encode(cose)
        )
        attestation = wa.cbor_encode({"fmt": "none", "attStmt": {}, "authData": auth_data})
        credential = {
            "id": wa.b64url_encode(cred_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": wa.b64url_encode(client_data),
                "attestationObject": wa.b64url_encode(attestation),
            },
        }
        verified = wa.verify_registration(credential, self.user["id"])
        self.assertEqual(verified["credential_id"], wa.b64url_encode(cred_id))
        return private_key, verified, cred_id

    def test_registration_and_assertion(self):
        private_key, verified, cred_id = self._register()
        stored = UserService().add_webauthn(
            self.user["id"], "laptop", verified["credential_id"],
            verified["public_key"], verified["sign_count"], verified["transports"],
        )
        self.assertEqual(stored["name"], "laptop")
        self.assertEqual(len(UserService().list_webauthn(self.user["id"])), 1)

        options = wa.login_options(self.user, self.rp_id, self.origin, [verified["credential_id"]])
        client_data = json.dumps({
            "type": "webauthn.get", "challenge": options["challenge"],
            "origin": self.origin,
        }).encode("utf-8")
        auth_data = wa.hashlib.sha256(self.rp_id.encode()).digest() + bytes([0x01]) + (5).to_bytes(4, "big")
        signature = private_key.sign(auth_data + wa.hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
        credential = {
            "id": verified["credential_id"],
            "response": {
                "clientDataJSON": wa.b64url_encode(client_data),
                "authenticatorData": wa.b64url_encode(auth_data),
                "signature": wa.b64url_encode(signature),
            },
        }
        result = wa.verify_assertion(credential, verified["public_key"], 0, self.user["id"])
        self.assertEqual(result["sign_count"], 5)

        # 篡改签名应被拒绝
        options = wa.login_options(self.user, self.rp_id, self.origin, [verified["credential_id"]])
        client_data = json.dumps({
            "type": "webauthn.get", "challenge": options["challenge"], "origin": self.origin,
        }).encode("utf-8")
        bad = dict(credential)
        bad["response"] = {
            **credential["response"],
            "clientDataJSON": wa.b64url_encode(client_data),
            "signature": wa.b64url_encode(b"\x30\x00"),
        }
        with self.assertRaises(ValueError):
            wa.verify_assertion(bad, verified["public_key"], 5, self.user["id"])

    def test_wrong_challenge_type_or_origin_is_rejected(self):
        _key, verified, _cred_id = self._register()
        options = wa.registration_options(self.user, self.rp_id, self.origin, [])
        client_data = json.dumps({
            "type": "webauthn.get", "challenge": options["challenge"], "origin": "http://evil.test",
        }).encode("utf-8")
        with self.assertRaises(ValueError):
            wa._check_client_data(
                wa.b64url_encode(client_data), "webauthn.create",
                {"challenge": options["challenge"], "origin": self.origin},
            )

    def test_credential_isolated_per_user(self):
        us = UserService()
        other = us.create_user("other", "secret123", "viewer")
        _key, verified, _cred_id = self._register()
        us.add_webauthn(self.user["id"], "laptop", verified["credential_id"], verified["public_key"])
        self.assertIsNotNone(us.get_webauthn_for_user(verified["credential_id"], self.user["id"]))
        self.assertIsNone(us.get_webauthn_for_user(verified["credential_id"], other["id"]))
        self.assertFalse(us.delete_webauthn(other["id"], verified["credential_id"]))

    def test_rp_and_origin_from_headers(self):
        rp_id, origin = wa.rp_and_origin({"host": "example.com:8443", "x-forwarded-proto": "https"})
        self.assertEqual(rp_id, "example.com")
        self.assertEqual(origin, "https://example.com:8443")
        rp_id, origin = wa.rp_and_origin({"host": "127.0.0.1:8000", "origin": "http://127.0.0.1:8000"})
        self.assertEqual(origin, "http://127.0.0.1:8000")


if __name__ == "__main__":
    unittest.main()
