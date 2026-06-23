import base64
import hashlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch


class HeaderDict(dict):
    def __getitem__(self, key):
        return self.get(key)


class Body:
    def __init__(self, payload):
        self.payload = payload
        self.isNone = payload is None
        self.isText = payload is not None
        self.isBinary = False
        self.type = 1

    def text(self, value):
        self.payload = value
        self.isNone = False
        self.isText = True


class _StubAESGCM:
    TAG_LEN = 16

    def __init__(self, key):
        self.key = key

    def encrypt(self, iv, data, aad):
        ct = bytes(b ^ self.key[i % len(self.key)] for i, b in enumerate(data))
        return ct + b"\x00" * self.TAG_LEN

    def decrypt(self, iv, data, aad):
        ct = data[: -self.TAG_LEN]
        return bytes(b ^ self.key[i % len(self.key)] for i, b in enumerate(ct))


class _StubCipherCtx:
    def __init__(self, key_bytes):
        self._key = key_bytes

    def update(self, data):
        return bytes(b ^ self._key[i % len(self._key)] for i, b in enumerate(data))

    def finalize(self):
        return b""


class _StubCipher:
    def __init__(self, algorithm, mode):
        self._key = algorithm._key_data

    def encryptor(self):
        return _StubCipherCtx(self._key)

    def decryptor(self):
        return _StubCipherCtx(self._key)


class _StubAESAlgo:
    def __init__(self, key):
        self._key_data = key


class _StubECB:
    pass


def install_stubs():
    reqable = types.ModuleType("reqable")
    reqable.Highlight = types.SimpleNamespace(
        red="red", teal="teal", green="green", blue="blue",
    )

    crypto = types.ModuleType("cryptography")
    hazmat = types.ModuleType("cryptography.hazmat")
    primitives = types.ModuleType("cryptography.hazmat.primitives")
    serialization = types.ModuleType("cryptography.hazmat.primitives.serialization")
    asymmetric = types.ModuleType("cryptography.hazmat.primitives.asymmetric")
    ec = types.ModuleType("cryptography.hazmat.primitives.asymmetric.ec")
    ciphers = types.ModuleType("cryptography.hazmat.primitives.ciphers")
    aead = types.ModuleType("cryptography.hazmat.primitives.ciphers.aead")
    algorithms_mod = types.ModuleType("cryptography.hazmat.primitives.ciphers.algorithms")
    modes_mod = types.ModuleType("cryptography.hazmat.primitives.ciphers.modes")

    ec.EllipticCurvePrivateKey = object
    ec.SECP256R1 = lambda: object()
    aead.AESGCM = _StubAESGCM

    serialization.Encoding = types.SimpleNamespace(DER="DER")
    serialization.PublicFormat = types.SimpleNamespace(SubjectPublicKeyInfo="SPKI")
    serialization.PrivateFormat = types.SimpleNamespace(PKCS8="PKCS8")
    serialization.NoEncryption = lambda: object()
    serialization.load_der_private_key = lambda data, password=None: object()
    serialization.load_der_public_key = lambda data: object()

    algorithms_mod.AES = _StubAESAlgo
    modes_mod.ECB = _StubECB
    ciphers.Cipher = _StubCipher
    ciphers.algorithms = algorithms_mod
    ciphers.modes = modes_mod

    return {
        "reqable": reqable,
        "cryptography": crypto,
        "cryptography.hazmat": hazmat,
        "cryptography.hazmat.primitives": primitives,
        "cryptography.hazmat.primitives.serialization": serialization,
        "cryptography.hazmat.primitives.asymmetric": asymmetric,
        "cryptography.hazmat.primitives.asymmetric.ec": ec,
        "cryptography.hazmat.primitives.ciphers": ciphers,
        "cryptography.hazmat.primitives.ciphers.aead": aead,
        "cryptography.hazmat.primitives.ciphers.algorithms": algorithms_mod,
        "cryptography.hazmat.primitives.ciphers.modes": modes_mod,
    }


def load_addon():
    stub_modules = install_stubs()
    module_path = Path(__file__).resolve().parents[1] / "reqable_ecdh_addon.py"
    spec = importlib.util.spec_from_file_location("reqable_ecdh_addon_under_test", module_path)
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, stub_modules):
        spec.loader.exec_module(module)
    return module


CLIENT_KEY = b"c" * 32
SERVER_KEY = b"s" * 32
FIXED_IV = b"\x01" * 12


def _stub_decrypt(ct_with_tag, key):
    ct = ct_with_tag[: -_StubAESGCM.TAG_LEN]
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(ct))


def _encrypted_envelope(plaintext, key):
    ct = _StubAESGCM(key).encrypt(FIXED_IV, plaintext, None)
    return json.dumps({
        "data": base64.b64encode(FIXED_IV + ct).decode("utf-8"),
    })


class ReqableECDHAddonTest(unittest.TestCase):
    def test_handshake_path_selects_kiti_profile(self):
        addon = load_addon()
        profile = addon._profile_for_handshake_path(
            "/kiti-gateway/api/anon/handshake?x=1")

        self.assertIsNotNone(profile)
        self.assertEqual("kiti", profile.name)

    def test_handshake_path_selects_cava_profile(self):
        addon = load_addon()
        profile = addon._profile_for_handshake_path(
            "/v2/ai/file/status/refresh")

        self.assertIsNotNone(profile)
        self.assertEqual("cava", profile.name)

    def test_session_persistence_includes_profile_name(self):
        addon = load_addon()
        with tempfile.TemporaryDirectory() as tmp:
            addon.SESSIONS_FILE = Path(tmp) / ".sessions.json"
            addon.SESSIONS_LOCK_FILE = Path(tmp) / ".sessions.lock"
            addon._sessions_cache = {}

            sess = addon.Session(
                session_id="sid-1",
                shared_with_client=CLIENT_KEY,
                shared_with_server=SERVER_KEY,
                expires_at=addon.time.time() + 60,
                profile_name="cava",
            )

            self.assertTrue(addon._save_session(sess))
            raw = json.loads(addon.SESSIONS_FILE.read_text(encoding="utf-8"))

            self.assertEqual("cava", raw["sid-1"]["profile"])
            self.assertEqual("cava", addon._get_session("sid-1").profile.name)

    def test_kiti_sign_uses_kiti_headers_without_cava_defaults(self):
        addon = load_addon()
        headers = HeaderDict({
            "X-Session-Id": "sid",
            "X-Session-Sign": "old",
            "versionName": "3.24.0",
            "digital-union-device-id": "digital",
            "deviceId": "device",
            "TOKEN": "token",
        })

        with patch.object(addon.os, "urandom", lambda n: FIXED_IV):
            addon._resign_request(headers, SERVER_KEY, addon.PROFILE_KITI)

        self.assertNotIn("cava-versionname", headers)
        self.assertNotEqual("old", headers["X-Session-Sign"])
        raw = base64.b64decode(headers["X-Session-Sign"])
        recovered = _stub_decrypt(raw[12:], SERVER_KEY).decode("utf-8")
        self.assertEqual(
            hashlib.md5(b"3.24.0digitaldevicetoken").hexdigest(),
            recovered,
        )

    def test_cava_sign_uses_cava_headers_and_header_name(self):
        addon = load_addon()
        headers = HeaderDict({
            "cava-session": "sid",
            "cava-sign": "old",
            "cava-versionname": "3.40.0",
            "cava-digital-id": "digital",
            "cava-deviceid": "device",
            "cava-token": "token",
        })

        with patch.object(addon.os, "urandom", lambda n: FIXED_IV):
            addon._resign_request(headers, SERVER_KEY, addon.PROFILE_CAVA)

        raw = base64.b64decode(headers["cava-sign"])
        recovered = _stub_decrypt(raw[12:], SERVER_KEY).decode("utf-8")
        self.assertEqual(
            hashlib.md5(b"3.40.0digitaldevicetoken").hexdigest(),
            recovered,
        )

    def test_release_cava_session_header_falls_back_to_x_session_id(self):
        addon = load_addon()
        headers = HeaderDict({"x-session-id": "sid-release"})

        self.assertEqual(
            "sid-release",
            addon._get_session_id(headers, addon.PROFILE_CAVA),
        )

    def test_non_handshake_request_does_not_infer_profile_from_host_or_header(self):
        addon = load_addon()
        context = types.SimpleNamespace(host="api.cavachat.com")
        request = types.SimpleNamespace(
            path="/api/message",
            headers=HeaderDict({"x-session-id": "sid-release"}),
        )

        self.assertIsNone(addon._profile_for_request(context, request))

    def test_known_session_drives_request_rewrite_without_host_allowlist(self):
        addon = load_addon()
        addon._sessions_cache = {
            "sid-1": addon.Session(
                session_id="sid-1",
                shared_with_client=CLIENT_KEY,
                shared_with_server=SERVER_KEY,
                expires_at=addon.time.time() + 60,
                profile_name="kiti",
            )
        }
        context = types.SimpleNamespace(host="not-kiti.example", uid="abcdef123456")
        request = types.SimpleNamespace(
            method="POST",
            path="/api/user/profile",
            headers=HeaderDict({
                "X-Session-Id": "sid-1",
                "versionName": "3.24.0",
                "digital-union-device-id": "digital",
                "deviceId": "device",
                "TOKEN": "token",
            }),
            body=Body(_encrypted_envelope(b'{"ok":true}', CLIENT_KEY)),
        )

        with tempfile.TemporaryDirectory() as tmp:
            addon.LOG_DIR = Path(tmp)
            with patch.object(addon.os, "urandom", lambda n: FIXED_IV):
                addon.onRequest(context, request)

        rewritten = json.loads(request.body.payload)
        raw = base64.b64decode(rewritten["data"])
        self.assertEqual(b'{"ok":true}', _stub_decrypt(raw[12:], SERVER_KEY))
        self.assertIn("X-Session-Sign", request.headers)

    def test_unknown_session_profile_is_discarded_when_loading(self):
        addon = load_addon()
        with tempfile.TemporaryDirectory() as tmp:
            addon.SESSIONS_FILE = Path(tmp) / ".sessions.json"
            addon.SESSIONS_LOCK_FILE = Path(tmp) / ".sessions.lock"
            addon.SESSIONS_FILE.write_text(json.dumps({
                "bad-sid": {
                    "sc": base64.b64encode(CLIENT_KEY).decode("utf-8"),
                    "ss": base64.b64encode(SERVER_KEY).decode("utf-8"),
                    "ts": addon.time.time(),
                    "exp": addon.time.time() + 60,
                    "profile": "unknown-profile",
                }
            }), encoding="utf-8")

            self.assertEqual({}, addon._load_sessions())

    def test_get_session_reloads_from_disk_after_cache_miss(self):
        addon = load_addon()
        with tempfile.TemporaryDirectory() as tmp:
            addon.SESSIONS_FILE = Path(tmp) / ".sessions.json"
            addon.SESSIONS_LOCK_FILE = Path(tmp) / ".sessions.lock"
            addon._sessions_cache = {}

            sid = "session-created-by-another-process"
            addon.SESSIONS_FILE.write_text(
                json.dumps({
                    sid: {
                        "sc": base64.b64encode(CLIENT_KEY).decode("utf-8"),
                        "ss": base64.b64encode(SERVER_KEY).decode("utf-8"),
                        "ts": addon.time.time(),
                        "exp": addon.time.time() + 60,
                        "profile": "kiti",
                    }
                }),
                encoding="utf-8",
            )

            sess = addon._get_session(sid)

            self.assertIsNotNone(sess)
            self.assertEqual(sid, sess.session_id)
            self.assertEqual("kiti", sess.profile.name)

    def test_legacy_profile_names_are_not_loaded(self):
        addon = load_addon()
        with tempfile.TemporaryDirectory() as tmp:
            old_kiti_profile = "kiti-" + "android"
            old_cava_profile = "cava-" + "ios"
            addon.SESSIONS_FILE = Path(tmp) / ".sessions.json"
            addon.SESSIONS_LOCK_FILE = Path(tmp) / ".sessions.lock"
            addon.SESSIONS_FILE.write_text(json.dumps({
                "old-kiti": {
                    "sc": base64.b64encode(CLIENT_KEY).decode("utf-8"),
                    "ss": base64.b64encode(SERVER_KEY).decode("utf-8"),
                    "ts": addon.time.time(),
                    "exp": addon.time.time() + 60,
                    "profile": old_kiti_profile,
                },
                "old-cava": {
                    "sc": base64.b64encode(CLIENT_KEY).decode("utf-8"),
                    "ss": base64.b64encode(SERVER_KEY).decode("utf-8"),
                    "ts": addon.time.time(),
                    "exp": addon.time.time() + 60,
                    "profile": old_cava_profile,
                },
            }), encoding="utf-8")

            self.assertEqual({}, addon._load_sessions())

    def test_empty_get_request_with_session_id_passthrough_without_warning(self):
        addon = load_addon()
        context = types.SimpleNamespace(highlight=None)
        request = types.SimpleNamespace(
            method="GET",
            path="/kiti-chat/outer/beauty/getLicence",
            body=Body(None),
            headers=HeaderDict({"X-Session-Sign": None}),
        )
        sess = types.SimpleNamespace(
            shared_with_client=CLIENT_KEY,
            shared_with_server=SERVER_KEY,
            profile=addon.PROFILE_KITI,
        )

        output = io.StringIO()
        with redirect_stdout(output):
            returned = addon._rewrite_encrypted_request(
                context, request, sess, addon.PROFILE_KITI)

        self.assertIs(returned, request)
        self.assertEqual("", output.getvalue())
        self.assertIsNone(context.highlight)


if __name__ == "__main__":
    unittest.main()
