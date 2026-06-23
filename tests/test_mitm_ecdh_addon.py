import base64
import hashlib
import importlib.util
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch


class HeaderDict(dict):
    def get(self, key, default=None):
        return super().get(key, default)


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


class FakeMessage:
    def __init__(self, text="", method="POST", path="/api/test", headers=None):
        self._text = text
        self.method = method
        self.path = path
        self.headers = HeaderDict(headers or {})

    def get_text(self):
        return self._text

    def set_text(self, value):
        self._text = value


class FakeFlow:
    def __init__(self, request, response=None):
        self.id = "abcdef123456"
        self.request = request
        self.response = response
        self.metadata = {}


def install_stubs():
    mitmproxy = types.ModuleType("mitmproxy")
    contentviews = types.ModuleType("mitmproxy.contentviews")
    contentviews.add = lambda view: None
    contentviews.remove = lambda view: None
    ctx = types.SimpleNamespace(options=types.SimpleNamespace(view_filter=None))
    http = types.ModuleType("mitmproxy.http")
    http.Headers = HeaderDict
    http.HTTPFlow = object
    http.Response = types.SimpleNamespace(
        make=lambda status, body, headers: types.SimpleNamespace(
            status_code=status,
            content=body,
            headers=headers,
        )
    )
    mitmproxy.contentviews = contentviews
    mitmproxy.ctx = ctx
    mitmproxy.http = http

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
    serialization.load_der_public_key = lambda data: object()

    algorithms_mod.AES = _StubAESAlgo
    modes_mod.ECB = _StubECB
    ciphers.Cipher = _StubCipher
    ciphers.algorithms = algorithms_mod
    ciphers.modes = modes_mod

    return {
        "mitmproxy": mitmproxy,
        "mitmproxy.contentviews": contentviews,
        "mitmproxy.http": http,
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
    module_path = __import__("pathlib").Path(__file__).resolve().parents[1] / "mitm_ecdh_addon.py"
    spec = importlib.util.spec_from_file_location("mitm_ecdh_addon_under_test", module_path)
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, install_stubs()):
        spec.loader.exec_module(module)
    return module


CLIENT_KEY = b"c" * 32
SERVER_KEY = b"s" * 32
FIXED_IV = b"\x01" * 12


def _stub_decrypt(ct_with_tag, key):
    ct = ct_with_tag[: -_StubAESGCM.TAG_LEN]
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(ct))


def _encrypted_envelope(addon, plaintext, key):
    ct = _StubAESGCM(key).encrypt(FIXED_IV, plaintext, None)
    return json.dumps({"data": addon._pack_iv_ct(FIXED_IV, ct)})


class MitmECDHAddonTest(unittest.TestCase):
    def test_handshake_path_selects_profiles(self):
        addon = load_addon()

        self.assertEqual(
            "kiti",
            addon._profile_for_handshake_path("/kiti-gateway/api/anon/handshake?x=1").name,
        )
        self.assertEqual(
            "cava",
            addon._profile_for_handshake_path("/v2/ai/file/status/refresh").name,
        )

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
        raw = base64.b64decode(headers["X-Session-Sign"][:16] + headers["X-Session-Sign"][16:])
        recovered = _stub_decrypt(raw[12:], SERVER_KEY).decode("utf-8")
        self.assertEqual(hashlib.md5(b"3.24.0digitaldevicetoken").hexdigest(), recovered)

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
        self.assertEqual(hashlib.md5(b"3.40.0digitaldevicetoken").hexdigest(), recovered)

    def test_known_session_drives_request_rewrite_without_host_inference(self):
        addon = load_addon()
        interceptor = addon.ECDHInterceptor()
        interceptor.sessions["sid-1"] = addon.Session(
            session_id="sid-1",
            shared_with_client=CLIENT_KEY,
            shared_with_server=SERVER_KEY,
            expires_at=addon.time.time() + 60,
            profile_name="kiti",
        )
        request = FakeMessage(
            text=_encrypted_envelope(addon, b'{"ok":true}', CLIENT_KEY),
            method="POST",
            path="/api/user/profile",
            headers={
                "X-Session-Id": "sid-1",
                "versionName": "3.24.0",
                "digital-union-device-id": "digital",
                "deviceId": "device",
                "TOKEN": "token",
            },
        )
        flow = FakeFlow(request)

        with tempfile.TemporaryDirectory() as tmp:
            addon.LOG_DIR = Path(tmp)
            with patch.object(addon.os, "urandom", lambda n: FIXED_IV):
                interceptor.request(flow)

        rewritten = json.loads(flow.request.get_text())
        raw = base64.b64decode(rewritten["data"])
        self.assertEqual(b'{"ok":true}', _stub_decrypt(raw[12:], SERVER_KEY))
        self.assertIn("X-Session-Sign", flow.request.headers)

    def test_empty_get_request_with_session_id_passthrough(self):
        addon = load_addon()
        interceptor = addon.ECDHInterceptor()
        interceptor.sessions["sid-1"] = addon.Session(
            session_id="sid-1",
            shared_with_client=CLIENT_KEY,
            shared_with_server=SERVER_KEY,
            expires_at=addon.time.time() + 60,
            profile_name="kiti",
        )
        request = FakeMessage(
            text="",
            method="GET",
            path="/kiti-chat/outer/beauty/getLicence",
            headers={"X-Session-Id": "sid-1"},
        )
        flow = FakeFlow(request)

        interceptor.request(flow)

        self.assertEqual("", request.get_text())
        self.assertIsNone(flow.response)

    def test_unknown_session_id_passthrough_without_rewrite(self):
        addon = load_addon()
        interceptor = addon.ECDHInterceptor()
        original_body = json.dumps({"data": "client-ciphertext"})
        request = FakeMessage(
            text=original_body,
            method="POST",
            path="/api/user/profile",
            headers={"X-Session-Id": "unknown-sid"},
        )
        flow = FakeFlow(request)

        interceptor.request(flow)

        self.assertEqual(original_body, request.get_text())
        self.assertIsNone(flow.response)

    def test_plain_response_without_data_passthrough_without_header_mutation(self):
        addon = load_addon()
        interceptor = addon.ECDHInterceptor()
        interceptor.sessions["sid-1"] = addon.Session(
            session_id="sid-1",
            shared_with_client=CLIENT_KEY,
            shared_with_server=SERVER_KEY,
            expires_at=addon.time.time() + 60,
            profile_name="kiti",
        )
        request = FakeMessage(
            text=_encrypted_envelope(addon, b'{"ok":true}', CLIENT_KEY),
            method="POST",
            path="/api/user/profile",
            headers={"X-Session-Id": "sid-1"},
        )
        response = FakeMessage(
            text=json.dumps({"code": 400, "msg": "plain error"}),
            headers={"content-type": "application/json"},
        )
        flow = FakeFlow(request, response)

        interceptor.response(flow)

        self.assertEqual(json.dumps({"code": 400, "msg": "plain error"}), response.get_text())
        self.assertNotIn("X-MITM-Error", response.headers)


if __name__ == "__main__":
    unittest.main()
