"""Tests for reqable_ecdh_addon 2.0 — Cava MITM encryption proxy.

Verifies the complete MITM encrypt/decrypt chain without real cryptographic
keys.  All AES-GCM and AES-ECB operations use deterministic XOR stubs so
that tests are reproducible and safe to commit.
"""

import base64
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch


# ==================== Reqable & cryptography stubs ====================


class HeaderDict(dict):
    """Mimics Reqable header dict where missing keys return None."""

    def __getitem__(self, key):
        return self.get(key)


class Body:
    """Mimics Reqable HttpBody."""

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
    """Key-aware deterministic AESGCM stub.

    Uses XOR so that different keys produce different ciphertexts and
    encrypt/decrypt are proper inverses.  A 16-byte zero tag is appended
    to match the real GCM wire format (nonce | ct | tag -> base64).
    """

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
    """Fake AES-ECB context — XOR with key (invertible, no real AES)."""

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


def load_addon_v2():
    stub_modules = install_stubs()
    module_path = Path(__file__).resolve().parents[1] / "reqable_ecdh_addon 2.0.py"
    spec = importlib.util.spec_from_file_location("reqable_ecdh_addon_v2_under_test", module_path)
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, stub_modules):
        spec.loader.exec_module(module)
    return module


# ==================== Test helpers ====================

CLIENT_KEY = b"c" * 32
SERVER_KEY = b"s" * 32
FIXED_IV = b"\x01" * 12


def _stub_encrypt(plaintext_bytes, key, iv=FIXED_IV):
    """Replicate _StubAESGCM.encrypt output."""
    ct = bytes(b ^ key[i % len(key)] for i, b in enumerate(plaintext_bytes))
    return ct + b"\x00" * _StubAESGCM.TAG_LEN


def _stub_decrypt(ct_with_tag, key):
    """Replicate _StubAESGCM.decrypt output."""
    ct = ct_with_tag[: -_StubAESGCM.TAG_LEN]
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(ct))


def _pack_data_value(iv, ct_with_tag):
    """Build base64(iv)+base64(ct) string that v1._split_iv_ct expects."""
    return base64.b64encode(iv).decode() + base64.b64encode(ct_with_tag).decode()


def _make_encrypted_body_json(plaintext_str, key, iv=FIXED_IV):
    """Build ``{"data":"<encrypted>"}`` JSON string for tests."""
    pt = plaintext_str.encode("utf-8")
    ct = _stub_encrypt(pt, key, iv)
    return json.dumps({"data": _pack_data_value(iv, ct)})


def _extract_plaintext_from_body(body_payload, key):
    """Decrypt body_payload JSON ``{"data":"..."}`` with the given key."""
    obj = json.loads(body_payload)
    data_str = obj["data"]
    ct_b64 = data_str[16:]
    ct_with_tag = base64.b64decode(ct_b64)
    return _stub_decrypt(ct_with_tag, key)


def _make_session():
    return types.SimpleNamespace(
        shared_with_client=CLIENT_KEY,
        shared_with_server=SERVER_KEY,
    )


def _make_context(**overrides):
    kw = dict(highlight=None, uid="abcdef123456",
              host="open.test.cavachat.com", shared=None)
    kw.update(overrides)
    return types.SimpleNamespace(**kw)


def _cava_headers(**overrides):
    h = {
        "cava-session": "session-1",
        "cava-sign": "old-sign",
        "cava-versionname": "3.40.0",
        "cava-digital-id": "digital",
        "cava-deviceid": "device",
        "cava-token": "token",
    }
    h.update(overrides)
    return HeaderDict(h)


def _make_response(request, body_payload, headers=None):
    """Build a response object mimicking Reqable's structure."""
    return types.SimpleNamespace(
        request=request,
        body=Body(body_payload),
        headers=HeaderDict(headers or {}),
    )


# ==================== Tests ====================


class ReqableECDHAddonV2Test(unittest.TestCase):

    # ---------- Module loading ----------

    def test_loads_as_reqable_wrapped_addons_py_without_external_v1(self):
        stub_modules = install_stubs()
        source_path = Path(__file__).resolve().parents[1] / "reqable_ecdh_addon 2.0.py"

        with tempfile.TemporaryDirectory() as wrapper_tmp, \
                tempfile.TemporaryDirectory() as cwd_tmp:
            wrapped_path = Path(wrapper_tmp) / "addons.py"
            wrapped_path.write_text(source_path.read_text(encoding="utf-8"), encoding="utf-8")
            spec = importlib.util.spec_from_file_location("wrapped_reqable_addons", wrapped_path)
            module = importlib.util.module_from_spec(spec)

            with patch.dict(sys.modules, stub_modules), \
                    patch.dict(os.environ, {}, clear=True), \
                    patch.object(os, "getcwd", return_value=cwd_tmp):
                spec.loader.exec_module(module)

        self.assertEqual("/v2/ai/file/status/refresh", module.HANDSHAKE_PATH)
        self.assertTrue(callable(module.onRequest))

    # ---------- Header helpers ----------

    def test_cava_session_and_sign_headers_are_used(self):
        addon = load_addon_v2()
        headers = HeaderDict({"cava-session": "session-1", "cava-sign": "old-sign"})

        self.assertEqual("session-1", addon._get_session_id(headers))
        self.assertEqual("cava-sign", addon._get_sign_header_name(headers))

    def test_release_session_header_x_session_id(self):
        addon = load_addon_v2()
        headers = HeaderDict({"X-Session-Id": "session-2"})

        self.assertEqual("session-2", addon._get_session_id(headers))

    def test_sign_computation_matches_ios_algorithm(self):
        """sign = AES-GCM(md5(version + digitalId + deviceId + token), server_key)"""
        addon = load_addon_v2()
        headers = _cava_headers()
        expected_md5 = hashlib.md5(b"3.40.0digitaldevicetoken").hexdigest()

        with patch.object(addon.os, "urandom", lambda n: FIXED_IV):
            sign = addon._compute_cava_sign(headers, SERVER_KEY)

        ct_b64 = sign[16:]
        ct_with_tag = base64.b64decode(ct_b64)
        recovered = _stub_decrypt(ct_with_tag, SERVER_KEY)
        self.assertEqual(expected_md5, recovered.decode("utf-8"))

    def test_default_headers_are_injected_when_missing(self):
        addon = load_addon_v2()
        headers = HeaderDict({"cava-session": "s1"})
        addon._ensure_default_headers(headers)

        self.assertEqual("CAVA", headers["app-id"])
        self.assertEqual("2", headers["cava-platform"])
        self.assertIn("origin-type", headers["content-type"])

    def test_default_headers_do_not_overwrite_existing(self):
        addon = load_addon_v2()
        headers = HeaderDict({"cava-session": "s1", "app-id": "OTHER"})
        addon._ensure_default_headers(headers)

        self.assertEqual("OTHER", headers["app-id"])

    # ---------- Path obfuscation ----------

    def test_obfuscate_deobfuscate_roundtrip(self):
        addon = load_addon_v2()
        stubs = install_stubs()
        paths = [
            "kiti-app2/api/anon/config/get-lastest-version",
            "api/auth/login/v2",
            "a",
        ]
        with patch.dict(sys.modules, stubs):
            for path in paths:
                obfuscated = addon.obfuscate_path(path)
                self.assertNotEqual(path, obfuscated)
                recovered = addon.deobfuscate_path(obfuscated)
                self.assertEqual(path, recovered, f"round-trip failed for {path!r}")

    def test_obfuscated_path_is_deobfuscated_for_display_only(self):
        addon = load_addon_v2()
        obfuscated = "/4hn461Y5ZaXMSmtAdE5vdxs4kvM4hYFSWTZp2x886piEsHsVWtHLhyfVFAueY99C4T"
        clear = "kiti-app2/api/anon/config/get-lastest-version"

        with patch.object(addon, "deobfuscate_path", return_value=clear):
            display = addon._deobfuscated_path_for_display(obfuscated)

        self.assertEqual("/" + clear, display)

    def test_plaintext_path_is_returned_unchanged_by_display_helper(self):
        addon = load_addon_v2()
        self.assertEqual(
            "/v2/ai/file/status/refresh",
            addon._deobfuscated_path_for_display("/v2/ai/file/status/refresh"),
        )

    def test_base58_encode_decode_roundtrip(self):
        addon = load_addon_v2()
        for data in [b"\x00\x01\x02", b"hello", b"\x00" * 5 + b"\xff"]:
            encoded = addon._base58_encode(data)
            decoded = addon._base58_decode(encoded)
            self.assertEqual(data, decoded, f"base58 round-trip failed for {data!r}")

    def test_pkcs7_pad_unpad_roundtrip(self):
        addon = load_addon_v2()
        for data in [b"a", b"hello world!!", b"x" * 16, b"y" * 31]:
            padded = addon._pkcs7_pad(data)
            self.assertEqual(0, len(padded) % 16)
            self.assertEqual(data, addon._pkcs7_unpad(padded))

    def test_plaintext_log_uses_deobfuscated_path_without_mutating_request_path(self):
        addon = load_addon_v2()
        obfuscated = "/4hn461Y5ZaXMSmtAdE5vdxs4kvM4hYFSWTZp2x886piEsHsVWtHLhyfVFAueY99C4T"
        clear = "kiti-app2/api/anon/config/get-lastest-version"
        context = types.SimpleNamespace(uid="abcdef123456")
        request = types.SimpleNamespace(path=obfuscated)

        with tempfile.TemporaryDirectory() as tmp:
            addon._v1.LOG_DIR = Path(tmp)
            output = StringIO()
            with patch.object(addon, "deobfuscate_path", return_value=clear), redirect_stdout(output):
                addon._log_plaintext(context, "REQ", "POST", request.path, b'{"ok":true}')

        self.assertEqual(obfuscated, request.path)
        self.assertIn("/" + clear, output.getvalue())
        self.assertIn("(obf: " + obfuscated + ")", output.getvalue())

    # ---------- Handshake detection ----------

    def test_v2_refresh_path_with_client_pub_key_is_handshake(self):
        addon = load_addon_v2()
        request = types.SimpleNamespace(
            method="POST",
            path="/v2/ai/file/status/refresh",
            body=Body('{"clientPubKey":"pub"}'),
            headers=HeaderDict({}),
        )
        self.assertTrue(addon._is_handshake_request(request))

    def test_client_pub_key_on_other_path_is_not_handshake(self):
        addon = load_addon_v2()
        request = types.SimpleNamespace(
            method="POST",
            path="/not/refresh",
            body=Body('{"clientPubKey":"pub"}'),
            headers=HeaderDict({}),
        )
        self.assertFalse(addon._is_handshake_request(request))

    def test_v2_refresh_path_without_handshake_body_bypasses_encryption(self):
        addon = load_addon_v2()
        context = _make_context()
        request = types.SimpleNamespace(
            method="POST",
            path="/v2/ai/file/status/refresh",
            body=Body("{}"),
            headers=HeaderDict({"cava-session": "session-1", "cava-sign": "old-sign"}),
        )

        returned = addon.onRequest(context, request)

        self.assertIs(returned, request)
        self.assertEqual("{}", request.body.payload)
        self.assertIsNone(context.highlight)

    # ---------- Request encryption (plaintext edit -> encrypted) ----------

    def test_plaintext_json_request_is_encrypted_and_resigned(self):
        addon = load_addon_v2()
        context = _make_context()
        request = types.SimpleNamespace(
            method="POST",
            path="/some-obfuscated-path",
            body=Body('{"nickname":"edited"}'),
            headers=_cava_headers(),
        )
        sess = _make_session()

        with patch.object(addon.os, "urandom", lambda n: b"\x01" * n):
            returned = addon._rewrite_encrypted_request(context, request, sess)

        self.assertIs(returned, request)
        self.assertEqual("blue", context.highlight)
        rewritten = json.loads(request.body.payload)
        self.assertEqual(["data"], list(rewritten.keys()))
        self.assertNotIn("nickname", request.body.payload)
        self.assertNotEqual("old-sign", request.headers["cava-sign"])

    def test_plaintext_request_body_can_be_recovered_with_server_key(self):
        """Core MITM contract: edited plaintext is re-encrypted with the server key."""
        addon = load_addon_v2()
        context = _make_context()
        original_json = '{"nickname":"edited"}'
        request = types.SimpleNamespace(
            method="POST",
            path="/config",
            body=Body(original_json),
            headers=_cava_headers(),
        )
        sess = _make_session()

        with patch.object(addon.os, "urandom", lambda n: b"\x01" * n):
            addon._rewrite_encrypted_request(context, request, sess)

        recovered = _extract_plaintext_from_body(request.body.payload, SERVER_KEY)
        self.assertEqual(original_json.encode("utf-8"), recovered)

    def test_request_rewrite_keeps_obfuscated_path(self):
        addon = load_addon_v2()
        obfuscated = "/4hn461Y5ZaXMSmtAdE5vdxs4kvM4hYFSWTZp2x886piEsHsVWtHLhyfVFAueY99C4T"
        clear = "kiti-app2/api/anon/config/get-lastest-version"
        context = _make_context()
        request = types.SimpleNamespace(
            method="POST",
            path=obfuscated,
            body=Body('{"nickname":"edited"}'),
            headers=_cava_headers(),
        )
        sess = _make_session()

        with patch.object(addon.os, "urandom", lambda n: b"\x01" * n), \
                patch.object(addon, "deobfuscate_path", return_value=clear):
            addon._rewrite_encrypted_request(context, request, sess)

        self.assertEqual(obfuscated, request.path)

    def test_empty_get_with_session_is_passthrough(self):
        addon = load_addon_v2()
        context = _make_context()
        request = types.SimpleNamespace(
            method="GET",
            path="/config",
            body=Body(None),
            headers=HeaderDict({"cava-session": "session-1"}),
        )
        sess = _make_session()

        returned = addon._rewrite_encrypted_request(context, request, sess)

        self.assertIs(returned, request)
        self.assertIsNone(request.body.payload)
        self.assertIsNone(context.highlight)

    def test_empty_json_object_post_is_encrypted_and_resigned(self):
        addon = load_addon_v2()
        context = _make_context()
        request = types.SimpleNamespace(
            method="POST",
            path="/config",
            body=Body("{}"),
            headers=_cava_headers(),
        )
        sess = _make_session()

        with patch.object(addon.os, "urandom", lambda n: b"\x01" * n):
            addon._rewrite_encrypted_request(context, request, sess)

        rewritten = json.loads(request.body.payload)
        self.assertEqual(["data"], list(rewritten.keys()))
        self.assertNotEqual("old-sign", request.headers["cava-sign"])

    def test_null_post_is_encrypted_and_resigned(self):
        addon = load_addon_v2()
        context = _make_context()
        request = types.SimpleNamespace(
            method="POST",
            path="/config",
            body=Body("null"),
            headers=_cava_headers(),
        )
        sess = _make_session()

        with patch.object(addon.os, "urandom", lambda n: b"\x01" * n):
            addon._rewrite_encrypted_request(context, request, sess)

        rewritten = json.loads(request.body.payload)
        self.assertEqual(["data"], list(rewritten.keys()))

    # ---------- Request encryption (encrypted envelope -> re-encrypt) ----------

    def test_encrypted_envelope_request_is_decrypted_and_reencrypted(self):
        """When the request body is already {"data":"..."} from the real app,
        the addon decrypts with client key and re-encrypts with server key."""
        addon = load_addon_v2()
        context = _make_context()
        inner_json = '{"action":"query"}'
        encrypted_body = _make_encrypted_body_json(inner_json, CLIENT_KEY)
        request = types.SimpleNamespace(
            method="POST",
            path="/some-api",
            body=Body(encrypted_body),
            headers=_cava_headers(),
        )
        sess = _make_session()

        with patch.object(addon.os, "urandom", lambda n: b"\x02" * n):
            addon._rewrite_encrypted_request(context, request, sess)

        self.assertEqual("blue", context.highlight)
        recovered = _extract_plaintext_from_body(request.body.payload, SERVER_KEY)
        self.assertEqual(inner_json.encode("utf-8"), recovered)

    def test_encrypted_request_uses_different_key_per_direction(self):
        """Ciphertext forwarded to the server must differ from the original
        client ciphertext — proving re-encryption with the server key."""
        addon = load_addon_v2()
        context = _make_context()
        inner = '{"x":1}'
        original_body = _make_encrypted_body_json(inner, CLIENT_KEY)
        original_data = json.loads(original_body)["data"]

        request = types.SimpleNamespace(
            method="POST",
            path="/api",
            body=Body(original_body),
            headers=_cava_headers(),
        )
        sess = _make_session()

        with patch.object(addon.os, "urandom", lambda n: b"\x02" * n):
            addon._rewrite_encrypted_request(context, request, sess)

        new_data = json.loads(request.body.payload)["data"]
        self.assertNotEqual(original_data, new_data)

    # ---------- Response decryption ----------

    def test_encrypted_response_is_decrypted_and_reencrypted_for_client(self):
        """Core MITM response: server ciphertext (server key) -> decrypt ->
        re-encrypt with client key so the real app can read it."""
        addon = load_addon_v2()
        context = _make_context()
        inner_json = '{"code":0,"msg":"ok","data":{"userId":"123"}}'
        encrypted_body = _make_encrypted_body_json(inner_json, SERVER_KEY)

        request = types.SimpleNamespace(
            method="POST", path="/some-api", headers=_cava_headers(),
        )
        response = _make_response(request, encrypted_body)
        sess = _make_session()

        with patch.object(addon.os, "urandom", lambda n: b"\x03" * n):
            addon._rewrite_encrypted_response(context, response, sess)

        self.assertEqual("blue", context.highlight)
        recovered = _extract_plaintext_from_body(response.body.payload, CLIENT_KEY)
        self.assertEqual(inner_json.encode("utf-8"), recovered)

    def test_response_missing_data_passes_through_with_error_marker(self):
        addon = load_addon_v2()
        context = _make_context()
        request = types.SimpleNamespace(method="POST", path="/api", headers=_cava_headers())
        response = _make_response(request, '{"error":"bad request"}')
        sess = _make_session()

        addon._rewrite_encrypted_response(context, response, sess)

        self.assertEqual("red", context.highlight)
        self.assertEqual("missing-data", response.headers.get("X-MITM-Error"))
        self.assertIn("error", response.body.payload)

    def test_response_empty_data_passes_through(self):
        addon = load_addon_v2()
        context = _make_context()
        request = types.SimpleNamespace(method="POST", path="/api", headers=_cava_headers())
        response = _make_response(request, '{"data":""}')
        sess = _make_session()

        addon._rewrite_encrypted_response(context, response, sess)

        self.assertEqual("red", context.highlight)

    def test_onResponse_bypasses_non_allowlisted_host(self):
        addon = load_addon_v2()
        context = _make_context(host="example.com")
        request = types.SimpleNamespace(method="POST", path="/api", headers=_cava_headers())
        response = _make_response(request, '{"data":"should-not-touch"}')

        returned = addon.onResponse(context, response)

        self.assertIs(returned, response)
        self.assertIn("should-not-touch", response.body.payload)

    def test_onResponse_unknown_session_passes_through_with_error(self):
        addon = load_addon_v2()
        context = _make_context()
        request = types.SimpleNamespace(method="POST", path="/api", headers=_cava_headers())
        response = _make_response(request, _make_encrypted_body_json("{}", SERVER_KEY))

        with patch.object(addon._v1, "_get_session", return_value=None):
            addon.onResponse(context, response)

        self.assertEqual("red", context.highlight)
        self.assertEqual("unknown-session", response.headers.get("X-MITM-Error"))

    def test_onResponse_full_path_with_session_lookup(self):
        """End-to-end onResponse: host check -> session lookup -> decrypt -> re-encrypt."""
        addon = load_addon_v2()
        context = _make_context()
        inner = '{"result":"success"}'
        request = types.SimpleNamespace(
            method="POST", path="/some-api", headers=_cava_headers(),
        )
        response = _make_response(request, _make_encrypted_body_json(inner, SERVER_KEY))
        sess = _make_session()

        with patch.object(addon._v1, "_get_session", return_value=sess), \
                patch.object(addon.os, "urandom", lambda n: b"\x04" * n):
            addon.onResponse(context, response)

        self.assertEqual("blue", context.highlight)
        recovered = _extract_plaintext_from_body(response.body.payload, CLIENT_KEY)
        self.assertEqual(inner.encode("utf-8"), recovered)

    # ---------- Full MITM round-trip ----------

    def test_full_mitm_roundtrip_plaintext_survives(self):
        """Complete MITM cycle:

        1. Client sends encrypted request (client key)
        2. Addon decrypts -> re-encrypts with server key
        3. Server responds with encrypted body (server key)
        4. Addon decrypts -> re-encrypts with client key
        5. Verify: client can recover server response plaintext
        """
        addon = load_addon_v2()
        sess = _make_session()

        req_plaintext = '{"query":"search","page":1}'
        req_ctx = _make_context()
        request = types.SimpleNamespace(
            method="POST",
            path="/search-api",
            body=Body(_make_encrypted_body_json(req_plaintext, CLIENT_KEY)),
            headers=_cava_headers(),
        )

        with patch.object(addon.os, "urandom", lambda n: b"\x05" * n):
            addon._rewrite_encrypted_request(req_ctx, request, sess)

        server_sees = _extract_plaintext_from_body(request.body.payload, SERVER_KEY)
        self.assertEqual(req_plaintext.encode("utf-8"), server_sees)

        resp_plaintext = '{"code":0,"results":[{"id":1,"title":"hello"}]}'
        resp_ctx = _make_context()
        response = _make_response(
            request, _make_encrypted_body_json(resp_plaintext, SERVER_KEY),
        )

        with patch.object(addon.os, "urandom", lambda n: b"\x06" * n):
            addon._rewrite_encrypted_response(resp_ctx, response, sess)

        client_sees = _extract_plaintext_from_body(response.body.payload, CLIENT_KEY)
        self.assertEqual(resp_plaintext.encode("utf-8"), client_sees)

    def test_roundtrip_with_edited_request_body(self):
        """Simulate QA editing request body in Reqable breakpoint:

        1. QA replaces encrypted body with plaintext JSON
        2. Addon encrypts the edit with server key and re-signs
        3. Server responds
        4. Addon decrypts response for client
        """
        addon = load_addon_v2()
        sess = _make_session()

        edited_json = '{"nickname":"new_name","bio":"hello"}'
        ctx = _make_context()
        request = types.SimpleNamespace(
            method="POST",
            path="/profile-update",
            body=Body(edited_json),
            headers=_cava_headers(),
        )

        with patch.object(addon.os, "urandom", lambda n: b"\x07" * n):
            addon._rewrite_encrypted_request(ctx, request, sess)

        server_sees = _extract_plaintext_from_body(request.body.payload, SERVER_KEY)
        self.assertEqual(edited_json.encode("utf-8"), server_sees)
        self.assertNotEqual("old-sign", request.headers["cava-sign"])

        resp_plain = '{"code":0}'
        resp_ctx = _make_context()
        response = _make_response(
            request, _make_encrypted_body_json(resp_plain, SERVER_KEY),
        )

        with patch.object(addon.os, "urandom", lambda n: b"\x08" * n):
            addon._rewrite_encrypted_response(resp_ctx, response, sess)

        client_sees = _extract_plaintext_from_body(response.body.payload, CLIENT_KEY)
        self.assertEqual(resp_plain.encode("utf-8"), client_sees)

    # ---------- onRequest public API ----------

    def test_onRequest_non_allowlisted_host_bypasses(self):
        addon = load_addon_v2()
        context = _make_context(host="other.example.com")
        request = types.SimpleNamespace(
            method="POST", path="/api",
            body=Body('{"plaintext":true}'), headers=_cava_headers(),
        )

        returned = addon.onRequest(context, request)

        self.assertIs(returned, request)
        self.assertIn("plaintext", request.body.payload)

    def test_onRequest_unknown_session_highlights_red(self):
        addon = load_addon_v2()
        context = _make_context()
        request = types.SimpleNamespace(
            method="POST", path="/api",
            body=Body('{"data":"encrypted"}'), headers=_cava_headers(),
        )

        with patch.object(addon._v1, "_get_session", return_value=None):
            addon.onRequest(context, request)

        self.assertEqual("red", context.highlight)

    def test_onRequest_no_session_header_passes_through(self):
        addon = load_addon_v2()
        context = _make_context()
        request = types.SimpleNamespace(
            method="POST", path="/api",
            body=Body('{"no":"session"}'), headers=HeaderDict({}),
        )

        returned = addon.onRequest(context, request)

        self.assertIs(returned, request)
        self.assertIn("no", request.body.payload)

    # ---------- Content-type handling ----------

    def test_content_type_with_origin_type_is_set_for_encrypted_requests(self):
        addon = load_addon_v2()
        context = _make_context()
        request = types.SimpleNamespace(
            method="POST",
            path="/api",
            body=Body(_make_encrypted_body_json('{"x":1}', CLIENT_KEY)),
            headers=_cava_headers(),
        )
        sess = _make_session()

        with patch.object(addon.os, "urandom", lambda n: b"\x01" * n):
            addon._rewrite_encrypted_request(context, request, sess)

        ct = request.headers.get("content-type")
        self.assertIn("application/json", ct)
        self.assertIn("origin-type", ct)


    # ---------- iOS binary format compatibility ----------

    def test_ios_single_base64_and_addon_split_base64_are_equivalent(self):
        """iOS packs as base64(nonce || ct || tag) — one base64 string.
        The addon packs as base64(nonce) + base64(ct_tag) — two concatenated.
        Since nonce is 12 bytes (divisible by 3), no base64 padding appears
        in the first segment and the two formats produce identical strings."""
        nonce = b"\xab\xcd\xef" * 4  # 12 bytes
        ct_tag = b"ciphertext_data_here\x00" * 2 + b"\x00" * 16

        ios_format = base64.b64encode(nonce + ct_tag).decode()
        addon_format = base64.b64encode(nonce).decode() + base64.b64encode(ct_tag).decode()

        self.assertEqual(ios_format, addon_format)

    def test_addon_split_iv_ct_can_parse_ios_format(self):
        """Verify v1._split_iv_ct correctly parses a payload produced in the
        iOS single-base64 style."""
        addon = load_addon_v2()
        nonce = b"\x01" * 12
        plaintext = b'{"userId":"42"}'
        ct_tag = _stub_encrypt(plaintext, SERVER_KEY, nonce)

        ios_payload = base64.b64encode(nonce + ct_tag).decode()

        iv, ct = addon._v1._split_iv_ct(ios_payload)
        self.assertEqual(nonce, iv)
        self.assertEqual(ct_tag, ct)
        recovered = _stub_decrypt(ct, SERVER_KEY)
        self.assertEqual(plaintext, recovered)

    def test_response_preserves_extra_json_fields(self):
        """The server may return {"data":"...", "code":0, "msg":"ok"}.
        After re-encryption the extra fields must survive."""
        addon = load_addon_v2()
        context = _make_context()
        inner = '{"balance":100}'
        ct_tag = _stub_encrypt(inner.encode(), SERVER_KEY)
        data_val = _pack_data_value(FIXED_IV, ct_tag)
        body_json = json.dumps({"data": data_val, "code": 0, "msg": "ok"})

        request = types.SimpleNamespace(method="POST", path="/api", headers=_cava_headers())
        response = _make_response(request, body_json)
        sess = _make_session()

        with patch.object(addon.os, "urandom", lambda n: b"\x09" * n):
            addon._rewrite_encrypted_response(context, response, sess)

        result = json.loads(response.body.payload)
        self.assertIn("data", result)
        self.assertEqual(0, result["code"])
        self.assertEqual("ok", result["msg"])
        recovered = _extract_plaintext_from_body(response.body.payload, CLIENT_KEY)
        self.assertEqual(inner.encode(), recovered)

    def test_addon_sign_decodable_in_ios_format(self):
        """The sign header must be a single base64 string that iOS can decode
        to nonce(12) + ciphertext + tag(16)."""
        addon = load_addon_v2()
        headers = _cava_headers()

        with patch.object(addon.os, "urandom", lambda n: FIXED_IV):
            sign = addon._compute_cava_sign(headers, SERVER_KEY)

        raw = base64.b64decode(sign)
        self.assertEqual(12, len(raw[:12]))
        self.assertGreater(len(raw), 28)

        nonce = raw[:12]
        self.assertEqual(FIXED_IV, nonce)
        ct_tag = raw[12:]
        recovered = _stub_decrypt(ct_tag, SERVER_KEY)
        expected_md5 = hashlib.md5(b"3.40.0digitaldevicetoken").hexdigest()
        self.assertEqual(expected_md5, recovered.decode())


    # ---------- P1 regression: plaintext body must not leak on crypto failure ----------

    def test_plaintext_edit_crypto_failure_produces_sentinel_body(self):
        """If encryption fails on a plaintext-edited request, the body must be
        replaced with a sentinel — never forwarded as plaintext to the server.
        The addon wipes plaintext BEFORE crypto, so even if the except block's
        write also fails, the body is already the sentinel."""
        addon = load_addon_v2()
        context = _make_context()
        request = types.SimpleNamespace(
            method="POST",
            path="/api",
            body=Body('{"secret":"plaintext_value"}'),
            headers=_cava_headers(),
        )
        sess = _make_session()

        def _boom(*a, **kw):
            raise RuntimeError("simulated crypto failure")

        with patch.object(addon, "_pack_plaintext_for_server", _boom):
            addon._rewrite_encrypted_request(context, request, sess)

        self.assertEqual("red", context.highlight)
        self.assertNotIn("plaintext_value", request.body.payload)
        self.assertIn("MITM_ENCRYPT_PENDING", request.body.payload)

    def test_plaintext_edit_body_text_always_broken_still_has_sentinel(self):
        """When body.text() is broken from the very start, _wipe_body_payload
        sets .payload directly at the Python object level, so the original
        plaintext is still replaced."""
        addon = load_addon_v2()
        context = _make_context()

        def _always_fail(self_body, value):
            raise OSError("body.text() completely broken")

        request = types.SimpleNamespace(
            method="POST",
            path="/api",
            body=Body('{"secret":"plaintext_value"}'),
            headers=_cava_headers(),
        )
        sess = _make_session()

        with patch.object(Body, "text", _always_fail):
            addon._rewrite_encrypted_request(context, request, sess)

        self.assertNotIn("plaintext_value", request.body.payload)
        self.assertIn("MITM_ENCRYPT_PENDING", request.body.payload)

    def test_encrypted_envelope_crypto_failure_keeps_original_ciphertext(self):
        """If re-encryption fails on an already-encrypted body, the original
        ciphertext remains (server can still parse it, no plaintext leaked)."""
        addon = load_addon_v2()
        context = _make_context()
        original_body = _make_encrypted_body_json('{"x":1}', CLIENT_KEY)
        request = types.SimpleNamespace(
            method="POST",
            path="/api",
            body=Body(original_body),
            headers=_cava_headers(),
        )
        sess = _make_session()

        def _boom(*a, **kw):
            raise RuntimeError("simulated crypto failure")

        with patch.object(addon, "_pack_plaintext_for_server", _boom):
            addon._rewrite_encrypted_request(context, request, sess)

        self.assertEqual("red", context.highlight)
        self.assertIn("data", request.body.payload)

    # ---------- P2-1 regression: host matching boundary ----------

    def test_host_exact_match_is_allowed(self):
        addon = load_addon_v2()
        self.assertTrue(addon._host_allowed("open.test.cavachat.com"))

    def test_host_subdomain_of_allowed_is_rejected(self):
        """evil-open.test.cavachat.com.attacker.com must NOT pass."""
        addon = load_addon_v2()
        self.assertFalse(addon._host_allowed(
            "evil-open.test.cavachat.com.attacker.com"))

    def test_host_embedded_substring_is_rejected(self):
        addon = load_addon_v2()
        self.assertFalse(addon._host_allowed(
            "not-open.test.cavachat.com.evil.com"))

    def test_host_child_subdomain_is_allowed(self):
        """A child subdomain like foo.open.test.cavachat.com should match."""
        addon = load_addon_v2()
        self.assertTrue(addon._host_allowed(
            "foo.open.test.cavachat.com"))

    def test_host_uppercase_is_normalised(self):
        addon = load_addon_v2()
        self.assertTrue(addon._host_allowed("Open.Test.CavaChat.COM"))

    def test_host_trailing_dot_is_normalised(self):
        addon = load_addon_v2()
        self.assertTrue(addon._host_allowed("open.test.cavachat.com."))

    # ---------- P2-2: known-vector path obfuscation (real crypto, optional) ----------


try:
    import cryptography  # noqa: F401
    _HAS_REAL_CRYPTO = True
except ImportError:
    _HAS_REAL_CRYPTO = False


def _load_addon_v2_real_crypto():
    """Load addon with real cryptography but stubbed reqable only."""
    reqable = types.ModuleType("reqable")
    reqable.Highlight = types.SimpleNamespace(
        red="red", teal="teal", green="green", blue="blue",
    )
    module_path = Path(__file__).resolve().parents[1] / "reqable_ecdh_addon 2.0.py"
    spec = importlib.util.spec_from_file_location(
        "reqable_ecdh_addon_v2_real_crypto", module_path)
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, {"reqable": reqable}):
        spec.loader.exec_module(module)
    return module


@unittest.skipUnless(_HAS_REAL_CRYPTO, "requires cryptography library")
class RealCryptoKnownVectorTest(unittest.TestCase):
    """Path obfuscation tests calling production obfuscate_path/deobfuscate_path
    with real AES-128-ECB (not XOR stubs).

    Validates the addon's actual code against iOS ``CavaHttpModule`` paths.
    Skipped when ``cryptography`` is not installed.
    """

    def test_addon_roundtrip_with_real_aes(self):
        addon = _load_addon_v2_real_crypto()
        paths = [
            "kiti-app2/api/anon/config/get-lastest-version",
            "api/auth/login/v2",
            "a",
        ]
        for path in paths:
            obf = addon.obfuscate_path(path)
            recovered = addon.deobfuscate_path(obf)
            self.assertEqual(path, recovered,
                             f"real AES round-trip failed for {path!r}")

    def test_addon_decodes_ios_module_paths(self):
        """CavaHttpModule paths from iOS source must decode to valid strings."""
        addon = _load_addon_v2_real_crypto()
        ios_module_paths = [
            "inS6Kkq6MWHAXUhUtjbdN",
            "M6zcjVQgNQ9QxWLuj3qwSr",
            "W9qL2ekhcfcTkYj7kxV2tz",
            "RePHQkMWWrVA1QrK3Aq8Fn",
        ]
        for obf in ios_module_paths:
            plaintext = addon.deobfuscate_path(obf)
            self.assertTrue(len(plaintext) > 0, f"empty for {obf}")
            self.assertTrue(plaintext.isprintable(),
                            f"non-printable for {obf}: {plaintext!r}")

    def test_addon_encrypt_matches_ios_output(self):
        """Production obfuscate_path must reproduce the exact iOS obfuscated
        string (proves algorithm + key + base58 + PKCS7 are all identical)."""
        addon = _load_addon_v2_real_crypto()
        ios_module_paths = [
            "inS6Kkq6MWHAXUhUtjbdN",
            "M6zcjVQgNQ9QxWLuj3qwSr",
        ]
        for original_obf in ios_module_paths:
            plaintext = addon.deobfuscate_path(original_obf)
            re_encrypted = addon.obfuscate_path(plaintext)
            self.assertEqual(original_obf, re_encrypted,
                             f"re-encrypt mismatch for {plaintext!r}")


if __name__ == "__main__":
    unittest.main()
