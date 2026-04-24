import importlib.util
import io
import json
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from pathlib import Path


def load_addon():
    reqable = types.ModuleType("reqable")
    reqable.Highlight = types.SimpleNamespace(
        red="red",
        teal="teal",
        green="green",
        blue="blue",
    )
    sys.modules.setdefault("reqable", reqable)
    crypto = types.ModuleType("cryptography")
    hazmat = types.ModuleType("cryptography.hazmat")
    primitives = types.ModuleType("cryptography.hazmat.primitives")
    serialization = types.ModuleType("cryptography.hazmat.primitives.serialization")
    asymmetric = types.ModuleType("cryptography.hazmat.primitives.asymmetric")
    ec = types.ModuleType("cryptography.hazmat.primitives.asymmetric.ec")
    ciphers = types.ModuleType("cryptography.hazmat.primitives.ciphers")
    aead = types.ModuleType("cryptography.hazmat.primitives.ciphers.aead")

    class AESGCM:
        pass

    ec.EllipticCurvePrivateKey = object
    ec.SECP256R1 = lambda: object()
    aead.AESGCM = AESGCM
    sys.modules.setdefault("cryptography", crypto)
    sys.modules.setdefault("cryptography.hazmat", hazmat)
    sys.modules.setdefault("cryptography.hazmat.primitives", primitives)
    sys.modules.setdefault("cryptography.hazmat.primitives.serialization", serialization)
    sys.modules.setdefault("cryptography.hazmat.primitives.asymmetric", asymmetric)
    sys.modules.setdefault("cryptography.hazmat.primitives.asymmetric.ec", ec)
    sys.modules.setdefault("cryptography.hazmat.primitives.ciphers", ciphers)
    sys.modules.setdefault("cryptography.hazmat.primitives.ciphers.aead", aead)

    module_path = Path(__file__).resolve().parents[1] / "reqable_ecdh_addon.py"
    spec = importlib.util.spec_from_file_location("reqable_ecdh_addon_under_test", module_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ReqableSessionCacheTest(unittest.TestCase):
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
                        "sc": "Yy" * 16,
                        "ss": "cw" * 16,
                        "ts": addon.time.time(),
                        "exp": addon.time.time() + 60,
                    }
                }),
                encoding="utf-8",
            )

            sess = addon._get_session(sid)

            self.assertIsNotNone(sess)
            self.assertEqual(sid, sess.session_id)

    def test_empty_get_request_with_session_id_passthrough_without_warning(self):
        addon = load_addon()
        context = types.SimpleNamespace(highlight=None)

        class Body:
            isNone = True
            isText = False
            isBinary = False
            type = 0
            payload = None

        request = types.SimpleNamespace(
            method="GET",
            path="/kiti-chat/outer/beauty/getLicence",
            body=Body(),
            headers={"X-Session-Sign": None},
        )
        sess = types.SimpleNamespace(
            shared_with_client=b"c" * 32,
            shared_with_server=b"s" * 32,
        )

        output = io.StringIO()
        with redirect_stdout(output):
            returned = addon._rewrite_encrypted_request(context, request, sess)

        self.assertIs(returned, request)
        self.assertEqual("", output.getvalue())
        self.assertIsNone(context.highlight)


if __name__ == "__main__":
    unittest.main()
