"""
mitmproxy addon：拦截 ECDH(P-256) + AES-256-GCM 加密流量
用法：
    mitmdump -s mitm_ecdh_addon.py
    # 或交互式
    mitmproxy -s mitm_ecdh_addon.py

依赖：
    pip install mitmproxy cryptography
    (mitmproxy 自带 cryptography，通常无需额外装)

抓包前请在手机/模拟器上安装 mitmproxy 的 CA 证书并设置代理。
"""

import base64
import functools
import hashlib
import json
import logging
import os
import time
from pathlib import Path
from typing import Optional

from mitmproxy import contentviews, ctx, http
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ==================== 可配置项 ====================

LOG_DIR = Path.home() / "mitm_ecdh_logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)

IV_LEN = 12
IV_B64_LEN = 16
_ENCRYPT_PLAINTEXT_RESPONSE = (
    os.environ.get("ECDH_ENCRYPT_PLAINTEXT_RESPONSE", "0") == "1"
)

PENDING_TTL_SECONDS = 60
# Session TTL 严格由服务端握手响应里的 expireSeconds 决定，本地不再有兜底常量。
# 只保留 sweep 节流间隔。
SESSION_SWEEP_INTERVAL = 60


# ==================== 数据结构 ====================

class Session:
    __slots__ = ("session_id", "shared_with_client",
                 "shared_with_server", "created_at", "expires_at",
                 "profile_name")

    def __init__(self, session_id, shared_with_client, shared_with_server,
                 expires_at, profile_name="kiti"):
        self.session_id = session_id
        self.shared_with_client = shared_with_client
        self.shared_with_server = shared_with_server
        self.created_at = time.time()
        # 绝对时间戳（time.time() 语义），由握手响应的 expireSeconds 加上当时时间算来。
        self.expires_at = expires_at
        self.profile_name = profile_name

    @property
    def profile(self):
        return _profile_by_name(self.profile_name)


class PendingHandshake:
    __slots__ = (
        "mitm_priv_server_side", "client_pub_raw_der", "created_at",
        "profile_name",
    )

    def __init__(self, mitm_priv_server_side, client_pub_raw_der,
                 profile_name="kiti"):
        self.mitm_priv_server_side = mitm_priv_server_side
        self.client_pub_raw_der = client_pub_raw_der
        self.created_at = time.time()
        self.profile_name = profile_name


# ==================== 工具函数 ====================

def _gen_ec_keypair() -> tuple[ec.EllipticCurvePrivateKey, bytes]:
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_der = priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv, pub_der


def _derive_shared(priv: ec.EllipticCurvePrivateKey, other_pub_der: bytes) -> bytes:
    other_pub = serialization.load_der_public_key(other_pub_der)
    shared = priv.exchange(ec.ECDH(), other_pub)
    if len(shared) >= 32:
        return shared[:32]
    # NOTE: P-256 共享秘密恒为 32 字节，这段死分支仅用于防御。
    #       右侧补 0 是故意复刻客户端/Java 端 Arrays.copyOf(sharedSecret, 32) 的行为。
    #       不要改成左侧补 0（b"\x00" * (32 - len(shared)) + shared），否则 key 会和三端对不上。
    return shared.ljust(32, b"\x00")


def _aes_gcm(key: bytes) -> AESGCM:
    return AESGCM(key)


def _split_iv_ct(data_str: str) -> tuple[bytes, bytes]:
    iv = base64.b64decode(data_str[:IV_B64_LEN])
    if len(iv) != IV_LEN:
        raise ValueError(f"iv length {len(iv)} != {IV_LEN}")
    return iv, base64.b64decode(data_str[IV_B64_LEN:])


def _pack_iv_ct(iv: bytes, ct: bytes) -> str:
    return base64.b64encode(iv).decode() + base64.b64encode(ct).decode()


PATH_AES_KEY = b"cava0430cava0430"
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


class Profile:
    __slots__ = (
        "name", "host_allowlist", "handshake_path", "session_header_aliases",
        "sign_header_aliases", "sign_default_header", "sign_input_aliases",
        "bypass_paths", "default_headers", "display_obfuscated_paths",
        "path_aes_key",
    )

    def __init__(
        self,
        name,
        host_allowlist,
        handshake_path,
        session_header_aliases,
        sign_header_aliases,
        sign_default_header,
        sign_input_aliases,
        bypass_paths=(),
        default_headers=None,
        display_obfuscated_paths=False,
        path_aes_key=PATH_AES_KEY,
    ):
        self.name = name
        self.host_allowlist = tuple(
            h.rstrip(".").lower() for h in host_allowlist
        )
        self.handshake_path = handshake_path
        self.session_header_aliases = tuple(session_header_aliases)
        self.sign_header_aliases = tuple(sign_header_aliases)
        self.sign_default_header = sign_default_header
        self.sign_input_aliases = tuple(tuple(a) for a in sign_input_aliases)
        self.bypass_paths = tuple(bypass_paths)
        self.default_headers = dict(default_headers or {})
        self.display_obfuscated_paths = display_obfuscated_paths
        self.path_aes_key = path_aes_key


PROFILE_KITI = Profile(
    name="kiti",
    host_allowlist=("appbak.test.4dim.ai", "appzb.test.4dim.ai"),
    handshake_path="/kiti-gateway/api/anon/handshake",
    session_header_aliases=("X-Session-Id", "x-session-id"),
    sign_header_aliases=("X-Session-Sign", "x-session-sign"),
    sign_default_header="X-Session-Sign",
    sign_input_aliases=(
        ("versionName", "versionname", "VersionName"),
        ("digital-union-device-id",),
        ("deviceId", "deviceid"),
        ("TOKEN", "token"),
    ),
    bypass_paths=(
        "/anon/handshake",
        "/settings/batchGetCommonConfig",
        "/kiti-report/app/reportV2",
        "/kiti-report/app/reportTech",
    ),
)

PROFILE_CAVA = Profile(
    name="cava",
    host_allowlist=("open.test.cavachat.com", "api.cavachat.com"),
    handshake_path="/v2/ai/file/status/refresh",
    session_header_aliases=("cava-session", "x-session-id", "X-Session-Id"),
    sign_header_aliases=("cava-sign", "X-Session-Sign", "x-session-sign"),
    sign_default_header="cava-sign",
    sign_input_aliases=(
        ("cava-versionname", "versionName", "versionname", "VersionName"),
        ("cava-digital-id", "digital-union-device-id"),
        ("cava-deviceid", "deviceId", "deviceid"),
        ("cava-token", "TOKEN", "token"),
    ),
    default_headers={
        "app-id": "CAVA",
        "cava-simcountry": "CN",
        "cava-timezone": "Asia/Shanghai",
        "user-agent": "Cava/1 CFNetwork/3860.500.112 Darwin/25.4.0",
        "cava-versionname": "3.40.0",
        "bundle-id": "123",
        "cava-lang": "tr",
        "cava-platform": "2",
        "accept": "*/*",
        "content-type": 'application/json; charset=utf-8; origin-type="application/json"',
    },
    display_obfuscated_paths=True,
)

PROFILE_FABULOSA = Profile(
    name="fabulosa",
    host_allowlist=("api.test.fabulosair.com",),
    handshake_path="/kiti-open-gateway/api/anon/handshake",
    session_header_aliases=("context-id",),
    sign_header_aliases=("payload-digest",),
    sign_default_header="payload-digest",
    sign_input_aliases=(
        ("release-tag",),
        ("digital-install-code",),
        ("terminal-code",),
        ("auth-ticket",),
    ),
    bypass_paths=(),
    default_headers={
        "app-id": "FAB_AIR",
        "carrier-country": "CN",
        "region-zone": "Asia/Shanghai",
        "user-agent": "FabAir/1 CFNetwork/1410.1 Darwin/22.6.0",
        "release-tag": "3.21.0",
        "content-type": 'application/json; charset=utf-8; origin-type="application/x-www-form-urlencoded"',
        "accept": "*/*",
        "runtime-os": "2",
        "ui-lang": "en",
    },
    display_obfuscated_paths=True,
    path_aes_key=b"JLXcQWVUfTBAtoIa",
)

PROFILES = (PROFILE_KITI, PROFILE_CAVA, PROFILE_FABULOSA)
_PROFILES_BY_NAME = {p.name: p for p in PROFILES}


def _profile_by_name(name):
    return _PROFILES_BY_NAME.get(name or "")


def _normalise_path(path):
    return (path or "").split("?", 1)[0]


def _profile_for_handshake_path(path):
    path_only = _normalise_path(path)
    for profile in PROFILES:
        if path_only == profile.handshake_path:
            return profile
    for profile in PROFILES:
        if not profile.display_obfuscated_paths:
            continue
        candidate = path_only.strip("/")
        if not candidate or "/" in candidate:
            continue
        try:
            plain = deobfuscate_path(candidate, profile.path_aes_key)
        except Exception:
            continue
        if plain == profile.handshake_path.lstrip("/"):
            return profile
    return None


def _profile_for_request(request):
    return _profile_for_handshake_path(request.path)


def _safe_header_get(headers, name):
    try:
        return headers.get(name)
    except Exception:
        try:
            return headers[name]
        except Exception:
            return None


def _header_value(headers, names):
    for name in names:
        value = _safe_header_get(headers, name)
        if value is not None and value != "":
            return str(value)
    return ""


def _existing_header_name(headers, names, default_name):
    for name in names:
        if _safe_header_get(headers, name) is not None:
            return name
    return default_name


def _set_if_missing(headers, name, value):
    current = _safe_header_get(headers, name)
    if current is None or current == "":
        headers[name] = value


def _ensure_default_headers(headers, profile):
    for name, value in profile.default_headers.items():
        _set_if_missing(headers, name, value)


def _drop_content_length(headers):
    try:
        del headers["content-length"]
    except (KeyError, Exception):
        pass


def _get_session_id(headers, profile):
    return _header_value(headers, profile.session_header_aliases)


def _get_sign_header_name(headers, profile):
    return _existing_header_name(
        headers, profile.sign_header_aliases, profile.sign_default_header)


def _compute_sign_plaintext(headers, profile):
    parts = [_header_value(headers, aliases) for aliases in profile.sign_input_aliases]
    return hashlib.md5("".join(parts).encode("utf-8")).hexdigest()


def _compute_profile_sign(headers, shared, profile):
    md5_hex = _compute_sign_plaintext(headers, profile)
    sign_iv = os.urandom(IV_LEN)
    ct = _aes_gcm(shared).encrypt(sign_iv, md5_hex.encode("utf-8"), None)
    return _pack_iv_ct(sign_iv, ct)


def _resign_request(headers, shared, profile):
    sign_header = _get_sign_header_name(headers, profile)
    headers[sign_header] = _compute_profile_sign(headers, shared, profile)


def _session_ids_from_headers(headers):
    values = []
    seen = set()
    for profile in PROFILES:
        for name in profile.session_header_aliases:
            value = _header_value(headers, (name,))
            if value and value not in seen:
                values.append(value)
                seen.add(value)
    return values


def _session_for_headers(headers, sessions):
    first_sid = None
    for sid in _session_ids_from_headers(headers):
        if first_sid is None:
            first_sid = sid
        sess = sessions.get(sid)
        if sess is None:
            continue
        profile = sess.profile
        if profile is None:
            logging.warning(
                "[ecdh] ignore session %s with unknown profile=%r",
                sid, sess.profile_name,
            )
            continue
        return sid, sess, profile
    return first_sid, None, None


def _parse_json_or_none(text):
    try:
        return json.loads(text or "{}")
    except Exception:
        return None


def _is_encrypted_envelope(obj):
    return isinstance(obj, dict) and isinstance(obj.get("data"), str) and obj.get("data") != ""


def _plaintext_bytes_from_edited_body(body_text):
    parsed = _parse_json_or_none(body_text)
    if isinstance(parsed, (dict, list)):
        return json.dumps(parsed, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return (body_text or "").encode("utf-8")


def _can_request_omit_encrypted_data(flow):
    method = (flow.request.method or "").upper()
    if method in ("GET", "HEAD", "OPTIONS"):
        return True
    return (flow.request.get_text() or "").strip() == ""


def _pack_plaintext(body, plaintext, key):
    new_iv = os.urandom(IV_LEN)
    new_ct = _aes_gcm(key).encrypt(new_iv, plaintext, None)
    body["data"] = _pack_iv_ct(new_iv, new_ct)
    return body


def _pkcs7_pad(data, block_size=16):
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def _pkcs7_unpad(data):
    if not data:
        raise ValueError("empty padded data")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 16:
        raise ValueError(f"invalid pkcs7 padding length {pad_len}")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("invalid pkcs7 padding bytes")
    return data[:-pad_len]


def _base58_encode(data):
    n = int.from_bytes(data, "big")
    out = ""
    while n > 0:
        n, rem = divmod(n, 58)
        out = BASE58_ALPHABET[rem] + out
    leading_zeros = len(data) - len(data.lstrip(b"\x00"))
    return "1" * leading_zeros + (out or "1")


def _base58_decode(text):
    n = 0
    for ch in text:
        n = n * 58 + BASE58_ALPHABET.index(ch)
    data = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    leading_zeros = len(text) - len(text.lstrip("1"))
    return b"\x00" * leading_zeros + data


def obfuscate_path(path, key=PATH_AES_KEY):
    plain = path.strip("/").encode("utf-8")
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    ct = encryptor.update(_pkcs7_pad(plain)) + encryptor.finalize()
    return _base58_encode(ct)


@functools.lru_cache(maxsize=256)
def deobfuscate_path(obfuscated, key=PATH_AES_KEY):
    ct = _base58_decode(obfuscated.strip("/"))
    decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    padded = decryptor.update(ct) + decryptor.finalize()
    return _pkcs7_unpad(padded).decode("utf-8")


def _is_bypass_path_for_profile(path, profile):
    p = _normalise_path(path)
    for bp in profile.bypass_paths:
        if not bp:
            continue
        if p == bp or p.startswith(bp.rstrip("/") + "/"):
            return True
    return False


def _deobfuscated_path_for_display(path, profile=None):
    if profile is None or not profile.display_obfuscated_paths:
        return path
    path_only, sep, query = path.partition("?")
    candidate = path_only.strip("/")
    if not candidate or "/" in candidate:
        return path
    try:
        plain = deobfuscate_path(candidate, profile.path_aes_key)
    except Exception:
        return path
    if not plain:
        return path
    display = "/" + plain.strip("/")
    if sep:
        display += sep + query
    return display


# ==================== Content View ====================
# Web/CLI 里直接把加密 body 渲染成解密后的明文。
# 原理：_rewrite_encrypted_request/response 解密成功时把明文塞进 flow.metadata，
# 这里按 http_message 是 request 还是 response 取对应明文，body 本身保持密文不影响转发。

META_REQ = "ecdh_plaintext_req"
META_RESP = "ecdh_plaintext_resp"


class ECDHDecryptedView:
    """mitmproxy v12+ contentview：把 flow.metadata 里的明文直接渲染出来。"""

    name = "ECDH Decrypted"
    # JSON 按 yaml 着色可读性最高，也可以改 "none"
    syntax_highlight = "yaml"

    @staticmethod
    def _pick_plaintext(flow, http_message) -> Optional[str]:
        if flow is None or http_message is None:
            return None
        meta = getattr(flow, "metadata", None) or {}
        try:
            if http_message is flow.request:
                return meta.get(META_REQ)
            resp = getattr(flow, "response", None)
            if resp is not None and http_message is resp:
                return meta.get(META_RESP)
        except AttributeError:
            return None
        return None

    @staticmethod
    def _prettify(text: str) -> str:
        try:
            return json.dumps(json.loads(text), ensure_ascii=False, indent=2)
        except Exception:
            return text

    def prettify(self, data, metadata) -> str:
        flow = getattr(metadata, "flow", None)
        http_message = getattr(metadata, "http_message", None)
        pt = self._pick_plaintext(flow, http_message)
        if pt is not None:
            return self._prettify(pt)
        # 非加密流量兜底：直接按 utf-8 打出来，保持 webui 可读
        try:
            return data.decode("utf-8", errors="replace") if isinstance(data, (bytes, bytearray)) else str(data)
        except Exception:
            return ""

    def render_priority(self, data, metadata) -> float:
        flow = getattr(metadata, "flow", None)
        http_message = getattr(metadata, "http_message", None)
        return 2.0 if self._pick_plaintext(flow, http_message) is not None else 0.0


_DECRYPTED_VIEW = ECDHDecryptedView()


# ==================== Addon ====================

class ECDHInterceptor:
    def __init__(self) -> None:
        self.sessions: dict[str, Session] = {}
        self.pending: dict[str, PendingHandshake] = {}
        self._last_session_sweep: float = 0.0

    def load(self, loader) -> None:
        logging.info("[ecdh] addon loaded, logs -> %s", LOG_DIR)
        host_allowlist = tuple(
            dict.fromkeys(h for p in PROFILES for h in p.host_allowlist)
        )
        if host_allowlist:
            # 自动把 view_filter 设成只显示已知 profile 域名的流量；非白名单流量
            # 仍然被 mitm 正常代理（不会 kill），只是不出现在 Web UI / mitmdump 里。
            # 用户在 CLI 通过 --view-filter 手动覆盖时以用户为准。
            filter_expr = " | ".join(f"~d {h}" for h in host_allowlist)
            try:
                current = getattr(ctx.options, "view_filter", None)
                if not current:
                    ctx.options.view_filter = filter_expr
                    logging.info(
                        "[ecdh] view_filter -> %s (非白名单域名流量不显示)", filter_expr)
                else:
                    logging.info(
                        "[ecdh] view_filter already set (%s), keep user's value", current)
            except Exception as exc:
                logging.warning("[ecdh] set view_filter failed: %s", exc)

        try:
            contentviews.add(_DECRYPTED_VIEW)
            logging.info("[ecdh] contentview 'ECDH Decrypted' registered")
        except Exception as exc:
            # contentview API 在 mitmproxy 版本间略有差异；注册失败不影响主链路
            logging.warning("[ecdh] register contentview failed: %s", exc)

    def done(self) -> None:
        try:
            contentviews.remove(_DECRYPTED_VIEW)
        except Exception:
            pass

    def error(self, flow: http.HTTPFlow) -> None:
        # client/server 端任一方异常断流：清掉对应的 pending，避免 EC 私钥常驻
        if self.pending.pop(flow.id, None) is not None:
            logging.info(
                "[ecdh] dropped pending handshake on flow error, flow=%s", flow.id[:8])

    def _sweep_pending(self) -> None:
        if not self.pending:
            return
        now = time.time()
        stale = [fid for fid, p in self.pending.items(
        ) if now - p.created_at > PENDING_TTL_SECONDS]
        for fid in stale:
            self.pending.pop(fid, None)
        if stale:
            logging.info(
                "[ecdh] swept %d stale pending handshake(s)", len(stale))

    def _sweep_sessions(self) -> None:
        """按 session 自身的 expires_at（来自服务端 expireSeconds）淘汰过期 session。"""
        now = time.time()
        if now - self._last_session_sweep < SESSION_SWEEP_INTERVAL:
            return
        self._last_session_sweep = now
        if not self.sessions:
            return
        stale = [sid for sid, s in self.sessions.items() if now >= s.expires_at]
        for sid in stale:
            self.sessions.pop(sid, None)
        if stale:
            logging.info("[ecdh] swept %d expired session(s)", len(stale))

    @staticmethod
    def _fail_flow(flow: http.HTTPFlow, reason: str) -> None:
        # 任何改写失败都必须显式短路，避免把"客户端密文 + 客户端 sharedKey"原样
        # 转给上游导致 MAC fail / 504，QA 排查不到。
        body = json.dumps({"error": "mitm rewrite failed",
                          "reason": reason}).encode("utf-8")
        flow.response = http.Response.make(
            599,
            body,
            {"content-type": "application/json", "x-mitm-addon": "ecdh"},
        )

    # ---------- request ----------
    def request(self, flow: http.HTTPFlow) -> None:
        self._sweep_pending()
        self._sweep_sessions()

        profile = _profile_for_request(flow.request)
        if profile is not None:
            self._rewrite_handshake_request(flow, profile)
            return

        sid, sess, profile = _session_for_headers(
            flow.request.headers, self.sessions)
        if not sid:
            return

        if sess is None:
            # 未知 session 通常是 MITM 中途接入：App 已经和服务端完成过握手。
            # 这类流量解不开，但原样转给真实服务端仍可能有效；不要 599 或删 header。
            logging.warning(
                "[ecdh] unknown session id %s on %s, passthrough",
                sid, flow.request.path,
            )
            return

        if _is_bypass_path_for_profile(flow.request.path, profile):
            # 基础配置中心/埋点类接口：原样放过，不解析 body、不碰 header
            return

        self._rewrite_encrypted_request(flow, sess, profile)

    # ---------- response ----------
    def response(self, flow: http.HTTPFlow) -> None:
        profile = _profile_for_request(flow.request)
        if profile is not None:
            self._rewrite_handshake_response(flow)
            return

        sid, sess, profile = _session_for_headers(
            flow.request.headers, self.sessions)
        if not sid:
            return

        if sess is None:
            return

        if _is_bypass_path_for_profile(flow.request.path, profile):
            return

        self._rewrite_encrypted_response(flow, sess, profile)

    # ---------- handshake ----------
    def _rewrite_handshake_request(self, flow: http.HTTPFlow, profile: Profile) -> None:
        try:
            body = json.loads(flow.request.get_text() or "{}")
            client_pub_der = base64.b64decode(body["clientPubKey"])

            priv_s, pub_s_der = _gen_ec_keypair()
            self.pending[flow.id] = PendingHandshake(
                mitm_priv_server_side=priv_s,
                client_pub_raw_der=client_pub_der,
                profile_name=profile.name,
            )

            body["clientPubKey"] = base64.b64encode(pub_s_der).decode()
            flow.request.set_text(json.dumps(body, separators=(",", ":")))
            logging.info(
                "[ecdh:%s] handshake REQ rewritten, flow=%s",
                profile.name, flow.id[:8])
        except Exception as exc:
            logging.error("[ecdh] handshake REQ failed: %s",
                          exc, exc_info=True)
            self.pending.pop(flow.id, None)
            self._fail_flow(flow, f"handshake request rewrite: {exc}")

    def _rewrite_handshake_response(self, flow: http.HTTPFlow) -> None:
        pending = self.pending.pop(flow.id, None)
        if pending is None or flow.response is None:
            return
        profile = _profile_by_name(pending.profile_name) or PROFILE_KITI
        try:
            body = json.loads(flow.response.get_text() or "{}")
            result = body.get("result") or {}
            server_pub_der = base64.b64decode(result["serverPubKey"])
            session_id = result["sessionId"]

            # 严格模式：服务端必须返回正整数 expireSeconds。
            # 没有 fallback —— 协议漂移时宁可握手失败，也不要用一个"猜的 TTL"
            # 跑下去，否则会出现"前 N 分钟正常、之后偶发 MAC fail"。
            try:
                expire_sec = int(result.get("expireSeconds"))
            except (TypeError, ValueError):
                expire_sec = 0
            if expire_sec <= 0:
                raise ValueError(
                    f"handshake missing or invalid expireSeconds: "
                    f"{result.get('expireSeconds')!r}"
                )

            shared_server = _derive_shared(
                pending.mitm_priv_server_side, server_pub_der)

            priv_c, pub_c_der = _gen_ec_keypair()
            shared_client = _derive_shared(priv_c, pending.client_pub_raw_der)

            result["serverPubKey"] = base64.b64encode(pub_c_der).decode()
            body["result"] = result
            flow.response.set_text(json.dumps(body, separators=(",", ":")))

            self.sessions[session_id] = Session(
                session_id=session_id,
                shared_with_client=shared_client,
                shared_with_server=shared_server,
                expires_at=time.time() + expire_sec,
                profile_name=profile.name,
            )
            logging.info(
                "[ecdh:%s] session=%s established | ttl=%ds | sc=%s | ss=%s",
                profile.name,
                session_id,
                expire_sec,
                shared_client.hex()[:16],
                shared_server.hex()[:16],
            )
        except Exception as exc:
            logging.error("[ecdh] handshake RESP failed: %s",
                          exc, exc_info=True)
            # 握手响应改写失败 = client 拿到的 serverPubKey 仍是 mitm 的、但 mitm 没记 session
            # → 客户端后续所有加密请求都会进 unknown-session 分支，照样可见。
            # 这里给客户端直接吐 599，强制重新握手，比放一个"看起来成功但解不开"的响应更安全。
            self._fail_flow(flow, f"handshake response rewrite: {exc}")

    # ---------- encrypted req/resp ----------
    def _rewrite_encrypted_request(self, flow: http.HTTPFlow, sess: Session,
                                   profile: Profile) -> None:
        try:
            body_text = flow.request.get_text() or ""
            body = _parse_json_or_none(body_text)

            if _is_encrypted_envelope(body):
                _ensure_default_headers(flow.request.headers, profile)
                iv_in, ct_in = _split_iv_ct(body["data"])
                plaintext = _aes_gcm(sess.shared_with_client).decrypt(
                    iv_in, ct_in, None)
                self._log_pair(flow, "REQ", plaintext, profile)
                flow.metadata[META_REQ] = plaintext.decode(
                    "utf-8", errors="replace")
                outbound_body = body
            else:
                if _can_request_omit_encrypted_data(flow):
                    return
                _ensure_default_headers(flow.request.headers, profile)
                plaintext = _plaintext_bytes_from_edited_body(body_text)
                outbound_body = {}
                flow.metadata[META_REQ] = plaintext.decode(
                    "utf-8", errors="replace")
                logging.info(
                    "[ecdh:%s] REQ plaintext edit detected %s %s",
                    profile.name,
                    flow.request.method,
                    _deobfuscated_path_for_display(flow.request.path, profile),
                )

            outbound_body = _pack_plaintext(
                outbound_body, plaintext, sess.shared_with_server)
            _resign_request(flow.request.headers, sess.shared_with_server, profile)
            flow.request.set_text(json.dumps(outbound_body, separators=(",", ":")))
            _drop_content_length(flow.request.headers)
        except Exception as exc:
            logging.error("[ecdh:%s] encrypted REQ failed (%s): %s",
                          profile.name, flow.request.path, exc, exc_info=True)
            self._fail_flow(flow, f"encrypted request rewrite: {exc}")

    def _rewrite_encrypted_response(self, flow: http.HTTPFlow, sess: Session,
                                    profile: Profile) -> None:
        if flow.response is None:
            return
        try:
            body_text = flow.response.get_text() or ""
            body = _parse_json_or_none(body_text)

            if _is_encrypted_envelope(body):
                iv_in, ct_in = _split_iv_ct(body["data"])
                plaintext = _aes_gcm(sess.shared_with_server).decrypt(
                    iv_in, ct_in, None)
                self._log_pair(flow, "RESP", plaintext, profile)
                flow.metadata[META_RESP] = plaintext.decode(
                    "utf-8", errors="replace")
                outbound_body = body
            elif _ENCRYPT_PLAINTEXT_RESPONSE and body_text.strip():
                plaintext = _plaintext_bytes_from_edited_body(body_text)
                outbound_body = {}
                flow.metadata[META_RESP] = plaintext.decode(
                    "utf-8", errors="replace")
                logging.info(
                    "[ecdh:%s] RESP plaintext edit detected %s %s",
                    profile.name,
                    flow.request.method,
                    _deobfuscated_path_for_display(flow.request.path, profile),
                )
            else:
                logging.warning(
                    "[ecdh:%s] encrypted RESP missing body.data on %s, passthrough",
                    profile.name, flow.request.path)
                return

            outbound_body = _pack_plaintext(
                outbound_body, plaintext, sess.shared_with_client)
            flow.response.set_text(json.dumps(outbound_body, separators=(",", ":")))
        except Exception as exc:
            logging.error("[ecdh:%s] encrypted RESP failed (%s): %s",
                          profile.name, flow.request.path, exc, exc_info=True)
            # 上游已经返回了"用 sharedS 加密的密文"，原样回给客户端 = 客户端 sharedC 解不开。
            # 显式短路成 599，避免 QA 看到"接口偶发 5xx + 解密失败"两个症状混在一起。
            self._fail_flow(flow, f"encrypted response rewrite: {exc}")

    # ---------- logging ----------
    def _log_pair(self, flow: http.HTTPFlow, tag: str, plaintext: bytes,
                  profile: Profile) -> None:
        display_path = _deobfuscated_path_for_display(flow.request.path, profile)
        display_path_only = display_path.split("?")[0]
        original_path_only = flow.request.path.split("?")[0]
        try:
            pretty = json.dumps(json.loads(plaintext),
                                ensure_ascii=False, indent=2)
        except Exception:
            pretty = plaintext.decode("utf-8", errors="replace")

        if display_path != flow.request.path:
            logging.info(
                "[ecdh:%s] %s %s %s (obf: %s)\n%s",
                profile.name, tag, flow.request.method, display_path,
                original_path_only, pretty,
            )
        else:
            logging.info(
                "[ecdh:%s] %s %s %s\n%s",
                profile.name, tag, flow.request.method, display_path_only,
                pretty,
            )

        ts = time.strftime("%Y%m%d-%H%M%S") + f"-{int(time.time() * 1000) % 1000:03d}"
        safe_path = display_path_only.strip("/").replace("/", "_") or "root"
        fname = f"{ts}_{flow.id[:8]}_{tag}_{safe_path}.json"
        try:
            (LOG_DIR / fname).write_text(pretty, encoding="utf-8")
        except Exception as exc:
            logging.warning("[ecdh] write log failed: %s", exc)


addons = [ECDHInterceptor()]
