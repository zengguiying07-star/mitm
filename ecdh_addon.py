"""
mitmproxy addon：拦截 ECDH(P-256) + AES-256-GCM 加密流量
用法：
    mitmdump -s ecdh_addon.py
    # 或交互式
    mitmproxy -s ecdh_addon.py

依赖：
    pip install mitmproxy cryptography
    (mitmproxy 自带 cryptography，通常无需额外装)

抓包前请在手机/模拟器上安装 mitmproxy 的 CA 证书并设置代理。
"""

import base64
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
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ==================== 可配置项 ====================

HANDSHAKE_PATH = "/kiti-gateway/api/anon/handshake"

HOST_ALLOWLIST = ("appbak.test.4dim.ai", "appzb.test.4dim.ai")

# 基础配置中心类接口：这类接口本身就是明文走，不走 AES 加密通道。
# 命中任一子串就完全透传 —— 不尝试解密、不改 body、不改 header。
# 注意：匹配顺序在 HANDSHAKE_PATH 之后，所以 "/anon/handshake" 不会把
# "/kiti-gateway/api/anon/handshake" 一起吞掉，ECDH 握手照常走。
BYPASS_PATHS = ("/anon/handshake", "/settings/batchGetCommonConfig")

SIGN_HEADER_ORDER = (
    "versionname", "digital-union-device-id", "deviceid", "token")

LOG_DIR = Path.home() / "mitm_ecdh_logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)

IV_LEN = 12
IV_B64_LEN = 16

PENDING_TTL_SECONDS = 60
# Session TTL 严格由服务端握手响应里的 expireSeconds 决定，本地不再有兜底常量。
# 只保留 sweep 节流间隔。
SESSION_SWEEP_INTERVAL = 60


# ==================== 数据结构 ====================

class Session:
    __slots__ = ("session_id", "shared_with_client",
                 "shared_with_server", "created_at", "expires_at")

    def __init__(self, session_id, shared_with_client, shared_with_server, expires_at):
        self.session_id = session_id
        self.shared_with_client = shared_with_client
        self.shared_with_server = shared_with_server
        self.created_at = time.time()
        # 绝对时间戳（time.time() 语义），由握手响应的 expireSeconds 加上当时时间算来。
        self.expires_at = expires_at


class PendingHandshake:
    __slots__ = ("mitm_priv_server_side", "client_pub_raw_der", "created_at")

    def __init__(self, mitm_priv_server_side, client_pub_raw_der):
        self.mitm_priv_server_side = mitm_priv_server_side
        self.client_pub_raw_der = client_pub_raw_der
        self.created_at = time.time()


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
    #       右侧补 0 是故意复刻 Android/iOS/Java 端 Arrays.copyOf(sharedSecret, 32) 的行为。
    #       不要改成左侧补 0（b"\x00" * (32 - len(shared)) + shared），否则 key 会和三端对不上。
    return shared.ljust(32, b"\x00")


def _aes_gcm(key: bytes) -> AESGCM:
    return AESGCM(key)


def _split_iv_ct(data_str: str) -> tuple[bytes, bytes]:
    iv_b64 = data_str[:IV_B64_LEN]
    ct_b64 = data_str[IV_B64_LEN:]
    iv = base64.b64decode(iv_b64)
    if len(iv) != IV_LEN:
        raise ValueError(f"iv length {len(iv)} != {IV_LEN}")
    ct = base64.b64decode(ct_b64)
    return iv, ct


def _pack_iv_ct(iv: bytes, ct: bytes) -> str:
    return base64.b64encode(iv).decode() + base64.b64encode(ct).decode()


# sign 自带独立随机 IV，base64 长度 = 80（12B IV + 32B ct + 16B tag）。
# sign 的 IV 跟 body 的 IV 完全无关，不共用。
# 服务端解析 sign 时从 Base64 前 12 字节拿 IV，再用 shared key 解出 md5hex 比对。
def _compute_sign(headers: http.Headers, shared: bytes) -> str:
    parts = [headers.get(h, "") or "" for h in SIGN_HEADER_ORDER]
    md5_hex = hashlib.md5("".join(parts).encode("utf-8")).hexdigest()

    sign_iv = os.urandom(IV_LEN)
    ct = _aes_gcm(shared).encrypt(sign_iv, md5_hex.encode("utf-8"), None)
    return _pack_iv_ct(sign_iv, ct)


def _host_allowed(host: str) -> bool:
    if not HOST_ALLOWLIST:
        return True
    return any(h in host for h in HOST_ALLOWLIST)


def _is_bypass_path(path: str) -> bool:
    """
    命中 BYPASS_PATHS 就完全不走加解密逻辑；body/headers 原样透传。
    子串匹配 + 边界检查：匹配位置的前后必须是路径分隔符（或字符串边界 / query 起始），
    避免 "/v1" 误伤 "/apiVersion" 这类场景。
    BYPASS_PATHS 里的条目本身以 "/" 开头时，前缀分隔由 "/" 自身承担。
    """
    for bp in BYPASS_PATHS:
        start = 0
        while True:
            idx = path.find(bp, start)
            if idx < 0:
                break
            before_ok = bp.startswith("/") or idx == 0 or path[idx - 1] == "/"
            after_idx = idx + len(bp)
            after_ok = after_idx == len(path) or path[after_idx] in ("/", "?")
            if before_ok and after_ok:
                return True
            start = idx + 1
    return False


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
        if not HOST_ALLOWLIST:
            logging.warning(
                "[ecdh] HOST_ALLOWLIST is empty -> matching ALL hosts. "
                "Set HOST_ALLOWLIST in ecdh_addon.py to scope the addon "
                "and avoid touching unrelated traffic."
            )
        else:
            # 自动把 view_filter 设成只显示白名单域名的流量；非白名单流量
            # 仍然被 mitm 正常代理（不会 kill），只是不出现在 Web UI / mitmdump 里。
            # 用户在 CLI 通过 --view-filter 手动覆盖时以用户为准。
            filter_expr = " | ".join(f"~d {h}" for h in HOST_ALLOWLIST)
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

        if not _host_allowed(flow.request.host):
            return

        # 精确路径比较（去掉 query string），避免 "/foo/handshake" 之类的子串误伤。
        req_path = flow.request.path.split("?", 1)[0]

        if req_path == HANDSHAKE_PATH:
            self._rewrite_handshake_request(flow)
            return

        if _is_bypass_path(flow.request.path):
            # 基础配置中心类接口：原样放过，不解析 body、不碰 header
            return

        sid = flow.request.headers.get("X-Session-Id")
        if not sid:
            return
        sess = self.sessions.get(sid)
        if sess is None:
            # 客户端带了 X-Session-Id 但 mitm 没握过手 → 解不开就只能让客户端重新握手
            logging.warning(
                "[ecdh] unknown session id %s on %s, returning 599", sid, flow.request.path)
            self._fail_flow(flow, f"unknown session id {sid}")
            return

        self._rewrite_encrypted_request(flow, sess)

    # ---------- response ----------
    def response(self, flow: http.HTTPFlow) -> None:
        if not _host_allowed(flow.request.host):
            return

        req_path = flow.request.path.split("?", 1)[0]

        if req_path == HANDSHAKE_PATH:
            self._rewrite_handshake_response(flow)
            return

        if _is_bypass_path(flow.request.path):
            return

        sid = flow.request.headers.get("X-Session-Id")
        if not sid:
            return
        sess = self.sessions.get(sid)
        if sess is None:
            return

        self._rewrite_encrypted_response(flow, sess)

    # ---------- handshake ----------
    def _rewrite_handshake_request(self, flow: http.HTTPFlow) -> None:
        try:
            body = json.loads(flow.request.get_text() or "{}")
            client_pub_der = base64.b64decode(body["clientPubKey"])

            priv_s, pub_s_der = _gen_ec_keypair()
            self.pending[flow.id] = PendingHandshake(
                mitm_priv_server_side=priv_s,
                client_pub_raw_der=client_pub_der,
            )

            body["clientPubKey"] = base64.b64encode(pub_s_der).decode()
            flow.request.set_text(json.dumps(body, separators=(",", ":")))
            logging.info(
                "[ecdh] handshake REQ rewritten, flow=%s", flow.id[:8])
        except Exception as exc:
            logging.error("[ecdh] handshake REQ failed: %s",
                          exc, exc_info=True)
            self.pending.pop(flow.id, None)
            self._fail_flow(flow, f"handshake request rewrite: {exc}")

    def _rewrite_handshake_response(self, flow: http.HTTPFlow) -> None:
        pending = self.pending.pop(flow.id, None)
        if pending is None or flow.response is None:
            return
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
            )
            logging.info(
                "[ecdh] session=%s established | ttl=%ds | sc=%s | ss=%s",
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
    def _rewrite_encrypted_request(self, flow: http.HTTPFlow, sess: Session) -> None:
        try:
            body = json.loads(flow.request.get_text() or "{}")
            data = body.get("data")
            if not data:
                # 带了 X-Session-Id 但 body 没有 data 字段：客户端要么发错、要么协议漂移。
                # 不再静默透传，明确 WARN 出来便于 QA 定位。
                logging.warning(
                    "[ecdh] encrypted REQ missing body.data on %s, passthrough",
                    flow.request.path)
                return

            iv_in, ct_in = _split_iv_ct(data)
            plaintext = _aes_gcm(sess.shared_with_client).decrypt(
                iv_in, ct_in, None)
            self._log_pair(flow, "REQ", plaintext)
            # 给 Web UI 的 contentview 用；decode 失败就放 errors=replace 的兜底文本
            flow.metadata[META_REQ] = plaintext.decode(
                "utf-8", errors="replace")

            new_iv = os.urandom(IV_LEN)
            new_ct = _aes_gcm(sess.shared_with_server).encrypt(
                new_iv, plaintext, None)
            body["data"] = _pack_iv_ct(new_iv, new_ct)

            # mitm 必须用「mitm-服务端 共享密钥」重算 sign 覆盖原头，
            # 否则上游收到的是「客户端-mitm 密钥」签的值，校验必挂。
            if flow.request.headers.get("X-Session-Sign") is not None:
                flow.request.headers["X-Session-Sign"] = _compute_sign(
                    flow.request.headers, sess.shared_with_server,
                )

            flow.request.set_text(json.dumps(body, separators=(",", ":")))
        except Exception as exc:
            logging.error("[ecdh] encrypted REQ failed (%s): %s",
                          flow.request.path, exc, exc_info=True)
            self._fail_flow(flow, f"encrypted request rewrite: {exc}")

    def _rewrite_encrypted_response(self, flow: http.HTTPFlow, sess: Session) -> None:
        if flow.response is None:
            return
        try:
            body = json.loads(flow.response.get_text() or "{}")
            data = body.get("data")
            if not data:
                logging.warning(
                    "[ecdh] encrypted RESP missing body.data on %s, passthrough",
                    flow.request.path)
                return

            iv_in, ct_in = _split_iv_ct(data)
            plaintext = _aes_gcm(sess.shared_with_server).decrypt(
                iv_in, ct_in, None)
            self._log_pair(flow, "RESP", plaintext)
            flow.metadata[META_RESP] = plaintext.decode(
                "utf-8", errors="replace")

            new_iv = os.urandom(IV_LEN)
            new_ct = _aes_gcm(sess.shared_with_client).encrypt(
                new_iv, plaintext, None)
            body["data"] = _pack_iv_ct(new_iv, new_ct)

            flow.response.set_text(json.dumps(body, separators=(",", ":")))
        except Exception as exc:
            logging.error("[ecdh] encrypted RESP failed (%s): %s",
                          flow.request.path, exc, exc_info=True)
            # 上游已经返回了"用 sharedS 加密的密文"，原样回给客户端 = 客户端 sharedC 解不开。
            # 显式短路成 599，避免 QA 看到"接口偶发 5xx + 解密失败"两个症状混在一起。
            self._fail_flow(flow, f"encrypted response rewrite: {exc}")

    # ---------- logging ----------
    def _log_pair(self, flow: http.HTTPFlow, tag: str, plaintext: bytes) -> None:
        path = flow.request.path.split("?")[0]
        try:
            pretty = json.dumps(json.loads(plaintext),
                                ensure_ascii=False, indent=2)
        except Exception:
            pretty = plaintext.decode("utf-8", errors="replace")

        logging.info("[ecdh] %s %s %s\n%s", tag,
                     flow.request.method, path, pretty)

        ts = time.strftime("%Y%m%d-%H%M%S") + f"-{int(time.time() * 1000) % 1000:03d}"
        safe_path = path.strip("/").replace("/", "_") or "root"
        fname = f"{ts}_{flow.id[:8]}_{tag}_{safe_path}.json"
        try:
            (LOG_DIR / fname).write_text(pretty, encoding="utf-8")
        except Exception as exc:
            logging.warning("[ecdh] write log failed: %s", exc)


addons = [ECDHInterceptor()]
