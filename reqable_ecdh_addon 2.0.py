"""
Reqable ECDH addon 2.0 for Cava open.test.cavachat.com.

单文件版本：
    - 内联 1.0 的 ECDH 握手、session 持久化、AES-GCM 打包/拆包。
    - 适配当前 Cava Header：cava-session / cava-sign / cava-versionname 等。
    - 支持在 Reqable 断点里把请求 body 直接改成明文 JSON，脚本会在发给服务端前自动
      AES-GCM 加密成 {"data": "..."} 并按当前 Header 重新生成 cava-sign。
    - 提供路径混淆工具：base58(AES-128-ECB-PKCS7("cava0430cava0430", path))。

注意：
    2.0 不硬编码 token、deviceId、digitalId。签名永远使用当前请求 Header 里的值，
    所以你在 Reqable 里改字段后，发出前会按改后的值重签。
"""

# ==================== embedded 1.0 implementation ====================

from reqable import *

import base64
import hashlib
import json
import logging
import os
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# fcntl 在 macOS/Linux 上用来做跨进程文件锁；Windows 没有这个模块，
# 降级为仅本进程锁（Windows 下 Reqable 跨进程 race 无解，但影响很小：
# 只有"两个 QA 同时首次握手"才可能丢其中一人的 session）。
try:
    import fcntl
    _HAS_FCNTL = True
except ImportError:
    _HAS_FCNTL = False


# ==================== 可配置项 ====================

HANDSHAKE_PATH = "/kiti-gateway/api/anon/handshake"

HOST_ALLOWLIST = ("appbak.test.4dim.ai", "appzb.test.4dim.ai")

# 基础配置中心类 / 埋点上报类接口：这些接口本身就是明文走，不走 AES 加密通道。
# 命中任一子串就完全透传 —— 不尝试解密、不改 body、不改 header。
# 注意：匹配顺序在 HANDSHAKE_PATH 之后，所以 "/anon/handshake" 不会把
# "/kiti-gateway/api/anon/handshake" 一起吞掉，ECDH 握手照常走。
BYPASS_PATHS = (
    "/anon/handshake",
    "/settings/batchGetCommonConfig",
    "/kiti-report/app/reportV2",
    "/kiti-report/app/reportTech",
)

SIGN_HEADER_ORDER = (
    "versionname", "digital-union-device-id", "deviceid", "token")

LOG_DIR = Path.home() / "reqable_ecdh_logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)

IV_LEN = 12
IV_B64_LEN = 16


# ==================== 全局状态 ====================
# !!! 重要 !!!
# Reqable 每个 HTTP 会话跑在独立的 Python 子进程/解释器中，模块级 dict **不跨请求共享**。
# 这也是官方专门造 context.shared 的原因（但 context.shared 只够同一 session 的 req↔resp 传）。
# 所以 ECDH 会话表必须持久化到磁盘，下一个请求进来重新 load。
# 会话表文件用 JSON，key = sessionId，value = {sc, ss, ts, exp}：
#   sc  = base64(shared_with_client)        —— mitm ↔ 客户端方向的 AES 密钥
#   ss  = base64(shared_with_server)        —— mitm ↔ 真实服务端方向的 AES 密钥
#   ts  = 握手完成时的 time.time()          —— 建立时间戳，仅用于日志/审计
#   exp = 绝对过期时间戳（time.time() 语义）—— 由服务端握手响应的 expireSeconds 换算而来，
#         严格模式：load 时按 exp 过滤过期条目，没有 exp 字段的旧 schema 数据一律丢弃。

SESSIONS_FILE = LOG_DIR / ".sessions.json"
SESSIONS_LOCK_FILE = LOG_DIR / ".sessions.lock"

# 两层锁：
#   1) threading.Lock —— 本 Python 进程内多线程同步（Reqable 脚本一般不开多线程，但便宜）
#   2) fcntl.flock（见 _with_file_lock）—— 跨 Reqable 子进程序列化 read-modify-write，
#      防止两个子进程并发 save 互相覆盖导致 session 丢失。
#      rename 只保证"文件替换原子"，不防 lost-update，所以必须加 flock。
_sessions_file_lock = threading.Lock()


class Session:
    __slots__ = ("session_id", "shared_with_client",
                 "shared_with_server", "created_at", "expires_at")

    def __init__(self, session_id, shared_with_client, shared_with_server,
                 expires_at, created_at=None):
        self.session_id = session_id
        self.shared_with_client = shared_with_client
        self.shared_with_server = shared_with_server
        self.created_at = created_at if created_at is not None else time.time()
        # 绝对时间戳（time.time() 语义），来自握手响应 expireSeconds + 当时 now。
        self.expires_at = expires_at


def _load_sessions() -> dict:
    """从磁盘 load 整张会话表。文件缺失/损坏都返回空表，不抛。"""
    try:
        if not SESSIONS_FILE.exists():
            return {}
        raw = json.loads(SESSIONS_FILE.read_text(encoding="utf-8"))
        out = {}
        now = time.time()
        for sid, d in raw.items():
            exp = d.get("exp")
            # 缺 exp 字段的是旧 schema 数据，一律视为过期丢弃（升级 path：重新握手）
            if exp is None or now >= exp:
                continue
            out[sid] = Session(
                session_id=sid,
                shared_with_client=base64.b64decode(d["sc"]),
                shared_with_server=base64.b64decode(d["ss"]),
                expires_at=exp,
                created_at=d.get("ts", now),
            )
        return out
    except Exception as exc:
        logging.warning("[ecdh] load sessions failed: %s", exc)
        return {}


class _with_file_lock:
    """跨进程排他锁上下文。fcntl 不可用时降级为仅 threading.Lock，Windows 友好。"""

    def __init__(self, lock_path: Path):
        self.lock_path = lock_path
        self._fp = None

    def __enter__(self):
        if not _HAS_FCNTL:
            return self
        try:
            self._fp = open(self.lock_path, "w")
            fcntl.flock(self._fp.fileno(), fcntl.LOCK_EX)  # type: ignore[name-defined]
        except Exception as exc:
            logging.warning("[ecdh] flock acquire failed: %s (continue without cross-process lock)", exc)
            if self._fp is not None:
                try:
                    self._fp.close()
                except Exception:
                    pass
                self._fp = None
        return self

    def __exit__(self, exc_type, exc, tb):
        if self._fp is None:
            return False
        try:
            fcntl.flock(self._fp.fileno(), fcntl.LOCK_UN)  # type: ignore[name-defined]
        except Exception:
            pass
        try:
            self._fp.close()
        except Exception:
            pass
        return False


def _atomic_write_sessions(serializable: dict) -> None:
    """紧凑 JSON + tmp + rename；tmp 文件设为 0600，避免同机其他用户读到 shared key。"""
    tmp = SESSIONS_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(serializable), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        # Windows 上 chmod 语义不同，忽略；Unix 下 umask 异常也忽略，继续 rename。
        pass
    tmp.replace(SESSIONS_FILE)


def _save_session(sess: Session) -> bool:
    """
    把单个 session 合并进磁盘表；跨进程靠 fcntl 序列化，写入用 tmp + rename 原子落地。
    返回 True=落盘成功，False=失败（已打 error 日志）。
    调用方必须检查返回值，不能把"落盘失败"当成"握手成功"继续给客户端返回被 mitm 改写过的响应，
    否则客户端用 mitm 的 pub 建立 sharedC，而磁盘里没有对应 session，后续所有请求全线 unknown-session。
    """
    global _sessions_cache
    with _sessions_file_lock, _with_file_lock(SESSIONS_LOCK_FILE):
        try:
            # 必须在持锁期间重新 load（不能用进程内 cache），否则 lost-update 又回来了
            current = _load_sessions()
            current[sess.session_id] = sess
            serializable = {
                sid: {
                    "sc": base64.b64encode(s.shared_with_client).decode(),
                    "ss": base64.b64encode(s.shared_with_server).decode(),
                    "ts": s.created_at,
                    "exp": s.expires_at,
                }
                for sid, s in current.items()
            }
            _atomic_write_sessions(serializable)
            # 写入成功后本进程 cache 随之失效，下次 _get_session 会重新 load。
            # 虽然 Reqable 子进程模型下握手后通常进程即将退出，但保险起见失效一次。
            _sessions_cache = None
            return True
        except Exception as exc:
            logging.error("[ecdh] save session failed: %s", exc, exc_info=True)
            return False


# 进程内 session 缓存：命中时省一次磁盘读；miss 时必须重新 load。
# Reqable 可能复用脚本进程处理多个 HTTP session：某个进程先读到空/旧表后，
# 另一个进程完成握手并落盘，本进程的缓存不会自动失效。miss reload 能避免
# "实际已经握手落盘，但长期 unknown-session"。
_sessions_cache = None


def _get_session(sid: str):
    """按 sessionId 查。cache 命中走内存；miss 重新读盘吸收其他进程的新握手。"""
    global _sessions_cache
    if _sessions_cache is None:
        _sessions_cache = _load_sessions()
        _maybe_compact_sessions()

    sess = _sessions_cache.get(sid)
    if sess is not None:
        return sess

    # Cache miss 可能只是本进程的视图过旧：其他 Reqable 子进程刚完成握手并保存。
    _sessions_cache = _load_sessions()
    return _sessions_cache.get(sid)


def _maybe_compact_sessions() -> None:
    """
    懒压缩：进程首次 load 时扫一眼磁盘，若过期条目 >50% 且总数 >10 就重写一次。
    按 session 自身 exp 字段判断；老 schema（没 exp）也一律算过期清掉。
    避免"长时间无人握手 → 过期条目永不清理 → 文件缓慢膨胀"。
    有 flock 保护，并发安全；不触发条件时直接返回，几乎零开销。
    """
    def _is_alive(d, now):
        exp = d.get("exp")
        return exp is not None and now < exp

    try:
        if not SESSIONS_FILE.exists():
            return
        raw = json.loads(SESSIONS_FILE.read_text(encoding="utf-8"))
        if len(raw) < 10:
            return
        now = time.time()
        alive_count = sum(1 for d in raw.values() if _is_alive(d, now))
        if alive_count * 2 >= len(raw):
            return  # 大多数还活着，不值得重写

        with _sessions_file_lock, _with_file_lock(SESSIONS_LOCK_FILE):
            # 拿到锁后重新读一次，别的进程可能刚压缩过
            raw2 = json.loads(SESSIONS_FILE.read_text(encoding="utf-8"))
            alive = {sid: d for sid, d in raw2.items() if _is_alive(d, now)}
            if len(alive) == len(raw2):
                return
            _atomic_write_sessions(alive)
            print(f"[ecdh] compacted sessions: {len(raw2)} -> {len(alive)}")
    except Exception as exc:
        logging.warning("[ecdh] compact failed: %s", exc)


# ==================== 工具函数 ====================

def _gen_ec_keypair():
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_der = priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv, pub_der


def _serialize_priv(priv: ec.EllipticCurvePrivateKey) -> str:
    """EC 私钥序列化成 b64(DER)，塞进 context.shared 用。"""
    der = priv.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return base64.b64encode(der).decode()


def _load_priv(b64_der: str) -> ec.EllipticCurvePrivateKey:
    return serialization.load_der_private_key(base64.b64decode(b64_der), password=None)


def _derive_shared(priv: ec.EllipticCurvePrivateKey, other_pub_der: bytes) -> bytes:
    other_pub = serialization.load_der_public_key(other_pub_der)
    shared = priv.exchange(ec.ECDH(), other_pub)
    if len(shared) >= 32:
        return shared[:32]
    # NOTE: P-256 共享秘密恒为 32 字节，这段死分支仅用于防御。
    #       右侧补 0 是故意复刻 Android/iOS/Java 端 Arrays.copyOf(sharedSecret, 32) 的行为。
    #       不要改成左侧补 0，否则 key 会和三端对不上。
    return shared.ljust(32, b"\x00")


def _aes_gcm(key: bytes) -> AESGCM:
    return AESGCM(key)


def _split_iv_ct(data_str: str) -> tuple:
    iv_b64 = data_str[:IV_B64_LEN]
    ct_b64 = data_str[IV_B64_LEN:]
    iv = base64.b64decode(iv_b64)
    if len(iv) != IV_LEN:
        raise ValueError(f"iv length {len(iv)} != {IV_LEN}")
    ct = base64.b64decode(ct_b64)
    return iv, ct


def _pack_iv_ct(iv: bytes, ct: bytes) -> str:
    return base64.b64encode(iv).decode() + base64.b64encode(ct).decode()


def _compute_sign(headers, shared: bytes) -> str:
    """
    按 SIGN_HEADER_ORDER 拼接后 md5 → AES-GCM(自带独立 IV)，返回 base64(iv||ct+tag)。
    headers[h] 缺失时 Reqable 返回 None，`or ""` 兜底成空串与三端行为对齐。
    """
    parts = [headers[h] or "" for h in SIGN_HEADER_ORDER]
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
    子串匹配 + 边界检查：匹配位置的前后必须是路径分隔符（或字符串边界 / query 起始），
    避免 "/v1" 误伤 "/apiVersion"、"/report" 误伤 "/reportService" 这类场景。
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


def _read_body_text(body) -> str:
    """统一从 Reqable HttpBody 里拿字符串，兼容 text/binary 两种。"""
    if body.isNone:
        return ""
    if body.isText:
        return body.payload or ""
    if body.isBinary:
        return (body.payload or b"").decode("utf-8", errors="replace")
    raise ValueError(f"unsupported body type: {body.type}")


def _write_body_json(body, obj) -> None:
    """紧凑 JSON 写回 body，分隔符和 mitmproxy 版本保持一致。"""
    body.text(json.dumps(obj, separators=(",", ":")))


def _can_request_omit_encrypted_data(request, body_text: str) -> bool:
    """
    有些明文/空请求也会带 X-Session-Id，例如 GET 配置接口。
    这类请求没有 body.data 是正常协议形态，不应标红刷 WARN。
    """
    method = (request.method or "").upper()
    if method in ("GET", "HEAD", "OPTIONS"):
        return True
    return body_text.strip() in ("", "{}", "null")


def _log_plaintext(context, tag: str, method: str, path: str, plaintext: bytes) -> None:
    """明文双写：Reqable 脚本控制台 print + 落盘到 LOG_DIR。"""
    path_only = path.split("?")[0]
    try:
        pretty = json.dumps(json.loads(plaintext),
                            ensure_ascii=False, indent=2)
    except Exception:
        pretty = plaintext.decode("utf-8", errors="replace")

    print(f"[ecdh] {tag} {method} {path_only}\n{pretty}")

    # 秒级同路径容易撞名，加一位毫秒尾避免互相覆盖。
    ts = time.strftime("%Y%m%d-%H%M%S") + f"-{int(time.time() * 1000) % 1000:03d}"
    safe_path = path_only.strip("/").replace("/", "_") or "root"
    fname = f"{ts}_{context.uid[:8]}_{tag}_{safe_path}.json"
    try:
        (LOG_DIR / fname).write_text(pretty, encoding="utf-8")
    except Exception as exc:
        logging.warning("[ecdh] write log failed: %s", exc)


# ==================== Reqable Hooks ====================

# 握手嗅探器：一次性排障用（定位 "握手到底经没经过 Reqable / 路径写错了吗"）。
# 不是常驻主流程的功能，默认关。需要时用 ECDH_SNIFF=1 打开：
#   ECDH_SNIFF=1 启动 Reqable 脚本环境，或直接在这里把 getenv 默认值改成 "1"。
# 开启后会对**所有**请求打日志，不受 HOST_ALLOWLIST 限制，长开会刷爆控制台。
DEBUG_SNIFF_HANDSHAKE = os.environ.get("ECDH_SNIFF", "0") == "1"


def onRequest(context, request):
    path = request.path

    # --- 握手嗅探器：不过滤域名，全量看 ---
    if DEBUG_SNIFF_HANDSHAKE:
        lower_path = path.lower()
        if any(kw in lower_path for kw in ("handshake", "exchange", "pubkey", "keyexchange", "anon/")):
            print(
                f"[ecdh][SNIFF] HANDSHAKE-LIKE {request.method} "
                f"{context.scheme}://{context.host}{path}"
            )
        # 顺手把带 clientPubKey 的请求也揪出来（哪怕 path 名字起得奇怪）
        try:
            if request.body.isText and "clientPubKey" in (request.body.payload or ""):
                print(
                    f"[ecdh][SNIFF] BODY-HAS-clientPubKey {request.method} "
                    f"{context.scheme}://{context.host}{path}"
                )
        except Exception:
            pass

    if not _host_allowed(context.host):
        return request

    # 精确路径比较（去掉 query string），避免 "/foo/handshake" 之类的子串误伤。
    req_path = path.split("?", 1)[0]

    if req_path == HANDSHAKE_PATH:
        return _handle_handshake_request(context, request)

    if _is_bypass_path(path):
        # 基础配置中心类接口：原样放过，不解析 body、不碰 header
        return request

    sid = request.headers["X-Session-Id"]
    if not sid:
        return request

    sess = _get_session(sid)

    if sess is None:
        # 客户端带了 X-Session-Id 但我们没握过手 → 没法解。Reqable 没有短路返回 API，
        # 只能放行 + 红色高亮 + 告警，让上游服务器自然拒掉（密钥对不上必挂 MAC）。
        print(f"[ecdh] WARN unknown session id {sid} on {context.host}{path}, forwarding as-is (will fail upstream)")
        try:
            context.highlight = Highlight.red
        except Exception:
            pass
        return request

    return _rewrite_encrypted_request(context, request, sess)


def onResponse(context, response):
    request = response.request
    if not _host_allowed(context.host):
        return response

    path = request.path
    req_path = path.split("?", 1)[0]

    if req_path == HANDSHAKE_PATH:
        return _handle_handshake_response(context, response)

    if _is_bypass_path(path):
        return response

    sid = request.headers["X-Session-Id"]
    if not sid:
        return response

    sess = _get_session(sid)

    if sess is None:
        # 上游密文用 sharedS 加密，客户端 sharedC 根本解不开。
        # 原样透传会让客户端看到"200 + 解密失败"的奇葩现象，QA 难定位。
        # Reqable 没法改 status code，但能标红 + 加自定义头 + WARN 日志。
        print(f"[ecdh] WARN RESP unknown session {sid} on {path}, ciphertext unchanged (client will fail to decrypt)")
        try:
            context.highlight = Highlight.red
        except Exception:
            pass
        try:
            response.headers["X-MITM-Error"] = "unknown-session"
        except Exception:
            pass
        return response

    return _rewrite_encrypted_response(context, response, sess)


# ==================== handshake ====================

def _handle_handshake_request(context, request):
    """
    客户端发来 {clientPubKey: <客户端 pub DER b64>}。
    我们生成一对 "mitm-服务端朝向" 的 EC 密钥，把 clientPubKey 换成 mitm 的公钥发给上游，
    同时把 mitm 的私钥 + 客户端原始 pub 暂存到 context.shared，等 onResponse 用。
    """
    try:
        body_text = _read_body_text(request.body)
        body = json.loads(body_text or "{}")
        client_pub_der = base64.b64decode(body["clientPubKey"])

        priv_s, pub_s_der = _gen_ec_keypair()

        context.shared = {
            "mitm_priv_server_side_b64": _serialize_priv(priv_s),
            "client_pub_der_b64": base64.b64encode(client_pub_der).decode(),
        }

        body["clientPubKey"] = base64.b64encode(pub_s_der).decode()
        _write_body_json(request.body, body)

        print(f"[ecdh] handshake REQ rewritten, uid={context.uid[:8]}")
        try:
            context.highlight = Highlight.teal
        except Exception:
            pass
    except Exception as exc:
        logging.error("[ecdh] handshake REQ failed: %s", exc, exc_info=True)
        try:
            context.highlight = Highlight.red
        except Exception:
            pass
        # 投毒：把 clientPubKey 改成明显非法值，让上游返回 400 / 业务错误。
        # 比"静默放过原始 pubKey → client 和 server 绕过 mitm 直接握手成功 → mitm 看不到
        # 任何后续加密流量" 要好定位得多。客户端看到握手失败会重试，下次就正常了。
        try:
            body_text = _read_body_text(request.body)
            body = json.loads(body_text or "{}")
            body["clientPubKey"] = "MITM_REWRITE_FAILED"
            _write_body_json(request.body, body)
        except Exception as exc2:
            logging.warning("[ecdh] handshake REQ poison failed: %s", exc2)
    return request


def _poison_handshake_response(context, response, body, result, error_tag, poison_value):
    """
    握手响应失败时统一投毒 serverPubKey + 标红 + 加 X-MITM-Error 头。
    目的：让客户端的握手响应解析失败立即重试，避免"真 serverPubKey 被放过去 →
    客户端绕过 mitm 和真服务端握手成功 → mitm 看不到任何后续流量"的 silent bypass。
    与 _handle_handshake_request 失败路径的处理保持对称。
    """
    try:
        context.highlight = Highlight.red
    except Exception:
        pass
    try:
        response.headers["X-MITM-Error"] = error_tag
    except Exception:
        pass
    try:
        result["serverPubKey"] = poison_value
        body["result"] = result
        _write_body_json(response.body, body)
    except Exception as exc:
        logging.warning("[ecdh] handshake RESP poison (%s) failed: %s", error_tag, exc)


def _handle_handshake_response(context, response):
    """
    上游返回 {result: {serverPubKey, sessionId, expireSeconds}}。处理流程：
      1. 用 _handle_handshake_request 里存好的 mitm 私钥 + 服务端 pub 推导 shared_with_server
      2. 新生成一对 "mitm-客户端朝向" 的 EC 密钥，和客户端原始 pub 推导 shared_with_client
      3. 严格校验 expireSeconds（必须正整数），非法时走 _poison_handshake_response：
         serverPubKey = "MITM_INVALID_EXPIRE"，客户端握手失败后重试。
      4. **先** _save_session 持久化到磁盘，成功后才改写响应 body 的 serverPubKey
         —— 顺序颠倒会踩"落盘失败 + 握手看起来成功 + 客户端用 mitm pub 跑但磁盘没 session"这个陷阱。
         落盘失败同样走投毒路径：serverPubKey = "MITM_PERSIST_FAILED"。
      * 更底层异常（body parse 挂、shared 推导挂等）落到 except 分支：如果 body/result
        已经解析出来也顺手投毒 "MITM_HANDSHAKE_ERROR"；更早期异常只能 log 后放过。
    """
    if not context.shared:
        return response

    # body / result 提到 try 外层，好让 except 分支也能访问做兜底投毒
    body = None
    result = None
    try:
        state = context.shared or {}
        mitm_priv_s = _load_priv(state["mitm_priv_server_side_b64"])
        client_pub_der = base64.b64decode(state["client_pub_der_b64"])

        body_text = _read_body_text(response.body)
        body = json.loads(body_text or "{}")
        result = body.get("result") or {}
        server_pub_der = base64.b64decode(result["serverPubKey"])
        session_id = result["sessionId"]

        # 严格模式：服务端必须返回正整数 expireSeconds。
        # 协议漂移时宁可握手失败，也不要用"猜的 TTL"跑下去 ——
        # 否则会出现"前 N 分钟正常、之后偶发 MAC fail"这种最难查的间歇性 bug。
        try:
            expire_sec = int(result.get("expireSeconds"))
        except (TypeError, ValueError):
            expire_sec = 0
        if expire_sec <= 0:
            logging.error(
                "[ecdh] handshake RESP invalid expireSeconds=%r on %s -> poison serverPubKey",
                result.get("expireSeconds"), context.host,
            )
            _poison_handshake_response(
                context, response, body, result,
                error_tag="invalid-expire",
                poison_value="MITM_INVALID_EXPIRE",
            )
            return response

        shared_server = _derive_shared(mitm_priv_s, server_pub_der)

        priv_c, pub_c_der = _gen_ec_keypair()
        shared_client = _derive_shared(priv_c, client_pub_der)

        sess = Session(
            session_id=session_id,
            shared_with_client=shared_client,
            shared_with_server=shared_server,
            expires_at=time.time() + expire_sec,
        )

        # 关键：先 save，save 成功才改 body。
        # 如果颠倒顺序，save 失败时 body 已经被改写，客户端拿到"mitm 改写后的握手成功响应"
        # 用 mitm 的 pub 建立 sharedC，但磁盘里根本没有这条 session，下一个加密请求开始
        # 全线 unknown-session。真实根因（磁盘权限/满/JSON 损坏）被隐藏在"看起来正常的握手"背后。
        if not _save_session(sess):
            logging.error(
                "[ecdh] session=%s persist FAILED on %s -> poison serverPubKey",
                session_id, context.host,
            )
            _poison_handshake_response(
                context, response, body, result,
                error_tag="persist-failed",
                poison_value="MITM_PERSIST_FAILED",
            )
            return response

        # save 成功再改 body —— 客户端拿到 mitm 的 pub_c，后续加密请求用 sharedC，mitm 能解开。
        result["serverPubKey"] = base64.b64encode(pub_c_der).decode()
        body["result"] = result
        _write_body_json(response.body, body)

        print(
            f"[ecdh] session={session_id} established on {context.host} | "
            f"ttl={expire_sec}s | "
            f"sc={shared_client.hex()[:16]} | ss={shared_server.hex()[:16]} | "
            f"persisted -> {SESSIONS_FILE}"
        )
        try:
            context.highlight = Highlight.green
        except Exception:
            pass
    except Exception as exc:
        logging.error("[ecdh] handshake RESP failed: %s", exc, exc_info=True)
        # 尽力兜底：如果 body/result 已经被解析出来，顺手也投毒，
        # 避免底层异常路径下客户端拿到真 serverPubKey → 绕过 mitm 直接握手成功。
        # body/result 还没拿到（极早期异常）就只能标红 + log 了事。
        if body is not None and result is not None:
            _poison_handshake_response(
                context, response, body, result,
                error_tag="handshake-error",
                poison_value="MITM_HANDSHAKE_ERROR",
            )
        else:
            try:
                context.highlight = Highlight.red
            except Exception:
                pass
    return response


# ==================== encrypted req/resp ====================

def _rewrite_encrypted_request(context, request, sess):
    """
    请求方向：客户端用 shared_with_client 加密 → 我们解出明文 → 用 shared_with_server 重加密 → 上游。
    sign 头（X-Session-Sign）也必须用 shared_with_server + 新 IV 重新算一遍。
    """
    try:
        body_text = _read_body_text(request.body)
        body = json.loads(body_text or "{}")
        data = body.get("data")
        if not data:
            if _can_request_omit_encrypted_data(request, body_text):
                return request
            # 非空 JSON 请求带了 X-Session-Id 但没有 data 字段：客户端发错或协议漂移，
            # 打 WARN + 标红便于 QA 定位。
            print(f"[ecdh] WARN REQ missing body.data on {request.path}, passthrough")
            try:
                context.highlight = Highlight.red
            except Exception:
                pass
            return request

        iv_in, ct_in = _split_iv_ct(data)
        plaintext = _aes_gcm(sess.shared_with_client).decrypt(iv_in, ct_in, None)

        _log_plaintext(context, "REQ", request.method, request.path, plaintext)

        new_iv = os.urandom(IV_LEN)
        new_ct = _aes_gcm(sess.shared_with_server).encrypt(new_iv, plaintext, None)
        body["data"] = _pack_iv_ct(new_iv, new_ct)

        # 必须用「mitm-服务端 共享密钥」重算 sign 覆盖原头；
        # 原头是用「客户端-mitm 密钥」签的，上游校验必挂。
        if request.headers["X-Session-Sign"] is not None:
            request.headers["X-Session-Sign"] = _compute_sign(
                request.headers, sess.shared_with_server,
            )

        _write_body_json(request.body, body)

        try:
            context.highlight = Highlight.blue
        except Exception:
            pass
    except Exception as exc:
        logging.error("[ecdh] encrypted REQ failed (%s): %s",
                      request.path, exc, exc_info=True)
        try:
            context.highlight = Highlight.red
        except Exception:
            pass
        # 注：Reqable 里 onRequest 无法短路返回 599，失败只能放行 + 标红。
        #     上游大概率会因为 MAC fail 返回 5xx，请对照 LOG_DIR 排查。
    return request


def _rewrite_encrypted_response(context, response, sess):
    """
    响应方向：上游用 shared_with_server 加密 → 我们解出明文 → 用 shared_with_client 重加密 → 客户端。
    """
    try:
        body_text = _read_body_text(response.body)
        body = json.loads(body_text or "{}")
        data = body.get("data")
        if not data:
            # 通常是 4xx/5xx 错误页或 bypass 漏网 —— 给 QA 留点痕迹再透传
            print(f"[ecdh] WARN RESP missing body.data on {response.request.path}, passthrough")
            try:
                context.highlight = Highlight.red
            except Exception:
                pass
            try:
                response.headers["X-MITM-Error"] = "missing-data"
            except Exception:
                pass
            return response

        iv_in, ct_in = _split_iv_ct(data)
        plaintext = _aes_gcm(sess.shared_with_server).decrypt(iv_in, ct_in, None)

        _log_plaintext(context, "RESP", response.request.method,
                       response.request.path, plaintext)

        new_iv = os.urandom(IV_LEN)
        new_ct = _aes_gcm(sess.shared_with_client).encrypt(new_iv, plaintext, None)
        body["data"] = _pack_iv_ct(new_iv, new_ct)

        _write_body_json(response.body, body)

        try:
            context.highlight = Highlight.blue
        except Exception:
            pass
    except Exception as exc:
        logging.error("[ecdh] encrypted RESP failed (%s): %s",
                      response.request.path, exc, exc_info=True)
        try:
            context.highlight = Highlight.red
        except Exception:
            pass
        # 上游密文原样回给客户端 = 客户端 sharedC 解不开。Reqable 没有改状态码短路的好办法，
        # 这里维持原样，客户端会因为解密失败自行报错，请对照 LOG_DIR + Reqable 控制台排查。
    return response

# ==================== 1.0 compatibility facade ====================

class _SelfModuleFacade:
    """Expose embedded 1.0 globals through the old _v1 access pattern."""

    def __getattr__(self, name):
        try:
            return globals()[name]
        except KeyError as exc:
            raise AttributeError(name) from exc

    def __setattr__(self, name, value):
        globals()[name] = value

    def __delattr__(self, name):
        try:
            del globals()[name]
        except KeyError as exc:
            raise AttributeError(name) from exc


_v1 = _SelfModuleFacade()


# ==================== Cava 2.0 configuration ====================

HOST_ALLOWLIST = ("open.test.cavachat.com",)
HANDSHAKE_PATH = "/v2/ai/file/status/refresh"
PATH_AES_KEY = b"cava0430cava0430"
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

SESSION_HEADER_ALIASES = ("cava-session", "X-Session-Id", "x-session-id")
SIGN_HEADER_ALIASES = ("cava-sign", "X-Session-Sign", "x-session-sign")

# 当前 App 的签名输入：md5(version + digitalId + deviceId + token)，随后再用会话密钥加密。
SIGN_INPUT_ALIASES = (
    ("cava-versionname", "versionname", "VersionName"),
    ("cava-digital-id", "digital-union-device-id"),
    ("cava-deviceid", "deviceid"),
    ("cava-token", "token"),
)

DEFAULT_CAVA_HEADERS = {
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
}

_v1.HOST_ALLOWLIST = HOST_ALLOWLIST
_v1.HANDSHAKE_PATH = HANDSHAKE_PATH


def _host_allowed(host):
    """Exact or domain-suffix match with dot boundary.

    Normalises case and strips trailing dots so that
    ``Open.Test.CavaChat.Com.`` still matches the allowlist.
    """
    if not HOST_ALLOWLIST:
        return True
    host = (host or "").rstrip(".").lower()
    for allowed in HOST_ALLOWLIST:
        allowed = allowed.rstrip(".").lower()
        if host == allowed or host.endswith("." + allowed):
            return True
    return False


# ==================== Header helpers ====================

def _header_value(headers, names):
    for name in names:
        try:
            value = headers[name]
        except Exception:
            value = None
        if value is not None and value != "":
            return str(value)
    return ""


def _existing_header_name(headers, names, default_name):
    for name in names:
        try:
            value = headers[name]
        except Exception:
            value = None
        if value is not None:
            return name
    return default_name


def _set_if_missing(headers, name, value):
    try:
        current = headers[name]
    except Exception:
        current = None
    if current is None or current == "":
        try:
            headers[name] = value
        except Exception:
            pass


def _ensure_default_headers(headers):
    for name, value in DEFAULT_CAVA_HEADERS.items():
        _set_if_missing(headers, name, value)


def _drop_content_length(headers):
    for name in ("content-length", "Content-Length"):
        try:
            del headers[name]
        except Exception:
            pass


def _get_session_id(headers):
    return _header_value(headers, SESSION_HEADER_ALIASES)


def _get_sign_header_name(headers):
    return _existing_header_name(headers, SIGN_HEADER_ALIASES, "cava-sign")


def _compute_cava_sign_plaintext(headers):
    parts = [_header_value(headers, aliases) for aliases in SIGN_INPUT_ALIASES]
    return hashlib.md5("".join(parts).encode("utf-8")).hexdigest()


def _compute_cava_sign(headers, shared):
    md5_hex = _compute_cava_sign_plaintext(headers)
    sign_iv = os.urandom(_v1.IV_LEN)
    ct = _v1._aes_gcm(shared).encrypt(sign_iv, md5_hex.encode("utf-8"), None)
    return _v1._pack_iv_ct(sign_iv, ct)


def _resign_request(headers, shared):
    sign_header = _get_sign_header_name(headers)
    headers[sign_header] = _compute_cava_sign(headers, shared)


# ==================== Body helpers ====================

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


def _can_request_omit_encrypted_data_v2(request, body_text):
    method = (request.method or "").upper()
    if method in ("GET", "HEAD", "OPTIONS"):
        return True
    return (body_text or "").strip() == ""


def _pack_plaintext_for_server(body, plaintext, sess):
    new_iv = os.urandom(_v1.IV_LEN)
    new_ct = _v1._aes_gcm(sess.shared_with_server).encrypt(new_iv, plaintext, None)
    body["data"] = _v1._pack_iv_ct(new_iv, new_ct)
    return body


def _pack_plaintext_for_client(body, plaintext, sess):
    new_iv = os.urandom(_v1.IV_LEN)
    new_ct = _v1._aes_gcm(sess.shared_with_client).encrypt(new_iv, plaintext, None)
    body["data"] = _v1._pack_iv_ct(new_iv, new_ct)
    return body


# ==================== Path obfuscation helpers ====================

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
    """把明文路径混淆成 Cava open 网关路径，不带开头 slash。"""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    plain = path.strip("/").encode("utf-8")
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    ct = encryptor.update(_pkcs7_pad(plain)) + encryptor.finalize()
    return _base58_encode(ct)


def deobfuscate_path(obfuscated, key=PATH_AES_KEY):
    """把 Cava open 网关混淆路径还原成明文路径。"""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    ct = _base58_decode(obfuscated.strip("/"))
    decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    padded = decryptor.update(ct) + decryptor.finalize()
    return _pkcs7_unpad(padded).decode("utf-8")


def _deobfuscated_path_for_display(path):
    """
    仅用于抓包日志展示：客户端和服务端仍然收发混淆 path。
    Cava open 网关的混淆 path 是单段 base58；普通明文路径/握手路径还原失败时原样返回。
    """
    path_only, sep, query = path.partition("?")
    candidate = path_only.strip("/")
    if not candidate or "/" in candidate:
        return path
    try:
        plain = deobfuscate_path(candidate)
    except Exception:
        return path
    if not plain:
        return path
    display = "/" + plain.strip("/")
    if sep:
        display += sep + query
    return display


def _log_plaintext(context, tag, method, path, plaintext):
    display_path = _deobfuscated_path_for_display(path)
    display_path_only = display_path.split("?")[0]
    original_path_only = path.split("?")[0]
    try:
        pretty = json.dumps(json.loads(plaintext), ensure_ascii=False, indent=2)
    except Exception:
        pretty = plaintext.decode("utf-8", errors="replace")

    if display_path != path:
        print(f"[ecdh2] {tag} {method} {display_path} (obf: {original_path_only})\n{pretty}")
    else:
        print(f"[ecdh2] {tag} {method} {display_path_only}\n{pretty}")

    ts = _v1.time.strftime("%Y%m%d-%H%M%S") + f"-{int(_v1.time.time() * 1000) % 1000:03d}"
    safe_path = display_path_only.strip("/").replace("/", "_") or "root"
    uid = getattr(context, "uid", "nouid")[:8]
    fname = f"{ts}_{uid}_{tag}_{safe_path}.json"
    try:
        (_v1.LOG_DIR / fname).write_text(pretty, encoding="utf-8")
    except Exception as exc:
        logging.warning("[ecdh2] write log failed: %s", exc)


# ==================== Reqable hooks ====================

def onRequest(context, request):
    path = request.path

    if not _host_allowed(context.host):
        return request

    if _is_handshake_request(request):
        return _v1._handle_handshake_request(context, request)

    if _is_handshake_path(path):
        return request

    if _v1._is_bypass_path(path):
        return request

    sid = _get_session_id(request.headers)
    if not sid:
        return request

    sess = _v1._get_session(sid)
    if sess is None:
        print(
            f"[ecdh2] WARN unknown session id {sid} on "
            f"{context.host}{_deobfuscated_path_for_display(path)}, forwarding as-is"
        )
        try:
            context.highlight = Highlight.red
        except Exception:
            pass
        return request

    return _rewrite_encrypted_request(context, request, sess)


def onResponse(context, response):
    request = response.request

    if not _host_allowed(context.host):
        return response

    if _is_handshake_response(context, request):
        return _v1._handle_handshake_response(context, response)

    if _is_handshake_path(request.path):
        return response

    if _v1._is_bypass_path(request.path):
        return response

    sid = _get_session_id(request.headers)
    if not sid:
        return response

    sess = _v1._get_session(sid)
    if sess is None:
        print(
            f"[ecdh2] WARN RESP unknown session {sid} on "
            f"{_deobfuscated_path_for_display(request.path)}, ciphertext unchanged"
        )
        try:
            context.highlight = Highlight.red
        except Exception:
            pass
        try:
            response.headers["X-MITM-Error"] = "unknown-session"
        except Exception:
            pass
        return response

    return _rewrite_encrypted_response(context, response, sess)


def _is_handshake_request(request):
    if not _is_handshake_path(request.path):
        return False
    try:
        body_text = _v1._read_body_text(request.body)
        body = json.loads(body_text or "{}")
        return isinstance(body, dict) and "clientPubKey" in body
    except Exception:
        return False


def _is_handshake_response(context, request):
    if not _is_handshake_path(request.path):
        return False
    state = context.shared or {}
    return "mitm_priv_server_side_b64" in state and "client_pub_der_b64" in state


def _is_handshake_path(path):
    return path.split("?", 1)[0] == HANDSHAKE_PATH


def _wipe_body_payload(body, sentinel_json='{"data":"MITM_ENCRYPT_PENDING"}'):
    """Unconditionally replace the body payload at the Python object level.

    Sets ``.payload`` directly so that even if the Reqable ``body.text()``
    API is broken, the original plaintext is no longer reachable.
    """
    body.payload = sentinel_json
    body.isNone = False
    body.isText = True


def _rewrite_encrypted_request(context, request, sess):
    try:
        body_text = _v1._read_body_text(request.body)
        body = _parse_json_or_none(body_text)

        if _is_encrypted_envelope(body):
            _ensure_default_headers(request.headers)
            iv_in, ct_in = _v1._split_iv_ct(body["data"])
            plaintext = _v1._aes_gcm(sess.shared_with_client).decrypt(iv_in, ct_in, None)
            _log_plaintext(context, "REQ", request.method, request.path, plaintext)
            outbound_body = body
        else:
            if _can_request_omit_encrypted_data_v2(request, body_text):
                return request
            _ensure_default_headers(request.headers)
            plaintext = _plaintext_bytes_from_edited_body(body_text)
            outbound_body = {}
            _wipe_body_payload(request.body)
            print(
                f"[ecdh2] REQ plaintext edit detected "
                f"{request.method} {_deobfuscated_path_for_display(request.path)}"
            )

        outbound_body = _pack_plaintext_for_server(outbound_body, plaintext, sess)
        _resign_request(request.headers, sess.shared_with_server)
        _v1._write_body_json(request.body, outbound_body)
        _drop_content_length(request.headers)

        try:
            context.highlight = Highlight.blue
        except Exception:
            pass
    except Exception as exc:
        logging.error("[ecdh2] encrypted REQ failed (%s): %s", request.path, exc, exc_info=True)
        try:
            context.highlight = Highlight.red
        except Exception:
            pass
    return request


def _rewrite_encrypted_response(context, response, sess):
    try:
        body_text = _v1._read_body_text(response.body)
        body = _parse_json_or_none(body_text)

        if _is_encrypted_envelope(body):
            iv_in, ct_in = _v1._split_iv_ct(body["data"])
            plaintext = _v1._aes_gcm(sess.shared_with_server).decrypt(iv_in, ct_in, None)
            _log_plaintext(context, "RESP", response.request.method, response.request.path, plaintext)
            outbound_body = body
        elif os.environ.get("ECDH2_ENCRYPT_PLAINTEXT_RESPONSE", "0") == "1" and body_text.strip():
            plaintext = _plaintext_bytes_from_edited_body(body_text)
            outbound_body = {}
            print(
                f"[ecdh2] RESP plaintext edit detected "
                f"{response.request.method} {_deobfuscated_path_for_display(response.request.path)}"
            )
        else:
            print(
                f"[ecdh2] WARN RESP missing body.data on "
                f"{_deobfuscated_path_for_display(response.request.path)}, passthrough"
            )
            try:
                context.highlight = Highlight.red
            except Exception:
                pass
            try:
                response.headers["X-MITM-Error"] = "missing-data"
            except Exception:
                pass
            return response

        outbound_body = _pack_plaintext_for_client(outbound_body, plaintext, sess)
        _v1._write_body_json(response.body, outbound_body)

        try:
            context.highlight = Highlight.blue
        except Exception:
            pass
    except Exception as exc:
        logging.error("[ecdh2] encrypted RESP failed (%s): %s", response.request.path, exc, exc_info=True)
        try:
            context.highlight = Highlight.red
        except Exception:
            pass
    return response
