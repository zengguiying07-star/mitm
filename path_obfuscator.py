#!/usr/bin/env python3
"""
Cava 网关路径混淆 / 解混淆工具。

混淆规则:
    obfuscated_segment = base58( AES-128/ECB/PKCS7( key="cava0430cava0430", path ) )

例:
    https://xxxx/kiti-app2/api/anon/config/get-lastest-version
        -> https://xxxx/4hn461Y5ZaXMSmtAdE5vdxs4kvM4hYFSWTZp2x886piEsHsVWtHLhyfVFAueY99C4T

用法:
    # 解混淆 (默认 mode)
    python3 path_obfuscator.py 4hn461Y5ZaXMSmtAdE5vdxs4kvM4hYFSWTZp2x886piEsHsVWtHLhyfVFAueY99C4T
    python3 path_obfuscator.py "https://xxxx/4hn461Y5ZaXMSmtAdE5vdxs4kvM4hYFSWTZp2x886piEsHsVWtHLhyfVFAueY99C4T?foo=1"

    # 加混淆
    python3 path_obfuscator.py -e "kiti-app2/api/anon/config/get-lastest-version"
    python3 path_obfuscator.py -e "https://xxxx/kiti-app2/api/anon/config/get-lastest-version"

    # 批量 (从 stdin 逐行读取, 自动判断方向)
    cat urls.txt | python3 path_obfuscator.py --auto -

    # 自定义 key
    python3 path_obfuscator.py -k "anotherkey1234567" 4hn461...

依赖: cryptography  (pip install cryptography)
"""

from __future__ import annotations

import argparse
import sys
from typing import Iterable
from urllib.parse import urlsplit, urlunsplit

DEFAULT_KEY = b"cava0430cava0430"
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_SET = set(BASE58_ALPHABET)


# ---------- Base58 ----------

def b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n > 0:
        n, r = divmod(n, 58)
        out = BASE58_ALPHABET[r] + out
    leading_zero = len(data) - len(data.lstrip(b"\x00"))
    return "1" * leading_zero + (out or "1")


def b58decode(text: str) -> bytes:
    n = 0
    for ch in text:
        if ch not in BASE58_SET:
            raise ValueError(f"非 base58 字符: {ch!r}")
        n = n * 58 + BASE58_ALPHABET.index(ch)
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    leading_one = len(text) - len(text.lstrip("1"))
    return b"\x00" * leading_one + body


# ---------- AES-128/ECB/PKCS7 ----------

def _pkcs7_pad(data: bytes, block: int = 16) -> bytes:
    pad = block - (len(data) % block)
    return data + bytes([pad]) * pad


def _pkcs7_unpad(data: bytes, block: int = 16) -> bytes:
    if not data or len(data) % block != 0:
        raise ValueError("密文长度不是块大小的整数倍, 无法去填充")
    pad = data[-1]
    if pad < 1 or pad > block or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("PKCS7 填充无效, key 错了或不是这个加密")
    return data[:-pad]


def _aes_ecb(key: bytes):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    if len(key) not in (16, 24, 32):
        raise ValueError(f"AES key 长度必须是 16/24/32 字节, 当前 {len(key)}")
    return Cipher(algorithms.AES(key), modes.ECB())


# ---------- 路径混淆 ----------

def obfuscate_path(path: str, key: bytes = DEFAULT_KEY) -> str:
    plain = path.strip("/").encode("utf-8")
    if not plain:
        raise ValueError("空路径")
    enc = _aes_ecb(key).encryptor()
    ct = enc.update(_pkcs7_pad(plain)) + enc.finalize()
    return b58encode(ct)


def deobfuscate_path(obfuscated: str, key: bytes = DEFAULT_KEY) -> str:
    seg = obfuscated.strip("/")
    if not seg:
        raise ValueError("空路径")
    if "/" in seg:
        raise ValueError("Cava 网关混淆 path 是单段, 不应该包含 /")
    ct = b58decode(seg)
    if len(ct) % 16 != 0:
        raise ValueError(f"密文长度 {len(ct)} 不是 16 整数倍, 不像合法 ECB 密文")
    dec = _aes_ecb(key).decryptor()
    padded = dec.update(ct) + dec.finalize()
    return _pkcs7_unpad(padded).decode("utf-8")


# ---------- URL 处理 ----------

def _looks_like_url(s: str) -> bool:
    return s.startswith(("http://", "https://"))


def transform_url(url: str, encrypt: bool, key: bytes = DEFAULT_KEY) -> str:
    """对完整 URL 的 path 段做混淆/解混淆, scheme/host/query/fragment 保留。"""
    parts = urlsplit(url)
    path = parts.path
    if path in ("", "/"):
        return url
    leading_slash = path.startswith("/")
    body = path.lstrip("/")
    if encrypt:
        new_body = obfuscate_path(body, key)
    else:
        new_body = deobfuscate_path(body, key)
    new_path = ("/" if leading_slash else "") + new_body
    return urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, parts.fragment))


def transform_one(value: str, *, encrypt: bool, key: bytes) -> str:
    value = value.strip()
    if not value:
        return value
    if _looks_like_url(value):
        return transform_url(value, encrypt=encrypt, key=key)
    if encrypt:
        return obfuscate_path(value, key)
    return deobfuscate_path(value, key)


def transform_auto(value: str, *, key: bytes) -> str:
    """自动判断方向: 单段且全是 base58 字符 -> 解密; 否则 -> 加密。"""
    raw = value.strip()
    if not raw:
        return raw
    target = raw
    if _looks_like_url(raw):
        target = urlsplit(raw).path.strip("/")
    if target and "/" not in target and all(c in BASE58_SET for c in target):
        try:
            return transform_one(raw, encrypt=False, key=key)
        except Exception:
            pass
    return transform_one(raw, encrypt=True, key=key)


# ---------- CLI ----------

def _iter_inputs(values: Iterable[str]) -> Iterable[str]:
    for v in values:
        if v == "-":
            for line in sys.stdin:
                yield line.rstrip("\n")
        else:
            yield v


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Cava 网关路径 base58(AES-ECB-PKCS7) 混淆 / 解混淆工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    direction = parser.add_mutually_exclusive_group()
    direction.add_argument("-d", "--decrypt", action="store_true", help="解混淆 (默认)")
    direction.add_argument("-e", "--encrypt", action="store_true", help="加混淆")
    direction.add_argument("--auto", action="store_true",
                           help="自动判断方向: 单段 base58 视为密文, 其它视为明文")
    parser.add_argument("-k", "--key", default=DEFAULT_KEY.decode("utf-8"),
                        help=f"AES key, 默认 {DEFAULT_KEY.decode()!r}")
    parser.add_argument("inputs", nargs="*",
                        help="要处理的字符串, 可以是单段 path、明文 path 或完整 URL; '-' 表示从 stdin 逐行读")
    args = parser.parse_args()

    key = args.key.encode("utf-8")
    if not args.inputs:
        args.inputs = ["-"]

    has_error = False
    for raw in _iter_inputs(args.inputs):
        if not raw.strip():
            print(raw)
            continue
        try:
            if args.auto:
                out = transform_auto(raw, key=key)
            else:
                out = transform_one(raw, encrypt=args.encrypt, key=key)
        except Exception as exc:
            has_error = True
            print(f"[ERR] {raw}\n      -> {exc}", file=sys.stderr)
            continue
        print(out)
    return 1 if has_error else 0


if __name__ == "__main__":
    sys.exit(main())
