# MITM ECDH + AES-GCM 抓包工具

双向 ECDH MITM 与本地明文代理工具集，用于调试 `ECDH(P-256) + AES-256-GCM` 加密接口。

本仓库提供三种入口：

- `mitm_ecdh_addon.py`：mitmproxy addon，手机/App 流量经 mitmproxy 代理后，在 Web/TUI/日志里查看明文。
- `reqable_ecdh_addon.py`：Reqable 脚本版，适合直接用 Reqable 抓包和看明文日志。
- `node-proxy/`：本地 HTTP 代理，给 Apifox/Postman/JMeter 发明文请求，本服务自动握手、加密转发、解密响应。

## 工作方式

真实链路是客户端和服务端直接 ECDH 握手：

```text
Client <-- ECDH + AES-GCM --> Server
```

mitmproxy / Reqable 模式会拆成两段握手：

```text
真实 Client ──(ECDH_1)── MITM ──(ECDH_2)── 真实 Server
             sharedC           sharedS
```

- 握手请求里的 `clientPubKey` 会替换成 MITM 面向服务端的公钥。
- 握手响应里的 `serverPubKey` 会替换成 MITM 面向客户端的公钥。
- 之后请求用当前 profile 的 session header 查 session，用客户端侧 key 解密，再用服务端侧 key 重加密。
- 当前 profile 的 sign header 会按配置顺序重新计算，避免上游验签失败。

Node 代理模式不接入手机链路，而是让调试工具发明文：

```text
Apifox/Postman/JMeter ──明文 JSON──> node-proxy ──加密──> 真实 Server
                         <─明文 JSON─             <─加密──
```

### mitmproxy / Reqable 时序

```mermaid
sequenceDiagram
    participant C as Client/App
    participant M as MITM
    participant S as Server

    C->>M: POST handshake<br/>{clientPubKey: C_pub}
    Note over M: 生成 M_to_S 密钥对<br/>保存 C_pub
    M->>S: POST handshake<br/>{clientPubKey: M_to_S_pub}
    S-->>M: {sessionId, serverPubKey: S_pub, expireSeconds}
    Note over M: sharedS = ECDH(M_to_S_priv, S_pub)<br/>生成 M_to_C 密钥对<br/>sharedC = ECDH(M_to_C_priv, C_pub)
    M-->>C: {sessionId, serverPubKey: M_to_C_pub, expireSeconds}

    C->>M: 业务请求<br/>X-Session-Id + data(sharedC) + X-Session-Sign(sharedC)
    Note over M: 用 sharedC 解密请求明文<br/>用 sharedS 重加密<br/>用 sharedS 重算 X-Session-Sign
    M->>S: 业务请求<br/>X-Session-Id + data(sharedS) + X-Session-Sign(sharedS)
    S-->>M: 业务响应<br/>data(sharedS)
    Note over M: 用 sharedS 解密响应明文<br/>写日志 / 展示明文<br/>用 sharedC 重加密
    M-->>C: 业务响应<br/>data(sharedC)
```

关键点：

- 客户端和服务端都以为自己在和对方握手，实际分别和 MITM 建立了 `sharedC` / `sharedS`。
- MITM 不改变业务明文，只在两侧 shared key 之间做解密、记录、重加密。
- Session 生命周期由服务端返回的 `expireSeconds` 决定，过期后必须重新握手。

### Node 代理时序

```mermaid
sequenceDiagram
    participant T as Apifox/Postman/JMeter
    participant P as node-proxy
    participant S as Server

    T->>P: 业务请求<br/>明文 JSON + 业务 headers
    Note over P: 按 sign headers 指纹查 session<br/>没有或过期则先自动握手
    P->>S: POST handshake<br/>{clientPubKey: P_pub}
    S-->>P: {sessionId, serverPubKey: S_pub, expireSeconds}
    Note over P: shared = ECDH(P_priv, S_pub)<br/>缓存 sessionId/shared/TTL

    Note over P: 用 shared 加密明文 body 为 data<br/>写 profile session/sign headers
    P->>S: 业务请求<br/>data(shared) + profile session/sign headers
    S-->>P: 业务响应<br/>data(shared)
    Note over P: 解密响应 data<br/>把 data 原地替换为明文 JSON/字符串
    P-->>T: 业务响应<br/>明文 data + 透传字段
```

Node 代理只维护自己和服务端之间的一段 ECDH session，不需要改写真实 App 的握手，因此更适合接口自动化和手工接口调试。

## 协议假设

- ECDH 曲线：P-256 / `secp256r1`
- 公钥编码：X.509 / SubjectPublicKeyInfo DER，base64
- 对称加密：AES-256-GCM，IV 12 字节，tag 128 bit
- 密文格式：`ciphertext || tag`
- AES key：ECDH shared secret 原始 32 字节，对齐 Java `Arrays.copyOf(sharedSecret, 32)`
- `data` 字段：`Base64(iv) + Base64(ciphertext+tag)`，前 16 字符固定是 IV
- sign header：`Base64(iv) + Base64(AES-GCM(md5_hex_lower)+tag)`，sign 使用独立随机 IV
- Session TTL：严格使用服务端握手响应里的 `result.expireSeconds`

如果服务端不返回正整数 `expireSeconds`，三端都会让握手失败，不再使用本地兜底 TTL。

## mitmproxy 模式

安装依赖：

```bash
pip install -r requirements.txt
```

启动任选一种：

```bash
# 命令行
mitmdump -s mitm_ecdh_addon.py

# 交互式 TUI
mitmproxy -s mitm_ecdh_addon.py

# Web 界面
mitmweb -s mitm_ecdh_addon.py
```

手机端配置：

1. 把 Wi-Fi HTTP/HTTPS 代理指向电脑 IP 和 mitmproxy 端口，默认 `8080`。
2. 在手机浏览器访问 <http://mitm.it>，下载并安装 mitmproxy CA 证书。
3. Android 7+ 需要 App 为 `debuggable`，或通过 `networkSecurityConfig` 信任用户 CA。
4. 如果 App 做了 SSL Pinning，需要先用 Frida/objection 等方式解除 pinning。

明文查看：

- mitmproxy Web/TUI 中选择 `ECDH Decrypted` content view。
- 明文 JSON 同时落盘到 `~/mitm_ecdh_logs/`。
- 事件日志里搜索 `[ecdh]` 可以看握手、session、解密和失败原因。

## Reqable 模式

`reqable_ecdh_addon.py` 用于 Reqable 的脚本系统：

1. 在 Reqable 中进入脚本功能，新建脚本并指向 `reqable_ecdh_addon.py`。
2. 给 Reqable 使用的 Python 环境安装 `cryptography`。

示例：

```bash
/path/to/reqable/python/bin/pip3 install cryptography
```

也可以在 Reqable 的脚本 Python 路径中指定已安装依赖的系统 Python。

Reqable 版的行为差异：

- Reqable 每个 HTTP session 可能运行在独立 Python 子进程中，session 表会持久化到 `~/reqable_ecdh_logs/.sessions.json`。
- 明文通过脚本控制台 `print()` 输出，并落盘到 `~/reqable_ecdh_logs/`。
- 未知 session 无法像 mitmproxy 一样直接返回 599，只能标红、加告警头并让上游自然拒绝。
- 可用环境变量 `ECDH_SNIFF=1` 开启握手嗅探日志，用完应关闭，避免刷屏。

## Node 本地代理模式

适合接口测试工具不想处理加密协议、只想发明文 JSON 的场景。

要求：

- Node.js `>=20.6`

启动：

```bash
cd node-proxy
cp .env.example .env
# 编辑 .env，至少确认 TARGET_BASE 指向真实业务服务端
npm start
```

也可以不写 `.env`，直接用环境变量：

```bash
cd node-proxy
TARGET_BASE=https://appzb.test.4dim.ai node server.js
```

测试工具配置：

- baseURL 指向 `http://127.0.0.1:8888`
- Kiti 业务接口使用 `/kiti/<真实业务路径>`，例如 `/kiti/kiti-chat/xxx`
- Cava 业务接口使用 `/cava/<真实业务路径>`，例如 `/cava/v2/chat/send`
- 请求 body 直接发送明文 JSON
- 代理会自动握手、加密请求、转发上游、解密响应
- 响应里的 `data` 会被原地替换为明文 JSON 或字符串，其它字段尽量透传

常用管理接口：

```text
GET    /__health                 探活，查看 target、日志目录、buffer 容量
GET    /__session                查看当前 session 缓存
DELETE /__session                清空 session，强制下次重新握手
GET    /__last?limit=10          查看最近请求/响应明文摘要
GET    /__last?limit=10&full=1   查看最近请求/响应完整明文
DELETE /__last                   清空内存环形 buffer
```

Node 代理明文默认落盘到 `~/mitm_ecdh_logs/`，可用 `.env` 调整：

```env
LOG_DIR=/tmp/mitm_ecdh_logs
LOG_TO_FILE=false
LOG_BODY_MAX_BYTES=524288
LAST_BUFFER_SIZE=50
```

## 配置项

Python 脚本内置 Kiti / Cava 两套 profile：

- Kiti：`/kiti-gateway/api/anon/handshake`、`X-Session-Id` / `X-Session-Sign`。
- Cava：`/v2/ai/file/status/refresh`、`cava-session` / `cava-sign`，并按 Reqable 版逻辑展示反混淆路径。
- 已知 session 会按握手时保存的 profile 解密和重签；不要再靠 host 推断业务请求 profile。
- `LOG_DIR`：明文 JSON 落盘目录。

Node 代理通过 `node-proxy/.env` 配置：

- `LISTEN_HOST` / `LISTEN_PORT`：本地代理监听地址。
- `TARGET_BASE`：默认真实业务服务端 base URL。
- `KITI_TARGET_BASE` / `CAVA_TARGET_BASE`：可选，分别覆盖 Kiti / Cava 上游；不设置时回落到 `TARGET_BASE`。
- 本地路径前缀固定选择 profile：`/kiti/...` 走 Kiti，`/cava/...` 走 Cava。
- profile 协议项只认显式前缀覆盖，例如 `KITI_SIGN_HEADER_ORDER`、`CAVA_SIGN_HEADER_ORDER`、`KITI_HANDSHAKE_PATH`、`CAVA_HANDSHAKE_PATH`；旧的全局 `HANDSHAKE_PATH` / `SIGN_HEADER_ORDER` 不会影响 `/kiti` 和 `/cava` 路由。
- `UPSTREAM_TIMEOUT_MS`：上游请求超时。
- `INSECURE_UPSTREAM=1`：允许上游 HTTPS 自签证书。

## 自测

Python 语法检查：

```bash
python -m py_compile mitm_ecdh_addon.py reqable_ecdh_addon.py
```

Node 代理端到端 smoke test：

```bash
cd node-proxy
npm test
```

`node-proxy/smoke-test.js` 会启动一个假上游服务，覆盖自动握手、sign 校验、多 session、TTL 过期、gzip 响应解压、管理接口等路径。

## 排错

- 手机没信任 CA：请求到不了脚本，先确认代理和证书。
- App 做了 SSL Pinning：需要先解除 pinning。
- 握手路径不一致：打开 Reqable 的 `ECDH_SNIFF=1` 或看 mitmproxy `[ecdh]` 日志确认真实路径。
- `expireSeconds` 缺失或非法：握手会失败，需要服务端返回正整数 TTL。
- 公钥格式不是 SPKI DER：如果客户端使用 iOS `x963Representation` 这类 65 字节原始点，需要把 `_derive_shared` 改成 `ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)`。
- sign 校验失败：核对对应 profile 的 sign 字段顺序、header 大小写、缺失字段是否按空串处理，三端必须一致。
- unknown session：通常是握手没有被 MITM 成功改写、session 过期、Reqable session 文件落盘失败，或抓包工具重启后客户端复用了旧 `X-Session-Id`。
- 中途连接 Reqable 后出现 unknown session：如果 App 启动后才接入抓包工具，原 ECDH 握手已经在 App 和服务端之间完成，MITM 没有参与这次握手，磁盘里也不会有对应 session；此时无法补解旧密文。连接 Reqable 后需要重启 App、重新登录，或触发 App 的 session 重建流程，让新的握手经过脚本。
- 上游返回压缩内容：Node 代理会尝试 gzip/br/deflate 解压；Python 抓包模式通常由代理工具自身处理展示。
