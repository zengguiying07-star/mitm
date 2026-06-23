/**
 * 本地 ECDH(P-256) + AES-256-GCM 加解密代理
 *
 * 流程：
 *   Apifox/Postman/JMeter ──明文 JSON──▶ 本服务 ──加密──▶ 真实服务端
 *                          ◀─明文 JSON─                ◀─加密──
 *
 * 启动：
 *   node --env-file=.env server.js     # Node 20.6+
 *   或者：TARGET_BASE=https://xxx node server.js
 *
 * 客户端用法：
 *   设 baseURL = http://127.0.0.1:8888
 *   - Kiti 业务接口：POST /kiti/<真实业务路径>
 *   - Cava 业务接口：POST /cava/<真实业务路径>
 *   - 业务接口直接发明文 body，本服务自动握手 + 加密；上游返回后原地把 data 字段
 *     替换成解密后的明文 JSON，其它字段透传，状态码/header 也透传，看起来跟真接口一样
 *   - 手动握手：POST /kiti/kiti-gateway/api/anon/handshake 或 /cava/v2/ai/file/status/refresh
 *
 * 管理接口（始终在根路径）：
 *   GET    /__health                    探活 + 打印 logDir / buffer 容量
 *   GET    /__session                   查看所有缓存的 session
 *   DELETE /__session                   清掉所有 session（强制下次重新握手）
 *   GET    /__last[?limit=N&full=1]     最近 N 次 forward 的明文 req/resp；默认摘要，full=1 看完整 body
 *   DELETE /__last                      清空 /__last 环形 buffer
 *
 * 明文落盘：
 *   解密成功的明文会写到 LOG_DIR（默认 ~/mitm_ecdh_logs），文件名格式与
 *   mitm_ecdh_addon.py 的 _log_pair 完全一致：
 *     <YYYYMMDD-HHMMSS>_<pairId>_<REQ|RESP>_<safePath>.json
 *   mitmproxy addon 和 node-proxy 可以共用这一个目录，按时间排序混看不会乱。
 *   禁用落盘：LOG_TO_FILE=false
 */

'use strict';

const http = require('http');
const https = require('https');
const crypto = require('crypto');
const zlib = require('zlib');
const fs = require('fs');
const os = require('os');
const path = require('path');

// ==================== 配置 ====================

const PATH_AES_KEY = Buffer.from('cava0430cava0430', 'utf8');
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

const PROFILES = {
  kiti: {
    name: 'kiti',
    handshakePath: '/kiti-gateway/api/anon/handshake',
    sessionHeaderName: 'x-session-id',
    signHeaderName: 'x-session-sign',
    signInputAliases: [
      ['versionname'],
      ['digital-union-device-id'],
      ['deviceid'],
      ['token'],
    ],
    defaultHeaders: {},
    obfuscateUpstreamPaths: false,
    displayObfuscatedPaths: false,
  },
  cava: {
    name: 'cava',
    handshakePath: '/v2/ai/file/status/refresh',
    sessionHeaderName: 'cava-session',
    signHeaderName: 'cava-sign',
    signInputAliases: [
      ['cava-versionname', 'versionname'],
      ['cava-digital-id', 'digital-union-device-id'],
      ['cava-deviceid', 'deviceid'],
      ['cava-token', 'token'],
    ],
    defaultHeaders: {
      'app-id': 'CAVA',
      'cava-simcountry': 'CN',
      'cava-timezone': 'Asia/Shanghai',
      'user-agent': 'Cava/1 CFNetwork/3860.500.112 Darwin/25.4.0',
      'cava-versionname': '3.40.0',
      'bundle-id': '123',
      'cava-lang': 'tr',
      'cava-platform': '2',
      accept: '*/*',
      'content-type': 'application/json; charset=utf-8; origin-type="application/json"',
    },
    obfuscateUpstreamPaths: true,
    displayObfuscatedPaths: true,
  },
};

function profileEnvName(profile, name) {
  return `${profile.name.toUpperCase()}_${name}`;
}

function profileEnv(env, profile, name, fallback = '') {
  const scoped = env[profileEnvName(profile, name)];
  if (scoped != null && scoped !== '') return scoped;
  return fallback;
}

function signAliasesFromEnv(profile, env = process.env, allowGlobal = true) {
  const raw = profileEnv(
    env,
    profile,
    'SIGN_HEADER_ORDER',
    allowGlobal ? (env.SIGN_HEADER_ORDER || '') : '',
  );
  if (!raw.trim()) return profile.signInputAliases;
  return raw.split(',')
    .map(s => s.trim().toLowerCase())
    .filter(Boolean)
    .map(name => [name]);
}

function boolValue(raw, fallback) {
  if (raw == null || raw === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(String(raw).toLowerCase());
}

function boolFromEnv(name, fallback, env = process.env) {
  return boolValue(env[name], fallback);
}

function profileBoolFromEnv(profile, name, fallback, env = process.env, allowGlobal = true) {
  const scoped = env[profileEnvName(profile, name)];
  if (scoped != null && scoped !== '') return boolValue(scoped, fallback);
  if (allowGlobal) return boolFromEnv(name, fallback, env);
  return fallback;
}

function createRuntimeConfig(env = process.env) {
  return {
    listenHost: env.LISTEN_HOST || '127.0.0.1',
    listenPort: Number(env.LISTEN_PORT || 8888),

    upstreamTimeoutMs: Number(env.UPSTREAM_TIMEOUT_MS || 30000),
    insecureUpstream: env.INSECURE_UPSTREAM === '1',

    logDir: env.LOG_DIR || path.join(os.homedir(), 'mitm_ecdh_logs'),
    logToFile: String(env.LOG_TO_FILE || 'true').toLowerCase() !== 'false',
    logBodyMaxBytes: Number(env.LOG_BODY_MAX_BYTES || 512 * 1024),
    lastBufferSize: Number(env.LAST_BUFFER_SIZE || 50),

    ivLen: 12,
    ivB64Len: 16,
    tagLen: 16,
  };
}

function createConfig(env = process.env, profileName) {
  const activeProfile = PROFILES[profileName];
  if (!activeProfile) throw new Error(`unknown profile=${profileName}`);
  const targetBaseEnv = `${activeProfile.name.toUpperCase()}_TARGET_BASE`;
  const runtime = createRuntimeConfig(env);
  return {
    ...runtime,

    // 真实业务服务端 base url，必填
    targetBase: (env[targetBaseEnv] || env.TARGET_BASE || 'https://CHANGE-ME.example.com').replace(/\/+$/, ''),

    profile: activeProfile.name,
    handshakePath: profileEnv(
      env,
      activeProfile,
      'HANDSHAKE_PATH',
      activeProfile.handshakePath,
    ),

    sessionHeaderName: profileEnv(
      env,
      activeProfile,
      'SESSION_HEADER_NAME',
      activeProfile.sessionHeaderName,
    ).toLowerCase(),
    signHeaderName: profileEnv(
      env,
      activeProfile,
      'SIGN_HEADER_NAME',
      activeProfile.signHeaderName,
    ).toLowerCase(),
    signInputAliases: signAliasesFromEnv(activeProfile, env, false),
    defaultHeaders: activeProfile.defaultHeaders,
    obfuscateUpstreamPaths: profileBoolFromEnv(
      activeProfile,
      'OBFUSCATE_UPSTREAM_PATHS',
      activeProfile.obfuscateUpstreamPaths,
      env,
      false,
    ),
    displayObfuscatedPaths: activeProfile.displayObfuscatedPaths,

    // Runtime fields come from createRuntimeConfig(); profile fields are
    // selected only by the explicit /kiti or /cava route.
  };
}

const CONFIG = createRuntimeConfig();
const PROFILE_CONFIGS = {
  kiti: createConfig(process.env, 'kiti'),
  cava: createConfig(process.env, 'cava'),
};
const SESSION_AND_SIGN_HEADER_ALIASES = buildSessionAndSignHeaderAliases(PROFILE_CONFIGS);

function buildSessionAndSignHeaderAliases(profileConfigs = PROFILE_CONFIGS) {
  const aliases = new Set();
  for (const profile of Object.values(PROFILES)) {
    aliases.add(profile.sessionHeaderName.toLowerCase());
    aliases.add(profile.signHeaderName.toLowerCase());
  }
  for (const config of Object.values(profileConfigs)) {
    aliases.add(config.sessionHeaderName.toLowerCase());
    aliases.add(config.signHeaderName.toLowerCase());
  }
  return aliases;
}

function initRuntime() {
  // 启动时建一次日志目录，失败就降级为"不落盘"
  if (!CONFIG.logToFile) return;
  try {
    fs.mkdirSync(CONFIG.logDir, { recursive: true });
  } catch (e) {
    console.error(`[log] mkdir ${CONFIG.logDir} failed: ${e.message} -> disable file log`);
    CONFIG.logToFile = false;
  }
}

// 不应该转发到上游的 hop-by-hop / Node 自管的 header
const SKIP_REQ_FWD_HEADERS = new Set([
  'host',
  'content-length',
  'connection',
  'accept-encoding', // 不要 gzip，免得自己再解一次
  'transfer-encoding',
]);

// 上游响应里需要剥掉、由本服务重写的 header
const SKIP_RESP_HEADERS = new Set([
  'content-length',
  'content-encoding',
  'transfer-encoding',
  'connection',
]);

// ==================== Session 缓存 ====================
// 按 sign header 指纹分 session，支持多账号并发；带 TTL 自动续期；防并发重复握手

const sessionStore = new Map();      // cacheKey -> { sessionId, sharedKey, createdAt }
const handshakeInflight = new Map(); // cacheKey -> Promise

function headerValue(headers, aliases) {
  for (const name of aliases) {
    const value = headers[String(name).toLowerCase()];
    if (value != null && value !== '') return String(value);
  }
  return '';
}

function requireProfileConfig(config, caller) {
  if (!config || !config.profile || !config.signInputAliases || !config.defaultHeaders) {
    throw new Error(`${caller}: profile config required`);
  }
  return config;
}

function withProfileDefaultHeaders(reqHeaders, config) {
  requireProfileConfig(config, 'withProfileDefaultHeaders');
  const out = { ...reqHeaders };
  for (const [k, v] of Object.entries(config.defaultHeaders)) {
    const key = k.toLowerCase();
    if (out[key] == null || out[key] === '') out[key] = v;
  }
  return out;
}

function buildSessionCacheKey(reqHeaders, config) {
  requireProfileConfig(config, 'buildSessionCacheKey');
  const parts = config.signInputAliases.map(aliases => headerValue(reqHeaders, aliases));
  return crypto.createHash('sha1').update(`${config.profile}|${parts.join('|')}`).digest('hex');
}

function isSessionFresh(s) {
  // expiresAt 由握手响应的 expireSeconds 计算而来，严格模式下必然存在。
  return !!s && Date.now() < s.expiresAt;
}

// 周期扫描清理过期 session。
// 为什么需要：ensureSession 里的"命中过期就 delete"只在同 cacheKey 被再访问时才触发；
// 多人/多账号长跑时，不再访问的旧指纹会无限驻留，Map 单向膨胀。
// 在 ensureSession 入口和 GET /__session 入口各调一次，1 分钟节流。
const SWEEP_INTERVAL_MS = 60 * 1000;
let _lastSweepAt = 0;

function sweepExpiredSessions(force = false) {
  const now = Date.now();
  if (!force && now - _lastSweepAt < SWEEP_INTERVAL_MS) return 0;
  _lastSweepAt = now;
  let removed = 0;
  for (const [k, s] of sessionStore.entries()) {
    if (!isSessionFresh(s)) {
      sessionStore.delete(k);
      removed++;
    }
  }
  if (removed > 0) console.log(`[session] swept ${removed} expired session(s)`);
  return removed;
}

// ==================== Crypto ====================

function genEcKeyPair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const pubDer = publicKey.export({ format: 'der', type: 'spki' });
  return { privateKey, pubDer };
}

function deriveShared(privateKey, otherPubDer) {
  const otherPub = crypto.createPublicKey({ key: otherPubDer, format: 'der', type: 'spki' });
  const shared = crypto.diffieHellman({ privateKey, publicKey: otherPub });
  if (shared.length >= 32) return shared.subarray(0, 32);
  // NOTE: P-256 共享秘密恒为 32 字节，这段死分支仅用于防御。
  //       右侧补 0 是故意复刻客户端/Java 端 `Arrays.copyOf(sharedSecret, 32)` 的行为。
  //       不要改成左侧补 0，否则 key 会和三端对不上。
  const padded = Buffer.alloc(32);
  shared.copy(padded);
  return padded;
}

function aesGcmEncrypt(key, iv, plaintext) {
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([ct, cipher.getAuthTag()]);
}

function aesGcmDecrypt(key, iv, ctWithTag) {
  if (ctWithTag.length < CONFIG.tagLen) throw new Error(`ciphertext too short: ${ctWithTag.length}`);
  const tag = ctWithTag.subarray(ctWithTag.length - CONFIG.tagLen);
  const ct = ctWithTag.subarray(0, ctWithTag.length - CONFIG.tagLen);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

function splitIvCt(dataStr) {
  const iv = Buffer.from(dataStr.slice(0, CONFIG.ivB64Len), 'base64');
  if (iv.length !== CONFIG.ivLen) throw new Error(`iv length ${iv.length} != ${CONFIG.ivLen}`);
  const ct = Buffer.from(dataStr.slice(CONFIG.ivB64Len), 'base64');
  return { iv, ct };
}

function packIvCt(iv, ct) {
  return iv.toString('base64') + ct.toString('base64');
}

// sign 自带独立随机 IV，base64 长度 = 80（12B IV + 32B ct + 16B tag）。
// sign 的 IV 跟 body 的 IV 完全无关，不共用。
// 服务端解析 sign 时从 Base64 前 12 字节拿 IV，再用 shared key 解出 md5hex 比对。
function computeSign(reqHeaders, sharedKey, config) {
  requireProfileConfig(config, 'computeSign');
  // 用原始 req.headers（Node http 给的就是全小写），不混用大小写
  const parts = config.signInputAliases.map(aliases => headerValue(reqHeaders, aliases));
  const md5hex = crypto.createHash('md5').update(parts.join(''), 'utf8').digest('hex');

  const signIv = crypto.randomBytes(config.ivLen);
  const ct = aesGcmEncrypt(sharedKey, signIv, Buffer.from(md5hex, 'utf8'));
  return packIvCt(signIv, ct);
}

// ==================== HTTP 工具 ====================

function buildFwdHeaders(reqHeaders, extra = {}, sessionAndSignHeaderAliases = SESSION_AND_SIGN_HEADER_ALIASES) {
  const out = {};
  for (const [k, v] of Object.entries(reqHeaders)) {
    const lower = k.toLowerCase();
    if (SKIP_REQ_FWD_HEADERS.has(lower)) continue;
    if (sessionAndSignHeaderAliases.has(lower)) continue;
    out[k] = v;
  }
  return Object.assign(out, extra);
}

function forwardUpstream(config, method, pathAndQuery, headers, bodyBuf) {
  return new Promise((resolve, reject) => {
    // 用字符串拼，避免 new URL(path, base) 把 baseURL 已有的 path 吞掉
    const u = new URL(config.targetBase + pathAndQuery);
    const lib = u.protocol === 'https:' ? https : http;

    const fwdHeaders = { ...headers };
    if (bodyBuf && bodyBuf.length) fwdHeaders['content-length'] = Buffer.byteLength(bodyBuf);
    else delete fwdHeaders['content-length'];

    const req = lib.request({
      method,
      hostname: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname + u.search,
      headers: fwdHeaders,
      rejectUnauthorized: !config.insecureUpstream,
      timeout: config.upstreamTimeoutMs,
    }, (res) => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({
        statusCode: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(chunks),
      }));
    });
    req.on('timeout', () => {
      // destroy(err) 会在下一 tick 触发 'error' 事件，下面的 on('error', reject) 接住。
      req.destroy(new Error(`upstream timeout after ${config.upstreamTimeoutMs}ms`));
    });
    req.on('error', reject);
    if (bodyBuf && bodyBuf.length) req.write(bodyBuf);
    req.end();
  });
}

function readReqBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function safeJsonParse(buf) {
  if (!buf || !buf.length) return null;
  try { return JSON.parse(buf.toString('utf8')); } catch { return null; }
}

// 上游可能无视我们剥掉的 accept-encoding，强制返回 gzip/br/deflate。
// 若不解压，body 就是一坨压缩字节，safeJsonParse 必然返回 null，
// 最终把乱码丢给 Apifox，测试同学会以为「接口挂了」。
function maybeDecompress(buf, headers) {
  if (!buf || !buf.length) return buf;
  const enc = String(headers['content-encoding'] || '').toLowerCase().trim();
  if (!enc || enc === 'identity') return buf;
  try {
    if (enc === 'gzip' || enc === 'x-gzip') return zlib.gunzipSync(buf);
    if (enc === 'br')                       return zlib.brotliDecompressSync(buf);
    if (enc === 'deflate')                  return zlib.inflateSync(buf);
  } catch (e) {
    // 解压失败时尝试 raw deflate（有些实现没带 zlib 头）
    if (enc === 'deflate') {
      try { return zlib.inflateRawSync(buf); } catch { /* fallthrough */ }
    }
    // 支持但解压失败：仅打一条 error 就返回，不再落到下面的 "unsupported" warn
    console.error(`[decompress] ${enc} failed: ${e.message}`);
    return buf;
  }
  console.warn(`[decompress] unsupported content-encoding: ${enc}, passthrough`);
  return buf;
}

function sendJson(res, statusCode, obj) {
  res.statusCode = statusCode;
  res.setHeader('content-type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(obj));
}

// ==================== QA Recorder ====================
// 给测试工程师的两个能力：
//   1) 内存环形 buffer：暴露为 GET /__last，最近 N 次 forward 的明文 req/resp 摘要
//   2) 磁盘落盘：文件名格式与 mitm_ecdh_addon.py 的 _log_pair 完全一致
//      → ~/mitm_ecdh_logs/<YYYYMMDD-HHMMSS>_<pairId>_<REQ|RESP>_<safePath>.json
//      这样 mitmproxy 端和 node-proxy 端写到同一目录、按时间排序混看也不会乱

const lastBuffer = []; // 环形：push 进来，超过 lastBufferSize 就 shift

function makePairId() {
  // 8 hex chars，对齐 Python 侧的 flow.id[:8] 形状
  return crypto.randomBytes(4).toString('hex');
}

function pyTsStamp() {
  // 复刻 Python: time.strftime("%Y%m%d-%H%M%S") + -{ms:03d}
  // 秒级压测并发会撞名，加 3 位毫秒尾；Python 两版也同步加了毫秒。
  const d = new Date();
  const p = (n, w = 2) => String(n).padStart(w, '0');
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}-${p(d.getMilliseconds(), 3)}`;
}

function pySafePath(pathOnly) {
  // 复刻 Python: path.strip("/").replace("/", "_") or "root"
  const s = pathOnly.replace(/^\/+|\/+$/g, '').replace(/\//g, '_');
  return s || 'root';
}

function base58Encode(buf) {
  let n = BigInt('0x' + (buf.toString('hex') || '0'));
  let out = '';
  while (n > 0n) {
    const rem = Number(n % 58n);
    n /= 58n;
    out = BASE58_ALPHABET[rem] + out;
  }
  let leadingZeros = 0;
  for (const b of buf) {
    if (b !== 0) break;
    leadingZeros++;
  }
  return '1'.repeat(leadingZeros) + (out || '1');
}

function base58Decode(text) {
  let n = 0n;
  for (const ch of text) {
    const idx = BASE58_ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error(`invalid base58 char ${ch}`);
    n = n * 58n + BigInt(idx);
  }
  let hex = n.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  const body = n === 0n ? Buffer.alloc(0) : Buffer.from(hex, 'hex');
  let leadingZeros = 0;
  for (const ch of text) {
    if (ch !== '1') break;
    leadingZeros++;
  }
  return Buffer.concat([Buffer.alloc(leadingZeros), body]);
}

function obfuscatePath(pathOnly) {
  const plain = Buffer.from(pathOnly.replace(/^\/+|\/+$/g, ''), 'utf8');
  const cipher = crypto.createCipheriv('aes-128-ecb', PATH_AES_KEY, null);
  const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
  return base58Encode(ct);
}

function deobfuscatePath(obfuscated) {
  const decipher = crypto.createDecipheriv('aes-128-ecb', PATH_AES_KEY, null);
  const padded = Buffer.concat([
    decipher.update(base58Decode(obfuscated.replace(/^\/+|\/+$/g, ''))),
    decipher.final(),
  ]);
  return padded.toString('utf8');
}

function displayPathForLog(pathAndQuery, config = CONFIG) {
  if (!config.displayObfuscatedPaths) return pathAndQuery;
  const [pathOnly, query = ''] = pathAndQuery.split('?');
  const candidate = pathOnly.replace(/^\/+|\/+$/g, '');
  if (!candidate || candidate.includes('/')) return pathAndQuery;
  try {
    const plain = deobfuscatePath(candidate);
    return `/${plain.replace(/^\/+|\/+$/g, '')}${query ? '?' + query : ''}`;
  } catch {
    return pathAndQuery;
  }
}

function upstreamPathForTarget(targetPath, config = CONFIG) {
  if (!config.obfuscateUpstreamPaths) return targetPath;
  const [pathOnly, query = ''] = targetPath.split('?');
  if (pathOnly === config.handshakePath) return targetPath;
  const obfuscated = '/' + obfuscatePath(pathOnly);
  return obfuscated + (query ? '?' + query : '');
}

function prettyPlaintext(buf) {
  // 优先当 JSON，否则回落纯文本。结构和 Python _log_pair 里的 pretty 对齐。
  if (!buf || !buf.length) return { kind: 'empty', text: '', value: null };
  try {
    const v = JSON.parse(buf.toString('utf8'));
    return { kind: 'json', text: JSON.stringify(v, null, 2), value: v };
  } catch {
    return { kind: 'text', text: buf.toString('utf8'), value: null };
  }
}

// 按 UTF-8 字节数截断字符串。超过 maxBytes 才返回截断结果，否则原样返回。
// 按字节切会踩坏多字节 UTF-8 序列，toString('utf8') 会在边界替换成 U+FFFD，
// 对预览/落盘来说可接受；避免更复杂的字符级回退逻辑。
function truncateByBytes(text, maxBytes) {
  const byteSize = Buffer.byteLength(text, 'utf8');
  if (byteSize <= maxBytes) return { text, truncated: false, originalSize: byteSize };
  const truncated = Buffer.from(text, 'utf8').subarray(0, maxBytes).toString('utf8');
  return {
    text: truncated + `\n... [truncated, total ${byteSize} bytes]`,
    truncated: true,
    originalSize: byteSize,
  };
}

function capForRecord(pretty) {
  // 内存 buffer 的大小保护
  if (!pretty || pretty.kind === 'empty') return pretty;
  const r = truncateByBytes(pretty.text, CONFIG.logBodyMaxBytes);
  if (!r.truncated) return pretty;
  return {
    kind: pretty.kind,
    text: r.text,
    value: null, // 被截断就不再回传结构化值
    truncated: true,
    originalSize: r.originalSize,
  };
}

function writePlaintextFile(pairId, tag, pathOnly, prettyText) {
  if (!CONFIG.logToFile) return;
  const fname = `${pyTsStamp()}_${pairId}_${tag}_${pySafePath(pathOnly)}.json`;
  const full = path.join(CONFIG.logDir, fname);
  // 落盘也要按 logBodyMaxBytes 截断，否则配置只限了 /__last 内存 buffer、
  // 超大 body 仍能打爆磁盘，QA 看起来的"已限流"和实际行为不一致。
  const { text } = truncateByBytes(prettyText, CONFIG.logBodyMaxBytes);
  // 异步写，别阻塞响应
  fs.writeFile(full, text, { encoding: 'utf8' }, (err) => {
    if (err) console.warn(`[log] write ${fname} failed: ${err.message}`);
  });
}

function recordPair(entry) {
  lastBuffer.push(entry);
  while (lastBuffer.length > CONFIG.lastBufferSize) lastBuffer.shift();
}

function briefEntry(e) {
  // /__last 默认的摘要视图；full=1 时才返回完整 body
  const preview = p => {
    if (!p || p.kind === 'empty') return null;
    const t = p.text || '';
    return t.length > 200 ? t.slice(0, 200) + '…' : t;
  };
  return {
    id: e.id,
    ts: e.ts,
    method: e.method,
    path: e.path,
    upstreamPath: e.upstreamPath,
    status: e.status,
    durationMs: e.durationMs,
    sessionId: e.sessionId,
    cacheKey: e.cacheKey,
    decryptOk: e.decryptOk,
    decryptErr: e.decryptErr || undefined,
    reqKind: e.req?.kind,
    reqPreview: preview(e.req),
    respKind: e.resp?.kind,
    respPreview: preview(e.resp),
    reqTruncated: e.req?.truncated || undefined,
    respTruncated: e.resp?.truncated || undefined,
  };
}

// ==================== Session 管理 ====================

async function ensureSession(reqHeaders, config, { force = false } = {}) {
  sweepExpiredSessions();  // 惰性清理，避免 sessionStore 单向膨胀
  const profileHeaders = withProfileDefaultHeaders(reqHeaders, config);
  const key = buildSessionCacheKey(profileHeaders, config);

  if (force) {
    sessionStore.delete(key);
    // force 的语义是"丢掉缓存，强制重建"；如果只清 sessionStore 不清 inflight，
    // 手动 /handshake 会 join 到并发的非强制握手上，"强制"语义失效。
    // 这里把 inflight 也摘出来，让旧调用者继续等它自己的 Promise，
    // 当前 force 请求从头跑一次新握手。
    handshakeInflight.delete(key);
  } else {
    const cached = sessionStore.get(key);
    if (isSessionFresh(cached)) return cached;
    // 命中过期：主动清理，避免不同 header 指纹累积 + 永不淘汰导致 map 膨胀
    if (cached) sessionStore.delete(key);
  }

  // 同一指纹的并发请求只做一次握手（force=true 时上面刚清过 inflight，这里必定不命中）
  const existing = handshakeInflight.get(key);
  if (existing) return existing;

  // 顺序：先建 Promise → 登记 inflight → 返回绑了 finally 清理的 Promise
  // 不依赖「IIFE 的 .finally() 一定是 microtask、set 是同步」这种隐式时序
  // 用 return p.finally(...) 而非丢弃 .finally() 返回值，避免握手失败时派生 Promise 产生 unhandled rejection
  const p = (async () => {
    const { privateKey, pubDer } = genEcKeyPair();
    const reqBody = Buffer.from(JSON.stringify({ clientPubKey: pubDer.toString('base64') }));
    const upHeaders = buildFwdHeaders(profileHeaders, { 'content-type': 'application/json' });

    const upstream = await forwardUpstream(config, 'POST', config.handshakePath, upHeaders, reqBody);
    const upBody = maybeDecompress(upstream.body, upstream.headers);
    const upJson = safeJsonParse(upBody);
    const result = upJson?.result || {};
    if (!result.sessionId || !result.serverPubKey) {
      throw new Error(
        `handshake failed (status=${upstream.statusCode}): ${upBody.toString('utf8').slice(0, 300)}`,
      );
    }
    // 严格模式：服务端必须返回正整数 expireSeconds 当作本 session 的 AES 密钥寿命。
    // 没有 fallback —— 如果上游没带这个字段，说明协议漂移了，宁可握手失败也不要用
    // 一个"猜的本地 TTL"跑下去，否则会出现"前 N 分钟正常、之后偶发 MAC fail"。
    const expireSeconds = Number(result.expireSeconds);
    if (!Number.isFinite(expireSeconds) || expireSeconds <= 0) {
      throw new Error(
        `handshake missing or invalid expireSeconds: got ${JSON.stringify(result.expireSeconds)}. ` +
        `新协议要求服务端返回正整数 expireSeconds。`,
      );
    }
    const sharedKey = deriveShared(privateKey, Buffer.from(result.serverPubKey, 'base64'));
    const now = Date.now();
    const sess = {
      sessionId: result.sessionId,
      sharedKey,
      createdAt: now,
      expiresAt: now + expireSeconds * 1000,
      expireSeconds,
    };
    sessionStore.set(key, sess);
    console.log(
      `[handshake] OK key=${key.slice(0, 8)} sessionId=${sess.sessionId} shared=${sharedKey.toString('hex').slice(0, 16)} ttl=${expireSeconds}s`,
    );
    return sess;
  })();

  handshakeInflight.set(key, p);
  return p.finally(() => handshakeInflight.delete(key));
}

// ==================== 路径处理 ====================

function routeProfile(urlPath) {
  const u = new URL(urlPath, 'http://_');
  const m = u.pathname.match(/^\/(kiti|cava)(\/.*)?$/);
  if (!m) return null;
  return {
    profileName: m[1],
    targetPath: (m[2] || '/') + u.search,
  };
}

// ==================== 业务 handler ====================

async function handleManualHandshake(req, _body, res, config) {
  const profileHeaders = withProfileDefaultHeaders(req.headers, config);
  const sess = await ensureSession(profileHeaders, config, { force: true });
  const key = buildSessionCacheKey(profileHeaders, config);
  sendJson(res, 200, {
    ok: true,
    profile: config.profile,
    sessionId: sess.sessionId,
    sharedKeyPreview: sess.sharedKey.toString('hex').slice(0, 16),
    createdAt: sess.createdAt,
    cacheKey: key.slice(0, 8),
  });
}

async function handleForward(req, body, res, targetPath, config) {
  const pairId = makePairId();
  const t0 = Date.now();
  const displayPath = displayPathForLog(targetPath, config);
  const displayPathOnly = displayPath.split('?')[0];
  const profileHeaders = withProfileDefaultHeaders(req.headers, config);

  const session = await ensureSession(profileHeaders, config);
  const cacheKey = buildSessionCacheKey(profileHeaders, config);

  // 客户端发的是明文 body（可以是 JSON、可以是空）
  const plaintext = body && body.length ? body : Buffer.from('{}');

  // 记录明文 REQ（空 body 不落盘/不进 buffer，避免一堆 "{}" 噪音）
  const reqPretty = body && body.length ? prettyPlaintext(plaintext) : null;
  if (reqPretty) writePlaintextFile(pairId, 'REQ', displayPathOnly, reqPretty.text);

  const iv = crypto.randomBytes(config.ivLen);
  const ct = aesGcmEncrypt(session.sharedKey, iv, plaintext);

  // 新协议：body 只有 data，sign 走 X-Session-Sign 头
  const wrapped = { data: packIvCt(iv, ct) };

  // 新协议：Content-Type 改成 application/json，但用 origin-type 保留原始类型
  // 例：Content-Type: application/json; charset=utf-8; origin-type="application/x-www-form-urlencoded"
  // 没有原始 Content-Type（如 GET 或客户端没带）就退化为纯 application/json。
  const originCt = (req.headers['content-type'] || '').trim();
  const outgoingCt = originCt
    ? `application/json; charset=utf-8; origin-type="${originCt}"`
    : 'application/json; charset=utf-8';

  const headersForSign = {
    ...profileHeaders,
    'content-type': outgoingCt,
    [config.sessionHeaderName]: session.sessionId,
  };
  headersForSign[config.signHeaderName] = computeSign(headersForSign, session.sharedKey, config);

  const upstreamHeaders = buildFwdHeaders(headersForSign, {
    'content-type': outgoingCt,
    [config.sessionHeaderName]: session.sessionId,
    [config.signHeaderName]: headersForSign[config.signHeaderName],
  });

  const upstreamPath = upstreamPathForTarget(targetPath, config);
  const upstream = await forwardUpstream(
    config,
    req.method,
    upstreamPath,
    upstreamHeaders,
    Buffer.from(JSON.stringify(wrapped)),
  );

  // 透传状态码 + 上游 header（剥掉传输/编码相关的）
  const respHeaders = {};
  for (const [k, v] of Object.entries(upstream.headers)) {
    if (!SKIP_RESP_HEADERS.has(k.toLowerCase())) respHeaders[k] = v;
  }

  // 上游可能强制 gzip/br/deflate，不解压的话 JSON parse 必挂
  const rawBody = maybeDecompress(upstream.body, upstream.headers);

  // 解密：原地把 data 字段替换为明文 JSON / 字符串
  const upJson = safeJsonParse(rawBody);
  let outBody;
  let respPretty = null;
  let decryptOk = null;   // true / false / null(不是加密结构)
  let decryptErr;
  // 解密失败必须显式改成 5xx，不能让 Apifox 断言把 200 + __decrypt_error 判成功。
  let statusOverride = null;

  if (upJson && typeof upJson.data === 'string' && upJson.data.length > config.ivB64Len) {
    try {
      const { iv: rIv, ct: rCt } = splitIvCt(upJson.data);
      const pt = aesGcmDecrypt(session.sharedKey, rIv, rCt);
      const ptText = pt.toString('utf8');
      try { upJson.data = JSON.parse(ptText); }
      catch { upJson.data = ptText; }
      respPretty = prettyPlaintext(pt);
      decryptOk = true;
      console.log(`[resp] ${req.method} ${displayPathOnly} pair=${pairId} decrypted ok`);
      outBody = Buffer.from(JSON.stringify(upJson));
      respHeaders['content-type'] = 'application/json; charset=utf-8';
    } catch (e) {
      decryptOk = false;
      decryptErr = e.message;
      console.error(`[resp] pair=${pairId} decrypt failed: ${e.message}`);
      statusOverride = 502;
      const errBody = {
        error: 'mitm decrypt failed',
        detail: e.message,
        pairId,
        upstreamStatus: upstream.statusCode || 200,
        upstreamBody: upJson,
      };
      outBody = Buffer.from(JSON.stringify(errBody));
      respHeaders['content-type'] = 'application/json; charset=utf-8';
      respHeaders['x-mitm-error'] = 'decrypt-failed';
      respPretty = prettyPlaintext(outBody);
    }
  } else {
    // 不是 {data: ...} 结构，原样透传（注意：这里用已解压后的 rawBody，不再是压缩字节）
    // 这种情况通常是 4xx/5xx 错误页；也作为明文 RESP 记录进 buffer，方便 QA 看错误详情
    outBody = rawBody;
    if (rawBody && rawBody.length) respPretty = prettyPlaintext(rawBody);
  }

  // 只有"真的解密到明文"才算 RESP 落盘；未解密的错误页不污染 Python 侧格式一致性
  if (decryptOk === true && respPretty) {
    writePlaintextFile(pairId, 'RESP', displayPathOnly, respPretty.text);
  }

  const finalStatus = statusOverride || upstream.statusCode || 200;
  res.writeHead(finalStatus, respHeaders);
  res.end(outBody);

  // 无论是否解密成功都入 buffer，让 QA 能在 /__last 看到失败原因
  recordPair({
    id: pairId,
    ts: new Date().toISOString(),
    method: req.method,
    path: displayPathOnly,
    upstreamPath: upstreamPath.split('?')[0],
    status: finalStatus,
    durationMs: Date.now() - t0,
    sessionId: session.sessionId,
    cacheKey: cacheKey.slice(0, 8),
    decryptOk,
    decryptErr,
    req: reqPretty ? capForRecord(reqPretty) : null,
    resp: respPretty ? capForRecord(respPretty) : null,
  });
}

// ==================== HTTP server ====================

const server = http.createServer(async (req, res) => {
  const t0 = Date.now();
  let body;
  try { body = await readReqBody(req); }
  catch (e) { sendJson(res, 400, { error: `read body failed: ${e.message}` }); return; }

  try {
    console.log(`[req] ${req.method} ${req.url} body=${body.length}B`);

    // -------- 管理接口（始终在根路径） --------
    if (req.url === '/__health' && req.method === 'GET') {
      return sendJson(res, 200, {
        ok: true,
        routes: {
          kiti: {
            target: PROFILE_CONFIGS.kiti.targetBase,
            handshakePath: PROFILE_CONFIGS.kiti.handshakePath,
            sessionHeader: PROFILE_CONFIGS.kiti.sessionHeaderName,
            signHeader: PROFILE_CONFIGS.kiti.signHeaderName,
            obfuscateUpstreamPaths: PROFILE_CONFIGS.kiti.obfuscateUpstreamPaths,
          },
          cava: {
            target: PROFILE_CONFIGS.cava.targetBase,
            handshakePath: PROFILE_CONFIGS.cava.handshakePath,
            sessionHeader: PROFILE_CONFIGS.cava.sessionHeaderName,
            signHeader: PROFILE_CONFIGS.cava.signHeaderName,
            obfuscateUpstreamPaths: PROFILE_CONFIGS.cava.obfuscateUpstreamPaths,
          },
        },
        logDir: CONFIG.logToFile ? CONFIG.logDir : '(disabled)',
        lastBuffer: { size: lastBuffer.length, cap: CONFIG.lastBufferSize },
      });
    }
    // GET /__last[?limit=N][&full=1]
    //   默认返回摘要（body 截断到 200 字符预览），full=1 返回完整明文
    //   limit 缺省 = 全部；最新的在最前
    if (req.url.startsWith('/__last') && req.method === 'GET') {
      const u = new URL(req.url, 'http://_');
      const full = u.searchParams.get('full') === '1';
      const limit = Math.max(
        1,
        Math.min(lastBuffer.length, Number(u.searchParams.get('limit')) || lastBuffer.length),
      );
      const tail = lastBuffer.slice(-limit).reverse();
      const items = full ? tail : tail.map(briefEntry);
      return sendJson(res, 200, {
        count: items.length,
        bufferSize: CONFIG.lastBufferSize,
        logDir: CONFIG.logToFile ? CONFIG.logDir : '(disabled)',
        hint: full ? undefined : 'add ?full=1 to see full plaintext bodies',
        items,
      });
    }
    if (req.url === '/__last' && req.method === 'DELETE') {
      const n = lastBuffer.length;
      lastBuffer.length = 0;
      return sendJson(res, 200, { ok: true, cleared: n });
    }
    if (req.url === '/__session' && req.method === 'GET') {
      sweepExpiredSessions();  // 让 QA 看到的是瘦身后的真实状态
      const now = Date.now();
      const list = [];
      for (const [k, s] of sessionStore.entries()) {
        list.push({
          cacheKey: k.slice(0, 8),
          sessionId: s.sessionId,
          createdAt: s.createdAt,
          ageSec: Math.floor((now - s.createdAt) / 1000),
          expiresAt: s.expiresAt,
          expireSeconds: s.expireSeconds,
          remainSec: Math.max(0, Math.floor((s.expiresAt - now) / 1000)),
          expired: !isSessionFresh(s),
          sharedKeyPreview: s.sharedKey.toString('hex').slice(0, 16),
        });
      }
      return sendJson(res, 200, { count: list.length, sessions: list });
    }
    if (req.url === '/__session' && req.method === 'DELETE') {
      const n = sessionStore.size;
      sessionStore.clear();
      return sendJson(res, 200, { ok: true, cleared: n });
    }

    // -------- 业务路由 --------
    const routed = routeProfile(req.url);
    if (routed === null) {
      sendJson(res, 404, {
        error: 'path not under /kiti or /cava',
        hint: 'use /__health, /__session, /__last, or call /kiti/<path> or /cava/<path>',
      });
      return;
    }

    const config = PROFILE_CONFIGS[routed.profileName];
    const targetPath = routed.targetPath;
    const pathOnly = targetPath.split('?')[0];

    if (pathOnly === config.handshakePath) {
      await handleManualHandshake(req, body, res, config);
    } else {
      await handleForward(req, body, res, targetPath, config);
    }
  } catch (e) {
    console.error('[err]', e);
    sendJson(res, 500, { error: e.message, stack: e.stack });
  } finally {
    console.log(`[req] ${req.method} ${req.url} done in ${Date.now() - t0}ms`);
  }
});

function startServer() {
  initRuntime();
  return server.listen(CONFIG.listenPort, CONFIG.listenHost, () => {
    console.log(`[ecdh-proxy] listening   http://${CONFIG.listenHost}:${CONFIG.listenPort}`);
    for (const name of ['kiti', 'cava']) {
      const cfg = PROFILE_CONFIGS[name];
      console.log(`[ecdh-proxy] /${name} target   ${cfg.targetBase}`);
      console.log(`[ecdh-proxy] /${name} hs       ${cfg.handshakePath}`);
      console.log(`[ecdh-proxy] /${name} session  ${cfg.sessionHeaderName}`);
      console.log(`[ecdh-proxy] /${name} sign     ${cfg.signHeaderName}`);
      console.log(`[ecdh-proxy] /${name} inputs   ${cfg.signInputAliases.map(a => a.join('/')).join(' + ')}`);
      console.log(`[ecdh-proxy] /${name} obf      ${cfg.obfuscateUpstreamPaths ? 'on' : 'off'}`);
    }
    console.log(`[ecdh-proxy] sess ttl    from upstream expireSeconds (strict, no fallback)`);
    console.log(`[ecdh-proxy] upstream to ${CONFIG.upstreamTimeoutMs}ms`);
    console.log(`[ecdh-proxy] log dir     ${CONFIG.logToFile ? CONFIG.logDir : '(disabled)'}`);
    console.log(`[ecdh-proxy] last buf    ${CONFIG.lastBufferSize}`);
    if (PROFILE_CONFIGS.kiti.targetBase.includes('CHANGE-ME') ||
        PROFILE_CONFIGS.cava.targetBase.includes('CHANGE-ME')) {
      console.warn('[ecdh-proxy] !! TARGET_BASE 还没设置，去 .env 改或者 export 一下');
    }
  });
}

if (require.main === module) {
  startServer();
}

module.exports = {
  server,
  startServer,
  __test: {
    createRuntimeConfig,
    createConfig,
    buildSessionAndSignHeaderAliases,
    routeProfile,
    withProfileDefaultHeaders,
    buildSessionCacheKey,
    buildFwdHeaders,
    computeSign,
    displayPathForLog,
    upstreamPathForTarget,
  },
};
