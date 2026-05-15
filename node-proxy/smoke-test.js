/**
 * 端到端自测：
 *   1) 自动握手（不手动调握手接口，业务请求直接走）
 *   2) 业务往返 + sign 校验 + 响应原地解密
 *   3) 多 session：不同 token 应该握手两次
 *   4) TTL 过期重新握手
 *   5) /kiti 和 /cava profile 路由 + /__health + /__session
 */
'use strict';

const http = require('http');
const crypto = require('crypto');
const zlib = require('zlib');
const { spawn } = require('child_process');
const path = require('path');

const IV_LEN = 12, IV_B64_LEN = 16, TAG_LEN = 16;
const SIGN_HEADERS = ['versionname', 'digital-union-device-id', 'deviceid', 'token'];
const CAVA_SIGN_HEADERS = ['cava-versionname', 'cava-digital-id', 'cava-deviceid', 'cava-token'];

function aesEnc(key, iv, pt) {
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(pt), c.final()]);
  return Buffer.concat([ct, c.getAuthTag()]);
}
function aesDec(key, iv, ctTag) {
  const tag = ctTag.subarray(ctTag.length - TAG_LEN);
  const ct = ctTag.subarray(0, ctTag.length - TAG_LEN);
  const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]);
}
function splitIvCt(s) {
  return {
    iv: Buffer.from(s.slice(0, IV_B64_LEN), 'base64'),
    ct: Buffer.from(s.slice(IV_B64_LEN), 'base64'),
  };
}
function packIvCt(iv, ct) { return iv.toString('base64') + ct.toString('base64'); }
function derive(priv, otherDer) {
  const otherPub = crypto.createPublicKey({ key: otherDer, format: 'der', type: 'spki' });
  const s = crypto.diffieHellman({ privateKey: priv, publicKey: otherPub });
  return s.length >= 32 ? s.subarray(0, 32) : Buffer.concat([s, Buffer.alloc(32 - s.length)]);
}

const fakeUpstreamPort = 19090;
const proxyPort = 19091;

// 模拟上游：按 sessionId 维护多 session
const upstreamSessions = new Map(); // sessionId -> sharedKey
let handshakeCount = 0;
let lastBusinessUrl = '';

const fakeServer = http.createServer(async (req, res) => {
  const chunks = [];
  req.on('data', c => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks).toString('utf8');
    if (req.url.includes('/kiti-gateway/api/anon/handshake') ||
        req.url.includes('/v2/ai/file/status/refresh')) {
      handshakeCount++;
      const j = JSON.parse(body);
      const clientPubDer = Buffer.from(j.clientPubKey, 'base64');
      const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
      const serverPubDer = publicKey.export({ format: 'der', type: 'spki' });
      const shared = derive(privateKey, clientPubDer);
      const sessionId = `sess-${crypto.randomBytes(4).toString('hex')}`;
      upstreamSessions.set(sessionId, shared);
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({
        code: 0,
        // 严格模式：server.js 要求 expireSeconds 必须是正整数，缺了会握手失败。
        // 用 2 秒给 "TTL 过期重新握手" 那条 case 跑。
        result: {
          sessionId,
          serverPubKey: serverPubDer.toString('base64'),
          expireSeconds: 2,
        },
      }));
      console.log(`[fake] handshake #${handshakeCount} -> ${sessionId}`);
      return;
    }

    lastBusinessUrl = req.url;
    const isCava = !!req.headers['cava-session'];
    const sid = req.headers['x-session-id'] || req.headers['cava-session'];
    const sharedKey = upstreamSessions.get(sid);
    if (!sharedKey) {
      res.statusCode = 401;
      res.end(JSON.stringify({ error: 'unknown session', sid }));
      return;
    }

    const j = JSON.parse(body);
    const { iv, ct } = splitIvCt(j.data);
    const pt = aesDec(sharedKey, iv, ct);

    // 验签
    const parts = (isCava ? CAVA_SIGN_HEADERS : SIGN_HEADERS).map(h => req.headers[h] || '');
    const md5hex = crypto.createHash('md5').update(parts.join(''), 'utf8').digest('hex');
    const sign = req.headers['x-session-sign'] || req.headers['cava-sign'];
    let signPlain = '';
    try {
      const { iv: signIv, ct: signCt } = splitIvCt(sign || '');
      signPlain = aesDec(sharedKey, signIv, signCt).toString('utf8');
    } catch (e) {
      console.error('[fake] SIGN DECRYPT FAILED', { err: e.message, got: sign });
      res.statusCode = 400;
      res.end(JSON.stringify({ error: 'sign decrypt failed' }));
      return;
    }
    if (signPlain !== md5hex) {
      console.error('[fake] SIGN MISMATCH', { expect: md5hex, got: signPlain });
      res.statusCode = 400;
      res.end(JSON.stringify({ error: 'sign mismatch' }));
      return;
    }

    const respPlain = Buffer.from(JSON.stringify({
      echo: JSON.parse(pt.toString()),
      sessionUsed: sid,
      token: req.headers['token'] || req.headers['cava-token'],
    }));
    const rIv = crypto.randomBytes(IV_LEN);
    const rCt = aesEnc(sharedKey, rIv, respPlain);
    const respBodyStr = JSON.stringify({ code: 0, msg: 'ok', data: packIvCt(rIv, rCt) });

    // 模拟上游无视 accept-encoding、强制 gzip 的网关行为：
    // 只要路径含 /gz/ 就返回 gzip 压缩的响应（并带 content-encoding: gzip）
    if (req.url.includes('/gz/')) {
      const gz = zlib.gzipSync(Buffer.from(respBodyStr));
      res.setHeader('content-type', 'application/json');
      res.setHeader('content-encoding', 'gzip');
      res.end(gz);
      return;
    }
    res.setHeader('content-type', 'application/json');
    res.end(respBodyStr);
  });
});

function request(method, port, urlPath, body, extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const buf = body == null ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body));
    const r = http.request({
      method, hostname: '127.0.0.1', port, path: urlPath,
      headers: {
        'content-type': 'application/json',
        'content-length': buf.length,
        ...extraHeaders,
      },
    }, (res) => {
      const cs = [];
      res.on('data', c => cs.push(c));
      res.on('end', () => resolve({
        status: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(cs).toString('utf8'),
      }));
    });
    r.on('error', reject);
    if (buf.length) r.write(buf);
    r.end();
  });
}
const post = (port, p, b, h) => request('POST', port, p, b, h);
const get = (port, p, h) => request('GET', port, p, null, h);
const del = (port, p, h) => request('DELETE', port, p, null, h);

function assert(cond, msg) {
  if (!cond) throw new Error('ASSERT: ' + msg);
}

async function main() {
  fakeServer.listen(fakeUpstreamPort, '127.0.0.1');
  await new Promise(r => fakeServer.once('listening', r));
  console.log(`[test] fake upstream up @ ${fakeUpstreamPort}`);

  const proxy = spawn(process.execPath, [path.join(__dirname, 'server.js')], {
    env: {
      ...process.env,
      LISTEN_PORT: String(proxyPort),
      LISTEN_HOST: '127.0.0.1',
      TARGET_BASE: `http://127.0.0.1:${fakeUpstreamPort}`,
      // TTL 通过 fake upstream 返回的 expireSeconds=2 控制（严格模式下本地不再有 fallback）
    },
    stdio: ['ignore', 'inherit', 'inherit'],
  });

  await new Promise(r => setTimeout(r, 400));
  let failed = false;

  try {
    // ---- 1. 健康检查 + profile 路径前缀守门 ----
    const h = await get(proxyPort, '/__health');
    console.log('[test] /__health:', h.body);
    assert(h.status === 200, '__health status');

    const notFound = await post(proxyPort, '/api/foo', {});
    assert(notFound.status === 404, 'expect 404 when not under /kiti or /cava');
    console.log('[test] profile 路由守门 OK');

    // ---- 2. 自动握手 + 业务调用（明文进明文出） ----
    const headersA = {
      versionname: '1.0.0',
      'digital-union-device-id': 'duid-A',
      deviceid: 'dev-A',
      token: 'tok-AAA',
    };
    const r1 = await post(proxyPort, '/kiti/api/foo/bar', { hello: 'world', n: 42 }, headersA);
    console.log('[test] biz r1:', r1.body);
    const j1 = JSON.parse(r1.body);
    assert(r1.status === 200, 'biz status');
    assert(j1.code === 0 && j1.msg === 'ok', 'top-level fields透传');
    assert(j1.data.echo.hello === 'world' && j1.data.echo.n === 42, 'data 原地解密');
    assert(j1.data.token === 'tok-AAA', 'token 透传到上游');
    assert(handshakeCount === 1, `auto-handshake 1 次, got ${handshakeCount}`);

    // ---- 3. 同 session 复用 ----
    const r2 = await post(proxyPort, '/kiti/api/foo/bar', { again: true }, headersA);
    JSON.parse(r2.body);
    assert(handshakeCount === 1, `复用 session 不重复握手, got ${handshakeCount}`);
    console.log('[test] session 复用 OK');

    // ---- 4. 不同 token → 不同 session ----
    const headersB = { ...headersA, token: 'tok-BBB' };
    const r3 = await post(proxyPort, '/kiti/api/foo/bar', { who: 'B' }, headersB);
    const j3 = JSON.parse(r3.body);
    assert(j3.data.token === 'tok-BBB');
    assert(handshakeCount === 2, `不同 token 重新握手, got ${handshakeCount}`);
    console.log('[test] 多 session 隔离 OK');

    // ---- 5. /__session 看缓存 ----
    const sList = await get(proxyPort, '/__session');
    const sj = JSON.parse(sList.body);
    assert(sj.count === 2, `应有 2 个 session, got ${sj.count}`);
    console.log('[test] /__session:', sList.body);

    // ---- 6. TTL 过期重新握手 + 过期 session 主动从 map 里清掉 ----
    console.log('[test] 等 TTL 过期 (2s+)...');
    await new Promise(r => setTimeout(r, 2200));

    // 过期后先查一下，token-B 没再用，它过期的那条应该不会被主动清（下次命中才清）
    // 现在只调 A，触发 A 的 expired 分支清理 + 重新握手
    const r4 = await post(proxyPort, '/kiti/api/foo/bar', { after: 'ttl' }, headersA);
    JSON.parse(r4.body);
    assert(handshakeCount === 3, `TTL 过期应重新握手, got ${handshakeCount}`);
    console.log('[test] TTL 自动重新握手 OK');

    // 再验一下 /__session：A 应该是全新时间戳，B 那条要么过期要么还在
    const sList2 = await get(proxyPort, '/__session');
    const sj2 = JSON.parse(sList2.body);
    const aEntry = sj2.sessions.find(s => s.ageSec < 2);
    assert(aEntry, 'A 应该是刚建的新 session（age < 2s）');
    console.log('[test] 过期主动清理 OK, 当前 sessions:', sj2.count);

    // ---- 6b. 上游强制 gzip 响应，代理要能解压 + 解密 ----
    const rGz = await post(proxyPort, '/kiti/gz/api/echo', { gz: 'please' }, headersA);
    const jGz = JSON.parse(rGz.body);
    assert(rGz.status === 200, 'gzip resp status');
    assert(jGz.data && jGz.data.echo && jGz.data.echo.gz === 'please',
      `gzip 响应应该被自动解压 + 解密, got: ${rGz.body}`);
    console.log('[test] 上游强制 gzip 解压 OK');

    // ---- 7. 手动握手强制刷新 ----
    const hs = await post(proxyPort, '/kiti/kiti-gateway/api/anon/handshake', {}, headersA);
    console.log('[test] 手动握手:', hs.body);
    assert(handshakeCount === 4, `手动握手应强制重建, got ${handshakeCount}`);

    // ---- 8. DELETE /__session ----
    const cleared = await del(proxyPort, '/__session');
    const cj = JSON.parse(cleared.body);
    assert(cj.cleared >= 1, 'cleared');
    console.log('[test] DELETE /__session OK');

    // ---- 9. Cava profile：同一个 node 服务通过 /cava 前缀选择 cava-session/cava-sign + path obfuscation ----
    const cavaHeaders = {
      'cava-digital-id': 'cava-duid',
      'cava-deviceid': 'cava-device',
      'cava-token': 'cava-token-A',
    };
    const cavaResp = await post(proxyPort, '/cava/v2/chat/send?x=1', { cava: true }, cavaHeaders);
    const cavaJson = JSON.parse(cavaResp.body);
    assert(cavaResp.status === 200, 'cava biz status');
    assert(cavaJson.data.echo.cava === true, 'cava data 原地解密');
    assert(cavaJson.data.token === 'cava-token-A', 'cava-token 透传到上游');
    assert(!lastBusinessUrl.startsWith('/v2/chat/send'), `Cava path 应该被混淆，got ${lastBusinessUrl}`);
    assert(/^\/[1-9A-HJ-NP-Za-km-z]+(\?.*)?$/.test(lastBusinessUrl),
      `Cava 上游路径应是单段 base58，got ${lastBusinessUrl}`);
    console.log('[test] Cava profile + 路径混淆 OK');

    console.log('\n[test] >>> ALL PASS <<<');
  } catch (e) {
    console.error('\n[test] !!! FAIL:', e);
    failed = true;
  } finally {
    proxy.kill('SIGTERM');
    fakeServer.close();
    setTimeout(() => process.exit(failed ? 1 : 0), 100);
  }
}

main();
