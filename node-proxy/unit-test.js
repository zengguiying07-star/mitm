'use strict';

const assert = require('assert');
const crypto = require('crypto');

const server = require('./server.js');
const t = server.__test;

function decryptPackedSign(packed, key) {
  const iv = Buffer.from(packed.slice(0, 16), 'base64');
  const ctWithTag = Buffer.from(packed.slice(16), 'base64');
  const tag = ctWithTag.subarray(ctWithTag.length - 16);
  const ct = ctWithTag.subarray(0, ctWithTag.length - 16);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
}

function testKitiSignDefaults() {
  const cfg = t.createConfig({}, 'kiti');
  const key = Buffer.alloc(32, 0x73);
  const headers = {
    versionname: '3.24.0',
    'digital-union-device-id': 'digital',
    deviceid: 'device',
    token: 'token',
  };

  const sign = t.computeSign(headers, key, cfg);
  const recovered = decryptPackedSign(sign, key);

  assert.equal(cfg.sessionHeaderName, 'x-session-id');
  assert.equal(cfg.signHeaderName, 'x-session-sign');
  assert.equal(
    recovered,
    crypto.createHash('md5').update('3.24.0digitaldevicetoken').digest('hex'),
  );
}

function testCavaProfileDefaultsAndSignAliases() {
  const cfg = t.createConfig({}, 'cava');
  const headers = t.withProfileDefaultHeaders({
    'cava-digital-id': 'digital',
    'cava-deviceid': 'device',
    'cava-token': 'token',
  }, cfg);
  const key = Buffer.alloc(32, 0x63);

  const sign = t.computeSign(headers, key, cfg);
  const recovered = decryptPackedSign(sign, key);

  assert.equal(cfg.sessionHeaderName, 'cava-session');
  assert.equal(cfg.signHeaderName, 'cava-sign');
  assert.equal(headers['cava-versionname'], '3.40.0');
  assert.equal(
    recovered,
    crypto.createHash('md5').update('3.40.0digitaldevicetoken').digest('hex'),
  );
}

function testCavaPathObfuscationRoundTrip() {
  const cfg = t.createConfig({}, 'cava');
  const upstream = t.upstreamPathForTarget('/v2/chat/send?x=1', cfg);

  assert.notEqual(upstream, '/v2/chat/send?x=1');
  assert.match(upstream, /^\/[1-9A-HJ-NP-Za-km-z]+[?]x=1$/);
  assert.equal(t.displayPathForLog(upstream, cfg), '/v2/chat/send?x=1');
}

function testForcedProfilesIgnoreStaleGlobalProtocolOverrides() {
  const staleEnv = {
    HANDSHAKE_PATH: '/legacy/handshake',
    SESSION_HEADER_NAME: 'legacy-session',
    SIGN_HEADER_NAME: 'legacy-sign',
    SIGN_HEADER_ORDER: 'legacy-a,legacy-b',
    OBFUSCATE_UPSTREAM_PATHS: '0',
  };

  const kitiCfg = t.createConfig(staleEnv, 'kiti');
  const cavaCfg = t.createConfig(staleEnv, 'cava');

  assert.equal(kitiCfg.handshakePath, '/kiti-gateway/api/anon/handshake');
  assert.equal(kitiCfg.sessionHeaderName, 'x-session-id');
  assert.equal(kitiCfg.signHeaderName, 'x-session-sign');
  assert.deepEqual(kitiCfg.signInputAliases, [
    ['versionname'],
    ['digital-union-device-id'],
    ['deviceid'],
    ['token'],
  ]);
  assert.equal(kitiCfg.obfuscateUpstreamPaths, false);

  assert.equal(cavaCfg.handshakePath, '/v2/ai/file/status/refresh');
  assert.equal(cavaCfg.sessionHeaderName, 'cava-session');
  assert.equal(cavaCfg.signHeaderName, 'cava-sign');
  assert.deepEqual(cavaCfg.signInputAliases, [
    ['cava-versionname', 'versionname'],
    ['cava-digital-id', 'digital-union-device-id'],
    ['cava-deviceid', 'deviceid'],
    ['cava-token', 'token'],
  ]);
  assert.equal(cavaCfg.obfuscateUpstreamPaths, true);
}

function testRuntimeConfigIgnoresStaleProfile() {
  const cfg = t.createRuntimeConfig({
    PROFILE: 'legacy-unknown',
    LISTEN_HOST: '127.0.0.2',
    LISTEN_PORT: '18888',
  });

  assert.equal(cfg.listenHost, '127.0.0.2');
  assert.equal(cfg.listenPort, 18888);
  assert.equal(cfg.ivLen, 12);
}

function testProfileConfigRequiresExplicitProfile() {
  assert.throws(
    () => t.createConfig({ PROFILE: 'kiti' }),
    /unknown profile=undefined/,
  );
  assert.throws(
    () => t.createConfig({}, 'legacy-unknown'),
    /unknown profile=legacy-unknown/,
  );
}

function testProfileHelpersRequireProfileConfig() {
  assert.throws(
    () => t.withProfileDefaultHeaders({}),
    /profile config required/,
  );
  assert.throws(
    () => t.buildSessionCacheKey({}),
    /profile config required/,
  );
  assert.throws(
    () => t.computeSign({}, Buffer.alloc(32)),
    /profile config required/,
  );
}

function testForcedProfilesAcceptScopedProtocolOverrides() {
  const cfg = t.createConfig({
    CAVA_HANDSHAKE_PATH: '/scoped/cava/handshake',
    CAVA_SESSION_HEADER_NAME: 'scoped-cava-session',
    CAVA_SIGN_HEADER_NAME: 'scoped-cava-sign',
    CAVA_SIGN_HEADER_ORDER: 'cava-versionname,cava-token',
    CAVA_OBFUSCATE_UPSTREAM_PATHS: '0',
  }, 'cava');

  assert.equal(cfg.handshakePath, '/scoped/cava/handshake');
  assert.equal(cfg.sessionHeaderName, 'scoped-cava-session');
  assert.equal(cfg.signHeaderName, 'scoped-cava-sign');
  assert.deepEqual(cfg.signInputAliases, [['cava-versionname'], ['cava-token']]);
  assert.equal(cfg.obfuscateUpstreamPaths, false);
}

function testLocalPathPrefixSelectsProfileAndTargetPath() {
  assert.deepEqual(
    t.routeProfile('/kiti/api/foo?x=1'),
    { profileName: 'kiti', targetPath: '/api/foo?x=1' },
  );
  assert.deepEqual(
    t.routeProfile('/cava/v2/chat/send'),
    { profileName: 'cava', targetPath: '/v2/chat/send' },
  );
  assert.equal(t.routeProfile('/api/foo'), null);
}

function testSessionCacheKeyIncludesProfile() {
  const headers = {
    versionname: '3.24.0',
    'digital-union-device-id': 'digital',
    deviceid: 'device',
    token: 'token',
  };
  const kitiCfg = t.createConfig({}, 'kiti');
  const cavaCfg = t.createConfig({}, 'cava');

  assert.notEqual(
    t.buildSessionCacheKey(headers, kitiCfg),
    t.buildSessionCacheKey(headers, cavaCfg),
  );
}

function testForwardHeadersStripStaleSessionAndSignAliases() {
  const out = t.buildFwdHeaders({
    host: 'local.test',
    'x-session-id': 'old-kiti-session',
    'x-session-sign': 'old-kiti-sign',
    'cava-session': 'old-cava-session',
    'cava-sign': 'old-cava-sign',
    token: 'keep-token',
  }, {
    'cava-session': 'new-cava-session',
    'cava-sign': 'new-cava-sign',
  });

  assert.equal(out['x-session-id'], undefined);
  assert.equal(out['x-session-sign'], undefined);
  assert.equal(out['cava-session'], 'new-cava-session');
  assert.equal(out['cava-sign'], 'new-cava-sign');
  assert.equal(out.token, 'keep-token');
}

function testForwardHeadersStripScopedSessionAndSignAliases() {
  const env = {
    KITI_SESSION_HEADER_NAME: 'kiti-custom-session',
    KITI_SIGN_HEADER_NAME: 'kiti-custom-sign',
    CAVA_SESSION_HEADER_NAME: 'cava-custom-session',
    CAVA_SIGN_HEADER_NAME: 'cava-custom-sign',
  };
  const aliases = t.buildSessionAndSignHeaderAliases({
    kiti: t.createConfig(env, 'kiti'),
    cava: t.createConfig(env, 'cava'),
  });

  const out = t.buildFwdHeaders({
    'x-session-id': 'old-built-in-kiti-session',
    'x-session-sign': 'old-built-in-kiti-sign',
    'cava-session': 'old-built-in-cava-session',
    'cava-sign': 'old-built-in-cava-sign',
    'kiti-custom-session': 'old-custom-kiti-session',
    'kiti-custom-sign': 'old-custom-kiti-sign',
    'cava-custom-session': 'old-custom-cava-session',
    'cava-custom-sign': 'old-custom-cava-sign',
    token: 'keep-token',
  }, {
    'cava-custom-session': 'new-cava-session',
    'cava-custom-sign': 'new-cava-sign',
  }, aliases);

  assert.equal(out['x-session-id'], undefined);
  assert.equal(out['x-session-sign'], undefined);
  assert.equal(out['cava-session'], undefined);
  assert.equal(out['cava-sign'], undefined);
  assert.equal(out['kiti-custom-session'], undefined);
  assert.equal(out['kiti-custom-sign'], undefined);
  assert.equal(out['cava-custom-session'], 'new-cava-session');
  assert.equal(out['cava-custom-sign'], 'new-cava-sign');
  assert.equal(out.token, 'keep-token');
}

testKitiSignDefaults();
testCavaProfileDefaultsAndSignAliases();
testCavaPathObfuscationRoundTrip();
testForcedProfilesIgnoreStaleGlobalProtocolOverrides();
testRuntimeConfigIgnoresStaleProfile();
testProfileConfigRequiresExplicitProfile();
testProfileHelpersRequireProfileConfig();
testForcedProfilesAcceptScopedProtocolOverrides();
testLocalPathPrefixSelectsProfileAndTargetPath();
testSessionCacheKeyIncludesProfile();
testForwardHeadersStripStaleSessionAndSignAliases();
testForwardHeadersStripScopedSessionAndSignAliases();

console.log('[unit] node-proxy profile helpers OK');
