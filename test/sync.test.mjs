import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
    PROTOCOL_VERSION,
    PAIR_MAX_ATTEMPTS,
    RPC_MAX_SKEW_MS,
    EXCLUDED_DIR_NAMES,
    DEVICE_LOCAL_TOP_SETTINGS_KEYS,
    DEVICE_LOCAL_POWER_USER_KEYS,
} from '../src/constants.js';
import {
    generateIdentity,
    computeDeviceId,
    generatePairSecret,
    normalizePairSecret,
    computePairProof,
    verifyHexMac,
    derivePairKey,
    encryptEnvelope,
    decryptEnvelope,
    createNonceCache,
    buildInviteUri,
    parseInviteUri,
    sha256Hex,
    validateHost,
    validatePort,
} from '../src/crypto.js';
import {
    normalizeVC,
    incrementVC,
    mergeVC,
    compareVC,
    isEmptyVC,
} from '../src/version-vector.js';
import {
    canonicalizeJson,
    isDeviceLocalPowerUserKey,
    projectSettingsForSync,
    mergeIncomingSettings,
} from '../src/settings-filter.js';
import { planSync } from '../src/diff.js';
import {
    SyncStore,
    isAllowedRelPath,
    resolveSafePath,
} from '../src/store.js';
import { PeerServer } from '../src/peer-server.js';
import {
    pairWithPeer,
    pingPeer,
    syncWithPeer,
    verifyPeerAtAddress,
} from '../src/peer-client.js';
import {
    LanDiscovery,
    isPrivateLanIpv4,
    computeSubnetBroadcast,
} from '../src/discovery.js';
import { AutoSyncController } from '../src/auto-sync.js';
import { createLocalApiHandler } from '../src/local-api.js';
import * as serverPlugin from '../server-plugin/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

function makeTempDir(t, prefix = 'sbsync-test-') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    t.after(() => {
        fs.rmSync(dir, { recursive: true, force: true });
    });
    return dir;
}

function writeRelFile(dataRoot, relPath, content) {
    const absPath = path.join(dataRoot, ...relPath.split('/'));
    fs.mkdirSync(path.dirname(absPath), { recursive: true });
    if (Buffer.isBuffer(content) || content instanceof Uint8Array) {
        fs.writeFileSync(absPath, content);
    } else {
        fs.writeFileSync(absPath, content, 'utf8');
    }
    return absPath;
}

function readRelFile(dataRoot, relPath) {
    const absPath = path.join(dataRoot, ...relPath.split('/'));
    return fs.readFileSync(absPath, 'utf8');
}

function relExists(dataRoot, relPath) {
    const absPath = path.join(dataRoot, ...relPath.split('/'));
    return fs.existsSync(absPath);
}

function findFilesRecursive(dirPath) {
    const results = [];
    if (!fs.existsSync(dirPath)) {
        return results;
    }
    const stack = [dirPath];
    while (stack.length > 0) {
        const current = stack.pop();
        const entries = fs.readdirSync(current, { withFileTypes: true });
        for (const entry of entries) {
            const fullPath = path.join(current, entry.name);
            if (entry.isDirectory()) {
                stack.push(fullPath);
            } else if (entry.isFile()) {
                results.push(fullPath);
            }
        }
    }
    return results.sort();
}

function flipEncodedByte(encoded) {
    if (/^[0-9a-f]+$/i.test(encoded) && encoded.length % 2 === 0) {
        const buf = Buffer.from(encoded, 'hex');
        if (buf.length === 0) {
            return `${encoded}00`;
        }
        buf[0] ^= 0x01;
        return buf.toString('hex');
    }
    if (encoded.includes('-') || encoded.includes('_')) {
        const buf = Buffer.from(encoded, 'base64url');
        if (buf.length === 0) {
            return `${encoded}X`;
        }
        buf[0] ^= 0x01;
        return buf.toString('base64url');
    }
    const buf = Buffer.from(encoded, 'base64');
    if (buf.length === 0) {
        return `${encoded}X`;
    }
    buf[0] ^= 0x01;
    return buf.toString('base64');
}

async function createDevice(t, name, { peerServerOpts = {} } = {}) {
    const slug = name.toLowerCase().replace(/[^a-z0-9]/g, '') || 'dev';
    const dataRoot = makeTempDir(t, `sbsync-${slug}-`);
    const store = new SyncStore({ dataRoot, deviceName: name });
    await store.init();
    const server = new PeerServer({
        store,
        host: '127.0.0.1',
        port: 0,
        ...peerServerOpts,
    });
    const addr = await server.start();
    t.after(async () => {
        await server.stop();
    });
    return {
        name,
        dataRoot,
        store,
        server,
        host: '127.0.0.1',
        port: addr.port,
        deviceId: store.getIdentity().deviceId,
    };
}

async function pairDevices(clientDev, serverDev, { via = 'uri' } = {}) {
    const invite = serverDev.server.createInvite({ advertiseHost: '127.0.0.1' });
    if (via === 'shortCode') {
        await pairWithPeer({
            store: clientDev.store,
            host: '127.0.0.1',
            port: serverDev.port,
            secret: invite.shortCode,
            expectedFp: invite.fp,
            localHost: '127.0.0.1',
            localPort: clientDev.port,
        });
    } else {
        await pairWithPeer({
            store: clientDev.store,
            inviteUri: invite.uri,
            localHost: '127.0.0.1',
            localPort: clientDev.port,
        });
    }
    return invite;
}

async function sendRawRpc(fromDev, toDev, payload) {
    const identity = fromDev.store.getIdentity();
    const peer = fromDev.store.getPeer(toDev.deviceId);
    assert.ok(peer, 'Peer must be paired before sending RPC');
    const reqEnv = encryptEnvelope(peer.sessionKey, {
        from: identity.deviceId,
        to: peer.deviceId,
        ts: Date.now(),
        reqNonce: '',
        payload,
    });
    const res = await fetch(`http://${peer.host}:${peer.port}/sbsync/v1/rpc`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(reqEnv),
    });
    const body = await res.json();
    const data = decryptEnvelope(peer.sessionKey, body, identity.deviceId, reqEnv.nonce);
    return { status: res.status, data };
}

function createMockRouter() {
    const routes = new Map();
    const register = (method, routePath, handler) => {
        routes.set(`${method} ${routePath}`, handler);
    };
    return {
        get(routePath, handler) {
            register('GET', routePath, handler);
        },
        post(routePath, handler) {
            register('POST', routePath, handler);
        },
        delete(routePath, handler) {
            register('DELETE', routePath, handler);
        },
        async invoke(method, routePath, { body, user, params } = {}) {
            const key = `${method.toUpperCase()} ${routePath}`;
            const handler = routes.get(key);
            assert.ok(handler, `Expected route ${key} to be registered`);
            const response = {
                statusCode: 200,
                headers: {},
                body: null,
                writableEnded: false,
                setHeader(name, value) {
                    this.headers[name.toLowerCase()] = value;
                },
                status(code) {
                    this.statusCode = code;
                    return this;
                },
                json(payload) {
                    this.body = payload;
                    this.writableEnded = true;
                    return this;
                },
                writeHead(code, headers = {}) {
                    this.statusCode = code;
                    for (const [name, value] of Object.entries(headers)) {
                        this.headers[name.toLowerCase()] = value;
                    }
                },
                end(payload) {
                    this.body = payload ? JSON.parse(payload) : null;
                    this.writableEnded = true;
                },
            };
            const req = {
                method: method.toUpperCase(),
                path: routePath,
                body,
                user,
                params: params || {},
                readableEnded: true,
            };
            await handler(req, response);
            return response;
        },
    };
}

describe('Suite 1: crypto primitives', () => {
    it('derives deterministic deviceId from publicKey and rejects invalid keys', () => {
        const idA = generateIdentity('Desktop A');
        const idB = generateIdentity('Phone B');

        assert.match(idA.deviceId, /^[0-9a-f]{16}$/);
        assert.match(idB.deviceId, /^[0-9a-f]{16}$/);
        assert.equal(idA.deviceName, 'Desktop A');
        assert.equal(computeDeviceId(idA.publicKey), idA.deviceId);
        assert.equal(computeDeviceId(idB.publicKey), idB.deviceId);
        assert.notEqual(idA.deviceId, idB.deviceId);
        assert.throws(() => computeDeviceId(''));
        assert.throws(() => computeDeviceId('!!!not-valid-key!!!'));
    });

    it('generates distinct pair secrets/shortCodes and verifies role-bound HMAC proofs', () => {
        const pair1 = generatePairSecret();
        const pair2 = generatePairSecret();
        assert.equal(typeof pair1.secret, 'string');
        assert.ok(pair1.secret.length >= 16);
        assert.equal(typeof pair1.shortCode, 'string');
        assert.ok(pair1.shortCode.length >= 6);
        assert.notEqual(pair1.secret, pair1.shortCode);
        assert.notEqual(pair1.secret, pair2.secret);

        assert.ok(normalizePairSecret(pair1.secret).length > 0);
        assert.ok(normalizePairSecret(pair1.shortCode).length > 0);
        assert.equal(
            normalizePairSecret(`  ${pair1.shortCode}  `),
            normalizePairSecret(pair1.shortCode),
        );
        assert.equal(normalizePairSecret(''), '');
        assert.equal(normalizePairSecret('   '), '');

        const serverId = generateIdentity('Server');
        const clientId = generateIdentity('Client');
        const nonce = crypto.randomBytes(16).toString('hex');

        const clientProof = computePairProof(
            pair1.secret,
            'client',
            serverId.deviceId,
            serverId.publicKey,
            clientId.deviceId,
            clientId.publicKey,
            nonce,
        );
        const serverProof = computePairProof(
            pair1.secret,
            'server',
            serverId.deviceId,
            serverId.publicKey,
            clientId.deviceId,
            clientId.publicKey,
            nonce,
        );
        const wrongSecretProof = computePairProof(
            pair2.secret,
            'client',
            serverId.deviceId,
            serverId.publicKey,
            clientId.deviceId,
            clientId.publicKey,
            nonce,
        );
        const wrongNonceProof = computePairProof(
            pair1.secret,
            'client',
            serverId.deviceId,
            serverId.publicKey,
            clientId.deviceId,
            clientId.publicKey,
            crypto.randomBytes(16).toString('hex'),
        );

        assert.equal(verifyHexMac(clientProof, clientProof), true);
        assert.equal(verifyHexMac(serverProof, serverProof), true);
        assert.equal(verifyHexMac(clientProof, serverProof), false);
        assert.equal(verifyHexMac(clientProof, wrongSecretProof), false);
        assert.equal(verifyHexMac(clientProof, wrongNonceProof), false);
        assert.equal(verifyHexMac(clientProof, 'not-hex'), false);
        assert.equal(verifyHexMac(clientProof, clientProof.slice(0, -2)), false);
    });

    it('derives symmetric ECDH/HKDF session keys across paired identities', () => {
        const idA = generateIdentity('A');
        const idB = generateIdentity('B');
        const idC = generateIdentity('C');
        const { secret } = generatePairSecret();
        const { secret: otherSecret } = generatePairSecret();

        const keyAB = derivePairKey(idA.privateKey, idB.publicKey, secret, idA.deviceId, idB.deviceId);
        const keyBA = derivePairKey(idB.privateKey, idA.publicKey, secret, idB.deviceId, idA.deviceId);
        const keyWrongSecret = derivePairKey(
            idA.privateKey,
            idB.publicKey,
            otherSecret,
            idA.deviceId,
            idB.deviceId,
        );
        const keyAC = derivePairKey(idA.privateKey, idC.publicKey, secret, idA.deviceId, idC.deviceId);

        assert.equal(typeof keyAB, 'string');
        assert.ok(keyAB.length >= 32);
        assert.equal(keyAB, keyBA);
        assert.notEqual(keyAB, keyWrongSecret);
        assert.notEqual(keyAB, keyAC);
    });

    it('enforces AES-256-GCM integrity, AAD binding, reqNonce binding, and timestamp skew', () => {
        const idA = generateIdentity('A');
        const idB = generateIdentity('B');
        const idC = generateIdentity('C');
        const { secret } = generatePairSecret();
        const keyAB = derivePairKey(idA.privateKey, idB.publicKey, secret, idA.deviceId, idB.deviceId);
        const keyBA = derivePairKey(idB.privateKey, idA.publicKey, secret, idB.deviceId, idA.deviceId);
        const keyAC = derivePairKey(idA.privateKey, idC.publicKey, secret, idA.deviceId, idC.deviceId);

        const payload = { op: 'manifest', count: 7, nested: { ok: true } };
        const reqNonce = 'req-nonce-abcdef0123456789';
        const env = encryptEnvelope(keyAB, {
            from: idA.deviceId,
            to: idB.deviceId,
            ts: Date.now(),
            reqNonce,
            payload,
        });

        assert.equal(env.v, 1);
        assert.equal(env.from, idA.deviceId);
        assert.equal(env.to, idB.deviceId);
        assert.equal(typeof env.nonce, 'string');

        const decrypted = decryptEnvelope(keyBA, env, idB.deviceId, reqNonce);
        assert.deepEqual(decrypted, payload);

        // Wrong key
        assert.throws(() => decryptEnvelope(keyAC, env, idB.deviceId, reqNonce));

        // AAD & header mismatches
        assert.throws(() => decryptEnvelope(keyBA, env, idA.deviceId, reqNonce));
        assert.throws(() => decryptEnvelope(keyBA, env, idB.deviceId, 'wrong-req-nonce'));
        assert.throws(() => decryptEnvelope(
            keyBA,
            { ...env, reqNonce: 'tampered-req-nonce' },
            idB.deviceId,
            'tampered-req-nonce',
        ));
        assert.throws(() => decryptEnvelope(keyBA, { ...env, from: idC.deviceId }, idB.deviceId, reqNonce));
        assert.throws(() => decryptEnvelope(keyBA, { ...env, to: idC.deviceId }, idC.deviceId, reqNonce));
        assert.throws(() => decryptEnvelope(keyBA, { ...env, ts: env.ts + 1 }, idB.deviceId, reqNonce));
        assert.throws(() => decryptEnvelope(
            keyBA,
            { ...env, nonce: flipEncodedByte(env.nonce) },
            idB.deviceId,
            reqNonce,
        ));

        // Ciphertext / tag / IV tampering
        const headerKeys = new Set(['v', 'from', 'to', 'ts', 'nonce', 'reqNonce']);
        const cryptoFields = Object.keys(env).filter(
            (key) => !headerKeys.has(key) && typeof env[key] === 'string' && env[key].length > 0,
        );
        assert.ok(cryptoFields.length >= 1, 'Envelope should contain encrypted payload fields');
        for (const field of cryptoFields) {
            const mutated = flipEncodedByte(env[field]);
            assert.notEqual(mutated, env[field]);
            assert.throws(
                () => decryptEnvelope(keyBA, { ...env, [field]: mutated }, idB.deviceId, reqNonce),
                `Tampering with ${field} must fail authentication`,
            );
        }

        // Timestamp skew rejection (past and future)
        const pastEnv = encryptEnvelope(keyAB, {
            from: idA.deviceId,
            to: idB.deviceId,
            ts: Date.now() - RPC_MAX_SKEW_MS - 60_000,
            reqNonce: '',
            payload: { op: 'ping' },
        });
        assert.throws(() => decryptEnvelope(keyBA, pastEnv, idB.deviceId));

        const futureEnv = encryptEnvelope(keyAB, {
            from: idA.deviceId,
            to: idB.deviceId,
            ts: Date.now() + RPC_MAX_SKEW_MS + 60_000,
            reqNonce: '',
            payload: { op: 'ping' },
        });
        assert.throws(() => decryptEnvelope(keyBA, futureEnv, idB.deviceId));
    });

    it('rejects nonce replays and fails closed when capacity is reached', async () => {
        const cache = createNonceCache(3, 60_000);
        assert.equal(cache.checkAndAdd('peer1:n1'), true);
        assert.equal(cache.checkAndAdd('peer1:n1'), false);
        assert.equal(cache.checkAndAdd('peer1:n2'), true);
        assert.equal(cache.checkAndAdd('peer1:n3'), true);
        assert.equal(cache.checkAndAdd('peer1:n4'), false);

        const shortCache = createNonceCache(2, 25);
        assert.equal(shortCache.checkAndAdd('a'), true);
        assert.equal(shortCache.checkAndAdd('b'), true);
        assert.equal(shortCache.checkAndAdd('c'), false);
        await new Promise((resolve) => setTimeout(resolve, 45));
        assert.equal(shortCache.checkAndAdd('c'), true);
    });

    it('builds and validates sbsync:// invite URIs, hosts, and ports', () => {
        const idA = generateIdentity('Desktop A');
        const { secret } = generatePairSecret();
        const uri = buildInviteUri({
            host: '192.168.1.42',
            port: 18443,
            fp: idA.deviceId,
            secret,
            name: 'Desktop A',
        });
        assert.ok(uri.startsWith('sbsync://'));

        const parsed = parseInviteUri(uri);
        assert.equal(parsed.host, '192.168.1.42');
        assert.equal(parsed.port, 18443);
        assert.equal(parsed.fp, idA.deviceId);
        assert.equal(parsed.secret, secret);

        // Wrong protocol
        assert.throws(() => parseInviteUri(uri.replace(/^sbsync:/, 'http:')));

        // Missing secret param
        const missingSecretUrl = new URL(uri);
        let removedSecret = false;
        for (const [key, value] of [...missingSecretUrl.searchParams.entries()]) {
            if (value === secret) {
                missingSecretUrl.searchParams.delete(key);
                removedSecret = true;
            }
        }
        assert.equal(removedSecret, true);
        assert.throws(() => parseInviteUri(missingSecretUrl.toString()));

        // Invalid fingerprint param
        const badFpUrl = new URL(uri);
        let mutatedFp = false;
        for (const [key, value] of [...badFpUrl.searchParams.entries()]) {
            if (value.toLowerCase() === idA.deviceId.toLowerCase()) {
                badFpUrl.searchParams.set(key, 'not-valid-hex-fp');
                mutatedFp = true;
            }
        }
        assert.equal(mutatedFp, true);
        assert.throws(() => parseInviteUri(badFpUrl.toString()));

        // Invalid ports and malformed URIs
        const badPortHigh = new URL(uri);
        badPortHigh.searchParams.set('port', '99999');
        assert.throws(() => parseInviteUri(badPortHigh.toString()));
        const badPortZero = new URL(uri);
        badPortZero.searchParams.set('port', '0');
        assert.throws(() => parseInviteUri(badPortZero.toString()));
        assert.throws(() => parseInviteUri(''));
        assert.throws(() => parseInviteUri('not-a-uri'));
        assert.throws(() => parseInviteUri('sbsync://'));

        assert.equal(validateHost('127.0.0.1'), '127.0.0.1');
        assert.equal(validatePort(18443), 18443);
        assert.throws(() => validateHost(''));
        assert.throws(() => validateHost('http://127.0.0.1'));
        assert.throws(() => validateHost('bad host'));
        assert.throws(() => validatePort(0));
        assert.throws(() => validatePort(65536));
        assert.throws(() => validatePort('abc'));
    });
});

describe('Suite 2: store, path safety, version vectors, settings filter', () => {
    it('enforces allowlist, opt-in secrets.json, traversal, reserved names, exclusions, and symlinks', async (t) => {
        // Allowed paths
        assert.equal(isAllowedRelPath('settings.json'), true);
        assert.equal(isAllowedRelPath('characters/alice.png'), true);
        assert.equal(isAllowedRelPath('chats/Alice/session1.jsonl'), true);
        assert.equal(isAllowedRelPath('conversations/c1.json'), true);
        assert.equal(isAllowedRelPath('InChatAgents/agent1.json'), true);

        // Opt-in secrets.json
        assert.equal(isAllowedRelPath('secrets.json'), false);
        assert.equal(isAllowedRelPath('secrets.json', { includeSecrets: false }), false);
        assert.equal(isAllowedRelPath('secrets.json', { includeSecrets: true }), true);

        // Disallowed roots, traversal, absolute, backslash, control/null, Windows reserved, exclusions
        const disallowed = [
            '',
            'config.yaml',
            'unknown/file.json',
            '.sb-sync/identity.json',
            '.sb-sync/peers.json',
            '../secrets.json',
            'characters/../secrets.json',
            'characters/../../etc/passwd',
            '/etc/passwd',
            '/characters/alice.png',
            'characters/',
            'characters\\alice.png',
            'chats\\Alice\\chat.jsonl',
            'characters/alice\0.png',
            'characters/bad\nname.png',
            'characters/CON',
            'characters/con.png',
            'chats/PRN/chat.jsonl',
            'chats/AUX.json',
            'chats/NUL/chat.jsonl',
            'chats/COM1.jsonl',
            'chats/LPT9.jsonl',
            'characters/alice.sync-conflict-abcd1234-20260101T000000Z.png',
            'characters/.sb-sync-12345.tmp',
        ];
        for (const relPath of disallowed) {
            assert.equal(
                isAllowedRelPath(relPath, { includeSecrets: true }),
                false,
                `Expected ${JSON.stringify(relPath)} to be rejected`,
            );
        }
        for (const excludedDir of EXCLUDED_DIR_NAMES) {
            assert.equal(
                isAllowedRelPath(`characters/${excludedDir}/file.json`),
                false,
                `Expected excluded dir ${excludedDir} to be rejected`,
            );
        }

        // Symlinks (file + parent directory)
        const dataRoot = makeTempDir(t, 'sbsync-symlink-root-');
        const outsideDir = makeTempDir(t, 'sbsync-symlink-outside-');
        const outsideFile = path.join(outsideDir, 'escape.txt');
        fs.writeFileSync(outsideFile, 'outside-secret', 'utf8');

        writeRelFile(dataRoot, 'characters/legit.png', 'legit-bytes');
        fs.mkdirSync(path.join(dataRoot, 'chats'), { recursive: true });
        fs.symlinkSync(outsideFile, path.join(dataRoot, 'characters', 'linked-file.png'));
        fs.symlinkSync(outsideDir, path.join(dataRoot, 'chats', 'linked-dir'));

        assert.throws(
            () => resolveSafePath(dataRoot, 'characters/linked-file.png'),
            /Symlink/,
        );
        assert.throws(
            () => resolveSafePath(dataRoot, 'chats/linked-dir/escape.txt'),
            /Symlink/,
        );

        const store = new SyncStore({ dataRoot, deviceName: 'SymlinkCheck' });
        await store.init();
        const manifest = await store.buildManifest();
        assert.ok(manifest.files['characters/legit.png']);
        assert.equal(manifest.files['characters/linked-file.png'], undefined);
        assert.equal(manifest.files['chats/linked-dir/escape.txt'], undefined);
        assert.ok(
            manifest.skipped.some(
                (entry) => entry.path === 'characters/linked-file.png' && entry.reason === 'symlink',
            ),
        );
        assert.ok(
            manifest.skipped.some(
                (entry) => entry.path === 'chats/linked-dir' && entry.reason === 'symlink',
            ),
        );
        await assert.rejects(() => store.readFileSafe('characters/linked-file.png'));
        const dummyBuf = Buffer.from('overwrite', 'utf8');
        await assert.rejects(() => store.writeFileAtomic('characters/linked-file.png', dummyBuf, {
            expectedSha256: sha256Hex(dummyBuf),
        }));
    });

    it('implements normalizeVC, incrementVC, mergeVC, compareVC, and isEmptyVC', () => {
        assert.deepEqual(normalizeVC(null), {});
        assert.deepEqual(normalizeVC([1, 2]), {});
        assert.deepEqual(
            normalizeVC({
                devB: 2,
                devA: 1,
                zero: 0,
                neg: -3,
                frac: 1.5,
                str: '2',
                'bad/key': 5,
                constructor: 9,
                prototype: 9,
            }),
            { devA: 1, devB: 2 },
        );
        const protoPayload = JSON.parse('{"__proto__": 7, "okDev": 3}');
        assert.deepEqual(normalizeVC(protoPayload), { okDev: 3 });

        assert.equal(isEmptyVC({}), true);
        assert.equal(isEmptyVC({ a: 0 }), true);
        assert.equal(isEmptyVC({ a: 1 }), false);

        const vc1 = incrementVC({}, 'devA');
        assert.deepEqual(vc1, { devA: 1 });
        const vc2 = incrementVC(vc1, 'devA');
        assert.deepEqual(vc2, { devA: 2 });
        assert.deepEqual(vc1, { devA: 1 });
        const vc3 = incrementVC(vc2, 'devB');
        assert.deepEqual(vc3, { devA: 2, devB: 1 });
        assert.throws(() => incrementVC({}, '__proto__'));
        assert.throws(() => incrementVC({}, 'bad/device'));

        assert.deepEqual(
            mergeVC({ devA: 2, devB: 1 }, { devA: 1, devB: 4, devC: 3 }),
            { devA: 2, devB: 4, devC: 3 },
        );

        assert.equal(compareVC({ devA: 1, devB: 2 }, { devB: 2, devA: 1 }), 'equal');
        assert.equal(compareVC({}, {}), 'equal');
        assert.equal(compareVC({ devA: 2, devB: 1 }, { devA: 1, devB: 1 }), 'dominates');
        assert.equal(compareVC({ devA: 1, devB: 1 }, { devA: 1 }), 'dominates');
        assert.equal(compareVC({ devA: 1 }, { devA: 2 }), 'dominated');
        assert.equal(compareVC({}, { devA: 1 }), 'dominated');
        assert.equal(compareVC({ devA: 2, devB: 1 }, { devA: 1, devB: 2 }), 'concurrent');
        assert.equal(compareVC({ devA: 1 }, { devB: 1 }), 'concurrent');
    });

    it('projects and merges settings.json while stripping device-local keys and handling invalid JSON', () => {
        assert.equal(isDeviceLocalPowerUserKey('chat_width'), true);
        assert.equal(isDeviceLocalPowerUserKey('font_scale'), true);
        assert.equal(isDeviceLocalPowerUserKey('auto_swipe'), false);

        const desktopSettings = {
            z_shared: 'value',
            active_character: 'Alice',
            preset_settings: 'Creative',
            power_user: {
                chat_width: 100,
                font_scale: 1.2,
                auto_swipe: true,
            },
        };
        const phoneSettings = {
            power_user: {
                auto_swipe: true,
                font_scale: 0.85,
                chat_width: 50,
            },
            preset_settings: 'Creative',
            active_character: 'Bob',
            z_shared: 'value',
        };

        for (const topKey of DEVICE_LOCAL_TOP_SETTINGS_KEYS) {
            desktopSettings[topKey] = `desktop-${topKey}`;
            phoneSettings[topKey] = `phone-${topKey}`;
        }
        for (const puKey of DEVICE_LOCAL_POWER_USER_KEYS) {
            desktopSettings.power_user[puKey] = `desktop-${puKey}`;
            phoneSettings.power_user[puKey] = `phone-${puKey}`;
        }

        const projA = projectSettingsForSync(Buffer.from(JSON.stringify(desktopSettings), 'utf8'));
        const projB = projectSettingsForSync(Buffer.from(JSON.stringify(phoneSettings), 'utf8'));

        assert.equal(projA.ok, true);
        assert.equal(projB.ok, true);
        assert.equal(projA.buffer.toString('utf8'), projB.buffer.toString('utf8'));
        assert.equal(sha256Hex(projA.buffer), sha256Hex(projB.buffer));

        const parsedProj = JSON.parse(projA.buffer.toString('utf8'));
        assert.deepEqual(Object.keys(parsedProj), ['power_user', 'preset_settings', 'z_shared']);
        assert.deepEqual(parsedProj.power_user, { auto_swipe: true });
        for (const topKey of DEVICE_LOCAL_TOP_SETTINGS_KEYS) {
            assert.equal(Object.prototype.hasOwnProperty.call(parsedProj, topKey), false);
        }
        for (const puKey of DEVICE_LOCAL_POWER_USER_KEYS) {
            assert.equal(Object.prototype.hasOwnProperty.call(parsedProj.power_user, puKey), false);
        }

        // power_user with only device-local keys is omitted entirely when projected
        const localOnlyPu = projectSettingsForSync(Buffer.from(JSON.stringify({
            preset_settings: 'Solo',
            power_user: { chat_width: 80, font_scale: 1.1 },
        }), 'utf8'));
        assert.equal(localOnlyPu.ok, true);
        assert.deepEqual(JSON.parse(localOnlyPu.buffer.toString('utf8')), { preset_settings: 'Solo' });

        assert.equal(
            canonicalizeJson({ b: 2, a: { d: 4, c: 3 } }),
            canonicalizeJson({ a: { c: 3, d: 4 }, b: 2 }),
        );

        // Merge incoming shared changes while preserving local layout & active keys
        const incomingBuf = Buffer.from(JSON.stringify({
            active_character: 'ShouldBeStripped',
            preset_settings: 'Balanced',
            power_user: {
                chat_width: 999,
                auto_swipe: false,
            },
        }), 'utf8');
        const existingLocalBuf = Buffer.from(JSON.stringify({
            active_character: 'Bob',
            preset_settings: 'OldPreset',
            power_user: {
                chat_width: 50,
                font_scale: 0.9,
                auto_swipe: true,
            },
        }), 'utf8');
        const mergedBuf = mergeIncomingSettings(incomingBuf, existingLocalBuf);
        const merged = JSON.parse(mergedBuf.toString('utf8'));
        assert.equal(merged.preset_settings, 'Balanced');
        assert.equal(merged.active_character, 'Bob');
        assert.equal(merged.power_user.auto_swipe, false);
        assert.equal(merged.power_user.chat_width, 50);
        assert.equal(merged.power_user.font_scale, 0.9);

        // Invalid / non-object JSON falls back safely without throwing
        const invalidJson = Buffer.from('{not valid json', 'utf8');
        const invalidProj = projectSettingsForSync(invalidJson);
        assert.equal(invalidProj.ok, false);
        assert.deepEqual(invalidProj.buffer, invalidJson);

        const arrayJson = Buffer.from('[1, 2, 3]', 'utf8');
        const arrayProj = projectSettingsForSync(arrayJson);
        assert.equal(arrayProj.ok, false);
        assert.deepEqual(arrayProj.buffer, arrayJson);

        const invalidMerge = mergeIncomingSettings(invalidJson, existingLocalBuf);
        assert.deepEqual(invalidMerge, invalidJson);

        const validIncomingBrokenLocal = mergeIncomingSettings(
            Buffer.from('{"preset_settings":"Safe"}', 'utf8'),
            invalidJson,
        );
        assert.deepEqual(
            JSON.parse(validIncomingBrokenLocal.toString('utf8')),
            { preset_settings: 'Safe' },
        );
    });
});

describe('Suite 3: 3-way / N-device diff planner', () => {
    const H1 = 'a'.repeat(64);
    const H2 = 'b'.repeat(64);

    it('merges VCs on identical alive entries and absorbs remote tombstones when local is absent', () => {
        const plan = planSync({
            localEntries: {
                'characters/same.png': { sha256: H1, deleted: false, vc: { devA: 1 } },
                'chats/both-dead.jsonl': { sha256: null, deleted: true, vc: { devA: 2 } },
                'chats/only-local.jsonl': { sha256: H1, deleted: false, vc: { devA: 1 } },
            },
            remoteEntries: {
                'characters/same.png': { sha256: H1, deleted: false, vc: { devB: 1 } },
                'chats/both-dead.jsonl': { sha256: null, deleted: true, vc: { devB: 3 } },
                'chats/only-remote.jsonl': { sha256: H2, deleted: false, vc: { devB: 1 } },
                'chats/remote-tombstone.jsonl': { sha256: null, deleted: true, vc: { devB: 4 } },
            },
            propagateDeletes: true,
        });

        assert.equal(plan.unchanged, 3);
        assert.deepEqual(plan.push, ['chats/only-local.jsonl']);
        assert.deepEqual(plan.pull, ['chats/only-remote.jsonl']);
        assert.deepEqual(plan.conflicts, []);
        assert.deepEqual(plan.deleteLocal, []);
        assert.deepEqual(plan.deleteRemote, []);
        assert.deepEqual(plan.metaUpdates['characters/same.png'], {
            deleted: false,
            sha256: H1,
            vc: { devA: 1, devB: 1 },
        });
        assert.deepEqual(plan.metaUpdates['chats/both-dead.jsonl'], {
            deleted: true,
            sha256: null,
            vc: { devA: 2, devB: 3 },
        });
        assert.deepEqual(plan.metaUpdates['chats/remote-tombstone.jsonl'], {
            deleted: true,
            sha256: null,
            vc: { devB: 4 },
        });
    });

    it('plans dominating push/deleteRemote, dominated pull/deleteLocal, and propagateDeletes false', () => {
        const localEntries = {
            'chats/push-me.jsonl': { sha256: H2, deleted: false, vc: { devA: 2, devB: 1 } },
            'chats/pull-me.jsonl': { sha256: H1, deleted: false, vc: { devA: 1, devB: 1 } },
            'chats/del-remote.jsonl': { sha256: null, deleted: true, vc: { devA: 2, devB: 1 } },
            'chats/del-local.jsonl': { sha256: H1, deleted: false, vc: { devA: 1, devB: 1 } },
        };
        const remoteEntries = {
            'chats/push-me.jsonl': { sha256: H1, deleted: false, vc: { devA: 1, devB: 1 } },
            'chats/pull-me.jsonl': { sha256: H2, deleted: false, vc: { devA: 1, devB: 2 } },
            'chats/del-remote.jsonl': { sha256: H1, deleted: false, vc: { devA: 1, devB: 1 } },
            'chats/del-local.jsonl': { sha256: null, deleted: true, vc: { devA: 1, devB: 2 } },
        };

        const withDeletes = planSync({ localEntries, remoteEntries, propagateDeletes: true });
        assert.deepEqual(withDeletes.push, ['chats/push-me.jsonl']);
        assert.deepEqual(withDeletes.pull, ['chats/pull-me.jsonl']);
        assert.deepEqual(withDeletes.deleteRemote, ['chats/del-remote.jsonl']);
        assert.deepEqual(withDeletes.deleteLocal, ['chats/del-local.jsonl']);
        assert.deepEqual(withDeletes.keptLocal, []);
        assert.deepEqual(withDeletes.keptRemote, []);
        assert.deepEqual(withDeletes.conflicts, []);

        const withoutDeletes = planSync({ localEntries, remoteEntries, propagateDeletes: false });
        assert.deepEqual(withoutDeletes.push, ['chats/push-me.jsonl']);
        assert.deepEqual(withoutDeletes.pull, ['chats/pull-me.jsonl']);
        assert.deepEqual(withoutDeletes.deleteRemote, []);
        assert.deepEqual(withoutDeletes.deleteLocal, []);
        assert.deepEqual(withoutDeletes.keptRemote, ['chats/del-remote.jsonl']);
        assert.deepEqual(withoutDeletes.keptLocal, ['chats/del-local.jsonl']);
        assert.deepEqual(withoutDeletes.conflicts, []);
    });

    it('detects concurrent both-alive conflicts and resolves concurrent delete-vs-alive as alive wins', () => {
        const plan = planSync({
            localEntries: {
                'chats/conflict.jsonl': { sha256: H1, deleted: false, vc: { devA: 2, devB: 1 } },
                'chats/local-del-remote-edit.jsonl': { sha256: null, deleted: true, vc: { devA: 2, devB: 1 } },
                'chats/local-edit-remote-del.jsonl': { sha256: H1, deleted: false, vc: { devA: 2, devB: 1 } },
            },
            remoteEntries: {
                'chats/conflict.jsonl': { sha256: H2, deleted: false, vc: { devA: 1, devB: 2 } },
                'chats/local-del-remote-edit.jsonl': { sha256: H2, deleted: false, vc: { devA: 1, devB: 2 } },
                'chats/local-edit-remote-del.jsonl': { sha256: null, deleted: true, vc: { devA: 1, devB: 2 } },
            },
            propagateDeletes: true,
        });

        assert.equal(plan.conflicts.length, 1);
        assert.equal(plan.conflicts[0].path, 'chats/conflict.jsonl');
        assert.equal(plan.conflicts[0].reason, 'concurrent_edit');
        assert.equal(plan.conflicts[0].localSha256, H1);
        assert.equal(plan.conflicts[0].remoteSha256, H2);
        assert.deepEqual(plan.conflicts[0].localVc, { devA: 2, devB: 1 });
        assert.deepEqual(plan.conflicts[0].remoteVc, { devA: 1, devB: 2 });

        assert.deepEqual(plan.pull, ['chats/local-del-remote-edit.jsonl']);
        assert.deepEqual(plan.push, ['chats/local-edit-remote-del.jsonl']);
        assert.deepEqual(plan.deleteLocal, []);
        assert.deepEqual(plan.deleteRemote, []);
        assert.deepEqual(plan.resolvedVcs['chats/local-del-remote-edit.jsonl'], { devA: 2, devB: 2 });
        assert.deepEqual(plan.resolvedVcs['chats/local-edit-remote-del.jsonl'], { devA: 2, devB: 2 });
    });
});

describe('Suite 4: end-to-end HTTP sync, 3-device mesh, discovery, auto-sync, plugin', () => {
    it('1. enforces pairing lockout after 5 failed attempts and single-use invite consumption', async (t) => {
        const devA = await createDevice(t, 'HostA');
        const devB = await createDevice(t, 'ClientB');
        const devC = await createDevice(t, 'ClientC');

        assert.equal(PAIR_MAX_ATTEMPTS, 5);
        const invite = devA.server.createInvite({ advertiseHost: '127.0.0.1' });

        for (let attempt = 0; attempt < 5; attempt += 1) {
            await assert.rejects(() => pairWithPeer({
                store: devB.store,
                host: '127.0.0.1',
                port: devA.port,
                secret: `WRONG-SECRET-${attempt}`,
                expectedFp: invite.fp,
                localHost: '127.0.0.1',
                localPort: devB.port,
            }));
        }

        // Locked out: direct /pair returns 429 and active invite is unavailable
        assert.equal(devA.server.getActiveInvite(), null);
        const lockedRes = await fetch(`http://127.0.0.1:${devA.port}/sbsync/v1/pair`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({}),
        });
        assert.equal(lockedRes.status, 429);

        await assert.rejects(() => pairWithPeer({
            store: devB.store,
            inviteUri: invite.uri,
            localHost: '127.0.0.1',
            localPort: devB.port,
        }));

        // Single-use invite consumption
        const invite2 = devA.server.createInvite({ advertiseHost: '127.0.0.1' });
        await pairWithPeer({
            store: devB.store,
            inviteUri: invite2.uri,
            localHost: '127.0.0.1',
            localPort: devB.port,
        });
        assert.equal(devA.server.getActiveInvite(), null);

        await assert.rejects(() => pairWithPeer({
            store: devC.store,
            inviteUri: invite2.uri,
            localHost: '127.0.0.1',
            localPort: devC.port,
        }));
        const consumedRes = await fetch(`http://127.0.0.1:${devA.port}/sbsync/v1/pair`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({}),
        });
        assert.equal(consumedRes.status, 403);
    });

    it('2. pairs via sbsync:// URI and via shortCode with 0o600 permissions on key files', async (t) => {
        const devA = await createDevice(t, 'DesktopA');
        const devB = await createDevice(t, 'LaptopB');
        const devC = await createDevice(t, 'PhoneC');

        await pairDevices(devB, devA, { via: 'uri' });
        await pairDevices(devC, devA, { via: 'shortCode' });

        const pingBA = await pingPeer({ store: devB.store, peerId: devA.deviceId });
        const pingAB = await pingPeer({ store: devA.store, peerId: devB.deviceId });
        const pingCA = await pingPeer({ store: devC.store, peerId: devA.deviceId });
        const pingAC = await pingPeer({ store: devA.store, peerId: devC.deviceId });

        assert.equal(pingBA.ok, true);
        assert.equal(pingBA.deviceId, devA.deviceId);
        assert.equal(pingAB.ok, true);
        assert.equal(pingAB.deviceId, devB.deviceId);
        assert.equal(pingCA.ok, true);
        assert.equal(pingCA.deviceId, devA.deviceId);
        assert.equal(pingAC.ok, true);
        assert.equal(pingAC.deviceId, devC.deviceId);

        if (process.platform !== 'win32') {
            for (const dev of [devA, devB, devC]) {
                assert.equal(fs.statSync(dev.store.stateDir).mode & 0o777, 0o700);
                assert.equal(fs.statSync(dev.store.identityPath).mode & 0o777, 0o600);
                assert.equal(fs.statSync(dev.store.peersPath).mode & 0o777, 0o600);
            }
        }
    });

    it('3. syncs characters/, chats/, conversations/, InChatAgents/, and settings.json bidirectionally', async (t) => {
        const devA = await createDevice(t, 'DevA');
        const devB = await createDevice(t, 'DevB');
        await pairDevices(devA, devB);

        const pngBytes = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x01, 0x02]);
        writeRelFile(devA.dataRoot, 'characters/alice.png', pngBytes);
        writeRelFile(devA.dataRoot, 'chats/Alice/session1.jsonl', '{"msg":"hello from A"}\n');
        writeRelFile(
            devA.dataRoot,
            'settings.json',
            JSON.stringify({ preset_settings: 'Story', power_user: { auto_swipe: true } }, null, 2),
        );

        writeRelFile(devB.dataRoot, 'conversations/conv-001.json', '{"id":"conv-001","turns":3}');
        writeRelFile(devB.dataRoot, 'InChatAgents/researcher.json', '{"name":"Researcher","enabled":true}');

        const res1 = await syncWithPeer({ store: devA.store, peerId: devB.deviceId });
        assert.equal(res1.summary.pushed, 3);
        assert.equal(res1.summary.pulled, 2);
        assert.equal(res1.summary.conflicts, 0);
        assert.equal(res1.summary.errors, 0);
        assert.deepEqual(
            [...res1.pulledPaths].sort(),
            ['InChatAgents/researcher.json', 'conversations/conv-001.json'],
        );

        assert.deepEqual(
            fs.readFileSync(path.join(devB.dataRoot, 'characters', 'alice.png')),
            pngBytes,
        );
        assert.equal(readRelFile(devB.dataRoot, 'chats/Alice/session1.jsonl'), '{"msg":"hello from A"}\n');
        assert.equal(JSON.parse(readRelFile(devB.dataRoot, 'settings.json')).preset_settings, 'Story');
        assert.equal(readRelFile(devA.dataRoot, 'conversations/conv-001.json'), '{"id":"conv-001","turns":3}');
        assert.equal(readRelFile(devA.dataRoot, 'InChatAgents/researcher.json'), '{"name":"Researcher","enabled":true}');

        const res2 = await syncWithPeer({ store: devA.store, peerId: devB.deviceId });
        assert.equal(res2.summary.pushed, 0);
        assert.equal(res2.summary.pulled, 0);
        assert.equal(res2.summary.conflicts, 0);
        assert.equal(res2.summary.unchanged, 5);
    });

    it('4. syncs secrets.json ONLY when BOTH sides opt in', async (t) => {
        const devA = await createDevice(t, 'SecretsA');
        const devB = await createDevice(t, 'SecretsB');
        await pairDevices(devA, devB);

        const secretsPayload = '{"api_key":"top-secret-token"}';
        writeRelFile(devA.dataRoot, 'secrets.json', secretsPayload);

        // Neither opted in
        const resNone = await syncWithPeer({ store: devA.store, peerId: devB.deviceId });
        assert.equal(resNone.includeSecrets, false);
        assert.equal(relExists(devB.dataRoot, 'secrets.json'), false);

        // Only A opted in
        await devA.store.updateSettings({ includeSecrets: true });
        const resOnlyA = await syncWithPeer({ store: devA.store, peerId: devB.deviceId });
        assert.equal(resOnlyA.includeSecrets, false);
        assert.equal(relExists(devB.dataRoot, 'secrets.json'), false);

        // Only B opted in
        await devA.store.updateSettings({ includeSecrets: false });
        await devB.store.updateSettings({ includeSecrets: true });
        const resOnlyB = await syncWithPeer({ store: devA.store, peerId: devB.deviceId });
        assert.equal(resOnlyB.includeSecrets, false);
        assert.equal(relExists(devB.dataRoot, 'secrets.json'), false);

        // Both opted in
        await devA.store.updateSettings({ includeSecrets: true });
        const resBoth = await syncWithPeer({ store: devA.store, peerId: devB.deviceId });
        assert.equal(resBoth.includeSecrets, true);
        assert.equal(resBoth.summary.pushed, 1);
        assert.equal(resBoth.summary.errors, 0);
        assert.equal(readRelFile(devB.dataRoot, 'secrets.json'), secretsPayload);
        if (process.platform !== 'win32') {
            assert.equal(
                fs.statSync(path.join(devB.dataRoot, 'secrets.json')).mode & 0o777,
                0o600,
            );
        }
    });

    it('5. achieves zero phantom conflicts in a 3-device triangle (A, B, C) and preserves real offline conflicts', async (t) => {
        const devA = await createDevice(t, 'TriA');
        const devB = await createDevice(t, 'TriB');
        const devC = await createDevice(t, 'TriC');

        await pairDevices(devA, devB);
        await pairDevices(devA, devC);

        const relPath = 'chats/Alice/story.jsonl';
        writeRelFile(devA.dataRoot, relPath, 'v1\n');

        // A syncs v1 to B and C
        const resAB1 = await syncWithPeer({ store: devA.store, peerId: devB.deviceId });
        const resAC1 = await syncWithPeer({ store: devA.store, peerId: devC.deviceId });
        assert.equal(resAB1.summary.pushed, 1);
        assert.equal(resAC1.summary.pushed, 1);
        assert.equal(readRelFile(devB.dataRoot, relPath), 'v1\n');
        assert.equal(readRelFile(devC.dataRoot, relPath), 'v1\n');

        // B edits to v2 and syncs back to A
        writeRelFile(devB.dataRoot, relPath, 'v2-from-B\n');
        const resBA = await syncWithPeer({ store: devB.store, peerId: devA.deviceId });
        assert.equal(resBA.summary.pushed, 1);
        assert.equal(resBA.summary.conflicts, 0);
        assert.equal(readRelFile(devA.dataRoot, relPath), 'v2-from-B\n');

        // C pairs directly with B for the first time and pulls v2 cleanly with 0 conflicts
        await pairDevices(devC, devB);
        const resCB = await syncWithPeer({ store: devC.store, peerId: devB.deviceId });
        assert.equal(resCB.summary.pulled, 1);
        assert.equal(resCB.summary.pushed, 0);
        assert.equal(resCB.summary.conflicts, 0);
        assert.equal(resCB.summary.errors, 0);
        assert.equal(readRelFile(devC.dataRoot, relPath), 'v2-from-B\n');

        const filesAfterCleanPull = fs.readdirSync(path.join(devC.dataRoot, 'chats', 'Alice'));
        assert.equal(
            filesAfterCleanPull.some((name) => name.includes('.sync-conflict-')),
            false,
        );

        // B and C both edit offline -> real conflict detected, neither canonical file overwritten
        writeRelFile(devB.dataRoot, relPath, 'v3-offline-B\n');
        writeRelFile(devC.dataRoot, relPath, 'v3-offline-C\n');

        const resConflict = await syncWithPeer({ store: devC.store, peerId: devB.deviceId });
        assert.equal(resConflict.summary.conflicts, 1);
        assert.equal(resConflict.summary.pulled, 0);
        assert.equal(resConflict.summary.pushed, 0);
        assert.equal(resConflict.conflicts.length, 1);
        assert.ok(resConflict.conflicts[0].savedPath);
        assert.match(resConflict.conflicts[0].savedPath, /\.sync-conflict-/);

        assert.equal(readRelFile(devB.dataRoot, relPath), 'v3-offline-B\n');
        assert.equal(readRelFile(devC.dataRoot, relPath), 'v3-offline-C\n');
        assert.equal(readRelFile(devC.dataRoot, resConflict.conflicts[0].savedPath), 'v3-offline-B\n');
    });

    it('6. resolves concurrent delete-vs-modify (alive wins) and respects propagateDeletes with trash', async (t) => {
        const devA = await createDevice(t, 'DelA');
        const devB = await createDevice(t, 'DelB');
        await pairDevices(devA, devB);

        // Part A: Concurrent delete vs modify -> alive wins
        await devA.store.updateSettings({ propagateDeletes: true });
        await devB.store.updateSettings({ propagateDeletes: true });

        const livePath = 'chats/Alice/live.jsonl';
        writeRelFile(devA.dataRoot, livePath, 'initial-live\n');
        await syncWithPeer({ store: devA.store, peerId: devB.deviceId });

        // Offline: A deletes while B modifies
        fs.unlinkSync(path.join(devA.dataRoot, ...livePath.split('/')));
        writeRelFile(devB.dataRoot, livePath, 'modified-on-B\n');

        const resAlive = await syncWithPeer({ store: devA.store, peerId: devB.deviceId });
        assert.equal(resAlive.summary.pulled, 1);
        assert.equal(resAlive.summary.conflicts, 0);
        assert.equal(resAlive.summary.deletedLocal, 0);
        assert.equal(resAlive.summary.deletedRemote, 0);
        assert.equal(readRelFile(devA.dataRoot, livePath), 'modified-on-B\n');
        assert.equal(readRelFile(devB.dataRoot, livePath), 'modified-on-B\n');

        const resAliveSteady = await syncWithPeer({ store: devA.store, peerId: devB.deviceId });
        assert.equal(resAliveSteady.summary.pulled, 0);
        assert.equal(resAliveSteady.summary.pushed, 0);
        assert.equal(resAliveSteady.summary.conflicts, 0);

        // Part B: propagateDeletes: false keeps files vs propagateDeletes: true trashes into .sb-sync/trash/
        await devA.store.updateSettings({ propagateDeletes: false });
        await devB.store.updateSettings({ propagateDeletes: false });

        const trashPath = 'chats/Alice/ephemeral.jsonl';
        writeRelFile(devA.dataRoot, trashPath, 'trash-me-safely\n');
        await syncWithPeer({ store: devA.store, peerId: devB.deviceId });
        assert.equal(readRelFile(devB.dataRoot, trashPath), 'trash-me-safely\n');

        fs.unlinkSync(path.join(devA.dataRoot, ...trashPath.split('/')));
        const resNoPropagate = await syncWithPeer({ store: devA.store, peerId: devB.deviceId });
        assert.equal(resNoPropagate.summary.deletedRemote, 0);
        assert.equal(resNoPropagate.summary.keptRemote, 1);
        assert.equal(relExists(devB.dataRoot, trashPath), true);
        assert.equal(readRelFile(devB.dataRoot, trashPath), 'trash-me-safely\n');

        await devA.store.updateSettings({ propagateDeletes: true });
        await devB.store.updateSettings({ propagateDeletes: true });

        const resPropagate = await syncWithPeer({ store: devA.store, peerId: devB.deviceId });
        assert.equal(resPropagate.summary.deletedRemote, 1);
        assert.equal(resPropagate.summary.errors, 0);
        assert.equal(relExists(devB.dataRoot, trashPath), false);

        const trashedFilesB = findFilesRecursive(devB.store.trashDir);
        const trashedCopyB = trashedFilesB.find(
            (filePath) => filePath.endsWith(path.join('chats', 'Alice', 'ephemeral.jsonl')),
        );
        assert.ok(trashedCopyB, 'Expected deleted file to be preserved inside .sb-sync/trash/');
        assert.equal(fs.readFileSync(trashedCopyB, 'utf8'), 'trash-me-safely\n');

        // Also verify deleteLocal direction trashes unmodified local copy
        const localDelPath = 'chats/Alice/remove-on-a.jsonl';
        writeRelFile(devA.dataRoot, localDelPath, 'delete-locally\n');
        await syncWithPeer({ store: devA.store, peerId: devB.deviceId });
        fs.unlinkSync(path.join(devB.dataRoot, ...localDelPath.split('/')));

        const resDelLocal = await syncWithPeer({ store: devA.store, peerId: devB.deviceId });
        assert.equal(resDelLocal.summary.deletedLocal, 1);
        assert.equal(relExists(devA.dataRoot, localDelPath), false);
        const trashedFilesA = findFilesRecursive(devA.store.trashDir);
        const trashedCopyA = trashedFilesA.find(
            (filePath) => filePath.endsWith(path.join('chats', 'Alice', 'remove-on-a.jsonl')),
        );
        assert.ok(trashedCopyA, 'Expected locally deleted file to be preserved inside .sb-sync/trash/');
        assert.equal(fs.readFileSync(trashedCopyA, 'utf8'), 'delete-locally\n');
    });

    it('7. refuses silent overwrite in server-side putFile when incoming VC is missing, stale, or concurrent', async (t) => {
        const devA = await createDevice(t, 'GuardA');
        const devB = await createDevice(t, 'GuardB');
        await pairDevices(devA, devB);

        const relPath = 'characters/hero.json';
        writeRelFile(devA.dataRoot, relPath, '{"ver":1}');
        await syncWithPeer({ store: devA.store, peerId: devB.deviceId });

        // B advances to { A: 1, B: 1 }
        writeRelFile(devB.dataRoot, relPath, '{"ver":"canonical-B"}');
        await devB.store.reconcileManifest();

        const putWithVc = async (content, vc) => {
            const buf = Buffer.from(content, 'utf8');
            const payload = {
                op: 'putFile',
                path: relPath,
                sha256: sha256Hex(buf),
                mtimeMs: Date.now(),
                dataBase64: buf.toString('base64'),
                includeSecrets: false,
                filterDeviceSettings: true,
            };
            if (vc !== undefined) {
                payload.vc = vc;
            }
            return sendRawRpc(devA, devB, payload);
        };

        // Missing VC
        const missingRes = await putWithVc('{"ver":"missing-vc"}', undefined);
        assert.equal(missingRes.data.ok, true);
        assert.equal(missingRes.data.mode, 'conflict');
        assert.match(missingRes.data.savedPath, /\.sync-conflict-/);
        assert.equal(readRelFile(devB.dataRoot, relPath), '{"ver":"canonical-B"}');

        // Stale (dominated) VC
        const staleRes = await putWithVc('{"ver":"stale-vc"}', { [devA.deviceId]: 1 });
        assert.equal(staleRes.data.ok, true);
        assert.equal(staleRes.data.mode, 'conflict');
        assert.match(staleRes.data.savedPath, /\.sync-conflict-/);
        assert.equal(readRelFile(devB.dataRoot, relPath), '{"ver":"canonical-B"}');

        // Concurrent VC
        const concurrentRes = await putWithVc('{"ver":"concurrent-vc"}', { [devA.deviceId]: 2 });
        assert.equal(concurrentRes.data.ok, true);
        assert.equal(concurrentRes.data.mode, 'conflict');
        assert.match(concurrentRes.data.savedPath, /\.sync-conflict-/);
        assert.equal(readRelFile(devB.dataRoot, relPath), '{"ver":"canonical-B"}');

        // Positive control: dominating VC writes cleanly
        const dominatingRes = await putWithVc(
            '{"ver":"dominating-v2"}',
            { [devA.deviceId]: 2, [devB.deviceId]: 1 },
        );
        assert.equal(dominatingRes.data.ok, true);
        assert.equal(dominatingRes.data.mode, 'written');
        assert.equal(readRelFile(devB.dataRoot, relPath), '{"ver":"dominating-v2"}');
    });

    it('8. syncs settings.json shared fields end-to-end while preserving device-local keys', async (t) => {
        const desktopA = await createDevice(t, 'DesktopA');
        const phoneB = await createDevice(t, 'PhoneB');
        await pairDevices(desktopA, phoneB);

        writeRelFile(desktopA.dataRoot, 'settings.json', JSON.stringify({
            active_character: 'Alice',
            preset_settings: 'Creative',
            power_user: {
                chat_width: 100,
                font_scale: 1.25,
                auto_swipe: true,
            },
        }, null, 4));

        writeRelFile(phoneB.dataRoot, 'settings.json', JSON.stringify({
            active_character: 'Bob',
            preset_settings: 'Creative',
            power_user: {
                chat_width: 50,
                font_scale: 0.85,
                auto_swipe: true,
            },
        }, null, 4));

        // Initial convergence: identical projected settings -> 0 conflicts
        const resInit = await syncWithPeer({ store: desktopA.store, peerId: phoneB.deviceId });
        assert.equal(resInit.filterDeviceSettings, true);
        assert.equal(resInit.summary.pushed, 0);
        assert.equal(resInit.summary.pulled, 0);
        assert.equal(resInit.summary.conflicts, 0);

        // Desktop A updates shared settings while each device keeps its own layout/active keys
        writeRelFile(desktopA.dataRoot, 'settings.json', JSON.stringify({
            active_character: 'Alice',
            preset_settings: 'Balanced',
            power_user: {
                chat_width: 100,
                font_scale: 1.25,
                auto_swipe: false,
            },
        }, null, 4));

        const resSync1 = await syncWithPeer({ store: desktopA.store, peerId: phoneB.deviceId });
        assert.equal(resSync1.summary.pushed, 1);
        assert.equal(resSync1.summary.pulled, 0);
        assert.equal(resSync1.summary.conflicts, 0);
        assert.equal(resSync1.summary.errors, 0);

        const settingsA = JSON.parse(readRelFile(desktopA.dataRoot, 'settings.json'));
        const settingsB = JSON.parse(readRelFile(phoneB.dataRoot, 'settings.json'));

        assert.equal(settingsA.preset_settings, 'Balanced');
        assert.equal(settingsA.power_user.auto_swipe, false);
        assert.equal(settingsA.active_character, 'Alice');
        assert.equal(settingsA.power_user.chat_width, 100);
        assert.equal(settingsA.power_user.font_scale, 1.25);

        assert.equal(settingsB.preset_settings, 'Balanced');
        assert.equal(settingsB.power_user.auto_swipe, false);
        assert.equal(settingsB.active_character, 'Bob');
        assert.equal(settingsB.power_user.chat_width, 50);
        assert.equal(settingsB.power_user.font_scale, 0.85);

        // Second sync shows 0 pushes, 0 pulls, 0 conflicts
        const resSync2 = await syncWithPeer({ store: desktopA.store, peerId: phoneB.deviceId });
        assert.equal(resSync2.summary.pushed, 0);
        assert.equal(resSync2.summary.pulled, 0);
        assert.equal(resSync2.summary.conflicts, 0);
        assert.equal(resSync2.summary.errors, 0);
    });

    it('9. rejects atomic writes with mismatched SHA-256 leaving existing file untouched', async (t) => {
        const devA = await createDevice(t, 'AtomicA');
        const relPath = 'chats/Alice/intact.jsonl';
        const originalBuf = Buffer.from('original-content\n', 'utf8');
        await devA.store.writeFileAtomic(relPath, originalBuf, {
            expectedSha256: sha256Hex(originalBuf),
        });

        await assert.rejects(
            () => devA.store.writeFileAtomic(relPath, Buffer.from('corrupted-content\n', 'utf8'), {
                expectedSha256: '0'.repeat(64),
            }),
            /SHA-256/,
        );

        assert.equal(readRelFile(devA.dataRoot, relPath), 'original-content\n');
        const dirEntries = fs.readdirSync(path.join(devA.dataRoot, 'chats', 'Alice'));
        assert.deepEqual(dirEntries, ['intact.jsonl']);
    });

    it('10. handles LAN discovery beacons, defeats spoofed beacons, and refreshes verified DHCP port changes', async (t) => {
        const devA = await createDevice(t, 'DiscA');
        const devB = await createDevice(t, 'DiscB');
        const devImpostor = await createDevice(t, 'ImpostorC');
        await pairDevices(devA, devB);

        const originalPortB = devB.port;
        const autoSyncA = new AutoSyncController({ store: devA.store });
        t.after(() => {
            autoSyncA.stop();
        });

        const seenPromises = [];
        const discoveryA = new LanDiscovery({
            store: devA.store,
            getSyncPort: () => devA.port,
            isPairOpen: () => Boolean(devA.server.getActiveInvite()),
            pairedSeenCooldownMs: 0,
            onPairedPeerSeen: (info) => {
                const promise = autoSyncA.handlePeerSeen(info);
                seenPromises.push(promise);
                return promise;
            },
        });

        // Unknown nearby peer recorded
        const unknownBeacon = Buffer.from(JSON.stringify({
            p: PROTOCOL_VERSION,
            id: devImpostor.deviceId,
            name: 'Nearby Unknown',
            port: devImpostor.port,
            pair: true,
            ts: Date.now(),
        }), 'utf8');
        const recorded = discoveryA.handleMessage(unknownBeacon, { address: '::ffff:127.0.0.1' });
        assert.ok(recorded);
        assert.equal(recorded.deviceId, devImpostor.deviceId);
        assert.equal(recorded.host, '127.0.0.1');
        assert.equal(recorded.port, devImpostor.port);
        assert.equal(recorded.pairOpen, true);

        const discovered = discoveryA.getDiscoveredPeers();
        assert.equal(discovered.length, 1);
        assert.equal(discovered[0].deviceId, devImpostor.deviceId);
        assert.equal(discovered[0].isPaired, false);

        // Reject malformed, self, and stale beacons
        assert.equal(discoveryA.handleMessage(Buffer.from('{invalid', 'utf8'), { address: '127.0.0.1' }), null);
        assert.equal(discoveryA.handleMessage(Buffer.from('x'.repeat(2048), 'utf8'), { address: '127.0.0.1' }), null);
        assert.equal(discoveryA.handleMessage(Buffer.from(JSON.stringify({
            p: 'wrong-protocol',
            id: devImpostor.deviceId,
            name: 'WrongProto',
            port: devImpostor.port,
            ts: Date.now(),
        }), 'utf8'), { address: '127.0.0.1' }), null);
        assert.equal(discoveryA.handleMessage(Buffer.from(JSON.stringify({
            p: PROTOCOL_VERSION,
            id: devA.deviceId,
            name: 'SelfBeacon',
            port: devA.port,
            ts: Date.now(),
        }), 'utf8'), { address: '127.0.0.1' }), null);
        assert.equal(discoveryA.handleMessage(Buffer.from(JSON.stringify({
            p: PROTOCOL_VERSION,
            id: devImpostor.deviceId,
            name: 'StaleBeacon',
            port: devImpostor.port,
            ts: Date.now() - RPC_MAX_SKEW_MS - 60_000,
        }), 'utf8'), { address: '127.0.0.1' }), null);

        // Spoofed beacon claiming paired peer B moved to Impostor C's port
        const spoofBeacon = Buffer.from(JSON.stringify({
            p: PROTOCOL_VERSION,
            id: devB.deviceId,
            name: 'Spoofed B',
            port: devImpostor.port,
            pair: false,
            ts: Date.now(),
        }), 'utf8');
        discoveryA.handleMessage(spoofBeacon, { address: '127.0.0.1' });
        assert.equal(seenPromises.length, 1);
        const spoofOutcome = await seenPromises[0];
        assert.equal(spoofOutcome.verified, false);
        assert.equal(spoofOutcome.reason, 'verification_failed');
        assert.equal(devA.store.getPeer(devB.deviceId).port, originalPortB);
        const peersAfterSpoof = JSON.parse(fs.readFileSync(devA.store.peersPath, 'utf8'));
        assert.equal(peersAfterSpoof.peers[devB.deviceId].port, originalPortB);

        // Direct verifyPeerAtAddress also rejects impostor
        const impostorCheck = await verifyPeerAtAddress({
            store: devA.store,
            peerId: devB.deviceId,
            host: '127.0.0.1',
            port: devImpostor.port,
        });
        assert.equal(impostorCheck, false);

        // Peer B moves to a new ephemeral port (simulating DHCP/port change)
        const serverB2 = new PeerServer({
            store: devB.store,
            host: '127.0.0.1',
            port: 0,
        });
        const addrB2 = await serverB2.start();
        t.after(async () => {
            await serverB2.stop();
        });
        await devB.server.stop();
        assert.notEqual(addrB2.port, originalPortB);

        writeRelFile(devB.dataRoot, 'chats/Alice/after-dhcp.jsonl', 'synced-after-port-refresh\n');

        const movedBeacon = Buffer.from(JSON.stringify({
            p: PROTOCOL_VERSION,
            id: devB.deviceId,
            name: 'DiscB Moved',
            port: addrB2.port,
            pair: false,
            ts: Date.now(),
        }), 'utf8');
        discoveryA.handleMessage(movedBeacon, { address: '127.0.0.1' });
        assert.equal(seenPromises.length, 2);
        const refreshOutcome = await seenPromises[1];
        assert.equal(refreshOutcome.verified, true);
        assert.equal(refreshOutcome.addressUpdated, true);

        assert.equal(devA.store.getPeer(devB.deviceId).port, addrB2.port);
        const peersAfterRefresh = JSON.parse(fs.readFileSync(devA.store.peersPath, 'utf8'));
        assert.equal(peersAfterRefresh.peers[devB.deviceId].port, addrB2.port);

        const syncAfterMove = await syncWithPeer({ store: devA.store, peerId: devB.deviceId });
        assert.equal(syncAfterMove.summary.pulled, 1);
        assert.equal(syncAfterMove.summary.errors, 0);
        assert.equal(
            readRelFile(devA.dataRoot, 'chats/Alice/after-dhcp.jsonl'),
            'synced-after-port-refresh\n',
        );
    });

    it('11. pauses AutoSync while busy (generating) and resumes cleanly when cleared', async (t) => {
        const devA = await createDevice(t, 'AutoA');
        const devB = await createDevice(t, 'AutoB');
        await pairDevices(devA, devB);
        await devA.store.markPeerInitialSyncDone(devB.deviceId, true);
        await devB.store.markPeerInitialSyncDone(devA.deviceId, true);
        await devA.store.updateSettings({ autoSync: true });

        writeRelFile(devA.dataRoot, 'chats/Alice/gen.jsonl', 'generated-reply\n');

        const autoSync = new AutoSyncController({
            store: devA.store,
            resumeDelayMs: 60_000,
        });
        t.after(() => {
            autoSync.stop();
        });

        const busyAct = autoSync.setActivity({ busy: true, reason: 'generating' });
        assert.equal(busyAct.busy, true);
        assert.equal(busyAct.reason, 'generating');

        const skippedPass = await autoSync.runAutoSyncPass();
        assert.equal(skippedPass.skipped, 'busy');
        assert.deepEqual(skippedPass.results, []);
        assert.equal(autoSync.getStatus().busy, true);
        assert.equal(autoSync.getStatus().busyReason, 'generating');
        assert.equal(autoSync.getStatus().deferredSync, true);
        assert.equal(relExists(devB.dataRoot, 'chats/Alice/gen.jsonl'), false);

        const idleAct = autoSync.setActivity({ busy: false, reason: '' });
        assert.equal(idleAct.busy, false);

        const resumedPass = await autoSync.runAutoSyncPass();
        assert.equal(resumedPass.skipped, null);
        assert.equal(resumedPass.results.length, 1);
        assert.equal(resumedPass.results[0].ok, true);
        assert.equal(resumedPass.results[0].summary.pushed, 1);
        assert.equal(autoSync.getStatus().deferredSync, false);
        assert.equal(readRelFile(devB.dataRoot, 'chats/Alice/gen.jsonl'), 'generated-reply\n');
    });

    it('12. never leaks privateKey or sessionKey across local API endpoints', async (t) => {
        const devA = await createDevice(t, 'ApiA');
        const devB = await createDevice(t, 'ApiB');

        const discoveryA = new LanDiscovery({
            store: devA.store,
            getSyncPort: () => devA.port,
            isPairOpen: () => Boolean(devA.server.getActiveInvite()),
        });
        const autoSyncA = new AutoSyncController({
            store: devA.store,
            discovery: discoveryA,
        });
        t.after(() => {
            autoSyncA.stop();
        });

        const api = createLocalApiHandler({
            getStore: () => devA.store,
            getPeerServer: () => devA.server,
            getDiscovery: () => discoveryA,
            getAutoSync: () => autoSyncA,
        });

        const inviteB = devB.server.createInvite({ advertiseHost: '127.0.0.1' });

        const responses = [];
        responses.push(['GET /status (pre-pair)', await api('GET', '/status', {})]);
        responses.push(['POST /invite', await api('POST', '/invite', { advertiseHost: '127.0.0.1' })]);
        responses.push(['GET /invite', await api('GET', '/invite', {})]);
        responses.push(['POST /pair', await api('POST', '/pair', { inviteUri: inviteB.uri })]);
        responses.push(['GET /status (post-pair)', await api('GET', '/status', {})]);
        responses.push(['POST /discover', await api('POST', '/discover', {})]);
        responses.push(['POST /activity', await api('POST', '/activity', { busy: true, reason: 'generating' })]);
        responses.push(['POST /settings', await api('POST', '/settings', { deviceName: 'ApiA Updated', autoSync: true })]);
        responses.push(['DELETE /invite', await api('DELETE', '/invite', {})]);

        const secretPrivateKey = devA.store.getIdentity().privateKey;
        const secretSessionKey = devA.store.getPeer(devB.deviceId).sessionKey;
        assert.ok(typeof secretPrivateKey === 'string' && secretPrivateKey.length > 0);
        assert.ok(typeof secretSessionKey === 'string' && secretSessionKey.length > 0);

        for (const [label, res] of responses) {
            assert.equal(res.status, 200, `${label} should return HTTP 200`);
            const serialized = JSON.stringify(res.body);
            assert.equal(serialized.includes('privateKey'), false, `${label} leaked privateKey key`);
            assert.equal(serialized.includes('sessionKey'), false, `${label} leaked sessionKey key`);
            assert.equal(serialized.includes(secretPrivateKey), false, `${label} leaked privateKey value`);
            assert.equal(serialized.includes(secretSessionKey), false, `${label} leaked sessionKey value`);
        }
    });

    it('13. conforms to SillyBunny metadata rules and enforces server-plugin scoping and admin gate', async (t) => {
        // package.json & package-lock.json conformance (matches SillyBunny server-plugin-manager.js)
        const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
        const pkgLock = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package-lock.json'), 'utf8'));
        assert.equal(typeof pkg.sillybunny?.serverPlugin?.id, 'string');
        assert.match(pkg.sillybunny.serverPlugin.id, /^[a-z0-9_-]+$/);
        assert.equal(pkg.sillybunny.serverPlugin.id, serverPlugin.info.id);
        assert.match(pkg.version, /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/);
        assert.equal(pkgLock.version, pkg.version);
        assert.equal(pkgLock.packages?.['']?.version, pkg.version);
        assert.equal(typeof pkg.repository?.url, 'string');
        assert.match(pkg.repository.url, /^https:\/\/github\.com\/[^/\s]+\/[^/\s]+(?:\.git)?$/);
        assert.ok(Array.isArray(pkg.sillybunny?.serverPlugin?.preservePaths));
        assert.equal(typeof pkg.main, 'string');
        assert.ok(pkg.main.length > 0);
        assert.equal(fs.existsSync(path.resolve(REPO_ROOT, pkg.main)), true);

        // Root manifest.json (for GitHub URL Install Extension) + extension/manifest.json parity
        const rootManifest = JSON.parse(
            fs.readFileSync(path.join(REPO_ROOT, 'manifest.json'), 'utf8'),
        );
        const extManifest = JSON.parse(
            fs.readFileSync(path.join(REPO_ROOT, 'extension', 'manifest.json'), 'utf8'),
        );
        assert.equal(rootManifest.version, pkg.version);
        assert.equal(rootManifest.js, 'extension/index.js');
        assert.equal(rootManifest.css, 'extension/style.css');
        assert.equal(extManifest.js, 'index.js');
        assert.equal(extManifest.css, 'style.css');

        for (const sharedField of [
            'display_name',
            'author',
            'version',
            'description',
            'manifest_version',
            'loading_order',
            'requires',
            'optional',
            'dependencies',
            'homePage',
            'auto_update',
            'hooks',
        ]) {
            assert.deepEqual(
                rootManifest[sharedField],
                extManifest[sharedField],
                `Root manifest.json and extension/manifest.json must match on "${sharedField}"`,
            );
        }

        for (const [label, baseDir, manifest] of [
            ['manifest.json', REPO_ROOT, rootManifest],
            ['extension/manifest.json', path.join(REPO_ROOT, 'extension'), extManifest],
        ]) {
            assert.equal(manifest.manifest_version, 3, `${label} must use manifest_version 3`);
            assert.equal(fs.existsSync(path.resolve(baseDir, manifest.js)), true, `${label} js target must exist`);
            assert.equal(fs.existsSync(path.resolve(baseDir, manifest.css)), true, `${label} css target must exist`);
            assert.equal(typeof manifest.hooks, 'object');
            assert.notEqual(manifest.hooks, null);
            for (const hookName of ['activate', 'enable', 'disable']) {
                assert.equal(
                    Object.prototype.hasOwnProperty.call(manifest.hooks, hookName),
                    true,
                    `${label} hooks must define ${hookName}`,
                );
                const hookVal = manifest.hooks[hookName];
                assert.ok(
                    (typeof hookVal === 'string' && hookVal.trim().length > 0) ||
                    hookVal === true ||
                    (typeof hookVal === 'object' && hookVal !== null),
                    `${label} hooks.${hookName} must be configured`,
                );
            }
        }

        // server-plugin/index.mjs runtime tests
        const pluginRoot = makeTempDir(t, 'sbsync-plugin-root-');
        const otherAccountRoot = makeTempDir(t, 'sbsync-other-account-');
        const envKeys = [
            'SBSYNC_DATA_DIR',
            'SBSYNC_HOST',
            'SBSYNC_PORT',
            'SBSYNC_DISCOVERY_PORT',
            'SBSYNC_DISCOVERY',
            'SBSYNC_AUTOSTART',
        ];
        const savedEnv = {};
        for (const key of envKeys) {
            savedEnv[key] = process.env[key];
        }

        process.env.SBSYNC_DATA_DIR = pluginRoot;
        process.env.SBSYNC_HOST = '127.0.0.1';
        process.env.SBSYNC_PORT = '0';
        process.env.SBSYNC_DISCOVERY = '0';
        process.env.SBSYNC_AUTOSTART = '0';

        t.after(async () => {
            await serverPlugin.exit();
            for (const key of envKeys) {
                if (savedEnv[key] === undefined) {
                    delete process.env[key];
                } else {
                    process.env[key] = savedEnv[key];
                }
            }
        });

        const router = createMockRouter();
        await serverPlugin.init(router);

        const adminUser = {
            directories: { root: pluginRoot },
            profile: { admin: true },
        };
        const nonAdminUser = {
            directories: { root: pluginRoot },
            profile: { admin: false },
        };
        const otherAccountUser = {
            directories: { root: otherAccountRoot },
            profile: { admin: true },
        };

        // /status, /discover, /activity work for scoped account
        const statusRes = await router.invoke('GET', '/status', { user: adminUser });
        assert.equal(statusRes.statusCode, 200);
        assert.equal(statusRes.body.dataRoot, path.resolve(pluginRoot));
        assert.equal(statusRes.body.syncListening, true);

        const discoverRes = await router.invoke('POST', '/discover', { user: adminUser });
        assert.equal(discoverRes.statusCode, 200);
        assert.equal(discoverRes.body.ok, true);
        assert.ok(Array.isArray(discoverRes.body.discoveredPeers));

        const activityRes = await router.invoke('POST', '/activity', {
            user: adminUser,
            body: { busy: true, reason: 'generating' },
        });
        assert.equal(activityRes.statusCode, 200);
        assert.equal(activityRes.body.ok, true);
        assert.equal(activityRes.body.activity.busy, true);
        assert.equal(activityRes.body.activity.reason, 'generating');

        const statusAfterBusy = await router.invoke('GET', '/status', { user: adminUser });
        assert.equal(statusAfterBusy.statusCode, 200);
        assert.equal(statusAfterBusy.body.autoSync.busy, true);
        assert.equal(statusAfterBusy.body.autoSync.busyReason, 'generating');

        const clearActivityRes = await router.invoke('POST', '/activity', {
            user: adminUser,
            body: { busy: false },
        });
        assert.equal(clearActivityRes.statusCode, 200);
        assert.equal(clearActivityRes.body.activity.busy, false);

        // Single-account folder scoping: 403 for other accounts
        for (const [method, routePath, body] of [
            ['GET', '/status', undefined],
            ['POST', '/discover', {}],
            ['POST', '/activity', { busy: false }],
            ['POST', '/invite', {}],
            ['POST', '/settings', { autoSync: true }],
        ]) {
            const denied = await router.invoke(method, routePath, {
                user: otherAccountUser,
                body,
            });
            assert.equal(
                denied.statusCode,
                403,
                `Other account must receive 403 on ${method} ${routePath}`,
            );
        }

        // Admin gate: non-admin allowed on read/discovery/activity, blocked (403) on admin mutations
        assert.equal((await router.invoke('GET', '/status', { user: nonAdminUser })).statusCode, 200);
        assert.equal((await router.invoke('POST', '/discover', { user: nonAdminUser })).statusCode, 200);
        assert.equal(
            (await router.invoke('POST', '/activity', { user: nonAdminUser, body: { busy: false } })).statusCode,
            200,
        );
        assert.equal((await router.invoke('GET', '/invite', { user: nonAdminUser })).statusCode, 200);

        for (const [method, routePath, body, params] of [
            ['POST', '/invite', {}, undefined],
            ['DELETE', '/invite', undefined, undefined],
            ['POST', '/pair', { inviteUri: 'sbsync://127.0.0.1:18443' }, undefined],
            ['POST', '/sync', { peerId: '0123456789abcdef' }, undefined],
            ['POST', '/settings', { autoSync: true }, undefined],
            ['POST', '/peers/remove', { peerId: '0123456789abcdef' }, undefined],
            ['DELETE', '/peers/:peerId', undefined, { peerId: '0123456789abcdef' }],
        ]) {
            const denied = await router.invoke(method, routePath, {
                user: nonAdminUser,
                body,
                params,
            });
            assert.equal(
                denied.statusCode,
                403,
                `Non-admin user must receive 403 on ${method} ${routePath}`,
            );
        }

        // Admin user succeeds on admin-gated endpoints
        const inviteRes = await router.invoke('POST', '/invite', {
            user: adminUser,
            body: { advertiseHost: '127.0.0.1' },
        });
        assert.equal(inviteRes.statusCode, 200);
        assert.ok(inviteRes.body.inviteUri.startsWith('sbsync://'));

        const revokeRes = await router.invoke('DELETE', '/invite', { user: adminUser });
        assert.equal(revokeRes.statusCode, 200);

        const settingsRes = await router.invoke('POST', '/settings', {
            user: adminUser,
            body: { autoSync: true },
        });
        assert.equal(settingsRes.statusCode, 200);
        assert.equal(settingsRes.body.settings.autoSync, true);
    });

    it('14. identifies private RFC1918 LAN IPv4 addresses and computes directed subnet broadcasts', () => {
        assert.equal(isPrivateLanIpv4('192.168.1.20'), true);
        assert.equal(isPrivateLanIpv4('10.0.1.5'), true);
        assert.equal(isPrivateLanIpv4('172.16.0.1'), true);
        assert.equal(isPrivateLanIpv4('172.31.255.254'), true);
        assert.equal(isPrivateLanIpv4('100.64.0.20'), false);
        assert.equal(isPrivateLanIpv4('192.0.2.42'), false);
        assert.equal(isPrivateLanIpv4('172.32.0.1'), false);
        assert.equal(isPrivateLanIpv4('not-an-ip'), false);

        assert.equal(computeSubnetBroadcast('192.168.1.20', '255.255.255.0'), '192.168.1.255');
        assert.equal(computeSubnetBroadcast('10.12.34.56', '255.255.0.0'), '10.12.255.255');
        assert.equal(computeSubnetBroadcast('172.16.4.9', '255.255.240.0'), '172.16.15.255');
        assert.equal(computeSubnetBroadcast('100.64.0.20', '255.255.255.255'), null);
        assert.equal(computeSubnetBroadcast('192.168.1.20', '0.0.0.0'), null);
        assert.equal(computeSubnetBroadcast('bad', '255.255.255.0'), null);
    });

    it('15. maintains zero runtime dependencies, safe DOM/eval hygiene, and valid root-manifest relative module graph', async () => {
        const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
        assert.equal(Object.keys(pkg.dependencies || {}).length, 0);
        assert.equal(Object.keys(pkg.optionalDependencies || {}).length, 0);

        // Verify root manifest entry resolves all relative ES imports cleanly
        const rootManifest = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'manifest.json'), 'utf8'));
        const entryAbs = path.resolve(REPO_ROOT, rootManifest.js);
        assert.equal(fs.existsSync(entryAbs), true);
        const entrySrc = fs.readFileSync(entryAbs, 'utf8');
        assert.match(entrySrc, /import\(['"]\.\/src\/ui\.js['"]\)/);
        const uiAbs = path.resolve(path.dirname(entryAbs), './src/ui.js');
        assert.equal(fs.existsSync(uiAbs), true);
        const uiSrc = fs.readFileSync(uiAbs, 'utf8');
        assert.match(uiSrc, /from\s+['"]\.\/qr\.js['"]/);
        const qrAbs = path.resolve(path.dirname(uiAbs), './qr.js');
        assert.equal(fs.existsSync(qrAbs), true);

        // Verify exported lifecycle hooks declared in root manifest exist on extension entry module
        const extMod = await import(pathToFileURL(entryAbs).href);
        for (const hookFn of Object.values(rootManifest.hooks)) {
            assert.equal(typeof extMod[hookFn], 'function', `Expected exported hook ${hookFn}()`);
        }

        // Verify zero unsafe DOM/eval sinks across all shipped runtime files
        const forbiddenPattern = /\b(?:innerHTML|outerHTML|eval)\b|document\.write\s*\(/;
        for (const dir of ['src', 'extension', 'server-plugin']) {
            for (const filePath of findFilesRecursive(path.join(REPO_ROOT, dir))) {
                const text = fs.readFileSync(filePath, 'utf8');
                assert.equal(
                    forbiddenPattern.test(text),
                    false,
                    `Unexpected unsafe sink found in ${path.relative(REPO_ROOT, filePath)}`,
                );
            }
        }
    });
});
