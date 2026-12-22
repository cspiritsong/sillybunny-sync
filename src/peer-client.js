import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import zlib from 'node:zlib';
import {
    PROTOCOL_VERSION,
    DEFAULT_SYNC_PORT,
    MAX_FILE_BYTES,
    MAX_CHUNKED_FILE_BYTES,
    BLOB_CHUNK_BYTES,
    COMPRESSIBLE_EXTENSIONS,
    GZIP_MIN_BYTES,
    DEFAULT_TRANSFER_CONCURRENCY,
} from './constants.js';
import {
    computeDeviceId,
    computePairProof,
    computeSasCode,
    computePairAcceptConfirm,
    verifyHexMac,
    derivePairKey,
    encryptEnvelope,
    decryptEnvelope,
    encryptBinaryFrame,
    decryptBinaryFrame,
    parseInviteUri,
    normalizeHostList,
    normalizePairSecret,
    decodeStrictBase64,
    sha256Hex,
    validateHost,
    validatePort,
} from './crypto.js';
import { planSync } from './diff.js';
import {
    isAllowedRelPath,
    normalizeSyncScopes,
    intersectSyncScopes,
    resolveSafePath,
} from './store.js';
import {
    normalizeVC,
    incrementVC,
    mergeVC,
    compareVC,
    isEmptyVC,
} from './version-vector.js';
import { areChatsSemanticallyEqual } from './chat-normalize.js';

const fsp = fs.promises;
const gzipAsync = promisify(zlib.gzip);
const gunzipAsync = promisify(zlib.gunzip);
const CLIENT_CAPABILITIES = Object.freeze(['blob-v1', 'gzip', 'chunked-v1']);
const DEFAULT_CHUNK_THRESHOLD_BYTES = BLOB_CHUNK_BYTES * 2;

const METADATA_TIMEOUT_MS = 30_000;
const FAILOVER_CONNECT_TIMEOUT_MS = 4_000;
const VERIFY_TIMEOUT_MS = 10_000;
const TRANSFER_TIMEOUT_MS = 120_000;
const MAX_TRANSFER_RETRIES = 2;
const FP_RE = /^[0-9a-f]{16}$/i;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const CONTROL_CHARS_GLOBAL_RE = /[\x00-\x1f\x7f]/g;
const ALLOWED_SYNC_STRATEGIES = new Set(['auto', 'merge', 'seed-push', 'seed-pull']);

const activeSyncs = new Set();

function hasOwn(obj, key) {
    return Boolean(obj) && Object.prototype.hasOwnProperty.call(obj, key);
}

function cleanLabel(raw, maxLen = 48) {
    if (typeof raw !== 'string') {
        return '';
    }
    return raw.replace(CONTROL_CHARS_GLOBAL_RE, ' ').trim().slice(0, maxLen);
}

function isCompressiblePath(relPath) {
    if (typeof relPath !== 'string') {
        return false;
    }
    const ext = path.extname(relPath).toLowerCase();
    return COMPRESSIBLE_EXTENSIONS.has(ext);
}

function isTransientNetworkError(err) {
    if (!err) {
        return false;
    }
    const name = err.name || '';
    const code = err.cause?.code || err.code || '';
    const msg = String(err.message || '');
    return (
        name === 'TimeoutError' ||
        name === 'AbortError' ||
        msg.includes('fetch failed') ||
        msg.includes('socket') ||
        msg.includes('ECONNRESET') ||
        msg.includes('EPIPE') ||
        code === 'ECONNREFUSED' ||
        code === 'EHOSTUNREACH' ||
        code === 'ENETUNREACH' ||
        code === 'ETIMEDOUT' ||
        code === 'ECONNRESET' ||
        code === 'EPIPE' ||
        code === 'ENOTFOUND' ||
        code === 'UND_ERR_CONNECT_TIMEOUT' ||
        code === 'UND_ERR_SOCKET'
    );
}

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

function createAbortError(message = 'Sync cancelled') {
    const err = new Error(message);
    err.name = 'AbortError';
    err.code = 'ABORT_ERR';
    err.nonTransient = true;
    return err;
}

function throwIfAborted(signal) {
    if (signal && signal.aborted) {
        throw createAbortError();
    }
}

function combineTimeoutSignal(timeoutMs, signal) {
    throwIfAborted(signal);
    const timeoutSig = AbortSignal.timeout(timeoutMs);
    if (!signal) {
        return timeoutSig;
    }
    if (typeof AbortSignal.any === 'function') {
        return AbortSignal.any([timeoutSig, signal]);
    }
    return signal;
}

async function withTransientRetry(fn, maxRetries = MAX_TRANSFER_RETRIES, signal = null) {
    let lastErr;
    for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
        throwIfAborted(signal);
        try {
            return await fn(attempt);
        } catch (err) {
            if (signal?.aborted || err?.code === 'ABORT_ERR' || err?.name === 'AbortError') {
                throw createAbortError();
            }
            lastErr = err;
            if (attempt >= maxRetries || !isTransientNetworkError(err)) {
                throw err;
            }
            await sleep(300 * (attempt + 1));
        }
    }
    throw lastErr;
}

async function runPool(items, concurrency, workerFn, signal = null) {
    const limit = Math.max(1, Math.min(concurrency, items.length || 1));
    let nextIdx = 0;
    let firstFatalErr = null;
    const runners = [];
    for (let i = 0; i < limit; i += 1) {
        runners.push((async () => {
            while (nextIdx < items.length && !firstFatalErr) {
                if (signal?.aborted) {
                    firstFatalErr = createAbortError();
                    return;
                }
                const idx = nextIdx;
                nextIdx += 1;
                try {
                    await workerFn(items[idx], idx);
                } catch (err) {
                    if (signal?.aborted || err?.code === 'ABORT_ERR' || err?.name === 'AbortError') {
                        firstFatalErr = createAbortError();
                        return;
                    }
                    throw err;
                }
            }
        })());
    }
    await Promise.all(runners);
    if (firstFatalErr) {
        throw firstFatalErr;
    }
}

export function normalizeBaseUrl(host, port = DEFAULT_SYNC_PORT) {
    const validHost = validateHost(host);
    const validPort = validatePort(port);
    const formattedHost = validHost.includes(':') ? `[${validHost}]` : validHost;
    return `http://${formattedHost}:${validPort}`;
}

function getCandidateHostsForPeer(peer) {
    return normalizeHostList(peer?.host, peer?.hosts);
}

async function fetchJson(url, options) {
    const res = await fetch(url, options);
    let body = null;
    try {
        body = await res.json();
    } catch {
        body = null;
    }
    return { status: res.status, ok: res.ok, body };
}

async function fetchHelloAcrossHosts(hosts, port, timeoutMs = METADATA_TIMEOUT_MS) {
    const validPort = validatePort(port);
    const candidates = normalizeHostList(hosts[0], hosts.slice(1));
    if (candidates.length === 0) {
        throw new Error('Invalid host');
    }
    let lastError = null;
    for (let i = 0; i < candidates.length; i += 1) {
        const host = candidates[i];
        const baseUrl = normalizeBaseUrl(host, validPort);
        const perAttemptTimeout = (candidates.length > 1 && i < candidates.length - 1)
            ? Math.min(timeoutMs, FAILOVER_CONNECT_TIMEOUT_MS)
            : timeoutMs;
        try {
            const helloRes = await fetchJson(`${baseUrl}/sbsync/v1/hello`, {
                method: 'GET',
                signal: AbortSignal.timeout(perAttemptTimeout),
            });
            if (!helloRes.ok || !helloRes.body || typeof helloRes.body !== 'object') {
                throw new Error(helloRes.body?.error || `Failed to reach peer (HTTP ${helloRes.status})`);
            }
            return {
                host,
                port: validPort,
                baseUrl,
                hello: helloRes.body,
            };
        } catch (err) {
            lastError = err;
            if (!isTransientNetworkError(err) && i === candidates.length - 1) {
                throw err;
            }
        }
    }
    throw lastError || new Error('Failed to reach peer');
}

async function sendEncryptedRpcSingle({ store, peer, host, port, payload, timeoutMs = METADATA_TIMEOUT_MS, signal = null }) {
    const identity = store.getIdentity();
    const baseUrl = normalizeBaseUrl(host, port);
    const reqEnvelope = encryptEnvelope(peer.sessionKey, {
        from: identity.deviceId,
        to: peer.deviceId,
        ts: Date.now(),
        reqNonce: '',
        payload,
    });

    const { status, ok, body } = await fetchJson(`${baseUrl}/sbsync/v1/rpc`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
        },
        body: JSON.stringify(reqEnvelope),
        signal: combineTimeoutSignal(timeoutMs, signal),
    });

    if (body && typeof body === 'object' && body.v === 1) {
        if (body.from !== peer.deviceId) {
            throw new Error('RPC response sender mismatch');
        }
        const decrypted = decryptEnvelope(
            peer.sessionKey,
            body,
            identity.deviceId,
            reqEnvelope.nonce,
        );
        return { status, data: decrypted };
    }

    if (!ok) {
        throw new Error(body?.error || `RPC request failed with HTTP ${status}`);
    }
    throw new Error('Unexpected unencrypted RPC response');
}

async function sendEncryptedRpc({ store, peer, payload, timeoutMs = METADATA_TIMEOUT_MS, allowFailover = true, signal = null }) {
    const candidates = allowFailover
        ? getCandidateHostsForPeer(peer)
        : [peer.host];
    const port = peer.port ?? DEFAULT_SYNC_PORT;

    let lastErr = null;
    for (let i = 0; i < candidates.length; i += 1) {
        throwIfAborted(signal);
        const host = candidates[i];
        const perTimeout = (candidates.length > 1 && i < candidates.length - 1)
            ? Math.min(timeoutMs, FAILOVER_CONNECT_TIMEOUT_MS)
            : timeoutMs;
        try {
            const res = await sendEncryptedRpcSingle({
                store,
                peer,
                host,
                port,
                payload,
                timeoutMs: perTimeout,
                signal,
            });
            if (host !== peer.host && typeof store.addPeerHost === 'function') {
                peer.host = host;
                store.addPeerHost(peer.deviceId, host, port).catch(() => {});
            }
            return res;
        } catch (err) {
            if (signal?.aborted || err?.code === 'ABORT_ERR' || err?.name === 'AbortError') {
                throw createAbortError();
            }
            lastErr = err;
            if (!allowFailover || !isTransientNetworkError(err) || i === candidates.length - 1) {
                throw err;
            }
        }
    }
    throw lastErr || new Error('Failed to reach peer');
}

async function sendEncryptedBlob({
    store,
    peer,
    host,
    meta,
    bodyBuffer = Buffer.alloc(0),
    timeoutMs = TRANSFER_TIMEOUT_MS,
    signal = null,
}) {
    const identity = store.getIdentity();
    const targetHost = host || peer.host;
    const baseUrl = normalizeBaseUrl(targetHost, peer.port ?? DEFAULT_SYNC_PORT);
    const { nonce: reqNonce, frame } = encryptBinaryFrame(peer.sessionKey, {
        from: identity.deviceId,
        to: peer.deviceId,
        ts: Date.now(),
        reqNonce: '',
        meta,
        bodyBuffer,
    });

    const res = await fetch(`${baseUrl}/sbsync/v1/blob`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/octet-stream',
        },
        body: frame,
        signal: combineTimeoutSignal(timeoutMs, signal),
    });

    const contentType = String(res.headers.get('content-type') || '');
    if (contentType.includes('application/octet-stream')) {
        const rawRes = Buffer.from(await res.arrayBuffer());
        const decrypted = decryptBinaryFrame(
            peer.sessionKey,
            rawRes,
            identity.deviceId,
            reqNonce,
        );
        if (decrypted.header.from !== peer.deviceId) {
            throw new Error('Blob response sender mismatch');
        }
        return {
            status: res.status,
            meta: decrypted.meta,
            body: decrypted.body,
            wireBytes: frame.length + rawRes.length,
        };
    }

    let errJson = null;
    try {
        errJson = await res.json();
    } catch {
        errJson = null;
    }
    const err = new Error(errJson?.error || `Blob request failed with HTTP ${res.status}`);
    err.status = res.status;
    throw err;
}

export async function pingPeer({ store, peerId } = {}) {
    if (!store) {
        throw new Error('store is required');
    }
    const peer = store.getPeer(peerId);
    if (!peer) {
        throw new Error('Unknown peer');
    }
    const { data } = await sendEncryptedRpc({
        store,
        peer,
        payload: { op: 'ping' },
        timeoutMs: METADATA_TIMEOUT_MS,
    });
    if (!data || data.ok !== true) {
        throw new Error(data?.error || 'Peer ping failed');
    }
    if (data.summary && typeof store.updatePeerSummary === 'function') {
        try {
            await store.updatePeerSummary(peerId, data.summary);
        } catch {
            // Best-effort summary refresh
        }
    }
    return data;
}

export async function verifyPeerAtAddress({ store, peerId, host, port } = {}) {
    if (!store || typeof peerId !== 'string' || !peerId) {
        return false;
    }
    let validHost;
    let validPort;
    try {
        validHost = validateHost(host);
        validPort = validatePort(port);
    } catch {
        return false;
    }

    const peer = store.getPeer(peerId);
    if (!peer || typeof peer.sessionKey !== 'string' || !peer.sessionKey) {
        return false;
    }

    try {
        const { data } = await sendEncryptedRpcSingle({
            store,
            peer,
            host: validHost,
            port: validPort,
            payload: { op: 'ping' },
            timeoutMs: VERIFY_TIMEOUT_MS,
        });
        return Boolean(data && data.ok === true && data.deviceId === peerId);
    } catch {
        return false;
    }
}

export async function pairWithPeer({
    store,
    inviteUri,
    host,
    hosts,
    port,
    secret,
    expectedFp,
    localHost,
    localHosts,
    localPort,
} = {}) {
    if (!store) {
        throw new Error('store is required');
    }

    let targetHosts = normalizeHostList(host, hosts);
    let targetPort = port;
    let pairSecret = secret;
    let fp = expectedFp || null;

    if (inviteUri) {
        const parsed = parseInviteUri(inviteUri);
        if (targetHosts.length === 0) {
            targetHosts = parsed.hosts && parsed.hosts.length > 0 ? parsed.hosts : [parsed.host];
        } else {
            targetHosts = normalizeHostList(targetHosts[0], [...targetHosts.slice(1), ...(parsed.hosts || [parsed.host])]);
        }
        targetPort = targetPort ?? parsed.port;
        pairSecret = pairSecret || parsed.secret;
        fp = fp || parsed.fp;
    }

    targetPort = targetPort ?? DEFAULT_SYNC_PORT;
    if (!normalizePairSecret(pairSecret)) {
        throw new Error('Pairing secret is required');
    }
    if (fp !== null && fp !== undefined) {
        if (typeof fp !== 'string' || !FP_RE.test(fp)) {
            throw new Error('Invalid expected fingerprint');
        }
        fp = fp.toLowerCase();
    }
    if (targetHosts.length === 0) {
        throw new Error('Invalid host');
    }

    const { host: validHost, port: validPort, baseUrl, hello } = await fetchHelloAcrossHosts(
        targetHosts,
        targetPort,
        METADATA_TIMEOUT_MS,
    );

    if (hello.protocol !== PROTOCOL_VERSION) {
        throw new Error('Incompatible peer protocol version');
    }
    if (typeof hello.publicKey !== 'string' || typeof hello.deviceId !== 'string') {
        throw new Error('Invalid peer hello response');
    }
    const derivedDeviceId = computeDeviceId(hello.publicKey);
    if (derivedDeviceId !== hello.deviceId) {
        throw new Error('Peer deviceId does not match public key');
    }
    if (fp && derivedDeviceId !== fp) {
        throw new Error('Peer fingerprint mismatch');
    }

    const identity = store.getIdentity();
    if (derivedDeviceId === identity.deviceId) {
        throw new Error('Cannot pair device with itself');
    }
    if (hello.pairOpen === false) {
        throw new Error('Peer is not accepting pairing requests');
    }

    const clientNonce = crypto.randomBytes(16).toString('hex');
    const clientProof = computePairProof(
        pairSecret,
        'client',
        hello.deviceId,
        hello.publicKey,
        identity.deviceId,
        identity.publicKey,
        clientNonce,
    );

    const advertisedHosts = normalizeHostList(localHost, localHosts);
    const pairBody = {
        protocol: PROTOCOL_VERSION,
        deviceId: identity.deviceId,
        deviceName: identity.deviceName,
        publicKey: identity.publicKey,
        osLabel: identity.osLabel || '',
        formFactor: identity.formFactor || '',
        nonce: clientNonce,
        proof: clientProof,
    };
    if (advertisedHosts.length > 0) {
        pairBody.host = advertisedHosts[0];
        pairBody.hosts = advertisedHosts;
    }
    if (localPort !== undefined) {
        pairBody.port = validatePort(localPort);
    }

    const pairRes = await fetchJson(`${baseUrl}/sbsync/v1/pair`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
        },
        body: JSON.stringify(pairBody),
        signal: AbortSignal.timeout(METADATA_TIMEOUT_MS),
    });
    if (!pairRes.ok || !pairRes.body || typeof pairRes.body !== 'object') {
        throw new Error(pairRes.body?.error || `Pairing failed (HTTP ${pairRes.status})`);
    }

    const ack = pairRes.body;
    if (
        ack.ok !== true ||
        ack.deviceId !== hello.deviceId ||
        ack.publicKey !== hello.publicKey ||
        typeof ack.proof !== 'string'
    ) {
        throw new Error('Invalid pairing acknowledgment from peer');
    }

    const expectedServerProof = computePairProof(
        pairSecret,
        'server',
        hello.deviceId,
        hello.publicKey,
        identity.deviceId,
        identity.publicKey,
        clientNonce,
    );
    if (!verifyHexMac(expectedServerProof, ack.proof)) {
        throw new Error('Invalid server pairing proof');
    }

    const sessionKey = derivePairKey(
        identity.privateKey,
        hello.publicKey,
        pairSecret,
        identity.deviceId,
        hello.deviceId,
    );

    const rawPeerName = (typeof ack.deviceName === 'string' && ack.deviceName.trim())
        ? ack.deviceName
        : ((typeof hello.deviceName === 'string' && hello.deviceName.trim()) ? hello.deviceName : hello.deviceId);
    const peerName = rawPeerName.trim().replace(CONTROL_CHARS_GLOBAL_RE, '').slice(0, 64) || hello.deviceId;
    const savedHosts = normalizeHostList(validHost, [
        ...(Array.isArray(hello.hosts) ? hello.hosts : []),
        ...targetHosts,
    ]);

    const savedPeer = await store.upsertPeer({
        deviceId: hello.deviceId,
        deviceName: peerName,
        publicKey: hello.publicKey,
        sessionKey,
        host: validHost,
        hosts: savedHosts,
        port: validPort,
        osLabel: cleanLabel(ack.osLabel || hello.osLabel, 32),
        formFactor: cleanLabel(ack.formFactor || hello.formFactor, 24),
        mode: 'two-way',
        initialSyncDone: false,
        pairedAt: new Date().toISOString(),
    });
    try {
        await pingPeer({ store, peerId: savedPeer.deviceId });
    } catch {
        // Best-effort encrypted summary exchange
    }
    return store.getPeer(savedPeer.deviceId) || savedPeer;
}

export async function startPairRequest({
    store,
    host,
    hosts,
    port,
    expectedFp,
    localHost,
    localHosts,
    localPort,
} = {}) {
    if (!store) {
        throw new Error('store is required');
    }

    let fp = null;
    if (expectedFp !== null && expectedFp !== undefined && expectedFp !== '') {
        if (typeof expectedFp !== 'string' || !FP_RE.test(expectedFp.trim())) {
            throw new Error('Invalid expected fingerprint');
        }
        fp = expectedFp.trim().toLowerCase();
    }

    const targetHosts = normalizeHostList(host, hosts);
    if (targetHosts.length === 0) {
        throw new Error('Invalid host');
    }

    const { host: validHost, port: validPort, baseUrl, hello } = await fetchHelloAcrossHosts(
        targetHosts,
        port ?? DEFAULT_SYNC_PORT,
        METADATA_TIMEOUT_MS,
    );

    if (hello.protocol !== PROTOCOL_VERSION) {
        throw new Error('Incompatible peer protocol version');
    }
    if (typeof hello.publicKey !== 'string' || typeof hello.deviceId !== 'string') {
        throw new Error('Invalid peer hello response');
    }
    const derivedDeviceId = computeDeviceId(hello.publicKey);
    if (derivedDeviceId !== hello.deviceId) {
        throw new Error('Peer deviceId does not match public key');
    }
    if (fp && derivedDeviceId !== fp) {
        throw new Error('Peer fingerprint mismatch');
    }

    const identity = store.getIdentity();
    if (derivedDeviceId === identity.deviceId) {
        throw new Error('Cannot pair device with itself');
    }

    const clientNonce = crypto.randomBytes(16).toString('hex');
    const advertisedHosts = normalizeHostList(localHost, localHosts);
    const reqBody = {
        protocol: PROTOCOL_VERSION,
        deviceId: identity.deviceId,
        deviceName: identity.deviceName,
        publicKey: identity.publicKey,
        osLabel: identity.osLabel || '',
        formFactor: identity.formFactor || '',
        nonce: clientNonce,
    };
    if (advertisedHosts.length > 0) {
        reqBody.host = advertisedHosts[0];
        reqBody.hosts = advertisedHosts;
    }
    if (localPort !== undefined && localPort !== null) {
        reqBody.port = validatePort(localPort);
    }

    const pairReqRes = await fetchJson(`${baseUrl}/sbsync/v1/pair-request`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
        },
        body: JSON.stringify(reqBody),
        signal: AbortSignal.timeout(METADATA_TIMEOUT_MS),
    });
    if (!pairReqRes.ok || !pairReqRes.body || typeof pairReqRes.body !== 'object') {
        throw new Error(pairReqRes.body?.error || `Pair request failed (HTTP ${pairReqRes.status})`);
    }

    const body = pairReqRes.body;
    if (
        body.ok !== true ||
        typeof body.requestId !== 'string' ||
        !body.requestId ||
        body.deviceId !== hello.deviceId ||
        body.publicKey !== hello.publicKey ||
        typeof body.serverNonce !== 'string' ||
        body.serverNonce.length < 16 ||
        typeof body.sasCode !== 'string'
    ) {
        throw new Error('Invalid pair request response from peer');
    }

    const expectedSas = computeSasCode(
        hello.deviceId,
        hello.publicKey,
        identity.deviceId,
        identity.publicKey,
        body.serverNonce,
        clientNonce,
    );
    if (expectedSas.raw !== body.sasCode) {
        throw new Error('Peer SAS code mismatch');
    }

    const rawPeerName = (typeof body.deviceName === 'string' && body.deviceName.trim())
        ? body.deviceName
        : ((typeof hello.deviceName === 'string' && hello.deviceName.trim()) ? hello.deviceName : hello.deviceId);
    const serverDeviceName = rawPeerName.trim().replace(CONTROL_CHARS_GLOBAL_RE, '').slice(0, 64) || hello.deviceId;
    const serverHosts = normalizeHostList(validHost, [
        ...(Array.isArray(hello.hosts) ? hello.hosts : []),
        ...targetHosts,
    ]);

    return {
        requestId: body.requestId,
        host: validHost,
        hosts: serverHosts,
        port: validPort,
        serverDeviceId: hello.deviceId,
        serverDeviceName,
        serverPublicKey: hello.publicKey,
        serverPlatform: cleanLabel(body.platform || hello.platform, 24),
        serverOsLabel: cleanLabel(body.osLabel || hello.osLabel, 32),
        serverFormFactor: cleanLabel(body.formFactor || hello.formFactor, 24),
        serverModel: cleanLabel(body.model || hello.model, 48),
        serverSummary: body.summary || hello.summary || null,
        serverNonce: body.serverNonce,
        clientNonce,
        sasCode: expectedSas.raw,
        sasFormatted: expectedSas.formatted,
        expiresAt: typeof body.expiresAt === 'number' && Number.isFinite(body.expiresAt)
            ? body.expiresAt
            : (Date.now() + 120_000),
    };
}

export async function pollPairRequest({ store, pending } = {}) {
    if (!store) {
        throw new Error('store is required');
    }
    if (
        !pending ||
        typeof pending !== 'object' ||
        typeof pending.requestId !== 'string' ||
        !pending.requestId ||
        typeof pending.serverDeviceId !== 'string' ||
        !pending.serverDeviceId ||
        typeof pending.serverPublicKey !== 'string' ||
        !pending.serverPublicKey ||
        typeof pending.serverNonce !== 'string' ||
        !pending.serverNonce ||
        typeof pending.clientNonce !== 'string' ||
        !pending.clientNonce
    ) {
        throw new Error('Valid pending pair request is required');
    }

    const identity = store.getIdentity();
    const baseUrl = normalizeBaseUrl(pending.host, pending.port);
    const statusRes = await fetchJson(`${baseUrl}/sbsync/v1/pair-request/status`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
        },
        body: JSON.stringify({
            requestId: pending.requestId,
            deviceId: identity.deviceId,
            nonce: pending.clientNonce,
        }),
        signal: AbortSignal.timeout(VERIFY_TIMEOUT_MS),
    });

    if (statusRes.status === 404) {
        return { status: 'expired' };
    }
    if (!statusRes.ok || !statusRes.body || typeof statusRes.body !== 'object') {
        throw new Error(statusRes.body?.error || `Pair request status failed (HTTP ${statusRes.status})`);
    }

    const res = statusRes.body;
    if (res.status === 'accepted') {
        if (typeof res.serverConfirm !== 'string' || !res.serverConfirm) {
            throw new Error('Missing server pair acceptance confirmation');
        }
        const sessionKey = derivePairKey(
            identity.privateKey,
            pending.serverPublicKey,
            `${pending.serverNonce}:${pending.clientNonce}`,
            identity.deviceId,
            pending.serverDeviceId,
        );
        const expectedConfirm = computePairAcceptConfirm(
            sessionKey,
            pending.requestId,
            pending.serverDeviceId,
            identity.deviceId,
            pending.serverNonce,
            pending.clientNonce,
        );
        if (!verifyHexMac(expectedConfirm, res.serverConfirm)) {
            throw new Error('Invalid server pair acceptance confirmation');
        }
        const peer = await store.upsertPeer({
            deviceId: pending.serverDeviceId,
            deviceName: pending.serverDeviceName || pending.serverDeviceId,
            publicKey: pending.serverPublicKey,
            sessionKey,
            host: pending.host,
            hosts: Array.isArray(pending.hosts) ? pending.hosts : [pending.host],
            port: pending.port,
            osLabel: pending.serverOsLabel || '',
            formFactor: pending.serverFormFactor || '',
            mode: 'two-way',
            initialSyncDone: false,
            pairedAt: new Date().toISOString(),
        });
        // Exchange encrypted library summary immediately after pairing so first-sync Master/Copy auto-suggests cleanly.
        try {
            await pingPeer({ store, peerId: peer.deviceId });
        } catch {
            // Best-effort encrypted summary exchange
        }
        return {
            status: 'accepted',
            peer: store.getPeer(peer.deviceId) || peer,
        };
    }

    const status = (res.status === 'pending' || res.status === 'declined' || res.status === 'expired')
        ? res.status
        : 'expired';
    return { status };
}

function sanitizeRemoteEntries(rawEntries, { includeSecrets, skipVectors, syncScopes = null, maxFileBytes = MAX_FILE_BYTES }) {
    const safe = {};
    if (!rawEntries || typeof rawEntries !== 'object' || Array.isArray(rawEntries)) {
        return safe;
    }
    for (const [relPath, entry] of Object.entries(rawEntries)) {
        if (!isAllowedRelPath(relPath, { includeSecrets, skipVectors, syncScopes })) {
            continue;
        }
        if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
            continue;
        }
        const deleted = Boolean(entry.deleted);
        if (deleted) {
            safe[relPath] = {
                sha256: null,
                deleted: true,
                vc: normalizeVC(entry.vc),
                size: 0,
                mtimeMs: 0,
                updatedAt: typeof entry.updatedAt === 'number' && Number.isFinite(entry.updatedAt)
                    ? entry.updatedAt
                    : 0,
            };
            continue;
        }
        if (typeof entry.sha256 !== 'string' || !SHA256_HEX_RE.test(entry.sha256)) {
            continue;
        }
        const size = typeof entry.size === 'number' && Number.isFinite(entry.size) ? entry.size : 0;
        if (size < 0 || size > maxFileBytes) {
            continue;
        }
        const mtimeMs = typeof entry.mtimeMs === 'number' && Number.isFinite(entry.mtimeMs) ? entry.mtimeMs : 0;
        safe[relPath] = {
            sha256: entry.sha256.toLowerCase(),
            deleted: false,
            vc: normalizeVC(entry.vc),
            size,
            mtimeMs,
            updatedAt: typeof entry.updatedAt === 'number' && Number.isFinite(entry.updatedAt)
                ? entry.updatedAt
                : 0,
        };
    }
    return safe;
}

export async function syncWithPeer({
    store,
    peerId,
    dryRun = false,
    strategy = null,
    concurrency = DEFAULT_TRANSFER_CONCURRENCY,
    enableAutoSyncOnComplete = false,
    signal = null,
    chunkThresholdBytes = DEFAULT_CHUNK_THRESHOLD_BYTES,
    chunkSizeBytes = BLOB_CHUNK_BYTES,
    onProgress,
} = {}) {
    if (!store) {
        throw new Error('store is required');
    }
    if (typeof peerId !== 'string' || !peerId) {
        throw new Error('peerId is required');
    }
    let effectiveStrategy = null;
    if (strategy !== undefined && strategy !== null && strategy !== '') {
        if (typeof strategy !== 'string' || !ALLOWED_SYNC_STRATEGIES.has(strategy)) {
            throw new Error('Invalid sync strategy');
        }
        effectiveStrategy = strategy;
    }

    const lockKey = `${path.resolve(store.dataRoot)}:${peerId}`;
    if (activeSyncs.has(lockKey)) {
        throw new Error('Sync already in progress for this peer');
    }
    activeSyncs.add(lockKey);

    const emit = (event) => {
        if (typeof onProgress === 'function') {
            try {
                onProgress(event);
            } catch {
                // Ignore progress callback failures
            }
        }
    };

    try {
        const peer = store.getPeer(peerId);
        if (!peer) {
            throw new Error('Unknown peer');
        }

        const myId = store.getIdentity().deviceId;
        const localSettings = store.getSettings();
        const localIncludeSecrets = Boolean(localSettings.includeSecrets);
        const localFilterSettings = Boolean(localSettings.filterDeviceSettings);
        const localSkipVectors = Boolean(localSettings.skipVectors);
        const localSyncScopes = normalizeSyncScopes(localSettings.syncScopes);
        const propagateDeletes = Boolean(localSettings.propagateDeletes);
        const effectiveMode = peer.mode || 'two-way';

        throwIfAborted(signal);

        let done = 0;
        let total = 0;
        let bytesTransferred = 0;
        let wireBytes = 0;
        let totalBytes = 0;

        emit({
            phase: 'scanning',
            peerId,
            done: 0,
            total: 0,
            bytesTransferred: 0,
            totalBytes: 0,
            wireBytes: 0,
            currentFile: null,
        });

        let localManifest = await store.reconcileManifest({
            includeSecrets: localIncludeSecrets,
            filterDeviceSettings: localFilterSettings,
            skipVectors: localSkipVectors,
            syncScopes: localSyncScopes,
            maxFileBytes: MAX_CHUNKED_FILE_BYTES,
        });

        const manifestRes = await sendEncryptedRpc({
            store,
            peer,
            payload: {
                op: 'manifest',
                includeSecrets: localIncludeSecrets,
                filterDeviceSettings: localFilterSettings,
                skipVectors: localSkipVectors,
                syncScopes: localSyncScopes,
                capabilities: CLIENT_CAPABILITIES,
            },
            timeoutMs: METADATA_TIMEOUT_MS,
            signal,
        });
        const remoteManifest = manifestRes.data;
        if (!remoteManifest || remoteManifest.ok !== true) {
            throw new Error(remoteManifest?.error || 'Failed to fetch remote manifest');
        }

        const remoteCaps = new Set(Array.isArray(remoteManifest.capabilities) ? remoteManifest.capabilities : []);
        const useBlobTransport = remoteCaps.has('blob-v1');
        const useGzip = useBlobTransport && remoteCaps.has('gzip');
        const useChunkedTransport = useBlobTransport && remoteCaps.has('chunked-v1');
        const effectiveMaxFileBytes = useChunkedTransport ? MAX_CHUNKED_FILE_BYTES : MAX_FILE_BYTES;

        const effectiveIncludeSecrets = Boolean(
            localIncludeSecrets && remoteManifest.includeSecrets,
        );
        const effectiveFilterSettings = Boolean(
            localFilterSettings && (remoteManifest.filterDeviceSettings ?? true),
        );
        const effectiveSkipVectors = Boolean(
            localSkipVectors || remoteManifest.skipVectors,
        );
        const effectiveSyncScopes = intersectSyncScopes(localSyncScopes, remoteManifest.syncScopes);

        const syncScopesChanged = (
            effectiveSyncScopes.chats !== localSyncScopes.chats ||
            effectiveSyncScopes.settings !== localSyncScopes.settings ||
            effectiveSyncScopes.characters !== localSyncScopes.characters ||
            effectiveSyncScopes.media !== localSyncScopes.media
        );

        if (
            effectiveFilterSettings !== localFilterSettings ||
            effectiveSkipVectors !== localSkipVectors ||
            syncScopesChanged ||
            !useChunkedTransport
        ) {
            localManifest = await store.reconcileManifest({
                includeSecrets: effectiveIncludeSecrets,
                filterDeviceSettings: effectiveFilterSettings,
                skipVectors: effectiveSkipVectors,
                syncScopes: effectiveSyncScopes,
                maxFileBytes: effectiveMaxFileBytes,
            });
        }

        const localEntries = {};
        for (const [relPath, entry] of Object.entries(localManifest.entries || {})) {
            if (!entry.deleted && typeof entry.size === 'number' && entry.size > effectiveMaxFileBytes) {
                continue;
            }
            if (isAllowedRelPath(relPath, {
                includeSecrets: effectiveIncludeSecrets,
                skipVectors: effectiveSkipVectors,
                syncScopes: effectiveSyncScopes,
            })) {
                localEntries[relPath] = entry;
            }
        }

        const remoteEntries = sanitizeRemoteEntries(remoteManifest.entries, {
            includeSecrets: effectiveIncludeSecrets,
            skipVectors: effectiveSkipVectors,
            syncScopes: effectiveSyncScopes,
            maxFileBytes: effectiveMaxFileBytes,
        });

        const plan = planSync({
            localEntries,
            remoteEntries,
            propagateDeletes,
            mode: effectiveMode,
            strategy: effectiveStrategy,
        });

        total = plan.pull.length
            + plan.push.length
            + plan.conflicts.length
            + (propagateDeletes ? (plan.deleteLocal.length + plan.deleteRemote.length) : 0);
        totalBytes = plan.totalBytes || 0;

        emit({
            phase: 'planned',
            peerId,
            plan,
            done: 0,
            total,
            bytesTransferred: 0,
            totalBytes,
            wireBytes: 0,
            currentFile: null,
        });

        if (dryRun) {
            return {
                dryRun: true,
                peerId,
                mode: effectiveMode,
                strategy: effectiveStrategy,
                includeSecrets: effectiveIncludeSecrets,
                filterDeviceSettings: effectiveFilterSettings,
                skipVectors: effectiveSkipVectors,
                propagateDeletes,
                plan,
                summary: {
                    pulled: 0,
                    pushed: 0,
                    deletedLocal: 0,
                    deletedRemote: 0,
                    conflicts: plan.conflicts.length,
                    unchanged: plan.unchanged,
                    keptLocal: plan.keptLocal.length,
                    keptRemote: plan.keptRemote.length,
                    errors: 0,
                    totalBytes,
                },
            };
        }

        const localMetaUpdates = { ...plan.metaUpdates };
        const remoteMetaUpdates = {};
        for (const [relPath, meta] of Object.entries(plan.metaUpdates)) {
            const rem = hasOwn(remoteEntries, relPath) ? remoteEntries[relPath] : null;
            if (!rem || rem.deleted !== meta.deleted || compareVC(meta.vc, rem.vc) !== 'equal') {
                remoteMetaUpdates[relPath] = meta;
            }
        }
        if (effectiveMode !== 'receive-only' && effectiveStrategy !== 'seed-pull') {
            for (const [relPath, localEntry] of Object.entries(localEntries)) {
                if (localEntry.deleted && !hasOwn(remoteEntries, relPath) && !isEmptyVC(localEntry.vc)) {
                    remoteMetaUpdates[relPath] = {
                        sha256: null,
                        deleted: true,
                        vc: localEntry.vc,
                    };
                }
            }
        }

        const pulled = [];
        const pushed = [];
        const deletedLocal = [];
        const deletedRemote = [];
        const conflicts = [];
        const errors = [];

        const fetchRemoteFile = async (relPath) => {
            if (useBlobTransport) {
                return withTransientRetry(async () => {
                    const res = await sendEncryptedBlob({
                        store,
                        peer,
                        meta: {
                            op: 'getBlob',
                            path: relPath,
                            acceptGzip: useGzip,
                            includeSecrets: effectiveIncludeSecrets,
                            filterDeviceSettings: effectiveFilterSettings,
                            skipVectors: effectiveSkipVectors,
                            syncScopes: effectiveSyncScopes,
                        },
                        timeoutMs: TRANSFER_TIMEOUT_MS,
                        signal,
                    });
                    if (!res.meta || res.meta.ok !== true || typeof res.meta.sha256 !== 'string') {
                        const err = new Error(res.meta?.error || 'Remote getBlob failed');
                        err.nonTransient = true;
                        throw err;
                    }
                    let buf = res.body;
                    if (res.meta.encoding === 'gzip') {
                        buf = await gunzipAsync(res.body, { maxOutputLength: MAX_FILE_BYTES });
                    }
                    return {
                        buf,
                        sha256: res.meta.sha256.toLowerCase(),
                        mtimeMs: res.meta.mtimeMs,
                        vc: res.meta.vc,
                        wireBytes: res.wireBytes || res.body.length,
                    };
                }, MAX_TRANSFER_RETRIES, signal);
            }

            return withTransientRetry(async () => {
                const res = await sendEncryptedRpc({
                    store,
                    peer,
                    payload: {
                        op: 'getFile',
                        path: relPath,
                        includeSecrets: effectiveIncludeSecrets,
                        filterDeviceSettings: effectiveFilterSettings,
                        skipVectors: effectiveSkipVectors,
                        syncScopes: effectiveSyncScopes,
                    },
                    timeoutMs: TRANSFER_TIMEOUT_MS,
                    signal,
                });
                const fileRes = res.data;
                if (!fileRes || fileRes.ok !== true || typeof fileRes.sha256 !== 'string' || typeof fileRes.dataBase64 !== 'string') {
                    throw new Error(fileRes?.error || 'Remote getFile failed');
                }
                const buf = decodeStrictBase64(fileRes.dataBase64, { allowEmpty: true });
                return {
                    buf,
                    sha256: fileRes.sha256.toLowerCase(),
                    mtimeMs: fileRes.mtimeMs,
                    vc: fileRes.vc,
                    wireBytes: Math.ceil(buf.length * 1.78),
                };
            }, MAX_TRANSFER_RETRIES, signal);
        };

        const pullFileChunked = async (relPath, remoteEntry) => {
            const targetAbs = resolveSafePath(store.dataRoot, relPath, {
                includeSecrets: effectiveIncludeSecrets,
                skipVectors: effectiveSkipVectors,
                syncScopes: effectiveSyncScopes,
            });
            await fsp.mkdir(path.dirname(targetAbs), { recursive: true });
            const stagedTmp = path.join(path.dirname(targetAbs), `.sb-sync-pull-${crypto.randomUUID()}.tmp`);
            let fh = null;
            let committed = false;
            try {
                fh = await fsp.open(stagedTmp, 'wx', 0o600);
                let offset = 0;
                let eof = false;
                let totalWire = 0;
                let remoteSha = remoteEntry?.sha256 || null;
                let remoteMtimeMs = remoteEntry?.mtimeMs || 0;
                let remoteVc = remoteEntry?.vc || {};
                const effectiveChunkLen = Math.max(1024, Math.min(chunkSizeBytes || BLOB_CHUNK_BYTES, MAX_FILE_BYTES));

                while (!eof) {
                    throwIfAborted(signal);
                    const res = await withTransientRetry(async () => sendEncryptedBlob({
                        store,
                        peer,
                        meta: {
                            op: 'getBlobChunk',
                            path: relPath,
                            offset,
                            length: effectiveChunkLen,
                            includeSecrets: effectiveIncludeSecrets,
                            skipVectors: effectiveSkipVectors,
                            syncScopes: effectiveSyncScopes,
                        },
                        timeoutMs: TRANSFER_TIMEOUT_MS,
                        signal,
                    }), MAX_TRANSFER_RETRIES, signal);
                    if (!res.meta || res.meta.ok !== true) {
                        const err = new Error(res.meta?.error || 'Remote getBlobChunk failed');
                        err.nonTransient = true;
                        throw err;
                    }
                    if (res.body.length > 0) {
                        await fh.write(res.body, 0, res.body.length, offset);
                        offset += res.body.length;
                    }
                    totalWire += res.wireBytes || res.body.length;
                    if (typeof res.meta.sha256 === 'string' && SHA256_HEX_RE.test(res.meta.sha256)) {
                        remoteSha = res.meta.sha256.toLowerCase();
                    }
                    if (typeof res.meta.mtimeMs === 'number' && Number.isFinite(res.meta.mtimeMs)) {
                        remoteMtimeMs = res.meta.mtimeMs;
                    }
                    if (res.meta.vc) {
                        remoteVc = mergeVC(remoteVc, normalizeVC(res.meta.vc));
                    }
                    eof = Boolean(res.meta.eof) || res.body.length === 0;
                }
                await fh.sync().catch(() => {});
                await fh.close();
                fh = null;

                if (!remoteSha) {
                    throw new Error('Missing expected SHA-256 for chunked pull');
                }
                const localEntry = hasOwn(localEntries, relPath) ? localEntries[relPath] : null;
                const isForceOverwrite = Boolean(plan.forceOverwrite && hasOwn(plan.forceOverwrite, relPath) && plan.forceOverwrite[relPath]);
                const currentLocalHash = await store.getFileHashIfExists(relPath, {
                    includeSecrets: effectiveIncludeSecrets,
                    filterDeviceSettings: false,
                    skipVectors: effectiveSkipVectors,
                    syncScopes: effectiveSyncScopes,
                });

                if (!isForceOverwrite && currentLocalHash !== null && currentLocalHash !== remoteSha) {
                    const localChangedDuringSync = !localEntry || localEntry.deleted || currentLocalHash !== localEntry.sha256;
                    const notDominated = localEntry && !localEntry.deleted && compareVC(remoteVc, localEntry.vc) !== 'dominates';
                    if (localChangedDuringSync || notDominated) {
                        const savedPath = await store.saveConflictCopyFromTempPath(relPath, stagedTmp, {
                            remoteDeviceId: peerId,
                            mtimeMs: remoteMtimeMs,
                            includeSecrets: effectiveIncludeSecrets,
                        });
                        committed = true;
                        conflicts.push({
                            path: relPath,
                            savedPath,
                            reason: 'concurrent_local_edit',
                            localSha256: currentLocalHash,
                            remoteSha256: remoteSha,
                            localVc: localEntry?.vc || {},
                            remoteVc,
                        });
                        return {
                            conflicted: true,
                            size: offset,
                            wireBytes: totalWire,
                        };
                    }
                }

                let writeVc = mergeVC(localEntry?.vc || {}, remoteVc);
                if (isEmptyVC(writeVc)) {
                    writeVc = incrementVC({}, peerId);
                } else if (hasOwn(plan.resolvedVcs, relPath)) {
                    writeVc = incrementVC(mergeVC(plan.resolvedVcs[relPath], remoteVc), myId);
                    remoteMetaUpdates[relPath] = {
                        sha256: remoteSha,
                        deleted: false,
                        vc: writeVc,
                    };
                }
                const saved = await store.commitStagedFileAtomic(relPath, stagedTmp, {
                    expectedSha256: remoteSha,
                    mtimeMs: remoteMtimeMs,
                    includeSecrets: effectiveIncludeSecrets,
                    skipVectors: effectiveSkipVectors,
                    syncScopes: effectiveSyncScopes,
                    backupExisting: Boolean(currentLocalHash) || isForceOverwrite,
                    backupSnapshot: syncBackup,
                    deferStateFlush: true,
                    vc: writeVc,
                    updatedBy: peerId,
                });
                committed = true;
                return {
                    conflicted: false,
                    size: saved.size,
                    wireBytes: totalWire,
                };
            } finally {
                if (fh) {
                    await fh.close().catch(() => {});
                }
                if (!committed) {
                    await fsp.unlink(stagedTmp).catch(() => {});
                }
            }
        };

        const pushFileChunked = async ({ relPath, localEntry, pushVc, isForceOverwrite }) => {
            const absPath = resolveSafePath(store.dataRoot, relPath, {
                includeSecrets: effectiveIncludeSecrets,
                skipVectors: effectiveSkipVectors,
                syncScopes: effectiveSyncScopes,
            });
            const lst = await fsp.lstat(absPath);
            if (lst.isSymbolicLink() || !lst.isFile()) {
                throw new Error('Target is not a regular file');
            }
            const fileSha = localEntry?.sha256 || await store.getFileHashIfExists(relPath, {
                includeSecrets: effectiveIncludeSecrets,
                filterDeviceSettings: false,
                skipVectors: effectiveSkipVectors,
                syncScopes: effectiveSyncScopes,
            });
            const totalSize = lst.size;
            const mtimeMs = lst.mtimeMs;
            const startRes = await withTransientRetry(async () => sendEncryptedBlob({
                store,
                peer,
                meta: {
                    op: 'putBlobChunkStart',
                    path: relPath,
                    sha256: fileSha,
                    totalSize,
                    mtimeMs,
                    vc: pushVc,
                    forceOverwrite: isForceOverwrite,
                    includeSecrets: effectiveIncludeSecrets,
                    skipVectors: effectiveSkipVectors,
                    syncScopes: effectiveSyncScopes,
                },
                timeoutMs: METADATA_TIMEOUT_MS,
                signal,
            }), MAX_TRANSFER_RETRIES, signal);
            if (!startRes.meta || startRes.meta.ok !== true || typeof startRes.meta.uploadId !== 'string') {
                return { putRes: startRes.meta, wireBytes: startRes.wireBytes || 0, size: totalSize, sha256: fileSha };
            }
            const uploadId = startRes.meta.uploadId;
            const effectiveChunkLen = Math.max(
                1024,
                Math.min(chunkSizeBytes || BLOB_CHUNK_BYTES, startRes.meta.chunkSize || BLOB_CHUNK_BYTES),
            );
            let offset = 0;
            let totalWire = startRes.wireBytes || 0;
            let committed = false;
            try {
                while (offset < totalSize || (totalSize === 0 && offset === 0)) {
                    throwIfAborted(signal);
                    const chunkData = await store.readFileChunkSafe(relPath, {
                        offset,
                        length: effectiveChunkLen,
                        includeSecrets: effectiveIncludeSecrets,
                        skipVectors: effectiveSkipVectors,
                        syncScopes: effectiveSyncScopes,
                    });
                    const chunkRes = await withTransientRetry(async () => sendEncryptedBlob({
                        store,
                        peer,
                        meta: {
                            op: 'putBlobChunk',
                            uploadId,
                            offset,
                        },
                        bodyBuffer: chunkData.chunk,
                        timeoutMs: TRANSFER_TIMEOUT_MS,
                        signal,
                    }), MAX_TRANSFER_RETRIES, signal);
                    totalWire += chunkRes.wireBytes || chunkData.chunk.length;
                    if (!chunkRes.meta || chunkRes.meta.ok !== true) {
                        return { putRes: chunkRes.meta, wireBytes: totalWire, size: totalSize, sha256: fileSha };
                    }
                    offset += chunkData.chunk.length;
                    if (chunkData.eof || totalSize === 0) {
                        break;
                    }
                }
                const commitRes = await withTransientRetry(async () => sendEncryptedBlob({
                    store,
                    peer,
                    meta: {
                        op: 'putBlobChunkCommit',
                        uploadId,
                    },
                    timeoutMs: TRANSFER_TIMEOUT_MS,
                    signal,
                }), MAX_TRANSFER_RETRIES, signal);
                committed = true;
                totalWire += commitRes.wireBytes || 0;
                return {
                    putRes: commitRes.meta,
                    wireBytes: totalWire,
                    size: totalSize,
                    sha256: fileSha,
                };
            } finally {
                if (!committed) {
                    // Best-effort abort so server closes fd and deletes staged temp file immediately even on cancel.
                    await sendEncryptedBlob({
                        store,
                        peer,
                        meta: {
                            op: 'putBlobChunkAbort',
                            uploadId,
                        },
                        timeoutMs: 5_000,
                        signal: null,
                    }).catch(() => {});
                }
            }
        };

        const uploadFileToRemote = async ({ relPath, rawFile, pushVc, isForceOverwrite }) => {
            if (useBlobTransport) {
                let wireBuf = rawFile.buffer;
                let encoding = 'raw';
                if (useGzip && isCompressiblePath(relPath) && rawFile.buffer.length >= GZIP_MIN_BYTES) {
                    const compressed = await gzipAsync(rawFile.buffer, { level: 4 });
                    if (compressed.length + 32 < rawFile.buffer.length) {
                        wireBuf = compressed;
                        encoding = 'gzip';
                    }
                }
                const meta = {
                    op: 'putBlob',
                    path: relPath,
                    sha256: rawFile.sha256,
                    mtimeMs: rawFile.mtimeMs,
                    encoding,
                    vc: pushVc,
                    includeSecrets: effectiveIncludeSecrets,
                    filterDeviceSettings: effectiveFilterSettings,
                    skipVectors: effectiveSkipVectors,
                    syncScopes: effectiveSyncScopes,
                };
                if (isForceOverwrite) {
                    meta.forceOverwrite = true;
                }
                return withTransientRetry(async () => {
                    const res = await sendEncryptedBlob({
                        store,
                        peer,
                        meta,
                        bodyBuffer: wireBuf,
                        timeoutMs: TRANSFER_TIMEOUT_MS,
                        signal,
                    });
                    return {
                        putRes: res.meta,
                        wireBytes: res.wireBytes || wireBuf.length,
                    };
                }, MAX_TRANSFER_RETRIES, signal);
            }

            const putPayload = {
                op: 'putFile',
                path: relPath,
                sha256: rawFile.sha256,
                mtimeMs: rawFile.mtimeMs,
                dataBase64: rawFile.buffer.toString('base64'),
                vc: pushVc,
                includeSecrets: effectiveIncludeSecrets,
                filterDeviceSettings: effectiveFilterSettings,
                skipVectors: effectiveSkipVectors,
                syncScopes: effectiveSyncScopes,
            };
            if (isForceOverwrite) {
                putPayload.forceOverwrite = true;
            }
            return withTransientRetry(async () => {
                const res = await sendEncryptedRpc({
                    store,
                    peer,
                    payload: putPayload,
                    timeoutMs: TRANSFER_TIMEOUT_MS,
                    signal,
                });
                return {
                    putRes: res.data,
                    wireBytes: Math.ceil(rawFile.size * 1.78),
                };
            }, MAX_TRANSFER_RETRIES, signal);
        };

        const batchStarted = typeof store.beginBatch === 'function';
        if (batchStarted) {
            store.beginBatch();
        }
        const autoBackupEnabled = localSettings.autoBackup !== false;
        const syncBackup = (autoBackupEnabled && typeof store.beginBackupSnapshot === 'function')
            ? store.beginBackupSnapshot({
                reason: 'sync',
                peerId,
                peerName: peer.deviceName || peerId,
                strategy: effectiveStrategy || effectiveMode,
                scopes: localSettings.backupScopes,
            })
            : null;
        let finalizedBackupMeta = null;

        try {
            if (plan.pull.length > 0) {
                await runPool(plan.pull, concurrency, async (relPath) => {
                    throwIfAborted(signal);
                    emit({
                        phase: 'pulling',
                        peerId,
                        path: relPath,
                        currentFile: relPath,
                        done,
                        total,
                        bytesTransferred,
                        totalBytes,
                        wireBytes,
                    });
                    try {
                        const remoteEntry = hasOwn(remoteEntries, relPath) ? remoteEntries[relPath] : null;
                        if (
                            useChunkedTransport &&
                            relPath !== 'settings.json' &&
                            remoteEntry &&
                            typeof remoteEntry.size === 'number' &&
                            remoteEntry.size > chunkThresholdBytes
                        ) {
                            const chunkedRes = await pullFileChunked(relPath, remoteEntry);
                            bytesTransferred += chunkedRes.size;
                            wireBytes += chunkedRes.wireBytes;
                            if (!chunkedRes.conflicted) {
                                pulled.push(relPath);
                            }
                            return;
                        }

                        const fileRes = await fetchRemoteFile(relPath);
                        const expectedSha = fileRes.sha256;
                        const buf = fileRes.buf;
                        if (sha256Hex(buf) !== expectedSha) {
                            errors.push({ op: 'pull', path: relPath, error: 'Downloaded file SHA-256 mismatch' });
                            return;
                        }

                        const fileVc = normalizeVC(fileRes.vc);
                        const remoteVc = !isEmptyVC(fileVc)
                            ? mergeVC(remoteEntry?.vc || {}, fileVc)
                            : (remoteEntry?.vc || {});

                        const currentLocalHash = await store.getFileHashIfExists(relPath, {
                            includeSecrets: effectiveIncludeSecrets,
                            filterDeviceSettings: effectiveFilterSettings,
                            skipVectors: effectiveSkipVectors,
                            syncScopes: effectiveSyncScopes,
                        });
                        const localEntry = hasOwn(localEntries, relPath) ? localEntries[relPath] : null;
                        const isForceOverwrite = Boolean(
                            plan.forceOverwrite &&
                            hasOwn(plan.forceOverwrite, relPath) &&
                            plan.forceOverwrite[relPath],
                        );

                        if (!isForceOverwrite && currentLocalHash !== null && currentLocalHash !== expectedSha) {
                            const localChangedDuringSync = !localEntry || localEntry.deleted || currentLocalHash !== localEntry.sha256;
                            const notDominated = localEntry && !localEntry.deleted && compareVC(remoteVc, localEntry.vc) !== 'dominates';
                            if (localChangedDuringSync || notDominated) {
                                // Align disk bytes when only rotated integrity slug differs so both peers converge to identical SHA-256.
                                if (relPath.toLowerCase().endsWith('.jsonl')) {
                                    try {
                                        const localRaw = await store.readFileRawSafe(relPath, {
                                            includeSecrets: effectiveIncludeSecrets,
                                            filterDeviceSettings: effectiveFilterSettings,
                                            skipVectors: effectiveSkipVectors,
                                            syncScopes: effectiveSyncScopes,
                                        });
                                        if (areChatsSemanticallyEqual(localRaw.buffer, buf)) {
                                            const mergedVc = mergeVC(localEntry?.vc || {}, remoteVc);
                                            await store.writeFileAtomic(relPath, buf, {
                                                expectedSha256: expectedSha,
                                                mtimeMs: fileRes.mtimeMs,
                                                includeSecrets: effectiveIncludeSecrets,
                                                filterDeviceSettings: effectiveFilterSettings,
                                                skipVectors: effectiveSkipVectors,
                                                syncScopes: effectiveSyncScopes,
                                                backupExisting: false,
                                                backupSnapshot: null,
                                                deferStateFlush: true,
                                                vc: mergedVc,
                                                updatedBy: peerId,
                                            });
                                            remoteMetaUpdates[relPath] = { sha256: expectedSha, deleted: false, vc: mergedVc };
                                            bytesTransferred += buf.length;
                                            wireBytes += fileRes.wireBytes || buf.length;
                                            return;
                                        }
                                    } catch {
                                        // Fall through to conflict copy
                                    }
                                }
                                const savedPath = await store.saveConflictCopy(relPath, buf, {
                                    remoteDeviceId: peerId,
                                    mtimeMs: fileRes.mtimeMs,
                                    includeSecrets: effectiveIncludeSecrets,
                                });
                                bytesTransferred += buf.length;
                                wireBytes += fileRes.wireBytes || buf.length;
                                conflicts.push({
                                    path: relPath,
                                    savedPath,
                                    reason: 'concurrent_local_edit',
                                    localSha256: currentLocalHash,
                                    remoteSha256: expectedSha,
                                    localVc: localEntry?.vc || {},
                                    remoteVc,
                                });
                                return;
                            }
                        }

                        let writeVc;
                        if (isForceOverwrite) {
                            const merged = mergeVC(localEntry?.vc || {}, remoteVc);
                            writeVc = isEmptyVC(merged) ? incrementVC({}, peerId) : merged;
                            if (compareVC(writeVc, remoteVc) !== 'equal') {
                                remoteMetaUpdates[relPath] = {
                                    sha256: expectedSha,
                                    deleted: false,
                                    vc: writeVc,
                                };
                            }
                        } else if (hasOwn(plan.resolvedVcs, relPath)) {
                            writeVc = incrementVC(mergeVC(plan.resolvedVcs[relPath], remoteVc), myId);
                            remoteMetaUpdates[relPath] = {
                                sha256: expectedSha,
                                deleted: false,
                                vc: writeVc,
                            };
                        } else {
                            const merged = mergeVC(localEntry?.vc || {}, remoteVc);
                            writeVc = isEmptyVC(merged) ? incrementVC({}, peerId) : merged;
                        }

                        await store.writeFileAtomic(relPath, buf, {
                            expectedSha256: expectedSha,
                            mtimeMs: fileRes.mtimeMs,
                            includeSecrets: effectiveIncludeSecrets,
                            filterDeviceSettings: effectiveFilterSettings,
                            skipVectors: effectiveSkipVectors,
                            syncScopes: effectiveSyncScopes,
                            backupExisting: Boolean(currentLocalHash) || isForceOverwrite,
                            backupSnapshot: syncBackup,
                            deferStateFlush: true,
                            vc: writeVc,
                            updatedBy: peerId,
                        });
                        bytesTransferred += buf.length;
                        wireBytes += fileRes.wireBytes || buf.length;
                        pulled.push(relPath);
                    } catch (err) {
                        if (signal?.aborted || err?.code === 'ABORT_ERR' || err?.name === 'AbortError') {
                            throw createAbortError();
                        }
                        errors.push({ op: 'pull', path: relPath, error: err?.message || 'Pull failed' });
                    } finally {
                        done += 1;
                        emit({
                            phase: 'pulling',
                            peerId,
                            path: relPath,
                            currentFile: relPath,
                            done,
                            total,
                            bytesTransferred,
                            totalBytes,
                            wireBytes,
                        });
                    }
                }, signal);
            }

            if (plan.push.length > 0) {
                await runPool(plan.push, concurrency, async (relPath) => {
                    throwIfAborted(signal);
                    emit({
                        phase: 'pushing',
                        peerId,
                        path: relPath,
                        currentFile: relPath,
                        done,
                        total,
                        bytesTransferred,
                        totalBytes,
                        wireBytes,
                    });
                    try {
                        let localEntry = store.getEntry(relPath) || (hasOwn(localEntries, relPath) ? localEntries[relPath] : null);
                        const remoteEntry = hasOwn(remoteEntries, relPath) ? remoteEntries[relPath] : null;
                        const isForceOverwrite = Boolean(
                            plan.forceOverwrite &&
                            hasOwn(plan.forceOverwrite, relPath) &&
                            plan.forceOverwrite[relPath],
                        );

                        if (
                            useChunkedTransport &&
                            relPath !== 'settings.json' &&
                            localEntry &&
                            typeof localEntry.size === 'number' &&
                            localEntry.size > chunkThresholdBytes
                        ) {
                            const prevLocalVc = normalizeVC(localEntry.vc);
                            let pushVc = !isEmptyVC(prevLocalVc) ? prevLocalVc : incrementVC({}, myId);
                            if (isForceOverwrite) {
                                pushVc = incrementVC(mergeVC(pushVc, remoteEntry?.vc || {}), myId);
                            } else if (hasOwn(plan.resolvedVcs, relPath)) {
                                pushVc = incrementVC(mergeVC(plan.resolvedVcs[relPath], pushVc), myId);
                            }
                            if (compareVC(pushVc, prevLocalVc) !== 'equal') {
                                localEntry = await store.applyEntryMetadata(relPath, {
                                    sha256: localEntry.sha256,
                                    deleted: false,
                                    vc: pushVc,
                                    size: localEntry.size,
                                    mtimeMs: localEntry.mtimeMs,
                                    updatedBy: myId,
                                }, { deferStateFlush: true });
                            }
                            const { putRes, wireBytes: sentWire, size: sentSize, sha256: sentSha } = await pushFileChunked({
                                relPath,
                                localEntry,
                                pushVc,
                                isForceOverwrite,
                            });
                            if (!putRes || putRes.ok !== true) {
                                errors.push({ op: 'push', path: relPath, error: putRes?.error || 'Remote chunked push failed' });
                                return;
                            }
                            if (putRes.mode === 'conflict') {
                                conflicts.push({
                                    path: relPath,
                                    remoteSavedPath: putRes.savedPath || null,
                                    reason: 'remote_conflict',
                                    localSha256: sentSha,
                                    remoteSha256: putRes.localSha256 || null,
                                    localVc: pushVc,
                                    remoteVc: normalizeVC(putRes.localVc),
                                });
                                return;
                            }
                            const ackVc = normalizeVC(putRes.vc);
                            const mergedAckVc = mergeVC(pushVc, ackVc);
                            if (!isEmptyVC(mergedAckVc) && compareVC(mergedAckVc, localEntry.vc) !== 'equal') {
                                localMetaUpdates[relPath] = {
                                    sha256: sentSha,
                                    deleted: false,
                                    vc: mergedAckVc,
                                };
                            }
                            bytesTransferred += sentSize;
                            wireBytes += sentWire || sentSize;
                            pushed.push(relPath);
                            return;
                        }

                        const rawFile = await store.readFileRawSafe(relPath, {
                            includeSecrets: effectiveIncludeSecrets,
                            filterDeviceSettings: effectiveFilterSettings,
                            skipVectors: effectiveSkipVectors,
                            syncScopes: effectiveSyncScopes,
                        });
                        let pushVc;

                        if (localEntry && !localEntry.deleted && localEntry.sha256 === rawFile.sha256 && !isEmptyVC(localEntry.vc)) {
                            pushVc = normalizeVC(localEntry.vc);
                        } else {
                            pushVc = incrementVC(localEntry?.vc || {}, myId);
                            localEntry = await store.applyEntryMetadata(relPath, {
                                sha256: rawFile.sha256,
                                deleted: false,
                                vc: pushVc,
                                size: rawFile.size,
                                mtimeMs: rawFile.mtimeMs,
                                updatedBy: myId,
                            }, { deferStateFlush: true });
                        }

                        if (isForceOverwrite) {
                            pushVc = incrementVC(mergeVC(pushVc, remoteEntry?.vc || {}), myId);
                            localEntry = await store.applyEntryMetadata(relPath, {
                                sha256: rawFile.sha256,
                                deleted: false,
                                vc: pushVc,
                                size: rawFile.size,
                                mtimeMs: rawFile.mtimeMs,
                                updatedBy: myId,
                            }, { deferStateFlush: true });
                        } else if (hasOwn(plan.resolvedVcs, relPath)) {
                            pushVc = incrementVC(mergeVC(plan.resolvedVcs[relPath], pushVc), myId);
                            localEntry = await store.applyEntryMetadata(relPath, {
                                sha256: rawFile.sha256,
                                deleted: false,
                                vc: pushVc,
                                size: rawFile.size,
                                mtimeMs: rawFile.mtimeMs,
                                updatedBy: myId,
                            }, { deferStateFlush: true });
                        }

                        const { putRes, wireBytes: sentWire } = await uploadFileToRemote({
                            relPath,
                            rawFile,
                            pushVc,
                            isForceOverwrite,
                        });
                        if (!putRes || putRes.ok !== true) {
                            errors.push({ op: 'push', path: relPath, error: putRes?.error || 'Remote putFile failed' });
                            return;
                        }
                        if (putRes.mode === 'conflict') {
                            conflicts.push({
                                path: relPath,
                                remoteSavedPath: putRes.savedPath,
                                reason: 'remote_conflict',
                                localSha256: rawFile.sha256,
                                remoteSha256: putRes.localSha256 || null,
                                localVc: pushVc,
                                remoteVc: normalizeVC(putRes.localVc),
                            });
                            return;
                        }
                        const ackVc = normalizeVC(putRes.vc);
                        if (!isEmptyVC(ackVc) && compareVC(ackVc, pushVc) !== 'equal') {
                            localMetaUpdates[relPath] = {
                                sha256: rawFile.sha256,
                                deleted: false,
                                vc: mergeVC(pushVc, ackVc),
                            };
                        }
                        bytesTransferred += rawFile.size;
                        wireBytes += sentWire || rawFile.size;
                        pushed.push(relPath);
                    } catch (err) {
                        if (signal?.aborted || err?.code === 'ABORT_ERR' || err?.name === 'AbortError') {
                            throw createAbortError();
                        }
                        errors.push({ op: 'push', path: relPath, error: err?.message || 'Push failed' });
                    } finally {
                        done += 1;
                        emit({
                            phase: 'pushing',
                            peerId,
                            path: relPath,
                            currentFile: relPath,
                            done,
                            total,
                            bytesTransferred,
                            totalBytes,
                            wireBytes,
                        });
                    }
                }, signal);
            }

            for (const conflict of plan.conflicts) {
                throwIfAborted(signal);
                emit({
                    phase: 'pulling',
                    peerId,
                    path: conflict.path,
                    currentFile: conflict.path,
                    done,
                    total,
                    bytesTransferred,
                    totalBytes,
                    wireBytes,
                });
                try {
                    const fileRes = await fetchRemoteFile(conflict.path);
                    const expectedSha = fileRes.sha256;
                    const buf = fileRes.buf;
                    if (sha256Hex(buf) !== expectedSha) {
                        errors.push({ op: 'conflict', path: conflict.path, error: 'Conflict copy SHA-256 mismatch' });
                        conflicts.push({ ...conflict, savedPath: null });
                        continue;
                    }
                    const latestRemoteVc = mergeVC(conflict.remoteVc || {}, normalizeVC(fileRes.vc));

                    // Align disk bytes when both sides hold identical messages with rotated integrity slugs so raw SHA-256 converges.
                    if (conflict.path.toLowerCase().endsWith('.jsonl')) {
                        try {
                            const localRaw = await store.readFileRawSafe(conflict.path, {
                                includeSecrets: effectiveIncludeSecrets,
                                filterDeviceSettings: effectiveFilterSettings,
                                skipVectors: effectiveSkipVectors,
                                syncScopes: effectiveSyncScopes,
                            });
                            if (areChatsSemanticallyEqual(localRaw.buffer, buf)) {
                                const mergedVc = mergeVC(conflict.localVc || {}, latestRemoteVc);
                                await store.writeFileAtomic(conflict.path, buf, {
                                    expectedSha256: expectedSha,
                                    mtimeMs: fileRes.mtimeMs,
                                    includeSecrets: effectiveIncludeSecrets,
                                    filterDeviceSettings: effectiveFilterSettings,
                                    skipVectors: effectiveSkipVectors,
                                    syncScopes: effectiveSyncScopes,
                                    backupExisting: false,
                                    backupSnapshot: null,
                                    deferStateFlush: true,
                                    vc: mergedVc,
                                    updatedBy: peerId,
                                });
                                remoteMetaUpdates[conflict.path] = {
                                    sha256: expectedSha,
                                    deleted: false,
                                    vc: mergedVc,
                                };
                                bytesTransferred += buf.length;
                                wireBytes += fileRes.wireBytes || buf.length;
                                continue;
                            }
                        } catch {
                            // Fall through to safe conflict copy
                        }
                    }

                    const savedPath = await store.saveConflictCopy(conflict.path, buf, {
                        remoteDeviceId: peerId,
                        mtimeMs: fileRes.mtimeMs,
                        includeSecrets: effectiveIncludeSecrets,
                    });
                    bytesTransferred += buf.length;
                    wireBytes += fileRes.wireBytes || buf.length;
                    conflicts.push({
                        ...conflict,
                        remoteVc: latestRemoteVc,
                        savedPath,
                    });
                } catch (err) {
                    if (signal?.aborted || err?.code === 'ABORT_ERR' || err?.name === 'AbortError') {
                        throw createAbortError();
                    }
                    errors.push({ op: 'conflict', path: conflict.path, error: err?.message || 'Conflict pull failed' });
                    conflicts.push({ ...conflict, savedPath: null });
                } finally {
                    done += 1;
                    emit({
                        phase: 'pulling',
                        peerId,
                        path: conflict.path,
                        currentFile: conflict.path,
                        done,
                        total,
                        bytesTransferred,
                        totalBytes,
                        wireBytes,
                    });
                }
            }

            if (propagateDeletes) {
                for (const relPath of plan.deleteLocal) {
                    throwIfAborted(signal);
                    emit({
                        phase: 'finalizing',
                        peerId,
                        path: relPath,
                        currentFile: relPath,
                        done,
                        total,
                        bytesTransferred,
                        totalBytes,
                        wireBytes,
                    });
                    try {
                        const localEntry = store.getEntry(relPath) || (hasOwn(localEntries, relPath) ? localEntries[relPath] : null);
                        const remoteEntry = hasOwn(remoteEntries, relPath) ? remoteEntries[relPath] : null;
                        if (
                            !localEntry ||
                            localEntry.deleted ||
                            !remoteEntry ||
                            !remoteEntry.deleted ||
                            compareVC(remoteEntry.vc, localEntry.vc) !== 'dominates'
                        ) {
                            continue;
                        }
                        const currentLocalHash = await store.getFileHashIfExists(relPath, {
                            includeSecrets: effectiveIncludeSecrets,
                            filterDeviceSettings: effectiveFilterSettings,
                            skipVectors: effectiveSkipVectors,
                            syncScopes: effectiveSyncScopes,
                        });
                        const mergedVc = mergeVC(localEntry.vc, remoteEntry.vc);
                        if (currentLocalHash && currentLocalHash === localEntry.sha256) {
                            const trashed = await store.trashFile(relPath, {
                                includeSecrets: effectiveIncludeSecrets,
                                syncScopes: effectiveSyncScopes,
                                backupSnapshot: syncBackup,
                                vc: mergedVc,
                                updatedBy: peerId,
                            });
                            if (trashed) {
                                deletedLocal.push(relPath);
                            }
                        } else if (!currentLocalHash) {
                            localMetaUpdates[relPath] = {
                                sha256: null,
                                deleted: true,
                                vc: mergedVc,
                            };
                        }
                    } catch (err) {
                        errors.push({ op: 'deleteLocal', path: relPath, error: err?.message || 'Local delete failed' });
                    } finally {
                        done += 1;
                        emit({
                            phase: 'finalizing',
                            peerId,
                            path: relPath,
                            currentFile: relPath,
                            done,
                            total,
                            bytesTransferred,
                            totalBytes,
                            wireBytes,
                        });
                    }
                }

                for (const relPath of plan.deleteRemote) {
                    throwIfAborted(signal);
                    emit({
                        phase: 'finalizing',
                        peerId,
                        path: relPath,
                        currentFile: relPath,
                        done,
                        total,
                        bytesTransferred,
                        totalBytes,
                        wireBytes,
                    });
                    try {
                        const localEntry = store.getEntry(relPath) || (hasOwn(localEntries, relPath) ? localEntries[relPath] : null);
                        if (!localEntry || !localEntry.deleted || isEmptyVC(localEntry.vc)) {
                            continue;
                        }
                        const res = await sendEncryptedRpc({
                            store,
                            peer,
                            payload: {
                                op: 'deleteFile',
                                path: relPath,
                                vc: localEntry.vc,
                                includeSecrets: effectiveIncludeSecrets,
                                filterDeviceSettings: effectiveFilterSettings,
                                skipVectors: effectiveSkipVectors,
                                syncScopes: effectiveSyncScopes,
                            },
                            timeoutMs: METADATA_TIMEOUT_MS,
                            signal,
                        });
                        if (res.data && res.data.ok === true) {
                            const ackVc = normalizeVC(res.data.vc);
                            if (!isEmptyVC(ackVc) && compareVC(ackVc, localEntry.vc) !== 'equal') {
                                localMetaUpdates[relPath] = {
                                    sha256: null,
                                    deleted: true,
                                    vc: mergeVC(localEntry.vc, ackVc),
                                };
                            }
                            deletedRemote.push(relPath);
                        } else if (res.data && res.data.reason === 'peer_mode_send_only') {
                            errors.push({
                                op: 'deleteRemote',
                                path: relPath,
                                error: res.data.error || 'Remote peer is send-only',
                            });
                        }
                    } catch (err) {
                        errors.push({ op: 'deleteRemote', path: relPath, error: err?.message || 'Remote delete failed' });
                    } finally {
                        done += 1;
                        emit({
                            phase: 'finalizing',
                            peerId,
                            path: relPath,
                            currentFile: relPath,
                            done,
                            total,
                            bytesTransferred,
                            totalBytes,
                            wireBytes,
                        });
                    }
                }
            }
        } finally {
            if (batchStarted && typeof store.endBatch === 'function') {
                await store.endBatch();
            }
            if (syncBackup && typeof store.finalizeBackupSnapshot === 'function') {
                try {
                    finalizedBackupMeta = await store.finalizeBackupSnapshot(syncBackup);
                } catch {
                    // Best-effort backup snapshot finalize
                }
            }
        }

        emit({
            phase: 'finalizing',
            peerId,
            done,
            total,
            bytesTransferred,
            totalBytes,
            wireBytes,
            currentFile: null,
        });

        if (Object.keys(localMetaUpdates).length > 0) {
            await store.applyEntryMetadataBatch(localMetaUpdates, {
                updatedBy: peerId,
            });
        }

        if (Object.keys(remoteMetaUpdates).length > 0) {
            try {
                await sendEncryptedRpc({
                    store,
                    peer,
                    payload: {
                        op: 'mergeMeta',
                        updates: remoteMetaUpdates,
                        includeSecrets: effectiveIncludeSecrets,
                        filterDeviceSettings: effectiveFilterSettings,
                        skipVectors: effectiveSkipVectors,
                    },
                    timeoutMs: METADATA_TIMEOUT_MS,
                });
            } catch {
                // Best-effort metadata clock convergence
            }
        }

        if (pushed.length > 0 || deletedRemote.length > 0 || (useBlobTransport && pulled.length > 0)) {
            try {
                await sendEncryptedRpc({
                    store,
                    peer,
                    payload: { op: 'flushState' },
                    timeoutMs: METADATA_TIMEOUT_MS,
                });
            } catch {
                // Best-effort remote state flush
            }
        }

        const summary = {
            pulled: pulled.length,
            pushed: pushed.length,
            deletedLocal: deletedLocal.length,
            deletedRemote: deletedRemote.length,
            conflicts: conflicts.length,
            unchanged: plan.unchanged,
            keptLocal: plan.keptLocal.length,
            keptRemote: plan.keptRemote.length,
            errors: errors.length,
            bytesTransferred,
            wireBytes,
            autoBackupEnabled,
            backupSnapshotId: finalizedBackupMeta?.id || null,
            transport: useBlobTransport ? (useGzip ? 'blob+gzip' : 'blob') : 'rpc-json',
        };
        await store.recordSyncResult(peerId, summary, conflicts, pulled);

        if (errors.length === 0) {
            await store.markPeerInitialSyncDone(peerId, true);
            if (enableAutoSyncOnComplete && !store.getSettings().autoSync) {
                try {
                    await store.updateSettings({ autoSync: true });
                } catch {
                    // Best-effort auto-sync activation after initial copy
                }
            }
            try {
                await sendEncryptedRpc({
                    store,
                    peer,
                    payload: {
                        op: 'markInitialSyncDone',
                        done: true,
                    },
                    timeoutMs: METADATA_TIMEOUT_MS,
                });
            } catch {
                // Best-effort initial sync onboarding completion on peer
            }
        }

        emit({
            phase: 'done',
            peerId,
            summary,
            done: total,
            total,
            bytesTransferred,
            totalBytes,
            wireBytes,
            currentFile: null,
        });

        return {
            dryRun: false,
            peerId,
            mode: effectiveMode,
            strategy: effectiveStrategy,
            includeSecrets: effectiveIncludeSecrets,
            filterDeviceSettings: effectiveFilterSettings,
            skipVectors: effectiveSkipVectors,
            propagateDeletes,
            plan,
            summary,
            pulled,
            pulledPaths: [...pulled],
            pushed,
            deletedLocal,
            deletedRemote,
            conflicts,
            errors,
        };
    } finally {
        activeSyncs.delete(lockKey);
    }
}

function isChatRelPath(relPath) {
    return typeof relPath === 'string' && (
        relPath.startsWith('chats/') ||
        relPath.startsWith('group chats/') ||
        relPath.startsWith('conversations/')
    );
}

/**
 * Lightweight read-only encrypted diff summary against one paired peer ("who is ahead?").
 * Never transfers file contents and never modifies disk state.
 */
export async function checkPeerDiffSummary({ store, peerId } = {}) {
    if (!store) {
        throw new Error('store is required');
    }
    if (typeof peerId !== 'string' || !peerId) {
        throw new Error('peerId is required');
    }
    const checkedAt = Date.now();
    try {
        const res = await syncWithPeer({ store, peerId, dryRun: true });
        const plan = res.plan || {};
        const pull = Array.isArray(plan.pull) ? plan.pull : [];
        const push = Array.isArray(plan.push) ? plan.push : [];
        const conflicts = Array.isArray(plan.conflicts) ? plan.conflicts : [];
        return {
            peerId,
            checkedAt,
            reachable: true,
            aheadRemote: pull.length,
            aheadLocal: push.length,
            conflicts: conflicts.length,
            unchanged: typeof plan.unchanged === 'number' ? plan.unchanged : 0,
            remoteChats: pull.filter(isChatRelPath).length,
            localChats: push.filter(isChatRelPath).length,
            pullBytes: typeof plan.totalPullBytes === 'number' ? plan.totalPullBytes : 0,
            pushBytes: typeof plan.totalPushBytes === 'number' ? plan.totalPushBytes : 0,
            sampleRemote: pull.slice(0, 3),
            sampleLocal: push.slice(0, 3),
            error: null,
        };
    } catch (err) {
        return {
            peerId,
            checkedAt,
            reachable: false,
            aheadRemote: 0,
            aheadLocal: 0,
            conflicts: 0,
            unchanged: 0,
            remoteChats: 0,
            localChats: 0,
            pullBytes: 0,
            pushBytes: 0,
            sampleRemote: [],
            sampleLocal: [],
            error: typeof err?.message === 'string' ? err.message.slice(0, 140) : 'Unreachable',
        };
    }
}
