import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { promisify } from 'node:util';
import zlib from 'node:zlib';
import {
    PROTOCOL_VERSION,
    DEFAULT_SYNC_PORT,
    MAX_FILE_BYTES,
    MAX_CHUNKED_FILE_BYTES,
    BLOB_CHUNK_BYTES,
    PAIR_TTL_MS,
    PAIR_MAX_ATTEMPTS,
    RPC_MAX_SKEW_MS,
    MAX_NONCE_CACHE,
    COMPRESSIBLE_EXTENSIONS,
    GZIP_MIN_BYTES,
    getLanAddresses,
} from './constants.js';
import {
    computeDeviceId,
    generatePairSecret,
    computePairProof,
    computeSasCode,
    computePairAcceptConfirm,
    verifyHexMac,
    derivePairKey,
    encryptEnvelope,
    decryptEnvelope,
    encryptBinaryFrame,
    parseBinaryFrameHeader,
    decryptBinaryFrame,
    createNonceCache,
    buildInviteUri,
    normalizeHostList,
    decodeStrictBase64,
    sha256Hex,
    validateHost,
    validatePort,
} from './crypto.js';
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

const PAIR_MAX_BODY_BYTES = 64 * 1024;
const RPC_MAX_BODY_BYTES = Math.ceil(MAX_FILE_BYTES * 1.4) + (1024 * 1024);
const BLOB_MAX_BODY_BYTES = MAX_FILE_BYTES + (256 * 1024);
const MAX_MERGE_META_UPDATES = 10_000;
const PAIR_REQUEST_MAX_PENDING = 5;
const PAIR_REQUEST_TTL_MS = 120_000;
const PAIR_REQUEST_RATE_LIMIT = 10;
const PAIR_REQUEST_RATE_WINDOW_MS = 60_000;
const PAIR_REQUEST_PICKUP_GRACE_MS = 30_000;
const PAIR_REQUEST_MAX_STORED = 20;
const CHUNK_UPLOAD_TTL_MS = 10 * 60 * 1000;
const MAX_ACTIVE_CHUNK_UPLOADS = 16;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const CONTROL_CHARS_GLOBAL_RE = /[\x00-\x1f\x7f]/g;
const SERVER_CAPABILITIES = Object.freeze(['blob-v1', 'gzip', 'pair-request-v1', 'chunked-v1']);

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

function constantTimeEqualUtf8(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') {
        return false;
    }
    const bufA = Buffer.from(a, 'utf8');
    const bufB = Buffer.from(b, 'utf8');
    if (bufA.length === 0 || bufA.length !== bufB.length) {
        return false;
    }
    return crypto.timingSafeEqual(bufA, bufB);
}

class HttpError extends Error {
    constructor(statusCode, message) {
        super(message);
        this.statusCode = statusCode;
    }
}

function sendJson(res, statusCode, body) {
    if (res.writableEnded) {
        return;
    }
    const payload = JSON.stringify(body);
    res.writeHead(statusCode, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': Buffer.byteLength(payload, 'utf8'),
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
    });
    res.end(payload);
}

function sendBinary(res, statusCode, buffer) {
    if (res.writableEnded) {
        return;
    }
    res.writeHead(statusCode, {
        'Content-Type': 'application/octet-stream',
        'Content-Length': buffer.length,
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
    });
    res.end(buffer);
}

function readRawBody(req, maxBytes) {
    return new Promise((resolve, reject) => {
        const contentLengthHeader = req.headers['content-length'];
        if (contentLengthHeader !== undefined) {
            const declared = Number(contentLengthHeader);
            if (Number.isFinite(declared) && declared > maxBytes) {
                req.resume();
                reject(new HttpError(413, 'Payload too large'));
                return;
            }
        }

        const chunks = [];
        let totalBytes = 0;
        let settled = false;

        const fail = (err) => {
            if (!settled) {
                settled = true;
                reject(err);
            }
        };

        req.on('data', (chunk) => {
            if (settled) {
                return;
            }
            totalBytes += chunk.length;
            if (totalBytes > maxBytes) {
                fail(new HttpError(413, 'Payload too large'));
                req.destroy();
                return;
            }
            chunks.push(chunk);
        });

        req.on('end', () => {
            if (settled) {
                return;
            }
            settled = true;
            resolve(Buffer.concat(chunks, totalBytes));
        });

        req.on('error', () => {
            fail(new HttpError(400, 'Request stream error'));
        });
    });
}

async function readJsonBody(req, maxBytes) {
    const buf = await readRawBody(req, maxBytes);
    try {
        const parsed = JSON.parse(buf.toString('utf8'));
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            throw new HttpError(400, 'Request body must be a JSON object');
        }
        return parsed;
    } catch (err) {
        if (err instanceof HttpError) {
            throw err;
        }
        throw new HttpError(400, 'Invalid JSON body');
    }
}

function extractRemoteHost(req) {
    const raw = req.socket?.remoteAddress;
    if (typeof raw !== 'string' || !raw) {
        return '';
    }
    const cleaned = raw.startsWith('::ffff:') ? raw.slice(7) : raw;
    try {
        return validateHost(cleaned);
    } catch {
        return '';
    }
}

function resolveIncomingPeerHosts(req, body) {
    const remoteIp = extractRemoteHost(req);
    const advertised = [];
    if (typeof body?.host === 'string' && body.host.trim()) {
        advertised.push(body.host.trim());
    }
    if (Array.isArray(body?.hosts)) {
        for (const item of body.hosts) {
            if (typeof item === 'string' && item.trim()) {
                advertised.push(item.trim());
            }
        }
    }
    // Always prioritize the actual source IP that just reached us (e.g., LAN IP),
    // while retaining any secondary addresses (e.g., Tailscale IP) for seamless failover!
    const hosts = normalizeHostList(remoteIp, advertised);
    return {
        host: hosts[0] || remoteIp || '',
        hosts,
    };
}

export class PeerServer {
    constructor({
        store,
        host = '0.0.0.0',
        port = DEFAULT_SYNC_PORT,
        pairTtlMs = PAIR_TTL_MS,
        pairMaxAttempts = PAIR_MAX_ATTEMPTS,
        pairRequestTtlMs = PAIR_REQUEST_TTL_MS,
        pairRequestMaxPending = PAIR_REQUEST_MAX_PENDING,
        pairRequestRateLimit = PAIR_REQUEST_RATE_LIMIT,
        pairRequestRateWindowMs = PAIR_REQUEST_RATE_WINDOW_MS,
    } = {}) {
        if (!store) {
            throw new Error('store is required');
        }
        this.store = store;
        this.host = host;
        this.port = port;
        this.pairTtlMs = pairTtlMs;
        this.pairMaxAttempts = pairMaxAttempts;
        this.pairRequestTtlMs = pairRequestTtlMs;
        this.pairRequestMaxPending = pairRequestMaxPending;
        this.pairRequestRateLimit = pairRequestRateLimit;
        this.pairRequestRateWindowMs = pairRequestRateWindowMs;
        this.server = null;
        this.activeInvite = null;
        this.pendingPairRequests = new Map();
        this._pairRequestTimestamps = [];
        this._incomingPushedPaths = new Map();
        this._incomingSnapshots = new Map();
        this._chunkUploads = new Map();
        this._chunkPruneTimer = null;
        this.nonceCache = createNonceCache(MAX_NONCE_CACHE, RPC_MAX_SKEW_MS * 2);
        this._mutationChain = Promise.resolve();
    }

    async _cleanupChunkUpload(uploadId) {
        const rec = this._chunkUploads.get(uploadId);
        if (!rec) {
            return;
        }
        this._chunkUploads.delete(uploadId);
        if (rec.fh) {
            await rec.fh.close().catch(() => {});
            rec.fh = null;
        }
        if (rec.tmpPath && !rec.committed) {
            await fsp.unlink(rec.tmpPath).catch(() => {});
        }
    }

    async _pruneStaleChunkUploads(now = Date.now()) {
        for (const [uploadId, rec] of this._chunkUploads.entries()) {
            if (!rec || (now - rec.updatedAt) > CHUNK_UPLOAD_TTL_MS) {
                await this._cleanupChunkUpload(uploadId);
            }
        }
    }

    _getOrBeginIncomingSnapshot(remoteDeviceId, strategy = 'incoming') {
        if (typeof this.store.beginBackupSnapshot !== 'function') {
            return null;
        }
        const localSettings = typeof this.store.getSettings === 'function'
            ? this.store.getSettings()
            : null;
        if (localSettings && localSettings.autoBackup === false) {
            return null;
        }
        let snap = this._incomingSnapshots.get(remoteDeviceId);
        if (!snap || snap.finalized) {
            const peer = this.store.getPeer(remoteDeviceId);
            snap = this.store.beginBackupSnapshot({
                reason: 'sync',
                peerId: remoteDeviceId,
                peerName: peer?.deviceName || remoteDeviceId,
                strategy,
                scopes: localSettings?.backupScopes || null,
            });
            this._incomingSnapshots.set(remoteDeviceId, snap);
        }
        return snap;
    }

    _recordIncomingPushPath(remoteDeviceId, relPath) {
        let bucket = this._incomingPushedPaths.get(remoteDeviceId);
        if (!bucket) {
            bucket = new Set();
            this._incomingPushedPaths.set(remoteDeviceId, bucket);
        }
        if (bucket.size < 500) {
            bucket.add(relPath);
        }
    }

    async _flushIncomingPushHistory(remoteDeviceId) {
        const snap = this._incomingSnapshots.get(remoteDeviceId);
        let backupMeta = null;
        if (snap) {
            this._incomingSnapshots.delete(remoteDeviceId);
            if (typeof this.store.finalizeBackupSnapshot === 'function') {
                try {
                    backupMeta = await this.store.finalizeBackupSnapshot(snap);
                } catch {
                    // Best-effort snapshot finalize
                }
            }
        }
        const bucket = this._incomingPushedPaths.get(remoteDeviceId);
        if (!bucket || bucket.size === 0) {
            return;
        }
        this._incomingPushedPaths.delete(remoteDeviceId);
        const receivedPaths = Array.from(bucket);
        if (typeof this.store.recordSyncResult === 'function') {
            await this.store.recordSyncResult(
                remoteDeviceId,
                {
                    pulled: receivedPaths.length,
                    pushed: 0,
                    deletedLocal: 0,
                    deletedRemote: 0,
                    conflicts: 0,
                    unchanged: 0,
                    errors: 0,
                    backupSnapshotId: backupMeta?.id || null,
                },
                [],
                receivedPaths,
            );
        }
    }

    _withMutationLock(fn) {
        const run = this._mutationChain.then(() => fn(), () => fn());
        this._mutationChain = run.then(() => undefined, () => undefined);
        return run;
    }

    async _reconcileSinglePath(relPath, { includeSecrets, filterDeviceSettings, skipVectors = false, syncScopes = null, identity, deferStateFlush = false }) {
        const currentHash = await this.store.getFileHashIfExists(relPath, {
            includeSecrets,
            filterDeviceSettings,
            skipVectors,
            syncScopes,
        });
        let currentEntry = this.store.getEntry(relPath);

        if (currentHash !== null) {
            if (
                !currentEntry ||
                currentEntry.deleted ||
                currentEntry.sha256 !== currentHash ||
                isEmptyVC(currentEntry.vc)
            ) {
                currentEntry = await this.store.applyEntryMetadata(relPath, {
                    sha256: currentHash,
                    deleted: false,
                    vc: incrementVC(currentEntry?.vc || {}, identity.deviceId),
                    updatedBy: identity.deviceId,
                }, { deferStateFlush });
            }
        } else if (currentEntry && !currentEntry.deleted) {
            currentEntry = await this.store.applyEntryMetadata(relPath, {
                sha256: null,
                deleted: true,
                vc: incrementVC(currentEntry.vc, identity.deviceId),
                updatedBy: identity.deviceId,
            }, { deferStateFlush });
        }

        return { currentHash, currentEntry };
    }

    async start() {
        if (this.server) {
            return this.getAddress();
        }
        const server = http.createServer((req, res) => {
            this._handleRequest(req, res).catch(() => {
                sendJson(res, 500, { error: 'Internal server error' });
            });
        });
        server.headersTimeout = 15_000;
        server.requestTimeout = 130_000;
        server.keepAliveTimeout = 15_000;

        await new Promise((resolve, reject) => {
            const onError = (err) => {
                server.off('listening', onListening);
                reject(err);
            };
            const onListening = () => {
                server.off('error', onError);
                resolve();
            };
            server.once('error', onError);
            server.once('listening', onListening);
            server.listen(this.port, this.host);
        });

        this.server = server;
        if (!this._chunkPruneTimer) {
            this._chunkPruneTimer = setInterval(() => {
                this._pruneStaleChunkUploads().catch(() => {});
            }, 60_000);
            if (typeof this._chunkPruneTimer.unref === 'function') {
                this._chunkPruneTimer.unref();
            }
        }
        return this.getAddress();
    }

    async stop() {
        if (this._chunkPruneTimer) {
            clearInterval(this._chunkPruneTimer);
            this._chunkPruneTimer = null;
        }
        for (const uploadId of Array.from(this._chunkUploads.keys())) {
            await this._cleanupChunkUpload(uploadId);
        }
        if (typeof this.store.flushPendingState === 'function') {
            try {
                await this.store.flushPendingState({ force: true });
            } catch {
                // Best-effort flush on stop
            }
        }
        if (!this.server) {
            return;
        }
        const server = this.server;
        this.server = null;
        this.revokeInvite();
        this.pendingPairRequests.clear();
        this._pairRequestTimestamps.length = 0;
        if (typeof server.closeAllConnections === 'function') {
            server.closeAllConnections();
        }
        await new Promise((resolve) => {
            server.close(() => resolve());
        });
    }

    getAddress() {
        if (!this.server) {
            return null;
        }
        const addr = this.server.address();
        if (!addr || typeof addr === 'string') {
            return null;
        }
        return {
            host: addr.address,
            port: addr.port,
            family: addr.family,
        };
    }

    createInvite({ advertiseHost } = {}) {
        const lanAddrs = getLanAddresses().map((item) => item.address);
        let chosenHost = advertiseHost;
        if (!chosenHost) {
            if (lanAddrs.length > 0) {
                chosenHost = lanAddrs[0];
            } else if (this.host && this.host !== '0.0.0.0' && this.host !== '::') {
                chosenHost = this.host;
            } else {
                chosenHost = '127.0.0.1';
            }
        }
        const validHost = validateHost(chosenHost);
        const allHosts = (this.host === '127.0.0.1' || this.host === '::1')
            ? [validHost]
            : normalizeHostList(validHost, lanAddrs);
        const boundPort = this.getAddress()?.port ?? this.port;
        const validPort = validatePort(boundPort);
        const { secret, shortCode } = generatePairSecret();
        const identity = this.store.getIdentity();
        const createdAt = Date.now();
        const expiresAt = createdAt + this.pairTtlMs;
        const uri = buildInviteUri({
            host: validHost,
            hosts: allHosts,
            port: validPort,
            fp: identity.deviceId,
            secret,
            name: identity.deviceName,
        });

        this.activeInvite = {
            secret,
            shortCode,
            host: validHost,
            hosts: allHosts,
            port: validPort,
            fp: identity.deviceId,
            deviceName: identity.deviceName,
            uri,
            createdAt,
            expiresAt,
            attempts: 0,
            maxAttempts: this.pairMaxAttempts,
            consumed: false,
        };
        return { ...this.activeInvite };
    }

    getActiveInvite() {
        const invite = this.activeInvite;
        if (!invite) {
            return null;
        }
        if (invite.consumed || Date.now() >= invite.expiresAt) {
            this.activeInvite = null;
            return null;
        }
        if (invite.attempts >= invite.maxAttempts) {
            return null;
        }
        return { ...invite };
    }

    revokeInvite() {
        this.activeInvite = null;
    }

    _prunePendingPairRequests(now = Date.now()) {
        for (const [requestId, entry] of this.pendingPairRequests.entries()) {
            if (now >= entry.expiresAt) {
                this.pendingPairRequests.delete(requestId);
            }
        }
    }

    getPendingPairRequests() {
        const now = Date.now();
        this._prunePendingPairRequests(now);
        const out = [];
        for (const req of this.pendingPairRequests.values()) {
            if (req.status === 'pending' && now < req.expiresAt) {
                out.push({
                    requestId: req.requestId,
                    deviceId: req.clientDeviceId,
                    deviceName: req.clientDeviceName,
                    host: req.host,
                    hosts: [...req.hosts],
                    port: req.port,
                    platform: req.platform || '',
                    osLabel: req.osLabel || '',
                    formFactor: req.formFactor || '',
                    model: req.model || '',
                    summary: req.summary ? { ...req.summary } : null,
                    sasCode: req.sasCode,
                    sasFormatted: req.sasFormatted,
                    createdAt: req.createdAt,
                    expiresAt: req.expiresAt,
                });
            }
        }
        return out;
    }

    async respondToPairRequest(requestId, decision) {
        if (typeof requestId !== 'string' || !requestId) {
            throw new Error('requestId is required');
        }
        if (decision !== 'accept' && decision !== 'decline') {
            throw new Error('Invalid decision: must be accept or decline');
        }
        const now = Date.now();
        this._prunePendingPairRequests(now);
        const req = this.pendingPairRequests.get(requestId);
        if (!req || req.status !== 'pending' || now >= req.expiresAt) {
            if (req && req.status === 'pending' && now >= req.expiresAt) {
                this.pendingPairRequests.delete(requestId);
            }
            throw new Error('Pair request not found or expired');
        }

        if (decision === 'decline') {
            req.status = 'declined';
            req.expiresAt = Math.max(req.expiresAt, Date.now() + PAIR_REQUEST_PICKUP_GRACE_MS);
            return {
                ok: true,
                status: 'declined',
            };
        }

        req.status = 'processing';
        try {
            const identity = this.store.getIdentity();
            const sessionKey = derivePairKey(
                identity.privateKey,
                req.clientPublicKey,
                `${req.serverNonce}:${req.clientNonce}`,
                identity.deviceId,
                req.clientDeviceId,
            );
            const serverConfirm = computePairAcceptConfirm(
                sessionKey,
                req.requestId,
                identity.deviceId,
                req.clientDeviceId,
                req.serverNonce,
                req.clientNonce,
            );
            const peer = await this.store.upsertPeer({
                deviceId: req.clientDeviceId,
                deviceName: req.clientDeviceName,
                publicKey: req.clientPublicKey,
                sessionKey,
                host: req.host,
                hosts: req.hosts,
                port: req.port,
                platform: req.platform || '',
                osLabel: req.osLabel || '',
                formFactor: req.formFactor || '',
                model: req.model || '',
                remoteSummary: req.summary || null,
                mode: 'two-way',
                initialSyncDone: false,
                pairedAt: new Date().toISOString(),
            });
            req.status = 'accepted';
            req.serverConfirm = serverConfirm;
            req.expiresAt = Math.max(req.expiresAt, Date.now() + PAIR_REQUEST_PICKUP_GRACE_MS);
            return {
                ok: true,
                status: 'accepted',
                peer,
            };
        } catch (err) {
            req.status = 'pending';
            throw err;
        }
    }

    async _handleRequest(req, res) {
        let pathname;
        try {
            const parsed = new URL(req.url || '/', 'http://localhost');
            pathname = parsed.pathname;
        } catch {
            sendJson(res, 400, { error: 'Invalid request URL' });
            return;
        }

        try {
            if (pathname === '/sbsync/v1/hello') {
                if (req.method !== 'GET') {
                    sendJson(res, 405, { error: 'Method not allowed' });
                    return;
                }
                await this._handleHello(res);
                return;
            }

            if (pathname === '/sbsync/v1/pair') {
                if (req.method !== 'POST') {
                    sendJson(res, 405, { error: 'Method not allowed' });
                    return;
                }
                await this._handlePair(req, res);
                return;
            }

            if (pathname === '/sbsync/v1/pair-request') {
                if (req.method !== 'POST') {
                    sendJson(res, 405, { error: 'Method not allowed' });
                    return;
                }
                await this._handlePairRequest(req, res);
                return;
            }

            if (pathname === '/sbsync/v1/pair-request/status') {
                if (req.method !== 'POST') {
                    sendJson(res, 405, { error: 'Method not allowed' });
                    return;
                }
                await this._handlePairRequestStatus(req, res);
                return;
            }

            if (pathname === '/sbsync/v1/rpc') {
                if (req.method !== 'POST') {
                    sendJson(res, 405, { error: 'Method not allowed' });
                    return;
                }
                await this._handleRpc(req, res);
                return;
            }

            if (pathname === '/sbsync/v1/blob') {
                if (req.method !== 'POST') {
                    sendJson(res, 405, { error: 'Method not allowed' });
                    return;
                }
                await this._handleBlob(req, res);
                return;
            }

            sendJson(res, 404, { error: 'Not found' });
        } catch (err) {
            if (err instanceof HttpError) {
                sendJson(res, err.statusCode, { error: err.message });
                return;
            }
            sendJson(res, 500, { error: 'Internal server error' });
        }
    }

    async _handleHello(res) {
        const identity = this.store.getIdentity();
        const hosts = (this.host === '127.0.0.1' || this.host === '::1')
            ? [this.host]
            : getLanAddresses().map((item) => item.address);

        // Privacy-preserving /hello: advertise only masked display name + generic OS/form factor.
        // Hardware models and library file/byte counts are NEVER disclosed to unauthenticated callers.
        sendJson(res, 200, {
            protocol: PROTOCOL_VERSION,
            deviceId: identity.deviceId,
            deviceName: identity.deviceName,
            publicKey: identity.publicKey,
            osLabel: identity.osLabel || '',
            formFactor: identity.formFactor || '',
            hosts,
            capabilities: SERVER_CAPABILITIES,
            pairOpen: Boolean(this.getActiveInvite()),
        });
    }

    async _handlePair(req, res) {
        const invite = this.activeInvite;
        if (!invite || invite.consumed || Date.now() >= invite.expiresAt) {
            this.activeInvite = null;
            sendJson(res, 403, { error: 'Pairing is not open' });
            return;
        }
        if (invite.attempts >= invite.maxAttempts) {
            sendJson(res, 429, { error: 'Too many pairing attempts' });
            return;
        }

        // Increment attempt counter BEFORE parsing or verifying request payload.
        invite.attempts += 1;

        const body = await readJsonBody(req, PAIR_MAX_BODY_BYTES);
        if (body.protocol !== undefined && body.protocol !== PROTOCOL_VERSION) {
            sendJson(res, 400, { error: 'Unsupported protocol version' });
            return;
        }
        if (
            typeof body.deviceId !== 'string' ||
            typeof body.publicKey !== 'string' ||
            typeof body.nonce !== 'string' ||
            body.nonce.length < 16 ||
            body.nonce.length > 128 ||
            typeof body.proof !== 'string'
        ) {
            sendJson(res, 400, { error: 'Invalid pairing request fields' });
            return;
        }

        let computedClientId;
        try {
            computedClientId = computeDeviceId(body.publicKey);
        } catch {
            sendJson(res, 400, { error: 'Invalid client public key' });
            return;
        }
        if (computedClientId !== body.deviceId) {
            sendJson(res, 400, { error: 'Client deviceId does not match public key' });
            return;
        }

        const identity = this.store.getIdentity();
        if (body.deviceId === identity.deviceId) {
            sendJson(res, 400, { error: 'Cannot pair device with itself' });
            return;
        }

        const expectedLongProof = computePairProof(
            invite.secret,
            'client',
            identity.deviceId,
            identity.publicKey,
            body.deviceId,
            body.publicKey,
            body.nonce,
        );
        const expectedShortProof = computePairProof(
            invite.shortCode,
            'client',
            identity.deviceId,
            identity.publicKey,
            body.deviceId,
            body.publicKey,
            body.nonce,
        );

        const matchedLong = verifyHexMac(expectedLongProof, body.proof);
        const matchedShort = verifyHexMac(expectedShortProof, body.proof);
        let matchedSecret = null;
        if (matchedLong) {
            matchedSecret = invite.secret;
        } else if (matchedShort) {
            matchedSecret = invite.shortCode;
        }
        if (!matchedSecret) {
            sendJson(res, 401, { error: 'Invalid pairing proof' });
            return;
        }

        if (invite.consumed) {
            sendJson(res, 403, { error: 'Pairing invite already used' });
            return;
        }
        invite.consumed = true;
        this.activeInvite = null;

        const sessionKey = derivePairKey(
            identity.privateKey,
            body.publicKey,
            matchedSecret,
            identity.deviceId,
            body.deviceId,
        );

        const cleanDeviceName = (typeof body.deviceName === 'string' && body.deviceName.trim())
            ? body.deviceName.trim().replace(CONTROL_CHARS_GLOBAL_RE, '').slice(0, 64)
            : body.deviceId;

        const { host: peerHost, hosts: peerHosts } = resolveIncomingPeerHosts(req, body);

        let peerPort = DEFAULT_SYNC_PORT;
        if (body.port !== undefined) {
            try {
                peerPort = validatePort(body.port);
            } catch {
                peerPort = DEFAULT_SYNC_PORT;
            }
        }

        await this.store.upsertPeer({
            deviceId: body.deviceId,
            deviceName: cleanDeviceName || body.deviceId,
            publicKey: body.publicKey,
            sessionKey,
            host: peerHost,
            hosts: peerHosts,
            port: peerPort,
            platform: cleanLabel(body.platform, 24),
            osLabel: cleanLabel(body.osLabel, 32),
            formFactor: cleanLabel(body.formFactor, 24),
            model: cleanLabel(body.model, 48),
            remoteSummary: body.summary || null,
            mode: 'two-way',
            initialSyncDone: false,
            pairedAt: new Date().toISOString(),
        });

        const serverProof = computePairProof(
            matchedSecret,
            'server',
            identity.deviceId,
            identity.publicKey,
            body.deviceId,
            body.publicKey,
            body.nonce,
        );

        sendJson(res, 200, {
            ok: true,
            deviceId: identity.deviceId,
            deviceName: identity.deviceName,
            publicKey: identity.publicKey,
            platform: identity.platform || '',
            osLabel: identity.osLabel || '',
            formFactor: identity.formFactor || '',
            model: identity.model || '',
            proof: serverProof,
        });
    }

    async _handlePairRequest(req, res) {
        const now = Date.now();
        const windowStart = now - this.pairRequestRateWindowMs;
        while (this._pairRequestTimestamps.length > 0 && this._pairRequestTimestamps[0] <= windowStart) {
            this._pairRequestTimestamps.shift();
        }
        if (this._pairRequestTimestamps.length >= this.pairRequestRateLimit) {
            sendJson(res, 429, { error: 'Too many pair requests' });
            return;
        }
        this._pairRequestTimestamps.push(now);

        this._prunePendingPairRequests(now);
        let activePendingCount = 0;
        for (const entry of this.pendingPairRequests.values()) {
            if (entry.status === 'pending' && now < entry.expiresAt) {
                activePendingCount += 1;
            }
        }
        if (activePendingCount >= this.pairRequestMaxPending) {
            sendJson(res, 429, { error: 'Too many pending pair requests' });
            return;
        }

        const body = await readJsonBody(req, PAIR_MAX_BODY_BYTES);
        if (body.protocol !== undefined && body.protocol !== PROTOCOL_VERSION) {
            sendJson(res, 400, { error: 'Unsupported protocol version' });
            return;
        }
        if (
            typeof body.deviceId !== 'string' ||
            typeof body.publicKey !== 'string' ||
            typeof body.nonce !== 'string' ||
            body.nonce.length < 16 ||
            body.nonce.length > 128
        ) {
            sendJson(res, 400, { error: 'Invalid pair request fields' });
            return;
        }

        let computedClientId;
        try {
            computedClientId = computeDeviceId(body.publicKey);
        } catch {
            sendJson(res, 400, { error: 'Invalid client public key' });
            return;
        }
        if (computedClientId !== body.deviceId) {
            sendJson(res, 400, { error: 'Client deviceId does not match public key' });
            return;
        }

        const identity = this.store.getIdentity();
        if (body.deviceId === identity.deviceId) {
            sendJson(res, 400, { error: 'Cannot pair device with itself' });
            return;
        }

        const cleanDeviceName = (typeof body.deviceName === 'string' && body.deviceName.trim())
            ? body.deviceName.trim().replace(CONTROL_CHARS_GLOBAL_RE, '').slice(0, 64)
            : body.deviceId;

        const { host: peerHost, hosts: peerHosts } = resolveIncomingPeerHosts(req, body);

        let peerPort = DEFAULT_SYNC_PORT;
        if (body.port !== undefined) {
            try {
                peerPort = validatePort(body.port);
            } catch {
                peerPort = DEFAULT_SYNC_PORT;
            }
        }

        if (this.pendingPairRequests.size >= PAIR_REQUEST_MAX_STORED) {
            for (const [oldId, oldEntry] of this.pendingPairRequests.entries()) {
                if (oldEntry.status !== 'pending') {
                    this.pendingPairRequests.delete(oldId);
                    if (this.pendingPairRequests.size < PAIR_REQUEST_MAX_STORED) {
                        break;
                    }
                }
            }
        }

        const requestId = crypto.randomBytes(16).toString('hex');
        const serverNonce = crypto.randomBytes(16).toString('hex');
        const sas = computeSasCode(
            identity.deviceId,
            identity.publicKey,
            body.deviceId,
            body.publicKey,
            serverNonce,
            body.nonce,
        );
        const createdAt = Date.now();
        const expiresAt = createdAt + this.pairRequestTtlMs;

        this.pendingPairRequests.set(requestId, {
            requestId,
            clientDeviceId: body.deviceId,
            clientDeviceName: cleanDeviceName || body.deviceId,
            clientPublicKey: body.publicKey,
            clientNonce: body.nonce,
            serverNonce,
            sasCode: sas.raw,
            sasFormatted: sas.formatted,
            host: peerHost,
            hosts: peerHosts,
            port: peerPort,
            platform: cleanLabel(body.platform, 24),
            osLabel: cleanLabel(body.osLabel, 32),
            formFactor: cleanLabel(body.formFactor, 24),
            model: cleanLabel(body.model, 48),
            summary: body.summary && typeof body.summary === 'object' ? body.summary : null,
            status: 'pending',
            createdAt,
            expiresAt,
            serverConfirm: null,
        });

        sendJson(res, 202, {
            ok: true,
            requestId,
            status: 'pending',
            deviceId: identity.deviceId,
            deviceName: identity.deviceName,
            publicKey: identity.publicKey,
            osLabel: identity.osLabel || '',
            formFactor: identity.formFactor || '',
            serverNonce,
            sasCode: sas.raw,
            sasFormatted: sas.formatted,
            expiresAt,
        });
    }

    async _handlePairRequestStatus(req, res) {
        const body = await readJsonBody(req, PAIR_MAX_BODY_BYTES);
        if (
            typeof body.requestId !== 'string' ||
            !body.requestId ||
            typeof body.deviceId !== 'string' ||
            !body.deviceId ||
            typeof body.nonce !== 'string' ||
            !body.nonce
        ) {
            sendJson(res, 400, { ok: false, error: 'Invalid pair request status fields' });
            return;
        }

        const entry = this.pendingPairRequests.get(body.requestId);
        if (!entry) {
            sendJson(res, 404, { ok: false, status: 'expired', error: 'Pair request not found' });
            return;
        }

        if (
            body.deviceId !== entry.clientDeviceId ||
            !constantTimeEqualUtf8(entry.clientNonce, body.nonce)
        ) {
            sendJson(res, 403, { ok: false, error: 'Invalid pair request credentials' });
            return;
        }

        const now = Date.now();
        if (entry.status === 'pending' && now >= entry.expiresAt) {
            this.pendingPairRequests.delete(body.requestId);
            sendJson(res, 200, { ok: true, status: 'expired' });
            return;
        }

        if (entry.status === 'pending' || entry.status === 'processing') {
            sendJson(res, 200, { ok: true, status: 'pending' });
            return;
        }

        if (entry.status === 'accepted') {
            const serverConfirm = entry.serverConfirm;
            this.pendingPairRequests.delete(body.requestId);
            sendJson(res, 200, {
                ok: true,
                status: 'accepted',
                serverConfirm,
            });
            return;
        }

        if (entry.status === 'declined') {
            this.pendingPairRequests.delete(body.requestId);
            sendJson(res, 200, { ok: true, status: 'declined' });
            return;
        }

        this.pendingPairRequests.delete(body.requestId);
        sendJson(res, 200, { ok: true, status: 'expired' });
    }

    async _handleRpc(req, res) {
        const envelope = await readJsonBody(req, RPC_MAX_BODY_BYTES);
        if (typeof envelope.from !== 'string' || !envelope.from || typeof envelope.nonce !== 'string' || !envelope.nonce) {
            sendJson(res, 400, { error: 'Invalid RPC envelope' });
            return;
        }

        const peer = this.store.getPeer(envelope.from);
        if (!peer || typeof peer.sessionKey !== 'string' || !peer.sessionKey) {
            sendJson(res, 401, { error: 'Unknown peer' });
            return;
        }

        const identity = this.store.getIdentity();
        let payload;
        try {
            payload = decryptEnvelope(peer.sessionKey, envelope, identity.deviceId);
        } catch {
            sendJson(res, 401, { error: 'Authentication failed' });
            return;
        }

        const replayKey = `${envelope.from}:${envelope.nonce}`;
        if (!this.nonceCache.checkAndAdd(replayKey)) {
            sendJson(res, 401, { error: 'Replay detected' });
            return;
        }

        if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
            this._sendEncryptedRpc(res, 400, peer, identity, envelope.nonce, {
                ok: false,
                error: 'Invalid RPC payload',
            });
            return;
        }

        const op = payload.op || payload.action || payload.method;
        const result = await this._dispatchRpc(op, payload, envelope.from, identity);
        this._sendEncryptedRpc(res, result.statusCode, peer, identity, envelope.nonce, result.body);
    }

    async _handleBlob(req, res) {
        const rawBuf = await readRawBody(req, BLOB_MAX_BODY_BYTES);
        let parsedHeader;
        try {
            parsedHeader = parseBinaryFrameHeader(rawBuf);
        } catch {
            sendJson(res, 400, { error: 'Invalid binary frame' });
            return;
        }

        const peerId = parsedHeader.header.from;
        const reqNonce = parsedHeader.header.nonce;
        const peer = this.store.getPeer(peerId);
        if (!peer || typeof peer.sessionKey !== 'string' || !peer.sessionKey) {
            sendJson(res, 401, { error: 'Unknown peer' });
            return;
        }

        const identity = this.store.getIdentity();
        let decrypted;
        try {
            decrypted = decryptBinaryFrame(peer.sessionKey, rawBuf, identity.deviceId);
        } catch {
            sendJson(res, 401, { error: 'Authentication failed' });
            return;
        }

        const replayKey = `${peerId}:${reqNonce}`;
        if (!this.nonceCache.checkAndAdd(replayKey)) {
            sendJson(res, 401, { error: 'Replay detected' });
            return;
        }

        const result = await this._dispatchBlob(decrypted.meta, decrypted.body, peerId, peer, identity);
        const { frame } = encryptBinaryFrame(peer.sessionKey, {
            from: identity.deviceId,
            to: peer.deviceId,
            ts: Date.now(),
            reqNonce,
            meta: result.meta,
            bodyBuffer: result.bodyBuffer || Buffer.alloc(0),
        });
        sendBinary(res, result.statusCode, frame);
    }

    _sendEncryptedRpc(res, statusCode, peer, identity, reqNonce, payload) {
        const encrypted = encryptEnvelope(peer.sessionKey, {
            from: identity.deviceId,
            to: peer.deviceId,
            ts: Date.now(),
            reqNonce,
            payload,
        });
        sendJson(res, statusCode, encrypted);
    }

    async _writeIncomingFile({
        relPath,
        buf,
        expectedSha,
        mtimeMs,
        incomingVc,
        forceOverwrite,
        conflictAuthor,
        remoteDeviceId,
        identity,
        effectiveIncludeSecrets,
        effectiveFilterSettings,
        effectiveSkipVectors,
        effectiveSyncScopes = null,
        deferStateFlush,
    }) {
        return this._withMutationLock(async () => {
            let currentHash;
            let currentEntry;
            try {
                ({ currentHash, currentEntry } = await this._reconcileSinglePath(relPath, {
                    includeSecrets: effectiveIncludeSecrets,
                    filterDeviceSettings: effectiveFilterSettings,
                    skipVectors: effectiveSkipVectors,
                    syncScopes: effectiveSyncScopes,
                    identity,
                    deferStateFlush,
                }));
            } catch {
                return { statusCode: 403, body: { ok: false, error: 'Path not allowed' } };
            }

            if (currentHash && currentHash === expectedSha) {
                const mergedVc = mergeVC(currentEntry?.vc || {}, incomingVc);
                if (!isEmptyVC(mergedVc) && (!currentEntry || compareVC(mergedVc, currentEntry.vc) !== 'equal')) {
                    await this.store.applyEntryMetadata(relPath, {
                        sha256: currentHash,
                        deleted: false,
                        vc: mergedVc,
                        updatedBy: remoteDeviceId,
                    }, { deferStateFlush });
                }
                return {
                    statusCode: 200,
                    body: {
                        ok: true,
                        mode: 'unchanged',
                        sha256: currentHash,
                        vc: mergedVc,
                    },
                };
            }

            if (!forceOverwrite) {
                if (currentHash && currentHash !== expectedSha) {
                    const cmp = currentEntry ? compareVC(incomingVc, currentEntry.vc) : 'concurrent';
                    if (isEmptyVC(incomingVc) || cmp !== 'dominates') {
                        // Align disk bytes when only SillyBunny's rotated integrity slug differs so both peers converge to identical SHA-256.
                        if (relPath.toLowerCase().endsWith('.jsonl')) {
                            try {
                                const currentRaw = await this.store.readFileRawSafe(relPath, {
                                    includeSecrets: effectiveIncludeSecrets,
                                    filterDeviceSettings: effectiveFilterSettings,
                                    skipVectors: effectiveSkipVectors,
                                    syncScopes: effectiveSyncScopes,
                                });
                                if (areChatsSemanticallyEqual(currentRaw.buffer, buf)) {
                                    const mergedVc = mergeVC(currentEntry?.vc || {}, incomingVc);
                                    const aligned = await this.store.writeFileAtomic(relPath, buf, {
                                        expectedSha256: expectedSha,
                                        mtimeMs,
                                        includeSecrets: effectiveIncludeSecrets,
                                        filterDeviceSettings: effectiveFilterSettings,
                                        skipVectors: effectiveSkipVectors,
                                        syncScopes: effectiveSyncScopes,
                                        backupExisting: false,
                                        backupSnapshot: null,
                                        deferStateFlush,
                                        vc: isEmptyVC(mergedVc) ? incrementVC({}, remoteDeviceId) : mergedVc,
                                        updatedBy: remoteDeviceId,
                                    });
                                    return {
                                        statusCode: 200,
                                        body: {
                                            ok: true,
                                            mode: 'written',
                                            sha256: expectedSha,
                                            vc: aligned.entry.vc,
                                        },
                                    };
                                }
                            } catch {
                                // Fall through to safe conflict copy if unreadable
                            }
                        }
                        try {
                            const savedPath = await this.store.saveConflictCopy(relPath, buf, {
                                remoteDeviceId: conflictAuthor,
                                mtimeMs,
                                includeSecrets: effectiveIncludeSecrets,
                            });
                            return {
                                statusCode: 200,
                                body: {
                                    ok: true,
                                    mode: 'conflict',
                                    savedPath,
                                    localSha256: currentHash,
                                    localVc: currentEntry?.vc || {},
                                },
                            };
                        } catch {
                            return { statusCode: 403, body: { ok: false, error: 'Unable to save conflict copy' } };
                        }
                    }
                } else if (!currentHash && currentEntry && currentEntry.deleted) {
                    const cmp = compareVC(incomingVc, currentEntry.vc);
                    if (isEmptyVC(incomingVc) || cmp === 'dominated') {
                        try {
                            const savedPath = await this.store.saveConflictCopy(relPath, buf, {
                                remoteDeviceId: conflictAuthor,
                                mtimeMs,
                                includeSecrets: effectiveIncludeSecrets,
                            });
                            return {
                                statusCode: 200,
                                body: {
                                    ok: true,
                                    mode: 'conflict',
                                    savedPath,
                                    localSha256: null,
                                    localVc: currentEntry.vc,
                                },
                            };
                        } catch {
                            return { statusCode: 403, body: { ok: false, error: 'Unable to save conflict copy' } };
                        }
                    }
                }
            }

            let finalVc = mergeVC(currentEntry?.vc || {}, incomingVc);
            if (isEmptyVC(finalVc)) {
                finalVc = incrementVC({}, remoteDeviceId);
            } else if (
                forceOverwrite &&
                currentEntry &&
                !isEmptyVC(currentEntry.vc) &&
                compareVC(finalVc, currentEntry.vc) !== 'dominates'
            ) {
                finalVc = incrementVC(finalVc, remoteDeviceId);
            }
            let saved;
            const incomingSnap = this._getOrBeginIncomingSnapshot(remoteDeviceId, forceOverwrite ? 'seed-push' : 'incoming');
            try {
                saved = await this.store.writeFileAtomic(relPath, buf, {
                    expectedSha256: expectedSha,
                    mtimeMs,
                    includeSecrets: effectiveIncludeSecrets,
                    filterDeviceSettings: effectiveFilterSettings,
                    skipVectors: effectiveSkipVectors,
                    syncScopes: effectiveSyncScopes,
                    backupExisting: Boolean(currentHash) || forceOverwrite,
                    backupSnapshot: incomingSnap,
                    deferStateFlush,
                    vc: finalVc,
                    updatedBy: remoteDeviceId,
                });
            } catch {
                return { statusCode: 403, body: { ok: false, error: 'Unable to write file' } };
            }
            this._recordIncomingPushPath(remoteDeviceId, relPath);
            return {
                statusCode: 200,
                body: {
                    ok: true,
                    mode: 'written',
                    sha256: expectedSha,
                    vc: saved.entry.vc,
                },
            };
        });
    }

    async _dispatchBlob(meta, body, remoteDeviceId, peer, identity) {
        const localSettings = this.store.getSettings();
        const effectiveIncludeSecrets = Boolean(meta.includeSecrets && localSettings.includeSecrets);
        const effectiveFilterSettings = Boolean(
            (meta.filterDeviceSettings ?? true) && localSettings.filterDeviceSettings,
        );
        const effectiveSkipVectors = Boolean(meta.skipVectors || localSettings.skipVectors);
        const effectiveSyncScopes = intersectSyncScopes(localSettings.syncScopes, meta.syncScopes);
        const op = meta.op;

        if (op === 'getBlob') {
            if (typeof meta.path !== 'string' || !meta.path) {
                return { statusCode: 400, meta: { ok: false, error: 'Missing file path' } };
            }
            if (!isAllowedRelPath(meta.path, { includeSecrets: effectiveIncludeSecrets, skipVectors: effectiveSkipVectors, syncScopes: effectiveSyncScopes })) {
                return { statusCode: 403, meta: { ok: false, error: 'Path not allowed' } };
            }
            try {
                const file = await this.store.readFileRawSafe(meta.path, {
                    includeSecrets: effectiveIncludeSecrets,
                    filterDeviceSettings: effectiveFilterSettings,
                    skipVectors: effectiveSkipVectors,
                    syncScopes: effectiveSyncScopes,
                });
                let entry = this.store.getEntry(meta.path);
                if (!entry || entry.deleted || entry.sha256 !== file.sha256 || isEmptyVC(entry.vc)) {
                    entry = await this.store.applyEntryMetadata(meta.path, {
                        sha256: file.sha256,
                        deleted: false,
                        vc: incrementVC(entry?.vc || {}, identity.deviceId),
                        size: file.size,
                        mtimeMs: file.mtimeMs,
                        updatedBy: identity.deviceId,
                    }, { deferStateFlush: true });
                }

                let wireBuf = file.buffer;
                let encoding = 'raw';
                if (meta.acceptGzip && isCompressiblePath(meta.path) && file.buffer.length >= GZIP_MIN_BYTES) {
                    const compressed = await gzipAsync(file.buffer, { level: 4 });
                    if (compressed.length + 32 < file.buffer.length) {
                        wireBuf = compressed;
                        encoding = 'gzip';
                    }
                }

                return {
                    statusCode: 200,
                    meta: {
                        ok: true,
                        path: meta.path,
                        sha256: file.sha256,
                        size: file.size,
                        mtimeMs: file.mtimeMs,
                        encoding,
                        vc: entry.vc,
                    },
                    bodyBuffer: wireBuf,
                };
            } catch (err) {
                if (err && err.code === 'ENOENT') {
                    return { statusCode: 404, meta: { ok: false, error: 'File not found' } };
                }
                return { statusCode: 403, meta: { ok: false, error: 'Unable to read file' } };
            }
        }

        if (op === 'putBlob') {
            if (peer && peer.mode === 'send-only') {
                return {
                    statusCode: 403,
                    meta: {
                        ok: false,
                        reason: 'peer_mode_send_only',
                        error: 'This device is set to Master (Send Only) for this peer',
                    },
                };
            }
            if (
                typeof meta.path !== 'string' ||
                !meta.path ||
                typeof meta.sha256 !== 'string' ||
                !SHA256_HEX_RE.test(meta.sha256)
            ) {
                return { statusCode: 400, meta: { ok: false, error: 'Invalid putBlob parameters' } };
            }
            if (!isAllowedRelPath(meta.path, { includeSecrets: effectiveIncludeSecrets, skipVectors: effectiveSkipVectors, syncScopes: effectiveSyncScopes })) {
                return { statusCode: 403, meta: { ok: false, error: 'Path not allowed' } };
            }

            let rawFileBuf = body;
            if (meta.encoding === 'gzip') {
                try {
                    rawFileBuf = await gunzipAsync(body, { maxOutputLength: MAX_FILE_BYTES });
                } catch {
                    return { statusCode: 400, meta: { ok: false, error: 'Invalid gzip payload or exceeds limit' } };
                }
            } else if (meta.encoding !== undefined && meta.encoding !== 'raw') {
                return { statusCode: 400, meta: { ok: false, error: 'Unsupported blob encoding' } };
            }

            if (rawFileBuf.length > MAX_FILE_BYTES) {
                return { statusCode: 413, meta: { ok: false, error: 'File exceeds maximum size' } };
            }
            const expectedSha = meta.sha256.toLowerCase();
            if (sha256Hex(rawFileBuf) !== expectedSha) {
                return { statusCode: 400, meta: { ok: false, error: 'SHA-256 mismatch' } };
            }

            const incomingVc = normalizeVC(meta.vc);
            const forceOverwrite = meta.forceOverwrite === true;
            const conflictAuthor = (typeof meta.conflictFromDeviceId === 'string' && meta.conflictFromDeviceId.trim())
                ? meta.conflictFromDeviceId.trim()
                : remoteDeviceId;

            const result = await this._writeIncomingFile({
                relPath: meta.path,
                buf: rawFileBuf,
                expectedSha,
                mtimeMs: meta.mtimeMs,
                incomingVc,
                forceOverwrite,
                conflictAuthor,
                remoteDeviceId,
                identity,
                effectiveIncludeSecrets,
                effectiveFilterSettings,
                effectiveSkipVectors,
                effectiveSyncScopes,
                deferStateFlush: true,
            });
            return {
                statusCode: result.statusCode,
                meta: result.body,
            };
        }

        if (op === 'getBlobChunk') {
            if (typeof meta.path !== 'string' || !meta.path) {
                return { statusCode: 400, meta: { ok: false, error: 'Missing file path' } };
            }
            if (!isAllowedRelPath(meta.path, { includeSecrets: effectiveIncludeSecrets, skipVectors: effectiveSkipVectors, syncScopes: effectiveSyncScopes })) {
                return { statusCode: 403, meta: { ok: false, error: 'Path not allowed' } };
            }
            const offset = typeof meta.offset === 'number' && Number.isSafeInteger(meta.offset) && meta.offset >= 0
                ? meta.offset
                : 0;
            const chunkLen = typeof meta.length === 'number' && Number.isSafeInteger(meta.length) && meta.length > 0
                ? Math.min(meta.length, BLOB_CHUNK_BYTES * 2)
                : BLOB_CHUNK_BYTES;
            try {
                const resChunk = await this.store.readFileChunkSafe(meta.path, {
                    offset,
                    length: chunkLen,
                    includeSecrets: effectiveIncludeSecrets,
                    skipVectors: effectiveSkipVectors,
                    syncScopes: effectiveSyncScopes,
                });
                let entry = this.store.getEntry(meta.path);
                if (!entry || entry.deleted || isEmptyVC(entry.vc)) {
                    const hash = await this.store.getFileHashIfExists(meta.path, {
                        includeSecrets: effectiveIncludeSecrets,
                        filterDeviceSettings: false,
                        skipVectors: effectiveSkipVectors,
                        syncScopes: effectiveSyncScopes,
                    });
                    if (hash) {
                        entry = await this.store.applyEntryMetadata(meta.path, {
                            sha256: hash,
                            deleted: false,
                            vc: incrementVC(entry?.vc || {}, identity.deviceId),
                            size: resChunk.totalSize,
                            mtimeMs: resChunk.mtimeMs,
                            updatedBy: identity.deviceId,
                        }, { deferStateFlush: true });
                    }
                }
                return {
                    statusCode: 200,
                    meta: {
                        ok: true,
                        path: meta.path,
                        offset: resChunk.offset,
                        totalSize: resChunk.totalSize,
                        mtimeMs: resChunk.mtimeMs,
                        eof: resChunk.eof,
                        sha256: entry?.sha256 || null,
                        vc: entry?.vc || {},
                    },
                    bodyBuffer: resChunk.chunk,
                };
            } catch (err) {
                if (err && err.code === 'ENOENT') {
                    return { statusCode: 404, meta: { ok: false, error: 'File not found' } };
                }
                return { statusCode: 403, meta: { ok: false, error: 'Unable to read chunk' } };
            }
        }

        if (op === 'putBlobChunkStart') {
            if (peer && peer.mode === 'send-only') {
                return {
                    statusCode: 403,
                    meta: {
                        ok: false,
                        reason: 'peer_mode_send_only',
                        error: 'This device is set to Master (Send Only) for this peer',
                    },
                };
            }
            await this._pruneStaleChunkUploads();
            if (this._chunkUploads.size >= MAX_ACTIVE_CHUNK_UPLOADS) {
                return { statusCode: 429, meta: { ok: false, error: 'Too many active chunk uploads' } };
            }
            if (
                typeof meta.path !== 'string' ||
                !meta.path ||
                typeof meta.sha256 !== 'string' ||
                !SHA256_HEX_RE.test(meta.sha256) ||
                typeof meta.totalSize !== 'number' ||
                !Number.isSafeInteger(meta.totalSize) ||
                meta.totalSize < 0 ||
                meta.totalSize > MAX_CHUNKED_FILE_BYTES
            ) {
                return { statusCode: 400, meta: { ok: false, error: 'Invalid putBlobChunkStart parameters' } };
            }
            if (!isAllowedRelPath(meta.path, { includeSecrets: effectiveIncludeSecrets, skipVectors: effectiveSkipVectors, syncScopes: effectiveSyncScopes })) {
                return { statusCode: 403, meta: { ok: false, error: 'Path not allowed' } };
            }
            const targetAbs = resolveSafePath(this.store.dataRoot, meta.path, {
                includeSecrets: effectiveIncludeSecrets,
                skipVectors: effectiveSkipVectors,
                syncScopes: effectiveSyncScopes,
            });
            await fsp.mkdir(path.dirname(targetAbs), { recursive: true });
            const uploadId = crypto.randomUUID();
            const tmpPath = path.join(path.dirname(targetAbs), `.sb-sync-chunk-${uploadId}.tmp`);
            const fh = await fsp.open(tmpPath, 'wx', 0o600);
            this._chunkUploads.set(uploadId, {
                uploadId,
                peerId: remoteDeviceId,
                relPath: meta.path,
                expectedSha: meta.sha256.toLowerCase(),
                totalSize: meta.totalSize,
                receivedBytes: 0,
                mtimeMs: meta.mtimeMs,
                vc: normalizeVC(meta.vc),
                forceOverwrite: meta.forceOverwrite === true,
                includeSecrets: effectiveIncludeSecrets,
                skipVectors: effectiveSkipVectors,
                syncScopes: effectiveSyncScopes,
                tmpPath,
                fh,
                committed: false,
                updatedAt: Date.now(),
            });
            return {
                statusCode: 200,
                meta: {
                    ok: true,
                    uploadId,
                    chunkSize: BLOB_CHUNK_BYTES,
                },
            };
        }

        if (op === 'putBlobChunk') {
            const uploadId = typeof meta.uploadId === 'string' ? meta.uploadId : '';
            const rec = this._chunkUploads.get(uploadId);
            if (!rec || rec.peerId !== remoteDeviceId) {
                return { statusCode: 404, meta: { ok: false, error: 'Upload session not found' } };
            }
            if (typeof meta.offset !== 'number' || !Number.isSafeInteger(meta.offset) || meta.offset < 0) {
                return { statusCode: 400, meta: { ok: false, error: 'Invalid chunk offset' } };
            }
            // Idempotent handling if a client retries a chunk after a dropped ACK.
            if (meta.offset < rec.receivedBytes && (meta.offset + body.length) <= rec.receivedBytes) {
                rec.updatedAt = Date.now();
                return {
                    statusCode: 200,
                    meta: {
                        ok: true,
                        uploadId,
                        receivedBytes: rec.receivedBytes,
                        duplicate: true,
                    },
                };
            }
            if (meta.offset !== rec.receivedBytes) {
                return { statusCode: 409, meta: { ok: false, error: 'Unexpected chunk offset', expectedOffset: rec.receivedBytes } };
            }
            if ((rec.receivedBytes + body.length) > rec.totalSize || (rec.receivedBytes + body.length) > MAX_CHUNKED_FILE_BYTES) {
                await this._cleanupChunkUpload(uploadId);
                return { statusCode: 413, meta: { ok: false, error: 'Chunk exceeds declared file size' } };
            }
            if (body.length > 0) {
                await rec.fh.write(body, 0, body.length, rec.receivedBytes);
                rec.receivedBytes += body.length;
            }
            rec.updatedAt = Date.now();
            return {
                statusCode: 200,
                meta: {
                    ok: true,
                    uploadId,
                    receivedBytes: rec.receivedBytes,
                },
            };
        }

        if (op === 'putBlobChunkAbort') {
            const uploadId = typeof meta.uploadId === 'string' ? meta.uploadId : '';
            const rec = this._chunkUploads.get(uploadId);
            if (rec && rec.peerId === remoteDeviceId) {
                await this._cleanupChunkUpload(uploadId);
            }
            return {
                statusCode: 200,
                meta: { ok: true, aborted: Boolean(rec && rec.peerId === remoteDeviceId) },
            };
        }

        if (op === 'putBlobChunkCommit') {
            const uploadId = typeof meta.uploadId === 'string' ? meta.uploadId : '';
            const rec = this._chunkUploads.get(uploadId);
            if (!rec || rec.peerId !== remoteDeviceId) {
                return { statusCode: 404, meta: { ok: false, error: 'Upload session not found' } };
            }
            try {
                if (rec.receivedBytes !== rec.totalSize) {
                    throw new Error('Incomplete chunked upload');
                }
                await rec.fh.sync().catch(() => {});
                await rec.fh.close();
                rec.fh = null;

                const commitRes = await this._withMutationLock(async () => {
                    const { currentHash, currentEntry } = await this._reconcileSinglePath(rec.relPath, {
                        includeSecrets: rec.includeSecrets,
                        filterDeviceSettings: false,
                        skipVectors: rec.skipVectors,
                        syncScopes: rec.syncScopes,
                        identity,
                        deferStateFlush: true,
                    });
                    if (!rec.forceOverwrite) {
                        const isLiveConflict = Boolean(
                            currentHash &&
                            currentHash !== rec.expectedSha &&
                            (isEmptyVC(rec.vc) || !currentEntry || compareVC(rec.vc, currentEntry.vc) !== 'dominates'),
                        );
                        const isDeleteConflict = Boolean(
                            !currentHash &&
                            currentEntry &&
                            currentEntry.deleted &&
                            (isEmptyVC(rec.vc) || compareVC(rec.vc, currentEntry.vc) === 'dominated'),
                        );
                        if (isLiveConflict || isDeleteConflict) {
                            const savedPath = await this.store.saveConflictCopyFromTempPath(rec.relPath, rec.tmpPath, {
                                remoteDeviceId,
                                mtimeMs: rec.mtimeMs,
                                includeSecrets: rec.includeSecrets,
                            });
                            rec.committed = true;
                            return {
                                statusCode: 200,
                                meta: {
                                    ok: true,
                                    mode: 'conflict',
                                    savedPath,
                                    localSha256: currentHash || null,
                                    localVc: currentEntry?.vc || {},
                                },
                            };
                        }
                    }
                    let finalVc = mergeVC(currentEntry?.vc || {}, rec.vc);
                    if (isEmptyVC(finalVc)) {
                        finalVc = incrementVC({}, remoteDeviceId);
                    } else if (rec.forceOverwrite && currentEntry && !isEmptyVC(currentEntry.vc) && compareVC(finalVc, currentEntry.vc) !== 'dominates') {
                        finalVc = incrementVC(finalVc, remoteDeviceId);
                    }
                    const incomingSnap = this._getOrBeginIncomingSnapshot(remoteDeviceId, rec.forceOverwrite ? 'seed-push' : 'incoming');
                    const saved = await this.store.commitStagedFileAtomic(rec.relPath, rec.tmpPath, {
                        expectedSha256: rec.expectedSha,
                        mtimeMs: rec.mtimeMs,
                        includeSecrets: rec.includeSecrets,
                        skipVectors: rec.skipVectors,
                        syncScopes: rec.syncScopes,
                        backupExisting: Boolean(currentHash) || rec.forceOverwrite,
                        backupSnapshot: incomingSnap,
                        deferStateFlush: true,
                        vc: finalVc,
                        updatedBy: remoteDeviceId,
                    });
                    rec.committed = true;
                    this._recordIncomingPushPath(remoteDeviceId, rec.relPath);
                    return {
                        statusCode: 200,
                        meta: {
                            ok: true,
                            mode: 'written',
                            sha256: rec.expectedSha,
                            vc: saved.entry.vc,
                        },
                    };
                });
                return commitRes;
            } catch (err) {
                return {
                    statusCode: 400,
                    meta: { ok: false, error: err?.message || 'Chunk commit failed' },
                };
            } finally {
                await this._cleanupChunkUpload(uploadId);
            }
        }

        return { statusCode: 400, meta: { ok: false, error: 'Unknown blob operation' } };
    }

    async _dispatchRpc(op, payload, remoteDeviceId, identity) {
        const localSettings = this.store.getSettings();
        const peer = this.store.getPeer(remoteDeviceId);
        const effectiveIncludeSecrets = Boolean(payload.includeSecrets && localSettings.includeSecrets);
        const effectiveFilterSettings = Boolean(
            (payload.filterDeviceSettings ?? true) && localSettings.filterDeviceSettings,
        );
        const effectiveSkipVectors = Boolean(payload.skipVectors || localSettings.skipVectors);
        const effectiveSyncScopes = intersectSyncScopes(localSettings.syncScopes, payload.syncScopes);
        const supportsChunked = Array.isArray(payload.capabilities) && payload.capabilities.includes('chunked-v1');

        if (op === 'ping') {
            let summary = null;
            if (typeof this.store.refreshLibrarySummary === 'function') {
                try {
                    summary = await this.store.refreshLibrarySummary();
                } catch {
                    summary = this.store.getLibrarySummarySync();
                }
            }
            return {
                statusCode: 200,
                body: {
                    ok: true,
                    protocol: PROTOCOL_VERSION,
                    deviceId: identity.deviceId,
                    deviceName: identity.deviceName,
                    osLabel: identity.osLabel || '',
                    formFactor: identity.formFactor || '',
                    summary,
                    capabilities: SERVER_CAPABILITIES,
                    now: Date.now(),
                },
            };
        }

        if (op === 'manifest') {
            const manifest = await this.store.reconcileManifest({
                includeSecrets: effectiveIncludeSecrets,
                filterDeviceSettings: effectiveFilterSettings,
                skipVectors: effectiveSkipVectors,
                syncScopes: effectiveSyncScopes,
                maxFileBytes: supportsChunked ? MAX_CHUNKED_FILE_BYTES : MAX_FILE_BYTES,
            });
            return {
                statusCode: 200,
                body: {
                    ok: true,
                    deviceId: identity.deviceId,
                    deviceName: identity.deviceName,
                    includeSecrets: effectiveIncludeSecrets,
                    filterDeviceSettings: effectiveFilterSettings,
                    skipVectors: effectiveSkipVectors,
                    syncScopes: effectiveSyncScopes,
                    propagateDeletes: Boolean(localSettings.propagateDeletes),
                    capabilities: SERVER_CAPABILITIES,
                    entries: manifest.entries,
                    skippedCount: manifest.skipped.length,
                },
            };
        }

        if (op === 'getFile') {
            if (typeof payload.path !== 'string' || !payload.path) {
                return { statusCode: 400, body: { ok: false, error: 'Missing file path' } };
            }
            if (!isAllowedRelPath(payload.path, { includeSecrets: effectiveIncludeSecrets, skipVectors: effectiveSkipVectors, syncScopes: effectiveSyncScopes })) {
                return { statusCode: 403, body: { ok: false, error: 'Path not allowed' } };
            }
            try {
                const file = await this.store.readFileSafe(payload.path, {
                    includeSecrets: effectiveIncludeSecrets,
                    filterDeviceSettings: effectiveFilterSettings,
                    skipVectors: effectiveSkipVectors,
                    syncScopes: effectiveSyncScopes,
                });
                let entry = this.store.getEntry(payload.path);
                if (!entry || entry.deleted || entry.sha256 !== file.sha256 || isEmptyVC(entry.vc)) {
                    entry = await this.store.applyEntryMetadata(payload.path, {
                        sha256: file.sha256,
                        deleted: false,
                        vc: incrementVC(entry?.vc || {}, identity.deviceId),
                        size: file.size,
                        mtimeMs: file.mtimeMs,
                        updatedBy: identity.deviceId,
                    });
                }
                return {
                    statusCode: 200,
                    body: {
                        ok: true,
                        path: payload.path,
                        sha256: file.sha256,
                        size: file.size,
                        mtimeMs: file.mtimeMs,
                        dataBase64: file.dataBase64,
                        vc: entry.vc,
                    },
                };
            } catch (err) {
                if (err && err.code === 'ENOENT') {
                    return { statusCode: 404, body: { ok: false, error: 'File not found' } };
                }
                return { statusCode: 403, body: { ok: false, error: 'Unable to read file' } };
            }
        }

        if (op === 'putFile') {
            if (peer && peer.mode === 'send-only') {
                return {
                    statusCode: 403,
                    body: {
                        ok: false,
                        reason: 'peer_mode_send_only',
                        error: 'This device is set to Master (Send Only) for this peer',
                    },
                };
            }
            if (
                typeof payload.path !== 'string' ||
                !payload.path ||
                typeof payload.sha256 !== 'string' ||
                !SHA256_HEX_RE.test(payload.sha256) ||
                typeof payload.dataBase64 !== 'string'
            ) {
                return { statusCode: 400, body: { ok: false, error: 'Invalid putFile parameters' } };
            }
            if (!isAllowedRelPath(payload.path, { includeSecrets: effectiveIncludeSecrets, skipVectors: effectiveSkipVectors, syncScopes: effectiveSyncScopes })) {
                return { statusCode: 403, body: { ok: false, error: 'Path not allowed' } };
            }

            let buf;
            try {
                buf = decodeStrictBase64(payload.dataBase64, { allowEmpty: true });
            } catch {
                return { statusCode: 400, body: { ok: false, error: 'Invalid base64 file data' } };
            }
            if (buf.length > MAX_FILE_BYTES) {
                return { statusCode: 413, body: { ok: false, error: 'File exceeds maximum size' } };
            }
            const expectedSha = payload.sha256.toLowerCase();
            if (sha256Hex(buf) !== expectedSha) {
                return { statusCode: 400, body: { ok: false, error: 'SHA-256 mismatch' } };
            }

            const incomingVc = normalizeVC(payload.vc);
            const forceOverwrite = payload.forceOverwrite === true;
            const conflictAuthor = (typeof payload.conflictFromDeviceId === 'string' && payload.conflictFromDeviceId.trim())
                ? payload.conflictFromDeviceId.trim()
                : remoteDeviceId;

            return this._writeIncomingFile({
                relPath: payload.path,
                buf,
                expectedSha,
                mtimeMs: payload.mtimeMs,
                incomingVc,
                forceOverwrite,
                conflictAuthor,
                remoteDeviceId,
                identity,
                effectiveIncludeSecrets,
                effectiveFilterSettings,
                effectiveSkipVectors,
                effectiveSyncScopes,
                deferStateFlush: false,
            });
        }

        if (op === 'deleteFile') {
            if (peer && peer.mode === 'send-only') {
                return {
                    statusCode: 403,
                    body: {
                        ok: false,
                        reason: 'peer_mode_send_only',
                        error: 'This device is set to Master (Send Only) for this peer',
                    },
                };
            }
            if (typeof payload.path !== 'string' || !payload.path) {
                return { statusCode: 400, body: { ok: false, error: 'Invalid deleteFile parameters' } };
            }
            if (!isAllowedRelPath(payload.path, { includeSecrets: effectiveIncludeSecrets, skipVectors: effectiveSkipVectors, syncScopes: effectiveSyncScopes })) {
                return { statusCode: 403, body: { ok: false, error: 'Path not allowed' } };
            }
            if (this.store.getSettings().propagateDeletes !== true) {
                return {
                    statusCode: 403,
                    body: {
                        ok: false,
                        reason: 'deletes_disabled',
                        error: 'Delete propagation is disabled',
                    },
                };
            }

            const incomingVc = normalizeVC(payload.vc);
            if (isEmptyVC(incomingVc)) {
                return { statusCode: 400, body: { ok: false, error: 'Invalid deleteFile version vector' } };
            }

            return this._withMutationLock(async () => {
                let currentHash;
                let currentEntry;
                try {
                    ({ currentHash, currentEntry } = await this._reconcileSinglePath(payload.path, {
                        includeSecrets: effectiveIncludeSecrets,
                        filterDeviceSettings: effectiveFilterSettings,
                        skipVectors: effectiveSkipVectors,
                        syncScopes: effectiveSyncScopes,
                        identity,
                    }));
                } catch {
                    return { statusCode: 403, body: { ok: false, error: 'Path not allowed' } };
                }

                if (!currentHash) {
                    if (!currentEntry || (currentEntry.deleted && compareVC(incomingVc, currentEntry.vc) !== 'dominated')) {
                        await this.store.applyEntryMetadata(payload.path, {
                            sha256: null,
                            deleted: true,
                            vc: mergeVC(currentEntry?.vc || {}, incomingVc),
                            updatedBy: remoteDeviceId,
                        });
                    }
                    return {
                        statusCode: 200,
                        body: {
                            ok: false,
                            reason: 'not_found',
                        },
                    };
                }

                if (!currentEntry || compareVC(incomingVc, currentEntry.vc) !== 'dominates') {
                    return {
                        statusCode: 200,
                        body: {
                            ok: false,
                            reason: 'vc_not_dominating',
                        },
                    };
                }

                const mergedVc = mergeVC(currentEntry.vc, incomingVc);
                const incomingSnap = this._getOrBeginIncomingSnapshot(remoteDeviceId, 'incoming-delete');
                const trashed = await this.store.trashFile(payload.path, {
                    includeSecrets: effectiveIncludeSecrets,
                    backupSnapshot: incomingSnap,
                    vc: mergedVc,
                    updatedBy: remoteDeviceId,
                });
                if (trashed) {
                    this._recordIncomingPushPath(remoteDeviceId, payload.path);
                }
                return {
                    statusCode: 200,
                    body: {
                        ok: Boolean(trashed),
                        deleted: Boolean(trashed),
                        vc: mergedVc,
                    },
                };
            });
        }

        if (op === 'mergeMeta') {
            if (!payload.updates || typeof payload.updates !== 'object' || Array.isArray(payload.updates)) {
                return { statusCode: 400, body: { ok: false, error: 'Invalid mergeMeta updates' } };
            }
            const pairs = Object.entries(payload.updates);
            if (pairs.length > MAX_MERGE_META_UPDATES) {
                return { statusCode: 413, body: { ok: false, error: 'Too many metadata updates' } };
            }

            return this._withMutationLock(async () => {
                const accepted = {};
                for (const [relPath, rawUpdate] of pairs) {
                    if (!isAllowedRelPath(relPath, { includeSecrets: effectiveIncludeSecrets, skipVectors: effectiveSkipVectors })) {
                        continue;
                    }
                    if (!rawUpdate || typeof rawUpdate !== 'object' || Array.isArray(rawUpdate)) {
                        continue;
                    }
                    const incomingVc = normalizeVC(rawUpdate.vc);
                    if (isEmptyVC(incomingVc)) {
                        continue;
                    }
                    const incomingDeleted = Boolean(rawUpdate.deleted);

                    let currentHash;
                    try {
                        currentHash = await this.store.getFileHashIfExists(relPath, {
                            includeSecrets: effectiveIncludeSecrets,
                            filterDeviceSettings: effectiveFilterSettings,
                            skipVectors: effectiveSkipVectors,
                        });
                    } catch {
                        continue;
                    }
                    const currentEntry = this.store.getEntry(relPath);

                    if (!incomingDeleted) {
                        if (typeof rawUpdate.sha256 !== 'string' || !SHA256_HEX_RE.test(rawUpdate.sha256)) {
                            continue;
                        }
                        const incomingSha = rawUpdate.sha256.toLowerCase();
                        if (!currentHash || currentHash !== incomingSha) {
                            continue;
                        }
                        const mergedVc = mergeVC(currentEntry?.vc || {}, incomingVc);
                        if (
                            !currentEntry ||
                            currentEntry.deleted ||
                            currentEntry.sha256 !== incomingSha ||
                            compareVC(mergedVc, currentEntry.vc) !== 'equal'
                        ) {
                            accepted[relPath] = {
                                sha256: incomingSha,
                                deleted: false,
                                vc: mergedVc,
                                updatedBy: remoteDeviceId,
                            };
                        }
                    } else {
                        if (currentHash !== null) {
                            continue;
                        }
                        if (
                            currentEntry &&
                            !currentEntry.deleted &&
                            compareVC(incomingVc, currentEntry.vc) !== 'dominates'
                        ) {
                            continue;
                        }
                        const mergedVc = mergeVC(currentEntry?.vc || {}, incomingVc);
                        if (
                            !currentEntry ||
                            !currentEntry.deleted ||
                            compareVC(mergedVc, currentEntry.vc) !== 'equal'
                        ) {
                            accepted[relPath] = {
                                sha256: null,
                                deleted: true,
                                vc: mergedVc,
                                updatedBy: remoteDeviceId,
                            };
                        }
                    }
                }

                const appliedCount = Object.keys(accepted).length;
                if (appliedCount > 0) {
                    await this.store.applyEntryMetadataBatch(accepted, {
                        updatedBy: remoteDeviceId,
                    });
                }
                return {
                    statusCode: 200,
                    body: {
                        ok: true,
                        applied: appliedCount,
                    },
                };
            });
        }

        if (op === 'flushState') {
            await this._flushIncomingPushHistory(remoteDeviceId);
            if (typeof this.store.flushPendingState === 'function') {
                await this.store.flushPendingState({ force: true });
            }
            return {
                statusCode: 200,
                body: { ok: true, flushed: true },
            };
        }

        if (op === 'markInitialSyncDone') {
            if (payload.done !== undefined && payload.done !== true) {
                return { statusCode: 400, body: { ok: false, error: 'done must be true' } };
            }
            await this._flushIncomingPushHistory(remoteDeviceId);
            await this.store.markPeerInitialSyncDone(remoteDeviceId, true);
            if (typeof this.store.flushPendingState === 'function') {
                await this.store.flushPendingState({ force: true });
            }
            return {
                statusCode: 200,
                body: {
                    ok: true,
                    initialSyncDone: true,
                },
            };
        }

        return { statusCode: 400, body: { ok: false, error: 'Unknown RPC operation' } };
    }
}
