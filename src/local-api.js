import crypto from 'node:crypto';
import {
    PROTOCOL_VERSION,
    DEFAULT_SYNC_PORT,
    getLanAddresses,
} from './constants.js';
import {
    validateHost,
    validatePort,
} from './crypto.js';
import {
    pairWithPeer,
    startPairRequest,
    pollPairRequest,
    pingPeer,
    syncWithPeer,
    checkPeerDiffSummary,
} from './peer-client.js';

const PEER_ID_RE = /^[0-9a-zA-Z_-]{1,64}$/;
const REQUEST_ID_RE = /^[0-9a-fA-Z_-]{1,128}$/;
const FP_RE = /^[0-9a-f]{16}$/i;
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;
const CONTROL_CHARS_GLOBAL_RE = /[\x00-\x1f\x7f]/g;
const ALLOWED_SETTINGS_KEYS = new Set([
    'includeSecrets',
    'propagateDeletes',
    'filterDeviceSettings',
    'skipVectors',
    'autoBackup',
    'backupScopes',
    'syncScopes',
    'autoSync',
    'autoSyncIntervalMs',
    'deviceName',
    'randomizeName',
]);
const ALLOWED_BACKUP_SCOPE_KEYS = new Set(['chats', 'settings', 'characters', 'media']);
const ALLOWED_SYNC_SCOPE_KEYS = ALLOWED_BACKUP_SCOPE_KEYS;
const PEER_DIFF_TTL_MS = 25_000;
const BACKUP_BREAKDOWN_TTL_MS = 15_000;
const ALLOWED_PEER_MODES = new Set(['two-way', 'send-only', 'receive-only']);
const ALLOWED_SYNC_STRATEGIES = new Set(['auto', 'merge', 'seed-push', 'seed-pull']);
const MIN_API_AUTO_SYNC_INTERVAL_MS = 10_000;
const MAX_API_AUTO_SYNC_INTERVAL_MS = 3_600_000;
const DEFAULT_MAX_BODY_BYTES = 64 * 1024;
const OUTGOING_PAIR_POLL_INTERVAL_MS = 1_500;
const OUTGOING_PAIR_FINISHED_TTL_MS = 60_000;
const OUTGOING_PAIR_MAX_ERRORS = 5;
const OUTGOING_PAIR_MAX_ENTRIES = 20;
const SYNC_JOB_FINISHED_TTL_MS = 5 * 60_000;

class ApiError extends Error {
    constructor(status, message) {
        super(message);
        this.status = status;
    }
}

function isPlainObject(value) {
    return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function sanitizeMessage(message, fallback = 'Request failed') {
    if (typeof message !== 'string') {
        return fallback;
    }
    const clean = message.replace(CONTROL_CHARS_GLOBAL_RE, ' ').trim();
    if (!clean) {
        return fallback;
    }
    return clean.slice(0, 200);
}

function normalizeSubPath(rawPath) {
    if (typeof rawPath !== 'string' || !rawPath) {
        return '/';
    }
    const queryIdx = rawPath.indexOf('?');
    let clean = queryIdx === -1 ? rawPath : rawPath.slice(0, queryIdx);
    if (!clean.startsWith('/')) {
        clean = `/${clean}`;
    }
    while (clean.length > 1 && clean.endsWith('/')) {
        clean = clean.slice(0, -1);
    }
    return clean;
}

function resolveAdvertisedLocalAddresses(peerServer) {
    const addr = peerServer ? peerServer.getAddress() : null;
    const localPort = addr ? addr.port : undefined;
    let localHost;
    let localHosts = [];
    if (addr && (addr.host === '127.0.0.1' || addr.host === '::1')) {
        localHost = addr.host;
        localHosts = [addr.host];
    } else {
        const addrs = getLanAddresses().map((item) => item.address);
        if (addrs.length > 0) {
            localHost = addrs[0];
            localHosts = addrs;
        }
    }
    return { localHost, localHosts, localPort };
}

function parseSmartHostPortTarget(rawTarget) {
    const trimmed = rawTarget.trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
    if (!trimmed) {
        throw new ApiError(400, 'Invalid host');
    }
    // IPv6 bracketed form: [::1]:4449 or [::1]
    if (trimmed.startsWith('[')) {
        const closeIdx = trimmed.indexOf(']');
        if (closeIdx === -1) {
            throw new ApiError(400, 'Invalid IPv6 host');
        }
        const hostPart = trimmed.slice(1, closeIdx);
        const rest = trimmed.slice(closeIdx + 1);
        let port;
        if (rest.startsWith(':')) {
            port = validatePort(rest.slice(1));
        } else if (rest) {
            throw new ApiError(400, 'Invalid host format');
        }
        return { host: validateHost(hostPart), port };
    }
    const colonCount = (trimmed.match(/:/g) || []).length;
    if (colonCount === 1) {
        const [h, p] = trimmed.split(':');
        return { host: validateHost(h), port: validatePort(p) };
    }
    return { host: validateHost(trimmed), port: undefined };
}

export function sanitizePeer(peer, lastSyncEntry = null) {
    if (!isPlainObject(peer)) {
        return null;
    }
    let lastSync = null;
    if (isPlainObject(lastSyncEntry)) {
        lastSync = {
            at: typeof lastSyncEntry.at === 'string' ? lastSyncEntry.at : null,
            summary: isPlainObject(lastSyncEntry.summary) ? { ...lastSyncEntry.summary } : null,
            pulledPaths: Array.isArray(lastSyncEntry.pulledPaths)
                ? lastSyncEntry.pulledPaths.filter((p) => typeof p === 'string')
                : [],
        };
    } else if (typeof peer.lastSyncAt === 'string' && peer.lastSyncAt) {
        lastSync = {
            at: peer.lastSyncAt,
            summary: null,
            pulledPaths: [],
        };
    }
    const mode = (typeof peer.mode === 'string' && ALLOWED_PEER_MODES.has(peer.mode))
        ? peer.mode
        : 'two-way';
    const initialSyncDone = typeof peer.initialSyncDone === 'boolean'
        ? peer.initialSyncDone
        : Boolean(lastSync);
    const hosts = Array.isArray(peer.hosts)
        ? peer.hosts.filter((h) => typeof h === 'string' && h.length > 0)
        : (typeof peer.host === 'string' && peer.host ? [peer.host] : []);
    return {
        deviceId: typeof peer.deviceId === 'string' ? peer.deviceId : '',
        deviceName: typeof peer.deviceName === 'string' ? peer.deviceName : '',
        host: typeof peer.host === 'string' ? peer.host : (hosts[0] || ''),
        hosts,
        port: typeof peer.port === 'number' ? peer.port : DEFAULT_SYNC_PORT,
        platform: typeof peer.platform === 'string' ? peer.platform : '',
        osLabel: typeof peer.osLabel === 'string' ? peer.osLabel : '',
        formFactor: typeof peer.formFactor === 'string' ? peer.formFactor : '',
        model: typeof peer.model === 'string' ? peer.model : '',
        remoteSummary: isPlainObject(peer.remoteSummary) ? { ...peer.remoteSummary } : null,
        pairedAt: typeof peer.pairedAt === 'string' ? peer.pairedAt : null,
        mode,
        initialSyncDone,
        lastSync,
    };
}

function sanitizeOutgoingPairRequest(record) {
    if (!isPlainObject(record)) {
        return null;
    }
    return {
        requestId: record.requestId,
        host: record.host,
        port: record.port,
        serverDeviceId: record.serverDeviceId,
        serverDeviceName: record.serverDeviceName,
        sasCode: record.sasCode,
        sasFormatted: record.sasFormatted,
        status: record.status,
        createdAt: record.createdAt,
        expiresAt: record.expiresAt,
        finishedAt: record.finishedAt,
        peer: record.peer,
        error: record.error,
    };
}

function serializeSyncJob(job) {
    if (!isPlainObject(job)) {
        return null;
    }
    return {
        jobId: job.jobId,
        peerId: job.peerId,
        strategy: job.strategy,
        status: job.status,
        phase: job.phase,
        done: job.done,
        total: job.total,
        bytesTransferred: job.bytesTransferred,
        totalBytes: job.totalBytes,
        wireBytes: job.wireBytes,
        currentFile: job.currentFile,
        startedAt: job.startedAt,
        finishedAt: job.finishedAt,
        summary: job.summary ? { ...job.summary } : null,
        error: job.error,
    };
}

function summarizeInvite(invite) {
    if (!isPlainObject(invite)) {
        return null;
    }
    return {
        host: typeof invite.host === 'string' ? invite.host : '',
        hosts: Array.isArray(invite.hosts) ? [...invite.hosts] : (invite.host ? [invite.host] : []),
        port: typeof invite.port === 'number' ? invite.port : DEFAULT_SYNC_PORT,
        fp: typeof invite.fp === 'string' ? invite.fp : '',
        createdAt: typeof invite.createdAt === 'number' ? invite.createdAt : null,
        expiresAt: typeof invite.expiresAt === 'number' ? invite.expiresAt : null,
        attempts: typeof invite.attempts === 'number' ? invite.attempts : 0,
        maxAttempts: typeof invite.maxAttempts === 'number' ? invite.maxAttempts : 0,
    };
}

function computeLastPulledPaths(lastSyncMap) {
    if (!isPlainObject(lastSyncMap)) {
        return { at: null, peerId: null, paths: [] };
    }
    let bestAt = null;
    let bestMs = -Infinity;
    let bestPeerId = null;
    let bestPaths = [];

    for (const [peerId, record] of Object.entries(lastSyncMap)) {
        if (!isPlainObject(record) || !Array.isArray(record.pulledPaths)) {
            continue;
        }
        const paths = record.pulledPaths.filter((p) => typeof p === 'string' && p.length > 0);
        if (paths.length === 0) {
            continue;
        }
        const at = typeof record.at === 'string' ? record.at : null;
        const parsedMs = at ? Date.parse(at) : 0;
        const tsMs = Number.isFinite(parsedMs) ? parsedMs : 0;
        if (
            bestPeerId === null ||
            tsMs > bestMs ||
            (tsMs === bestMs && peerId.localeCompare(bestPeerId) < 0)
        ) {
            bestAt = at;
            bestMs = tsMs;
            bestPeerId = peerId;
            bestPaths = paths;
        }
    }

    return {
        at: bestAt,
        peerId: bestPeerId,
        paths: bestPaths,
    };
}

function validatePeerId(value) {
    if (typeof value !== 'string' || !PEER_ID_RE.test(value)) {
        throw new ApiError(400, 'Invalid peerId');
    }
    return value;
}

function validateRequestId(value) {
    if (typeof value !== 'string' || !REQUEST_ID_RE.test(value)) {
        throw new ApiError(400, 'Invalid requestId');
    }
    return value;
}

function mapUnexpectedError(err) {
    if (err instanceof ApiError) {
        return {
            status: err.status,
            body: { error: sanitizeMessage(err.message) },
        };
    }

    const msg = sanitizeMessage(err?.message, 'Operation failed');
    if (msg === 'Sync already in progress for this peer') {
        return { status: 409, body: { error: msg } };
    }
    if (msg === 'Unknown peer') {
        return { status: 404, body: { error: 'Peer not found' } };
    }
    if (msg === 'Pair request not found or expired' || msg === 'Backup snapshot not found') {
        return { status: 404, body: { error: msg } };
    }
    if (
        msg.startsWith('Conflict copy must be') ||
        msg.startsWith('savedPath is required') ||
        msg.startsWith('Keep Both is not supported') ||
        msg.startsWith('Cannot derive a valid synced sibling path') ||
        msg.startsWith('Backup snapshot path')
    ) {
        return { status: 400, body: { error: msg } };
    }
    if (msg.startsWith('Too many')) {
        return { status: 429, body: { error: msg } };
    }
    if (
        msg.startsWith('Invalid') ||
        msg.startsWith('Unsupported') ||
        msg.startsWith('Unexpected') ||
        msg.startsWith('Peer fingerprint mismatch') ||
        msg.startsWith('Peer SAS code mismatch') ||
        msg.startsWith('Cannot pair') ||
        msg.startsWith('Pairing') ||
        msg.startsWith('Peer is not accepting') ||
        msg.startsWith('Incompatible') ||
        msg.startsWith('Host') ||
        msg.startsWith('Port') ||
        msg.startsWith('Secret') ||
        msg.startsWith('Invite')
    ) {
        return { status: 400, body: { error: msg } };
    }

    const errName = err?.name || '';
    const errCode = err?.cause?.code || err?.code || '';
    if (
        errName === 'TimeoutError' ||
        errName === 'AbortError' ||
        msg.includes('fetch failed') ||
        msg.startsWith('Failed to reach peer') ||
        errCode === 'ECONNREFUSED' ||
        errCode === 'EHOSTUNREACH' ||
        errCode === 'ETIMEDOUT' ||
        errCode === 'ENOTFOUND'
    ) {
        return {
            status: 502,
            body: { error: 'Unable to reach peer' },
        };
    }

    return {
        status: 500,
        body: { error: 'Internal server error' },
    };
}

function sendNodeJson(res, statusCode, body) {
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

function readNodeJsonBody(req, maxBytes = DEFAULT_MAX_BODY_BYTES) {
    return new Promise((resolve, reject) => {
        const contentLengthHeader = req.headers['content-length'];
        if (contentLengthHeader !== undefined) {
            const declared = Number(contentLengthHeader);
            if (Number.isFinite(declared) && declared > maxBytes) {
                req.resume();
                reject(new ApiError(413, 'Payload too large'));
                return;
            }
        }

        const chunks = [];
        let total = 0;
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
            total += chunk.length;
            if (total > maxBytes) {
                fail(new ApiError(413, 'Payload too large'));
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
            if (total === 0) {
                resolve({});
                return;
            }
            const text = Buffer.concat(chunks, total).toString('utf8').trim();
            if (!text) {
                resolve({});
                return;
            }
            try {
                const parsed = JSON.parse(text);
                if (!isPlainObject(parsed)) {
                    reject(new ApiError(400, 'Request body must be a JSON object'));
                    return;
                }
                resolve(parsed);
            } catch {
                reject(new ApiError(400, 'Invalid JSON body'));
            }
        });

        req.on('error', () => {
            fail(new ApiError(400, 'Request stream error'));
        });
    });
}

export async function handleNodeRequest(req, res, apiHandler, {
    mountPrefix = '',
    maxBodyBytes = DEFAULT_MAX_BODY_BYTES,
    ctx = {},
} = {}) {
    let pathname;
    try {
        const parsed = new URL(req.url || '/', 'http://localhost');
        pathname = parsed.pathname;
    } catch {
        sendNodeJson(res, 400, { error: 'Invalid request URL' });
        return;
    }

    let subPath = pathname;
    if (mountPrefix) {
        const cleanPrefix = mountPrefix.endsWith('/') ? mountPrefix.slice(0, -1) : mountPrefix;
        if (subPath === cleanPrefix) {
            subPath = '/';
        } else if (subPath.startsWith(`${cleanPrefix}/`)) {
            subPath = subPath.slice(cleanPrefix.length);
        }
    }

    const method = String(req.method || 'GET').toUpperCase();
    let body = {};
    if (method !== 'GET' && method !== 'HEAD') {
        try {
            body = await readNodeJsonBody(req, maxBodyBytes);
        } catch (err) {
            const mapped = mapUnexpectedError(err);
            sendNodeJson(res, mapped.status, mapped.body);
            return;
        }
    }

    const result = await apiHandler(method, subPath, body, { ...ctx, req, res });
    sendNodeJson(res, result.status, result.body);
}

export function createLocalApiHandler({
    getStore,
    getPeerServer,
    getDiscovery,
    getAutoSync,
    getSettingsExtra,
    onSettingsChanged,
} = {}) {
    if (typeof getStore !== 'function') {
        throw new TypeError('getStore function is required');
    }

    const outgoingPairRequests = new Map();
    const activeSyncJobs = new Map();
    const peerDiffCache = new Map();
    const peerDiffInFlight = new Set();
    let cachedBackupBreakdown = null;
    let cachedBackupBreakdownAt = 0;

    function triggerBackgroundPeerDiffCheck(store, peersList) {
        const now = Date.now();
        for (const peer of peersList) {
            if (!peer || !peer.deviceId || peer.initialSyncDone === false) {
                continue;
            }
            const id = peer.deviceId;
            if (activeSyncJobs.get(id)?.status === 'running' || peerDiffInFlight.has(id)) {
                continue;
            }
            const cached = peerDiffCache.get(id);
            if (cached && (now - cached.checkedAt) < PEER_DIFF_TTL_MS) {
                continue;
            }
            peerDiffInFlight.add(id);
            checkPeerDiffSummary({ store, peerId: id }).then((diff) => {
                peerDiffCache.set(id, diff);
            }).catch(() => {}).finally(() => {
                peerDiffInFlight.delete(id);
            });
        }
    }

    function stopOutgoingRecord(record) {
        if (record && record.timer) {
            clearTimeout(record.timer);
            record.timer = null;
        }
    }

    function pruneOutgoingPairRequests(now = Date.now()) {
        for (const [requestId, record] of outgoingPairRequests.entries()) {
            if (record.status === 'pending' && now >= record.expiresAt) {
                stopOutgoingRecord(record);
                record.status = 'expired';
                record.finishedAt = now;
                record.pending = null;
            }
            if (
                record.status !== 'pending' &&
                record.finishedAt !== null &&
                (now - record.finishedAt) >= OUTGOING_PAIR_FINISHED_TTL_MS
            ) {
                stopOutgoingRecord(record);
                outgoingPairRequests.delete(requestId);
            }
        }
    }

    function pruneSyncJobs(now = Date.now()) {
        for (const [peerId, job] of activeSyncJobs.entries()) {
            if (job.status !== 'running' && job.finishedAtMs && (now - job.finishedAtMs) >= SYNC_JOB_FINISHED_TTL_MS) {
                activeSyncJobs.delete(peerId);
            }
        }
    }

    function scheduleOutgoingPoll(record, store) {
        if (record.status !== 'pending' || !record.pending) {
            return;
        }
        const remaining = record.expiresAt - Date.now();
        if (remaining <= 0) {
            record.status = 'expired';
            record.finishedAt = Date.now();
            record.pending = null;
            record.timer = null;
            return;
        }
        const delay = Math.min(OUTGOING_PAIR_POLL_INTERVAL_MS, remaining);
        record.timer = setTimeout(async () => {
            record.timer = null;
            if (record.status !== 'pending' || !record.pending) {
                return;
            }
            if (Date.now() >= record.expiresAt) {
                record.status = 'expired';
                record.finishedAt = Date.now();
                record.pending = null;
                return;
            }
            try {
                const res = await pollPairRequest({
                    store,
                    pending: record.pending,
                });
                if (record.status !== 'pending') {
                    return;
                }
                record.pollErrors = 0;
                if (res.status === 'accepted') {
                    record.status = 'accepted';
                    record.peer = sanitizePeer(res.peer, store.getLastSync(res.peer.deviceId));
                    record.finishedAt = Date.now();
                    record.pending = null;
                    return;
                }
                if (res.status === 'declined' || res.status === 'expired') {
                    record.status = res.status;
                    record.finishedAt = Date.now();
                    record.pending = null;
                    return;
                }
                scheduleOutgoingPoll(record, store);
            } catch (err) {
                if (record.status !== 'pending') {
                    return;
                }
                record.pollErrors += 1;
                if (record.pollErrors >= OUTGOING_PAIR_MAX_ERRORS || Date.now() >= record.expiresAt) {
                    record.status = 'error';
                    record.error = sanitizeMessage(err?.message, 'Pair request failed');
                    record.finishedAt = Date.now();
                    record.pending = null;
                    return;
                }
                scheduleOutgoingPoll(record, store);
            }
        }, delay);
        if (typeof record.timer.unref === 'function') {
            record.timer.unref();
        }
    }

    function cleanup() {
        for (const record of outgoingPairRequests.values()) {
            stopOutgoingRecord(record);
            if (record.status === 'pending') {
                record.status = 'cancelled';
                record.finishedAt = Date.now();
            }
            record.pending = null;
        }
        outgoingPairRequests.clear();
    }

    const handler = async function localApiHandler(rawMethod, rawSubPath, rawBody, ctx = {}) {
        const method = String(rawMethod || 'GET').toUpperCase();
        const subPath = normalizeSubPath(rawSubPath);

        try {
            const store = await getStore(ctx);
            if (!store) {
                throw new ApiError(503, 'Sync store is not available');
            }
            const peerServer = typeof getPeerServer === 'function'
                ? await getPeerServer(ctx)
                : null;
            const discovery = typeof getDiscovery === 'function'
                ? await getDiscovery(ctx)
                : null;
            const autoSync = typeof getAutoSync === 'function'
                ? await getAutoSync(ctx)
                : null;

            if (subPath === '/status') {
                if (method !== 'GET') {
                    return { status: 405, body: { error: 'Method not allowed' } };
                }
                const identity = store.getIdentity();
                const settings = store.getSettings();
                const extraSettings = typeof getSettingsExtra === 'function'
                    ? await getSettingsExtra(ctx)
                    : null;
                const mergedSettings = isPlainObject(extraSettings)
                    ? { ...extraSettings, ...settings }
                    : settings;
                const lastSync = store.getLastSync();
                const peers = store.getPeers().map((peer) => sanitizePeer(
                    peer,
                    Object.prototype.hasOwnProperty.call(lastSync, peer.deviceId)
                        ? lastSync[peer.deviceId]
                        : null,
                ));
                const addr = peerServer ? peerServer.getAddress() : null;
                const activeInvite = peerServer
                    ? summarizeInvite(peerServer.getActiveInvite())
                    : null;
                const discoveredPeers = discovery && typeof discovery.getDiscoveredPeers === 'function'
                    ? discovery.getDiscoveredPeers()
                    : [];
                const discoveryStatus = discovery && typeof discovery.getStatus === 'function'
                    ? discovery.getStatus()
                    : null;
                const autoSyncStatus = autoSync && typeof autoSync.getStatus === 'function'
                    ? autoSync.getStatus()
                    : null;
                const pendingPairRequests = peerServer && typeof peerServer.getPendingPairRequests === 'function'
                    ? peerServer.getPendingPairRequests()
                    : [];
                let librarySummary = null;
                if (typeof store.refreshLibrarySummary === 'function') {
                    try {
                        librarySummary = await store.refreshLibrarySummary();
                    } catch {
                        librarySummary = store.getLibrarySummarySync();
                    }
                }
                pruneOutgoingPairRequests();
                const serializedOutgoing = Array.from(outgoingPairRequests.values())
                    .map((record) => sanitizeOutgoingPairRequest(record));
                pruneSyncJobs();
                const syncJobs = {};
                for (const [peerId, job] of activeSyncJobs.entries()) {
                    syncJobs[peerId] = serializeSyncJob(job);
                }
                const peerDiffs = {};
                for (const peer of peers) {
                    const cached = peerDiffCache.get(peer.deviceId);
                    if (cached) {
                        peerDiffs[peer.deviceId] = { ...cached };
                    }
                }
                triggerBackgroundPeerDiffCheck(store, peers);
                let backupBreakdown = cachedBackupBreakdown;
                if (
                    typeof store.getBackupScopeBreakdown === 'function' &&
                    (!cachedBackupBreakdown || (Date.now() - cachedBackupBreakdownAt) >= BACKUP_BREAKDOWN_TTL_MS)
                ) {
                    try {
                        backupBreakdown = await store.getBackupScopeBreakdown();
                        cachedBackupBreakdown = backupBreakdown;
                        cachedBackupBreakdownAt = Date.now();
                    } catch {
                        backupBreakdown = cachedBackupBreakdown;
                    }
                }

                return {
                    status: 200,
                    body: {
                        protocol: PROTOCOL_VERSION,
                        deviceId: identity.deviceId,
                        deviceName: identity.deviceName,
                        detectedHostName: identity.detectedHostName || '',
                        platform: identity.platform || '',
                        osLabel: identity.osLabel || '',
                        formFactor: identity.formFactor || '',
                        model: identity.model || '',
                        librarySummary,
                        dataRoot: store.dataRoot,
                        syncListening: Boolean(addr),
                        syncPort: addr ? addr.port : (peerServer?.port ?? null),
                        syncHost: addr ? addr.host : (peerServer?.host ?? null),
                        lanAddresses: getLanAddresses(),
                        discoveredPeers,
                        discovery: discoveryStatus,
                        autoSync: autoSyncStatus,
                        settings: mergedSettings,
                        peers,
                        activeInvite,
                        pendingPairRequests,
                        outgoingPairRequests: serializedOutgoing,
                        syncJobs,
                        peerDiffs,
                        conflicts: store.getConflicts(),
                        backups: typeof store.listBackups === 'function' ? await store.listBackups() : [],
                        backupBreakdown,
                        lastSync,
                        lastPulledPaths: computeLastPulledPaths(lastSync),
                    },
                };
            }

            if (subPath === '/discover') {
                if (method !== 'POST') {
                    return { status: 405, body: { error: 'Method not allowed' } };
                }
                if (discovery && typeof discovery.announceNow === 'function') {
                    discovery.announceNow();
                }
                const discoveredPeers = discovery && typeof discovery.getDiscoveredPeers === 'function'
                    ? discovery.getDiscoveredPeers()
                    : [];
                return {
                    status: 200,
                    body: {
                        ok: true,
                        discoveredPeers,
                    },
                };
            }

            if (subPath === '/activity') {
                if (method !== 'POST') {
                    return { status: 405, body: { error: 'Method not allowed' } };
                }
                if (!isPlainObject(rawBody)) {
                    throw new ApiError(400, 'Request body must be a JSON object');
                }
                if (typeof rawBody.busy !== 'boolean') {
                    throw new ApiError(400, 'busy must be a boolean');
                }
                let reason = '';
                if (rawBody.reason !== undefined && rawBody.reason !== null) {
                    if (typeof rawBody.reason !== 'string') {
                        throw new ApiError(400, 'reason must be a string');
                    }
                    reason = rawBody.reason.replace(CONTROL_CHARS_GLOBAL_RE, ' ').trim().slice(0, 120);
                }
                const activity = (autoSync && typeof autoSync.setActivity === 'function')
                    ? autoSync.setActivity({ busy: rawBody.busy, reason })
                    : {
                        busy: rawBody.busy,
                        reason,
                        updatedAt: Date.now(),
                    };
                return {
                    status: 200,
                    body: {
                        ok: true,
                        activity,
                    },
                };
            }

            if (subPath === '/invite') {
                if (method === 'GET') {
                    const summary = peerServer
                        ? summarizeInvite(peerServer.getActiveInvite())
                        : null;
                    return {
                        status: 200,
                        body: {
                            active: Boolean(summary),
                            invite: summary,
                        },
                    };
                }

                if (method === 'POST') {
                    const body = rawBody === undefined || rawBody === null ? {} : rawBody;
                    if (!isPlainObject(body)) {
                        throw new ApiError(400, 'Request body must be a JSON object');
                    }
                    let advertiseHost;
                    if (body.advertiseHost !== undefined && body.advertiseHost !== null) {
                        if (typeof body.advertiseHost !== 'string' || body.advertiseHost.length > 253) {
                            throw new ApiError(400, 'Invalid advertiseHost');
                        }
                        const trimmed = body.advertiseHost.trim();
                        if (trimmed) {
                            advertiseHost = validateHost(trimmed);
                        }
                    }
                    if (!peerServer || !peerServer.getAddress()) {
                        throw new ApiError(503, 'Sync peer server is not listening');
                    }
                    const invite = peerServer.createInvite({ advertiseHost });
                    if (discovery && discovery.running && typeof discovery.announceNow === 'function') {
                        discovery.announceNow();
                    }
                    return {
                        status: 200,
                        body: {
                            inviteUri: invite.uri,
                            shortCode: invite.shortCode,
                            host: invite.host,
                            hosts: invite.hosts || [invite.host],
                            port: invite.port,
                            fp: invite.fp,
                            expiresAt: invite.expiresAt,
                        },
                    };
                }

                if (method === 'DELETE') {
                    if (peerServer) {
                        peerServer.revokeInvite();
                    }
                    if (discovery && discovery.running && typeof discovery.announceNow === 'function') {
                        discovery.announceNow();
                    }
                    return {
                        status: 200,
                        body: {
                            ok: true,
                            revoked: true,
                        },
                    };
                }

                return { status: 405, body: { error: 'Method not allowed' } };
            }

            if (subPath === '/pair') {
                if (method !== 'POST') {
                    return { status: 405, body: { error: 'Method not allowed' } };
                }
                if (!isPlainObject(rawBody)) {
                    throw new ApiError(400, 'Request body must be a JSON object');
                }

                let inviteUri;
                if (rawBody.inviteUri !== undefined && rawBody.inviteUri !== null) {
                    if (typeof rawBody.inviteUri !== 'string' || rawBody.inviteUri.length > 1024) {
                        throw new ApiError(400, 'Invalid inviteUri');
                    }
                    const trimmed = rawBody.inviteUri.trim();
                    if (trimmed) {
                        inviteUri = trimmed;
                    }
                }

                let host;
                if (rawBody.host !== undefined && rawBody.host !== null) {
                    if (typeof rawBody.host !== 'string' || rawBody.host.length > 253) {
                        throw new ApiError(400, 'Invalid host');
                    }
                    const trimmed = rawBody.host.trim();
                    if (trimmed) {
                        host = validateHost(trimmed);
                    }
                }

                let port;
                if (rawBody.port !== undefined && rawBody.port !== null && rawBody.port !== '') {
                    port = validatePort(rawBody.port);
                }

                let secret;
                if (rawBody.secret !== undefined && rawBody.secret !== null) {
                    if (
                        typeof rawBody.secret !== 'string' ||
                        rawBody.secret.length > 128 ||
                        CONTROL_CHARS_RE.test(rawBody.secret)
                    ) {
                        throw new ApiError(400, 'Invalid pairing secret');
                    }
                    const trimmed = rawBody.secret.trim();
                    if (trimmed) {
                        secret = trimmed;
                    }
                }

                let expectedFp;
                if (rawBody.expectedFp !== undefined && rawBody.expectedFp !== null) {
                    if (typeof rawBody.expectedFp !== 'string') {
                        throw new ApiError(400, 'Invalid expectedFp');
                    }
                    const trimmed = rawBody.expectedFp.trim();
                    if (trimmed) {
                        if (!FP_RE.test(trimmed)) {
                            throw new ApiError(400, 'Invalid expectedFp');
                        }
                        expectedFp = trimmed.toLowerCase();
                    }
                }

                if (!inviteUri && (!host || !secret)) {
                    throw new ApiError(400, 'Provide inviteUri or both host and secret');
                }

                const { localHost, localHosts, localPort } = resolveAdvertisedLocalAddresses(peerServer);

                const peer = await pairWithPeer({
                    store,
                    inviteUri,
                    host,
                    port,
                    secret,
                    expectedFp,
                    localHost,
                    localHosts,
                    localPort,
                });

                return {
                    status: 200,
                    body: {
                        ok: true,
                        peer: sanitizePeer(peer, store.getLastSync(peer.deviceId)),
                    },
                };
            }

            if (subPath === '/pair-request') {
                if (method !== 'POST') {
                    return { status: 405, body: { error: 'Method not allowed' } };
                }
                if (!isPlainObject(rawBody)) {
                    throw new ApiError(400, 'Request body must be a JSON object');
                }

                let host;
                let port;
                if (typeof rawBody.target === 'string' && rawBody.target.trim()) {
                    const parsedTarget = parseSmartHostPortTarget(rawBody.target);
                    host = parsedTarget.host;
                    port = parsedTarget.port;
                } else {
                    if (typeof rawBody.host !== 'string' || rawBody.host.length > 253 || !rawBody.host.trim()) {
                        throw new ApiError(400, 'Invalid host');
                    }
                    host = validateHost(rawBody.host.trim());
                }

                if (rawBody.port !== undefined && rawBody.port !== null && rawBody.port !== '') {
                    port = validatePort(rawBody.port);
                }

                let expectedFp;
                if (rawBody.expectedFp !== undefined && rawBody.expectedFp !== null) {
                    if (typeof rawBody.expectedFp !== 'string') {
                        throw new ApiError(400, 'Invalid expectedFp');
                    }
                    const trimmed = rawBody.expectedFp.trim();
                    if (trimmed) {
                        if (!FP_RE.test(trimmed)) {
                            throw new ApiError(400, 'Invalid expectedFp');
                        }
                        expectedFp = trimmed.toLowerCase();
                    }
                }

                const { localHost, localHosts, localPort } = resolveAdvertisedLocalAddresses(peerServer);

                const pending = await startPairRequest({
                    store,
                    host,
                    port,
                    expectedFp,
                    localHost,
                    localHosts,
                    localPort,
                });

                pruneOutgoingPairRequests();
                if (outgoingPairRequests.size >= OUTGOING_PAIR_MAX_ENTRIES) {
                    for (const [oldId, oldRec] of outgoingPairRequests.entries()) {
                        if (oldRec.status !== 'pending') {
                            stopOutgoingRecord(oldRec);
                            outgoingPairRequests.delete(oldId);
                            if (outgoingPairRequests.size < OUTGOING_PAIR_MAX_ENTRIES) {
                                break;
                            }
                        }
                    }
                }

                const record = {
                    requestId: pending.requestId,
                    host: pending.host,
                    port: pending.port,
                    serverDeviceId: pending.serverDeviceId,
                    serverDeviceName: pending.serverDeviceName,
                    sasCode: pending.sasCode,
                    sasFormatted: pending.sasFormatted,
                    status: 'pending',
                    createdAt: Date.now(),
                    expiresAt: pending.expiresAt,
                    finishedAt: null,
                    peer: null,
                    error: null,
                    pollErrors: 0,
                    pending,
                    timer: null,
                };
                outgoingPairRequests.set(record.requestId, record);
                scheduleOutgoingPoll(record, store);

                return {
                    status: 202,
                    body: {
                        ok: true,
                        request: sanitizeOutgoingPairRequest(record),
                    },
                };
            }

            const outgoingPairMatch = /^\/pair-request\/([^/]+)$/.exec(subPath);
            if (outgoingPairMatch) {
                if (method !== 'DELETE') {
                    return { status: 405, body: { error: 'Method not allowed' } };
                }
                let decodedId;
                try {
                    decodedId = decodeURIComponent(outgoingPairMatch[1]);
                } catch {
                    throw new ApiError(400, 'Invalid requestId');
                }
                const requestId = validateRequestId(decodedId);
                const record = outgoingPairRequests.get(requestId);
                if (!record) {
                    return { status: 404, body: { error: 'Pair request not found' } };
                }
                stopOutgoingRecord(record);
                record.status = 'cancelled';
                record.finishedAt = Date.now();
                record.pending = null;
                outgoingPairRequests.delete(requestId);
                return {
                    status: 200,
                    body: {
                        ok: true,
                        cancelled: true,
                        requestId,
                    },
                };
            }

            const pairRespondMatch = /^\/pair-requests\/([^/]+)\/respond$/.exec(subPath);
            if (pairRespondMatch) {
                if (method !== 'POST') {
                    return { status: 405, body: { error: 'Method not allowed' } };
                }
                if (!isPlainObject(rawBody)) {
                    throw new ApiError(400, 'Request body must be a JSON object');
                }
                let decodedId;
                try {
                    decodedId = decodeURIComponent(pairRespondMatch[1]);
                } catch {
                    throw new ApiError(400, 'Invalid requestId');
                }
                const requestId = validateRequestId(decodedId);
                if (rawBody.decision !== 'accept' && rawBody.decision !== 'decline') {
                    throw new ApiError(400, 'decision must be accept or decline');
                }
                if (!peerServer || typeof peerServer.respondToPairRequest !== 'function') {
                    throw new ApiError(503, 'Sync peer server is not available');
                }
                const result = await peerServer.respondToPairRequest(requestId, rawBody.decision);
                if (result.status === 'accepted') {
                    // Best-effort background encrypted ping to fetch peer's library summary once client finishes polling.
                    const acceptedPeerId = result.peer?.deviceId;
                    if (acceptedPeerId) {
                        const t = setTimeout(() => {
                            pingPeer({ store, peerId: acceptedPeerId }).catch(() => {});
                        }, 1_800);
                        if (typeof t.unref === 'function') {
                            t.unref();
                        }
                    }
                    return {
                        status: 200,
                        body: {
                            ok: true,
                            status: 'accepted',
                            peer: sanitizePeer(result.peer, store.getLastSync(result.peer.deviceId)),
                        },
                    };
                }
                return {
                    status: 200,
                    body: {
                        ok: true,
                        status: 'declined',
                    },
                };
            }

            if (subPath === '/peers/mode') {
                if (method !== 'POST') {
                    return { status: 405, body: { error: 'Method not allowed' } };
                }
                if (!isPlainObject(rawBody)) {
                    throw new ApiError(400, 'Request body must be a JSON object');
                }
                const peerId = validatePeerId(rawBody.peerId);
                if (typeof rawBody.mode !== 'string' || !ALLOWED_PEER_MODES.has(rawBody.mode)) {
                    throw new ApiError(400, 'Invalid mode: must be two-way, send-only, or receive-only');
                }
                const updated = await store.updatePeerMode(peerId, rawBody.mode);
                if (!updated) {
                    return { status: 404, body: { error: 'Peer not found' } };
                }
                return {
                    status: 200,
                    body: {
                        ok: true,
                        peer: sanitizePeer(updated, store.getLastSync(peerId)),
                    },
                };
            }

            if (subPath === '/peers/remove') {
                if (method !== 'POST') {
                    return { status: 405, body: { error: 'Method not allowed' } };
                }
                if (!isPlainObject(rawBody)) {
                    throw new ApiError(400, 'Request body must be a JSON object');
                }
                const peerId = validatePeerId(rawBody.peerId);
                const removed = await store.removePeer(peerId);
                if (!removed) {
                    return { status: 404, body: { error: 'Peer not found' } };
                }
                if (autoSync?.peerBackoffs) {
                    autoSync.peerBackoffs.delete(peerId);
                }
                const existingJob = activeSyncJobs.get(peerId);
                if (existingJob && existingJob.status !== 'running') {
                    activeSyncJobs.delete(peerId);
                }
                return {
                    status: 200,
                    body: {
                        ok: true,
                        removed: true,
                        peerId,
                    },
                };
            }

            if (subPath === '/peers/check') {
                if (method !== 'POST') {
                    return { status: 405, body: { error: 'Method not allowed' } };
                }
                const body = rawBody === undefined || rawBody === null ? {} : rawBody;
                if (!isPlainObject(body)) {
                    throw new ApiError(400, 'Request body must be a JSON object');
                }
                let targetPeers;
                if (body.peerId !== undefined && body.peerId !== null && body.peerId !== '') {
                    const peerId = validatePeerId(body.peerId);
                    const found = store.getPeer(peerId);
                    if (!found) {
                        return { status: 404, body: { error: 'Peer not found' } };
                    }
                    targetPeers = [found];
                } else {
                    targetPeers = store.getPeers().filter((p) => p.initialSyncDone !== false);
                }
                const results = {};
                await Promise.all(targetPeers.map(async (peer) => {
                    const diff = await checkPeerDiffSummary({ store, peerId: peer.deviceId });
                    peerDiffCache.set(peer.deviceId, diff);
                    results[peer.deviceId] = diff;
                }));
                return {
                    status: 200,
                    body: {
                        ok: true,
                        peerDiffs: results,
                    },
                };
            }

            if (subPath === '/peers/ping') {
                if (method !== 'POST') {
                    return { status: 405, body: { error: 'Method not allowed' } };
                }
                if (!isPlainObject(rawBody)) {
                    throw new ApiError(400, 'Request body must be a JSON object');
                }
                const peerId = validatePeerId(rawBody.peerId);
                if (!store.getPeer(peerId)) {
                    return { status: 404, body: { error: 'Peer not found' } };
                }
                const pingRes = await pingPeer({ store, peerId });
                return {
                    status: 200,
                    body: {
                        ok: true,
                        peerId,
                        protocol: pingRes.protocol,
                        deviceId: pingRes.deviceId,
                        deviceName: pingRes.deviceName,
                        now: pingRes.now,
                    },
                };
            }

            const peerMatch = /^\/peers\/([^/]+)$/.exec(subPath);
            if (peerMatch) {
                if (method !== 'DELETE') {
                    return { status: 405, body: { error: 'Method not allowed' } };
                }
                let decodedId;
                try {
                    decodedId = decodeURIComponent(peerMatch[1]);
                } catch {
                    throw new ApiError(400, 'Invalid peerId');
                }
                const peerId = validatePeerId(decodedId);
                const removed = await store.removePeer(peerId);
                if (!removed) {
                    return { status: 404, body: { error: 'Peer not found' } };
                }
                if (autoSync?.peerBackoffs) {
                    autoSync.peerBackoffs.delete(peerId);
                }
                const existingJob = activeSyncJobs.get(peerId);
                if (existingJob && existingJob.status !== 'running') {
                    activeSyncJobs.delete(peerId);
                }
                return {
                    status: 200,
                    body: {
                        ok: true,
                        removed: true,
                        peerId,
                    },
                };
            }

            if (subPath === '/sync') {
                if (method !== 'POST') {
                    return { status: 405, body: { error: 'Method not allowed' } };
                }
                if (!isPlainObject(rawBody)) {
                    throw new ApiError(400, 'Request body must be a JSON object');
                }
                const peerId = validatePeerId(rawBody.peerId);
                if (rawBody.dryRun !== undefined && typeof rawBody.dryRun !== 'boolean') {
                    throw new ApiError(400, 'dryRun must be a boolean');
                }
                if (rawBody.async !== undefined && typeof rawBody.async !== 'boolean') {
                    throw new ApiError(400, 'async must be a boolean');
                }
                if (rawBody.enableAutoSync !== undefined && typeof rawBody.enableAutoSync !== 'boolean') {
                    throw new ApiError(400, 'enableAutoSync must be a boolean');
                }
                let strategy = null;
                if (rawBody.strategy !== undefined && rawBody.strategy !== null && rawBody.strategy !== '') {
                    if (typeof rawBody.strategy !== 'string' || !ALLOWED_SYNC_STRATEGIES.has(rawBody.strategy)) {
                        throw new ApiError(400, 'Invalid strategy: must be auto, merge, seed-push, or seed-pull');
                    }
                    strategy = rawBody.strategy;
                }
                if (!store.getPeer(peerId)) {
                    return { status: 404, body: { error: 'Peer not found' } };
                }

                const dryRun = Boolean(rawBody.dryRun);
                const runAsync = rawBody.async === true && !dryRun;
                const enableAutoSyncOnComplete = Boolean(rawBody.enableAutoSync);

                if (!dryRun && activeSyncJobs.get(peerId)?.status === 'running') {
                    return { status: 409, body: { error: 'Sync already in progress for this peer' } };
                }

                if (runAsync) {
                    const abortController = new AbortController();
                    const job = {
                        jobId: crypto.randomUUID(),
                        peerId,
                        strategy: strategy || 'auto',
                        status: 'running',
                        phase: 'scanning',
                        done: 0,
                        total: 0,
                        bytesTransferred: 0,
                        totalBytes: 0,
                        wireBytes: 0,
                        currentFile: null,
                        startedAt: new Date().toISOString(),
                        finishedAt: null,
                        finishedAtMs: null,
                        summary: null,
                        error: null,
                        abortController,
                    };
                    activeSyncJobs.set(peerId, job);

                    syncWithPeer({
                        store,
                        peerId,
                        dryRun: false,
                        strategy,
                        enableAutoSyncOnComplete,
                        signal: abortController.signal,
                        onProgress: (evt) => {
                            if (!evt || typeof evt !== 'object') {
                                return;
                            }
                            if (typeof evt.phase === 'string' && evt.phase) {
                                job.phase = evt.phase;
                            }
                            if (typeof evt.done === 'number' && Number.isFinite(evt.done)) {
                                job.done = evt.done;
                            }
                            if (typeof evt.total === 'number' && Number.isFinite(evt.total)) {
                                job.total = evt.total;
                            }
                            if (typeof evt.bytesTransferred === 'number' && Number.isFinite(evt.bytesTransferred)) {
                                job.bytesTransferred = evt.bytesTransferred;
                            }
                            if (typeof evt.totalBytes === 'number' && Number.isFinite(evt.totalBytes)) {
                                job.totalBytes = evt.totalBytes;
                            }
                            if (typeof evt.wireBytes === 'number' && Number.isFinite(evt.wireBytes)) {
                                job.wireBytes = evt.wireBytes;
                            }
                            if (evt.currentFile !== undefined) {
                                job.currentFile = typeof evt.currentFile === 'string' ? evt.currentFile : null;
                            } else if (typeof evt.path === 'string') {
                                job.currentFile = evt.path;
                            }
                        },
                    }).then((result) => {
                        job.status = 'done';
                        job.phase = 'done';
                        job.done = job.total;
                        job.currentFile = null;
                        job.finishedAt = new Date().toISOString();
                        job.finishedAtMs = Date.now();
                        job.summary = result?.summary ? { ...result.summary } : null;
                        job.error = null;
                        job.abortController = null;
                        peerDiffCache.delete(peerId);
                        cachedBackupBreakdownAt = 0;
                    }).catch((err) => {
                        const cancelled = err?.code === 'ABORT_ERR' || err?.name === 'AbortError' || abortController.signal.aborted;
                        job.status = cancelled ? 'cancelled' : 'error';
                        job.phase = cancelled ? 'cancelled' : 'error';
                        job.currentFile = null;
                        job.finishedAt = new Date().toISOString();
                        job.finishedAtMs = Date.now();
                        job.error = cancelled ? 'Sync cancelled' : sanitizeMessage(err?.message, 'Sync failed');
                        job.abortController = null;
                        peerDiffCache.delete(peerId);
                    });

                    return {
                        status: 202,
                        body: {
                            ok: true,
                            async: true,
                            job: serializeSyncJob(job),
                        },
                    };
                }

                const result = await syncWithPeer({
                    store,
                    peerId,
                    dryRun,
                    strategy,
                    enableAutoSyncOnComplete,
                });
                if (!dryRun) {
                    peerDiffCache.delete(peerId);
                    cachedBackupBreakdownAt = 0;
                }
                return {
                    status: 200,
                    body: {
                        ok: true,
                        ...result,
                    },
                };
            }

            if (subPath === '/settings') {
                if (method !== 'POST') {
                    return { status: 405, body: { error: 'Method not allowed' } };
                }
                if (!isPlainObject(rawBody)) {
                    throw new ApiError(400, 'Request body must be a JSON object');
                }
                const keys = Object.keys(rawBody);
                if (keys.length === 0) {
                    throw new ApiError(400, 'At least one setting field is required');
                }
                for (const key of keys) {
                    if (!ALLOWED_SETTINGS_KEYS.has(key)) {
                        throw new ApiError(400, `Unsupported setting: ${key}`);
                    }
                }

                const patch = {};
                if (Object.prototype.hasOwnProperty.call(rawBody, 'includeSecrets')) {
                    if (typeof rawBody.includeSecrets !== 'boolean') {
                        throw new ApiError(400, 'includeSecrets must be a boolean');
                    }
                    patch.includeSecrets = rawBody.includeSecrets;
                }
                if (Object.prototype.hasOwnProperty.call(rawBody, 'propagateDeletes')) {
                    if (typeof rawBody.propagateDeletes !== 'boolean') {
                        throw new ApiError(400, 'propagateDeletes must be a boolean');
                    }
                    patch.propagateDeletes = rawBody.propagateDeletes;
                }
                if (Object.prototype.hasOwnProperty.call(rawBody, 'filterDeviceSettings')) {
                    if (typeof rawBody.filterDeviceSettings !== 'boolean') {
                        throw new ApiError(400, 'filterDeviceSettings must be a boolean');
                    }
                    patch.filterDeviceSettings = rawBody.filterDeviceSettings;
                }
                if (Object.prototype.hasOwnProperty.call(rawBody, 'skipVectors')) {
                    if (typeof rawBody.skipVectors !== 'boolean') {
                        throw new ApiError(400, 'skipVectors must be a boolean');
                    }
                    patch.skipVectors = rawBody.skipVectors;
                }
                if (Object.prototype.hasOwnProperty.call(rawBody, 'autoBackup')) {
                    if (typeof rawBody.autoBackup !== 'boolean') {
                        throw new ApiError(400, 'autoBackup must be a boolean');
                    }
                    patch.autoBackup = rawBody.autoBackup;
                }
                if (Object.prototype.hasOwnProperty.call(rawBody, 'backupScopes')) {
                    if (!isPlainObject(rawBody.backupScopes)) {
                        throw new ApiError(400, 'backupScopes must be an object');
                    }
                    const scopesPatch = {};
                    for (const [scopeKey, scopeVal] of Object.entries(rawBody.backupScopes)) {
                        if (!ALLOWED_BACKUP_SCOPE_KEYS.has(scopeKey)) {
                            throw new ApiError(400, `Unsupported backup scope: ${scopeKey}`);
                        }
                        if (typeof scopeVal !== 'boolean') {
                            throw new ApiError(400, `backupScopes.${scopeKey} must be a boolean`);
                        }
                        scopesPatch[scopeKey] = scopeVal;
                    }
                    patch.backupScopes = scopesPatch;
                }
                if (Object.prototype.hasOwnProperty.call(rawBody, 'syncScopes')) {
                    if (!isPlainObject(rawBody.syncScopes)) {
                        throw new ApiError(400, 'syncScopes must be an object');
                    }
                    const syncScopesPatch = {};
                    for (const [scopeKey, scopeVal] of Object.entries(rawBody.syncScopes)) {
                        if (!ALLOWED_SYNC_SCOPE_KEYS.has(scopeKey)) {
                            throw new ApiError(400, `Unsupported sync scope: ${scopeKey}`);
                        }
                        if (typeof scopeVal !== 'boolean') {
                            throw new ApiError(400, `syncScopes.${scopeKey} must be a boolean`);
                        }
                        syncScopesPatch[scopeKey] = scopeVal;
                    }
                    patch.syncScopes = syncScopesPatch;
                    peerDiffCache.clear();
                }
                if (Object.prototype.hasOwnProperty.call(rawBody, 'autoSync')) {
                    if (typeof rawBody.autoSync !== 'boolean') {
                        throw new ApiError(400, 'autoSync must be a boolean');
                    }
                    patch.autoSync = rawBody.autoSync;
                }
                if (Object.prototype.hasOwnProperty.call(rawBody, 'autoSyncIntervalMs')) {
                    if (
                        typeof rawBody.autoSyncIntervalMs !== 'number' ||
                        !Number.isFinite(rawBody.autoSyncIntervalMs)
                    ) {
                        throw new ApiError(400, 'autoSyncIntervalMs must be a finite number');
                    }
                    patch.autoSyncIntervalMs = Math.min(
                        MAX_API_AUTO_SYNC_INTERVAL_MS,
                        Math.max(MIN_API_AUTO_SYNC_INTERVAL_MS, Math.round(rawBody.autoSyncIntervalMs)),
                    );
                }
                if (Object.prototype.hasOwnProperty.call(rawBody, 'randomizeName')) {
                    if (typeof rawBody.randomizeName !== 'boolean') {
                        throw new ApiError(400, 'randomizeName must be a boolean');
                    }
                    if (rawBody.randomizeName && typeof store.randomizeDeviceName === 'function') {
                        patch.deviceName = await store.randomizeDeviceName();
                    }
                }
                if (Object.prototype.hasOwnProperty.call(rawBody, 'deviceName')) {
                    if (typeof rawBody.deviceName !== 'string') {
                        throw new ApiError(400, 'deviceName must be a string');
                    }
                    const trimmed = rawBody.deviceName.trim();
                    if (!trimmed || trimmed.length > 64 || CONTROL_CHARS_RE.test(trimmed)) {
                        throw new ApiError(400, 'deviceName must be 1 to 64 printable characters');
                    }
                    patch.deviceName = trimmed;
                }

                const updated = Object.keys(patch).length > 0
                    ? await store.updateSettings(patch)
                    : store.getSettings();
                if (patch.deviceName && discovery && discovery.running && typeof discovery.announceNow === 'function') {
                    discovery.announceNow();
                }
                if (typeof onSettingsChanged === 'function') {
                    await onSettingsChanged(updated, ctx);
                }
                return {
                    status: 200,
                    body: {
                        ok: true,
                        settings: updated,
                    },
                };
            }

            if (subPath === '/backups/create') {
                if (method !== 'POST') {
                    return { status: 405, body: { error: 'Method not allowed' } };
                }
                const body = rawBody === undefined || rawBody === null ? {} : rawBody;
                if (!isPlainObject(body)) {
                    throw new ApiError(400, 'Request body must be a JSON object');
                }
                let label = 'Manual backup';
                if (body.label !== undefined && body.label !== null) {
                    if (typeof body.label !== 'string' || body.label.length > 64 || CONTROL_CHARS_RE.test(body.label)) {
                        throw new ApiError(400, 'Invalid backup label');
                    }
                    if (body.label.trim()) {
                        label = body.label.trim();
                    }
                }
                const includeVectors = Boolean(body.includeVectors);
                let scopes = null;
                if (body.scopes !== undefined && body.scopes !== null) {
                    if (!isPlainObject(body.scopes)) {
                        throw new ApiError(400, 'scopes must be an object');
                    }
                    scopes = {};
                    for (const [scopeKey, scopeVal] of Object.entries(body.scopes)) {
                        if (!ALLOWED_BACKUP_SCOPE_KEYS.has(scopeKey)) {
                            throw new ApiError(400, `Unsupported backup scope: ${scopeKey}`);
                        }
                        if (typeof scopeVal !== 'boolean') {
                            throw new ApiError(400, `scopes.${scopeKey} must be a boolean`);
                        }
                        scopes[scopeKey] = scopeVal;
                    }
                }
                const backup = await store.createManualBackupSnapshot({ label, includeVectors, scopes });
                return {
                    status: 200,
                    body: {
                        ok: true,
                        backup,
                    },
                };
            }

            if (subPath === '/backups/restore') {
                if (method !== 'POST') {
                    return { status: 405, body: { error: 'Method not allowed' } };
                }
                if (!isPlainObject(rawBody) || typeof rawBody.snapshotId !== 'string' || !rawBody.snapshotId.trim()) {
                    throw new ApiError(400, 'snapshotId is required');
                }
                const restored = await store.restoreBackup(rawBody.snapshotId.trim());
                peerDiffCache.clear();
                cachedBackupBreakdownAt = 0;
                return {
                    status: 200,
                    body: restored,
                };
            }

            const backupDeleteMatch = /^\/backups\/([^/]+)$/.exec(subPath);
            if (backupDeleteMatch) {
                if (method !== 'DELETE') {
                    return { status: 405, body: { error: 'Method not allowed' } };
                }
                let decodedId;
                try {
                    decodedId = decodeURIComponent(backupDeleteMatch[1]);
                } catch {
                    throw new ApiError(400, 'Invalid snapshotId');
                }
                const deleted = await store.deleteBackup(decodedId);
                if (!deleted) {
                    return { status: 404, body: { error: 'Backup snapshot not found' } };
                }
                return {
                    status: 200,
                    body: { ok: true, deleted: true, snapshotId: decodedId },
                };
            }

            if (subPath === '/sync/cancel') {
                if (method !== 'POST') {
                    return { status: 405, body: { error: 'Method not allowed' } };
                }
                if (!isPlainObject(rawBody)) {
                    throw new ApiError(400, 'Request body must be a JSON object');
                }
                const peerId = validatePeerId(rawBody.peerId);
                const job = activeSyncJobs.get(peerId);
                if (!job || job.status !== 'running' || !job.abortController) {
                    return {
                        status: 200,
                        body: { ok: true, cancelled: false, status: job?.status || 'idle' },
                    };
                }
                job.abortController.abort(new Error('Sync cancelled by user'));
                return {
                    status: 200,
                    body: {
                        ok: true,
                        cancelled: true,
                        jobId: job.jobId,
                        peerId,
                    },
                };
            }

            if (subPath === '/conflicts/preview') {
                if (method !== 'POST') {
                    return { status: 405, body: { error: 'Method not allowed' } };
                }
                if (!isPlainObject(rawBody)) {
                    throw new ApiError(400, 'Request body must be a JSON object');
                }
                const preview = await store.previewConflict({
                    conflictPath: rawBody.path,
                    savedPath: rawBody.savedPath ?? null,
                });
                return {
                    status: 200,
                    body: preview,
                };
            }

            if (subPath === '/conflicts/resolve') {
                if (method !== 'POST') {
                    return { status: 405, body: { error: 'Method not allowed' } };
                }
                if (!isPlainObject(rawBody)) {
                    throw new ApiError(400, 'Request body must be a JSON object');
                }
                const result = await store.resolveConflict({
                    conflictPath: rawBody.path,
                    savedPath: rawBody.savedPath ?? null,
                    resolution: rawBody.resolution,
                });
                return {
                    status: 200,
                    body: result,
                };
            }

            return { status: 404, body: { error: 'Not found' } };
        } catch (err) {
            return mapUnexpectedError(err);
        }
    };

    handler.handleNodeRequest = (req, res, opts = {}) => handleNodeRequest(req, res, handler, opts);
    handler.cleanup = cleanup;
    return handler;
}
