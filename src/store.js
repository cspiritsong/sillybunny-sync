import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
    DEFAULT_AUTO_SYNC_INTERVAL_MS,
    MAX_FILE_BYTES,
    MAX_CHUNKED_FILE_BYTES,
    STATE_DIR_NAME,
    SYNC_DIRS,
    SYNC_FILES,
    OPT_IN_FILES,
    HEAVY_OPTIONAL_DIRS,
    EXCLUDED_DIR_NAMES,
    EXCLUDED_FILE_PATTERNS,
    BATCH_FLUSH_COUNT,
    BATCH_FLUSH_INTERVAL_MS,
    MAX_BACKUP_SNAPSHOTS,
    MIN_BACKUP_KEEP,
    MAX_BACKUP_TOTAL_BYTES,
    WINDOWS_FS_RETRY_DELAYS_MS,
    DEFAULT_BACKUP_SCOPES,
    DEFAULT_SYNC_SCOPES,
    getBackupCategoryForPath,
    getSyncCategoryForPath,
} from './constants.js';
import {
    generateIdentity,
    normalizeHostList,
    sha256Hex,
    validateHost,
    validatePort,
} from './crypto.js';
import { detectDeviceInfo, generateRandomAlias } from './device-info.js';
import {
    projectSettingsForSync,
    mergeIncomingSettings,
} from './settings-filter.js';
import {
    normalizeVC,
    incrementVC,
    mergeVC,
    compareVC,
    isEmptyVC,
} from './version-vector.js';
import { extractChatTailPreview } from './chat-normalize.js';

const fsp = fs.promises;

const SYNC_DIRS_SET = new Set(SYNC_DIRS);
const SYNC_FILES_SET = new Set(SYNC_FILES);
const OPT_IN_FILES_SET = new Set(OPT_IN_FILES);
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;
const CONTROL_CHARS_GLOBAL_RE = /[\x00-\x1f\x7f]/g;
const WINDOWS_RESERVED_RE = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const MAX_CONFLICT_HISTORY = 500;
const MAX_PULLED_PATHS_HISTORY = 500;
const MIN_AUTO_SYNC_INTERVAL_MS = 100;
const MAX_AUTO_SYNC_INTERVAL_MS = 24 * 60 * 60 * 1000;
const SUMMARY_CACHE_TTL_MS = 15_000;
const SNAPSHOT_ID_RE = /^[0-9A-Za-z_-]{4,96}$/;
const TRANSIENT_FS_ERROR_CODES = new Set(['EPERM', 'EBUSY', 'EACCES']);

export async function retryTransientFsOp(fn, delaysMs = WINDOWS_FS_RETRY_DELAYS_MS) {
    const schedule = Array.isArray(delaysMs) && delaysMs.length > 0 ? delaysMs : [0];
    let lastErr = null;
    for (let attempt = 0; attempt < schedule.length; attempt += 1) {
        const delay = schedule[attempt];
        if (delay > 0) {
            await new Promise((resolve) => setTimeout(resolve, delay));
        }
        try {
            return await fn(attempt);
        } catch (err) {
            lastErr = err;
            if (!err || !TRANSIENT_FS_ERROR_CODES.has(err.code) || attempt === schedule.length - 1) {
                throw err;
            }
        }
    }
    throw lastErr;
}

export const PEER_MODES = ['two-way', 'send-only', 'receive-only'];
const PEER_MODES_SET = new Set(PEER_MODES);

function hasOwn(obj, key) {
    return Boolean(obj) && Object.prototype.hasOwnProperty.call(obj, key);
}

function isPlainObject(value) {
    return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function normalizeBackupScopes(raw) {
    const src = isPlainObject(raw) ? raw : {};
    return {
        chats: hasOwn(src, 'chats') ? Boolean(src.chats) : DEFAULT_BACKUP_SCOPES.chats,
        settings: hasOwn(src, 'settings') ? Boolean(src.settings) : DEFAULT_BACKUP_SCOPES.settings,
        characters: hasOwn(src, 'characters') ? Boolean(src.characters) : DEFAULT_BACKUP_SCOPES.characters,
        media: hasOwn(src, 'media') ? Boolean(src.media) : DEFAULT_BACKUP_SCOPES.media,
    };
}

export function normalizeSyncScopes(raw) {
    const src = isPlainObject(raw) ? raw : {};
    return {
        chats: hasOwn(src, 'chats') ? Boolean(src.chats) : DEFAULT_SYNC_SCOPES.chats,
        settings: hasOwn(src, 'settings') ? Boolean(src.settings) : DEFAULT_SYNC_SCOPES.settings,
        characters: hasOwn(src, 'characters') ? Boolean(src.characters) : DEFAULT_SYNC_SCOPES.characters,
        media: hasOwn(src, 'media') ? Boolean(src.media) : DEFAULT_SYNC_SCOPES.media,
    };
}

export function intersectSyncScopes(scopesA, scopesB) {
    const a = normalizeSyncScopes(scopesA);
    const b = normalizeSyncScopes(scopesB);
    return {
        chats: a.chats && b.chats,
        settings: a.settings && b.settings,
        characters: a.characters && b.characters,
        media: a.media && b.media,
    };
}

function shouldBackupPath(relPath, scopes) {
    if (!scopes || !isPlainObject(scopes)) {
        return true;
    }
    const cat = getBackupCategoryForPath(relPath);
    return scopes[cat] !== false;
}

function shouldSyncPath(relPath, scopes) {
    if (!scopes || !isPlainObject(scopes)) {
        return true;
    }
    const cat = getSyncCategoryForPath(relPath);
    return scopes[cat] !== false;
}

function cleanLabel(raw, maxLen = 48) {
    if (typeof raw !== 'string') {
        return '';
    }
    return raw.replace(CONTROL_CHARS_GLOBAL_RE, ' ').trim().slice(0, maxLen);
}

function sanitizeSummaryObject(raw) {
    if (!isPlainObject(raw)) {
        return null;
    }
    const fileCount = typeof raw.fileCount === 'number' && Number.isFinite(raw.fileCount) && raw.fileCount >= 0
        ? Math.floor(raw.fileCount)
        : 0;
    const totalBytes = typeof raw.totalBytes === 'number' && Number.isFinite(raw.totalBytes) && raw.totalBytes >= 0
        ? Math.floor(raw.totalBytes)
        : 0;
    const chatCount = typeof raw.chatCount === 'number' && Number.isFinite(raw.chatCount) && raw.chatCount >= 0
        ? Math.floor(raw.chatCount)
        : 0;
    const characterCount = typeof raw.characterCount === 'number' && Number.isFinite(raw.characterCount) && raw.characterCount >= 0
        ? Math.floor(raw.characterCount)
        : 0;
    return {
        fileCount,
        totalBytes,
        chatCount,
        characterCount,
        isFresh: chatCount === 0 && totalBytes < 30 * 1024 * 1024,
    };
}

function normalizePeerRecord(rawPeer, lastSyncMap = null, fallbackPeerId = null) {
    const peerId = (typeof rawPeer?.deviceId === 'string' && rawPeer.deviceId)
        ? rawPeer.deviceId
        : fallbackPeerId;
    const mode = (typeof rawPeer?.mode === 'string' && PEER_MODES_SET.has(rawPeer.mode))
        ? rawPeer.mode
        : 'two-way';
    let initialSyncDone;
    if (typeof rawPeer?.initialSyncDone === 'boolean') {
        initialSyncDone = rawPeer.initialSyncDone;
    } else {
        const hasLastSyncAt = typeof rawPeer?.lastSyncAt === 'string' && rawPeer.lastSyncAt.length > 0;
        const hasPeerLastSync = Boolean(rawPeer?.lastSync);
        const hasStateLastSync = Boolean(
            lastSyncMap &&
            typeof peerId === 'string' &&
            peerId.length > 0 &&
            hasOwn(lastSyncMap, peerId) &&
            lastSyncMap[peerId],
        );
        initialSyncDone = hasLastSyncAt || hasPeerLastSync || hasStateLastSync;
    }
    const hosts = normalizeHostList(rawPeer?.host, rawPeer?.hosts);
    const primaryHost = hosts[0] || (typeof rawPeer?.host === 'string' ? rawPeer.host : '');
    const remoteSummary = sanitizeSummaryObject(rawPeer?.remoteSummary);
    return {
        ...rawPeer,
        host: primaryHost,
        hosts,
        mode,
        initialSyncDone,
        platform: cleanLabel(rawPeer?.platform || '', 24),
        osLabel: cleanLabel(rawPeer?.osLabel || '', 32),
        formFactor: cleanLabel(rawPeer?.formFactor || '', 24),
        model: cleanLabel(rawPeer?.model || '', 48),
        remoteSummary,
    };
}

function parseAutoSyncIntervalMs(raw) {
    if (
        typeof raw === 'number' &&
        Number.isInteger(raw) &&
        raw >= MIN_AUTO_SYNC_INTERVAL_MS &&
        raw <= MAX_AUTO_SYNC_INTERVAL_MS
    ) {
        return raw;
    }
    return DEFAULT_AUTO_SYNC_INTERVAL_MS;
}

function cloneEntry(entry) {
    if (!isPlainObject(entry)) {
        return null;
    }
    const deleted = Boolean(entry.deleted);
    return {
        sha256: deleted ? null : (typeof entry.sha256 === 'string' ? entry.sha256 : null),
        deleted,
        vc: normalizeVC(entry.vc),
        size: typeof entry.size === 'number' && Number.isFinite(entry.size) ? entry.size : 0,
        mtimeMs: typeof entry.mtimeMs === 'number' && Number.isFinite(entry.mtimeMs) ? entry.mtimeMs : 0,
        updatedAt: typeof entry.updatedAt === 'number' && Number.isFinite(entry.updatedAt) ? entry.updatedAt : 0,
        updatedBy: typeof entry.updatedBy === 'string' ? entry.updatedBy : '',
    };
}

function sanitizeStoredEntries(rawEntries) {
    const out = {};
    if (!isPlainObject(rawEntries)) {
        return out;
    }
    for (const [relPath, raw] of Object.entries(rawEntries)) {
        if (!isAllowedRelPath(relPath, { includeSecrets: true })) {
            continue;
        }
        if (!isPlainObject(raw)) {
            continue;
        }
        const deleted = Boolean(raw.deleted);
        const sha256 = (!deleted && typeof raw.sha256 === 'string' && SHA256_HEX_RE.test(raw.sha256))
            ? raw.sha256.toLowerCase()
            : null;
        if (!deleted && !sha256) {
            continue;
        }
        out[relPath] = {
            sha256,
            deleted,
            vc: normalizeVC(raw.vc),
            size: typeof raw.size === 'number' && Number.isFinite(raw.size) && raw.size >= 0 ? raw.size : 0,
            mtimeMs: typeof raw.mtimeMs === 'number' && Number.isFinite(raw.mtimeMs) && raw.mtimeMs >= 0 ? raw.mtimeMs : 0,
            updatedAt: typeof raw.updatedAt === 'number' && Number.isFinite(raw.updatedAt) ? raw.updatedAt : 0,
            updatedBy: typeof raw.updatedBy === 'string' ? raw.updatedBy : '',
        };
    }
    return out;
}

function migrateV1BaseHashesToEntries(v1BaseHashes, myDeviceId) {
    const out = {};
    if (!isPlainObject(v1BaseHashes)) {
        return out;
    }
    const perPath = new Map();
    for (const [peerId, hashes] of Object.entries(v1BaseHashes)) {
        if (!isPlainObject(hashes)) {
            continue;
        }
        for (const [relPath, rawHash] of Object.entries(hashes)) {
            if (!isAllowedRelPath(relPath, { includeSecrets: true })) {
                continue;
            }
            if (typeof rawHash !== 'string' || !SHA256_HEX_RE.test(rawHash)) {
                continue;
            }
            const hash = rawHash.toLowerCase();
            let byHash = perPath.get(relPath);
            if (!byHash) {
                byHash = new Map();
                perPath.set(relPath, byHash);
            }
            let peers = byHash.get(hash);
            if (!peers) {
                peers = [];
                byHash.set(hash, peers);
            }
            peers.push(peerId);
        }
    }

    const now = Date.now();
    for (const [relPath, byHash] of perPath.entries()) {
        let bestHash = null;
        let bestPeers = [];
        for (const [hash, peers] of byHash.entries()) {
            if (
                bestHash === null ||
                peers.length > bestPeers.length ||
                (peers.length === bestPeers.length && hash < bestHash)
            ) {
                bestHash = hash;
                bestPeers = peers;
            }
        }
        if (!bestHash) {
            continue;
        }
        const rawVc = { [myDeviceId]: 1 };
        for (const peerId of bestPeers) {
            rawVc[peerId] = 1;
        }
        out[relPath] = {
            sha256: bestHash,
            deleted: false,
            vc: normalizeVC(rawVc),
            size: 0,
            mtimeMs: 0,
            updatedAt: now,
            updatedBy: myDeviceId,
        };
    }
    return out;
}

function sanitizeLastSync(rawLastSync) {
    const out = {};
    if (!isPlainObject(rawLastSync)) {
        return out;
    }
    for (const [peerId, record] of Object.entries(rawLastSync)) {
        if (!isPlainObject(record)) {
            continue;
        }
        out[peerId] = {
            at: typeof record.at === 'string' ? record.at : null,
            summary: isPlainObject(record.summary) ? { ...record.summary } : {},
            pulledPaths: Array.isArray(record.pulledPaths)
                ? record.pulledPaths.filter((p) => typeof p === 'string').slice(0, MAX_PULLED_PATHS_HISTORY)
                : [],
        };
    }
    return out;
}

function isWindowsReservedSegment(segment) {
    const withoutTrailing = segment.replace(/[. ]+$/, '');
    const beforeDot = withoutTrailing.split('.')[0].replace(/ +$/, '');
    return WINDOWS_RESERVED_RE.test(beforeDot);
}

function isValidSegment(segment) {
    if (!segment || segment === '.' || segment === '..') {
        return false;
    }
    if (segment.includes('\\') || segment.includes('/') || CONTROL_CHARS_RE.test(segment)) {
        return false;
    }
    if (isWindowsReservedSegment(segment)) {
        return false;
    }
    if (EXCLUDED_DIR_NAMES.has(segment)) {
        return false;
    }
    return true;
}

function matchesExcludedFilePattern(basename) {
    for (const pattern of EXCLUDED_FILE_PATTERNS) {
        if (pattern.test(basename)) {
            return true;
        }
    }
    return false;
}

function formatCompactTimestamp(date = new Date()) {
    return date.toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
}

function realpathSyncNative(targetPath) {
    if (typeof fs.realpathSync.native === 'function') {
        return fs.realpathSync.native(targetPath);
    }
    return fs.realpathSync(targetPath);
}

function normalizeForContainment(targetPath) {
    const resolved = path.resolve(targetPath);
    return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function isPathInsideOrEqual(candidatePath, rootPath) {
    const cand = normalizeForContainment(candidatePath);
    const root = normalizeForContainment(rootPath);
    if (cand === root) {
        return true;
    }
    const prefix = root.endsWith(path.sep) ? root : `${root}${path.sep}`;
    return cand.startsWith(prefix);
}

function isPathStrictlyInside(candidatePath, rootPath) {
    const cand = normalizeForContainment(candidatePath);
    const root = normalizeForContainment(rootPath);
    if (cand === root) {
        return false;
    }
    const prefix = root.endsWith(path.sep) ? root : `${root}${path.sep}`;
    return cand.startsWith(prefix);
}

function resolveSegmentsSafely(dataRoot, segments) {
    const dataRootReal = realpathSyncNative(dataRoot);

    let current = dataRootReal;
    for (let i = 0; i < segments.length; i += 1) {
        const next = path.join(current, segments[i]);
        let stat;
        try {
            stat = fs.lstatSync(next);
        } catch (err) {
            if (err && err.code === 'ENOENT') {
                current = path.join(current, ...segments.slice(i));
                break;
            }
            throw err;
        }
        if (stat.isSymbolicLink()) {
            throw new Error('Symlink path is not allowed');
        }
        if (i < segments.length - 1 && !stat.isDirectory()) {
            throw new Error('Parent path component is not a directory');
        }
        const realNext = realpathSyncNative(next);
        if (!isPathInsideOrEqual(realNext, dataRootReal)) {
            throw new Error('Resolved path escapes dataRoot');
        }
        current = realNext;
    }

    const resolved = path.resolve(current);
    const parentDir = path.dirname(resolved);
    if (!isPathInsideOrEqual(parentDir, dataRootReal)) {
        throw new Error('Target parent escapes dataRoot');
    }
    if (!isPathStrictlyInside(resolved, dataRootReal)) {
        throw new Error('Target path escapes dataRoot');
    }
    return resolved;
}

export function isAllowedRelPath(relPath, { includeSecrets = false, skipVectors = false, syncScopes = null } = {}) {
    if (typeof relPath !== 'string' || relPath.length === 0) {
        return false;
    }
    if (relPath.startsWith('/') || relPath.endsWith('/') || relPath.includes('\\')) {
        return false;
    }
    if (CONTROL_CHARS_RE.test(relPath)) {
        return false;
    }

    const segments = relPath.split('/');
    for (const segment of segments) {
        if (!isValidSegment(segment)) {
            return false;
        }
    }

    const top = segments[0];
    if (segments.length === 1) {
        const allowedTopFile = SYNC_FILES_SET.has(top) || (includeSecrets && OPT_IN_FILES_SET.has(top));
        if (!allowedTopFile) {
            return false;
        }
    } else {
        if (!SYNC_DIRS_SET.has(top)) {
            return false;
        }
        if (skipVectors && HEAVY_OPTIONAL_DIRS.has(top)) {
            return false;
        }
    }

    const basename = segments[segments.length - 1];
    if (matchesExcludedFilePattern(basename)) {
        return false;
    }
    if (syncScopes && !shouldSyncPath(relPath, syncScopes)) {
        return false;
    }
    return true;
}

export function resolveSafePath(dataRoot, relPath, opts = {}) {
    if (typeof dataRoot !== 'string' || dataRoot.length === 0) {
        throw new Error('Invalid dataRoot');
    }
    if (!isAllowedRelPath(relPath, opts)) {
        throw new Error('Path is not allowed');
    }
    return resolveSegmentsSafely(dataRoot, relPath.split('/'));
}

export function hashFileSha256(filePath) {
    return new Promise((resolve, reject) => {
        const hash = crypto.createHash('sha256');
        const stream = fs.createReadStream(filePath);
        stream.on('error', reject);
        stream.on('data', (chunk) => {
            hash.update(chunk);
        });
        stream.on('end', () => {
            resolve(hash.digest('hex'));
        });
    });
}

async function readRegularFileNoFollow(absPath) {
    const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
    let fh = null;
    try {
        fh = await fsp.open(absPath, openFlags);
        const st = await fh.stat();
        if (!st.isFile()) {
            throw new Error('Target is not a regular file');
        }
        if (st.size > MAX_FILE_BYTES) {
            throw new Error('File exceeds maximum allowed size');
        }
        const buf = await fh.readFile();
        if (buf.length > MAX_FILE_BYTES) {
            throw new Error('File exceeds maximum allowed size');
        }
        return {
            buf,
            size: st.size,
            mtimeMs: st.mtimeMs,
        };
    } finally {
        if (fh) {
            await fh.close().catch(() => {});
        }
    }
}

async function writeBufferAtomicToPath(
    targetAbsPath,
    buffer,
    {
        expectedSha256,
        mode = 0o644,
        mtimeMs,
        syncToDisk = true,
        verifyOnDisk = false,
    } = {},
) {
    if (expectedSha256) {
        const memHash = sha256Hex(buffer);
        if (memHash !== expectedSha256.toLowerCase()) {
            throw new Error('Buffer SHA-256 verification failed');
        }
    }

    const dir = path.dirname(targetAbsPath);
    const tmpPath = path.join(dir, `.sb-sync-${crypto.randomUUID()}.tmp`);
    let fh = null;
    let renamed = false;

    try {
        fh = await fsp.open(tmpPath, 'wx', mode);
        await fh.writeFile(buffer);
        if (syncToDisk) {
            await fh.sync();
        }
        await fh.close();
        fh = null;

        if (mode !== undefined) {
            try {
                await fsp.chmod(tmpPath, mode);
            } catch {
                // Best-effort mode enforcement on platforms without POSIX chmod
            }
        }

        if (verifyOnDisk && expectedSha256) {
            const diskHash = await hashFileSha256(tmpPath);
            if (diskHash !== expectedSha256.toLowerCase()) {
                throw new Error('Written file SHA-256 verification failed');
            }
        }

        await retryTransientFsOp(() => fsp.rename(tmpPath, targetAbsPath));
        renamed = true;

        if (typeof mtimeMs === 'number' && Number.isFinite(mtimeMs) && mtimeMs > 0) {
            const stamp = new Date(mtimeMs);
            try {
                await fsp.utimes(targetAbsPath, stamp, stamp);
            } catch {
                // Best-effort mtime preservation
            }
        }
    } finally {
        if (fh) {
            await fh.close().catch(() => {});
        }
        if (!renamed) {
            await retryTransientFsOp(() => fsp.unlink(tmpPath)).catch(() => {});
        }
    }
}

async function readJsonIfExists(filePath) {
    try {
        const raw = await fsp.readFile(filePath, 'utf8');
        return JSON.parse(raw);
    } catch (err) {
        if (err && err.code === 'ENOENT') {
            return null;
        }
        throw err;
    }
}

function summarizeEntriesMap(entriesMap) {
    let fileCount = 0;
    let totalBytes = 0;
    let chatCount = 0;
    let characterCount = 0;

    for (const [relPath, entry] of Object.entries(entriesMap || {})) {
        if (!entry || entry.deleted) {
            continue;
        }
        fileCount += 1;
        if (typeof entry.size === 'number' && Number.isFinite(entry.size) && entry.size > 0) {
            totalBytes += entry.size;
        }
        if (
            relPath.startsWith('chats/') ||
            relPath.startsWith('group chats/') ||
            relPath.startsWith('conversations/')
        ) {
            chatCount += 1;
        } else if (relPath.startsWith('characters/')) {
            characterCount += 1;
        }
    }

    return {
        fileCount,
        totalBytes,
        chatCount,
        characterCount,
        isFresh: chatCount === 0 && totalBytes < 30 * 1024 * 1024,
    };
}

export class SyncStore {
    constructor({ dataRoot, deviceName } = {}) {
        if (typeof dataRoot !== 'string' || !dataRoot.trim()) {
            throw new Error('dataRoot is required');
        }
        this.dataRoot = path.resolve(dataRoot);
        this.stateDir = path.join(this.dataRoot, STATE_DIR_NAME);
        this.trashDir = path.join(this.stateDir, 'trash');
        this.backupsDir = path.join(this.stateDir, 'backups');
        this.identityPath = path.join(this.stateDir, 'identity.json');
        this.peersPath = path.join(this.stateDir, 'peers.json');
        this.statePath = path.join(this.stateDir, 'state.json');
        this.hashCachePath = path.join(this.stateDir, 'hash-cache.json');

        this._explicitDeviceName = (typeof deviceName === 'string' && deviceName.trim())
            ? deviceName.trim().slice(0, 64)
            : '';
        this._detectedInfo = detectDeviceInfo();
        this._defaultDeviceName = this._explicitDeviceName || this._detectedInfo.deviceName;

        this._identity = null;
        this._peers = {};
        this._state = null;
        this._hashCache = {};
        this._initialized = false;
        this._lockChain = Promise.resolve();

        this._batchDepth = 0;
        this._dirtyState = false;
        this._dirtyHashCache = false;
        this._pendingDirtyOps = 0;
        this._lastFlushAt = 0;
        this._deferredFlushTimer = null;

        this._cachedSummary = null;
        this._cachedSummaryAt = 0;
    }

    withLock(fn) {
        const run = this._lockChain.then(() => fn(), () => fn());
        this._lockChain = run.then(() => undefined, () => undefined);
        return run;
    }

    _assertInitialized() {
        if (!this._initialized) {
            throw new Error('SyncStore has not been initialized');
        }
    }

    async _writeJsonAtomic(filePath, data, { mode = 0o644 } = {}) {
        const buf = Buffer.from(`${JSON.stringify(data, null, 2)}\n`, 'utf8');
        await writeBufferAtomicToPath(filePath, buf, {
            expectedSha256: sha256Hex(buf),
            mode,
            syncToDisk: true,
        });
    }

    async _saveIdentityUnlocked() {
        await this._writeJsonAtomic(this.identityPath, this._identity, { mode: 0o600 });
    }

    async _savePeersUnlocked() {
        await this._writeJsonAtomic(
            this.peersPath,
            { version: 1, peers: this._peers },
            { mode: 0o600 },
        );
    }

    async _saveStateUnlocked() {
        await this._writeJsonAtomic(this.statePath, this._state, { mode: 0o644 });
        this._dirtyState = false;
        this._lastFlushAt = Date.now();
    }

    async _saveHashCacheUnlocked() {
        await this._writeJsonAtomic(
            this.hashCachePath,
            { version: 1, entries: this._hashCache },
            { mode: 0o644 },
        );
        this._dirtyHashCache = false;
        this._lastFlushAt = Date.now();
    }

    _scheduleDeferredFlush() {
        if (this._deferredFlushTimer) {
            return;
        }
        this._deferredFlushTimer = setTimeout(() => {
            this._deferredFlushTimer = null;
            this.flushPendingState({ force: true }).catch(() => {});
        }, BATCH_FLUSH_INTERVAL_MS);
        if (typeof this._deferredFlushTimer.unref === 'function') {
            this._deferredFlushTimer.unref();
        }
    }

    async _maybeFlushUnlocked({ defer = false, force = false } = {}) {
        if (!this._dirtyState && !this._dirtyHashCache) {
            this._pendingDirtyOps = 0;
            return;
        }
        const now = Date.now();
        const shouldFlushNow = force ||
            (!defer && this._batchDepth === 0) ||
            this._pendingDirtyOps >= BATCH_FLUSH_COUNT ||
            (this._lastFlushAt > 0 && (now - this._lastFlushAt) >= BATCH_FLUSH_INTERVAL_MS);

        if (!shouldFlushNow) {
            this._scheduleDeferredFlush();
            return;
        }

        if (this._deferredFlushTimer) {
            clearTimeout(this._deferredFlushTimer);
            this._deferredFlushTimer = null;
        }
        this._pendingDirtyOps = 0;
        if (this._dirtyHashCache) {
            await this._saveHashCacheUnlocked();
        }
        if (this._dirtyState) {
            await this._saveStateUnlocked();
        }
    }

    beginBatch() {
        this._assertInitialized();
        this._batchDepth += 1;
    }

    async flushPendingState({ force = true } = {}) {
        this._assertInitialized();
        return this.withLock(async () => {
            await this._maybeFlushUnlocked({ defer: false, force });
        });
    }

    async endBatch() {
        this._assertInitialized();
        if (this._batchDepth > 0) {
            this._batchDepth -= 1;
        }
        if (this._batchDepth === 0) {
            await this.flushPendingState({ force: true });
        }
    }

    async init() {
        return this.withLock(async () => {
            await fsp.mkdir(this.dataRoot, { recursive: true });
            await fsp.mkdir(this.stateDir, { recursive: true, mode: 0o700 });
            try {
                await fsp.chmod(this.stateDir, 0o700);
            } catch {
                // Best-effort on non-POSIX filesystems
            }

            const existingIdentity = await readJsonIfExists(this.identityPath);
            if (existingIdentity) {
                if (
                    typeof existingIdentity.deviceId !== 'string' ||
                    typeof existingIdentity.publicKey !== 'string' ||
                    typeof existingIdentity.privateKey !== 'string'
                ) {
                    throw new Error('Corrupt identity.json');
                }
                let idChanged = false;
                const mergedIdentity = {
                    ...existingIdentity,
                    platform: existingIdentity.platform || this._detectedInfo.platform,
                    osLabel: existingIdentity.osLabel || this._detectedInfo.osLabel,
                    formFactor: existingIdentity.formFactor || this._detectedInfo.formFactor,
                    model: existingIdentity.model !== undefined ? existingIdentity.model : this._detectedInfo.model,
                    detectedHostName: existingIdentity.detectedHostName !== undefined
                        ? existingIdentity.detectedHostName
                        : (this._detectedInfo.detectedHostName || ''),
                };
                if (
                    !existingIdentity.platform ||
                    !existingIdentity.osLabel ||
                    !existingIdentity.formFactor ||
                    existingIdentity.model === undefined ||
                    existingIdentity.detectedHostName === undefined
                ) {
                    idChanged = true;
                }
                this._identity = mergedIdentity;
                if (idChanged) {
                    await this._saveIdentityUnlocked();
                }
            } else {
                const baseIdentity = generateIdentity(this._defaultDeviceName);
                const finalDetected = this._explicitDeviceName
                    ? this._detectedInfo
                    : detectDeviceInfo({ deviceId: baseIdentity.deviceId });
                this._identity = {
                    ...baseIdentity,
                    deviceName: this._explicitDeviceName || finalDetected.deviceName,
                    detectedHostName: finalDetected.detectedHostName || '',
                    platform: finalDetected.platform,
                    osLabel: finalDetected.osLabel,
                    formFactor: finalDetected.formFactor,
                    model: finalDetected.model,
                };
                await this._saveIdentityUnlocked();
            }

            const existingState = await readJsonIfExists(this.statePath);
            if (existingState && isPlainObject(existingState)) {
                const rawSettings = isPlainObject(existingState.settings) ? existingState.settings : {};
                let entries = {};
                let migrated = false;
                if (isPlainObject(existingState.entries)) {
                    entries = sanitizeStoredEntries(existingState.entries);
                } else if (isPlainObject(existingState.baseHashes)) {
                    entries = migrateV1BaseHashesToEntries(existingState.baseHashes, this._identity.deviceId);
                    migrated = true;
                }
                if (existingState.version !== 2) {
                    migrated = true;
                }
                if (
                    !hasOwn(rawSettings, 'filterDeviceSettings') ||
                    !hasOwn(rawSettings, 'autoSync') ||
                    !hasOwn(rawSettings, 'skipVectors') ||
                    !hasOwn(rawSettings, 'autoBackup') ||
                    !isPlainObject(rawSettings.backupScopes) ||
                    !isPlainObject(rawSettings.syncScopes)
                ) {
                    migrated = true;
                }
                this._state = {
                    version: 2,
                    settings: {
                        includeSecrets: Boolean(rawSettings.includeSecrets),
                        propagateDeletes: Boolean(rawSettings.propagateDeletes),
                        filterDeviceSettings: rawSettings.filterDeviceSettings === undefined
                            ? true
                            : Boolean(rawSettings.filterDeviceSettings),
                        skipVectors: Boolean(rawSettings.skipVectors),
                        autoBackup: rawSettings.autoBackup === undefined
                            ? true
                            : Boolean(rawSettings.autoBackup),
                        backupScopes: normalizeBackupScopes(rawSettings.backupScopes),
                        syncScopes: normalizeSyncScopes(rawSettings.syncScopes),
                        autoSync: Boolean(rawSettings.autoSync),
                        autoSyncIntervalMs: parseAutoSyncIntervalMs(rawSettings.autoSyncIntervalMs),
                        deviceName: (typeof rawSettings.deviceName === 'string' && rawSettings.deviceName.trim())
                            ? rawSettings.deviceName.trim().slice(0, 64)
                            : this._identity.deviceName,
                    },
                    entries,
                    lastSync: sanitizeLastSync(existingState.lastSync),
                    conflicts: Array.isArray(existingState.conflicts) ? existingState.conflicts.slice(-MAX_CONFLICT_HISTORY) : [],
                };
                if (this._identity.deviceName !== this._state.settings.deviceName) {
                    this._identity.deviceName = this._state.settings.deviceName;
                    await this._saveIdentityUnlocked();
                }
                if (migrated) {
                    await this._saveStateUnlocked();
                }
            } else {
                this._state = {
                    version: 2,
                    settings: {
                        includeSecrets: false,
                        propagateDeletes: false,
                        filterDeviceSettings: true,
                        skipVectors: false,
                        autoBackup: true,
                        backupScopes: normalizeBackupScopes(null),
                        syncScopes: normalizeSyncScopes(null),
                        autoSync: false,
                        autoSyncIntervalMs: DEFAULT_AUTO_SYNC_INTERVAL_MS,
                        deviceName: this._identity.deviceName,
                    },
                    entries: {},
                    lastSync: {},
                    conflicts: [],
                };
                await this._saveStateUnlocked();
            }

            const existingPeers = await readJsonIfExists(this.peersPath);
            this._peers = {};
            let peersMigrated = false;
            if (existingPeers && isPlainObject(existingPeers.peers)) {
                for (const [peerId, rawPeer] of Object.entries(existingPeers.peers)) {
                    if (!isPlainObject(rawPeer)) {
                        continue;
                    }
                    const normalized = normalizePeerRecord(rawPeer, this._state.lastSync, peerId);
                    this._peers[peerId] = normalized;
                    if (
                        rawPeer.mode !== normalized.mode ||
                        rawPeer.initialSyncDone !== normalized.initialSyncDone ||
                        !Array.isArray(rawPeer.hosts)
                    ) {
                        peersMigrated = true;
                    }
                }
            } else {
                await this._savePeersUnlocked();
            }
            if (peersMigrated) {
                await this._savePeersUnlocked();
            }

            try {
                const existingCache = await readJsonIfExists(this.hashCachePath);
                if (existingCache && isPlainObject(existingCache.entries)) {
                    this._hashCache = { ...existingCache.entries };
                } else {
                    this._hashCache = {};
                    await this._saveHashCacheUnlocked();
                }
            } catch {
                this._hashCache = {};
                await this._saveHashCacheUnlocked();
            }

            this._initialized = true;
            return this;
        });
    }

    getIdentity() {
        this._assertInitialized();
        return {
            ...this._identity,
            deviceName: this._state.settings.deviceName || this._identity.deviceName,
        };
    }

    getLibrarySummarySync() {
        this._assertInitialized();
        const entryKeys = Object.keys(this._state.entries || {});
        if (entryKeys.length > 0) {
            return summarizeEntriesMap(this._state.entries);
        }
        return this._cachedSummary || {
            fileCount: 0,
            totalBytes: 0,
            chatCount: 0,
            characterCount: 0,
            isFresh: true,
        };
    }

    async refreshLibrarySummary({ force = false } = {}) {
        this._assertInitialized();
        const now = Date.now();
        if (!force && this._cachedSummary && (now - this._cachedSummaryAt) < SUMMARY_CACHE_TTL_MS) {
            return { ...this._cachedSummary };
        }
        const includeSecrets = Boolean(this._state.settings.includeSecrets);
        const skipVectors = Boolean(this._state.settings.skipVectors);
        let dataRootReal;
        try {
            dataRootReal = realpathSyncNative(this.dataRoot);
        } catch {
            return this.getLibrarySummarySync();
        }
        let fileCount = 0;
        let totalBytes = 0;
        let chatCount = 0;
        let characterCount = 0;

        const countFile = async (absPath, relPath) => {
            if (!isAllowedRelPath(relPath, { includeSecrets, skipVectors })) {
                return;
            }
            let lst;
            try {
                lst = await fsp.lstat(absPath);
            } catch {
                return;
            }
            if (lst.isSymbolicLink() || !lst.isFile() || lst.size > MAX_FILE_BYTES) {
                return;
            }
            fileCount += 1;
            totalBytes += lst.size;
            if (
                relPath.startsWith('chats/') ||
                relPath.startsWith('group chats/') ||
                relPath.startsWith('conversations/')
            ) {
                chatCount += 1;
            } else if (relPath.startsWith('characters/')) {
                characterCount += 1;
            }
        };

        const walkFast = async (absDir, relPrefix) => {
            let dirStat;
            try {
                dirStat = await fsp.lstat(absDir);
            } catch {
                return;
            }
            if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
                return;
            }
            let realDir;
            try {
                realDir = realpathSyncNative(absDir);
            } catch {
                return;
            }
            if (!isPathStrictlyInside(realDir, dataRootReal)) {
                return;
            }
            let entries;
            try {
                entries = await fsp.readdir(realDir, { withFileTypes: true });
            } catch {
                return;
            }
            for (const entry of entries) {
                if (EXCLUDED_DIR_NAMES.has(entry.name) || entry.isSymbolicLink()) {
                    continue;
                }
                const childRel = `${relPrefix}/${entry.name}`;
                const childAbs = path.join(realDir, entry.name);
                if (entry.isDirectory()) {
                    if (isValidSegment(entry.name)) {
                        await walkFast(childAbs, childRel);
                    }
                } else if (entry.isFile()) {
                    await countFile(childAbs, childRel);
                }
            }
        };

        const topFiles = includeSecrets ? [...SYNC_FILES, ...OPT_IN_FILES] : [...SYNC_FILES];
        for (const f of topFiles) {
            await countFile(path.join(dataRootReal, f), f);
        }
        for (const d of SYNC_DIRS) {
            if (skipVectors && HEAVY_OPTIONAL_DIRS.has(d)) {
                continue;
            }
            await walkFast(path.join(dataRootReal, d), d);
        }

        const summary = {
            fileCount,
            totalBytes,
            chatCount,
            characterCount,
            isFresh: chatCount === 0 && totalBytes < 30 * 1024 * 1024,
        };
        this._cachedSummary = summary;
        this._cachedSummaryAt = Date.now();
        return { ...summary };
    }

    async randomizeDeviceName() {
        this._assertInitialized();
        const current = this.getIdentity().deviceName || '';
        const nextName = generateRandomAlias(current);
        await this.updateSettings({ deviceName: nextName });
        return nextName;
    }

    async updatePeerSummary(peerId, summary) {
        this._assertInitialized();
        if (typeof peerId !== 'string' || !peerId) {
            return null;
        }
        const cleanSummary = sanitizeSummaryObject(summary);
        if (!cleanSummary) {
            return null;
        }
        return this.withLock(async () => {
            if (!hasOwn(this._peers, peerId)) {
                return null;
            }
            const existing = normalizePeerRecord(this._peers[peerId], this._state.lastSync, peerId);
            const saved = {
                ...existing,
                remoteSummary: cleanSummary,
                updatedAt: new Date().toISOString(),
            };
            this._peers[peerId] = saved;
            await this._savePeersUnlocked();
            return { ...saved };
        });
    }

    getPeers() {
        this._assertInitialized();
        return Object.entries(this._peers).map(([peerId, peer]) => normalizePeerRecord(
            peer,
            this._state.lastSync,
            peerId,
        ));
    }

    getPeer(peerId) {
        this._assertInitialized();
        if (typeof peerId !== 'string' || !hasOwn(this._peers, peerId)) {
            return null;
        }
        return normalizePeerRecord(this._peers[peerId], this._state.lastSync, peerId);
    }

    async upsertPeer(peerRecord) {
        this._assertInitialized();
        if (!isPlainObject(peerRecord) || typeof peerRecord.deviceId !== 'string' || !peerRecord.deviceId) {
            throw new Error('Peer record with valid deviceId is required');
        }
        if (hasOwn(peerRecord, 'mode')) {
            if (typeof peerRecord.mode !== 'string' || !PEER_MODES_SET.has(peerRecord.mode)) {
                throw new Error('Invalid peer mode');
            }
        }
        if (hasOwn(peerRecord, 'initialSyncDone') && typeof peerRecord.initialSyncDone !== 'boolean') {
            throw new TypeError('initialSyncDone must be a boolean');
        }
        return this.withLock(async () => {
            const existing = hasOwn(this._peers, peerRecord.deviceId)
                ? this._peers[peerRecord.deviceId]
                : {};
            const now = new Date().toISOString();
            const mergedHosts = normalizeHostList(
                peerRecord.host || existing.host,
                [
                    ...(Array.isArray(peerRecord.hosts) ? peerRecord.hosts : []),
                    ...(Array.isArray(existing.hosts) ? existing.hosts : []),
                ],
            );
            const merged = {
                ...existing,
                ...peerRecord,
                host: mergedHosts[0] || peerRecord.host || existing.host || '',
                hosts: mergedHosts,
                pairedAt: existing.pairedAt || peerRecord.pairedAt || now,
                updatedAt: now,
            };
            const saved = normalizePeerRecord(merged, this._state.lastSync, peerRecord.deviceId);
            this._peers[peerRecord.deviceId] = saved;
            await this._savePeersUnlocked();
            return { ...saved };
        });
    }

    async updatePeerMode(peerId, mode) {
        this._assertInitialized();
        if (typeof peerId !== 'string' || !peerId) {
            throw new Error('peerId is required');
        }
        if (typeof mode !== 'string' || !PEER_MODES_SET.has(mode)) {
            throw new Error('Invalid peer mode: must be two-way, send-only, or receive-only');
        }
        return this.withLock(async () => {
            if (!hasOwn(this._peers, peerId)) {
                return null;
            }
            const existing = normalizePeerRecord(this._peers[peerId], this._state.lastSync, peerId);
            if (existing.mode === mode) {
                this._peers[peerId] = existing;
                return { ...existing };
            }
            const saved = {
                ...existing,
                mode,
                updatedAt: new Date().toISOString(),
            };
            this._peers[peerId] = saved;
            await this._savePeersUnlocked();
            return { ...saved };
        });
    }

    async markPeerInitialSyncDone(peerId, done = true) {
        this._assertInitialized();
        if (typeof peerId !== 'string' || !peerId) {
            throw new Error('peerId is required');
        }
        if (typeof done !== 'boolean') {
            throw new TypeError('done must be a boolean');
        }
        return this.withLock(async () => {
            if (!hasOwn(this._peers, peerId)) {
                return null;
            }
            const existing = normalizePeerRecord(this._peers[peerId], this._state.lastSync, peerId);
            if (existing.initialSyncDone === done) {
                this._peers[peerId] = existing;
                return { ...existing };
            }
            const saved = {
                ...existing,
                initialSyncDone: done,
                updatedAt: new Date().toISOString(),
            };
            this._peers[peerId] = saved;
            await this._savePeersUnlocked();
            return { ...saved };
        });
    }

    async updatePeerAddress(peerId, { host, port, hosts } = {}) {
        this._assertInitialized();
        if (typeof peerId !== 'string' || !peerId) {
            throw new Error('peerId is required');
        }
        const validHost = validateHost(host);
        const validPort = validatePort(port);

        return this.withLock(async () => {
            if (!hasOwn(this._peers, peerId)) {
                return null;
            }
            const existing = normalizePeerRecord(this._peers[peerId], this._state.lastSync, peerId);
            const nextHosts = normalizeHostList(validHost, [
                ...(Array.isArray(hosts) ? hosts : []),
                ...(Array.isArray(existing.hosts) ? existing.hosts : []),
            ]);
            const hostsSame = existing.hosts.length === nextHosts.length &&
                existing.hosts.every((h, idx) => h === nextHosts[idx]);
            if (existing.host === validHost && existing.port === validPort && hostsSame) {
                return { ...existing };
            }
            const saved = {
                ...existing,
                host: validHost,
                hosts: nextHosts,
                port: validPort,
                updatedAt: new Date().toISOString(),
            };
            this._peers[peerId] = saved;
            await this._savePeersUnlocked();
            return { ...saved };
        });
    }

    async addPeerHost(peerId, host, port) {
        return this.updatePeerAddress(peerId, { host, port });
    }

    async removePeer(peerId) {
        this._assertInitialized();
        if (typeof peerId !== 'string' || !peerId) {
            return false;
        }
        return this.withLock(async () => {
            if (!hasOwn(this._peers, peerId)) {
                return false;
            }
            delete this._peers[peerId];
            delete this._state.lastSync[peerId];
            await this._savePeersUnlocked();
            await this._saveStateUnlocked();
            return true;
        });
    }

    getSettings() {
        this._assertInitialized();
        return {
            includeSecrets: Boolean(this._state.settings.includeSecrets),
            propagateDeletes: Boolean(this._state.settings.propagateDeletes),
            filterDeviceSettings: Boolean(this._state.settings.filterDeviceSettings),
            skipVectors: Boolean(this._state.settings.skipVectors),
            autoBackup: this._state.settings.autoBackup === undefined
                ? true
                : Boolean(this._state.settings.autoBackup),
            backupScopes: normalizeBackupScopes(this._state.settings.backupScopes),
            syncScopes: normalizeSyncScopes(this._state.settings.syncScopes),
            autoSync: Boolean(this._state.settings.autoSync),
            autoSyncIntervalMs: this._state.settings.autoSyncIntervalMs,
            deviceName: this._state.settings.deviceName || this._identity.deviceName,
        };
    }

    async updateSettings(patch) {
        this._assertInitialized();
        if (!isPlainObject(patch)) {
            throw new TypeError('Settings patch must be an object');
        }
        return this.withLock(async () => {
            let identityChanged = false;
            if (hasOwn(patch, 'includeSecrets')) {
                if (typeof patch.includeSecrets !== 'boolean') {
                    throw new TypeError('includeSecrets must be a boolean');
                }
                this._state.settings.includeSecrets = patch.includeSecrets;
            }
            if (hasOwn(patch, 'propagateDeletes')) {
                if (typeof patch.propagateDeletes !== 'boolean') {
                    throw new TypeError('propagateDeletes must be a boolean');
                }
                this._state.settings.propagateDeletes = patch.propagateDeletes;
            }
            if (hasOwn(patch, 'filterDeviceSettings')) {
                if (typeof patch.filterDeviceSettings !== 'boolean') {
                    throw new TypeError('filterDeviceSettings must be a boolean');
                }
                this._state.settings.filterDeviceSettings = patch.filterDeviceSettings;
            }
            if (hasOwn(patch, 'skipVectors')) {
                if (typeof patch.skipVectors !== 'boolean') {
                    throw new TypeError('skipVectors must be a boolean');
                }
                this._state.settings.skipVectors = patch.skipVectors;
                this._cachedSummaryAt = 0;
            }
            if (hasOwn(patch, 'autoBackup')) {
                if (typeof patch.autoBackup !== 'boolean') {
                    throw new TypeError('autoBackup must be a boolean');
                }
                this._state.settings.autoBackup = patch.autoBackup;
            }
            if (hasOwn(patch, 'backupScopes')) {
                if (!isPlainObject(patch.backupScopes)) {
                    throw new TypeError('backupScopes must be an object');
                }
                const currentScopes = normalizeBackupScopes(this._state.settings.backupScopes);
                const nextScopes = { ...currentScopes };
                for (const key of ['chats', 'settings', 'characters', 'media']) {
                    if (hasOwn(patch.backupScopes, key)) {
                        if (typeof patch.backupScopes[key] !== 'boolean') {
                            throw new TypeError(`backupScopes.${key} must be a boolean`);
                        }
                        nextScopes[key] = patch.backupScopes[key];
                    }
                }
                this._state.settings.backupScopes = nextScopes;
            }
            if (hasOwn(patch, 'syncScopes')) {
                if (!isPlainObject(patch.syncScopes)) {
                    throw new TypeError('syncScopes must be an object');
                }
                const currentSyncScopes = normalizeSyncScopes(this._state.settings.syncScopes);
                const nextSyncScopes = { ...currentSyncScopes };
                for (const key of ['chats', 'settings', 'characters', 'media']) {
                    if (hasOwn(patch.syncScopes, key)) {
                        if (typeof patch.syncScopes[key] !== 'boolean') {
                            throw new TypeError(`syncScopes.${key} must be a boolean`);
                        }
                        nextSyncScopes[key] = patch.syncScopes[key];
                    }
                }
                this._state.settings.syncScopes = nextSyncScopes;
                this._cachedSummaryAt = 0;
            }
            if (hasOwn(patch, 'autoSync')) {
                if (typeof patch.autoSync !== 'boolean') {
                    throw new TypeError('autoSync must be a boolean');
                }
                this._state.settings.autoSync = patch.autoSync;
            }
            if (hasOwn(patch, 'autoSyncIntervalMs')) {
                const rawInterval = patch.autoSyncIntervalMs;
                if (
                    typeof rawInterval !== 'number' ||
                    !Number.isInteger(rawInterval) ||
                    rawInterval < MIN_AUTO_SYNC_INTERVAL_MS ||
                    rawInterval > MAX_AUTO_SYNC_INTERVAL_MS
                ) {
                    throw new RangeError(
                        `autoSyncIntervalMs must be an integer between ${MIN_AUTO_SYNC_INTERVAL_MS} and ${MAX_AUTO_SYNC_INTERVAL_MS}`,
                    );
                }
                this._state.settings.autoSyncIntervalMs = rawInterval;
            }
            if (hasOwn(patch, 'deviceName')) {
                if (typeof patch.deviceName !== 'string') {
                    throw new TypeError('deviceName must be a string');
                }
                const cleaned = patch.deviceName.trim();
                if (!cleaned || CONTROL_CHARS_RE.test(cleaned)) {
                    throw new Error('deviceName must be a non-empty printable string');
                }
                const bounded = cleaned.slice(0, 64);
                this._state.settings.deviceName = bounded;
                this._identity.deviceName = bounded;
                identityChanged = true;
            }

            if (identityChanged) {
                await this._saveIdentityUnlocked();
            }
            await this._saveStateUnlocked();
            return this.getSettings();
        });
    }

    getEntry(relPath) {
        this._assertInitialized();
        if (typeof relPath !== 'string' || !hasOwn(this._state.entries, relPath)) {
            return null;
        }
        return cloneEntry(this._state.entries[relPath]);
    }

    getEntries() {
        this._assertInitialized();
        const out = {};
        for (const [relPath, entry] of Object.entries(this._state.entries)) {
            out[relPath] = cloneEntry(entry);
        }
        return out;
    }

    async applyEntryMetadata(relPath, metadata, { deferStateFlush = false } = {}) {
        this._assertInitialized();
        if (!isAllowedRelPath(relPath, { includeSecrets: true })) {
            throw new Error('Path is not allowed');
        }
        if (!isPlainObject(metadata)) {
            throw new TypeError('metadata must be an object');
        }
        return this.withLock(async () => {
            const prev = hasOwn(this._state.entries, relPath)
                ? this._state.entries[relPath]
                : null;
            const deleted = Boolean(metadata.deleted);
            let sha256 = null;
            if (!deleted) {
                const candidateSha = metadata.sha256 !== undefined ? metadata.sha256 : prev?.sha256;
                if (typeof candidateSha !== 'string' || !SHA256_HEX_RE.test(candidateSha)) {
                    throw new Error('Valid sha256 is required for alive entry');
                }
                sha256 = candidateSha.toLowerCase();
            }
            const nextVc = metadata.vc !== undefined
                ? normalizeVC(metadata.vc)
                : normalizeVC(prev?.vc);
            const nextEntry = {
                sha256,
                deleted,
                vc: nextVc,
                size: deleted
                    ? 0
                    : (typeof metadata.size === 'number' && Number.isFinite(metadata.size) && metadata.size >= 0
                        ? metadata.size
                        : (prev?.size ?? 0)),
                mtimeMs: deleted
                    ? 0
                    : (typeof metadata.mtimeMs === 'number' && Number.isFinite(metadata.mtimeMs) && metadata.mtimeMs >= 0
                        ? metadata.mtimeMs
                        : (prev?.mtimeMs ?? 0)),
                updatedAt: typeof metadata.updatedAt === 'number' && Number.isFinite(metadata.updatedAt)
                    ? metadata.updatedAt
                    : Date.now(),
                updatedBy: (typeof metadata.updatedBy === 'string' && metadata.updatedBy)
                    ? metadata.updatedBy
                    : (prev?.updatedBy || this._identity.deviceId),
            };
            this._state.entries[relPath] = nextEntry;
            this._dirtyState = true;
            this._pendingDirtyOps += 1;
            await this._maybeFlushUnlocked({ defer: deferStateFlush });
            return cloneEntry(nextEntry);
        });
    }

    async applyEntryMetadataBatch(updatesMap, { updatedBy } = {}) {
        this._assertInitialized();
        if (!isPlainObject(updatesMap)) {
            throw new TypeError('updatesMap must be an object');
        }
        return this.withLock(async () => {
            const actor = (typeof updatedBy === 'string' && updatedBy)
                ? updatedBy
                : this._identity.deviceId;
            const now = Date.now();
            let changedCount = 0;
            const applied = {};

            for (const [relPath, metadata] of Object.entries(updatesMap)) {
                if (!isAllowedRelPath(relPath, { includeSecrets: true }) || !isPlainObject(metadata)) {
                    continue;
                }
                const prev = hasOwn(this._state.entries, relPath)
                    ? this._state.entries[relPath]
                    : null;
                const deleted = Boolean(metadata.deleted);
                let sha256 = null;
                if (!deleted) {
                    const candidateSha = metadata.sha256 !== undefined ? metadata.sha256 : prev?.sha256;
                    if (typeof candidateSha !== 'string' || !SHA256_HEX_RE.test(candidateSha)) {
                        continue;
                    }
                    sha256 = candidateSha.toLowerCase();
                }
                const nextVc = metadata.vc !== undefined
                    ? normalizeVC(metadata.vc)
                    : normalizeVC(prev?.vc);
                const nextEntry = {
                    sha256,
                    deleted,
                    vc: nextVc,
                    size: deleted
                        ? 0
                        : (typeof metadata.size === 'number' && Number.isFinite(metadata.size) && metadata.size >= 0
                            ? metadata.size
                            : (prev?.size ?? 0)),
                    mtimeMs: deleted
                        ? 0
                        : (typeof metadata.mtimeMs === 'number' && Number.isFinite(metadata.mtimeMs) && metadata.mtimeMs >= 0
                            ? metadata.mtimeMs
                            : (prev?.mtimeMs ?? 0)),
                    updatedAt: typeof metadata.updatedAt === 'number' && Number.isFinite(metadata.updatedAt)
                        ? metadata.updatedAt
                        : now,
                    updatedBy: (typeof metadata.updatedBy === 'string' && metadata.updatedBy)
                        ? metadata.updatedBy
                        : actor,
                };

                const unchanged = Boolean(
                    prev &&
                    prev.deleted === nextEntry.deleted &&
                    prev.sha256 === nextEntry.sha256 &&
                    compareVC(prev.vc, nextEntry.vc) === 'equal',
                );
                if (!unchanged) {
                    this._state.entries[relPath] = nextEntry;
                    applied[relPath] = cloneEntry(nextEntry);
                    changedCount += 1;
                }
            }
            if (changedCount > 0) {
                await this._saveStateUnlocked();
            }
            return { updatedCount: changedCount, entries: applied };
        });
    }

    async recordSyncResult(peerId, summary, newConflicts = [], pulledPaths = []) {
        this._assertInitialized();
        if (typeof peerId !== 'string' || !peerId) {
            throw new Error('peerId is required');
        }
        return this.withLock(async () => {
            const now = new Date().toISOString();
            const safePulledPaths = Array.isArray(pulledPaths)
                ? pulledPaths.filter((p) => typeof p === 'string').slice(0, MAX_PULLED_PATHS_HISTORY)
                : [];
            this._state.lastSync[peerId] = {
                at: now,
                summary: isPlainObject(summary) ? { ...summary } : {},
                pulledPaths: safePulledPaths,
            };
            if (hasOwn(this._peers, peerId)) {
                this._peers[peerId].lastSyncAt = now;
                await this._savePeersUnlocked();
            }
            if (Array.isArray(newConflicts) && newConflicts.length > 0) {
                for (const conflict of newConflicts) {
                    if (isPlainObject(conflict)) {
                        this._state.conflicts.push({
                            peerId,
                            recordedAt: now,
                            ...conflict,
                        });
                    }
                }
                if (this._state.conflicts.length > MAX_CONFLICT_HISTORY) {
                    this._state.conflicts = this._state.conflicts.slice(-MAX_CONFLICT_HISTORY);
                }
            }
            if (this._dirtyHashCache) {
                await this._saveHashCacheUnlocked();
            }
            await this._saveStateUnlocked();
            this._cachedSummary = summarizeEntriesMap(this._state.entries);
            this._cachedSummaryAt = Date.now();
            return {
                ...this._state.lastSync[peerId],
                summary: { ...this._state.lastSync[peerId].summary },
                pulledPaths: [...this._state.lastSync[peerId].pulledPaths],
            };
        });
    }

    getLastSync(peerId) {
        this._assertInitialized();
        if (peerId !== undefined) {
            if (!hasOwn(this._state.lastSync, peerId)) {
                return null;
            }
            const entry = this._state.lastSync[peerId];
            return {
                ...entry,
                summary: isPlainObject(entry.summary) ? { ...entry.summary } : {},
                pulledPaths: Array.isArray(entry.pulledPaths) ? [...entry.pulledPaths] : [],
            };
        }
        const out = {};
        for (const [id, entry] of Object.entries(this._state.lastSync)) {
            out[id] = {
                ...entry,
                summary: isPlainObject(entry.summary) ? { ...entry.summary } : {},
                pulledPaths: Array.isArray(entry.pulledPaths) ? [...entry.pulledPaths] : [],
            };
        }
        return out;
    }

    getConflicts() {
        this._assertInitialized();
        return this._state.conflicts.map((item) => ({ ...item }));
    }

    async buildManifest({
        includeSecrets = false,
        filterDeviceSettings = false,
        skipVectors = false,
        syncScopes = null,
        maxFileBytes = MAX_FILE_BYTES,
    } = {}) {
        this._assertInitialized();
        const effectiveMaxBytes = (typeof maxFileBytes === 'number' && Number.isFinite(maxFileBytes) && maxFileBytes > 0)
            ? Math.min(maxFileBytes, MAX_CHUNKED_FILE_BYTES)
            : MAX_FILE_BYTES;
        const dataRootReal = realpathSyncNative(this.dataRoot);
        const files = {};
        const skipped = [];
        const cacheUpdates = {};

        const processFile = async (absPath, relPath) => {
            if (!isAllowedRelPath(relPath, { includeSecrets, skipVectors, syncScopes })) {
                return;
            }
            let lst;
            try {
                lst = await fsp.lstat(absPath);
            } catch (err) {
                if (err && err.code === 'ENOENT') {
                    return;
                }
                skipped.push({ path: relPath, reason: err?.code || 'stat_error' });
                return;
            }
            if (lst.isSymbolicLink()) {
                skipped.push({ path: relPath, reason: 'symlink' });
                return;
            }
            if (!lst.isFile()) {
                skipped.push({ path: relPath, reason: 'not_regular_file' });
                return;
            }
            let realPath;
            try {
                realPath = realpathSyncNative(absPath);
            } catch (err) {
                if (err && err.code === 'ENOENT') {
                    return;
                }
                skipped.push({ path: relPath, reason: err?.code || 'realpath_error' });
                return;
            }
            if (!isPathStrictlyInside(realPath, dataRootReal)) {
                skipped.push({ path: relPath, reason: 'outside_root' });
                return;
            }
            if (lst.size > effectiveMaxBytes) {
                skipped.push({ path: relPath, reason: 'oversized', size: lst.size });
                return;
            }

            if (relPath === 'settings.json' && filterDeviceSettings) {
                try {
                    const { buf, mtimeMs } = await readRegularFileNoFollow(realPath);
                    const { buffer: projected } = projectSettingsForSync(buf);
                    if (projected.length > MAX_FILE_BYTES) {
                        skipped.push({ path: relPath, reason: 'oversized', size: projected.length });
                        return;
                    }
                    files[relPath] = {
                        sha256: sha256Hex(projected),
                        size: projected.length,
                        mtimeMs,
                    };
                } catch (err) {
                    if (err && err.code === 'ENOENT') {
                        return;
                    }
                    skipped.push({ path: relPath, reason: err?.code || 'read_error' });
                }
                return;
            }

            const cached = hasOwn(this._hashCache, relPath)
                ? this._hashCache[relPath]
                : null;
            let sha256;
            if (
                cached &&
                cached.filtered !== true &&
                cached.size === lst.size &&
                cached.mtimeMs === lst.mtimeMs &&
                typeof cached.sha256 === 'string' &&
                SHA256_HEX_RE.test(cached.sha256)
            ) {
                sha256 = cached.sha256;
            } else {
                try {
                    sha256 = await hashFileSha256(realPath);
                } catch (err) {
                    if (err && err.code === 'ENOENT') {
                        return;
                    }
                    skipped.push({ path: relPath, reason: err?.code || 'read_error' });
                    return;
                }
                cacheUpdates[relPath] = {
                    size: lst.size,
                    mtimeMs: lst.mtimeMs,
                    sha256,
                    filtered: false,
                };
            }

            files[relPath] = {
                sha256,
                size: lst.size,
                mtimeMs: lst.mtimeMs,
            };
        };

        const walkDir = async (absDir, relPrefix) => {
            let dirStat;
            try {
                dirStat = await fsp.lstat(absDir);
            } catch (err) {
                if (err && err.code === 'ENOENT') {
                    return;
                }
                skipped.push({ path: relPrefix, reason: err?.code || 'stat_error' });
                return;
            }
            if (dirStat.isSymbolicLink()) {
                skipped.push({ path: relPrefix, reason: 'symlink' });
                return;
            }
            if (!dirStat.isDirectory()) {
                return;
            }
            let realDir;
            try {
                realDir = realpathSyncNative(absDir);
            } catch (err) {
                if (err && err.code === 'ENOENT') {
                    return;
                }
                skipped.push({ path: relPrefix, reason: err?.code || 'realpath_error' });
                return;
            }
            if (!isPathStrictlyInside(realDir, dataRootReal)) {
                skipped.push({ path: relPrefix, reason: 'outside_root' });
                return;
            }

            let entries;
            try {
                entries = await fsp.readdir(realDir);
            } catch (err) {
                if (err && err.code === 'ENOENT') {
                    return;
                }
                skipped.push({ path: relPrefix, reason: err?.code || 'readdir_error' });
                return;
            }
            entries.sort();

            for (const entryName of entries) {
                if (EXCLUDED_DIR_NAMES.has(entryName)) {
                    continue;
                }
                const childRel = `${relPrefix}/${entryName}`;
                const childAbs = path.join(realDir, entryName);
                let childStat;
                try {
                    childStat = await fsp.lstat(childAbs);
                } catch (err) {
                    if (err && err.code === 'ENOENT') {
                        continue;
                    }
                    skipped.push({ path: childRel, reason: err?.code || 'stat_error' });
                    continue;
                }
                if (childStat.isSymbolicLink()) {
                    skipped.push({ path: childRel, reason: 'symlink' });
                    continue;
                }
                if (childStat.isDirectory()) {
                    if (!isValidSegment(entryName)) {
                        continue;
                    }
                    await walkDir(childAbs, childRel);
                } else if (childStat.isFile()) {
                    await processFile(childAbs, childRel);
                }
            }
        };

        const topFiles = includeSecrets ? [...SYNC_FILES, ...OPT_IN_FILES] : [...SYNC_FILES];
        for (const fileName of topFiles) {
            await processFile(path.join(dataRootReal, fileName), fileName);
        }
        for (const dirName of SYNC_DIRS) {
            if (skipVectors && HEAVY_OPTIONAL_DIRS.has(dirName)) {
                continue;
            }
            await walkDir(path.join(dataRootReal, dirName), dirName);
        }

        const updatedKeys = Object.keys(cacheUpdates);
        const staleKeys = Object.keys(this._hashCache).filter((key) => {
            if (hasOwn(files, key)) {
                return false;
            }
            if (!includeSecrets && OPT_IN_FILES_SET.has(key)) {
                return false;
            }
            if (skipVectors && HEAVY_OPTIONAL_DIRS.has(key.split('/')[0])) {
                return false;
            }
            if (syncScopes && !shouldSyncPath(key, syncScopes)) {
                return false;
            }
            return true;
        });

        if (updatedKeys.length > 0 || staleKeys.length > 0) {
            await this.withLock(async () => {
                for (const key of staleKeys) {
                    delete this._hashCache[key];
                }
                for (const [key, entry] of Object.entries(cacheUpdates)) {
                    this._hashCache[key] = entry;
                }
                await this._saveHashCacheUnlocked();
            });
        }

        return { files, skipped };
    }

    async reconcileManifest({
        includeSecrets = false,
        filterDeviceSettings,
        skipVectors,
        syncScopes,
        maxFileBytes = MAX_FILE_BYTES,
    } = {}) {
        this._assertInitialized();
        const effectiveMaxBytes = (typeof maxFileBytes === 'number' && Number.isFinite(maxFileBytes) && maxFileBytes > 0)
            ? Math.min(maxFileBytes, MAX_CHUNKED_FILE_BYTES)
            : MAX_FILE_BYTES;
        const effectiveFilter = filterDeviceSettings === undefined
            ? Boolean(this._state.settings.filterDeviceSettings)
            : Boolean(filterDeviceSettings);
        const effectiveSkipVectors = skipVectors === undefined
            ? Boolean(this._state.settings.skipVectors)
            : Boolean(skipVectors);
        const effectiveSyncScopes = syncScopes === undefined
            ? normalizeSyncScopes(this._state.settings.syncScopes)
            : (syncScopes ? normalizeSyncScopes(syncScopes) : null);
        const { files, skipped } = await this.buildManifest({
            includeSecrets,
            filterDeviceSettings: effectiveFilter,
            skipVectors: effectiveSkipVectors,
            syncScopes: effectiveSyncScopes,
            maxFileBytes: effectiveMaxBytes,
        });

        const skippedSet = new Set();
        for (const item of skipped) {
            if (item && typeof item.path === 'string') {
                skippedSet.add(item.path);
            }
        }

        return this.withLock(async () => {
            const myId = this._identity.deviceId;
            const now = Date.now();
            let changed = false;

            for (const [relPath, info] of Object.entries(files)) {
                const prev = hasOwn(this._state.entries, relPath)
                    ? this._state.entries[relPath]
                    : null;

                if (!prev) {
                    this._state.entries[relPath] = {
                        sha256: info.sha256,
                        deleted: false,
                        vc: incrementVC({}, myId),
                        size: info.size,
                        mtimeMs: info.mtimeMs,
                        updatedAt: now,
                        updatedBy: myId,
                    };
                    changed = true;
                } else if (prev.deleted || prev.sha256 !== info.sha256 || isEmptyVC(prev.vc)) {
                    this._state.entries[relPath] = {
                        sha256: info.sha256,
                        deleted: false,
                        vc: incrementVC(prev.vc, myId),
                        size: info.size,
                        mtimeMs: info.mtimeMs,
                        updatedAt: now,
                        updatedBy: myId,
                    };
                    changed = true;
                } else {
                    prev.size = info.size;
                    prev.mtimeMs = info.mtimeMs;
                }
            }

            for (const [relPath, prev] of Object.entries(this._state.entries)) {
                if (!isAllowedRelPath(relPath, {
                    includeSecrets,
                    skipVectors: effectiveSkipVectors,
                    syncScopes: effectiveSyncScopes,
                })) {
                    continue;
                }
                if (skippedSet.has(relPath)) {
                    continue;
                }
                if (prev.deleted) {
                    continue;
                }
                if (!hasOwn(files, relPath)) {
                    this._state.entries[relPath] = {
                        sha256: null,
                        deleted: true,
                        vc: incrementVC(prev.vc, myId),
                        size: 0,
                        mtimeMs: 0,
                        updatedAt: now,
                        updatedBy: myId,
                    };
                    changed = true;
                }
            }

            if (changed) {
                await this._saveStateUnlocked();
            }

            const scopedEntries = {};
            for (const [relPath, entry] of Object.entries(this._state.entries)) {
                if (skippedSet.has(relPath)) {
                    continue;
                }
                if (!entry.deleted && typeof entry.size === 'number' && entry.size > effectiveMaxBytes) {
                    continue;
                }
                if (isAllowedRelPath(relPath, {
                    includeSecrets,
                    skipVectors: effectiveSkipVectors,
                    syncScopes: effectiveSyncScopes,
                })) {
                    scopedEntries[relPath] = cloneEntry(entry);
                }
            }

            this._cachedSummary = summarizeEntriesMap(scopedEntries);
            this._cachedSummaryAt = Date.now();

            return {
                entries: scopedEntries,
                skipped,
            };
        });
    }

    async getFileHashIfExists(relPath, { includeSecrets = false, filterDeviceSettings = false, skipVectors = false, syncScopes = null } = {}) {
        this._assertInitialized();
        const absPath = resolveSafePath(this.dataRoot, relPath, { includeSecrets, skipVectors, syncScopes });
        let lst;
        try {
            lst = await fsp.lstat(absPath);
        } catch (err) {
            if (err && err.code === 'ENOENT') {
                return null;
            }
            throw err;
        }
        if (lst.isSymbolicLink()) {
            throw new Error('Refusing to hash symlink');
        }
        if (!lst.isFile()) {
            throw new Error('Target is not a regular file');
        }
        if (relPath === 'settings.json' && filterDeviceSettings) {
            const { buf } = await readRegularFileNoFollow(absPath);
            const { buffer: projected } = projectSettingsForSync(buf);
            return sha256Hex(projected);
        }
        return hashFileSha256(absPath);
    }

    async readFileRawSafe(relPath, { includeSecrets = false, filterDeviceSettings = false, skipVectors = false, syncScopes = null } = {}) {
        this._assertInitialized();
        const absPath = resolveSafePath(this.dataRoot, relPath, { includeSecrets, skipVectors, syncScopes });
        const lst = await fsp.lstat(absPath);
        if (lst.isSymbolicLink()) {
            throw new Error('Refusing to read symlink');
        }
        if (!lst.isFile()) {
            throw new Error('Target is not a regular file');
        }
        if (lst.size > MAX_FILE_BYTES) {
            throw new Error('File exceeds maximum allowed size');
        }

        const { buf, mtimeMs } = await readRegularFileNoFollow(absPath);
        const finalBuf = (relPath === 'settings.json' && filterDeviceSettings)
            ? projectSettingsForSync(buf).buffer
            : buf;
        if (finalBuf.length > MAX_FILE_BYTES) {
            throw new Error('File exceeds maximum allowed size');
        }
        return {
            sha256: sha256Hex(finalBuf),
            size: finalBuf.length,
            mtimeMs,
            buffer: finalBuf,
        };
    }

    async readFileChunkSafe(relPath, { offset = 0, length, includeSecrets = false, skipVectors = false, syncScopes = null } = {}) {
        this._assertInitialized();
        if (!Number.isSafeInteger(offset) || offset < 0) {
            throw new RangeError('offset must be a non-negative safe integer');
        }
        if (!Number.isSafeInteger(length) || length <= 0 || length > MAX_FILE_BYTES) {
            throw new RangeError('length must be a positive safe integer');
        }
        const absPath = resolveSafePath(this.dataRoot, relPath, { includeSecrets, skipVectors, syncScopes });
        const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
        let fh = null;
        try {
            fh = await fsp.open(absPath, openFlags);
            const st = await fh.stat();
            if (!st.isFile()) {
                throw new Error('Target is not a regular file');
            }
            if (st.size > MAX_CHUNKED_FILE_BYTES) {
                throw new Error('File exceeds maximum chunked size');
            }
            if (offset > st.size) {
                throw new RangeError('Chunk offset exceeds file size');
            }
            const toRead = Math.min(length, st.size - offset);
            const chunkBuf = Buffer.allocUnsafe(toRead);
            let filled = 0;
            while (filled < toRead) {
                const { bytesRead } = await fh.read(chunkBuf, filled, toRead - filled, offset + filled);
                if (bytesRead <= 0) {
                    break;
                }
                filled += bytesRead;
            }
            const slice = filled === toRead ? chunkBuf : chunkBuf.subarray(0, filled);
            return {
                chunk: slice,
                offset,
                totalSize: st.size,
                mtimeMs: st.mtimeMs,
                eof: (offset + slice.length) >= st.size,
            };
        } finally {
            if (fh) {
                await fh.close().catch(() => {});
            }
        }
    }

    async commitStagedFileAtomic(
        relPath,
        stagedTmpPath,
        {
            expectedSha256,
            mtimeMs,
            includeSecrets = false,
            skipVectors = false,
            syncScopes = null,
            backupExisting = false,
            backupSnapshot = null,
            deferStateFlush = false,
            vc,
            updatedBy,
        } = {},
    ) {
        this._assertInitialized();
        if (typeof expectedSha256 !== 'string' || !SHA256_HEX_RE.test(expectedSha256)) {
            throw new Error('Valid expectedSha256 is required');
        }
        const expectedLower = expectedSha256.toLowerCase();
        const tmpStat = await fsp.lstat(stagedTmpPath);
        if (tmpStat.isSymbolicLink() || !tmpStat.isFile()) {
            throw new Error('Staged temp path must be a regular file');
        }
        if (tmpStat.size > MAX_CHUNKED_FILE_BYTES) {
            throw new Error('Staged file exceeds maximum chunked size');
        }
        const actualSha256 = await hashFileSha256(stagedTmpPath);
        if (actualSha256 !== expectedLower) {
            throw new Error('Staged file SHA-256 does not match expectedSha256');
        }

        let absPath = resolveSafePath(this.dataRoot, relPath, { includeSecrets, skipVectors, syncScopes });
        await fsp.mkdir(path.dirname(absPath), { recursive: true });
        absPath = resolveSafePath(this.dataRoot, relPath, { includeSecrets, skipVectors, syncScopes });

        let existingStat = null;
        try {
            existingStat = await fsp.lstat(absPath);
        } catch (err) {
            if (!err || err.code !== 'ENOENT') {
                throw err;
            }
        }
        if (existingStat) {
            if (existingStat.isSymbolicLink()) {
                throw new Error('Refusing to overwrite symlink');
            }
            if (!existingStat.isFile()) {
                throw new Error('Refusing to overwrite non-regular file');
            }
            if (backupSnapshot) {
                await this._recordSnapshotFile(backupSnapshot, absPath, relPath, 'overwritten');
            }
            if (backupExisting) {
                await this._copyToTrash(absPath, relPath);
            }
        } else if (backupSnapshot) {
            this._recordSnapshotCreated(backupSnapshot, relPath);
        }

        const fileMode = OPT_IN_FILES_SET.has(relPath) ? 0o600 : 0o644;
        try {
            await fsp.chmod(stagedTmpPath, fileMode);
        } catch {
            // Best-effort on non-POSIX filesystems
        }
        await retryTransientFsOp(() => fsp.rename(stagedTmpPath, absPath));
        if (typeof mtimeMs === 'number' && Number.isFinite(mtimeMs) && mtimeMs > 0) {
            const stamp = new Date(mtimeMs);
            try {
                await fsp.utimes(absPath, stamp, stamp);
            } catch {
                // Best-effort mtime preservation
            }
        }

        const finalStat = await fsp.lstat(absPath);
        let savedEntry = null;
        await this.withLock(async () => {
            this._hashCache[relPath] = {
                size: finalStat.size,
                mtimeMs: finalStat.mtimeMs,
                sha256: actualSha256,
                filtered: false,
            };
            this._dirtyHashCache = true;
            const prev = hasOwn(this._state.entries, relPath)
                ? this._state.entries[relPath]
                : null;
            const nextVc = vc !== undefined
                ? normalizeVC(vc)
                : incrementVC(prev?.vc || {}, this._identity.deviceId);
            const actor = (typeof updatedBy === 'string' && updatedBy)
                ? updatedBy
                : this._identity.deviceId;
            savedEntry = {
                sha256: actualSha256,
                deleted: false,
                vc: nextVc,
                size: finalStat.size,
                mtimeMs: finalStat.mtimeMs,
                updatedAt: Date.now(),
                updatedBy: actor,
            };
            this._state.entries[relPath] = savedEntry;
            this._dirtyState = true;
            this._pendingDirtyOps += 1;
            await this._maybeFlushUnlocked({ defer: deferStateFlush });
        });

        return {
            relPath,
            sha256: actualSha256,
            size: finalStat.size,
            mtimeMs: finalStat.mtimeMs,
            entry: cloneEntry(savedEntry),
        };
    }

    async readFileSafe(relPath, { includeSecrets = false, filterDeviceSettings = false, skipVectors = false, syncScopes = null } = {}) {
        const raw = await this.readFileRawSafe(relPath, {
            includeSecrets,
            filterDeviceSettings,
            skipVectors,
            syncScopes,
        });
        return {
            sha256: raw.sha256,
            size: raw.size,
            mtimeMs: raw.mtimeMs,
            dataBase64: raw.buffer.toString('base64'),
        };
    }

    async _copyToTrash(absPath, relPath) {
        const compactTs = formatCompactTimestamp(new Date());
        let trashDest = path.join(this.trashDir, compactTs, ...relPath.split('/'));
        try {
            await fsp.lstat(trashDest);
            trashDest = path.join(
                this.trashDir,
                `${compactTs}-${crypto.randomUUID().slice(0, 8)}`,
                ...relPath.split('/'),
            );
        } catch (err) {
            if (!err || err.code !== 'ENOENT') {
                throw err;
            }
        }
        await fsp.mkdir(path.dirname(trashDest), { recursive: true, mode: 0o700 });
        await fsp.copyFile(absPath, trashDest);
        return trashDest;
    }

    async writeFileAtomic(
        relPath,
        buffer,
        {
            expectedSha256,
            mtimeMs,
            includeSecrets = false,
            filterDeviceSettings = false,
            skipVectors = false,
            syncScopes = null,
            backupExisting = false,
            backupSnapshot = null,
            deferStateFlush = false,
            vc,
            updatedBy,
        } = {},
    ) {
        this._assertInitialized();
        const buf = Buffer.isBuffer(buffer)
            ? buffer
            : (buffer instanceof Uint8Array ? Buffer.from(buffer) : null);
        if (!buf) {
            throw new TypeError('buffer must be a Buffer or Uint8Array');
        }
        if (buf.length > MAX_FILE_BYTES) {
            throw new Error('File exceeds maximum allowed size');
        }
        if (typeof expectedSha256 !== 'string' || !SHA256_HEX_RE.test(expectedSha256)) {
            throw new Error('Valid expectedSha256 is required');
        }
        const expectedLower = expectedSha256.toLowerCase();
        const actualSha256 = sha256Hex(buf);
        if (actualSha256 !== expectedLower) {
            throw new Error('Buffer SHA-256 does not match expectedSha256');
        }

        let absPath = resolveSafePath(this.dataRoot, relPath, { includeSecrets, skipVectors, syncScopes });
        await fsp.mkdir(path.dirname(absPath), { recursive: true });
        absPath = resolveSafePath(this.dataRoot, relPath, { includeSecrets, skipVectors, syncScopes });

        let existingStat = null;
        try {
            existingStat = await fsp.lstat(absPath);
        } catch (err) {
            if (!err || err.code !== 'ENOENT') {
                throw err;
            }
        }
        if (existingStat) {
            if (existingStat.isSymbolicLink()) {
                throw new Error('Refusing to overwrite symlink');
            }
            if (!existingStat.isFile()) {
                throw new Error('Refusing to overwrite non-regular file');
            }
            if (backupSnapshot) {
                await this._recordSnapshotFile(backupSnapshot, absPath, relPath, 'overwritten');
            }
            if (backupExisting) {
                await this._copyToTrash(absPath, relPath);
            }
        } else if (backupSnapshot) {
            this._recordSnapshotCreated(backupSnapshot, relPath);
        }

        const useSettingsMerge = relPath === 'settings.json' && Boolean(filterDeviceSettings);
        let diskBuf = buf;
        if (useSettingsMerge) {
            let existingLocalBuf = null;
            if (existingStat) {
                try {
                    const existing = await readRegularFileNoFollow(absPath);
                    existingLocalBuf = existing.buf;
                } catch (err) {
                    if (!err || err.code !== 'ENOENT') {
                        throw err;
                    }
                }
            }
            diskBuf = mergeIncomingSettings(buf, existingLocalBuf);
            if (diskBuf.length > MAX_FILE_BYTES) {
                throw new Error('Merged file exceeds maximum allowed size');
            }
        }

        const isCriticalFile = relPath === 'settings.json' || OPT_IN_FILES_SET.has(relPath);
        const fileMode = OPT_IN_FILES_SET.has(relPath) ? 0o600 : 0o644;
        await writeBufferAtomicToPath(absPath, diskBuf, {
            expectedSha256: useSettingsMerge ? sha256Hex(diskBuf) : actualSha256,
            mode: fileMode,
            mtimeMs,
            syncToDisk: isCriticalFile || (!deferStateFlush && this._batchDepth === 0),
        });

        const finalStat = await fsp.lstat(absPath);
        let savedEntry = null;
        await this.withLock(async () => {
            if (useSettingsMerge) {
                if (hasOwn(this._hashCache, relPath)) {
                    delete this._hashCache[relPath];
                    this._dirtyHashCache = true;
                }
            } else {
                this._hashCache[relPath] = {
                    size: finalStat.size,
                    mtimeMs: finalStat.mtimeMs,
                    sha256: actualSha256,
                    filtered: false,
                };
                this._dirtyHashCache = true;
            }

            const prev = hasOwn(this._state.entries, relPath)
                ? this._state.entries[relPath]
                : null;
            const nextVc = vc !== undefined
                ? normalizeVC(vc)
                : incrementVC(prev?.vc || {}, this._identity.deviceId);
            const actor = (typeof updatedBy === 'string' && updatedBy)
                ? updatedBy
                : this._identity.deviceId;
            savedEntry = {
                sha256: actualSha256,
                deleted: false,
                vc: nextVc,
                size: useSettingsMerge ? buf.length : finalStat.size,
                mtimeMs: finalStat.mtimeMs,
                updatedAt: Date.now(),
                updatedBy: actor,
            };
            this._state.entries[relPath] = savedEntry;
            this._dirtyState = true;
            this._pendingDirtyOps += 1;
            await this._maybeFlushUnlocked({ defer: deferStateFlush });
        });

        return {
            relPath,
            sha256: actualSha256,
            size: finalStat.size,
            mtimeMs: finalStat.mtimeMs,
            entry: cloneEntry(savedEntry),
        };
    }

    async saveConflictCopy(relPath, buffer, { remoteDeviceId = 'remote', mtimeMs, includeSecrets = false } = {}) {
        this._assertInitialized();
        const buf = Buffer.isBuffer(buffer)
            ? buffer
            : (buffer instanceof Uint8Array ? Buffer.from(buffer) : null);
        if (!buf) {
            throw new TypeError('buffer must be a Buffer or Uint8Array');
        }
        if (buf.length > MAX_FILE_BYTES) {
            throw new Error('Conflict copy exceeds maximum allowed size');
        }
        if (!isAllowedRelPath(relPath, { includeSecrets })) {
            throw new Error('Path is not allowed');
        }

        const segments = relPath.split('/');
        const baseName = segments[segments.length - 1];
        const ext = path.extname(baseName);
        const stem = ext ? baseName.slice(0, -ext.length) : baseName;
        const safeRemoteId = String(remoteDeviceId || 'remote')
            .toLowerCase()
            .replace(/[^0-9a-z]/g, '')
            .slice(0, 8) || 'remote';
        const stamp = formatCompactTimestamp(new Date());

        let conflictName = `${stem}.sync-conflict-${safeRemoteId}-${stamp}${ext}`;
        let conflictSegments = [...segments.slice(0, -1), conflictName];
        let targetAbs = resolveSegmentsSafely(this.dataRoot, conflictSegments);

        try {
            await fsp.lstat(targetAbs);
            conflictName = `${stem}.sync-conflict-${safeRemoteId}-${stamp}-${crypto.randomUUID().slice(0, 6)}${ext}`;
            conflictSegments = [...segments.slice(0, -1), conflictName];
            targetAbs = resolveSegmentsSafely(this.dataRoot, conflictSegments);
        } catch (err) {
            if (!err || err.code !== 'ENOENT') {
                throw err;
            }
        }

        await fsp.mkdir(path.dirname(targetAbs), { recursive: true });
        targetAbs = resolveSegmentsSafely(this.dataRoot, conflictSegments);
        const fileMode = OPT_IN_FILES_SET.has(relPath) ? 0o600 : 0o644;
        await writeBufferAtomicToPath(targetAbs, buf, {
            expectedSha256: sha256Hex(buf),
            mode: fileMode,
            mtimeMs,
            syncToDisk: true,
        });

        return conflictSegments.join('/');
    }

    async saveConflictCopyFromTempPath(relPath, stagedTmpPath, { remoteDeviceId = 'remote', mtimeMs, includeSecrets = false } = {}) {
        this._assertInitialized();
        if (!isAllowedRelPath(relPath, { includeSecrets })) {
            throw new Error('Path is not allowed');
        }
        const tmpStat = await fsp.lstat(stagedTmpPath);
        if (tmpStat.isSymbolicLink() || !tmpStat.isFile()) {
            throw new Error('Staged conflict file must be a regular file');
        }
        if (tmpStat.size > MAX_CHUNKED_FILE_BYTES) {
            throw new Error('Conflict copy exceeds maximum allowed size');
        }

        const segments = relPath.split('/');
        const baseName = segments[segments.length - 1];
        const ext = path.extname(baseName);
        const stem = ext ? baseName.slice(0, -ext.length) : baseName;
        const safeRemoteId = String(remoteDeviceId || 'remote')
            .toLowerCase()
            .replace(/[^0-9a-z]/g, '')
            .slice(0, 8) || 'remote';
        const stamp = formatCompactTimestamp(new Date());

        let conflictName = `${stem}.sync-conflict-${safeRemoteId}-${stamp}${ext}`;
        let conflictSegments = [...segments.slice(0, -1), conflictName];
        let targetAbs = resolveSegmentsSafely(this.dataRoot, conflictSegments);

        try {
            await fsp.lstat(targetAbs);
            conflictName = `${stem}.sync-conflict-${safeRemoteId}-${stamp}-${crypto.randomUUID().slice(0, 6)}${ext}`;
            conflictSegments = [...segments.slice(0, -1), conflictName];
            targetAbs = resolveSegmentsSafely(this.dataRoot, conflictSegments);
        } catch (err) {
            if (!err || err.code !== 'ENOENT') {
                throw err;
            }
        }

        await fsp.mkdir(path.dirname(targetAbs), { recursive: true });
        targetAbs = resolveSegmentsSafely(this.dataRoot, conflictSegments);
        const fileMode = OPT_IN_FILES_SET.has(relPath) ? 0o600 : 0o644;
        try {
            await fsp.chmod(stagedTmpPath, fileMode);
        } catch {
            // Best-effort mode enforcement on non-POSIX filesystems
        }
        await retryTransientFsOp(() => fsp.rename(stagedTmpPath, targetAbs));
        if (typeof mtimeMs === 'number' && Number.isFinite(mtimeMs) && mtimeMs > 0) {
            const stampDate = new Date(mtimeMs);
            try {
                await fsp.utimes(targetAbs, stampDate, stampDate);
            } catch {
                // Best-effort mtime preservation
            }
        }
        return conflictSegments.join('/');
    }

    async trashFile(relPath, { includeSecrets = false, syncScopes = null, backupSnapshot = null, vc, updatedBy } = {}) {
        this._assertInitialized();
        const absPath = resolveSafePath(this.dataRoot, relPath, { includeSecrets, syncScopes });
        let lst;
        try {
            lst = await fsp.lstat(absPath);
        } catch (err) {
            if (err && err.code === 'ENOENT') {
                return null;
            }
            throw err;
        }
        if (lst.isSymbolicLink()) {
            throw new Error('Refusing to trash symlink');
        }
        if (!lst.isFile()) {
            throw new Error('Refusing to trash non-regular file');
        }

        if (backupSnapshot) {
            await this._recordSnapshotFile(backupSnapshot, absPath, relPath, 'deleted');
        }
        const trashDest = await this._copyToTrash(absPath, relPath);
        await retryTransientFsOp(() => fsp.unlink(absPath));

        await this.withLock(async () => {
            if (hasOwn(this._hashCache, relPath)) {
                delete this._hashCache[relPath];
                await this._saveHashCacheUnlocked();
            }
            const prev = hasOwn(this._state.entries, relPath)
                ? this._state.entries[relPath]
                : null;
            const nextVc = vc !== undefined
                ? normalizeVC(vc)
                : incrementVC(prev?.vc || {}, this._identity.deviceId);
            const actor = (typeof updatedBy === 'string' && updatedBy)
                ? updatedBy
                : this._identity.deviceId;
            this._state.entries[relPath] = {
                sha256: null,
                deleted: true,
                vc: nextVc,
                size: 0,
                mtimeMs: 0,
                updatedAt: Date.now(),
                updatedBy: actor,
            };
            await this._saveStateUnlocked();
        });

        return trashDest;
    }

    beginBackupSnapshot({ reason = 'sync', peerId = '', peerName = '', strategy = '', scopes = null } = {}) {
        this._assertInitialized();
        const stamp = formatCompactTimestamp(new Date());
        const suffix = crypto.randomBytes(3).toString('hex');
        const safeReason = cleanLabel(reason, 24).toLowerCase().replace(/[^a-z0-9]+/g, '-') || 'sync';
        const id = `${stamp}-${safeReason}-${suffix}`;
        const dir = path.join(this.backupsDir, id);
        return {
            id,
            dir,
            filesDir: path.join(dir, 'files'),
            metaPath: path.join(dir, 'meta.json'),
            createdAt: new Date().toISOString(),
            reason: cleanLabel(reason, 64) || 'sync',
            peerId: cleanLabel(peerId, 64),
            peerName: cleanLabel(peerName, 64),
            strategy: cleanLabel(strategy, 32),
            scopes: scopes ? normalizeBackupScopes(scopes) : null,
            overwritten: new Set(),
            deleted: new Set(),
            created: new Set(),
            copiedPaths: new Set(),
            totalBytes: 0,
            touchedSecrets: false,
            finalized: false,
        };
    }

    _recordSnapshotCreated(snapshot, relPath) {
        if (!snapshot || snapshot.finalized || typeof relPath !== 'string' || !relPath) {
            return;
        }
        if (snapshot.scopes && !shouldBackupPath(relPath, snapshot.scopes)) {
            return;
        }
        if (!snapshot.overwritten.has(relPath) && !snapshot.deleted.has(relPath)) {
            snapshot.created.add(relPath);
        }
    }

    async _recordSnapshotFile(snapshot, absPath, relPath, bucketName = 'overwritten') {
        if (!snapshot || snapshot.finalized || typeof relPath !== 'string' || !relPath) {
            return;
        }
        if (snapshot.scopes && !shouldBackupPath(relPath, snapshot.scopes)) {
            return;
        }
        if (snapshot.copiedPaths.has(relPath)) {
            return;
        }
        let lst;
        try {
            lst = await fsp.lstat(absPath);
        } catch {
            return;
        }
        if (lst.isSymbolicLink() || !lst.isFile()) {
            return;
        }
        const dest = path.join(snapshot.filesDir, ...relPath.split('/'));
        await fsp.mkdir(path.dirname(dest), { recursive: true, mode: 0o700 });
        await fsp.copyFile(absPath, dest);
        if (OPT_IN_FILES_SET.has(relPath)) {
            snapshot.touchedSecrets = true;
            try {
                await fsp.chmod(dest, 0o600);
            } catch {
                // Best-effort mode on non-POSIX filesystems
            }
        }
        snapshot.copiedPaths.add(relPath);
        snapshot.totalBytes += lst.size;
        if (bucketName === 'deleted') {
            snapshot.deleted.add(relPath);
        } else {
            snapshot.overwritten.add(relPath);
        }
        snapshot.created.delete(relPath);
    }

    async finalizeBackupSnapshot(snapshot, { prune = true } = {}) {
        this._assertInitialized();
        if (!snapshot || snapshot.finalized) {
            return null;
        }
        snapshot.finalized = true;
        const overwritten = Array.from(snapshot.overwritten).sort();
        const deleted = Array.from(snapshot.deleted).sort();
        const created = Array.from(snapshot.created).sort();
        const fileCount = overwritten.length + deleted.length + created.length;
        if (fileCount === 0) {
            return null;
        }
        await fsp.mkdir(snapshot.dir, { recursive: true, mode: 0o700 });
        const meta = {
            version: 1,
            id: snapshot.id,
            createdAt: snapshot.createdAt,
            reason: snapshot.reason,
            peerId: snapshot.peerId,
            peerName: snapshot.peerName,
            strategy: snapshot.strategy,
            overwritten,
            deleted,
            created,
            fileCount,
            backedUpFileCount: overwritten.length + deleted.length,
            totalBytes: snapshot.totalBytes,
            touchedSecrets: Boolean(snapshot.touchedSecrets),
        };
        await this._writeJsonAtomic(snapshot.metaPath, meta, {
            mode: snapshot.touchedSecrets ? 0o600 : 0o644,
        });
        if (prune) {
            await this.pruneBackups().catch(() => {});
        }
        return meta;
    }

    async getBackupScopeBreakdown() {
        this._assertInitialized();
        const includeSecrets = Boolean(this._state.settings.includeSecrets);
        const breakdown = {
            chats: { files: 0, bytes: 0 },
            settings: { files: 0, bytes: 0 },
            characters: { files: 0, bytes: 0 },
            media: { files: 0, bytes: 0 },
        };

        let dataRootReal;
        try {
            dataRootReal = realpathSyncNative(this.dataRoot);
        } catch {
            return breakdown;
        }

        const countFile = async (absPath, relPath) => {
            if (!isAllowedRelPath(relPath, { includeSecrets, skipVectors: false })) {
                return;
            }
            let lst;
            try {
                lst = await fsp.lstat(absPath);
            } catch {
                return;
            }
            if (lst.isSymbolicLink() || !lst.isFile() || lst.size > MAX_FILE_BYTES) {
                return;
            }
            const cat = getBackupCategoryForPath(relPath);
            breakdown[cat].files += 1;
            breakdown[cat].bytes += lst.size;
        };

        const walkFast = async (absDir, relPrefix) => {
            let dirStat;
            try {
                dirStat = await fsp.lstat(absDir);
            } catch {
                return;
            }
            if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
                return;
            }
            let realDir;
            try {
                realDir = realpathSyncNative(absDir);
            } catch {
                return;
            }
            if (!isPathStrictlyInside(realDir, dataRootReal)) {
                return;
            }
            let entries;
            try {
                entries = await fsp.readdir(realDir, { withFileTypes: true });
            } catch {
                return;
            }
            for (const entry of entries) {
                if (EXCLUDED_DIR_NAMES.has(entry.name) || entry.isSymbolicLink()) {
                    continue;
                }
                const childRel = `${relPrefix}/${entry.name}`;
                const childAbs = path.join(realDir, entry.name);
                if (entry.isDirectory()) {
                    if (isValidSegment(entry.name)) {
                        await walkFast(childAbs, childRel);
                    }
                } else if (entry.isFile()) {
                    await countFile(childAbs, childRel);
                }
            }
        };

        const topFiles = includeSecrets ? [...SYNC_FILES, ...OPT_IN_FILES] : [...SYNC_FILES];
        for (const f of topFiles) {
            await countFile(path.join(dataRootReal, f), f);
        }
        for (const d of SYNC_DIRS) {
            await walkFast(path.join(dataRootReal, d), d);
        }

        return breakdown;
    }

    async createManualBackupSnapshot({ label = 'Manual backup', includeVectors = false, scopes = null } = {}) {
        this._assertInitialized();
        const includeSecrets = Boolean(this._state.settings.includeSecrets);
        const effectiveScopes = scopes
            ? normalizeBackupScopes(scopes)
            : normalizeBackupScopes({
                ...this.getSettings().backupScopes,
                ...(includeVectors ? { media: true } : {}),
            });
        const skipVectors = !effectiveScopes.media;
        const { files } = await this.buildManifest({
            includeSecrets,
            filterDeviceSettings: false,
            skipVectors,
        });
        const snapshot = this.beginBackupSnapshot({
            reason: cleanLabel(label, 64) || 'Manual backup',
            peerName: '',
            strategy: 'manual',
            scopes: effectiveScopes,
        });
        const paths = Object.keys(files).sort();
        for (const relPath of paths) {
            if (!shouldBackupPath(relPath, effectiveScopes)) {
                continue;
            }
            try {
                const absPath = resolveSafePath(this.dataRoot, relPath, { includeSecrets, skipVectors });
                await this._recordSnapshotFile(snapshot, absPath, relPath, 'overwritten');
            } catch {
                // Skip unreadable or disallowed path
            }
        }
        const meta = await this.finalizeBackupSnapshot(snapshot, { prune: true });
        if (!meta) {
            await fsp.mkdir(snapshot.dir, { recursive: true, mode: 0o700 });
            const emptyMeta = {
                version: 1,
                id: snapshot.id,
                createdAt: snapshot.createdAt,
                reason: snapshot.reason,
                peerId: '',
                peerName: '',
                strategy: 'manual',
                scopes: effectiveScopes,
                overwritten: [],
                deleted: [],
                created: [],
                fileCount: 0,
                backedUpFileCount: 0,
                totalBytes: 0,
                touchedSecrets: false,
            };
            await this._writeJsonAtomic(snapshot.metaPath, emptyMeta, { mode: 0o644 });
            return emptyMeta;
        }
        return meta;
    }

    _resolveBackupDirSafe(snapshotId) {
        if (typeof snapshotId !== 'string' || !SNAPSHOT_ID_RE.test(snapshotId)) {
            throw new Error('Invalid backup snapshotId');
        }
        const backupsReal = fs.existsSync(this.backupsDir)
            ? realpathSyncNative(this.backupsDir)
            : path.resolve(this.backupsDir);
        const target = path.resolve(backupsReal, snapshotId);
        if (!isPathStrictlyInside(target, backupsReal)) {
            throw new Error('Backup snapshot path escapes backups directory');
        }
        return target;
    }

    async listBackups() {
        this._assertInitialized();
        let entries;
        try {
            entries = await fsp.readdir(this.backupsDir, { withFileTypes: true });
        } catch (err) {
            if (err && err.code === 'ENOENT') {
                return [];
            }
            throw err;
        }
        const results = [];
        for (const entry of entries) {
            if (!entry.isDirectory() || entry.isSymbolicLink() || !SNAPSHOT_ID_RE.test(entry.name)) {
                continue;
            }
            const metaPath = path.join(this.backupsDir, entry.name, 'meta.json');
            try {
                const raw = await readJsonIfExists(metaPath);
                if (!raw || !isPlainObject(raw)) {
                    continue;
                }
                const overwritten = Array.isArray(raw.overwritten) ? raw.overwritten.filter((p) => typeof p === 'string') : [];
                const deleted = Array.isArray(raw.deleted) ? raw.deleted.filter((p) => typeof p === 'string') : [];
                const created = Array.isArray(raw.created) ? raw.created.filter((p) => typeof p === 'string') : [];
                results.push({
                    id: entry.name,
                    createdAt: typeof raw.createdAt === 'string' ? raw.createdAt : '',
                    reason: typeof raw.reason === 'string' ? raw.reason : 'sync',
                    peerId: typeof raw.peerId === 'string' ? raw.peerId : '',
                    peerName: typeof raw.peerName === 'string' ? raw.peerName : '',
                    strategy: typeof raw.strategy === 'string' ? raw.strategy : '',
                    overwrittenCount: overwritten.length,
                    deletedCount: deleted.length,
                    createdCount: created.length,
                    fileCount: overwritten.length + deleted.length + created.length,
                    totalBytes: typeof raw.totalBytes === 'number' && Number.isFinite(raw.totalBytes) ? raw.totalBytes : 0,
                    samplePaths: [...overwritten, ...deleted, ...created].slice(0, 6),
                });
            } catch {
                // Skip unreadable snapshot metadata
            }
        }
        results.sort((left, right) => {
            const lm = Date.parse(left.createdAt || '') || 0;
            const rm = Date.parse(right.createdAt || '') || 0;
            if (rm !== lm) {
                return rm - lm;
            }
            return right.id.localeCompare(left.id);
        });
        return results;
    }

    async pruneBackups({
        maxSnapshots = MAX_BACKUP_SNAPSHOTS,
        maxTotalBytes = MAX_BACKUP_TOTAL_BYTES,
        minKeep = MIN_BACKUP_KEEP,
    } = {}) {
        this._assertInitialized();
        const backups = await this.listBackups();
        if (backups.length <= minKeep) {
            return { pruned: 0, remaining: backups.length };
        }
        let runningBytes = 0;
        const toDelete = [];
        for (let i = 0; i < backups.length; i += 1) {
            const item = backups[i];
            if (i < minKeep) {
                runningBytes += item.totalBytes;
                continue;
            }
            const exceedsCount = i >= maxSnapshots;
            const exceedsBytes = (runningBytes + item.totalBytes) > maxTotalBytes;
            if (exceedsCount || exceedsBytes) {
                toDelete.push(item.id);
            } else {
                runningBytes += item.totalBytes;
            }
        }
        let pruned = 0;
        for (const id of toDelete) {
            try {
                const dir = this._resolveBackupDirSafe(id);
                await fsp.rm(dir, { recursive: true, force: true });
                pruned += 1;
            } catch {
                // Best-effort cleanup
            }
        }
        return { pruned, remaining: backups.length - pruned };
    }

    async deleteBackup(snapshotId) {
        this._assertInitialized();
        const dir = this._resolveBackupDirSafe(snapshotId);
        let lst;
        try {
            lst = await fsp.lstat(dir);
        } catch (err) {
            if (err && err.code === 'ENOENT') {
                return false;
            }
            throw err;
        }
        if (lst.isSymbolicLink() || !lst.isDirectory()) {
            throw new Error('Invalid backup snapshot directory');
        }
        await fsp.rm(dir, { recursive: true, force: true });
        return true;
    }

    async restoreBackup(snapshotId) {
        this._assertInitialized();
        const dir = this._resolveBackupDirSafe(snapshotId);
        const metaPath = path.join(dir, 'meta.json');
        const meta = await readJsonIfExists(metaPath);
        if (!meta || !isPlainObject(meta)) {
            throw new Error('Backup snapshot not found');
        }

        const myId = this._identity.deviceId;
        const filesDir = path.join(dir, 'files');
        const toRestore = [
            ...(Array.isArray(meta.overwritten) ? meta.overwritten : []),
            ...(Array.isArray(meta.deleted) ? meta.deleted : []),
        ].filter((p) => typeof p === 'string' && isAllowedRelPath(p, { includeSecrets: true }));
        const toRemoveCreated = (Array.isArray(meta.created) ? meta.created : [])
            .filter((p) => typeof p === 'string' && isAllowedRelPath(p, { includeSecrets: true }));

        // Always create a pre-restore safety snapshot first so even Restore itself is undoable!
        const preRestore = this.beginBackupSnapshot({
            reason: `Before undo (${meta.peerName || meta.reason || snapshotId})`,
            peerId: meta.peerId || '',
            peerName: meta.peerName || '',
            strategy: 'pre-restore',
        });

        const restoredFiles = [];
        const removedCreatedFiles = [];

        this.beginBatch();
        try {
            for (const relPath of toRestore) {
                const srcAbs = path.join(filesDir, ...relPath.split('/'));
                let srcStat;
                try {
                    srcStat = await fsp.lstat(srcAbs);
                } catch (err) {
                    if (err && err.code === 'ENOENT') {
                        continue;
                    }
                    throw err;
                }
                if (srcStat.isSymbolicLink() || !srcStat.isFile()) {
                    continue;
                }
                const { buf, mtimeMs } = await readRegularFileNoFollow(srcAbs);
                const sha = sha256Hex(buf);
                const prev = this.getEntry(relPath);
                const nextVc = incrementVC(prev?.vc || {}, myId);
                await this.writeFileAtomic(relPath, buf, {
                    expectedSha256: sha,
                    mtimeMs,
                    includeSecrets: OPT_IN_FILES_SET.has(relPath),
                    filterDeviceSettings: false,
                    backupExisting: false,
                    backupSnapshot: preRestore,
                    deferStateFlush: true,
                    vc: nextVc,
                    updatedBy: myId,
                });
                restoredFiles.push(relPath);
            }

            for (const relPath of toRemoveCreated) {
                const prev = this.getEntry(relPath);
                const nextVc = incrementVC(prev?.vc || {}, myId);
                const trashed = await this.trashFile(relPath, {
                    includeSecrets: OPT_IN_FILES_SET.has(relPath),
                    backupSnapshot: preRestore,
                    vc: nextVc,
                    updatedBy: myId,
                });
                if (trashed) {
                    removedCreatedFiles.push(relPath);
                }
            }
        } finally {
            await this.endBatch();
        }

        const preRestoreMeta = await this.finalizeBackupSnapshot(preRestore, { prune: true });

        // Pause Auto-Sync automatically so background sync never fights or re-overwrites the user's restore!
        let autoSyncPaused = false;
        if (this.getSettings().autoSync) {
            await this.updateSettings({ autoSync: false });
            autoSyncPaused = true;
        }

        const touchedPaths = [...restoredFiles, ...removedCreatedFiles];
        if (touchedPaths.length > 0) {
            await this.recordSyncResult(
                '__restore__',
                {
                    pulled: restoredFiles.length,
                    pushed: 0,
                    deletedLocal: removedCreatedFiles.length,
                    deletedRemote: 0,
                    conflicts: 0,
                    errors: 0,
                    restoredFrom: snapshotId,
                },
                [],
                touchedPaths,
            );
        }

        return {
            ok: true,
            snapshotId,
            preRestoreSnapshotId: preRestoreMeta?.id || null,
            restoredFiles,
            removedCreatedFiles,
            autoSyncPaused,
        };
    }

    _validateConflictSavedPath(conflictPath, savedPath) {
        if (typeof savedPath !== 'string' || !savedPath.trim()) {
            return { cleanSavedPath: null, savedAbs: null };
        }
        const cleanSavedPath = savedPath.trim();
        const segments = cleanSavedPath.split('/');
        const base = segments[segments.length - 1] || '';
        if (
            cleanSavedPath.startsWith('/') ||
            cleanSavedPath.includes('\\') ||
            segments.some((s) => !isValidSegment(s)) ||
            !base.includes('.sync-conflict-')
        ) {
            throw new Error('Invalid conflict savedPath');
        }
        const conflictDir = path.posix.dirname(conflictPath);
        const savedDir = path.posix.dirname(cleanSavedPath);
        if (conflictDir !== savedDir) {
            throw new Error('Conflict copy must be in the same directory as target file');
        }
        return {
            cleanSavedPath,
            savedAbs: resolveSegmentsSafely(this.dataRoot, segments),
        };
    }

    async _registerKeptGroupChat(originalRelPath, keptCopyRelPath, safetySnapshot) {
        if (
            !originalRelPath.startsWith('group chats/') ||
            !originalRelPath.endsWith('.jsonl') ||
            !keptCopyRelPath.startsWith('group chats/') ||
            !keptCopyRelPath.endsWith('.jsonl')
        ) {
            return;
        }
        const originalChatId = path.posix.basename(originalRelPath, '.jsonl');
        const newChatId = path.posix.basename(keptCopyRelPath, '.jsonl');
        if (!originalChatId || !newChatId || originalChatId === newChatId) {
            return;
        }
        const groupsDir = path.join(this.dataRoot, 'groups');
        let entries;
        try {
            entries = await fsp.readdir(groupsDir, { withFileTypes: true });
        } catch {
            return;
        }
        const myId = this._identity.deviceId;
        for (const entry of entries) {
            if (!entry.isFile() || entry.isSymbolicLink() || !entry.name.endsWith('.json')) {
                continue;
            }
            const groupRelPath = `groups/${entry.name}`;
            if (!isAllowedRelPath(groupRelPath)) {
                continue;
            }
            try {
                const groupAbs = resolveSafePath(this.dataRoot, groupRelPath);
                const { buf } = await readRegularFileNoFollow(groupAbs);
                const parsed = JSON.parse(buf.toString('utf8'));
                if (!isPlainObject(parsed) || !Array.isArray(parsed.chats)) {
                    continue;
                }
                if (!parsed.chats.includes(originalChatId) || parsed.chats.includes(newChatId)) {
                    continue;
                }
                parsed.chats.push(newChatId);
                const updatedBuf = Buffer.from(`${JSON.stringify(parsed, null, 4)}\n`, 'utf8');
                const prev = this.getEntry(groupRelPath);
                await this.writeFileAtomic(groupRelPath, updatedBuf, {
                    expectedSha256: sha256Hex(updatedBuf),
                    backupExisting: false,
                    backupSnapshot: safetySnapshot,
                    vc: incrementVC(prev?.vc || {}, myId),
                    updatedBy: myId,
                });
            } catch {
                // Best-effort registration; never fail conflict resolution over a malformed group file
            }
        }
    }

    async previewConflict({ conflictPath, savedPath = null } = {}) {
        this._assertInitialized();
        if (typeof conflictPath !== 'string' || !isAllowedRelPath(conflictPath, { includeSecrets: true })) {
            throw new Error('Invalid conflictPath');
        }
        const { cleanSavedPath, savedAbs } = this._validateConflictSavedPath(conflictPath, savedPath);
        const localAbs = resolveSafePath(this.dataRoot, conflictPath, { includeSecrets: true });
        const lower = conflictPath.toLowerCase();
        const kind = lower.endsWith('.jsonl')
            ? 'chat'
            : (lower.endsWith('.json') ? 'json' : 'binary');

        const inspectFile = async (absPath) => {
            if (!absPath) {
                return { exists: false, size: 0, mtimeMs: 0, messageCount: null, tailMessages: [], truncated: false };
            }
            try {
                const lst = await fsp.lstat(absPath);
                if (lst.isSymbolicLink() || !lst.isFile()) {
                    return { exists: false, size: 0, mtimeMs: 0, messageCount: null, tailMessages: [], truncated: false };
                }
                if (kind === 'chat') {
                    if (lst.size > 20 * 1024 * 1024) {
                        return { exists: true, size: lst.size, mtimeMs: lst.mtimeMs, messageCount: null, tailMessages: [], truncated: true };
                    }
                    const { buf } = await readRegularFileNoFollow(absPath);
                    const preview = extractChatTailPreview(buf);
                    return {
                        exists: true,
                        size: lst.size,
                        mtimeMs: lst.mtimeMs,
                        ...preview,
                    };
                }
                return {
                    exists: true,
                    size: lst.size,
                    mtimeMs: lst.mtimeMs,
                    messageCount: null,
                    tailMessages: [],
                    truncated: false,
                };
            } catch {
                return { exists: false, size: 0, mtimeMs: 0, messageCount: null, tailMessages: [], truncated: false };
            }
        };

        const [local, remote] = await Promise.all([
            inspectFile(localAbs),
            inspectFile(savedAbs),
        ]);

        return {
            ok: true,
            path: conflictPath,
            savedPath: cleanSavedPath,
            kind,
            local,
            remote,
        };
    }

    async resolveConflict({ conflictPath, savedPath = null, resolution } = {}) {
        this._assertInitialized();
        if (resolution !== 'keep-local' && resolution !== 'keep-remote' && resolution !== 'keep-both') {
            throw new Error('Invalid conflict resolution: must be keep-local, keep-remote, or keep-both');
        }
        if (typeof conflictPath !== 'string' || !isAllowedRelPath(conflictPath, { includeSecrets: true })) {
            throw new Error('Invalid conflictPath');
        }

        const { cleanSavedPath, savedAbs } = this._validateConflictSavedPath(conflictPath, savedPath);

        // Gather all known vector clocks from matching conflict records so the resolved
        // version strictly dominates BOTH local and remote histories (no re-conflict loop!).
        const prev = this.getEntry(conflictPath);
        let mergedConflictVc = normalizeVC(prev?.vc || {});
        for (const item of this._state.conflicts) {
            if (!item || item.path !== conflictPath) {
                continue;
            }
            if (cleanSavedPath && item.savedPath && item.savedPath !== cleanSavedPath) {
                continue;
            }
            if (item.localVc) {
                mergedConflictVc = mergeVC(mergedConflictVc, item.localVc);
            }
            if (item.remoteVc) {
                mergedConflictVc = mergeVC(mergedConflictVc, item.remoteVc);
            }
        }

        const myId = this._identity.deviceId;
        const resolvedVc = incrementVC(mergedConflictVc, myId);
        const safetySnapshot = this.beginBackupSnapshot({
            reason: `Conflict resolved (${resolution})`,
            strategy: 'conflict-resolve',
        });

        let keptCopyPath = null;
        if (resolution === 'keep-remote') {
            if (!savedAbs) {
                throw new Error('savedPath is required for keep-remote resolution');
            }
            const { buf, mtimeMs } = await readRegularFileNoFollow(savedAbs);
            const sha = sha256Hex(buf);
            await this.writeFileAtomic(conflictPath, buf, {
                expectedSha256: sha,
                mtimeMs,
                includeSecrets: OPT_IN_FILES_SET.has(conflictPath),
                filterDeviceSettings: conflictPath === 'settings.json' && Boolean(this._state.settings.filterDeviceSettings),
                backupExisting: true,
                backupSnapshot: safetySnapshot,
                vc: resolvedVc,
                updatedBy: myId,
            });
            await retryTransientFsOp(() => fsp.unlink(savedAbs)).catch(() => {});
        } else if (resolution === 'keep-local') {
            if (savedAbs) {
                await this._recordSnapshotFile(safetySnapshot, savedAbs, cleanSavedPath, 'deleted');
                await retryTransientFsOp(() => fsp.unlink(savedAbs)).catch(() => {});
            }
            const currentSha = prev && !prev.deleted
                ? prev.sha256
                : await this.getFileHashIfExists(conflictPath, {
                    includeSecrets: OPT_IN_FILES_SET.has(conflictPath),
                    filterDeviceSettings: conflictPath === 'settings.json' && Boolean(this._state.settings.filterDeviceSettings),
                });
            if (currentSha) {
                await this.applyEntryMetadata(conflictPath, {
                    sha256: currentSha,
                    deleted: false,
                    vc: resolvedVc,
                    updatedBy: myId,
                });
            }
        } else if (resolution === 'keep-both') {
            if (!savedAbs) {
                throw new Error('savedPath is required for keep-both resolution');
            }
            if (!conflictPath.includes('/')) {
                throw new Error('Keep Both is not supported for singleton root files; choose Keep Mine or Keep Theirs');
            }
            const { buf, mtimeMs } = await readRegularFileNoFollow(savedAbs);
            const sha = sha256Hex(buf);
            const segments = conflictPath.split('/');
            const baseName = segments[segments.length - 1];
            const ext = path.extname(baseName);
            const stem = ext ? baseName.slice(0, -ext.length) : baseName;
            const stamp = formatCompactTimestamp(new Date());
            let copyName = `${stem} (copy ${stamp})${ext}`;
            let copyRel = [...segments.slice(0, -1), copyName].join('/');
            if (!isAllowedRelPath(copyRel, { includeSecrets: OPT_IN_FILES_SET.has(conflictPath) })) {
                throw new Error('Cannot derive a valid synced sibling path for keep-both');
            }
            try {
                const existingCopyAbs = resolveSafePath(this.dataRoot, copyRel);
                await fsp.lstat(existingCopyAbs);
                copyName = `${stem} (copy ${stamp}-${crypto.randomUUID().slice(0, 6)})${ext}`;
                copyRel = [...segments.slice(0, -1), copyName].join('/');
            } catch {
                // Name is available
            }
            await this.writeFileAtomic(copyRel, buf, {
                expectedSha256: sha,
                mtimeMs,
                includeSecrets: false,
                filterDeviceSettings: false,
                backupExisting: false,
                backupSnapshot: safetySnapshot,
                vc: incrementVC({}, myId),
                updatedBy: myId,
            });
            await this._recordSnapshotFile(safetySnapshot, savedAbs, cleanSavedPath, 'deleted');
            await retryTransientFsOp(() => fsp.unlink(savedAbs)).catch(() => {});
            keptCopyPath = copyRel;
            await this._registerKeptGroupChat(conflictPath, copyRel, safetySnapshot);

            const currentSha = prev && !prev.deleted
                ? prev.sha256
                : await this.getFileHashIfExists(conflictPath, {
                    includeSecrets: OPT_IN_FILES_SET.has(conflictPath),
                    filterDeviceSettings: conflictPath === 'settings.json' && Boolean(this._state.settings.filterDeviceSettings),
                });
            if (currentSha) {
                await this.applyEntryMetadata(conflictPath, {
                    sha256: currentSha,
                    deleted: false,
                    vc: resolvedVc,
                    updatedBy: myId,
                });
            }
        }

        const snapshotMeta = await this.finalizeBackupSnapshot(safetySnapshot, { prune: true });

        await this.withLock(async () => {
            this._state.conflicts = this._state.conflicts.filter((item) => {
                if (!item || item.path !== conflictPath) {
                    return true;
                }
                if (cleanSavedPath && item.savedPath && item.savedPath !== cleanSavedPath) {
                    return true;
                }
                return false;
            });
            await this._saveStateUnlocked();
        });

        return {
            ok: true,
            path: conflictPath,
            resolution,
            keptCopyPath,
            backupSnapshotId: snapshotMeta?.id || null,
            remainingConflicts: this.getConflicts().length,
        };
    }
}
