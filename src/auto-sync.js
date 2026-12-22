import fs from 'node:fs';
import path from 'node:path';
import {
    DEFAULT_AUTO_SYNC_INTERVAL_MS,
    AUTO_SYNC_DEBOUNCE_MS,
    AUTO_SYNC_MAX_BACKOFF_MS,
    SYNC_DIRS,
    SYNC_FILES,
    EXCLUDED_DIR_NAMES,
    EXCLUDED_FILE_PATTERNS,
    STATE_DIR_NAME,
} from './constants.js';
import {
    validateHost,
    validatePort,
} from './crypto.js';
import {
    syncWithPeer,
    verifyPeerAtAddress,
} from './peer-client.js';

const PERIODIC_TICK_MS = 10_000;
const RESUME_DEBOUNCE_MS = 1_000;
const INITIAL_BACKOFF_MS = 30_000;
const SELF_WRITE_SUPPRESS_MS = 1_500;
const MAX_DIRECTORY_WATCHERS = 512;
const CONTROL_CHARS_GLOBAL_RE = /[\x00-\x1f\x7f]/g;
const SYNC_DIRS_SET = new Set(SYNC_DIRS);
const SYNC_FILES_SET = new Set(SYNC_FILES);

function sanitizeReason(raw) {
    if (typeof raw !== 'string') {
        return '';
    }
    return raw.replace(CONTROL_CHARS_GLOBAL_RE, ' ').trim().slice(0, 120);
}

function sanitizeErrorMessage(raw, fallback = 'Auto-sync failed') {
    if (typeof raw !== 'string') {
        return fallback;
    }
    const clean = raw.replace(CONTROL_CHARS_GLOBAL_RE, ' ').trim().slice(0, 200);
    return clean || fallback;
}

function shouldIgnoreWatchedFilename(filename) {
    if (typeof filename !== 'string' || !filename) {
        return false;
    }
    const normalized = filename.replace(/\\/g, '/');
    const parts = normalized.split('/').filter(Boolean);
    if (parts.length === 0) {
        return false;
    }
    for (const part of parts) {
        if (EXCLUDED_DIR_NAMES.has(part) || part === STATE_DIR_NAME || part.startsWith('.sb-sync')) {
            return true;
        }
    }
    const baseName = parts[parts.length - 1];
    for (const pattern of EXCLUDED_FILE_PATTERNS) {
        if (pattern.test(baseName)) {
            return true;
        }
    }
    return false;
}

export class AutoSyncController {
    constructor({
        store,
        discovery = null,
        syncFn = syncWithPeer,
        verifyPeerFn = verifyPeerAtAddress,
        debounceMs = AUTO_SYNC_DEBOUNCE_MS,
        resumeDelayMs = RESUME_DEBOUNCE_MS,
        tickMs = PERIODIC_TICK_MS,
        initialBackoffMs = INITIAL_BACKOFF_MS,
        maxBackoffMs = AUTO_SYNC_MAX_BACKOFF_MS,
    } = {}) {
        if (!store) {
            throw new Error('store is required');
        }
        this.store = store;
        this.discovery = discovery;
        this.syncFn = syncFn;
        this.verifyPeerFn = verifyPeerFn;
        this.debounceMs = (typeof debounceMs === 'number' && Number.isFinite(debounceMs) && debounceMs >= 0)
            ? debounceMs
            : AUTO_SYNC_DEBOUNCE_MS;
        this.resumeDelayMs = (typeof resumeDelayMs === 'number' && Number.isFinite(resumeDelayMs) && resumeDelayMs >= 0)
            ? resumeDelayMs
            : RESUME_DEBOUNCE_MS;
        this.tickMs = (typeof tickMs === 'number' && Number.isFinite(tickMs) && tickMs >= 10)
            ? tickMs
            : PERIODIC_TICK_MS;
        this.initialBackoffMs = (
            typeof initialBackoffMs === 'number' &&
            Number.isFinite(initialBackoffMs) &&
            initialBackoffMs >= 0
        )
            ? initialBackoffMs
            : INITIAL_BACKOFF_MS;
        this.maxBackoffMs = (typeof maxBackoffMs === 'number' && Number.isFinite(maxBackoffMs) && maxBackoffMs >= 0)
            ? maxBackoffMs
            : AUTO_SYNC_MAX_BACKOFF_MS;

        this.running = false;
        this.activity = {
            busy: false,
            reason: '',
            updatedAt: Date.now(),
        };
        this._deferredSync = false;
        this.peerBackoffs = new Map();

        this._runningPeers = new Set();
        this._verifyingPeers = new Map();
        this._lastPeerAttemptAt = new Map();
        this._lastAutoSyncAt = null;
        this._lastError = null;

        this._tickTimer = null;
        this._debounceTimer = null;
        this._resumeTimer = null;
        this._peerDebounceTimers = new Map();
        this._watchers = new Map();
        this._suppressWatchUntil = 0;
    }

    _getSettingsSafe() {
        try {
            return this.store.getSettings();
        } catch {
            return null;
        }
    }

    _isAutoSyncEnabled() {
        const settings = this._getSettingsSafe();
        return Boolean(settings && settings.autoSync);
    }

    setActivity({ busy, reason = '' } = {}) {
        const wasBusy = Boolean(this.activity.busy);
        const nextBusy = Boolean(busy);
        this.activity = {
            busy: nextBusy,
            reason: sanitizeReason(reason),
            updatedAt: Date.now(),
        };

        if (nextBusy) {
            if (this._resumeTimer) {
                clearTimeout(this._resumeTimer);
                this._resumeTimer = null;
            }
        } else if (wasBusy && !nextBusy && this._deferredSync) {
            if (this._isAutoSyncEnabled()) {
                this._scheduleResumeSync();
            } else {
                this._deferredSync = false;
            }
        }

        return this.getActivity();
    }

    getActivity() {
        return {
            busy: Boolean(this.activity.busy),
            reason: this.activity.reason,
            updatedAt: this.activity.updatedAt,
        };
    }

    _scheduleResumeSync() {
        if (this._resumeTimer) {
            clearTimeout(this._resumeTimer);
        }
        this._resumeTimer = setTimeout(() => {
            this._resumeTimer = null;
            if (!this.activity.busy && this._isAutoSyncEnabled()) {
                this.runAutoSyncPass().catch(() => {});
            }
        }, this.resumeDelayMs);
        if (typeof this._resumeTimer.unref === 'function') {
            this._resumeTimer.unref();
        }
    }

    _schedulePeerSync(peerId) {
        const existing = this._peerDebounceTimers.get(peerId);
        if (existing) {
            clearTimeout(existing);
        }
        const timer = setTimeout(() => {
            this._peerDebounceTimers.delete(peerId);
            this.runAutoSyncPass({ peerId }).catch(() => {});
        }, this.debounceMs);
        if (typeof timer.unref === 'function') {
            timer.unref();
        }
        this._peerDebounceTimers.set(peerId, timer);
    }

    notifyLocalChange() {
        if (!this._isAutoSyncEnabled()) {
            return false;
        }
        if (this.activity.busy) {
            this._deferredSync = true;
            return true;
        }
        if (this._debounceTimer) {
            clearTimeout(this._debounceTimer);
        }
        this._debounceTimer = setTimeout(() => {
            this._debounceTimer = null;
            this.runAutoSyncPass().catch(() => {});
        }, this.debounceMs);
        if (typeof this._debounceTimer.unref === 'function') {
            this._debounceTimer.unref();
        }
        return true;
    }

    _attachWatcher(targetPath, { expectFile = false, tryRecursive = false, rootWatcher = false } = {}) {
        const resolved = path.resolve(targetPath);
        if (this._watchers.has(resolved) || this._watchers.size >= MAX_DIRECTORY_WATCHERS) {
            return false;
        }
        let stat;
        try {
            stat = fs.lstatSync(resolved);
        } catch {
            return false;
        }
        if (stat.isSymbolicLink()) {
            return false;
        }
        if (expectFile ? !stat.isFile() : !stat.isDirectory()) {
            return false;
        }

        const onEvent = (_eventType, filename) => {
            if (!this.running) {
                return;
            }
            const cleanName = typeof filename === 'string' ? filename : '';
            if (rootWatcher) {
                if (!cleanName) {
                    return;
                }
                const top = cleanName.replace(/\\/g, '/').split('/').filter(Boolean)[0] || '';
                if (!SYNC_DIRS_SET.has(top) && !SYNC_FILES_SET.has(top)) {
                    return;
                }
                if (SYNC_DIRS_SET.has(top)) {
                    this._watchDirectoryTree(path.join(resolved, top));
                } else if (SYNC_FILES_SET.has(top)) {
                    this._attachWatcher(path.join(resolved, top), { expectFile: true });
                }
            } else {
                if (shouldIgnoreWatchedFilename(cleanName)) {
                    return;
                }
                // Dynamically watch newly created subdirectories (e.g. chats/<NewCharacter>/) on non-recursive platforms.
                if (!expectFile && !tryRecursive && cleanName) {
                    const childPath = path.join(resolved, cleanName);
                    if (!this._watchers.has(path.resolve(childPath))) {
                        try {
                            const childStat = fs.lstatSync(childPath);
                            if (!childStat.isSymbolicLink() && childStat.isDirectory()) {
                                this._watchDirectoryTree(childPath);
                            }
                        } catch {
                            // File removed or transient rename
                        }
                    }
                }
            }
            if (this._runningPeers.size > 0 || Date.now() < this._suppressWatchUntil) {
                return;
            }
            this.notifyLocalChange();
        };

        let usedRecursive = false;
        const onWatcherError = (watcher) => {
            if (this._watchers.get(resolved) === watcher) {
                this._watchers.delete(resolved);
            }
            try {
                watcher.close();
            } catch {
                // Ignore watcher close errors
            }
        };
        if (tryRecursive && !expectFile) {
            try {
                const watcher = fs.watch(resolved, { persistent: false, recursive: true }, onEvent);
                watcher.on('error', () => onWatcherError(watcher));
                this._watchers.set(resolved, watcher);
                usedRecursive = true;
            } catch {
                usedRecursive = false;
            }
        }

        if (!usedRecursive) {
            try {
                const watcher = fs.watch(resolved, { persistent: false }, onEvent);
                watcher.on('error', () => onWatcherError(watcher));
                this._watchers.set(resolved, watcher);
            } catch {
                return false;
            }
        }
        return usedRecursive;
    }

    _watchDirectoryTree(dirPath, depth = 0) {
        if (depth > 8 || this._watchers.size >= MAX_DIRECTORY_WATCHERS) {
            return;
        }
        const supportsNativeRecursive = process.platform === 'darwin' || process.platform === 'win32';
        const usedRecursive = this._attachWatcher(dirPath, {
            expectFile: false,
            tryRecursive: supportsNativeRecursive,
        });
        if (usedRecursive) {
            return;
        }
        let entries;
        try {
            entries = fs.readdirSync(dirPath, { withFileTypes: true });
        } catch {
            return;
        }
        for (const entry of entries) {
            if (this._watchers.size >= MAX_DIRECTORY_WATCHERS) {
                break;
            }
            if (!entry.isDirectory() || entry.isSymbolicLink()) {
                continue;
            }
            if (EXCLUDED_DIR_NAMES.has(entry.name) || entry.name === STATE_DIR_NAME || entry.name.startsWith('.sb-sync')) {
                continue;
            }
            this._watchDirectoryTree(path.join(dirPath, entry.name), depth + 1);
        }
    }

    _startWatchers() {
        const dataRoot = this.store.dataRoot;
        if (typeof dataRoot !== 'string' || !dataRoot) {
            return;
        }

        // Watch dataRoot itself so folders/files created after boot (e.g. first chat) are picked up dynamically.
        this._attachWatcher(dataRoot, { expectFile: false, tryRecursive: false, rootWatcher: true });

        for (const dirName of SYNC_DIRS) {
            this._watchDirectoryTree(path.join(dataRoot, dirName), 0);
        }
        for (const fileName of SYNC_FILES) {
            this._attachWatcher(path.join(dataRoot, fileName), { expectFile: true });
        }
    }

    async _onPeriodicTick() {
        if (!this.running) {
            return;
        }
        const settings = this._getSettingsSafe();
        if (!settings || !settings.autoSync) {
            return;
        }

        let peers;
        let lastSyncMap;
        try {
            peers = this.store.getPeers();
            lastSyncMap = this.store.getLastSync();
        } catch {
            return;
        }
        if (!Array.isArray(peers) || peers.length === 0) {
            return;
        }

        const intervalMs = (
            typeof settings.autoSyncIntervalMs === 'number' &&
            Number.isFinite(settings.autoSyncIntervalMs) &&
            settings.autoSyncIntervalMs > 0
        )
            ? settings.autoSyncIntervalMs
            : DEFAULT_AUTO_SYNC_INTERVAL_MS;
        const now = Date.now();

        for (const peer of peers) {
            if (peer.initialSyncDone === false) {
                continue;
            }
            const peerId = peer.deviceId;
            const lastSyncIso = lastSyncMap?.[peerId]?.at;
            const parsedLastSync = typeof lastSyncIso === 'string' ? Date.parse(lastSyncIso) : 0;
            const lastAttempt = this._lastPeerAttemptAt.get(peerId) || 0;
            const lastActivityMs = Math.max(
                Number.isFinite(parsedLastSync) ? parsedLastSync : 0,
                lastAttempt,
            );
            if ((now - lastActivityMs) < intervalMs) {
                continue;
            }
            if (this.activity.busy) {
                this._deferredSync = true;
                return;
            }
            await this.runAutoSyncPass({ peerId });
        }
    }

    start() {
        if (this.running) {
            return;
        }
        this.running = true;
        this._startWatchers();
        this._tickTimer = setInterval(() => {
            this._onPeriodicTick().catch(() => {});
        }, this.tickMs);
        if (typeof this._tickTimer.unref === 'function') {
            this._tickTimer.unref();
        }
    }

    stop() {
        this.running = false;
        if (this._tickTimer) {
            clearInterval(this._tickTimer);
            this._tickTimer = null;
        }
        if (this._debounceTimer) {
            clearTimeout(this._debounceTimer);
            this._debounceTimer = null;
        }
        if (this._resumeTimer) {
            clearTimeout(this._resumeTimer);
            this._resumeTimer = null;
        }
        for (const timer of this._peerDebounceTimers.values()) {
            clearTimeout(timer);
        }
        this._peerDebounceTimers.clear();

        for (const watcher of this._watchers.values()) {
            try {
                watcher.close();
            } catch {
                // Ignore watcher close errors
            }
        }
        this._watchers.clear();
    }

    async handlePeerSeen({ peerId, host, port } = {}) {
        if (typeof peerId !== 'string' || !peerId) {
            return { verified: false, reason: 'unknown_peer' };
        }

        let peer;
        try {
            peer = this.store.getPeer(peerId);
        } catch {
            return { verified: false, reason: 'unknown_peer' };
        }
        if (!peer) {
            return { verified: false, reason: 'unknown_peer' };
        }

        let cleanHost;
        let cleanPort;
        try {
            cleanHost = validateHost(host);
            cleanPort = validatePort(port);
        } catch {
            return { verified: false, reason: 'invalid_address' };
        }

        if (this._verifyingPeers.has(peerId)) {
            return this._verifyingPeers.get(peerId);
        }

        const flight = (async () => {
            let verified = false;
            try {
                verified = Boolean(await this.verifyPeerFn({
                    store: this.store,
                    peerId,
                    host: cleanHost,
                    port: cleanPort,
                }));
            } catch {
                verified = false;
            }

            if (!verified) {
                return { verified: false, reason: 'verification_failed' };
            }

            const currentPeer = this.store.getPeer(peerId);
            if (!currentPeer) {
                return { verified: false, reason: 'unknown_peer' };
            }

            let addressUpdated = false;
            if (currentPeer.host !== cleanHost || currentPeer.port !== cleanPort) {
                await this.store.updatePeerAddress(peerId, {
                    host: cleanHost,
                    port: cleanPort,
                });
                addressUpdated = true;
            }

            this.peerBackoffs.delete(peerId);

            if (this._isAutoSyncEnabled() && currentPeer.initialSyncDone !== false) {
                if (this.activity.busy) {
                    this._deferredSync = true;
                } else {
                    this._schedulePeerSync(peerId);
                }
            }

            return { verified: true, addressUpdated };
        })().finally(() => {
            this._verifyingPeers.delete(peerId);
        });

        this._verifyingPeers.set(peerId, flight);
        return flight;
    }

    async runAutoSyncPass({ peerId, force = false } = {}) {
        if (!force && !this._isAutoSyncEnabled()) {
            return { skipped: 'disabled', results: [] };
        }

        if (this.activity.busy) {
            this._deferredSync = true;
            return { skipped: 'busy', results: [] };
        }

        let allPeers;
        try {
            allPeers = this.store.getPeers();
        } catch {
            return { skipped: 'store_unavailable', results: [] };
        }

        let targetPeers;
        if (peerId !== undefined && peerId !== null) {
            const match = allPeers.find((p) => p.deviceId === peerId);
            targetPeers = match ? [match] : [];
            if (allPeers.length <= 1) {
                this._deferredSync = false;
            }
        } else {
            targetPeers = allPeers;
            this._deferredSync = false;
            if (this._debounceTimer) {
                clearTimeout(this._debounceTimer);
                this._debounceTimer = null;
            }
        }

        if (targetPeers.length === 0) {
            return { skipped: 'no_peers', results: [] };
        }

        const results = [];
        for (const peer of targetPeers) {
            const id = peer.deviceId;
            if (peer.initialSyncDone === false) {
                results.push({ peerId: id, skipped: 'awaiting_initial_sync' });
                continue;
            }
            if (this.activity.busy) {
                this._deferredSync = true;
                results.push({ peerId: id, skipped: 'busy' });
                continue;
            }
            if (this._runningPeers.has(id)) {
                results.push({ peerId: id, skipped: 'running' });
                continue;
            }

            const now = Date.now();
            const existingBackoff = this.peerBackoffs.get(id);
            if (existingBackoff && now < existingBackoff.nextRetryAt) {
                results.push({
                    peerId: id,
                    skipped: 'backoff',
                    nextRetryAt: existingBackoff.nextRetryAt,
                });
                continue;
            }

            this._runningPeers.add(id);
            this._lastPeerAttemptAt.set(id, now);
            try {
                const syncResult = await this.syncFn({
                    store: this.store,
                    peerId: id,
                    dryRun: false,
                });
                this.peerBackoffs.delete(id);
                this._lastAutoSyncAt = new Date().toISOString();
                this._lastError = null;
                const pulledPaths = Array.isArray(syncResult?.pulledPaths)
                    ? [...syncResult.pulledPaths]
                    : (Array.isArray(syncResult?.pulled) ? [...syncResult.pulled] : []);
                const deletedLocalCount = Number(syncResult?.summary?.deletedLocal) || 0;
                const conflictsCount = Number(syncResult?.summary?.conflicts) || 0;
                if (pulledPaths.length > 0 || deletedLocalCount > 0 || conflictsCount > 0) {
                    this._suppressWatchUntil = Date.now() + SELF_WRITE_SUPPRESS_MS;
                }
                results.push({
                    peerId: id,
                    ok: true,
                    summary: syncResult?.summary || null,
                    pulledPaths,
                });
            } catch (err) {
                if (err?.message === 'Sync already in progress for this peer') {
                    results.push({ peerId: id, skipped: 'running' });
                } else {
                    const message = sanitizeErrorMessage(err?.message);
                    const prev = this.peerBackoffs.get(id);
                    const failures = (prev?.failures || 0) + 1;
                    const backoffMs = Math.min(
                        this.initialBackoffMs * (2 ** (failures - 1)),
                        this.maxBackoffMs,
                    );
                    const nextRetryAt = Date.now() + backoffMs;
                    this.peerBackoffs.set(id, {
                        failures,
                        backoffMs,
                        nextRetryAt,
                        lastError: message,
                    });
                    this._lastError = message;
                    results.push({
                        peerId: id,
                        ok: false,
                        error: message,
                        backoffMs,
                        nextRetryAt,
                    });
                }
            } finally {
                this._runningPeers.delete(id);
                this._lastPeerAttemptAt.set(id, Date.now());
            }
        }

        return { skipped: null, results };
    }

    getStatus() {
        const peerBackoffs = {};
        for (const [peerId, entry] of this.peerBackoffs.entries()) {
            peerBackoffs[peerId] = {
                failures: entry.failures,
                backoffMs: entry.backoffMs,
                nextRetryAt: entry.nextRetryAt,
                lastError: entry.lastError,
            };
        }
        return {
            enabled: this._isAutoSyncEnabled(),
            running: this.running,
            busy: Boolean(this.activity.busy),
            busyReason: this.activity.reason,
            deferredSync: Boolean(this._deferredSync),
            runningPeers: Array.from(this._runningPeers),
            lastAutoSyncAt: this._lastAutoSyncAt,
            lastError: this._lastError,
            peerBackoffs,
        };
    }
}
