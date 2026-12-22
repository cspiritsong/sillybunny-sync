import fs from 'node:fs';
import path from 'node:path';
import {
    DEFAULT_SYNC_PORT,
    DEFAULT_DISCOVERY_PORT,
    STATE_DIR_NAME,
} from '../src/constants.js';
import { SyncStore } from '../src/store.js';
import { PeerServer } from '../src/peer-server.js';
import { LanDiscovery } from '../src/discovery.js';
import { AutoSyncController } from '../src/auto-sync.js';
import { createLocalApiHandler } from '../src/local-api.js';

const MAX_PLUGIN_BODY_BYTES = 64 * 1024;

export const info = {
    id: 'sillybunny-sync',
    name: 'SillyBunny Sync',
    description: 'Zero-cloud peer-to-peer local and tailnet sync between SillyBunny instances.',
};

let activeState = null;

function parseConfiguredPort(raw, fallback = DEFAULT_SYNC_PORT) {
    if (raw === undefined || raw === null || raw === '') {
        return fallback;
    }
    const parsed = Number(raw);
    if (Number.isInteger(parsed) && parsed >= 0 && parsed <= 65535) {
        return parsed;
    }
    return fallback;
}

function hasPairedPeersOnDisk(dataRoot) {
    try {
        const peersPath = path.join(dataRoot, STATE_DIR_NAME, 'peers.json');
        const raw = fs.readFileSync(peersPath, 'utf8');
        const parsed = JSON.parse(raw);
        if (
            parsed &&
            typeof parsed === 'object' &&
            parsed.peers &&
            typeof parsed.peers === 'object' &&
            !Array.isArray(parsed.peers)
        ) {
            return Object.keys(parsed.peers).length > 0;
        }
    } catch {
        // No peers.json yet or unreadable; remain dormant
    }
    return false;
}

function sameDirectory(dirA, dirB) {
    const resolvedA = path.resolve(dirA);
    const resolvedB = path.resolve(dirB);
    if (resolvedA === resolvedB) {
        return true;
    }
    try {
        return fs.realpathSync(resolvedA) === fs.realpathSync(resolvedB);
    } catch {
        return false;
    }
}

function sendResponse(res, statusCode, body) {
    if (res.writableEnded) {
        return;
    }
    if (typeof res.setHeader === 'function') {
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('X-Content-Type-Options', 'nosniff');
    }
    if (typeof res.status === 'function' && typeof res.json === 'function') {
        res.status(statusCode).json(body);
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

async function readRequestBody(req) {
    if (req.body !== undefined && req.body !== null) {
        if (typeof req.body === 'object' && !Array.isArray(req.body)) {
            return req.body;
        }
        if (typeof req.body === 'string') {
            const trimmed = req.body.trim();
            if (!trimmed) {
                return {};
            }
            const parsed = JSON.parse(trimmed);
            if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
                throw new Error('Request body must be a JSON object');
            }
            return parsed;
        }
        throw new Error('Request body must be a JSON object');
    }

    if (typeof req.on !== 'function' || req.readableEnded) {
        return {};
    }

    return new Promise((resolve, reject) => {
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
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            total += buf.length;
            if (total > MAX_PLUGIN_BODY_BYTES) {
                fail(Object.assign(new Error('Payload too large'), { status: 413 }));
                return;
            }
            chunks.push(buf);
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
                if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
                    reject(Object.assign(new Error('Request body must be a JSON object'), { status: 400 }));
                    return;
                }
                resolve(parsed);
            } catch {
                reject(Object.assign(new Error('Invalid JSON body'), { status: 400 }));
            }
        });

        req.on('error', () => {
            fail(Object.assign(new Error('Request stream error'), { status: 400 }));
        });
    });
}

function checkRequestAccess(req, configuredDataRoot, requireAdmin) {
    const reqUserRoot = req?.user?.directories?.root;
    if (typeof reqUserRoot === 'string' && reqUserRoot.trim()) {
        if (!sameDirectory(reqUserRoot.trim(), configuredDataRoot)) {
            return {
                ok: false,
                status: 403,
                body: { error: 'Sync plugin is scoped to a single account folder.' },
            };
        }
    }

    if (requireAdmin && req?.user?.profile && req.user.profile.admin === false) {
        return {
            ok: false,
            status: 403,
            body: { error: 'Administrator privileges are required for this action.' },
        };
    }

    return { ok: true };
}

async function stopComponents({ autoSync, discovery, peerServer }) {
    if (autoSync) {
        try {
            autoSync.stop();
        } catch {
            // Ignore shutdown errors
        }
    }
    if (discovery) {
        try {
            await discovery.stop();
        } catch {
            // Ignore shutdown errors
        }
    }
    if (peerServer) {
        try {
            await peerServer.stop();
        } catch {
            // Ignore shutdown errors
        }
    }
}

function resolveConfiguredDataRoot() {
    if (typeof process.env.SBSYNC_DATA_DIR === 'string' && process.env.SBSYNC_DATA_DIR.trim()) {
        return path.resolve(process.env.SBSYNC_DATA_DIR.trim());
    }
    const baseDataRoot = (typeof globalThis.DATA_ROOT === 'string' && globalThis.DATA_ROOT.trim())
        ? path.resolve(globalThis.DATA_ROOT.trim())
        : path.resolve(process.cwd(), 'data');
    const rawHandle = (typeof process.env.SBSYNC_USER_HANDLE === 'string')
        ? process.env.SBSYNC_USER_HANDLE.trim()
        : '';
    const safeHandle = /^[0-9a-zA-Z_-]{1,64}$/.test(rawHandle)
        ? rawHandle
        : 'default-user';
    const resolved = path.resolve(baseDataRoot, safeHandle);
    const rel = path.relative(baseDataRoot, resolved);
    if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
        return path.resolve(baseDataRoot, 'default-user');
    }
    return resolved;
}

export async function init(router) {
    if (!router || typeof router.get !== 'function' || typeof router.post !== 'function' || typeof router.delete !== 'function') {
        throw new TypeError('Express-compatible router is required');
    }

    await exit();

    const configuredDataRoot = resolveConfiguredDataRoot();
    const syncHost = process.env.SBSYNC_HOST || '0.0.0.0';
    const syncPort = parseConfiguredPort(process.env.SBSYNC_PORT, DEFAULT_SYNC_PORT);
    const discoveryPort = parseConfiguredPort(
        process.env.SBSYNC_DISCOVERY_PORT,
        DEFAULT_DISCOVERY_PORT,
    );
    const discoveryEnabled = process.env.SBSYNC_DISCOVERY !== '0';

    const state = {
        configuredDataRoot,
        syncHost,
        syncPort,
        discoveryPort,
        discoveryEnabled,
        store: null,
        peerServer: null,
        discovery: null,
        autoSync: null,
        apiHandler: null,
        startPromise: null,
    };
    activeState = state;

    const ensureStarted = async () => {
        if (state.store && state.peerServer) {
            return state;
        }
        if (!state.startPromise) {
            state.startPromise = (async () => {
                let store = null;
                let peerServer = null;
                let discovery = null;
                let autoSync = null;
                try {
                    store = new SyncStore({
                        dataRoot: state.configuredDataRoot,
                    });
                    await store.init();

                    peerServer = new PeerServer({
                        store,
                        host: state.syncHost,
                        port: state.syncPort,
                    });
                    await peerServer.start();

                    discovery = new LanDiscovery({
                        store,
                        port: state.discoveryPort,
                        getSyncPort: () => peerServer.getAddress()?.port ?? peerServer.port,
                        isPairOpen: () => Boolean(peerServer.getActiveInvite()),
                        onPairedPeerSeen: ({ peerId, host, port }) => {
                            if (autoSync) {
                                return autoSync.handlePeerSeen({ peerId, host, port });
                            }
                            return undefined;
                        },
                    });

                    autoSync = new AutoSyncController({
                        store,
                        discovery,
                    });

                    if (state.discoveryEnabled) {
                        await discovery.start();
                    }
                    autoSync.start();

                    if (activeState !== state) {
                        await stopComponents({ autoSync, discovery, peerServer });
                        return state;
                    }

                    state.store = store;
                    state.peerServer = peerServer;
                    state.discovery = discovery;
                    state.autoSync = autoSync;
                    return state;
                } catch (err) {
                    await stopComponents({ autoSync, discovery, peerServer });
                    throw err;
                }
            })().catch((err) => {
                state.startPromise = null;
                throw err;
            });
        }
        return state.startPromise;
    };

    const apiHandler = createLocalApiHandler({
        getStore: async () => {
            const started = await ensureStarted();
            return started.store;
        },
        getPeerServer: async () => {
            const started = await ensureStarted();
            return started.peerServer;
        },
        getDiscovery: async () => {
            const started = await ensureStarted();
            return started.discovery;
        },
        getAutoSync: async () => {
            const started = await ensureStarted();
            return started.autoSync;
        },
    });
    state.apiHandler = apiHandler;

    const mountRoute = (method, subPathBuilder, { requireAdmin = false } = {}) => async (req, res) => {
        const access = checkRequestAccess(req, state.configuredDataRoot, requireAdmin);
        if (!access.ok) {
            sendResponse(res, access.status, access.body);
            return;
        }

        let body = {};
        if (method !== 'GET' && method !== 'HEAD') {
            try {
                body = await readRequestBody(req);
            } catch (err) {
                const status = typeof err?.status === 'number' ? err.status : 400;
                sendResponse(res, status, { error: err?.message || 'Invalid request body' });
                return;
            }
        }

        const subPath = typeof subPathBuilder === 'function' ? subPathBuilder(req) : subPathBuilder;
        try {
            const result = await apiHandler(method, subPath, body, { req, res });
            sendResponse(res, result.status, result.body);
        } catch {
            sendResponse(res, 500, { error: 'Internal server error' });
        }
    };

    router.get('/status', mountRoute('GET', '/status', { requireAdmin: false }));
    router.post('/discover', mountRoute('POST', '/discover', { requireAdmin: false }));
    router.post('/activity', mountRoute('POST', '/activity', { requireAdmin: false }));
    router.get('/invite', mountRoute('GET', '/invite', { requireAdmin: false }));
    router.post('/invite', mountRoute('POST', '/invite', { requireAdmin: true }));
    router.delete('/invite', mountRoute('DELETE', '/invite', { requireAdmin: true }));
    router.post('/pair', mountRoute('POST', '/pair', { requireAdmin: true }));
    router.post('/pair-request', mountRoute('POST', '/pair-request', { requireAdmin: true }));
    router.delete('/pair-request/:requestId', mountRoute('DELETE', (req) => {
        const requestId = req?.params?.requestId;
        return typeof requestId === 'string'
            ? `/pair-request/${encodeURIComponent(requestId)}`
            : (req?.path || '/pair-request/');
    }, { requireAdmin: true }));
    router.post('/pair-requests/:requestId/respond', mountRoute('POST', (req) => {
        const requestId = req?.params?.requestId;
        return typeof requestId === 'string'
            ? `/pair-requests/${encodeURIComponent(requestId)}/respond`
            : (req?.path || '/pair-requests/');
    }, { requireAdmin: true }));
    router.post('/peers/mode', mountRoute('POST', '/peers/mode', { requireAdmin: true }));
    router.post('/peers/remove', mountRoute('POST', '/peers/remove', { requireAdmin: true }));
    router.post('/peers/check', mountRoute('POST', '/peers/check', { requireAdmin: false }));
    router.post('/peers/ping', mountRoute('POST', '/peers/ping', { requireAdmin: false }));
    router.delete('/peers/:peerId', mountRoute('DELETE', (req) => {
        const peerId = req?.params?.peerId;
        return typeof peerId === 'string'
            ? `/peers/${encodeURIComponent(peerId)}`
            : (req?.path || '/peers/');
    }, { requireAdmin: true }));
    router.post('/sync', mountRoute('POST', '/sync', { requireAdmin: true }));
    router.post('/sync/cancel', mountRoute('POST', '/sync/cancel', { requireAdmin: true }));
    router.post('/settings', mountRoute('POST', '/settings', { requireAdmin: true }));
    router.post('/backups/create', mountRoute('POST', '/backups/create', { requireAdmin: true }));
    router.post('/backups/restore', mountRoute('POST', '/backups/restore', { requireAdmin: true }));
    router.delete('/backups/:snapshotId', mountRoute('DELETE', (req) => {
        const snapshotId = req?.params?.snapshotId;
        return typeof snapshotId === 'string'
            ? `/backups/${encodeURIComponent(snapshotId)}`
            : (req?.path || '/backups/');
    }, { requireAdmin: true }));
    router.post('/conflicts/preview', mountRoute('POST', '/conflicts/preview', { requireAdmin: false }));
    router.post('/conflicts/resolve', mountRoute('POST', '/conflicts/resolve', { requireAdmin: true }));

    const autostartEnv = process.env.SBSYNC_AUTOSTART;
    const shouldAutostart = autostartEnv === '1'
        || (autostartEnv !== '0' && hasPairedPeersOnDisk(configuredDataRoot));
    if (shouldAutostart) {
        await ensureStarted();
    }
}

export async function exit() {
    const state = activeState;
    activeState = null;
    if (!state) {
        return;
    }
    if (state.startPromise) {
        await state.startPromise.catch(() => {});
    }
    const { apiHandler, autoSync, discovery, peerServer } = state;
    state.apiHandler = null;
    state.autoSync = null;
    state.discovery = null;
    state.peerServer = null;
    state.store = null;
    if (apiHandler && typeof apiHandler.cleanup === 'function') {
        try {
            apiHandler.cleanup();
        } catch {
            // Ignore shutdown errors
        }
    }
    await stopComponents({ autoSync, discovery, peerServer });
}
