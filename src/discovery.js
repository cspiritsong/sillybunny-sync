import dgram from 'node:dgram';
import os from 'node:os';
import {
    PROTOCOL_VERSION,
    DEFAULT_DISCOVERY_PORT,
    DISCOVERY_MULTICAST_ADDR,
    DISCOVERY_INTERVAL_MS,
    DISCOVERY_TTL_MS,
    RPC_MAX_SKEW_MS,
} from './constants.js';
import {
    validateHost,
    validatePort,
} from './crypto.js';

const MAX_BEACON_BYTES = 1024;
const MAX_DISCOVERED_PEERS = 64;
const DEFAULT_PAIRED_SEEN_COOLDOWN_MS = 10_000;
const DEVICE_ID_RE = /^[0-9a-f]{16}$/i;
const CONTROL_CHARS_GLOBAL_RE = /[\x00-\x1f\x7f]/g;

function parseIpv4ToUint32(ip) {
    if (typeof ip !== 'string') {
        return null;
    }
    const parts = ip.split('.');
    if (parts.length !== 4) {
        return null;
    }
    let acc = 0;
    for (const part of parts) {
        if (!/^\d{1,3}$/.test(part)) {
            return null;
        }
        const n = Number(part);
        if (!Number.isInteger(n) || n < 0 || n > 255) {
            return null;
        }
        acc = ((acc << 8) | n) >>> 0;
    }
    return acc;
}

function uint32ToIpv4(num) {
    return [
        (num >>> 24) & 255,
        (num >>> 16) & 255,
        (num >>> 8) & 255,
        num & 255,
    ].join('.');
}

export function isPrivateLanIpv4(ip) {
    const num = parseIpv4ToUint32(ip);
    if (num === null) {
        return false;
    }
    const a = (num >>> 24) & 255;
    const b = (num >>> 16) & 255;
    if (a === 10) {
        return true;
    }
    if (a === 172 && b >= 16 && b <= 31) {
        return true;
    }
    if (a === 192 && b === 168) {
        return true;
    }
    return false;
}

export function computeSubnetBroadcast(address, netmask) {
    const ipNum = parseIpv4ToUint32(address);
    const maskNum = parseIpv4ToUint32(netmask);
    if (ipNum === null || maskNum === null || maskNum === 0 || maskNum === 0xffffffff) {
        return null;
    }
    const bcast = (ipNum | (~maskNum >>> 0)) >>> 0;
    return uint32ToIpv4(bcast);
}

function sanitizeLabel(rawName, fallback, maxLen = 64) {
    if (typeof rawName !== 'string') {
        return fallback;
    }
    const clean = rawName.replace(CONTROL_CHARS_GLOBAL_RE, '').trim().slice(0, maxLen);
    return clean || fallback;
}

function sanitizeNonNegInt(raw) {
    if (typeof raw !== 'number' || !Number.isFinite(raw) || raw < 0) {
        return null;
    }
    return Math.floor(raw);
}

function sanitizeErrorMessage(err, fallback) {
    const raw = typeof err?.message === 'string' ? err.message : '';
    const clean = raw.replace(CONTROL_CHARS_GLOBAL_RE, ' ').trim().slice(0, 200);
    return clean || fallback;
}

function invokeCallbackSafely(fn, arg) {
    if (typeof fn !== 'function') {
        return;
    }
    try {
        const result = fn(arg);
        if (result && typeof result.catch === 'function') {
            result.catch(() => {});
        }
    } catch {
        // Ignore listener errors
    }
}

export class LanDiscovery {
    constructor({
        store,
        getSyncPort,
        isPairOpen,
        onPeerDiscovered,
        onPairedPeerSeen,
        multicastAddr = DISCOVERY_MULTICAST_ADDR,
        port = DEFAULT_DISCOVERY_PORT,
        intervalMs = DISCOVERY_INTERVAL_MS,
        ttlMs = DISCOVERY_TTL_MS,
        loopback = false,
        pairedSeenCooldownMs = DEFAULT_PAIRED_SEEN_COOLDOWN_MS,
    } = {}) {
        if (!store) {
            throw new Error('store is required');
        }
        this.store = store;
        this.getSyncPort = typeof getSyncPort === 'function' ? getSyncPort : null;
        this.isPairOpen = typeof isPairOpen === 'function' ? isPairOpen : null;
        this.onPeerDiscovered = typeof onPeerDiscovered === 'function' ? onPeerDiscovered : null;
        this.onPairedPeerSeen = typeof onPairedPeerSeen === 'function' ? onPairedPeerSeen : null;
        this.multicastAddr = (typeof multicastAddr === 'string' && multicastAddr.trim())
            ? multicastAddr.trim()
            : DISCOVERY_MULTICAST_ADDR;
        this.port = (typeof port === 'number' && Number.isInteger(port) && port >= 0 && port <= 65535)
            ? port
            : DEFAULT_DISCOVERY_PORT;
        this.intervalMs = (typeof intervalMs === 'number' && Number.isFinite(intervalMs) && intervalMs >= 10)
            ? intervalMs
            : DISCOVERY_INTERVAL_MS;
        this.ttlMs = (typeof ttlMs === 'number' && Number.isFinite(ttlMs) && ttlMs > 0)
            ? ttlMs
            : DISCOVERY_TTL_MS;
        this.loopback = Boolean(loopback);
        this.pairedSeenCooldownMs = (
            typeof pairedSeenCooldownMs === 'number' &&
            Number.isFinite(pairedSeenCooldownMs) &&
            pairedSeenCooldownMs >= 0
        )
            ? pairedSeenCooldownMs
            : DEFAULT_PAIRED_SEEN_COOLDOWN_MS;

        this.socket = null;
        this.boundPort = null;
        this.running = false;
        this.available = false;
        this.lastError = null;
        this.discovered = new Map();

        this._announceTimer = null;
        this._pruneTimer = null;
        this._lastPairedSeenAt = new Map();
        this._multicastJoined = false;
        this._broadcastEnabled = false;
        this._startSeq = 0;
    }

    _getLanInterfaces() {
        let ifaces;
        try {
            ifaces = os.networkInterfaces();
        } catch {
            return [];
        }
        const seen = new Set();
        const lan = [];
        const other = [];
        for (const entries of Object.values(ifaces)) {
            if (!Array.isArray(entries)) {
                continue;
            }
            for (const entry of entries) {
                if (!entry) {
                    continue;
                }
                const isIpv4 = entry.family === 'IPv4' || entry.family === 4;
                if (!isIpv4 || typeof entry.address !== 'string' || !entry.address) {
                    continue;
                }
                if (entry.internal) {
                    continue;
                }
                if (seen.has(entry.address)) {
                    continue;
                }
                seen.add(entry.address);
                const info = {
                    address: entry.address,
                    netmask: typeof entry.netmask === 'string' ? entry.netmask : '',
                    broadcast: computeSubnetBroadcast(entry.address, entry.netmask),
                };
                if (isPrivateLanIpv4(entry.address)) {
                    lan.push(info);
                } else {
                    other.push(info);
                }
            }
        }
        return lan.length > 0 ? lan : other;
    }

    _getMulticastInterfaceAddresses() {
        const lan = this._getLanInterfaces().map((item) => item.address);
        if (this.loopback && !lan.includes('127.0.0.1')) {
            lan.push('127.0.0.1');
        }
        return lan;
    }

    _pruneExpired(now = Date.now()) {
        for (const [key, entry] of this.discovered.entries()) {
            if (!entry || typeof entry.lastSeenAt !== 'number' || (now - entry.lastSeenAt) > this.ttlMs) {
                this.discovered.delete(key);
            }
        }
    }

    async start() {
        if (this.running && this.socket) {
            return this.getStatus();
        }

        const seq = ++this._startSeq;
        let socket;
        try {
            socket = dgram.createSocket({ type: 'udp4', reuseAddr: true });
        } catch (err) {
            this.socket = null;
            this.boundPort = null;
            this.running = false;
            this.available = false;
            this.lastError = sanitizeErrorMessage(err, 'Failed to create UDP socket');
            return this.getStatus();
        }

        const bindResult = await new Promise((resolve) => {
            let settled = false;
            const finish = (outcome) => {
                if (!settled) {
                    settled = true;
                    resolve(outcome);
                }
            };

            const onError = (err) => {
                socket.off('listening', onListening);
                finish({ ok: false, error: err });
            };
            const onListening = () => {
                socket.off('error', onError);
                finish({ ok: true, error: null });
            };

            socket.once('error', onError);
            socket.once('listening', onListening);

            try {
                socket.bind(this.port);
            } catch (err) {
                socket.off('error', onError);
                socket.off('listening', onListening);
                finish({ ok: false, error: err });
            }
        });

        if (seq !== this._startSeq) {
            try {
                socket.close();
            } catch {
                // Ignore close errors after cancelled start
            }
            return this.getStatus();
        }

        if (!bindResult.ok) {
            try {
                socket.close();
            } catch {
                // Ignore close errors after failed bind
            }
            this.socket = null;
            this.boundPort = null;
            this.running = false;
            this.available = false;
            this._multicastJoined = false;
            this._broadcastEnabled = false;
            this.lastError = sanitizeErrorMessage(bindResult.error, 'UDP discovery bind failed');
            return this.getStatus();
        }

        socket.on('error', (err) => {
            this.lastError = sanitizeErrorMessage(err, 'UDP discovery socket error');
        });
        socket.on('message', (msgBuf, rinfo) => {
            this.handleMessage(msgBuf, rinfo);
        });

        this.socket = socket;
        try {
            const addr = socket.address();
            this.boundPort = (addr && typeof addr === 'object' && typeof addr.port === 'number')
                ? addr.port
                : this.port;
        } catch {
            this.boundPort = this.port;
        }

        let broadcastEnabled = false;
        try {
            socket.setBroadcast(true);
            broadcastEnabled = true;
        } catch {
            broadcastEnabled = false;
        }
        this._broadcastEnabled = broadcastEnabled;

        try {
            socket.setMulticastTTL(1);
        } catch {
            // Best-effort TTL configuration
        }

        try {
            socket.setMulticastLoopback(this.loopback);
        } catch {
            // Best-effort loopback configuration
        }

        const lanIfaces = this._getLanInterfaces();
        if (this.loopback) {
            try {
                socket.setMulticastInterface('127.0.0.1');
            } catch {
                // Best-effort loopback multicast interface
            }
        } else if (lanIfaces.length > 0) {
            try {
                socket.setMulticastInterface(lanIfaces[0].address);
            } catch {
                // Best-effort primary LAN multicast interface
            }
        }

        let joinedAny = false;
        let multicastError = null;
        const ifaceAddrs = this._getMulticastInterfaceAddresses();
        for (const ifaceAddr of ifaceAddrs) {
            try {
                socket.addMembership(this.multicastAddr, ifaceAddr);
                joinedAny = true;
            } catch (err) {
                multicastError = err;
            }
        }
        if (!joinedAny) {
            try {
                socket.addMembership(this.multicastAddr);
                joinedAny = true;
            } catch (err) {
                multicastError = err;
            }
        }

        this._multicastJoined = joinedAny;
        this.running = true;
        if (joinedAny) {
            this.available = true;
            this.lastError = null;
        } else {
            this.available = false;
            this.lastError = sanitizeErrorMessage(
                multicastError,
                'UDP multicast membership unavailable',
            );
        }

        this._announceTimer = setInterval(() => {
            this.announceNow();
        }, this.intervalMs);
        if (typeof this._announceTimer.unref === 'function') {
            this._announceTimer.unref();
        }

        const pruneIntervalMs = Math.max(500, Math.min(this.ttlMs, 10_000));
        this._pruneTimer = setInterval(() => {
            this._pruneExpired();
        }, pruneIntervalMs);
        if (typeof this._pruneTimer.unref === 'function') {
            this._pruneTimer.unref();
        }

        this.announceNow();
        return this.getStatus();
    }

    async stop() {
        this._startSeq += 1;
        this.running = false;
        this.available = false;
        this._multicastJoined = false;
        this._broadcastEnabled = false;
        this.boundPort = null;
        this._lastPairedSeenAt.clear();

        if (this._announceTimer) {
            clearInterval(this._announceTimer);
            this._announceTimer = null;
        }
        if (this._pruneTimer) {
            clearInterval(this._pruneTimer);
            this._pruneTimer = null;
        }

        const socket = this.socket;
        this.socket = null;
        if (!socket) {
            return;
        }

        await new Promise((resolve) => {
            try {
                socket.close(() => resolve());
            } catch {
                resolve();
            }
        });
    }

    announceNow() {
        if (!this.socket || !this.running) {
            return false;
        }

        let identity;
        try {
            identity = this.store.getIdentity();
        } catch {
            return false;
        }
        if (!identity || typeof identity.deviceId !== 'string' || !DEVICE_ID_RE.test(identity.deviceId)) {
            return false;
        }

        const rawSyncPort = this.getSyncPort ? this.getSyncPort() : null;
        let syncPort;
        try {
            syncPort = validatePort(rawSyncPort);
        } catch {
            return false;
        }

        let pairOpen = false;
        if (this.isPairOpen) {
            try {
                pairOpen = Boolean(this.isPairOpen());
            } catch {
                pairOpen = false;
            }
        }

        // Privacy-preserving beacon: broadcast ONLY masked display name + generic OS/form factor.
        // Never broadcast hardware models, personal hostnames, or library file counts/sizes on open Wi-Fi.
        const beacon = {
            p: PROTOCOL_VERSION,
            id: identity.deviceId.toLowerCase(),
            name: sanitizeLabel(identity.deviceName, identity.deviceId.toLowerCase(), 64),
            port: syncPort,
            pair: pairOpen,
            os: sanitizeLabel(identity.osLabel, '', 32),
            ff: sanitizeLabel(identity.formFactor, '', 24),
            ts: Date.now(),
        };

        const payload = Buffer.from(JSON.stringify(beacon), 'utf8');
        if (payload.length > MAX_BEACON_BYTES) {
            return false;
        }

        const targetPort = this.port > 0 ? this.port : this.boundPort;
        if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
            return false;
        }

        let sentAny = false;
        const lanIfaces = this.loopback ? [] : this._getLanInterfaces();

        if (this._multicastJoined) {
            const mcastTargets = this.loopback
                ? ['127.0.0.1']
                : (lanIfaces.length > 0 ? lanIfaces.map((item) => item.address) : [null]);

            let okCount = 0;
            let lastMcastErr = null;
            for (const ifaceAddr of mcastTargets) {
                try {
                    if (ifaceAddr) {
                        this.socket.setMulticastInterface(ifaceAddr);
                    }
                    this.socket.send(payload, 0, payload.length, targetPort, this.multicastAddr, (err) => {
                        if (err) {
                            lastMcastErr = err;
                            if (okCount === 0) {
                                this.lastError = sanitizeErrorMessage(err, 'UDP multicast send failed');
                            }
                        } else {
                            okCount += 1;
                            this.lastError = null;
                        }
                    });
                    sentAny = true;
                } catch (err) {
                    lastMcastErr = err;
                }
            }
            if (!sentAny && lastMcastErr) {
                this.lastError = sanitizeErrorMessage(lastMcastErr, 'UDP multicast send failed');
            }
        }

        if (this._broadcastEnabled && !this.loopback) {
            const bcastAddrs = new Set();
            for (const iface of lanIfaces) {
                if (iface.broadcast) {
                    bcastAddrs.add(iface.broadcast);
                }
            }
            if (bcastAddrs.size === 0) {
                bcastAddrs.add('255.255.255.255');
            }
            for (const bcastAddr of bcastAddrs) {
                try {
                    this.socket.send(payload, 0, payload.length, targetPort, bcastAddr, (err) => {
                        if (!err) {
                            this.lastError = null;
                        }
                    });
                    sentAny = true;
                } catch {
                    // Best-effort broadcast fallback
                }
            }
        } else if (this.loopback && !this._multicastJoined) {
            try {
                this.socket.send(payload, 0, payload.length, targetPort, '127.0.0.1', () => {
                    // Best-effort loopback fallback
                });
                sentAny = true;
            } catch {
                // Best-effort loopback fallback
            }
        }

        return sentAny;
    }

    handleMessage(msgBuf, rinfo) {
        let buf;
        if (Buffer.isBuffer(msgBuf)) {
            buf = msgBuf;
        } else if (msgBuf instanceof Uint8Array) {
            buf = Buffer.from(msgBuf);
        } else if (typeof msgBuf === 'string') {
            buf = Buffer.from(msgBuf, 'utf8');
        } else {
            return null;
        }

        if (buf.length === 0 || buf.length > MAX_BEACON_BYTES) {
            return null;
        }

        if (!rinfo || typeof rinfo.address !== 'string' || !rinfo.address) {
            return null;
        }
        const rawAddr = rinfo.address.startsWith('::ffff:')
            ? rinfo.address.slice(7)
            : rinfo.address;
        let cleanAddr;
        try {
            cleanAddr = validateHost(rawAddr);
        } catch {
            return null;
        }

        let msg;
        try {
            msg = JSON.parse(buf.toString('utf8'));
        } catch {
            return null;
        }
        if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
            return null;
        }

        if (msg.p !== PROTOCOL_VERSION) {
            return null;
        }

        if (typeof msg.id !== 'string' || !DEVICE_ID_RE.test(msg.id)) {
            return null;
        }
        const deviceId = msg.id.toLowerCase();

        let myId;
        try {
            myId = this.store.getIdentity().deviceId;
        } catch {
            return null;
        }
        if (typeof myId === 'string' && deviceId === myId.toLowerCase()) {
            return null;
        }

        if (
            typeof msg.port !== 'number' ||
            !Number.isInteger(msg.port) ||
            msg.port < 1 ||
            msg.port > 65535
        ) {
            return null;
        }
        let port;
        try {
            port = validatePort(msg.port);
        } catch {
            return null;
        }

        if (typeof msg.ts !== 'number' || !Number.isFinite(msg.ts)) {
            return null;
        }
        const now = Date.now();
        if (Math.abs(now - msg.ts) > RPC_MAX_SKEW_MS) {
            return null;
        }

        const deviceName = sanitizeLabel(msg.name, deviceId, 64);

        const record = {
            deviceId,
            deviceName,
            host: cleanAddr,
            port,
            pairOpen: Boolean(msg.pair),
            osLabel: sanitizeLabel(msg.os, '', 32),
            formFactor: sanitizeLabel(msg.ff, '', 24),
            lastSeenAt: now,
        };

        this._pruneExpired(now);
        if (this.discovered.has(deviceId)) {
            this.discovered.delete(deviceId);
        }
        this.discovered.set(deviceId, record);

        while (this.discovered.size > MAX_DISCOVERED_PEERS) {
            let oldestKey = null;
            let oldestTs = Infinity;
            for (const [key, entry] of this.discovered.entries()) {
                const ts = typeof entry?.lastSeenAt === 'number' ? entry.lastSeenAt : 0;
                if (ts < oldestTs) {
                    oldestTs = ts;
                    oldestKey = key;
                }
            }
            if (oldestKey === null) {
                break;
            }
            this.discovered.delete(oldestKey);
        }

        invokeCallbackSafely(this.onPeerDiscovered, { ...record });

        let pairedPeer = null;
        try {
            pairedPeer = this.store.getPeer(deviceId);
        } catch {
            pairedPeer = null;
        }

        if (pairedPeer && this.onPairedPeerSeen) {
            const hasPrev = this._lastPairedSeenAt.has(deviceId);
            const lastSeenNotified = hasPrev ? this._lastPairedSeenAt.get(deviceId) : 0;
            if (!hasPrev || (now - lastSeenNotified) >= this.pairedSeenCooldownMs) {
                this._lastPairedSeenAt.set(deviceId, now);
                if (this._lastPairedSeenAt.size > MAX_DISCOVERED_PEERS * 2) {
                    const firstKey = this._lastPairedSeenAt.keys().next().value;
                    if (firstKey !== undefined) {
                        this._lastPairedSeenAt.delete(firstKey);
                    }
                }
                invokeCallbackSafely(this.onPairedPeerSeen, {
                    peerId: deviceId,
                    host: cleanAddr,
                    port,
                });
            }
        }

        return { ...record };
    }

    getDiscoveredPeers() {
        this._pruneExpired();
        const peers = [];
        for (const entry of this.discovered.values()) {
            let isPaired = false;
            try {
                isPaired = Boolean(this.store.getPeer(entry.deviceId));
            } catch {
                isPaired = false;
            }
            peers.push({
                deviceId: entry.deviceId,
                deviceName: entry.deviceName,
                host: entry.host,
                port: entry.port,
                pairOpen: Boolean(entry.pairOpen),
                osLabel: entry.osLabel || '',
                formFactor: entry.formFactor || '',
                lastSeenAt: entry.lastSeenAt,
                isPaired,
            });
        }
        peers.sort((left, right) => {
            const nameDiff = left.deviceName.localeCompare(right.deviceName);
            if (nameDiff !== 0) {
                return nameDiff;
            }
            return left.deviceId.localeCompare(right.deviceId);
        });
        return peers;
    }

    getStatus() {
        this._pruneExpired();
        return {
            running: this.running,
            available: this.available,
            port: this.boundPort ?? this.port,
            multicastAddr: this.multicastAddr,
            discoveredCount: this.discovered.size,
            lastError: this.lastError,
        };
    }
}
