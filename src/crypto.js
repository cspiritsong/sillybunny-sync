import crypto from 'node:crypto';
import {
    PROTOCOL_VERSION,
    RPC_MAX_SKEW_MS,
    MAX_NONCE_CACHE,
} from './constants.js';

const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const CROCKFORD_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const HEX_RE = /^[0-9a-f]+$/i;
const FP_RE = /^[0-9a-f]{16}$/i;
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;
const PORT_STR_RE = /^\d+$/;
const HOSTNAME_RE = /^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$/;
const IPV6_CHARS_RE = /^[0-9a-fA-F:.]+$/;
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;
const CONTROL_CHARS_GLOBAL_RE = /[\x00-\x1f\x7f]/g;
const SHORT_CODE_SEP_RE = /^[0-9A-Za-z]{4}[\s-]+[0-9A-Za-z]{4}$/;
const SHORT_CODE_CROCKFORD_RE = /^[0-9A-HJKMNP-TV-Z]{8}$/i;

const BINARY_FRAME_MAGIC = Buffer.from('SBB1', 'ascii');
const MAX_BINARY_HEADER_BYTES = 64 * 1024;
const MAX_INVITE_HOSTS = 8;

export function decodeStrictBase64(value, { allowEmpty = false } = {}) {
    if (typeof value !== 'string') {
        throw new TypeError('Base64 value must be a string');
    }
    if (value.length === 0) {
        if (allowEmpty) {
            return Buffer.alloc(0);
        }
        throw new Error('Base64 value must not be empty');
    }
    if (value.length % 4 !== 0 || !BASE64_RE.test(value)) {
        throw new Error('Invalid base64 encoding');
    }
    const buf = Buffer.from(value, 'base64');
    if (buf.toString('base64') !== value) {
        throw new Error('Non-canonical base64 encoding');
    }
    return buf;
}

function validateX25519PublicKey(publicKeySpkiBase64) {
    const der = decodeStrictBase64(publicKeySpkiBase64);
    if (der.length !== 44 || !der.subarray(0, 12).equals(X25519_SPKI_PREFIX)) {
        throw new Error('Invalid X25519 SPKI public key');
    }
    let keyObj;
    try {
        keyObj = crypto.createPublicKey({
            key: der,
            format: 'der',
            type: 'spki',
        });
    } catch {
        throw new Error('Invalid X25519 SPKI public key');
    }
    if (keyObj.type !== 'public' || (keyObj.asymmetricKeyType && keyObj.asymmetricKeyType !== 'x25519')) {
        throw new Error('Public key must be X25519');
    }
    return { der, keyObj };
}

function validateX25519PrivateKey(privateKeyPkcs8Base64) {
    const der = decodeStrictBase64(privateKeyPkcs8Base64);
    let keyObj;
    try {
        keyObj = crypto.createPrivateKey({
            key: der,
            format: 'der',
            type: 'pkcs8',
        });
    } catch {
        throw new Error('Invalid X25519 PKCS8 private key');
    }
    if (keyObj.type !== 'private' || (keyObj.asymmetricKeyType && keyObj.asymmetricKeyType !== 'x25519')) {
        throw new Error('Private key must be X25519');
    }
    return { der, keyObj };
}

export function validateHost(rawHost) {
    if (typeof rawHost !== 'string' || rawHost.length === 0 || rawHost.length > 253) {
        throw new Error('Invalid host');
    }
    if (/[\s/?#@\\]/.test(rawHost) || CONTROL_CHARS_RE.test(rawHost) || rawHost.includes('://')) {
        throw new Error('Invalid host characters');
    }
    let inner = rawHost;
    const bracketed = rawHost.startsWith('[') && rawHost.endsWith(']');
    if (bracketed) {
        inner = rawHost.slice(1, -1);
    }
    if (!inner || inner.includes('[') || inner.includes(']')) {
        throw new Error('Invalid host brackets');
    }
    const colonCount = (inner.match(/:/g) || []).length;
    if (colonCount === 1) {
        throw new Error('Host must not include scheme or port');
    }
    if (colonCount >= 2) {
        if (!IPV6_CHARS_RE.test(inner)) {
            throw new Error('Invalid IPv6 host');
        }
        try {
            const parsed = new URL(`http://[${inner}]:80/`);
            if (!parsed.hostname) {
                throw new Error('Invalid IPv6 host');
            }
        } catch {
            throw new Error('Invalid IPv6 host');
        }
        return inner;
    }
    if (bracketed || inner.includes('..') || !HOSTNAME_RE.test(inner)) {
        throw new Error('Invalid hostname or IPv4 address');
    }
    try {
        const parsed = new URL(`http://${inner}:80/`);
        if (!parsed.hostname) {
            throw new Error('Invalid host');
        }
    } catch {
        throw new Error('Invalid host');
    }
    return inner;
}

export function validatePort(rawPort) {
    let portNum;
    if (typeof rawPort === 'number') {
        portNum = rawPort;
    } else if (typeof rawPort === 'string' && PORT_STR_RE.test(rawPort)) {
        portNum = Number(rawPort);
    } else {
        throw new Error('Invalid port');
    }
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        throw new Error('Port out of range');
    }
    return portNum;
}

export function sha256Hex(input) {
    if (typeof input !== 'string' && !Buffer.isBuffer(input) && !(input instanceof Uint8Array)) {
        throw new TypeError('sha256Hex input must be a Buffer, Uint8Array, or string');
    }
    return crypto.createHash('sha256').update(input).digest('hex');
}

export function computeDeviceId(publicKeySpkiBase64) {
    const { der } = validateX25519PublicKey(publicKeySpkiBase64);
    return sha256Hex(der).slice(0, 16);
}

export function generateIdentity(deviceName) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519', {
        publicKeyEncoding: {
            type: 'spki',
            format: 'der',
        },
        privateKeyEncoding: {
            type: 'pkcs8',
            format: 'der',
        },
    });
    const publicKeyBase64 = publicKey.toString('base64');
    const privateKeyBase64 = privateKey.toString('base64');
    const deviceId = computeDeviceId(publicKeyBase64);
    const cleanName = (typeof deviceName === 'string' && deviceName.trim())
        ? deviceName.trim().replace(CONTROL_CHARS_GLOBAL_RE, '').slice(0, 64)
        : 'SillyBunny Device';
    return {
        deviceId,
        deviceName: cleanName || 'SillyBunny Device',
        publicKey: publicKeyBase64,
        privateKey: privateKeyBase64,
        createdAt: new Date().toISOString(),
    };
}

export function generatePairSecret() {
    const secret = crypto.randomBytes(24).toString('hex');
    const codeBytes = crypto.randomBytes(8);
    let rawCode = '';
    for (let i = 0; i < 8; i += 1) {
        rawCode += CROCKFORD_ALPHABET[codeBytes[i] & 31];
    }
    const shortCode = `${rawCode.slice(0, 4)}-${rawCode.slice(4, 8)}`;
    return { secret, shortCode };
}

export function normalizePairSecret(input) {
    if (typeof input !== 'string') {
        return '';
    }
    const trimmed = input.trim();
    if (!trimmed) {
        return '';
    }
    if (SHORT_CODE_SEP_RE.test(trimmed) || SHORT_CODE_CROCKFORD_RE.test(trimmed)) {
        return trimmed.replace(/[\s-]+/g, '').toUpperCase();
    }
    return trimmed.toLowerCase();
}

export function computePairProof(
    secret,
    role,
    serverDeviceId,
    serverPublicKey,
    clientDeviceId,
    clientPublicKey,
    clientNonce,
) {
    const normalizedSecret = normalizePairSecret(secret);
    if (!normalizedSecret) {
        throw new Error('Pair secret is required');
    }
    const fields = [
        role,
        serverDeviceId,
        serverPublicKey,
        clientDeviceId,
        clientPublicKey,
        clientNonce,
    ];
    if (fields.some((field) => typeof field !== 'string' || field.length === 0)) {
        throw new Error('All pair proof fields must be non-empty strings');
    }
    const message = JSON.stringify([
        PROTOCOL_VERSION,
        role,
        serverDeviceId,
        serverPublicKey,
        clientDeviceId,
        clientPublicKey,
        clientNonce,
    ]);
    return crypto
        .createHmac('sha256', Buffer.from(normalizedSecret, 'utf8'))
        .update(message, 'utf8')
        .digest('hex');
}

export function computeSasCode(
    serverDeviceId,
    serverPublicKey,
    clientDeviceId,
    clientPublicKey,
    serverNonce,
    clientNonce,
) {
    const fields = [
        serverDeviceId,
        serverPublicKey,
        clientDeviceId,
        clientPublicKey,
        serverNonce,
        clientNonce,
    ];
    if (fields.some((field) => typeof field !== 'string' || field.length === 0)) {
        throw new Error('All SAS code fields must be non-empty strings');
    }
    const message = JSON.stringify([
        'sbsync-sas-v1',
        serverDeviceId,
        serverPublicKey,
        clientDeviceId,
        clientPublicKey,
        serverNonce,
        clientNonce,
    ]);
    const digest = crypto.createHash('sha256').update(message, 'utf8').digest();
    const raw = String(digest.readUInt32BE(0) % 1_000_000).padStart(6, '0');
    const formatted = `${raw.slice(0, 3)} ${raw.slice(3, 6)}`;
    return { raw, formatted };
}

export function computePairAcceptConfirm(
    sessionKeyBase64,
    requestId,
    serverDeviceId,
    clientDeviceId,
    serverNonce,
    clientNonce,
) {
    const key = decodeStrictBase64(sessionKeyBase64);
    if (key.length !== 32) {
        throw new Error('Session key must be 32 bytes');
    }
    const fields = [
        requestId,
        serverDeviceId,
        clientDeviceId,
        serverNonce,
        clientNonce,
    ];
    if (fields.some((field) => typeof field !== 'string' || field.length === 0)) {
        throw new Error('All pair accept confirm fields must be non-empty strings');
    }
    const message = JSON.stringify([
        'sbsync-accept-v1',
        requestId,
        serverDeviceId,
        clientDeviceId,
        serverNonce,
        clientNonce,
    ]);
    return crypto
        .createHmac('sha256', key)
        .update(message, 'utf8')
        .digest('hex');
}

export function verifyHexMac(expectedHex, actualHex) {
    if (typeof expectedHex !== 'string' || typeof actualHex !== 'string') {
        return false;
    }
    if (
        expectedHex.length === 0 ||
        expectedHex.length % 2 !== 0 ||
        expectedHex.length !== actualHex.length
    ) {
        return false;
    }
    if (!HEX_RE.test(expectedHex) || !HEX_RE.test(actualHex)) {
        return false;
    }
    const expectedBuf = Buffer.from(expectedHex, 'hex');
    const actualBuf = Buffer.from(actualHex, 'hex');
    if (expectedBuf.length === 0 || expectedBuf.length !== actualBuf.length) {
        return false;
    }
    return crypto.timingSafeEqual(expectedBuf, actualBuf);
}

export function derivePairKey(myPrivateKeyBase64, peerPublicKeyBase64, secret, idA, idB) {
    const normalizedSecret = normalizePairSecret(secret);
    if (!normalizedSecret) {
        throw new Error('Pair secret is required');
    }
    if (typeof idA !== 'string' || !idA || typeof idB !== 'string' || !idB) {
        throw new Error('Both device IDs are required');
    }
    const { keyObj: privateKey } = validateX25519PrivateKey(myPrivateKeyBase64);
    const { keyObj: publicKey } = validateX25519PublicKey(peerPublicKeyBase64);
    const sharedSecret = crypto.diffieHellman({ privateKey, publicKey });
    if (sharedSecret.length !== 32 || sharedSecret.every((byte) => byte === 0)) {
        throw new Error('Invalid ECDH shared secret');
    }
    const salt = Buffer.from(sha256Hex(normalizedSecret), 'hex');
    const info = Buffer.from(`sbsync-v1|${[idA, idB].sort().join('|')}`, 'utf8');
    return Buffer.from(crypto.hkdfSync('sha256', sharedSecret, salt, info, 32)).toString('base64');
}

export function encryptEnvelope(keyBase64, { from, to, ts, reqNonce, payload }) {
    const key = decodeStrictBase64(keyBase64);
    if (key.length !== 32) {
        throw new Error('Encryption key must be 32 bytes');
    }
    if (typeof from !== 'string' || !from || typeof to !== 'string' || !to) {
        throw new Error('Envelope from and to are required');
    }
    const timestamp = ts === undefined ? Date.now() : ts;
    if (typeof timestamp !== 'number' || !Number.isFinite(timestamp)) {
        throw new Error('Invalid envelope timestamp');
    }
    const boundReqNonce = reqNonce ? String(reqNonce) : '';
    const nonceBuf = crypto.randomBytes(12);
    const nonce = nonceBuf.toString('base64');
    const aad = JSON.stringify([PROTOCOL_VERSION, from, to, timestamp, boundReqNonce]);
    const serialized = JSON.stringify(payload);
    if (serialized === undefined) {
        throw new Error('Envelope payload must be JSON-serializable');
    }
    const cipher = crypto.createCipheriv('aes-256-gcm', key, nonceBuf, { authTagLength: 16 });
    cipher.setAAD(Buffer.from(aad, 'utf8'));
    const ctBuf = Buffer.concat([
        cipher.update(Buffer.from(serialized, 'utf8')),
        cipher.final(),
    ]);
    const tagBuf = cipher.getAuthTag();
    return {
        v: 1,
        from,
        to,
        ts: timestamp,
        nonce,
        reqNonce: boundReqNonce,
        ct: ctBuf.toString('base64'),
        tag: tagBuf.toString('base64'),
    };
}

export function decryptEnvelope(keyBase64, envelope, expectedTo, expectedReqNonce) {
    const key = decodeStrictBase64(keyBase64);
    if (key.length !== 32) {
        throw new Error('Decryption key must be 32 bytes');
    }
    if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
        throw new Error('Invalid envelope');
    }
    if (envelope.v !== 1) {
        throw new Error('Unsupported envelope version');
    }
    if (typeof envelope.from !== 'string' || !envelope.from) {
        throw new Error('Invalid envelope sender');
    }
    if (typeof envelope.to !== 'string' || !envelope.to) {
        throw new Error('Invalid envelope recipient');
    }
    if (typeof expectedTo !== 'string' || !expectedTo || envelope.to !== expectedTo) {
        throw new Error('Envelope recipient mismatch');
    }
    if (typeof envelope.ts !== 'number' || !Number.isFinite(envelope.ts)) {
        throw new Error('Invalid envelope timestamp');
    }
    if (Math.abs(Date.now() - envelope.ts) > RPC_MAX_SKEW_MS) {
        throw new Error('Envelope timestamp skew exceeded');
    }
    if (typeof envelope.nonce !== 'string' || !envelope.nonce) {
        throw new Error('Invalid envelope nonce');
    }
    if (envelope.reqNonce !== undefined && typeof envelope.reqNonce !== 'string') {
        throw new Error('Invalid envelope reqNonce');
    }
    const boundReqNonce = envelope.reqNonce || '';
    if (expectedReqNonce !== undefined && boundReqNonce !== expectedReqNonce) {
        throw new Error('Envelope reqNonce mismatch');
    }
    if (typeof envelope.ct !== 'string' || typeof envelope.tag !== 'string') {
        throw new Error('Invalid envelope ciphertext');
    }
    const nonceBuf = decodeStrictBase64(envelope.nonce);
    if (nonceBuf.length !== 12) {
        throw new Error('Invalid AES-GCM nonce length');
    }
    const tagBuf = decodeStrictBase64(envelope.tag);
    if (tagBuf.length !== 16) {
        throw new Error('Invalid AES-GCM tag length');
    }
    const ctBuf = decodeStrictBase64(envelope.ct, { allowEmpty: true });
    const aad = JSON.stringify([PROTOCOL_VERSION, envelope.from, envelope.to, envelope.ts, boundReqNonce]);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonceBuf, { authTagLength: 16 });
    decipher.setAAD(Buffer.from(aad, 'utf8'));
    decipher.setAuthTag(tagBuf);
    const plaintextBuf = Buffer.concat([decipher.update(ctBuf), decipher.final()]);
    return JSON.parse(plaintextBuf.toString('utf8'));
}

/**
 * Encrypts a raw binary payload + JSON metadata without base64 bloat.
 * Frame layout:
 *   [0..4)  magic 'SBB1'
 *   [4..8)  uint32BE outerHeaderLen (UTF-8 JSON: { v, from, to, ts, nonce, reqNonce })
 *   [8..8+L) outerHeaderBytes (used as AAD; contains no file path or content metadata)
 *   [8+L .. 20+L) 12-byte IV
 *   [20+L .. 36+L) 16-byte AES-256-GCM authTag
 *   [36+L .. end) ciphertext of: [4-byte uint32BE metaLen][meta UTF-8 JSON][raw body bytes]
 * Encrypting `meta` inside the ciphertext keeps filenames and file metadata confidential on the wire.
 */
export function encryptBinaryFrame(keyBase64, { from, to, ts, reqNonce, meta = {}, bodyBuffer = Buffer.alloc(0) }) {
    const key = decodeStrictBase64(keyBase64);
    if (key.length !== 32) {
        throw new Error('Encryption key must be 32 bytes');
    }
    if (typeof from !== 'string' || !from || typeof to !== 'string' || !to) {
        throw new Error('Frame from and to are required');
    }
    const timestamp = ts === undefined ? Date.now() : ts;
    if (typeof timestamp !== 'number' || !Number.isFinite(timestamp)) {
        throw new Error('Invalid frame timestamp');
    }
    const body = Buffer.isBuffer(bodyBuffer)
        ? bodyBuffer
        : (bodyBuffer instanceof Uint8Array ? Buffer.from(bodyBuffer) : Buffer.alloc(0));
    const boundReqNonce = reqNonce ? String(reqNonce) : '';
    const nonceBuf = crypto.randomBytes(12);
    const nonce = nonceBuf.toString('base64');

    const outerHeader = {
        v: 1,
        p: PROTOCOL_VERSION,
        from,
        to,
        ts: timestamp,
        nonce,
        reqNonce: boundReqNonce,
    };
    const outerHeaderBuf = Buffer.from(JSON.stringify(outerHeader), 'utf8');
    if (outerHeaderBuf.length > MAX_BINARY_HEADER_BYTES) {
        throw new Error('Frame outer header exceeds limit');
    }

    const metaBuf = Buffer.from(JSON.stringify(meta || {}), 'utf8');
    if (metaBuf.length > MAX_BINARY_HEADER_BYTES) {
        throw new Error('Frame metadata exceeds limit');
    }
    const metaLenBuf = Buffer.allocUnsafe(4);
    metaLenBuf.writeUInt32BE(metaBuf.length, 0);

    const cipher = crypto.createCipheriv('aes-256-gcm', key, nonceBuf, { authTagLength: 16 });
    cipher.setAAD(outerHeaderBuf);
    const c1 = cipher.update(metaLenBuf);
    const c2 = cipher.update(metaBuf);
    const c3 = body.length > 0 ? cipher.update(body) : Buffer.alloc(0);
    const c4 = cipher.final();
    const tagBuf = cipher.getAuthTag();

    const lenBuf = Buffer.allocUnsafe(4);
    lenBuf.writeUInt32BE(outerHeaderBuf.length, 0);

    return {
        nonce,
        frame: Buffer.concat([
            BINARY_FRAME_MAGIC,
            lenBuf,
            outerHeaderBuf,
            nonceBuf,
            tagBuf,
            c1,
            c2,
            c3,
            c4,
        ]),
    };
}

export function parseBinaryFrameHeader(frameBuffer) {
    const buf = Buffer.isBuffer(frameBuffer)
        ? frameBuffer
        : (frameBuffer instanceof Uint8Array ? Buffer.from(frameBuffer) : null);
    if (!buf || buf.length < 36) {
        throw new Error('Invalid binary frame');
    }
    if (!buf.subarray(0, 4).equals(BINARY_FRAME_MAGIC)) {
        throw new Error('Invalid binary frame magic');
    }
    const outerHeaderLen = buf.readUInt32BE(4);
    if (outerHeaderLen === 0 || outerHeaderLen > MAX_BINARY_HEADER_BYTES || buf.length < 8 + outerHeaderLen + 28) {
        throw new Error('Invalid binary frame header length');
    }
    const outerHeaderBuf = buf.subarray(8, 8 + outerHeaderLen);
    let header;
    try {
        header = JSON.parse(outerHeaderBuf.toString('utf8'));
    } catch {
        throw new Error('Invalid binary frame header JSON');
    }
    if (!header || typeof header !== 'object' || Array.isArray(header)) {
        throw new Error('Invalid binary frame header');
    }
    if (header.v !== 1 || header.p !== PROTOCOL_VERSION) {
        throw new Error('Unsupported binary frame version');
    }
    if (typeof header.from !== 'string' || !header.from || typeof header.to !== 'string' || !header.to) {
        throw new Error('Invalid binary frame sender or recipient');
    }
    if (typeof header.nonce !== 'string' || !header.nonce) {
        throw new Error('Invalid binary frame nonce');
    }
    if (typeof header.ts !== 'number' || !Number.isFinite(header.ts)) {
        throw new Error('Invalid binary frame timestamp');
    }
    return {
        header,
        outerHeaderBuf,
        ivOffset: 8 + outerHeaderLen,
    };
}

export function decryptBinaryFrame(keyBase64, frameBuffer, expectedTo, expectedReqNonce) {
    const key = decodeStrictBase64(keyBase64);
    if (key.length !== 32) {
        throw new Error('Decryption key must be 32 bytes');
    }
    const buf = Buffer.isBuffer(frameBuffer)
        ? frameBuffer
        : (frameBuffer instanceof Uint8Array ? Buffer.from(frameBuffer) : null);
    const { header, outerHeaderBuf, ivOffset } = parseBinaryFrameHeader(buf);

    if (typeof expectedTo !== 'string' || !expectedTo || header.to !== expectedTo) {
        throw new Error('Binary frame recipient mismatch');
    }
    if (Math.abs(Date.now() - header.ts) > RPC_MAX_SKEW_MS) {
        throw new Error('Binary frame timestamp skew exceeded');
    }
    const boundReqNonce = typeof header.reqNonce === 'string' ? header.reqNonce : '';
    if (expectedReqNonce !== undefined && boundReqNonce !== expectedReqNonce) {
        throw new Error('Binary frame reqNonce mismatch');
    }
    const nonceBuf = decodeStrictBase64(header.nonce);
    if (nonceBuf.length !== 12) {
        throw new Error('Invalid AES-GCM nonce length');
    }
    const ivSlice = buf.subarray(ivOffset, ivOffset + 12);
    if (!ivSlice.equals(nonceBuf)) {
        throw new Error('Binary frame IV mismatch');
    }
    const tagBuf = buf.subarray(ivOffset + 12, ivOffset + 28);
    const ctBuf = buf.subarray(ivOffset + 28);

    const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonceBuf, { authTagLength: 16 });
    decipher.setAAD(outerHeaderBuf);
    decipher.setAuthTag(tagBuf);
    const plaintext = Buffer.concat([decipher.update(ctBuf), decipher.final()]);
    if (plaintext.length < 4) {
        throw new Error('Truncated binary frame plaintext');
    }
    const metaLen = plaintext.readUInt32BE(0);
    if (metaLen > MAX_BINARY_HEADER_BYTES || 4 + metaLen > plaintext.length) {
        throw new Error('Invalid binary frame metadata length');
    }
    let meta;
    try {
        meta = JSON.parse(plaintext.subarray(4, 4 + metaLen).toString('utf8'));
    } catch {
        throw new Error('Invalid binary frame metadata JSON');
    }
    if (!meta || typeof meta !== 'object' || Array.isArray(meta)) {
        throw new Error('Invalid binary frame metadata');
    }
    const body = plaintext.subarray(4 + metaLen);
    return {
        header,
        meta,
        body,
    };
}

export function createNonceCache(maxSize = MAX_NONCE_CACHE, ttlMs = RPC_MAX_SKEW_MS * 2) {
    if (!Number.isInteger(maxSize) || maxSize <= 0) {
        throw new Error('maxSize must be a positive integer');
    }
    if (typeof ttlMs !== 'number' || !Number.isFinite(ttlMs) || ttlMs <= 0) {
        throw new Error('ttlMs must be a positive number');
    }
    const seen = new Map();

    function prune(now) {
        for (const [key, expiresAt] of seen) {
            if (expiresAt <= now) {
                seen.delete(key);
            } else {
                break;
            }
        }
        if (seen.size >= maxSize) {
            for (const [key, expiresAt] of seen) {
                if (expiresAt <= now) {
                    seen.delete(key);
                }
            }
        }
    }

    return {
        checkAndAdd(key, now = Date.now()) {
            if (typeof key !== 'string' || key.length === 0 || key.length > 256) {
                return false;
            }
            prune(now);
            if (seen.has(key)) {
                return false;
            }
            if (seen.size >= maxSize) {
                return false;
            }
            seen.set(key, now + ttlMs);
            return true;
        },
        size() {
            return seen.size;
        },
        clear() {
            seen.clear();
        },
    };
}

export function normalizeHostList(primaryHost, extraHosts = []) {
    const out = [];
    const seen = new Set();
    const candidates = [primaryHost, ...(Array.isArray(extraHosts) ? extraHosts : [])];
    for (const raw of candidates) {
        if (typeof raw !== 'string' || !raw.trim()) {
            continue;
        }
        try {
            const clean = validateHost(raw.trim());
            if (!seen.has(clean)) {
                seen.add(clean);
                out.push(clean);
                if (out.length >= MAX_INVITE_HOSTS) {
                    break;
                }
            }
        } catch {
            // Skip invalid candidate hosts
        }
    }
    return out;
}

export function buildInviteUri({ host, hosts, port, fp, secret, name } = {}) {
    const validHost = validateHost(host);
    const validPort = validatePort(port);
    if (typeof fp !== 'string' || !FP_RE.test(fp)) {
        throw new Error('Invalid fingerprint');
    }
    if (typeof secret !== 'string' || CONTROL_CHARS_RE.test(secret)) {
        throw new Error('Invalid secret');
    }
    const trimmedSecret = secret.trim();
    if (!trimmedSecret || !normalizePairSecret(trimmedSecret)) {
        throw new Error('Secret must not be empty');
    }
    const allHosts = normalizeHostList(validHost, hosts);
    const params = new URLSearchParams();
    params.set('host', validHost);
    if (allHosts.length > 1) {
        params.set('hosts', allHosts.join(','));
    }
    params.set('port', String(validPort));
    params.set('fp', fp.toLowerCase());
    params.set('secret', trimmedSecret);
    if (typeof name === 'string') {
        const cleanName = name.trim().replace(CONTROL_CHARS_GLOBAL_RE, '').slice(0, 64);
        if (cleanName) {
            params.set('name', cleanName);
        }
    }
    return `sbsync://pair?${params.toString()}`;
}

export function parseInviteUri(uri) {
    if (typeof uri !== 'string') {
        throw new Error('Invite URI must be a string');
    }
    const trimmed = uri.trim();
    if (!trimmed) {
        throw new Error('Invite URI must not be empty');
    }
    let parsed;
    try {
        parsed = new URL(trimmed);
    } catch {
        throw new Error('Invalid invite URI');
    }
    if (parsed.protocol !== 'sbsync:' || parsed.hostname !== 'pair') {
        throw new Error('Unsupported invite URI scheme or action');
    }
    if (parsed.pathname !== '' && parsed.pathname !== '/') {
        throw new Error('Unexpected invite URI path');
    }
    if (parsed.username || parsed.password || parsed.port || parsed.hash) {
        throw new Error('Unexpected invite URI components');
    }
    const rawHost = parsed.searchParams.get('host');
    const rawHosts = parsed.searchParams.get('hosts');
    const rawPort = parsed.searchParams.get('port');
    const rawFp = parsed.searchParams.get('fp');
    const rawSecret = parsed.searchParams.get('secret');
    const rawName = parsed.searchParams.get('name');

    const validHost = validateHost(rawHost);
    const validPort = validatePort(rawPort);
    if (typeof rawFp !== 'string' || !FP_RE.test(rawFp)) {
        throw new Error('Invalid invite fingerprint');
    }
    if (typeof rawSecret !== 'string' || CONTROL_CHARS_RE.test(rawSecret)) {
        throw new Error('Invalid invite secret');
    }
    const trimmedSecret = rawSecret.trim();
    if (!trimmedSecret || !normalizePairSecret(trimmedSecret)) {
        throw new Error('Invalid invite secret');
    }
    const extraHosts = typeof rawHosts === 'string' && rawHosts.trim()
        ? rawHosts.split(',').map((item) => item.trim()).filter(Boolean)
        : [];
    const hosts = normalizeHostList(validHost, extraHosts);
    const cleanName = typeof rawName === 'string'
        ? rawName.trim().replace(CONTROL_CHARS_GLOBAL_RE, '').slice(0, 64)
        : '';

    return {
        host: validHost,
        hosts,
        port: validPort,
        fp: rawFp.toLowerCase(),
        secret: trimmedSecret,
        name: cleanName,
    };
}
