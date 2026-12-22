const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const H_INIT = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const textEncoder = typeof TextEncoder !== 'undefined' ? new TextEncoder() : null;

function encodeUtf8Fallback(str) {
    const out = [];
    for (let i = 0; i < str.length; i++) {
        let code = str.charCodeAt(i);
        if (code < 0x80) {
            out.push(code);
        } else if (code < 0x800) {
            out.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
        } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < str.length) {
            const next = str.charCodeAt(i + 1);
            if (next >= 0xdc00 && next <= 0xdfff) {
                code = 0x10000 + (((code - 0xd800) << 10) | (next - 0xdc00));
                i += 1;
                out.push(
                    0xf0 | (code >> 18),
                    0x80 | ((code >> 12) & 0x3f),
                    0x80 | ((code >> 6) & 0x3f),
                    0x80 | (code & 0x3f),
                );
            } else {
                out.push(0xef, 0xbf, 0xbd);
            }
        } else if (code >= 0xd800 && code <= 0xdfff) {
            out.push(0xef, 0xbf, 0xbd);
        } else {
            out.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
        }
    }
    return new Uint8Array(out);
}

/**
 * Converts a string, ArrayBuffer, or ArrayBufferView into a Uint8Array.
 * @param {Uint8Array|ArrayBuffer|ArrayBufferView|string} input
 * @returns {Uint8Array}
 */
export function toUint8Array(input) {
    if (typeof input === 'string') {
        return textEncoder ? textEncoder.encode(input) : encodeUtf8Fallback(input);
    }
    if (input instanceof Uint8Array) {
        return input;
    }
    if (input instanceof ArrayBuffer) {
        return new Uint8Array(input);
    }
    if (ArrayBuffer.isView(input)) {
        return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    }
    throw new TypeError('SHA-256 input must be a string, Uint8Array, ArrayBuffer, or TypedArray view.');
}

function rotr(value, bits) {
    return (value >>> bits) | (value << (32 - bits));
}

/**
 * Pure-JS FIPS 180-4 SHA-256 digest returning 32 raw bytes.
 * Works on plain HTTP LAN origins without crypto.subtle and in Node >=22.13.
 * @param {Uint8Array|ArrayBuffer|ArrayBufferView|string} input
 * @returns {Uint8Array}
 */
export function sha256Bytes(input) {
    const bytes = toUint8Array(input);
    const len = bytes.byteLength;
    const bitLenHigh = Math.floor(len / 0x20000000);
    const bitLenLow = (len << 3) >>> 0;

    // 1 byte for 0x80 + at least 8 bytes for 64-bit length, padded to 64-byte block.
    const paddedLen = Math.ceil((len + 9) / 64) * 64;
    const padded = new Uint8Array(paddedLen);
    padded.set(bytes, 0);
    padded[len] = 0x80;

    const lengthView = new DataView(padded.buffer, paddedLen - 8, 8);
    lengthView.setUint32(0, bitLenHigh, false);
    lengthView.setUint32(4, bitLenLow, false);

    let h0 = H_INIT[0];
    let h1 = H_INIT[1];
    let h2 = H_INIT[2];
    let h3 = H_INIT[3];
    let h4 = H_INIT[4];
    let h5 = H_INIT[5];
    let h6 = H_INIT[6];
    let h7 = H_INIT[7];

    const w = new Uint32Array(64);
    const blockView = new DataView(padded.buffer);

    for (let offset = 0; offset < paddedLen; offset += 64) {
        for (let i = 0; i < 16; i++) {
            w[i] = blockView.getUint32(offset + i * 4, false);
        }
        for (let i = 16; i < 64; i++) {
            const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
            const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
        }

        let a = h0;
        let b = h1;
        let c = h2;
        let d = h3;
        let e = h4;
        let f = h5;
        let g = h6;
        let h = h7;

        for (let i = 0; i < 64; i++) {
            const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const ch = (e & f) ^ (~e & g);
            const temp1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
            const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const maj = (a & b) ^ (a & c) ^ (b & c);
            const temp2 = (S0 + maj) >>> 0;

            h = g;
            g = f;
            f = e;
            e = (d + temp1) >>> 0;
            d = c;
            c = b;
            b = a;
            a = (temp1 + temp2) >>> 0;
        }

        h0 = (h0 + a) >>> 0;
        h1 = (h1 + b) >>> 0;
        h2 = (h2 + c) >>> 0;
        h3 = (h3 + d) >>> 0;
        h4 = (h4 + e) >>> 0;
        h5 = (h5 + f) >>> 0;
        h6 = (h6 + g) >>> 0;
        h7 = (h7 + h) >>> 0;
    }

    const digest = new Uint8Array(32);
    const outView = new DataView(digest.buffer);
    outView.setUint32(0, h0, false);
    outView.setUint32(4, h1, false);
    outView.setUint32(8, h2, false);
    outView.setUint32(12, h3, false);
    outView.setUint32(16, h4, false);
    outView.setUint32(20, h5, false);
    outView.setUint32(24, h6, false);
    outView.setUint32(28, h7, false);
    return digest;
}

/**
 * Computes lowercase hexadecimal SHA-256 hash for a string, Uint8Array, or ArrayBuffer.
 * @param {Uint8Array|ArrayBuffer|ArrayBufferView|string} input
 * @returns {string}
 */
export function sha256Hex(input) {
    const digest = sha256Bytes(input);
    let hex = '';
    for (let i = 0; i < digest.length; i++) {
        hex += digest[i].toString(16).padStart(2, '0');
    }
    return hex;
}
