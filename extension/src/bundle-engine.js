import { sha256Hex, toUint8Array } from './sha256.js';

export const BUNDLE_FORMAT = 'sbsync-bundle/1';
export const DEFAULT_MAX_BUNDLE_FILES = 10_000;
export const DEFAULT_MAX_SINGLE_ENTRY_BYTES = 512 * 1024 * 1024;
export const DEFAULT_MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024;

const WINDOWS_RESERVED_NAME_RE = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?$/i;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const FORBIDDEN_FILENAME_CHARS_RE = /[<>:"|?*]/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

// Precompute CRC-32 table (IEEE 802.3) for built-in ZIP reader/writer.
const CRC32_TABLE = (() => {
    const table = new Uint32Array(256);
    for (let i = 0; i < 256; i++) {
        let c = i;
        for (let k = 0; k < 8; k++) {
            c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
        }
        table[i] = c >>> 0;
    }
    return table;
})();

function computeCrc32(bytes) {
    let crc = 0xffffffff;
    for (let i = 0; i < bytes.length; i++) {
        crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
    }
    return (crc ^ 0xffffffff) >>> 0;
}

function isPlainObject(value) {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
        return false;
    }
    const proto = Object.getPrototypeOf(value);
    return proto === Object.prototype || proto === null;
}

function utf8ByteLength(str) {
    return textEncoder.encode(str).byteLength;
}

function validateSafeSegment(segment, label = 'path segment') {
    if (typeof segment !== 'string' || segment.length === 0) {
        throw new Error(`Invalid ${label}: must be a non-empty string.`);
    }
    if (CONTROL_CHAR_RE.test(segment)) {
        throw new Error(`Invalid ${label}: control characters are not allowed.`);
    }
    if (segment.includes('/') || segment.includes('\\')) {
        throw new Error(`Invalid ${label}: path separators are not allowed.`);
    }
    if (segment === '.' || segment === '..' || segment.includes('..')) {
        throw new Error(`Invalid ${label}: path traversal is not allowed.`);
    }
    if (FORBIDDEN_FILENAME_CHARS_RE.test(segment)) {
        throw new Error(`Invalid ${label}: forbidden filename characters are not allowed.`);
    }
    if (segment.endsWith('.') || segment.endsWith(' ') || segment.startsWith(' ')) {
        throw new Error(`Invalid ${label}: leading/trailing spaces or trailing dots are not allowed.`);
    }
    if (WINDOWS_RESERVED_NAME_RE.test(segment)) {
        throw new Error(`Invalid ${label}: Windows reserved device name "${segment}" is not allowed.`);
    }
    if (utf8ByteLength(segment) > 240) {
        throw new Error(`Invalid ${label}: exceeds maximum byte length.`);
    }
    return segment;
}

/**
 * Validates and normalizes a chat file name, stripping the trailing `.jsonl` suffix
 * required by SillyBunny's `/api/chats/save` and `/api/chats/get` routes.
 * Rejects path traversal (`..`, `/`, `\`), control chars, and Windows reserved names.
 * @param {string} fileName
 * @returns {string} Safe chat file stem without `.jsonl`
 */
export function sanitizeChatFileName(fileName) {
    if (typeof fileName !== 'string' || fileName.length === 0) {
        throw new Error('Invalid chat file name: must be a non-empty string.');
    }
    if (CONTROL_CHAR_RE.test(fileName)) {
        throw new Error('Invalid chat file name: control characters are not allowed.');
    }
    if (fileName.includes('/') || fileName.includes('\\')) {
        throw new Error('Invalid chat file name: path separators are not allowed.');
    }
    if (fileName === '.' || fileName === '..' || fileName.includes('..')) {
        throw new Error('Invalid chat file name: path traversal is not allowed.');
    }

    const stripped = fileName.replace(/\.jsonl$/i, '');
    if (!stripped) {
        throw new Error('Invalid chat file name: empty after removing .jsonl extension.');
    }
    return validateSafeSegment(stripped, 'chat file name');
}

/**
 * Validates a relative path inside a `sbsync-bundle/1` archive.
 * Rejects absolute paths, drive letters, backslashes, traversal, control chars,
 * empty segments, and Windows reserved names.
 * @param {string} bundlePath
 * @returns {string}
 */
export function validateBundlePath(bundlePath) {
    if (typeof bundlePath !== 'string' || bundlePath.length === 0) {
        throw new Error('Invalid bundle path: must be a non-empty string.');
    }
    if (CONTROL_CHAR_RE.test(bundlePath)) {
        throw new Error('Invalid bundle path: control characters are not allowed.');
    }
    if (bundlePath.startsWith('/') || bundlePath.startsWith('\\') || /^[A-Za-z]:/.test(bundlePath)) {
        throw new Error(`Invalid bundle path "${bundlePath}": absolute paths are not allowed.`);
    }
    if (bundlePath.includes('\\')) {
        throw new Error(`Invalid bundle path "${bundlePath}": backslashes are not allowed.`);
    }
    const segments = bundlePath.split('/');
    for (const seg of segments) {
        validateSafeSegment(seg, `bundle path segment in "${bundlePath}"`);
    }
    return bundlePath;
}

function validateCardAvatarName(avatar) {
    const safe = validateSafeSegment(avatar, 'character avatar');
    if (!/\.(?:png|json|yaml|yml|charx|byaf)$/i.test(safe)) {
        throw new Error(`Invalid character avatar "${avatar}": missing supported card extension.`);
    }
    return safe;
}

function getCardImportFileType(avatar) {
    const match = /\.([a-z0-9]+)$/i.exec(avatar);
    return match ? match[1].toLowerCase() : 'png';
}

function stripAvatarExtension(avatar) {
    return avatar.replace(/\.[^.]+$/, '');
}

function ensureJsonlFileName(fileName) {
    const stem = sanitizeChatFileName(fileName);
    return `${stem}.jsonl`;
}

function isRecognizedChatHeader(record) {
    if (!isPlainObject(record)) {
        return false;
    }
    if (record.chat_metadata !== undefined) {
        return isPlainObject(record.chat_metadata);
    }
    return record.user_name !== undefined || record.name !== undefined;
}

function canonicalizeValue(value) {
    if (value === null || typeof value !== 'object') {
        return value;
    }
    if (Array.isArray(value)) {
        return value.map((item) => (item === undefined ? null : canonicalizeValue(item)));
    }
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const out = {};
    for (const key of keys) {
        const prop = value[key];
        if (prop !== undefined) {
            out[key] = canonicalizeValue(prop);
        }
    }
    return out;
}

function normalizeHeaderRecord(headerRecord) {
    const sourceMetadata = isPlainObject(headerRecord.chat_metadata) ? headerRecord.chat_metadata : {};
    const chatMetadata = { ...sourceMetadata };
    delete chatMetadata.integrity;
    delete chatMetadata.chat_id_hash;
    if (isPlainObject(chatMetadata.variables) && Object.keys(chatMetadata.variables).length === 0) {
        delete chatMetadata.variables;
    }
    return { chat_metadata: chatMetadata };
}

function parseChatJsonlLines(jsonlText) {
    const serialized = String(jsonlText ?? '');
    const withoutBom = serialized.charCodeAt(0) === 0xfeff ? serialized.slice(1) : serialized;
    const rawLines = withoutBom.split('\n');
    const records = [];

    for (let i = 0; i < rawLines.length; i++) {
        let line = rawLines[i];
        if (line.trim() === '') {
            continue;
        }
        if (line.endsWith('\r')) {
            line = line.slice(0, -1);
        }
        let parsed;
        try {
            parsed = JSON.parse(line);
        } catch {
            return null;
        }
        if (!isPlainObject(parsed)) {
            return null;
        }
        records.push(parsed);
    }

    if (records.length === 0 || !isRecognizedChatHeader(records[0])) {
        return null;
    }
    return records;
}

/**
 * Normalizes an array of parsed chat records (`[header, ...messages]`) into canonical JSONL
 * for cross-device content hashing.
 * @param {object[]} records
 * @returns {string|null}
 */
export function normalizeChatRecordsForHash(records) {
    if (!Array.isArray(records) || records.length === 0) {
        return null;
    }
    for (const record of records) {
        if (!isPlainObject(record)) {
            return null;
        }
    }
    if (!isRecognizedChatHeader(records[0])) {
        return null;
    }
    const normalizedHeader = normalizeHeaderRecord(records[0]);
    const normalizedLines = [JSON.stringify(canonicalizeValue(normalizedHeader))];
    for (let i = 1; i < records.length; i++) {
        normalizedLines.push(JSON.stringify(canonicalizeValue(records[i])));
    }
    return normalizedLines.join('\n');
}

/**
 * Parses JSONL chat text, strips volatile server header fields
 * (`chat_metadata.integrity`, `chat_metadata.chat_id_hash`, empty `chat_metadata.variables`,
 * and outer header wrapper differences), canonicalizes key order, and returns canonical JSONL
 * ready for SHA-256 hashing. Falls back gracefully to raw UTF-8 text if malformed/non-JSONL.
 * @param {string} jsonlText
 * @returns {string}
 */
export function normalizeChatJsonlForHash(jsonlText) {
    const raw = String(jsonlText ?? '');
    const records = parseChatJsonlLines(raw);
    if (!records) {
        return raw;
    }
    return normalizeChatRecordsForHash(records) ?? raw;
}

/**
 * Computes normalized and raw SHA-256 hashes plus message count for chat JSONL text.
 * @param {string} jsonlText
 * @returns {{ normalizedSha256: string, rawSha256: string, messageCount: number, isValidJsonl: boolean, header: object|null }}
 */
export function hashChatContent(jsonlText) {
    const raw = String(jsonlText ?? '');
    const rawSha256 = sha256Hex(raw);
    const records = parseChatJsonlLines(raw);
    if (!records) {
        return {
            normalizedSha256: rawSha256,
            rawSha256,
            messageCount: 0,
            isValidJsonl: false,
            header: null,
        };
    }
    const normalizedText = normalizeChatRecordsForHash(records);
    return {
        normalizedSha256: sha256Hex(normalizedText),
        rawSha256,
        messageCount: Math.max(0, records.length - 1),
        isValidJsonl: true,
        header: records[0],
    };
}

/**
 * Convenience helper returning the SHA-256 hex digest of normalized chat JSONL.
 * @param {string} jsonlText
 * @returns {string}
 */
export function hashNormalizedChatJsonl(jsonlText) {
    return sha256Hex(normalizeChatJsonlForHash(jsonlText));
}

function writeUint16LE(view, offset, value) {
    view.setUint16(offset, value & 0xffff, true);
}

function writeUint32LE(view, offset, value) {
    view.setUint32(offset, value >>> 0, true);
}

function readUint16LE(view, offset) {
    return view.getUint16(offset, true);
}

function readUint32LE(view, offset) {
    return view.getUint32(offset, true);
}

/**
 * Zero-dependency uncompressed (STORE) ZIP writer.
 * @param {Map<string, Uint8Array|ArrayBuffer|string>|Array<[string, Uint8Array|ArrayBuffer|string]>|Record<string, Uint8Array|ArrayBuffer|string>} entriesInput
 * @returns {Uint8Array}
 */
export function createSimpleZip(entriesInput) {
    const rawEntries = entriesInput instanceof Map
        ? Array.from(entriesInput.entries())
        : Array.isArray(entriesInput)
            ? entriesInput
            : Object.entries(entriesInput || {});

    const seen = new Set();
    const parts = [];
    const centralRecords = [];
    let offset = 0;

    for (const [rawPath, rawData] of rawEntries) {
        const entryPath = validateBundlePath(rawPath);
        if (seen.has(entryPath)) {
            throw new Error(`Duplicate ZIP entry path: "${entryPath}".`);
        }
        seen.add(entryPath);

        const nameBytes = textEncoder.encode(entryPath);
        const dataBytes = toUint8Array(rawData);
        if (nameBytes.length > 0xffff) {
            throw new Error(`ZIP entry path too long: "${entryPath}".`);
        }
        if (dataBytes.byteLength > 0xffffffff) {
            throw new Error(`ZIP entry exceeds 4 GiB limit: "${entryPath}".`);
        }

        const crc = computeCrc32(dataBytes);
        const localHeader = new Uint8Array(30 + nameBytes.length);
        const lhView = new DataView(localHeader.buffer);
        writeUint32LE(lhView, 0, 0x04034b50);
        writeUint16LE(lhView, 4, 20);
        writeUint16LE(lhView, 6, 0x0800); // UTF-8 filename flag
        writeUint16LE(lhView, 8, 0); // Method 0 = STORE
        writeUint16LE(lhView, 10, 0); // DOS modTime
        writeUint16LE(lhView, 12, 0x5421); // DOS modDate (2022-01-01)
        writeUint32LE(lhView, 14, crc);
        writeUint32LE(lhView, 18, dataBytes.byteLength);
        writeUint32LE(lhView, 22, dataBytes.byteLength);
        writeUint16LE(lhView, 26, nameBytes.length);
        writeUint16LE(lhView, 28, 0);
        localHeader.set(nameBytes, 30);

        parts.push(localHeader, dataBytes);

        centralRecords.push({
            nameBytes,
            crc,
            size: dataBytes.byteLength,
            localOffset: offset,
        });

        offset += localHeader.byteLength + dataBytes.byteLength;
        if (offset > 0xffffffff) {
            throw new Error('ZIP archive exceeds 4 GiB limit.');
        }
    }

    const cdOffset = offset;
    const cdParts = [];
    let cdSize = 0;

    for (const rec of centralRecords) {
        const cdHeader = new Uint8Array(46 + rec.nameBytes.length);
        const cdView = new DataView(cdHeader.buffer);
        writeUint32LE(cdView, 0, 0x02014b50);
        writeUint16LE(cdView, 4, (3 << 8) | 20); // Unix + PKZIP 2.0
        writeUint16LE(cdView, 6, 20);
        writeUint16LE(cdView, 8, 0x0800); // UTF-8 filename flag
        writeUint16LE(cdView, 10, 0); // Method 0 = STORE
        writeUint16LE(cdView, 12, 0);
        writeUint16LE(cdView, 14, 0x5421);
        writeUint32LE(cdView, 16, rec.crc);
        writeUint32LE(cdView, 20, rec.size);
        writeUint32LE(cdView, 24, rec.size);
        writeUint16LE(cdView, 28, rec.nameBytes.length);
        writeUint16LE(cdView, 30, 0);
        writeUint16LE(cdView, 32, 0);
        writeUint16LE(cdView, 34, 0);
        writeUint16LE(cdView, 36, 0);
        writeUint32LE(cdView, 38, (0o100644 << 16) >>> 0); // Regular file mode
        writeUint32LE(cdView, 42, rec.localOffset);
        cdHeader.set(rec.nameBytes, 46);

        cdParts.push(cdHeader);
        cdSize += cdHeader.byteLength;
    }

    if (centralRecords.length > 0xffff) {
        throw new Error('ZIP entry count exceeds 65535 limit.');
    }

    const eocd = new Uint8Array(22);
    const eocdView = new DataView(eocd.buffer);
    writeUint32LE(eocdView, 0, 0x06054b50);
    writeUint16LE(eocdView, 4, 0);
    writeUint16LE(eocdView, 6, 0);
    writeUint16LE(eocdView, 8, centralRecords.length);
    writeUint16LE(eocdView, 10, centralRecords.length);
    writeUint32LE(eocdView, 12, cdSize);
    writeUint32LE(eocdView, 16, cdOffset);
    writeUint16LE(eocdView, 20, 0);

    const totalLen = offset + cdSize + eocd.byteLength;
    const output = new Uint8Array(totalLen);
    let cursor = 0;
    for (const part of parts) {
        output.set(part, cursor);
        cursor += part.byteLength;
    }
    for (const part of cdParts) {
        output.set(part, cursor);
        cursor += part.byteLength;
    }
    output.set(eocd, cursor);
    return output;
}

/**
 * Zero-dependency uncompressed (STORE) ZIP reader with strict bounds, CRC-32,
 * symlink, and path-traversal checks.
 * @param {Uint8Array|ArrayBuffer|ArrayBufferView} zipInput
 * @param {{ maxEntries?: number, maxSingleEntryBytes?: number, maxTotalBytes?: number }} [options]
 * @returns {Map<string, Uint8Array>}
 */
export function readSimpleZip(zipInput, options = {}) {
    const maxEntries = options.maxEntries ?? DEFAULT_MAX_BUNDLE_FILES;
    const maxSingleEntryBytes = options.maxSingleEntryBytes ?? DEFAULT_MAX_SINGLE_ENTRY_BYTES;
    const maxTotalBytes = options.maxTotalBytes ?? DEFAULT_MAX_TOTAL_BYTES;

    const bytes = toUint8Array(zipInput);
    if (bytes.byteLength < 22) {
        throw new Error('Corrupt ZIP archive: file too small.');
    }

    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const minEocdOffset = Math.max(0, bytes.byteLength - 22 - 65535);
    let eocdOffset = -1;
    for (let i = bytes.byteLength - 22; i >= minEocdOffset; i--) {
        if (readUint32LE(view, i) === 0x06054b50) {
            const commentLen = readUint16LE(view, i + 20);
            if (i + 22 + commentLen === bytes.byteLength) {
                eocdOffset = i;
                break;
            }
        }
    }

    if (eocdOffset === -1) {
        throw new Error('Corrupt ZIP archive: End of Central Directory record not found.');
    }

    const diskNum = readUint16LE(view, eocdOffset + 4);
    const cdDisk = readUint16LE(view, eocdOffset + 6);
    const entriesOnDisk = readUint16LE(view, eocdOffset + 8);
    const totalEntries = readUint16LE(view, eocdOffset + 10);
    const cdSize = readUint32LE(view, eocdOffset + 12);
    const cdOffset = readUint32LE(view, eocdOffset + 16);

    if (diskNum !== 0 || cdDisk !== 0 || entriesOnDisk !== totalEntries) {
        throw new Error('Unsupported ZIP archive: multi-disk archives are not supported.');
    }
    if (entriesOnDisk === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
        throw new Error('Unsupported ZIP archive: ZIP64 archives are not supported by simple ZIP reader.');
    }
    if (totalEntries > maxEntries) {
        throw new Error(`Bundle exceeds maximum entry count (${totalEntries} > ${maxEntries}).`);
    }
    if (cdOffset + cdSize !== eocdOffset) {
        throw new Error('Corrupt ZIP archive: Central Directory bounds do not match EOCD.');
    }

    const entries = new Map();
    let cdCursor = cdOffset;
    let totalExtractedBytes = 0;

    for (let idx = 0; idx < totalEntries; idx++) {
        if (cdCursor + 46 > eocdOffset) {
            throw new Error('Corrupt ZIP archive: truncated Central Directory header.');
        }
        if (readUint32LE(view, cdCursor) !== 0x02014b50) {
            throw new Error('Corrupt ZIP archive: invalid Central Directory header signature.');
        }

        const versionMadeBy = readUint16LE(view, cdCursor + 4);
        const flags = readUint16LE(view, cdCursor + 8);
        const method = readUint16LE(view, cdCursor + 10);
        const expectedCrc = readUint32LE(view, cdCursor + 16);
        const compressedSize = readUint32LE(view, cdCursor + 20);
        const uncompressedSize = readUint32LE(view, cdCursor + 24);
        const nameLen = readUint16LE(view, cdCursor + 28);
        const extraLen = readUint16LE(view, cdCursor + 30);
        const commentLen = readUint16LE(view, cdCursor + 32);
        const externalAttr = readUint32LE(view, cdCursor + 38);
        const localHeaderOffset = readUint32LE(view, cdCursor + 42);

        const cdHeaderEnd = cdCursor + 46 + nameLen + extraLen + commentLen;
        if (cdHeaderEnd > eocdOffset) {
            throw new Error('Corrupt ZIP archive: Central Directory entry extends past directory end.');
        }

        if ((flags & 0x0001) !== 0) {
            throw new Error('Unsupported ZIP archive: encrypted entries are not supported.');
        }
        if (method !== 0) {
            throw new Error(`Unsupported ZIP compression method (${method}) in simple ZIP reader.`);
        }
        if (compressedSize === 0xffffffff || uncompressedSize === 0xffffffff || localHeaderOffset === 0xffffffff) {
            throw new Error('Unsupported ZIP archive: ZIP64 entry fields are not supported.');
        }
        if (compressedSize !== uncompressedSize) {
            throw new Error('Corrupt ZIP archive: STORE entry compressed and uncompressed sizes differ.');
        }

        // Reject Unix symlinks (S_IFLNK = 0o120000).
        const hostOs = versionMadeBy >> 8;
        const unixMode = (externalAttr >>> 16) & 0o170000;
        if ((hostOs === 3 || hostOs === 19 || unixMode !== 0) && unixMode === 0o120000) {
            throw new Error('Rejected ZIP entry: symbolic links are not allowed.');
        }

        let entryName;
        try {
            entryName = textDecoder.decode(bytes.subarray(cdCursor + 46, cdCursor + 46 + nameLen));
        } catch {
            throw new Error('Corrupt ZIP archive: invalid UTF-8 entry filename.');
        }

        // Allow harmless empty directory entries if Unix directory mode, otherwise enforce strict file path.
        if (entryName.endsWith('/') && uncompressedSize === 0) {
            cdCursor = cdHeaderEnd;
            continue;
        }

        const safePath = validateBundlePath(entryName);
        if (entries.has(safePath)) {
            throw new Error(`Corrupt ZIP archive: duplicate entry "${safePath}".`);
        }

        if (uncompressedSize > maxSingleEntryBytes) {
            throw new Error(`Bundle entry "${safePath}" exceeds single-entry size limit (${uncompressedSize} > ${maxSingleEntryBytes}).`);
        }
        totalExtractedBytes += uncompressedSize;
        if (totalExtractedBytes > maxTotalBytes) {
            throw new Error(`Bundle total extracted size exceeds limit (${totalExtractedBytes} > ${maxTotalBytes}).`);
        }

        if (localHeaderOffset + 30 > cdOffset) {
            throw new Error(`Corrupt ZIP archive: local file header out of bounds for "${safePath}".`);
        }
        if (readUint32LE(view, localHeaderOffset) !== 0x04034b50) {
            throw new Error(`Corrupt ZIP archive: invalid local file header signature for "${safePath}".`);
        }

        const lhNameLen = readUint16LE(view, localHeaderOffset + 26);
        const lhExtraLen = readUint16LE(view, localHeaderOffset + 28);
        const dataStart = localHeaderOffset + 30 + lhNameLen + lhExtraLen;
        const dataEnd = dataStart + uncompressedSize;
        if (dataEnd > cdOffset) {
            throw new Error(`Corrupt ZIP archive: truncated data payload for "${safePath}".`);
        }

        const dataSlice = bytes.slice(dataStart, dataEnd);
        const actualCrc = computeCrc32(dataSlice);
        if (actualCrc !== expectedCrc) {
            throw new Error(`Corrupt ZIP archive: CRC-32 mismatch for "${safePath}".`);
        }

        entries.set(safePath, dataSlice);
        cdCursor = cdHeaderEnd;
    }

    if (cdCursor !== eocdOffset) {
        throw new Error('Corrupt ZIP archive: trailing bytes in Central Directory.');
    }

    return entries;
}

async function writeZipEntries(entriesMap, zipLib) {
    const ZipCtor = zipLib === null ? null : (zipLib ?? globalThis.JSZip ?? null);
    if (ZipCtor) {
        const zip = new ZipCtor();
        for (const [entryPath, data] of entriesMap.entries()) {
            zip.file(entryPath, data);
        }
        const generated = await zip.generateAsync({
            type: 'uint8array',
            compression: 'DEFLATE',
        });
        return toUint8Array(generated);
    }
    return createSimpleZip(entriesMap);
}

async function readZipEntries(bundleBytes, options = {}) {
    const zipLib = options.zipLib;
    const maxEntries = options.maxEntries ?? DEFAULT_MAX_BUNDLE_FILES;
    const maxSingleEntryBytes = options.maxSingleEntryBytes ?? DEFAULT_MAX_SINGLE_ENTRY_BYTES;
    const maxTotalBytes = options.maxTotalBytes ?? DEFAULT_MAX_TOTAL_BYTES;

    const ZipCtor = zipLib === null ? null : (zipLib ?? globalThis.JSZip ?? null);
    if (!ZipCtor) {
        return readSimpleZip(bundleBytes, { maxEntries, maxSingleEntryBytes, maxTotalBytes });
    }

    const zip = await ZipCtor.loadAsync(toUint8Array(bundleBytes));
    const fileEntries = Object.entries(zip.files || {});
    if (fileEntries.length > maxEntries) {
        throw new Error(`Bundle exceeds maximum entry count (${fileEntries.length} > ${maxEntries}).`);
    }

    const result = new Map();
    let totalBytes = 0;

    for (const [entryName, zipObj] of fileEntries) {
        if (!zipObj) {
            continue;
        }
        if (typeof zipObj.unixPermissions === 'number' && (zipObj.unixPermissions & 0o170000) === 0o120000) {
            throw new Error('Rejected ZIP entry: symbolic links are not allowed.');
        }
        if (zipObj.dir) {
            continue;
        }
        const safePath = validateBundlePath(entryName);
        if (result.has(safePath)) {
            throw new Error(`Duplicate ZIP entry "${safePath}".`);
        }
        const data = toUint8Array(await zipObj.async('uint8array'));
        if (data.byteLength > maxSingleEntryBytes) {
            throw new Error(`Bundle entry "${safePath}" exceeds single-entry size limit.`);
        }
        totalBytes += data.byteLength;
        if (totalBytes > maxTotalBytes) {
            throw new Error('Bundle total extracted size exceeds limit.');
        }
        result.set(safePath, data);
    }

    return result;
}

function validateManifestEntrySha256(value, label) {
    if (typeof value !== 'string' || !SHA256_HEX_RE.test(value)) {
        throw new Error(`Invalid bundle manifest: ${label} must be a 64-char lowercase SHA-256 hex digest.`);
    }
    return value;
}

/**
 * Validates a parsed `sbsync-bundle/1` manifest structure and all entry paths/hashes.
 * Throws on any structural or path-safety defect.
 * @param {unknown} manifest
 * @returns {object}
 */
export function validateBundleManifest(manifest) {
    if (!isPlainObject(manifest)) {
        throw new Error('Corrupt bundle manifest: root must be a JSON object.');
    }
    if (manifest.format !== BUNDLE_FORMAT) {
        throw new Error(`Unsupported bundle format "${manifest.format}"; expected "${BUNDLE_FORMAT}".`);
    }
    if (!Array.isArray(manifest.cards) || !Array.isArray(manifest.chats)) {
        throw new Error('Corrupt bundle manifest: "cards" and "chats" must be arrays.');
    }

    const seenCardPaths = new Set();
    const seenCardAvatars = new Set();
    const cards = manifest.cards.map((card, index) => {
        if (!isPlainObject(card)) {
            throw new Error(`Corrupt bundle manifest: cards[${index}] must be an object.`);
        }
        const avatar = validateCardAvatarName(card.avatar);
        const filePath = validateBundlePath(card.filePath);
        if (filePath !== `cards/${avatar}`) {
            throw new Error(`Corrupt bundle manifest: cards[${index}] filePath "${filePath}" must equal "cards/${avatar}".`);
        }
        const avatarLower = avatar.toLowerCase();
        if (seenCardAvatars.has(avatarLower) || seenCardPaths.has(filePath)) {
            throw new Error(`Corrupt bundle manifest: duplicate card entry "${avatar}".`);
        }
        seenCardAvatars.add(avatarLower);
        seenCardPaths.add(filePath);

        const sha256 = validateManifestEntrySha256(card.sha256, `cards[${index}].sha256`);
        if (typeof card.size !== 'number' || !Number.isInteger(card.size) || card.size < 0) {
            throw new Error(`Corrupt bundle manifest: cards[${index}].size must be a non-negative integer.`);
        }

        return {
            avatar,
            name: typeof card.name === 'string' && card.name ? card.name : stripAvatarExtension(avatar),
            sha256,
            filePath,
            size: card.size,
        };
    });

    const seenChatPaths = new Set();
    const seenChatKeys = new Set();
    const chats = manifest.chats.map((chat, index) => {
        if (!isPlainObject(chat)) {
            throw new Error(`Corrupt bundle manifest: chats[${index}] must be an object.`);
        }
        const characterAvatar = validateCardAvatarName(chat.characterAvatar);
        const stem = sanitizeChatFileName(chat.fileName);
        const fileName = `${stem}.jsonl`;
        const filePath = validateBundlePath(chat.filePath);
        const expectedPath = `chats/${characterAvatar}/${fileName}`;
        if (filePath !== expectedPath) {
            throw new Error(`Corrupt bundle manifest: chats[${index}] filePath "${filePath}" must equal "${expectedPath}".`);
        }
        const chatKey = `${characterAvatar.toLowerCase()}\0${stem.toLowerCase()}`;
        if (seenChatKeys.has(chatKey) || seenChatPaths.has(filePath)) {
            throw new Error(`Corrupt bundle manifest: duplicate chat entry "${filePath}".`);
        }
        seenChatKeys.add(chatKey);
        seenChatPaths.add(filePath);

        const normalizedSha256 = validateManifestEntrySha256(chat.normalizedSha256, `chats[${index}].normalizedSha256`);
        const rawSha256 = chat.rawSha256 !== undefined
            ? validateManifestEntrySha256(chat.rawSha256, `chats[${index}].rawSha256`)
            : null;
        if (typeof chat.size !== 'number' || !Number.isInteger(chat.size) || chat.size < 0) {
            throw new Error(`Corrupt bundle manifest: chats[${index}].size must be a non-negative integer.`);
        }
        if (chat.messageCount !== undefined && (typeof chat.messageCount !== 'number' || !Number.isInteger(chat.messageCount) || chat.messageCount < 0)) {
            throw new Error(`Corrupt bundle manifest: chats[${index}].messageCount must be a non-negative integer.`);
        }

        return {
            characterAvatar,
            characterName: typeof chat.characterName === 'string' && chat.characterName
                ? chat.characterName
                : stripAvatarExtension(characterAvatar),
            fileName,
            stem,
            normalizedSha256,
            rawSha256,
            messageCount: chat.messageCount ?? null,
            filePath,
            size: chat.size,
        };
    });

    return {
        format: BUNDLE_FORMAT,
        sourceDeviceId: typeof manifest.sourceDeviceId === 'string' && manifest.sourceDeviceId
            ? manifest.sourceDeviceId
            : 'unknown',
        sourceDeviceName: typeof manifest.sourceDeviceName === 'string' && manifest.sourceDeviceName
            ? manifest.sourceDeviceName
            : 'Unknown Device',
        createdAt: typeof manifest.createdAt === 'string' ? manifest.createdAt : '',
        cards,
        chats,
    };
}

/**
 * Pure 3-way merge planner for `sbsync-bundle/1`.
 * Plans character cards FIRST (`skip-identical`, `card-conflict`, `import-card`),
 * then chats (`import-new`, `skip-identical`, `fast-forward`, `keep-both`).
 * @param {{
 *   bundleManifest: object,
 *   localCards?: Array<{ avatar: string, name?: string, sha256: string }>,
 *   localChats?: Array<{ characterAvatar: string, fileName: string, normalizedSha256: string, messageCount?: number|null, integrity?: string|null }>,
 *   baseManifest?: object|null,
 *   allowShrink?: boolean,
 * }} params
 */
export function planBundleImport({
    bundleManifest,
    localCards = [],
    localChats = [],
    baseManifest = null,
    allowShrink = false,
} = {}) {
    const manifest = validateBundleManifest(bundleManifest);

    const localCardByHash = new Map();
    const localCardByAvatarLower = new Map();
    for (const card of localCards) {
        if (!card || typeof card.avatar !== 'string') {
            continue;
        }
        if (typeof card.sha256 === 'string' && SHA256_HEX_RE.test(card.sha256) && !localCardByHash.has(card.sha256)) {
            localCardByHash.set(card.sha256, card);
        }
        const lower = card.avatar.toLowerCase();
        if (!localCardByAvatarLower.has(lower)) {
            localCardByAvatarLower.set(lower, card);
        }
    }

    const cardActions = [];
    const cardTargetAvatarByIncoming = new Map();

    for (const card of manifest.cards) {
        const sameHash = localCardByHash.get(card.sha256);
        if (sameHash) {
            cardTargetAvatarByIncoming.set(card.avatar, sameHash.avatar);
            cardActions.push({
                action: 'skip-identical',
                reason: 'same_content_hash',
                card,
                localCard: sameHash,
                targetAvatar: sameHash.avatar,
            });
            continue;
        }

        const sameName = localCardByAvatarLower.get(card.avatar.toLowerCase());
        if (sameName) {
            cardTargetAvatarByIncoming.set(card.avatar, sameName.avatar);
            cardActions.push({
                action: 'card-conflict',
                reason: 'same_name_different_content',
                card,
                localCard: sameName,
                targetAvatar: sameName.avatar,
            });
            continue;
        }

        cardTargetAvatarByIncoming.set(card.avatar, card.avatar);
        cardActions.push({
            action: 'import-card',
            reason: 'missing_on_target',
            card,
            localCard: null,
            targetAvatar: card.avatar,
        });
    }

    const localChatMap = new Map();
    for (const chat of localChats) {
        if (!chat || typeof chat.characterAvatar !== 'string' || typeof chat.fileName !== 'string') {
            continue;
        }
        let stem;
        try {
            stem = sanitizeChatFileName(chat.fileName);
        } catch {
            continue;
        }
        const key = `${chat.characterAvatar.toLowerCase()}\0${stem.toLowerCase()}`;
        localChatMap.set(key, {
            ...chat,
            stem,
            fileName: `${stem}.jsonl`,
        });
    }

    const baseChatMap = new Map();
    if (baseManifest && Array.isArray(baseManifest.chats)) {
        for (const baseChat of baseManifest.chats) {
            if (!baseChat || typeof baseChat.characterAvatar !== 'string' || typeof baseChat.fileName !== 'string') {
                continue;
            }
            let stem;
            try {
                stem = sanitizeChatFileName(baseChat.fileName);
            } catch {
                continue;
            }
            const key = `${baseChat.characterAvatar.toLowerCase()}\0${stem.toLowerCase()}`;
            baseChatMap.set(key, {
                ...baseChat,
                stem,
                fileName: `${stem}.jsonl`,
            });
        }
    }

    const chatActions = [];
    for (const chat of manifest.chats) {
        const targetAvatar = cardTargetAvatarByIncoming.get(chat.characterAvatar) || chat.characterAvatar;
        const targetKey = `${targetAvatar.toLowerCase()}\0${chat.stem.toLowerCase()}`;
        const incomingKey = `${chat.characterAvatar.toLowerCase()}\0${chat.stem.toLowerCase()}`;
        const baseEntry = baseChatMap.get(incomingKey) || baseChatMap.get(targetKey) || null;
        let localChat = localChatMap.get(targetKey) || localChatMap.get(incomingKey) || null;
        if (!localChat && baseEntry && typeof baseEntry.localFileName === 'string' && baseEntry.localFileName) {
            try {
                const mappedStem = sanitizeChatFileName(baseEntry.localFileName);
                const mappedTargetKey = `${targetAvatar.toLowerCase()}\0${mappedStem.toLowerCase()}`;
                const mappedIncomingKey = `${chat.characterAvatar.toLowerCase()}\0${mappedStem.toLowerCase()}`;
                localChat = localChatMap.get(mappedTargetKey) || localChatMap.get(mappedIncomingKey) || null;
            } catch {
                // Ignore invalid baseEntry.localFileName
            }
        }

        if (!localChat) {
            chatActions.push({
                action: 'import-new',
                reason: 'missing_on_target',
                chat,
                targetAvatar,
                stem: chat.stem,
                localChat: null,
                baseEntry,
            });
            continue;
        }

        if (localChat.normalizedSha256 === chat.normalizedSha256) {
            chatActions.push({
                action: 'skip-identical',
                reason: 'same_normalized_hash',
                chat,
                targetAvatar: localChat.characterAvatar || targetAvatar,
                stem: localChat.stem || chat.stem,
                localChat,
                baseEntry,
            });
            continue;
        }

        if (baseEntry && localChat.normalizedSha256 === baseEntry.normalizedSha256) {
            const localCount = typeof localChat.messageCount === 'number' ? localChat.messageCount : null;
            const incomingCount = typeof chat.messageCount === 'number' ? chat.messageCount : null;
            if (!allowShrink && localCount !== null && incomingCount !== null && localCount > 0 && incomingCount < localCount) {
                chatActions.push({
                    action: 'keep-both',
                    reason: 'shrink_guard',
                    chat,
                    targetAvatar: localChat.characterAvatar || targetAvatar,
                    stem: localChat.stem || chat.stem,
                    localChat,
                    baseEntry,
                });
                continue;
            }

            chatActions.push({
                action: 'fast-forward',
                reason: 'target_matches_base',
                chat,
                targetAvatar: localChat.characterAvatar || targetAvatar,
                stem: localChat.stem || chat.stem,
                localChat,
                baseEntry,
            });
            continue;
        }

        chatActions.push({
            action: 'keep-both',
            reason: baseEntry ? 'concurrent_edit' : 'no_common_base_different_content',
            chat,
            targetAvatar: localChat.characterAvatar || targetAvatar,
            stem: localChat.stem || chat.stem,
            localChat,
            baseEntry,
        });
    }

    return {
        format: BUNDLE_FORMAT,
        sourceDeviceId: manifest.sourceDeviceId,
        sourceDeviceName: manifest.sourceDeviceName,
        cardActions,
        chatActions,
        summary: {
            cardsToImport: cardActions.filter((a) => a.action === 'import-card').length,
            cardsSkipped: cardActions.filter((a) => a.action === 'skip-identical').length,
            cardsConflicted: cardActions.filter((a) => a.action === 'card-conflict').length,
            chatsToImport: chatActions.filter((a) => a.action === 'import-new').length,
            chatsIdentical: chatActions.filter((a) => a.action === 'skip-identical').length,
            chatsToFastForward: chatActions.filter((a) => a.action === 'fast-forward').length,
            chatsToKeepBoth: chatActions.filter((a) => a.action === 'keep-both').length,
        },
    };
}

function defaultGetHeaders(json = false) {
    const ctx = globalThis.SillyTavern?.getContext?.() || null;
    const base = typeof ctx?.getRequestHeaders === 'function' ? ctx.getRequestHeaders() : {};
    return json ? { ...base, 'Content-Type': 'application/json' } : { ...base };
}

async function postJson(fetchFn, getHeaders, url, body) {
    const response = await fetchFn(url, {
        method: 'POST',
        headers: getHeaders(true),
        cache: 'no-store',
        body: JSON.stringify(body),
    });
    const text = await response.text();
    let data = null;
    if (text) {
        try {
            data = JSON.parse(text);
        } catch {
            data = text;
        }
    }
    return { ok: response.ok, status: response.status, data };
}

async function postBytes(fetchFn, getHeaders, url, body) {
    const response = await fetchFn(url, {
        method: 'POST',
        headers: getHeaders(true),
        cache: 'no-store',
        body: JSON.stringify(body),
    });
    const buf = await response.arrayBuffer();
    return { ok: response.ok, status: response.status, bytes: new Uint8Array(buf) };
}

async function postFormData(fetchFn, getHeaders, url, fields, fileFieldName, fileBlob, fileName) {
    const form = new FormData();
    for (const [key, value] of Object.entries(fields)) {
        form.append(key, String(value));
    }
    form.append(fileFieldName, fileBlob, fileName);

    const headers = { ...getHeaders(false) };
    // Never force Content-Type on FormData so the runtime sets the multipart boundary.
    delete headers['Content-Type'];
    delete headers['content-type'];

    const response = await fetchFn(url, {
        method: 'POST',
        headers,
        cache: 'no-store',
        body: form,
    });
    const text = await response.text();
    let data = null;
    if (text) {
        try {
            data = JSON.parse(text);
        } catch {
            data = text;
        }
    }
    return { ok: response.ok, status: response.status, data };
}

/**
 * Exports all SillyBunny character cards and single chats into a `sbsync-bundle/1` ZIP archive
 * using only SillyBunny's built-in CSRF-authenticated routes.
 * @param {{
 *   fetchFn?: Function,
 *   getHeaders?: (json?: boolean) => Record<string, string>,
 *   zipLib?: any,
 *   sourceDeviceId?: string,
 *   sourceDeviceName?: string,
 *   onProgress?: (progress: object) => void,
 *   now?: () => string,
 * }} [options]
 */
export async function exportLibraryBundle(options = {}) {
    const fetchFn = options.fetchFn ?? globalThis.fetch;
    if (typeof fetchFn !== 'function') {
        throw new Error('exportLibraryBundle requires a fetch implementation.');
    }
    const getHeaders = options.getHeaders ?? defaultGetHeaders;
    const onProgress = typeof options.onProgress === 'function' ? options.onProgress : () => {};
    const nowFn = typeof options.now === 'function' ? options.now : () => new Date().toISOString();

    onProgress({ phase: 'listing-characters' });
    const charsRes = await postJson(fetchFn, getHeaders, '/api/characters/all', {});
    if (!charsRes.ok || !Array.isArray(charsRes.data)) {
        throw new Error(`Failed to list characters (status ${charsRes.status}).`);
    }

    const characters = [...charsRes.data]
        .filter((c) => c && typeof c.avatar === 'string' && c.avatar)
        .sort((a, b) => a.avatar.localeCompare(b.avatar));

    const zipEntries = new Map();
    const manifestCards = [];
    const manifestChats = [];

    for (let i = 0; i < characters.length; i++) {
        const char = characters[i];
        const avatar = validateCardAvatarName(char.avatar);
        const charName = typeof char.name === 'string' && char.name ? char.name : stripAvatarExtension(avatar);
        onProgress({ phase: 'exporting-card', avatar, index: i, total: characters.length });

        const exportCardRes = await postBytes(fetchFn, getHeaders, '/api/characters/export', {
            format: getCardImportFileType(avatar),
            avatar_url: avatar,
        });
        if (!exportCardRes.ok) {
            throw new Error(`Failed to export character card "${avatar}" (status ${exportCardRes.status}).`);
        }

        const cardBytes = exportCardRes.bytes;
        const cardPath = validateBundlePath(`cards/${avatar}`);
        zipEntries.set(cardPath, cardBytes);
        manifestCards.push({
            avatar,
            name: charName,
            sha256: sha256Hex(cardBytes),
            filePath: cardPath,
            size: cardBytes.byteLength,
        });

        const chatsListRes = await postJson(fetchFn, getHeaders, '/api/characters/chats', {
            avatar_url: avatar,
        });
        if (!chatsListRes.ok) {
            throw new Error(`Failed to list chats for "${avatar}" (status ${chatsListRes.status}).`);
        }
        // SillyBunny returns { error: true } when a character has no chat folder yet.
        const chatItems = Array.isArray(chatsListRes.data)
            ? [...chatsListRes.data].filter((item) => item && typeof item.file_name === 'string' && item.file_name)
            : [];
        chatItems.sort((a, b) => a.file_name.localeCompare(b.file_name));

        for (const item of chatItems) {
            const stem = sanitizeChatFileName(item.file_name);
            const fileName = `${stem}.jsonl`;
            onProgress({ phase: 'exporting-chat', avatar, fileName });

            let rawJsonl = null;
            const exportChatRes = await postJson(fetchFn, getHeaders, '/api/chats/export', {
                avatar_url: avatar,
                file: fileName,
                format: 'jsonl',
                is_group: false,
                exportfilename: stem,
            });
            if (exportChatRes.ok && isPlainObject(exportChatRes.data) && typeof exportChatRes.data.result === 'string') {
                rawJsonl = exportChatRes.data.result;
            } else {
                const getChatRes = await postJson(fetchFn, getHeaders, '/api/chats/get', {
                    avatar_url: avatar,
                    file_name: stem,
                });
                if (!getChatRes.ok || !Array.isArray(getChatRes.data)) {
                    throw new Error(`Failed to export chat "${avatar}/${fileName}" (status ${exportChatRes.status}).`);
                }
                rawJsonl = getChatRes.data.map((row) => JSON.stringify(row)).join('\n');
            }

            const chatBytes = textEncoder.encode(rawJsonl);
            const hashed = hashChatContent(rawJsonl);
            const chatPath = validateBundlePath(`chats/${avatar}/${fileName}`);
            zipEntries.set(chatPath, chatBytes);
            manifestChats.push({
                characterAvatar: avatar,
                characterName: charName,
                fileName,
                normalizedSha256: hashed.normalizedSha256,
                rawSha256: sha256Hex(chatBytes),
                messageCount: hashed.messageCount,
                filePath: chatPath,
                size: chatBytes.byteLength,
            });
        }
    }

    const manifest = {
        format: BUNDLE_FORMAT,
        sourceDeviceId: typeof options.sourceDeviceId === 'string' && options.sourceDeviceId
            ? options.sourceDeviceId
            : 'unknown',
        sourceDeviceName: typeof options.sourceDeviceName === 'string' && options.sourceDeviceName
            ? options.sourceDeviceName
            : 'SillyBunny',
        createdAt: nowFn(),
        cards: manifestCards,
        chats: manifestChats,
    };

    zipEntries.set('manifest.json', textEncoder.encode(JSON.stringify(manifest, null, 2)));
    const bytes = await writeZipEntries(zipEntries, options.zipLib);
    onProgress({ phase: 'complete', cardsCount: manifestCards.length, chatsCount: manifestChats.length });

    return {
        bytes,
        manifest,
        summary: {
            cardsCount: manifestCards.length,
            chatsCount: manifestChats.length,
            totalBytes: bytes.byteLength,
        },
    };
}

async function importChatViaRoute({ fetchFn, getHeaders, targetAvatar, chatMeta, chatBytes, headerUserName }) {
    const fileName = ensureJsonlFileName(chatMeta.fileName);
    const fields = {
        avatar_url: targetAvatar,
        file_type: 'jsonl',
        character_name: chatMeta.characterName || stripAvatarExtension(targetAvatar),
        user_name: headerUserName || 'User',
    };
    const res = await postFormData(
        fetchFn,
        getHeaders,
        '/api/chats/import',
        fields,
        'avatar',
        new Blob([chatBytes], { type: 'application/x-ndjson' }),
        fileName,
    );
    if (!res.ok || !isPlainObject(res.data) || res.data.error || !res.data.res) {
        throw new Error(`Chat import failed for "${targetAvatar}/${fileName}" (status ${res.status}).`);
    }
    return res.data;
}

/**
 * Validates and imports a `sbsync-bundle/1` archive into SillyBunny via built-in
 * CSRF-authenticated routes. Rejects corrupt/tampered/unsafe bundles with ZERO writes.
 * @param {Uint8Array|ArrayBuffer|ArrayBufferView} bundleBytes
 * @param {{
 *   fetchFn?: Function,
 *   getHeaders?: (json?: boolean) => Record<string, string>,
 *   zipLib?: any,
 *   peerBaseStore?: { get?: (peerId: string) => any, set?: (peerId: string, manifest: object) => any },
 *   onProgress?: (progress: object) => void,
 *   allowShrink?: boolean,
 *   maxEntries?: number,
 *   maxSingleEntryBytes?: number,
 *   maxTotalBytes?: number,
 * }} [options]
 */
export async function importLibraryBundle(bundleBytes, options = {}) {
    const fetchFn = options.fetchFn ?? globalThis.fetch;
    if (typeof fetchFn !== 'function') {
        throw new Error('importLibraryBundle requires a fetch implementation.');
    }
    const getHeaders = options.getHeaders ?? defaultGetHeaders;
    const onProgress = typeof options.onProgress === 'function' ? options.onProgress : () => {};
    const allowShrink = options.allowShrink === true;

    // Step 1: Fail-closed bundle extraction and full cryptographic integrity check BEFORE any network/write call.
    onProgress({ phase: 'validating-bundle' });
    const entries = await readZipEntries(bundleBytes, {
        zipLib: options.zipLib,
        maxEntries: options.maxEntries,
        maxSingleEntryBytes: options.maxSingleEntryBytes,
        maxTotalBytes: options.maxTotalBytes,
    });

    const manifestBytes = entries.get('manifest.json');
    if (!manifestBytes) {
        throw new Error('Corrupt bundle: missing manifest.json.');
    }

    let rawManifest;
    try {
        rawManifest = JSON.parse(textDecoder.decode(manifestBytes));
    } catch {
        throw new Error('Corrupt bundle: manifest.json is not valid UTF-8 JSON.');
    }

    const manifest = validateBundleManifest(rawManifest);

    const cardPayloads = new Map();
    for (const card of manifest.cards) {
        const cardBytes = entries.get(card.filePath);
        if (!cardBytes) {
            throw new Error(`Corrupt bundle: missing card file "${card.filePath}".`);
        }
        if (cardBytes.byteLength !== card.size) {
            throw new Error(`Corrupt bundle: size mismatch for "${card.filePath}".`);
        }
        if (sha256Hex(cardBytes) !== card.sha256) {
            throw new Error(`Corrupt bundle: SHA-256 mismatch for "${card.filePath}".`);
        }
        cardPayloads.set(card.filePath, cardBytes);
    }

    const chatPayloads = new Map();
    for (const chat of manifest.chats) {
        const chatBytes = entries.get(chat.filePath);
        if (!chatBytes) {
            throw new Error(`Corrupt bundle: missing chat file "${chat.filePath}".`);
        }
        if (chatBytes.byteLength !== chat.size) {
            throw new Error(`Corrupt bundle: size mismatch for "${chat.filePath}".`);
        }
        if (chat.rawSha256 && sha256Hex(chatBytes) !== chat.rawSha256) {
            throw new Error(`Corrupt bundle: raw SHA-256 mismatch for "${chat.filePath}".`);
        }
        let chatText;
        try {
            chatText = textDecoder.decode(chatBytes);
        } catch {
            throw new Error(`Corrupt bundle: invalid UTF-8 in chat "${chat.filePath}".`);
        }
        const hashed = hashChatContent(chatText);
        if (!hashed.isValidJsonl) {
            throw new Error(`Corrupt bundle: invalid JSONL chat "${chat.filePath}".`);
        }
        if (hashed.normalizedSha256 !== chat.normalizedSha256) {
            throw new Error(`Corrupt bundle: normalized SHA-256 mismatch for "${chat.filePath}".`);
        }
        chatPayloads.set(chat.filePath, {
            bytes: chatBytes,
            text: chatText,
            records: parseChatJsonlLines(chatText),
            header: hashed.header,
        });
    }

    // Step 2: Load per-peer base manifest (needed for mapped localFileName lookup) and inspect live target.
    const baseManifest = options.peerBaseStore?.get
        ? (await options.peerBaseStore.get(manifest.sourceDeviceId)) ?? null
        : null;

    const baseLocalFileByChatKey = new Map();
    if (baseManifest && Array.isArray(baseManifest.chats)) {
        for (const bc of baseManifest.chats) {
            if (bc?.characterAvatar && bc?.fileName && typeof bc?.localFileName === 'string' && bc.localFileName) {
                try {
                    const incStem = sanitizeChatFileName(bc.fileName);
                    const mapStem = sanitizeChatFileName(bc.localFileName);
                    baseLocalFileByChatKey.set(`${bc.characterAvatar.toLowerCase()}\0${incStem.toLowerCase()}`, mapStem);
                } catch {
                    // Ignore invalid base entry
                }
            }
        }
    }

    onProgress({ phase: 'inspecting-local-library' });
    const charsRes = await postJson(fetchFn, getHeaders, '/api/characters/all', {});
    if (!charsRes.ok || !Array.isArray(charsRes.data)) {
        throw new Error(`Failed to inspect local characters (status ${charsRes.status}).`);
    }

    const localCards = [];
    for (const char of charsRes.data) {
        if (!char || typeof char.avatar !== 'string' || !char.avatar) {
            continue;
        }
        const exportRes = await postBytes(fetchFn, getHeaders, '/api/characters/export', {
            format: getCardImportFileType(char.avatar),
            avatar_url: char.avatar,
        });
        if (!exportRes.ok) {
            throw new Error(`Failed to export local character "${char.avatar}" for comparison (status ${exportRes.status}).`);
        }
        localCards.push({
            avatar: char.avatar,
            name: typeof char.name === 'string' ? char.name : stripAvatarExtension(char.avatar),
            sha256: sha256Hex(exportRes.bytes),
        });
    }

    const localCardByHash = new Map(localCards.map((c) => [c.sha256, c]));
    const localCardByAvatarLower = new Map(localCards.map((c) => [c.avatar.toLowerCase(), c]));

    // Determine which character avatars on target might hold chats referenced in the bundle.
    const candidateAvatars = new Set();
    const neededStemsByAvatarLower = new Map();
    const recordNeededStem = (avatar, stem) => {
        const lower = avatar.toLowerCase();
        if (!neededStemsByAvatarLower.has(lower)) {
            neededStemsByAvatarLower.set(lower, new Set());
        }
        neededStemsByAvatarLower.get(lower).add(stem.toLowerCase());
    };

    for (const chat of manifest.chats) {
        const incomingCard = manifest.cards.find((c) => c.avatar.toLowerCase() === chat.characterAvatar.toLowerCase());
        const matchedCard = incomingCard ? localCardByHash.get(incomingCard.sha256) : null;
        const localSameName = localCardByAvatarLower.get(chat.characterAvatar.toLowerCase());
        const resolvedAvatar = matchedCard?.avatar || localSameName?.avatar || chat.characterAvatar;
        const mappedStem = baseLocalFileByChatKey.get(`${chat.characterAvatar.toLowerCase()}\0${chat.stem.toLowerCase()}`);

        candidateAvatars.add(resolvedAvatar);
        recordNeededStem(resolvedAvatar, chat.stem);
        if (mappedStem) {
            recordNeededStem(resolvedAvatar, mappedStem);
        }
        if (resolvedAvatar.toLowerCase() !== chat.characterAvatar.toLowerCase()) {
            candidateAvatars.add(chat.characterAvatar);
            recordNeededStem(chat.characterAvatar, chat.stem);
            if (mappedStem) {
                recordNeededStem(chat.characterAvatar, mappedStem);
            }
        }
    }

    const localChats = [];
    for (const avatar of candidateAvatars) {
        const listRes = await postJson(fetchFn, getHeaders, '/api/characters/chats', {
            avatar_url: avatar,
        });
        if (!listRes.ok) {
            throw new Error(`Failed to list local chats for "${avatar}" (status ${listRes.status}).`);
        }
        const chatEntries = Array.isArray(listRes.data) ? listRes.data : [];
        const neededStems = neededStemsByAvatarLower.get(avatar.toLowerCase()) || new Set();

        for (const item of chatEntries) {
            if (!item || typeof item.file_name !== 'string') {
                continue;
            }
            let stem;
            try {
                stem = sanitizeChatFileName(item.file_name);
            } catch {
                continue;
            }
            if (!neededStems.has(stem.toLowerCase())) {
                continue;
            }
            const getRes = await postJson(fetchFn, getHeaders, '/api/chats/get', {
                avatar_url: avatar,
                file_name: stem,
            });
            if (!getRes.ok || !Array.isArray(getRes.data) || getRes.data.length === 0) {
                throw new Error(`Failed to load local chat "${avatar}/${stem}" (status ${getRes.status}).`);
            }
            const normalizedText = normalizeChatRecordsForHash(getRes.data);
            if (!normalizedText) {
                throw new Error(`Local chat "${avatar}/${stem}" has invalid structure.`);
            }
            localChats.push({
                characterAvatar: avatar,
                fileName: `${stem}.jsonl`,
                normalizedSha256: sha256Hex(normalizedText),
                messageCount: Math.max(0, getRes.data.length - 1),
                integrity: getRes.data[0]?.chat_metadata?.integrity ?? null,
            });
        }
    }

    const plan = planBundleImport({
        bundleManifest: manifest,
        localCards,
        localChats,
        baseManifest,
        allowShrink,
    });

    const summary = {
        cardsAdded: 0,
        cardsSkipped: 0,
        cardsConflicted: 0,
        conflictedCards: [],
        chatsImported: 0,
        chatsFastForwarded: 0,
        chatsKeptBoth: 0,
        chatsIdentical: 0,
        errors: [],
        updatedBaseManifest: null,
        plan,
    };

    const avatarRedirects = new Map();
    const baseCardsByAvatar = new Map();
    if (baseManifest && Array.isArray(baseManifest.cards)) {
        for (const c of baseManifest.cards) {
            if (c?.avatar) {
                baseCardsByAvatar.set(c.avatar.toLowerCase(), c);
            }
        }
    }

    // Step 4a: Execute card actions FIRST.
    for (const action of plan.cardActions) {
        if (action.action === 'skip-identical') {
            summary.cardsSkipped += 1;
            avatarRedirects.set(action.card.avatar, action.localCard.avatar);
            baseCardsByAvatar.set(action.card.avatar.toLowerCase(), {
                avatar: action.card.avatar,
                sha256: action.card.sha256,
            });
            continue;
        }

        if (action.action === 'card-conflict') {
            summary.cardsConflicted += 1;
            summary.conflictedCards.push({
                avatar: action.card.avatar,
                name: action.card.name,
                reason: action.reason,
            });
            avatarRedirects.set(action.card.avatar, action.localCard.avatar);
            continue;
        }

        if (action.action === 'import-card') {
            onProgress({ phase: 'importing-card', avatar: action.card.avatar });
            const cardBytes = cardPayloads.get(action.card.filePath);
            const fileType = getCardImportFileType(action.card.avatar);
            const mimeType = fileType === 'json' ? 'application/json' : 'image/png';
            try {
                // NEVER pass preserved_name: SillyBunny overwrites characters without backup.
                const res = await postFormData(
                    fetchFn,
                    getHeaders,
                    '/api/characters/import',
                    { file_type: fileType },
                    'avatar',
                    new Blob([cardBytes], { type: mimeType }),
                    action.card.avatar,
                );
                if (!res.ok || !isPlainObject(res.data) || res.data.error || !res.data.file_name) {
                    throw new Error(`Card import failed for "${action.card.avatar}" (status ${res.status}).`);
                }
                const importedAvatar = `${res.data.file_name}.png`;
                avatarRedirects.set(action.card.avatar, importedAvatar);
                summary.cardsAdded += 1;
                baseCardsByAvatar.set(action.card.avatar.toLowerCase(), {
                    avatar: action.card.avatar,
                    sha256: action.card.sha256,
                });
            } catch (err) {
                summary.errors.push({
                    type: 'card',
                    avatar: action.card.avatar,
                    message: err?.message || 'Card import failed.',
                });
            }
        }
    }

    const baseChatsByKey = new Map();
    if (baseManifest && Array.isArray(baseManifest.chats)) {
        for (const c of baseManifest.chats) {
            if (c?.characterAvatar && c?.fileName) {
                try {
                    const st = sanitizeChatFileName(c.fileName);
                    baseChatsByKey.set(`${c.characterAvatar.toLowerCase()}\0${st.toLowerCase()}`, c);
                } catch {
                    // Ignore malformed legacy base entry
                }
            }
        }
    }

    const recordSyncedChatBase = (chat, localFileName = null) => {
        const key = `${chat.characterAvatar.toLowerCase()}\0${chat.stem.toLowerCase()}`;
        const existing = baseChatsByKey.get(key);
        const entry = {
            characterAvatar: chat.characterAvatar,
            fileName: chat.fileName,
            normalizedSha256: chat.normalizedSha256,
            messageCount: chat.messageCount,
        };
        const resolvedLocalFile = localFileName || existing?.localFileName || null;
        if (resolvedLocalFile) {
            entry.localFileName = resolvedLocalFile;
        }
        baseChatsByKey.set(key, entry);
    };

    // Step 4b: Execute chat actions AFTER cards.
    for (const action of plan.chatActions) {
        const targetAvatar = avatarRedirects.get(action.chat.characterAvatar) || action.targetAvatar;
        const payload = chatPayloads.get(action.chat.filePath);

        if (action.action === 'skip-identical') {
            summary.chatsIdentical += 1;
            recordSyncedChatBase(action.chat, action.localChat?.fileName || null);
            continue;
        }

        if (action.action === 'import-new') {
            onProgress({ phase: 'importing-chat', avatar: targetAvatar, fileName: action.chat.fileName });
            try {
                const imported = await importChatViaRoute({
                    fetchFn,
                    getHeaders,
                    targetAvatar,
                    chatMeta: action.chat,
                    chatBytes: payload.bytes,
                    headerUserName: payload.header?.user_name,
                });
                const importedLocalName = Array.isArray(imported.fileNames) && imported.fileNames[0]
                    ? imported.fileNames[0]
                    : null;
                summary.chatsImported += 1;
                recordSyncedChatBase(action.chat, importedLocalName);
            } catch (err) {
                summary.errors.push({
                    type: 'chat',
                    avatar: targetAvatar,
                    fileName: action.chat.fileName,
                    message: err?.message || 'Chat import failed.',
                });
            }
            continue;
        }

        if (action.action === 'keep-both') {
            onProgress({ phase: 'keeping-both-chat', avatar: targetAvatar, fileName: action.chat.fileName });
            try {
                await importChatViaRoute({
                    fetchFn,
                    getHeaders,
                    targetAvatar,
                    chatMeta: action.chat,
                    chatBytes: payload.bytes,
                    headerUserName: payload.header?.user_name,
                });
                summary.chatsKeptBoth += 1;
            } catch (err) {
                summary.errors.push({
                    type: 'chat',
                    avatar: targetAvatar,
                    fileName: action.chat.fileName,
                    message: err?.message || 'Keep-both import failed.',
                });
            }
            continue;
        }

        if (action.action === 'fast-forward') {
            onProgress({ phase: 'fast-forwarding-chat', avatar: targetAvatar, fileName: action.chat.fileName });
            try {
                // Re-read live target immediately before write: never rely solely on server guards.
                const liveRes = await postJson(fetchFn, getHeaders, '/api/chats/get', {
                    avatar_url: targetAvatar,
                    file_name: action.stem,
                });
                if (!liveRes.ok || !Array.isArray(liveRes.data) || liveRes.data.length === 0) {
                    throw new Error(`Pre-write verification failed for "${targetAvatar}/${action.stem}" (status ${liveRes.status}).`);
                }

                const liveNormalized = normalizeChatRecordsForHash(liveRes.data);
                if (!liveNormalized) {
                    throw new Error(`Pre-write verification encountered invalid live chat "${targetAvatar}/${action.stem}".`);
                }
                const liveSha = sha256Hex(liveNormalized);
                const liveMessageCount = Math.max(0, liveRes.data.length - 1);

                if (liveSha === action.chat.normalizedSha256) {
                    summary.chatsIdentical += 1;
                    recordSyncedChatBase(action.chat);
                    continue;
                }

                const liveShrink = !allowShrink
                    && liveMessageCount > 0
                    && action.chat.messageCount !== null
                    && action.chat.messageCount < liveMessageCount;

                if (liveSha !== action.baseEntry.normalizedSha256 || liveShrink) {
                    // Target mutated concurrently or unexpected shrink: fall back to keep-both!
                    await importChatViaRoute({
                        fetchFn,
                        getHeaders,
                        targetAvatar,
                        chatMeta: action.chat,
                        chatBytes: payload.bytes,
                        headerUserName: payload.header?.user_name,
                    });
                    summary.chatsKeptBoth += 1;
                    continue;
                }

                const currentIntegrity = liveRes.data[0]?.chat_metadata?.integrity;
                const saveRecords = JSON.parse(JSON.stringify(payload.records));
                if (!isPlainObject(saveRecords[0].chat_metadata)) {
                    saveRecords[0].chat_metadata = {};
                }
                if (typeof currentIntegrity === 'string' && currentIntegrity) {
                    saveRecords[0].chat_metadata.integrity = currentIntegrity;
                } else {
                    delete saveRecords[0].chat_metadata.integrity;
                }

                // NEVER send force: true on fast-forward!
                const saveRes = await postJson(fetchFn, getHeaders, '/api/chats/save', {
                    avatar_url: targetAvatar,
                    file_name: action.stem,
                    chat: saveRecords,
                });

                if (saveRes.status === 400 || saveRes.status === 409) {
                    // Concurrent race or server shrink guard triggered: preserve both copies via import.
                    await importChatViaRoute({
                        fetchFn,
                        getHeaders,
                        targetAvatar,
                        chatMeta: action.chat,
                        chatBytes: payload.bytes,
                        headerUserName: payload.header?.user_name,
                    });
                    summary.chatsKeptBoth += 1;
                    continue;
                }

                if (!saveRes.ok || !isPlainObject(saveRes.data) || !saveRes.data.ok) {
                    throw new Error(`Fast-forward save failed for "${targetAvatar}/${action.stem}" (status ${saveRes.status}).`);
                }

                summary.chatsFastForwarded += 1;
                recordSyncedChatBase(action.chat, action.localChat?.fileName || null);
            } catch (err) {
                summary.errors.push({
                    type: 'chat',
                    avatar: targetAvatar,
                    fileName: action.chat.fileName,
                    message: err?.message || 'Fast-forward failed.',
                });
            }
        }
    }

    const updatedBaseManifest = {
        format: BUNDLE_FORMAT,
        sourceDeviceId: manifest.sourceDeviceId,
        sourceDeviceName: manifest.sourceDeviceName,
        updatedAt: new Date().toISOString(),
        cards: Array.from(baseCardsByAvatar.values()),
        chats: Array.from(baseChatsByKey.values()),
    };
    summary.updatedBaseManifest = updatedBaseManifest;

    if (options.peerBaseStore?.set) {
        await options.peerBaseStore.set(manifest.sourceDeviceId, updatedBaseManifest);
    }

    onProgress({ phase: 'complete', summary });
    return summary;
}
