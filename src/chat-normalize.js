import { canonicalizeJson } from './settings-filter.js';

const MAX_PREVIEW_PARSE_BYTES = 20 * 1024 * 1024;
const DEFAULT_MAX_PREVIEW_MESSAGES = 3;
const DEFAULT_MAX_SNIPPET_CHARS = 240;

function isPlainObject(value) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
        return false;
    }
    const proto = Object.getPrototypeOf(value);
    return proto === Object.prototype || proto === null;
}

function splitNonEmptyLines(text) {
    const clean = text.startsWith('\uFEFF') ? text.slice(1) : text;
    const rawLines = clean.split(/\r?\n/);
    const out = [];
    for (const line of rawLines) {
        const trimmed = line.trim();
        if (trimmed.length > 0) {
            out.push(trimmed);
        }
    }
    return out;
}

function normalizeHeaderForCompare(obj) {
    if (!isPlainObject(obj)) {
        return obj;
    }
    const clone = JSON.parse(JSON.stringify(obj));
    if (isPlainObject(clone.chat_metadata)) {
        delete clone.chat_metadata.integrity;
        delete clone.chat_metadata.chat_id_hash;
        if (
            isPlainObject(clone.chat_metadata.variables) &&
            Object.keys(clone.chat_metadata.variables).length === 0
        ) {
            delete clone.chat_metadata.variables;
        }
    }
    return clone;
}

/**
 * Returns true ONLY when two JSONL chat buffers hold the exact same messages
 * and header metadata after stripping SillyBunny's server-rotated
 * `chat_metadata.integrity` / `chat_metadata.chat_id_hash` fields.
 * Fails closed (returns false) on malformed JSONL or any real content diff.
 */
export function areChatsSemanticallyEqual(bufA, bufB) {
    if (!Buffer.isBuffer(bufA) || !Buffer.isBuffer(bufB)) {
        return false;
    }
    if (bufA.equals(bufB)) {
        return true;
    }
    let linesA;
    let linesB;
    try {
        linesA = splitNonEmptyLines(bufA.toString('utf8'));
        linesB = splitNonEmptyLines(bufB.toString('utf8'));
    } catch {
        return false;
    }
    if (linesA.length === 0 || linesA.length !== linesB.length) {
        return false;
    }

    try {
        const headerA = JSON.parse(linesA[0]);
        const headerB = JSON.parse(linesB[0]);
        if (!isPlainObject(headerA) || !isPlainObject(headerB)) {
            return false;
        }
        const hasChatMeta = isPlainObject(headerA.chat_metadata) || isPlainObject(headerB.chat_metadata);
        if (!hasChatMeta) {
            return false;
        }
        if (canonicalizeJson(normalizeHeaderForCompare(headerA)) !== canonicalizeJson(normalizeHeaderForCompare(headerB))) {
            return false;
        }
    } catch {
        return false;
    }

    for (let i = 1; i < linesA.length; i += 1) {
        if (linesA[i] === linesB[i]) {
            continue;
        }
        try {
            const msgA = JSON.parse(linesA[i]);
            const msgB = JSON.parse(linesB[i]);
            if (canonicalizeJson(msgA) !== canonicalizeJson(msgB)) {
                return false;
            }
        } catch {
            return false;
        }
    }
    return true;
}

/**
 * Extracts a bounded, UI-safe tail preview (message count + last N messages)
 * from a SillyBunny/SillyTavern .jsonl chat buffer for conflict inspection.
 */
export function extractChatTailPreview(
    buf,
    { maxMessages = DEFAULT_MAX_PREVIEW_MESSAGES, maxChars = DEFAULT_MAX_SNIPPET_CHARS } = {},
) {
    if (!Buffer.isBuffer(buf) || buf.length === 0) {
        return { messageCount: 0, tailMessages: [], truncated: false };
    }
    if (buf.length > MAX_PREVIEW_PARSE_BYTES) {
        return { messageCount: null, tailMessages: [], truncated: true };
    }

    const lines = splitNonEmptyLines(buf.toString('utf8'));
    if (lines.length === 0) {
        return { messageCount: 0, tailMessages: [], truncated: false };
    }

    let startIdx = 0;
    try {
        const first = JSON.parse(lines[0]);
        if (isPlainObject(first) && (isPlainObject(first.chat_metadata) || (!Object.prototype.hasOwnProperty.call(first, 'mes') && (first.user_name !== undefined || first.character_name !== undefined)))) {
            startIdx = 1;
        }
    } catch {
        // Treat line 0 as unreadable message line below
    }

    const messageCount = Math.max(0, lines.length - startIdx);
    const boundedMax = Math.max(1, Math.min(10, Number(maxMessages) || DEFAULT_MAX_PREVIEW_MESSAGES));
    const boundedChars = Math.max(40, Math.min(1000, Number(maxChars) || DEFAULT_MAX_SNIPPET_CHARS));
    const tailSlice = lines.slice(Math.max(startIdx, lines.length - boundedMax));
    const tailMessages = [];

    for (const rawLine of tailSlice) {
        try {
            const parsed = JSON.parse(rawLine);
            if (!isPlainObject(parsed)) {
                continue;
            }
            const name = typeof parsed.name === 'string' && parsed.name.trim()
                ? parsed.name.trim().slice(0, 64)
                : (parsed.is_user ? 'User' : 'Character');
            const rawMes = typeof parsed.mes === 'string' ? parsed.mes : '';
            const cleanMes = rawMes.replace(/\s+/g, ' ').trim();
            const snippet = cleanMes.length > boundedChars
                ? `${cleanMes.slice(0, boundedChars - 1)}…`
                : cleanMes;
            const sendDate = typeof parsed.send_date === 'string'
                ? parsed.send_date.trim().slice(0, 64)
                : '';
            tailMessages.push({
                name,
                isUser: Boolean(parsed.is_user),
                sendDate,
                snippet,
            });
        } catch {
            // Skip malformed trailing line
        }
    }

    return {
        messageCount,
        tailMessages,
        truncated: false,
    };
}
