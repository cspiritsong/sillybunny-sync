import os from 'node:os';

export const PROTOCOL_VERSION = 'sbsync/1';
export const DEFAULT_SYNC_PORT = 4449;
export const DEFAULT_UI_PORT = 4450;
export const DEFAULT_DISCOVERY_PORT = 4448;
export const DISCOVERY_MULTICAST_ADDR = '239.255.44.49';
export const DISCOVERY_INTERVAL_MS = 5_000;
export const DISCOVERY_TTL_MS = 20_000;
export const DEFAULT_AUTO_SYNC_INTERVAL_MS = 30_000;
export const AUTO_SYNC_DEBOUNCE_MS = 5_000;
export const AUTO_SYNC_MAX_BACKOFF_MS = 5 * 60 * 1000;
export const MAX_FILE_BYTES = 100 * 1024 * 1024;
export const MAX_CHUNKED_FILE_BYTES = 500 * 1024 * 1024;
export const BLOB_CHUNK_BYTES = 4 * 1024 * 1024;
export const PAIR_TTL_MS = 10 * 60 * 1000;
export const PAIR_MAX_ATTEMPTS = 5;
export const RPC_MAX_SKEW_MS = 120 * 1000;
export const MAX_NONCE_CACHE = 4096;
export const STATE_DIR_NAME = '.sb-sync';

export const DEFAULT_TRANSFER_CONCURRENCY = 4;
export const BATCH_FLUSH_COUNT = 50;
export const BATCH_FLUSH_INTERVAL_MS = 2_000;
export const GZIP_MIN_BYTES = 1024;
export const MAX_BACKUP_SNAPSHOTS = 15;
export const MIN_BACKUP_KEEP = 3;
export const MAX_BACKUP_TOTAL_BYTES = 500 * 1024 * 1024;
export const WINDOWS_FS_RETRY_DELAYS_MS = Object.freeze([0, 50, 125, 250]);

export const DEFAULT_BACKUP_SCOPES = Object.freeze({
    chats: true,
    settings: true,
    characters: true,
    media: false,
});

export const DEFAULT_SYNC_SCOPES = Object.freeze({
    chats: true,
    settings: true,
    characters: true,
    media: true,
});

const BACKUP_CATEGORY_BY_TOP = Object.freeze({
    'chats': 'chats',
    'group chats': 'chats',
    'conversations': 'chats',
    'characters': 'characters',
    'User Avatars': 'characters',
    'groups': 'characters',
    'backgrounds': 'media',
    'assets': 'media',
    'vectors': 'media',
    'settings.json': 'settings',
    'secrets.json': 'settings',
    'entity-date-added.json': 'settings',
    'entity-last-chat.json': 'settings',
    'worlds': 'settings',
    'OpenAI Settings': 'settings',
    'KoboldAI Settings': 'settings',
    'NovelAI Settings': 'settings',
    'TextGen Settings': 'settings',
    'instruct': 'settings',
    'context': 'settings',
    'sysprompt': 'settings',
    'reasoning': 'settings',
    'QuickReplies': 'settings',
    'InChatAgents': 'settings',
    'InChatAgentGroups': 'settings',
    'themes': 'settings',
    'movingUI': 'settings',
    'user': 'settings',
    'extensions': 'settings',
});

export function getBackupCategoryForPath(relPath) {
    if (typeof relPath !== 'string' || !relPath) {
        return 'settings';
    }
    const slash = relPath.indexOf('/');
    const top = slash === -1 ? relPath : relPath.slice(0, slash);
    return Object.prototype.hasOwnProperty.call(BACKUP_CATEGORY_BY_TOP, top)
        ? BACKUP_CATEGORY_BY_TOP[top]
        : 'settings';
}

export const getSyncCategoryForPath = getBackupCategoryForPath;

export const DEVICE_LOCAL_TOP_SETTINGS_KEYS = Object.freeze(new Set([
    '_version',
    'active_character',
    'active_group',
    'active_conversation',
    'firstRun',
    'background_embedding',
]));

export const DEVICE_LOCAL_POWER_USER_KEYS = Object.freeze(new Set([
    'chat_width',
    'font_scale',
    'movingUI',
    'movingUIState',
    'movingUIPreset',
    'compact_input_area',
    'fast_ui_mode',
    'reduced_motion',
    'noShadows',
    'blur_strength',
    'shadow_width',
    'ui_mode',
    'waifuMode',
    'zoomed_avatar_magnification',
    'send_on_enter',
    'play_message_sound',
    'play_sound_unfocused',
    'hideChatAvatars_enabled',
    'expand_message_actions',
    'auto_scroll_chat_to_bottom',
    'enableZenSliders',
]));

export const DEVICE_LOCAL_POWER_USER_PATTERN = /^(?:desktop_|mobile_|android_|ios_webkit_|sb_.*(?:layout|topbar|nav|viewport|panel|drawer))/i;

export const SYNC_DIRS = Object.freeze([
    'worlds',
    'user',
    'User Avatars',
    'groups',
    'group chats',
    'chats',
    'characters',
    'backgrounds',
    'NovelAI Settings',
    'KoboldAI Settings',
    'OpenAI Settings',
    'TextGen Settings',
    'themes',
    'movingUI',
    'extensions',
    'instruct',
    'context',
    'QuickReplies',
    'assets',
    'vectors',
    'sysprompt',
    'reasoning',
    'InChatAgents',
    'InChatAgentGroups',
    'conversations',
]);

export const SYNC_FILES = Object.freeze([
    'settings.json',
    'entity-date-added.json',
    'entity-last-chat.json',
]);
export const OPT_IN_FILES = Object.freeze(['secrets.json']);
export const HEAVY_OPTIONAL_DIRS = Object.freeze(new Set(['vectors']));

export const COMPRESSIBLE_EXTENSIONS = Object.freeze(new Set([
    '.json',
    '.jsonl',
    '.txt',
    '.md',
    '.yaml',
    '.yml',
    '.css',
    '.js',
    '.mjs',
    '.html',
    '.htm',
    '.xml',
    '.svg',
    '.csv',
    '.log',
]));

export const SYNC_PRIORITY_BY_TOP = Object.freeze({
    'settings.json': 0,
    'secrets.json': 0,
    'entity-date-added.json': 1,
    'entity-last-chat.json': 1,
    'worlds': 1,
    'OpenAI Settings': 1,
    'KoboldAI Settings': 1,
    'NovelAI Settings': 1,
    'TextGen Settings': 1,
    'instruct': 1,
    'context': 1,
    'sysprompt': 1,
    'reasoning': 1,
    'QuickReplies': 1,
    'InChatAgents': 1,
    'InChatAgentGroups': 1,
    'themes': 1,
    'movingUI': 1,
    'user': 1,
    'extensions': 1,
    'characters': 2,
    'User Avatars': 2,
    'groups': 2,
    'chats': 3,
    'group chats': 3,
    'conversations': 3,
    'backgrounds': 4,
    'assets': 4,
    'vectors': 5,
});

export const EXCLUDED_DIR_NAMES = new Set([
    '.git',
    'node_modules',
    '_cache',
    '.sb-sync',
    'backups',
    'thumbnails',
]);

export const EXCLUDED_FILE_PATTERNS = Object.freeze([
    /\.sqlite$/i,
    /\.sqlite-wal$/i,
    /\.sqlite-shm$/i,
    /\.sqlite-journal$/i,
    /\.db$/i,
    /\.db-wal$/i,
    /\.db-shm$/i,
    /\.tmp$/i,
    /\.lock$/i,
    /\.sync-conflict-/i,
    /^\.DS_Store$/i,
    /^Thumbs\.db$/i,
]);

// Prefer LAN first so same-Wi-Fi traffic stays fast and direct; Tailscale stays next as automatic fallback.
const KIND_ORDER = Object.freeze({
    lan: 0,
    tailscale: 1,
    other: 2,
});

export function classifyIpv4(address) {
    if (typeof address !== 'string') {
        return 'other';
    }
    const parts = address.split('.').map((part) => Number(part));
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
        return 'other';
    }
    const [a, b] = parts;
    if (a === 100 && b >= 64 && b <= 127) {
        return 'tailscale';
    }
    if (
        a === 10 ||
        (a === 192 && b === 168) ||
        (a === 172 && b >= 16 && b <= 31)
    ) {
        return 'lan';
    }
    return 'other';
}

function isExcludedDummyIpv4(address) {
    if (typeof address !== 'string') {
        return true;
    }
    const parts = address.split('.').map((part) => Number(part));
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
        return true;
    }
    const [a, b, c] = parts;
    // Exclude 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16 (link-local), RFC 5737 TEST-NETs (192.0.2/24, 198.51.100/24, 203.0.113/24)
    if (a === 0 || a === 127) {
        return true;
    }
    if (a === 169 && b === 254) {
        return true;
    }
    if (a === 192 && b === 0 && c === 2) {
        return true;
    }
    if (a === 198 && b === 51 && c === 100) {
        return true;
    }
    if (a === 203 && b === 0 && c === 113) {
        return true;
    }
    return false;
}

export function getLanAddresses() {
    let ifaces;
    try {
        ifaces = os.networkInterfaces();
    } catch {
        return [];
    }
    const seen = new Set();
    const results = [];
    for (const entries of Object.values(ifaces)) {
        if (!Array.isArray(entries)) {
            continue;
        }
        for (const entry of entries) {
            if (!entry || entry.internal) {
                continue;
            }
            const isIpv4 = entry.family === 'IPv4' || entry.family === 4;
            if (!isIpv4 || typeof entry.address !== 'string' || !entry.address) {
                continue;
            }
            if (isExcludedDummyIpv4(entry.address)) {
                continue;
            }
            if (seen.has(entry.address)) {
                continue;
            }
            seen.add(entry.address);
            results.push({
                address: entry.address,
                kind: classifyIpv4(entry.address),
            });
        }
    }
    results.sort((left, right) => {
        const orderDiff = KIND_ORDER[left.kind] - KIND_ORDER[right.kind];
        if (orderDiff !== 0) {
            return orderDiff;
        }
        return left.address.localeCompare(right.address);
    });
    return results;
}
