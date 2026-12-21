import childProcess from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';

const CONTROL_CHARS_GLOBAL_RE = /[\x00-\x1f\x7f]/g;
const DOCKER_HEX_RE = /^[0-9a-f]{12,64}$/i;
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

const GENERIC_HOSTNAMES = new Set([
    'localhost',
    'localhost.localdomain',
    'localdomain',
    'android',
    'linux',
    'unknown',
    'none',
    'default',
    'device',
    'sillybunny',
    'sillybunny-device',
]);

const DISTRO_HOSTNAMES = new Set([
    'bazzite',
    'fedora',
    'ubuntu',
    'debian',
    'arch',
    'archlinux',
    'manjaro',
    'pop-os',
    'endeavouros',
    'nixos',
    'opensuse',
    'mint',
    'linuxmint',
    'cachyos',
    'garuda',
    'steamos',
    'steamdeck',
    'alpine',
    'kali',
    'raspberrypi',
]);

const OEM_PLACEHOLDER_PATTERNS = [
    /^to be filled/i,
    /^default string$/i,
    /^system product name$/i,
    /^system manufacturer$/i,
    /^not specified$/i,
    /^not applicable$/i,
    /^standard pc/i,
    /^virtual/i,
    /^vmware/i,
    /^qemu/i,
    /^kvm/i,
    /^bochs/i,
    /^o\.e\.m\.?$/i,
    /^unknown$/i,
    /^none$/i,
    /^n\/a$/i,
];

// SMBIOS chassis type codes
const LAPTOP_CHASSIS_TYPES = new Set([8, 9, 10, 11, 14, 30, 31, 32]);
const DESKTOP_CHASSIS_TYPES = new Set([3, 4, 5, 6, 7, 13, 15, 16, 35]);
const SERVER_CHASSIS_TYPES = new Set([17, 23, 25, 28, 29]);

// LocalSend-style fun, masked, easy-to-spot two-word codenames
const ALIAS_ADJECTIVES = [
    'Mellow', 'Sunny', 'Velvet', 'Crispy', 'Breezy', 'Peachy', 'Golden', 'Silver',
    'Amber', 'Cobalt', 'Minty', 'Coral', 'Quiet', 'Swift', 'Cozy', 'Lucky',
    'Plush', 'Frosty', 'Zesty', 'Toasty', 'Honey', 'Cinnamon', 'Cloudy', 'Starry',
    'Fuzzy', 'Tangy', 'Spry', 'Nifty', 'Dapper', 'Gentle', 'Misty', 'Snug',
    'Lemon', 'Berry', 'Maple', 'Cedar', 'Copper', 'Indigo', 'Clover', 'Ruby',
    'Sage', 'Linen', 'Caramel', 'Ginger', 'Vanilla', 'Matcha', 'Mocha', 'Cocoa',
];

const ALIAS_NOUNS = [
    'Tiger', 'Bunny', 'Otter', 'Fox', 'Panda', 'Waffle', 'Mango', 'Split',
    'Biscuit', 'Muffin', 'Pretzel', 'Noodle', 'Pudding', 'Truffle', 'Mochi', 'Donut',
    'Badger', 'Lynx', 'Puffin', 'Koala', 'Gecko', 'Robin', 'Finch', 'Wren',
    'Alpaca', 'Ferret', 'Heron', 'Marmot', 'Osprey', 'Kestrel', 'Quail', 'Rabbit',
    'Lemonade', 'Sundae', 'Pancake', 'Sorbet', 'Scone', 'Croissant', 'Dumpling', 'Boba',
    'Papaya', 'Lychee', 'Melon', 'Coconut', 'Apricot', 'Pistachio', 'Walnut', 'Cashew',
];

const SPECIAL_ALIASES = [
    'Banana Split',
    'Mellow Tiger',
    'Velvet Bunny',
    'Crispy Waffle',
    'Honey Badger',
    'Sunny Mango',
    'Matcha Mochi',
    'Peachy Otter',
    'Cinnamon Roll',
    'Frosty Puffin',
    'Toasty Biscuit',
    'Maple Pancake',
    'Caramel Sundae',
    'Minty Koala',
    'Cobalt Fox',
    'Golden Panda',
];

function cleanText(raw, maxLen = 64) {
    if (typeof raw !== 'string') {
        return '';
    }
    return raw
        .replace(/\u2019|\u2018/g, "'")
        .replace(CONTROL_CHARS_GLOBAL_RE, ' ')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, maxLen);
}

function titleCaseWord(word) {
    if (!word) {
        return '';
    }
    return word.charAt(0).toUpperCase() + word.slice(1);
}

export function isGenericHostname(raw) {
    const cleaned = cleanText(raw, 128).toLowerCase();
    if (!cleaned) {
        return true;
    }
    if (GENERIC_HOSTNAMES.has(cleaned)) {
        return true;
    }
    if (DOCKER_HEX_RE.test(cleaned)) {
        return true;
    }
    if (IPV4_RE.test(cleaned)) {
        return true;
    }
    return false;
}

/**
 * Generates a deterministic LocalSend-style masked codename (e.g. "Mellow Tiger", "Banana Split")
 * from a seed such as a deviceId.
 */
export function generateFriendlyAlias(seed = '') {
    const input = (typeof seed === 'string' && seed.trim())
        ? seed.trim()
        : crypto.randomBytes(12).toString('hex');
    const digest = crypto.createHash('sha256').update(`sbsync-masked-alias-v2|${input}`, 'utf8').digest();
    if (digest[0] < 38) {
        return SPECIAL_ALIASES[digest[1] % SPECIAL_ALIASES.length];
    }
    const adj = ALIAS_ADJECTIVES[digest[1] % ALIAS_ADJECTIVES.length];
    const noun = ALIAS_NOUNS[digest[2] % ALIAS_NOUNS.length];
    return `${adj} ${noun}`;
}

/**
 * Generates a fresh random masked codename, avoiding repeating `excludeName` when provided.
 */
export function generateRandomAlias(excludeName = '') {
    const avoid = cleanText(excludeName, 64).toLowerCase();
    for (let i = 0; i < 8; i += 1) {
        const candidate = generateFriendlyAlias(crypto.randomBytes(16).toString('hex'));
        if (candidate.toLowerCase() !== avoid) {
            return candidate;
        }
    }
    return generateFriendlyAlias(crypto.randomBytes(16).toString('hex'));
}

function stripDomainSuffix(hostname) {
    const trimmed = cleanText(hostname, 128);
    if (!trimmed) {
        return '';
    }
    return trimmed
        .replace(/\.(?:local|lan|home|localdomain|internal)$/i, '')
        .replace(/\.tail[0-9a-f]+\.ts\.net$/i, '')
        .trim();
}

function isUsableModel(raw) {
    const cleaned = cleanText(raw, 48);
    if (!cleaned || cleaned.length < 2) {
        return false;
    }
    return !OEM_PLACEHOLDER_PATTERNS.some((pattern) => pattern.test(cleaned));
}

function safeReadFileText(readFileSyncFn, filePath) {
    try {
        const raw = readFileSyncFn(filePath, 'utf8');
        return typeof raw === 'string' ? raw : '';
    } catch {
        return '';
    }
}

function safeRunCommand(execFileSyncFn, file, args) {
    try {
        const out = execFileSyncFn(file, args, {
            encoding: 'utf8',
            timeout: 500,
            stdio: ['ignore', 'pipe', 'ignore'],
        });
        return typeof out === 'string' ? out.trim() : '';
    } catch {
        return '';
    }
}

function parseMachineInfoPrettyHostname(content) {
    if (!content) {
        return '';
    }
    for (const line of content.split(/\r?\n/)) {
        const match = /^\s*PRETTY_HOSTNAME\s*=\s*(.+?)\s*$/.exec(line);
        if (match) {
            let value = match[1].trim();
            if (
                (value.startsWith('"') && value.endsWith('"')) ||
                (value.startsWith("'") && value.endsWith("'"))
            ) {
                value = value.slice(1, -1);
            }
            return cleanText(value, 64);
        }
    }
    return '';
}

function parseAndroidBuildProp(content) {
    if (!content) {
        return { marketName: '', brand: '', model: '' };
    }
    let marketName = '';
    let brand = '';
    let model = '';
    for (const line of content.split(/\r?\n/)) {
        if (!line || line.startsWith('#')) {
            continue;
        }
        const eq = line.indexOf('=');
        if (eq === -1) {
            continue;
        }
        const propName = line.slice(0, eq).trim();
        const val = cleanText(line.slice(eq + 1), 64);
        if (!val) {
            continue;
        }
        if (propName === 'ro.product.marketname' || propName === 'ro.product.vendor.marketname') {
            marketName = marketName || val;
        } else if (propName === 'ro.product.brand') {
            brand = brand || val;
        } else if (propName === 'ro.product.model') {
            model = model || val;
        }
    }
    return { marketName, brand, model };
}

function inferMacFormFactor(name, hwModel) {
    const combined = `${name} ${hwModel}`.toLowerCase();
    if (combined.includes('macbook') || /^mac1[456],(?:2|5|6|7|9|10|11|12|13|14|15)/.test(hwModel.toLowerCase())) {
        return 'laptop';
    }
    if (
        combined.includes('imac') ||
        combined.includes('mac studio') ||
        combined.includes('mac mini') ||
        combined.includes('mac pro')
    ) {
        return 'desktop';
    }
    return 'laptop';
}

function formatMacModelLabel(name, hwModel) {
    const lower = name.toLowerCase();
    if (lower.includes('macbook pro')) {
        return 'MacBook Pro';
    }
    if (lower.includes('macbook air')) {
        return 'MacBook Air';
    }
    if (lower.includes('macbook')) {
        return 'MacBook';
    }
    if (lower.includes('mac studio')) {
        return 'Mac Studio';
    }
    if (lower.includes('mac mini')) {
        return 'Mac mini';
    }
    if (lower.includes('imac')) {
        return 'iMac';
    }
    if (lower.includes('mac pro')) {
        return 'Mac Pro';
    }
    return cleanText(hwModel, 48);
}

/**
 * Detects OS metadata and assigns a privacy-safe masked codename by default (LocalSend style),
 * keeping the real OS hostname strictly local in `detectedHostName` unless explicitly overridden.
 */
export function detectDeviceInfo({
    platform = process.platform,
    hostname,
    env = process.env,
    deviceId = '',
    readFileSync = fs.readFileSync,
    execFileSync = childProcess.execFileSync,
} = {}) {
    const rawHost = typeof hostname === 'string'
        ? hostname
        : (() => {
            try {
                return os.hostname();
            } catch {
                return '';
            }
        })();
    const cleanHost = stripDomainSuffix(rawHost);
    const envOverride = cleanText(env?.SBSYNC_DEVICE_NAME || env?.SILLYBUNNY_DEVICE_NAME || '', 64);
    const maskedDefault = generateFriendlyAlias(deviceId || cleanHost);

    const isAndroid = platform === 'android' ||
        Boolean(env?.ANDROID_ROOT) ||
        Boolean(env?.TERMUX_VERSION) ||
        (platform === 'linux' && Boolean(safeReadFileText(readFileSync, '/system/build.prop')));

    if (isAndroid) {
        const propMarket = cleanText(safeRunCommand(execFileSync, '/system/bin/getprop', ['ro.product.marketname']), 64);
        const propModel = cleanText(safeRunCommand(execFileSync, '/system/bin/getprop', ['ro.product.model']), 64);
        const propBrand = cleanText(safeRunCommand(execFileSync, '/system/bin/getprop', ['ro.product.brand']), 32);
        const fileProps = (!propMarket && !propModel)
            ? parseAndroidBuildProp(safeReadFileText(readFileSync, '/system/build.prop'))
            : { marketName: '', brand: '', model: '' };

        const market = propMarket || fileProps.marketName;
        const model = propModel || fileProps.model;
        const brand = propBrand || fileProps.brand;

        let autoModel = '';
        if (market) {
            autoModel = market;
        } else if (model) {
            if (brand && !model.toLowerCase().startsWith(brand.toLowerCase())) {
                autoModel = `${titleCaseWord(brand)} ${model}`;
            } else {
                autoModel = model;
            }
        }
        autoModel = cleanText(autoModel, 48);

        const detectedHostName = autoModel || (!isGenericHostname(cleanHost) ? cleanHost : '');
        return {
            deviceName: cleanText(envOverride || maskedDefault, 64),
            detectedHostName: cleanText(detectedHostName, 64),
            platform: 'android',
            osLabel: 'Android',
            formFactor: 'phone',
            model: autoModel,
        };
    }

    if (platform === 'darwin') {
        const computerName = cleanText(
            safeRunCommand(execFileSync, '/usr/sbin/scutil', ['--get', 'ComputerName']),
            64,
        );
        const hwModel = cleanText(
            safeRunCommand(execFileSync, '/usr/sbin/sysctl', ['-n', 'hw.model']),
            48,
        );
        const fallbackHost = !isGenericHostname(cleanHost)
            ? cleanText(cleanHost.replace(/-/g, ' '), 64)
            : '';
        const detectedHostName = computerName || fallbackHost;
        const formFactor = inferMacFormFactor(detectedHostName, hwModel);
        const model = formatMacModelLabel(detectedHostName, hwModel);
        return {
            deviceName: cleanText(envOverride || maskedDefault, 64),
            detectedHostName: cleanText(detectedHostName, 64),
            platform: 'macos',
            osLabel: 'macOS',
            formFactor,
            model,
        };
    }

    if (platform === 'win32') {
        const winName = cleanText(env?.COMPUTERNAME || '', 64);
        const detectedHostName = (!isGenericHostname(winName) ? winName : '') ||
            (!isGenericHostname(cleanHost) ? cleanHost : '');
        const lower = detectedHostName.toLowerCase();
        const formFactor = (lower.includes('laptop') || lower.includes('book') || lower.includes('surface'))
            ? 'laptop'
            : 'desktop';
        return {
            deviceName: cleanText(envOverride || maskedDefault, 64),
            detectedHostName: cleanText(detectedHostName, 64),
            platform: 'windows',
            osLabel: 'Windows',
            formFactor,
            model: '',
        };
    }

    if (platform === 'linux') {
        const prettyHostname = parseMachineInfoPrettyHostname(
            safeReadFileText(readFileSync, '/etc/machine-info'),
        );
        const rawProductName = cleanText(
            safeReadFileText(readFileSync, '/sys/class/dmi/id/product_name'),
            48,
        );
        const model = isUsableModel(rawProductName) ? rawProductName : '';
        const rawChassis = cleanText(
            safeReadFileText(readFileSync, '/sys/class/dmi/id/chassis_type'),
            8,
        );
        const chassisCode = /^\d+$/.test(rawChassis) ? Number(rawChassis) : null;
        let formFactor = 'desktop';
        if (chassisCode !== null) {
            if (LAPTOP_CHASSIS_TYPES.has(chassisCode)) {
                formFactor = 'laptop';
            } else if (SERVER_CHASSIS_TYPES.has(chassisCode)) {
                formFactor = 'server';
            } else if (DESKTOP_CHASSIS_TYPES.has(chassisCode)) {
                formFactor = 'desktop';
            }
        }

        let detectedHostName = prettyHostname;
        if (!detectedHostName && cleanHost && !isGenericHostname(cleanHost)) {
            const lowerHost = cleanHost.toLowerCase();
            if (DISTRO_HOSTNAMES.has(lowerHost) && model) {
                detectedHostName = `${titleCaseWord(cleanHost)} (${model})`;
            } else if (DISTRO_HOSTNAMES.has(lowerHost)) {
                detectedHostName = titleCaseWord(cleanHost);
            } else {
                detectedHostName = cleanHost;
            }
        }
        if (!detectedHostName && model) {
            detectedHostName = model;
        }

        return {
            deviceName: cleanText(envOverride || maskedDefault, 64),
            detectedHostName: cleanText(detectedHostName, 64),
            platform: 'linux',
            osLabel: 'Linux',
            formFactor,
            model,
        };
    }

    const detectedHostName = !isGenericHostname(cleanHost) ? cleanHost : '';
    return {
        deviceName: cleanText(envOverride || maskedDefault, 64),
        detectedHostName: cleanText(detectedHostName, 64),
        platform: 'other',
        osLabel: 'Device',
        formFactor: 'device',
        model: '',
    };
}
