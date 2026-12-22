import {
    DEVICE_LOCAL_TOP_SETTINGS_KEYS,
    DEVICE_LOCAL_POWER_USER_KEYS,
    DEVICE_LOCAL_POWER_USER_PATTERN,
} from './constants.js';

const TOP_LOCAL_KEYS_SET = new Set(DEVICE_LOCAL_TOP_SETTINGS_KEYS);
const POWER_USER_LOCAL_KEYS_SET = new Set(DEVICE_LOCAL_POWER_USER_KEYS);

function isPlainObject(value) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
        return false;
    }
    const proto = Object.getPrototypeOf(value);
    return proto === Object.prototype || proto === null;
}

function setOwnProp(obj, key, value) {
    Object.defineProperty(obj, key, {
        value,
        enumerable: true,
        writable: true,
        configurable: true,
    });
}

function deepCloneJson(value) {
    if (Array.isArray(value)) {
        return value.map((item) => deepCloneJson(item));
    }
    if (isPlainObject(value)) {
        const out = {};
        for (const key of Object.keys(value)) {
            setOwnProp(out, key, deepCloneJson(value[key]));
        }
        return out;
    }
    return value;
}

function sortJsonKeys(value) {
    if (Array.isArray(value)) {
        return value.map((item) => sortJsonKeys(item));
    }
    if (isPlainObject(value)) {
        const out = {};
        const keys = Object.keys(value).sort();
        for (const key of keys) {
            setOwnProp(out, key, sortJsonKeys(value[key]));
        }
        return out;
    }
    return value;
}

function toBuffer(input) {
    if (Buffer.isBuffer(input)) {
        return input;
    }
    if (input instanceof Uint8Array) {
        return Buffer.from(input);
    }
    return null;
}

function parsePlainJsonObject(buf) {
    if (!buf || buf.length === 0) {
        return null;
    }
    try {
        const parsed = JSON.parse(buf.toString('utf8'));
        return isPlainObject(parsed) ? parsed : null;
    } catch {
        return null;
    }
}

export function canonicalizeJson(value) {
    const serialized = JSON.stringify(sortJsonKeys(value), null, 2);
    if (serialized === undefined) {
        return '';
    }
    return `${serialized}\n`;
}

export function isDeviceLocalPowerUserKey(key) {
    if (typeof key !== 'string' || key.length === 0) {
        return false;
    }
    return POWER_USER_LOCAL_KEYS_SET.has(key) || DEVICE_LOCAL_POWER_USER_PATTERN.test(key);
}

function stripDeviceLocalKeys(sourceObj) {
    const out = {};
    for (const key of Object.keys(sourceObj)) {
        if (TOP_LOCAL_KEYS_SET.has(key)) {
            continue;
        }
        if (key === 'power_user' && isPlainObject(sourceObj.power_user)) {
            const filteredPowerUser = {};
            const powerUserObj = sourceObj.power_user;
            let keptCount = 0;
            for (const puKey of Object.keys(powerUserObj)) {
                if (isDeviceLocalPowerUserKey(puKey)) {
                    continue;
                }
                setOwnProp(filteredPowerUser, puKey, deepCloneJson(powerUserObj[puKey]));
                keptCount += 1;
            }
            if (keptCount > 0) {
                setOwnProp(out, 'power_user', filteredPowerUser);
            }
            continue;
        }
        setOwnProp(out, key, deepCloneJson(sourceObj[key]));
    }
    return out;
}

export function projectSettingsForSync(rawBuffer) {
    const raw = toBuffer(rawBuffer);
    if (!raw) {
        return { ok: false, buffer: rawBuffer };
    }
    const parsed = parsePlainJsonObject(raw);
    if (!parsed) {
        return { ok: false, buffer: raw };
    }
    const filtered = stripDeviceLocalKeys(parsed);
    const canonical = canonicalizeJson(filtered);
    return {
        ok: true,
        buffer: Buffer.from(canonical, 'utf8'),
    };
}

export function mergeIncomingSettings(incomingBuffer, existingLocalBuffer) {
    const incomingRaw = toBuffer(incomingBuffer);
    if (!incomingRaw) {
        return incomingBuffer;
    }
    const incomingParsed = parsePlainJsonObject(incomingRaw);
    if (!incomingParsed) {
        return incomingRaw;
    }

    const merged = stripDeviceLocalKeys(incomingParsed);
    const existingRaw = toBuffer(existingLocalBuffer);
    const existingParsed = existingRaw ? parsePlainJsonObject(existingRaw) : null;

    if (existingParsed) {
        for (const topKey of DEVICE_LOCAL_TOP_SETTINGS_KEYS) {
            if (Object.prototype.hasOwnProperty.call(existingParsed, topKey)) {
                if (
                    topKey === '_version' &&
                    typeof existingParsed._version === 'number' &&
                    Number.isSafeInteger(existingParsed._version) &&
                    existingParsed._version >= 0
                ) {
                    // Bump SillyBunny's optimistic lock version so open tabs cannot clobber synced settings.
                    const nextVersion = existingParsed._version >= Number.MAX_SAFE_INTEGER
                        ? Number.MAX_SAFE_INTEGER
                        : existingParsed._version + 1;
                    setOwnProp(merged, topKey, nextVersion);
                } else {
                    setOwnProp(merged, topKey, deepCloneJson(existingParsed[topKey]));
                }
            }
        }

        if (isPlainObject(existingParsed.power_user)) {
            const localPowerUserEntries = [];
            for (const puKey of Object.keys(existingParsed.power_user)) {
                if (isDeviceLocalPowerUserKey(puKey)) {
                    localPowerUserEntries.push([puKey, deepCloneJson(existingParsed.power_user[puKey])]);
                }
            }
            if (localPowerUserEntries.length > 0) {
                if (!Object.prototype.hasOwnProperty.call(merged, 'power_user')) {
                    setOwnProp(merged, 'power_user', {});
                }
                if (isPlainObject(merged.power_user)) {
                    for (const [puKey, puVal] of localPowerUserEntries) {
                        setOwnProp(merged.power_user, puKey, puVal);
                    }
                }
            }
        }
    }

    return Buffer.from(`${JSON.stringify(merged, null, 4)}\n`, 'utf8');
}
