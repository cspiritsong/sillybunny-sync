const DEVICE_ID_KEY_RE = /^[0-9a-zA-Z_-]{1,64}$/;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_VC_KEYS = 256;

function hasOwn(obj, key) {
    return Object.prototype.hasOwnProperty.call(obj, key);
}

function isValidDeviceKey(key) {
    return (
        typeof key === 'string' &&
        DEVICE_ID_KEY_RE.test(key) &&
        !FORBIDDEN_KEYS.has(key)
    );
}

function setOwnProp(obj, key, value) {
    Object.defineProperty(obj, key, {
        value,
        enumerable: true,
        writable: true,
        configurable: true,
    });
}

export function normalizeVC(raw) {
    const out = {};
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        return out;
    }

    const keys = Object.keys(raw).sort();
    let count = 0;
    for (const key of keys) {
        if (count >= MAX_VC_KEYS) {
            break;
        }
        if (!isValidDeviceKey(key)) {
            continue;
        }
        const val = raw[key];
        if (typeof val === 'number' && Number.isSafeInteger(val) && val > 0) {
            setOwnProp(out, key, val);
            count += 1;
        }
    }
    return out;
}

export function incrementVC(vc, deviceId) {
    if (!isValidDeviceKey(deviceId)) {
        throw new Error('Invalid deviceId for version vector');
    }
    const base = normalizeVC(vc);
    const prev = hasOwn(base, deviceId) ? base[deviceId] : 0;
    const nextVal = prev >= Number.MAX_SAFE_INTEGER ? Number.MAX_SAFE_INTEGER : prev + 1;

    const out = {};
    const keys = hasOwn(base, deviceId)
        ? Object.keys(base).sort()
        : [...Object.keys(base), deviceId].sort();
    let count = 0;
    for (const key of keys) {
        if (key === deviceId) {
            setOwnProp(out, key, nextVal);
            count += 1;
            continue;
        }
        if (count < MAX_VC_KEYS - (hasOwn(out, deviceId) ? 0 : 1)) {
            setOwnProp(out, key, base[key]);
            count += 1;
        }
    }
    return out;
}

export function mergeVC(vcA, vcB) {
    const a = normalizeVC(vcA);
    const b = normalizeVC(vcB);
    const allKeys = Array.from(new Set([...Object.keys(a), ...Object.keys(b)])).sort();

    const out = {};
    let count = 0;
    for (const key of allKeys) {
        if (count >= MAX_VC_KEYS) {
            break;
        }
        const va = hasOwn(a, key) ? a[key] : 0;
        const vb = hasOwn(b, key) ? b[key] : 0;
        const maxVal = Math.max(va, vb);
        if (maxVal > 0) {
            setOwnProp(out, key, maxVal);
            count += 1;
        }
    }
    return out;
}

export function compareVC(vcA, vcB) {
    const a = normalizeVC(vcA);
    const b = normalizeVC(vcB);
    const allKeys = new Set([...Object.keys(a), ...Object.keys(b)]);

    let aGreater = false;
    let bGreater = false;

    for (const key of allKeys) {
        const va = hasOwn(a, key) ? a[key] : 0;
        const vb = hasOwn(b, key) ? b[key] : 0;
        if (va > vb) {
            aGreater = true;
        } else if (vb > va) {
            bGreater = true;
        }
        if (aGreater && bGreater) {
            return 'concurrent';
        }
    }

    if (!aGreater && !bGreater) {
        return 'equal';
    }
    return aGreater ? 'dominates' : 'dominated';
}

export function isEmptyVC(vc) {
    return Object.keys(normalizeVC(vc)).length === 0;
}
