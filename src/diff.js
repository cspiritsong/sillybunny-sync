import { SYNC_PRIORITY_BY_TOP } from './constants.js';
import {
    normalizeVC,
    mergeVC,
    compareVC,
} from './version-vector.js';

const VALID_MODES = new Set(['two-way', 'send-only', 'receive-only']);
const VALID_STRATEGIES = new Set(['auto', 'merge', 'seed-push', 'seed-pull']);

function hasOwn(obj, key) {
    return Boolean(obj) && Object.prototype.hasOwnProperty.call(obj, key);
}

function normalizeEntry(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        return null;
    }
    const deleted = Boolean(raw.deleted);
    const sha256 = (!deleted && typeof raw.sha256 === 'string' && raw.sha256.length > 0)
        ? raw.sha256.toLowerCase()
        : null;
    if (!deleted && !sha256) {
        return null;
    }
    return {
        sha256,
        deleted,
        vc: normalizeVC(raw.vc),
        size: typeof raw.size === 'number' && Number.isFinite(raw.size) && raw.size >= 0 ? raw.size : 0,
        mtimeMs: typeof raw.mtimeMs === 'number' && Number.isFinite(raw.mtimeMs) ? raw.mtimeMs : 0,
        updatedAt: typeof raw.updatedAt === 'number' && Number.isFinite(raw.updatedAt) ? raw.updatedAt : 0,
    };
}

export function getSyncPathPriority(relPath) {
    if (typeof relPath !== 'string' || !relPath) {
        return 99;
    }
    const slash = relPath.indexOf('/');
    const top = slash === -1 ? relPath : relPath.slice(0, slash);
    return hasOwn(SYNC_PRIORITY_BY_TOP, top) ? SYNC_PRIORITY_BY_TOP[top] : 3;
}

/**
 * Sorts transfer paths so settings/worlds/characters/newest-chats arrive first
 * and large regenerable assets/vectors arrive last.
 */
export function sortTransferPaths(paths, entriesMap = {}) {
    return [...paths].sort((a, b) => {
        const pa = getSyncPathPriority(a);
        const pb = getSyncPathPriority(b);
        if (pa !== pb) {
            return pa - pb;
        }
        // Within chats/conversations (priority 3), sync most recently modified chats first.
        if (pa === 3) {
            const ma = entriesMap[a]?.mtimeMs || 0;
            const mb = entriesMap[b]?.mtimeMs || 0;
            if (ma !== mb) {
                return mb - ma;
            }
        }
        return a.localeCompare(b);
    });
}

function sumEntryBytes(paths, entriesMap) {
    let total = 0;
    for (const relPath of paths) {
        const size = entriesMap[relPath]?.size;
        if (typeof size === 'number' && Number.isFinite(size) && size > 0) {
            total += size;
        }
    }
    return total;
}

export function planSync({
    localEntries = {},
    remoteEntries = {},
    propagateDeletes = false,
    mode = 'two-way',
    strategy = null,
} = {}) {
    const effectiveMode = (mode === undefined || mode === null) ? 'two-way' : mode;
    if (typeof effectiveMode !== 'string' || !VALID_MODES.has(effectiveMode)) {
        throw new Error('Invalid sync mode');
    }

    const effectiveStrategy = (strategy === undefined || strategy === null || strategy === '')
        ? 'auto'
        : strategy;
    if (typeof effectiveStrategy !== 'string' || !VALID_STRATEGIES.has(effectiveStrategy)) {
        throw new Error('Invalid sync strategy');
    }

    let push = [];
    let pull = [];
    let deleteLocal = [];
    let deleteRemote = [];
    const keptLocal = [];
    const keptRemote = [];
    let conflicts = [];
    const metaUpdates = {};
    const resolvedVcs = {};
    const forceOverwrite = {};
    let unchanged = 0;

    const normalizedLocal = {};
    const normalizedRemote = {};
    const allPaths = new Set([
        ...Object.keys(localEntries || {}),
        ...Object.keys(remoteEntries || {}),
    ]);
    const sortedPaths = Array.from(allPaths).sort();

    for (const relPath of sortedPaths) {
        const local = hasOwn(localEntries, relPath) ? normalizeEntry(localEntries[relPath]) : null;
        const remote = hasOwn(remoteEntries, relPath) ? normalizeEntry(remoteEntries[relPath]) : null;
        if (local) {
            normalizedLocal[relPath] = local;
        }
        if (remote) {
            normalizedRemote[relPath] = remote;
        }
    }

    const finalize = () => {
        const prioritizedPush = sortTransferPaths(push, normalizedLocal);
        const prioritizedPull = sortTransferPaths(pull, normalizedRemote);
        const totalPushBytes = sumEntryBytes(prioritizedPush, normalizedLocal);
        const totalPullBytes = sumEntryBytes(prioritizedPull, normalizedRemote);
        const totalConflictBytes = conflicts.reduce(
            (acc, item) => acc + (normalizedRemote[item.path]?.size || 0),
            0,
        );
        return {
            push: prioritizedPush,
            pull: prioritizedPull,
            deleteLocal,
            deleteRemote,
            keptLocal,
            keptRemote,
            conflicts,
            metaUpdates,
            resolvedVcs,
            forceOverwrite,
            unchanged,
            totalPushBytes,
            totalPullBytes,
            totalBytes: totalPushBytes + totalPullBytes + totalConflictBytes,
        };
    };

    if (effectiveStrategy === 'seed-push') {
        for (const relPath of sortedPaths) {
            const local = normalizedLocal[relPath] || null;
            const remote = normalizedRemote[relPath] || null;
            if (!local && !remote) {
                continue;
            }
            if (local && !local.deleted) {
                if (remote && !remote.deleted && remote.sha256 === local.sha256) {
                    unchanged += 1;
                    metaUpdates[relPath] = {
                        deleted: false,
                        sha256: local.sha256,
                        vc: mergeVC(local.vc, remote.vc),
                    };
                } else {
                    push.push(relPath);
                    if (remote && !remote.deleted) {
                        forceOverwrite[relPath] = true;
                    } else if (remote && remote.deleted) {
                        resolvedVcs[relPath] = mergeVC(local.vc, remote.vc);
                    }
                }
                continue;
            }
            if (remote && !remote.deleted) {
                keptRemote.push(relPath);
                continue;
            }
            if (local?.deleted && remote?.deleted) {
                unchanged += 1;
                metaUpdates[relPath] = {
                    deleted: true,
                    sha256: null,
                    vc: mergeVC(local.vc, remote.vc),
                };
            } else if (local?.deleted) {
                unchanged += 1;
            } else if (remote?.deleted) {
                unchanged += 1;
                metaUpdates[relPath] = {
                    deleted: true,
                    sha256: null,
                    vc: normalizeVC(remote.vc),
                };
            }
        }
        return finalize();
    }

    if (effectiveStrategy === 'seed-pull') {
        for (const relPath of sortedPaths) {
            const local = normalizedLocal[relPath] || null;
            const remote = normalizedRemote[relPath] || null;
            if (!local && !remote) {
                continue;
            }
            if (remote && !remote.deleted) {
                if (local && !local.deleted && local.sha256 === remote.sha256) {
                    unchanged += 1;
                    metaUpdates[relPath] = {
                        deleted: false,
                        sha256: local.sha256,
                        vc: mergeVC(local.vc, remote.vc),
                    };
                } else {
                    pull.push(relPath);
                    if (local && !local.deleted) {
                        forceOverwrite[relPath] = true;
                    } else if (local && local.deleted) {
                        resolvedVcs[relPath] = mergeVC(local.vc, remote.vc);
                    }
                }
                continue;
            }
            if (local && !local.deleted) {
                keptLocal.push(relPath);
                continue;
            }
            if (local?.deleted && remote?.deleted) {
                unchanged += 1;
                metaUpdates[relPath] = {
                    deleted: true,
                    sha256: null,
                    vc: mergeVC(local.vc, remote.vc),
                };
            } else if (local?.deleted) {
                unchanged += 1;
            } else if (remote?.deleted) {
                unchanged += 1;
                metaUpdates[relPath] = {
                    deleted: true,
                    sha256: null,
                    vc: normalizeVC(remote.vc),
                };
            }
        }
        return finalize();
    }

    for (const relPath of sortedPaths) {
        const local = normalizedLocal[relPath] || null;
        const remote = normalizedRemote[relPath] || null;

        if (!local && !remote) {
            continue;
        }

        if (local?.deleted && remote?.deleted) {
            unchanged += 1;
            metaUpdates[relPath] = {
                deleted: true,
                sha256: null,
                vc: mergeVC(local.vc, remote.vc),
            };
            continue;
        }

        if (local && !local.deleted && remote && !remote.deleted && local.sha256 === remote.sha256) {
            unchanged += 1;
            metaUpdates[relPath] = {
                deleted: false,
                sha256: local.sha256,
                vc: mergeVC(local.vc, remote.vc),
            };
            continue;
        }

        if (local && !remote) {
            if (local.deleted) {
                unchanged += 1;
            } else {
                push.push(relPath);
            }
            continue;
        }

        if (!local && remote) {
            if (remote.deleted) {
                unchanged += 1;
                metaUpdates[relPath] = {
                    deleted: true,
                    sha256: null,
                    vc: normalizeVC(remote.vc),
                };
            } else {
                pull.push(relPath);
            }
            continue;
        }

        const cmp = compareVC(local.vc, remote.vc);
        if (cmp === 'dominates') {
            if (local.deleted) {
                if (propagateDeletes) {
                    deleteRemote.push(relPath);
                } else {
                    keptRemote.push(relPath);
                }
            } else {
                push.push(relPath);
            }
            continue;
        }

        if (cmp === 'dominated') {
            if (remote.deleted) {
                if (propagateDeletes) {
                    deleteLocal.push(relPath);
                } else {
                    keptLocal.push(relPath);
                }
            } else {
                pull.push(relPath);
            }
            continue;
        }

        if (local.deleted && !remote.deleted) {
            pull.push(relPath);
            resolvedVcs[relPath] = mergeVC(local.vc, remote.vc);
            continue;
        }

        if (!local.deleted && remote.deleted) {
            push.push(relPath);
            resolvedVcs[relPath] = mergeVC(local.vc, remote.vc);
            continue;
        }

        conflicts.push({
            path: relPath,
            reason: 'concurrent_edit',
            localSha256: local.sha256,
            remoteSha256: remote.sha256,
            localVc: local.vc,
            remoteVc: remote.vc,
            localMtimeMs: local.mtimeMs ?? null,
            remoteMtimeMs: remote.mtimeMs ?? null,
        });
    }

    if (effectiveMode === 'send-only') {
        for (const relPath of pull) {
            keptRemote.push(relPath);
            delete resolvedVcs[relPath];
        }
        for (const relPath of deleteLocal) {
            keptLocal.push(relPath);
        }
        pull = [];
        deleteLocal = [];
        conflicts = [];
        keptRemote.sort();
        keptLocal.sort();
    } else if (effectiveMode === 'receive-only') {
        for (const relPath of push) {
            keptLocal.push(relPath);
            delete resolvedVcs[relPath];
        }
        for (const relPath of deleteRemote) {
            keptRemote.push(relPath);
        }
        push = [];
        deleteRemote = [];
        keptLocal.sort();
        keptRemote.sort();
    }

    return finalize();
}
