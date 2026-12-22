const API_BASE = '/api/plugins/sillybunny-sync';
const BACKGROUND_POLL_MS = 10_000;
const ACK_KEY = 'sbsync_ack_pull_key_v1';
const UI_ACK_KEY = 'sbsync:lastPulledAck';
const BUNDLE_DEVICE_ID_KEY = 'sbsync:bundleDeviceId';
const BUNDLE_BASES_KEY = 'sbsync:bundlePeerBases';
const BUNDLE_SETTINGS_NS = 'sillybunny_sync_bundles';

let active = false;
let disabledByHook = false;
let lifecycleGeneration = 0;
let state = null;

const getContext = () => globalThis.SillyTavern?.getContext?.() || null;

function getHeaders(json = false) {
    const base = typeof getContext()?.getRequestHeaders === 'function' ? getContext().getRequestHeaders() : {};
    return json ? { ...base, 'Content-Type': 'application/json' } : { ...base };
}

const el = (tag, className, text) => Object.assign(
    document.createElement(tag),
    className ? { className } : {},
    text !== undefined ? { textContent: text } : {},
);

const getPullKey = (lp) => (lp?.paths?.length ? `${lp.at || ''}|${lp.peerId || ''}|${lp.paths.length}` : '');
const isUnavailableStatus = (code) => code === 404 || code === 501 || code === 503;

function syncAck(next) {
    try {
        if (next !== undefined) {
            globalThis.sessionStorage?.setItem(ACK_KEY, next);
        }
        return globalThis.sessionStorage?.getItem(ACK_KEY) || '';
    } catch {
        return next || '';
    }
}

function clearPairToast(st) {
    st.pairToast?.remove();
    st.pairToast = null;
    st.pairToastId = '';
}

function showPairRequestToast(st, req, gen) {
    if (!active || gen !== lifecycleGeneration || st.expanded || typeof document === 'undefined' || !document.body) {
        return;
    }
    if (st.pairToast && st.pairToastId === req.requestId) {
        return;
    }
    clearPairToast(st);

    const toast = el('div', 'sbsync-floating-toast');
    toast.setAttribute('role', 'alertdialog');
    toast.setAttribute('aria-label', 'Incoming SillyBunny Sync pair request');

    const title = el('div', 'sbsync-toast-title', `${req.deviceName || req.deviceId} wants to pair`);
    const metaBits = [];
    if (req.osLabel) {
        metaBits.push(req.osLabel);
    }
    if (req.host) {
        metaBits.push(req.host);
    }
    const sub = el('div', 'sbsync-toast-sub', metaBits.join(' · ') || 'Nearby device on Wi-Fi');
    const codeRow = el('div', 'sbsync-toast-code-row');
    codeRow.append(
        el('span', 'sbsync-toast-code-label', 'Code:'),
        el('span', 'sbsync-sas-code', req.sasFormatted || req.sasCode || ''),
    );

    const actions = el('div', 'sbsync-row');
    const acceptBtn = Object.assign(el('button', 'sbsync-btn sbsync-btn-primary', 'Accept'), { type: 'button' });
    const declineBtn = Object.assign(el('button', 'sbsync-btn', 'Decline'), { type: 'button' });

    const respond = async (decision) => {
        acceptBtn.disabled = true;
        declineBtn.disabled = true;
        try {
            const res = await fetch(`${API_BASE}/pair-requests/${encodeURIComponent(req.requestId)}/respond`, {
                method: 'POST',
                headers: getHeaders(true),
                cache: 'no-store',
                body: JSON.stringify({ decision }),
            });
            if (res.ok) {
                clearPairToast(st);
                if (decision === 'accept' && st.ui) {
                    st.ui.refresh?.({ silent: true });
                }
            }
        } catch {
            acceptBtn.disabled = false;
            declineBtn.disabled = false;
        }
    };

    acceptBtn.addEventListener('click', () => respond('accept'));
    declineBtn.addEventListener('click', () => respond('decline'));
    actions.append(acceptBtn, declineBtn);
    toast.append(title, sub, codeRow, actions);
    document.body.appendChild(toast);
    st.pairToast = toast;
    st.pairToastId = req.requestId;
}

function showReloadBanner(st, status, key) {
    if (!st.root || !active || st.expanded) {
        return;
    }
    st.banner?.remove();
    const lp = status.lastPulledPaths;
    const peer = (status.peers || []).find((p) => p.deviceId === lp.peerId);
    const bar = el('div', 'sbsync-update-banner sbsync-mini-banner');
    bar.setAttribute('role', 'status');
    const actions = el('div', 'sbsync-row');
    const isChatOnly = lp.peerId !== '__restore__'
        && lp.paths.length <= 20
        && lp.paths.every((p) => (
            typeof p === 'string' &&
            (p.startsWith('chats/') || p.startsWith('group chats/') || p.startsWith('conversations/')) &&
            p.endsWith('.jsonl')
        ));
    const sourceLabel = lp.peerId === '__restore__'
        ? 'backup restore'
        : (peer?.deviceName || lp.peerId || 'peer');
    const reloadBtn = Object.assign(
        el('button', 'sbsync-btn sbsync-btn-primary', isChatOnly ? 'Refresh Tab' : 'Reload Page'),
        { type: 'button' },
    );
    reloadBtn.addEventListener('click', () => globalThis.location?.reload());
    const dismissBtn = Object.assign(el('button', 'sbsync-btn', 'Dismiss'), { type: 'button' });
    dismissBtn.addEventListener('click', () => {
        st.baselinePullKey = key;
        syncAck(key);
        st.banner?.remove();
        st.banner = null;
    });
    actions.append(reloadBtn, dismissBtn);
    bar.append(
        el(
            'span',
            'sbsync-restart-text',
            isChatOnly
                ? `Synced ${lp.paths.length.toLocaleString()} ${lp.paths.length === 1 ? 'chat' : 'chats'} from ${sourceLabel} — refresh this tab to see the latest messages.`
                : `Updated ${lp.paths.length.toLocaleString()} ${lp.paths.length === 1 ? 'file' : 'files'} from ${sourceLabel} — restart SillyBunny so all changes load cleanly.`,
        ),
        actions,
    );
    st.root.insertBefore(bar, st.root.firstChild);
    st.banner = bar;
}

function observeStatus(st, status, isInitial, gen) {
    const pending = Array.isArray(status?.pendingPairRequests) ? status.pendingPairRequests : [];
    if (pending.length > 0 && !st.expanded) {
        showPairRequestToast(st, pending[0], gen);
    } else {
        clearPairToast(st);
    }

    const key = getPullKey(status?.lastPulledPaths);
    if (!key) {
        return;
    }
    if (st.baselinePullKey === null) {
        st.baselinePullKey = isInitial ? key : (syncAck() || key);
    }
    if (key === st.baselinePullKey || key === syncAck()) {
        return;
    }
    if (st.ui && st.expanded) {
        st.banner?.remove();
        st.banner = null;
        st.ui.refresh?.({ silent: true });
    } else {
        showReloadBanner(st, status, key);
    }
}

async function pollStatusOnce(st, gen, isInitial = false) {
    if (!active || gen !== lifecycleGeneration || st.plugin === 'unavailable') {
        return;
    }
    try {
        const res = await fetch(`${API_BASE}/status`, { headers: getHeaders(), cache: 'no-store' });
        if (!active || gen !== lifecycleGeneration) {
            return;
        }
        if (res.ok) {
            const status = await res.json();
            if (!active || gen !== lifecycleGeneration) {
                return;
            }
            st.plugin = 'available';
            observeStatus(st, status, isInitial, gen);
            startPolling(st, gen);
        } else if (isUnavailableStatus(res.status)) {
            st.plugin = 'unavailable';
            clearPairToast(st);
        }
    } catch {
        // Ignore transient poll errors
    }
}

function startPolling(st, gen) {
    if (st.pollTimer !== null || !active || gen !== lifecycleGeneration) {
        return;
    }
    st.pollTimer = setInterval(() => {
        if (!active || gen !== lifecycleGeneration || st.plugin !== 'available') {
            clearInterval(st.pollTimer);
            st.pollTimer = null;
            return;
        }
        if (st.expanded) {
            return;
        }
        pollStatusOnce(st, gen, false);
    }, BACKGROUND_POLL_MS);
}

function sendActivity(st, busy, reason, gen) {
    if (!active || gen !== lifecycleGeneration || st.plugin === 'unavailable' || (!busy && (!st.sentBusy || st.plugin !== 'available'))) {
        return;
    }
    if (!busy) {
        st.sentBusy = false;
    }
    const res = fetch(`${API_BASE}/activity`, {
        method: 'POST',
        headers: getHeaders(true),
        cache: 'no-store',
        body: JSON.stringify({ busy, reason }),
    });
    res.then((r) => {
        if (!active || gen !== lifecycleGeneration) {
            return;
        }
        if (r.ok) {
            st.plugin = 'available';
            st.sentBusy = busy;
            startPolling(st, gen);
        } else if (isUnavailableStatus(r.status)) {
            st.plugin = 'unavailable';
            st.sentBusy = false;
        }
    }).catch(() => {
        st.plugin = st.plugin === 'unknown' ? 'unavailable' : st.plugin;
        st.sentBusy = false;
    });
}

function ensureUiLoaded(st, gen) {
    if (!active || gen !== lifecycleGeneration || !st.body) {
        return;
    }
    st.expanded = true;
    st.banner?.remove();
    st.banner = null;
    clearPairToast(st);
    if (st.ui) {
        if (st.plugin !== 'unavailable') {
            st.ui.refresh?.({ silent: true });
        }
        return;
    }
    if (st.uiPromise) {
        return;
    }
    st.uiPromise = import('./src/ui.js').then((mod) => {
        if (!active || gen !== lifecycleGeneration || !st.body) {
            return;
        }
        st.ui = mod.mountSyncPanel({
            container: st.body,
            getContext,
            onPluginAvailable: (avail, status) => {
                if (!active || gen !== lifecycleGeneration) {
                    return;
                }
                st.plugin = avail ? 'available' : 'unavailable';
                if (avail) {
                    if (status) {
                        observeStatus(st, status, st.baselinePullKey === null, gen);
                    }
                    startPolling(st, gen);
                }
            },
        });
        if (st.plugin === 'unavailable') {
            st.ui.showOfflineFallback?.();
        } else {
            st.ui.refresh?.({ silent: true });
        }
    }).catch((err) => {
        console.error('[SillyBunny Sync] failed to load UI:', err);
    }).finally(() => {
        st.uiPromise = null;
    });
}

function mountDrawer(st, host, gen) {
    if (!active || gen !== lifecycleGeneration || st.root || document.getElementById('sbsync_extension_root')) {
        return;
    }
    st.root = Object.assign(el('div', 'sbsync-root'), { id: 'sbsync_extension_root' });
    const drawer = el('div', 'inline-drawer sbsync-drawer');
    const header = el('div', 'inline-drawer-toggle inline-drawer-header sbsync-drawer-header');
    header.setAttribute('role', 'button');
    header.setAttribute('tabindex', '0');
    header.setAttribute('aria-controls', 'sbsync_drawer_body');
    const title = el('b', 'sbsync-drawer-title', 'SillyBunny Sync');
    const icon = el('div', 'inline-drawer-icon fa-solid fa-circle-chevron-down down');
    icon.setAttribute('aria-hidden', 'true');
    header.append(title, icon);
    st.body = Object.assign(el('div', 'inline-drawer-content sbsync-drawer-body'), { id: 'sbsync_drawer_body' });
    st.body.appendChild(el('div', 'sbsync-muted', 'Loading SillyBunny Sync...'));
    const onOpenTrigger = () => {
        if (!active || gen !== lifecycleGeneration) {
            return;
        }
        setTimeout(() => ensureUiLoaded(st, gen), 0);
    };
    header.addEventListener('click', onOpenTrigger);
    header.addEventListener('keydown', (event) => {
        if (event.key === 'Enter' || event.key === ' ') {
            onOpenTrigger();
        }
    });
    if (typeof IntersectionObserver !== 'undefined') {
        st.visObserver = new IntersectionObserver((entries) => {
            const visible = entries.some((entry) => entry.isIntersecting);
            if (visible) {
                ensureUiLoaded(st, gen);
            } else if (st.root && !st.root.closest('.sb-subpage-detail')) {
                st.expanded = false;
            }
        });
        st.visObserver.observe(st.root);
        st.visObserver.observe(st.body);
    }
    if (typeof ResizeObserver !== 'undefined') {
        st.resizeObserver = new ResizeObserver((entries) => {
            if (!active || gen !== lifecycleGeneration) {
                return;
            }
            const hasSize = entries.some((entry) => entry.contentRect.width > 0 && entry.contentRect.height > 0);
            if (hasSize && st.root && st.root.closest('.sb-subpage-detail')) {
                ensureUiLoaded(st, gen);
            }
        });
        st.resizeObserver.observe(st.root);
    }
    drawer.append(header, st.body);
    st.root.appendChild(drawer);
    host.appendChild(st.root);
}

export function activate() {
    disabledByHook = false;
    if (active) {
        return;
    }
    active = true;
    const gen = ++lifecycleGeneration;
    const st = {
        root: null,
        body: null,
        banner: null,
        pairToast: null,
        pairToastId: '',
        observer: null,
        visObserver: null,
        resizeObserver: null,
        ui: null,
        uiPromise: null,
        expanded: false,
        plugin: 'unknown',
        sentBusy: false,
        pollTimer: null,
        wakeTimer: null,
        baselinePullKey: null,
        cleanups: [],
    };
    state = st;
    const ctx = getContext();
    const src = ctx?.eventSource;
    const t = ctx?.event_types || {};
    if (src && typeof src.on === 'function') {
        for (const [evt, fn] of [
            [t.GENERATION_STARTED || 'generation_started', () => sendActivity(st, true, 'generating', gen)],
            [t.GENERATION_ENDED || 'generation_ended', () => sendActivity(st, false, '', gen)],
            [t.GENERATION_STOPPED || 'generation_stopped', () => sendActivity(st, false, '', gen)],
        ]) {
            src.on(evt, fn);
            st.cleanups.push(() => (src.removeListener || src.off)?.call(src, evt, fn));
        }
    }
    if (typeof document === 'undefined') {
        return;
    }
    const findHost = () => document.getElementById('extensions_settings2') || document.getElementById('extensions_settings');
    const host = findHost();
    if (host) {
        mountDrawer(st, host, gen);
    } else if (typeof MutationObserver !== 'undefined' && document.documentElement) {
        st.observer = new MutationObserver(() => {
            const found = active && gen === lifecycleGeneration ? findHost() : null;
            if (!active || gen !== lifecycleGeneration || found) {
                st.observer?.disconnect();
                st.observer = null;
            }
            if (found) {
                mountDrawer(st, found, gen);
            }
        });
        st.observer.observe(document.body || document.documentElement, { childList: true, subtree: true });
    }

    // Lightweight wake-up check so this device becomes discoverable on Wi-Fi
    // and can receive incoming pair notifications without opening the drawer first.
    st.wakeTimer = setTimeout(() => {
        st.wakeTimer = null;
        pollStatusOnce(st, gen, true);
    }, 800);
}

export function enable() {
    activate();
}

export function disable() {
    disabledByHook = true;
    active = false;
    lifecycleGeneration += 1;
    const st = state;
    state = null;
    if (!st) {
        return;
    }
    if (st.wakeTimer !== null) {
        clearTimeout(st.wakeTimer);
    }
    if (st.pollTimer !== null) {
        clearInterval(st.pollTimer);
    }
    st.observer?.disconnect();
    st.visObserver?.disconnect();
    st.resizeObserver?.disconnect();
    for (const fn of st.cleanups) {
        try {
            fn();
        } catch {
            // Ignore cleanup errors
        }
    }
    try {
        st.ui?.destroy?.();
    } catch {
        // Ignore UI destroy errors
    }
    clearPairToast(st);
    st.banner?.remove();
    st.root?.remove();
}

export function clean() {
    disable();
    try {
        globalThis.sessionStorage?.removeItem(ACK_KEY);
        globalThis.sessionStorage?.removeItem(UI_ACK_KEY);
    } catch {
        // Ignore storage cleanup errors
    }
    try {
        globalThis.localStorage?.removeItem(BUNDLE_DEVICE_ID_KEY);
        globalThis.localStorage?.removeItem(BUNDLE_BASES_KEY);
    } catch {
        // Ignore storage cleanup errors
    }
    try {
        const ctx = getContext();
        if (
            ctx?.extensionSettings &&
            typeof ctx.extensionSettings === 'object' &&
            Object.prototype.hasOwnProperty.call(ctx.extensionSettings, BUNDLE_SETTINGS_NS)
        ) {
            delete ctx.extensionSettings[BUNDLE_SETTINGS_NS];
            ctx.saveSettingsDebounced?.();
        }
    } catch {
        // Ignore context cleanup errors
    }
}

const autoRun = () => {
    if (!active && !disabledByHook) {
        activate();
    }
};
const initCtx = getContext();
if (initCtx?.event_types?.APP_READY) {
    initCtx.eventSource?.once?.(initCtx.event_types.APP_READY, autoRun);
}
if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => setTimeout(autoRun, 0), { once: true });
    } else {
        setTimeout(autoRun, 0);
    }
}
