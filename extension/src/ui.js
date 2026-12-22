import { createQrSvgElement } from './qr.js';
import { exportLibraryBundle, importLibraryBundle } from './bundle-engine.js';

const SVG_NS = 'http://www.w3.org/2000/svg';
const API_BASE = '/api/plugins/sillybunny-sync';
const MAX_LOG_LINES = 25;
const ACK_STORAGE_NAME = 'sbsync:lastPulledAck';
const BUNDLE_DEVICE_ID_KEY = 'sbsync:bundleDeviceId';
const BUNDLE_BASES_KEY = 'sbsync:bundlePeerBases';
const BUNDLE_SETTINGS_NS = 'sillybunny_sync_bundles';
const MODULE_LOADED_AT = Date.now();
const POLL_INTERVAL_IDLE_MS = 2_000;
const POLL_INTERVAL_ACTIVE_MS = 800;

const PEER_MODE_OPTIONS = [
    { value: 'two-way', label: 'Two-Way (Compare & Update)' },
    { value: 'send-only', label: 'Master (Send Only)' },
    { value: 'receive-only', label: 'Copy (Receive Only)' },
];

function clearNode(node) {
    while (node && node.firstChild) {
        node.removeChild(node.firstChild);
    }
}

function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
        node.className = className;
    }
    if (text !== undefined) {
        node.textContent = text;
    }
    return node;
}

function createDeviceIconSvg(formFactor) {
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.8');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    svg.classList.add('sbsync-device-icon-svg');

    const add = (tag, attrs) => {
        const elem = document.createElementNS(SVG_NS, tag);
        for (const [k, v] of Object.entries(attrs)) {
            elem.setAttribute(k, String(v));
        }
        svg.appendChild(elem);
    };

    if (formFactor === 'phone') {
        add('rect', { x: 7, y: 2.5, width: 10, height: 19, rx: 2 });
        add('line', { x1: 11, y1: 18.5, x2: 13, y2: 18.5 });
    } else if (formFactor === 'desktop') {
        add('rect', { x: 2.5, y: 3.5, width: 19, height: 13, rx: 2 });
        add('line', { x1: 8.5, y1: 20.5, x2: 15.5, y2: 20.5 });
        add('line', { x1: 12, y1: 16.5, x2: 12, y2: 20.5 });
    } else if (formFactor === 'server') {
        add('rect', { x: 3.5, y: 3.5, width: 17, height: 7, rx: 1.5 });
        add('rect', { x: 3.5, y: 13.5, width: 17, height: 7, rx: 1.5 });
        add('line', { x1: 7, y1: 7, x2: 7.01, y2: 7 });
        add('line', { x1: 7, y1: 17, x2: 7.01, y2: 17 });
    } else {
        add('rect', { x: 4, y: 4.5, width: 16, height: 11, rx: 1.5 });
        add('path', { d: 'M2 18.5h20' });
    }
    return svg;
}

function createShuffleSvg() {
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('width', '15');
    svg.setAttribute('height', '15');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    const paths = [
        'M16 3h5v5',
        'M4 20L21 3',
        'M21 16v5h-5',
        'M15 15l6 6',
        'M4 4l5 5',
    ];
    for (const d of paths) {
        const p = document.createElementNS(SVG_NS, 'path');
        p.setAttribute('d', d);
        svg.appendChild(p);
    }
    return svg;
}

function createPencilSvg() {
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('width', '15');
    svg.setAttribute('height', '15');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    const path = document.createElementNS(SVG_NS, 'path');
    path.setAttribute('d', 'M12 20h9M16.5 3.5a2.12 2.12 0 1 1 3 3L7 19l-4 1 1-4Z');
    svg.appendChild(path);
    return svg;
}

function formatBytes(bytes) {
    const n = typeof bytes === 'number' && Number.isFinite(bytes) && bytes > 0 ? bytes : 0;
    if (n < 1024) {
        return `${n} B`;
    }
    if (n < 1024 * 1024) {
        return `${(n / 1024).toFixed(1)} KB`;
    }
    if (n < 1024 * 1024 * 1024) {
        return `${(n / (1024 * 1024)).toFixed(1)} MB`;
    }
    return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatLibraryTag(summary) {
    if (!summary || typeof summary !== 'object') {
        return '';
    }
    if (summary.isFresh && (summary.chatCount || 0) === 0) {
        return 'fresh install';
    }
    const files = typeof summary.fileCount === 'number' ? summary.fileCount : 0;
    const size = formatBytes(summary.totalBytes || 0);
    if (files === 0) {
        return 'empty';
    }
    return `${files.toLocaleString()} ${files === 1 ? 'file' : 'files'} (${size})`;
}

function formatRelativeTime(iso) {
    if (!iso) {
        return 'never';
    }
    const ms = Date.parse(iso);
    if (!Number.isFinite(ms)) {
        return iso;
    }
    const diffSec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
    if (diffSec < 15) {
        return 'just now';
    }
    if (diffSec < 60) {
        return `${diffSec}s ago`;
    }
    const diffMin = Math.floor(diffSec / 60);
    if (diffMin < 60) {
        return `${diffMin}m ago`;
    }
    const diffHr = Math.floor(diffMin / 60);
    if (diffHr < 24) {
        return `${diffHr}h ago`;
    }
    return new Date(ms).toLocaleDateString();
}

function formatRemaining(expiresAt) {
    const remainingSec = Math.max(0, Math.ceil((expiresAt - Date.now()) / 1000));
    const mins = Math.floor(remainingSec / 60);
    const secs = remainingSec % 60;
    return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

function computePullKey(lastPulled) {
    if (!lastPulled || !Array.isArray(lastPulled.paths) || lastPulled.paths.length === 0) {
        return '';
    }
    return `${lastPulled.at || ''}|${lastPulled.peerId || ''}|${lastPulled.paths.length}`;
}

function readAckPullKey() {
    try {
        return globalThis.sessionStorage?.getItem(ACK_STORAGE_NAME) || '';
    } catch {
        return '';
    }
}

function writeAckPullKey(val) {
    try {
        globalThis.sessionStorage?.setItem(ACK_STORAGE_NAME, val);
    } catch {
        // Ignore storage errors
    }
}

function isChatOnlyUpdate(paths) {
    if (!Array.isArray(paths) || paths.length === 0 || paths.length > 20) {
        return false;
    }
    return paths.every((p) => (
        typeof p === 'string' &&
        (p.startsWith('chats/') || p.startsWith('group chats/') || p.startsWith('conversations/')) &&
        p.endsWith('.jsonl')
    ));
}

function inferFirstSyncRecommendation(localSummary, remoteSummary) {
    if (!localSummary || !remoteSummary) {
        return 'ask';
    }
    const localHasChats = (localSummary.chatCount || 0) > 0;
    const remoteHasChats = (remoteSummary.chatCount || 0) > 0;
    const localBytes = localSummary.totalBytes || 0;
    const remoteBytes = remoteSummary.totalBytes || 0;

    if (localHasChats && !remoteHasChats) {
        return 'seed-push';
    }
    if (remoteHasChats && !localHasChats) {
        return 'seed-pull';
    }
    if (localHasChats && remoteHasChats) {
        const minBytes = Math.min(localBytes, remoteBytes);
        const maxBytes = Math.max(localBytes, remoteBytes);
        // When closing a 3-device triangle, both devices already hold the same library: suggest Merge Both!
        if (minBytes > 0 && maxBytes <= minBytes * 1.4) {
            return 'merge';
        }
    }
    if (localBytes > 25 * 1024 * 1024 && localBytes >= remoteBytes * 3) {
        return 'seed-push';
    }
    if (remoteBytes > 25 * 1024 * 1024 && remoteBytes >= localBytes * 3) {
        return 'seed-pull';
    }
    if (!localSummary.isFresh && remoteSummary.isFresh) {
        return 'seed-push';
    }
    if (!remoteSummary.isFresh && localSummary.isFresh) {
        return 'seed-pull';
    }
    return 'ask';
}

function getAutoSyncBadgeInfo(status) {
    const enabled = Boolean(status?.autoSync?.enabled ?? status?.settings?.autoSync);
    if (!enabled) {
        return { state: 'off', shape: '\u25CB', text: 'Auto-Sync: Off' };
    }
    if (status?.autoSync?.busy) {
        const reason = status.autoSync.busyReason ? ` (${status.autoSync.busyReason})` : '';
        return { state: 'busy', shape: '\u25D4', text: `Auto-Sync: Paused${reason}` };
    }
    return { state: 'idle', shape: '\u25CF', text: 'Auto-Sync: On' };
}

export function mountSyncPanel({ container, getContext, onPluginAvailable } = {}) {
    if (!container) {
        throw new TypeError('mountSyncPanel requires a container element');
    }

    const resolveContext = typeof getContext === 'function'
        ? getContext
        : () => globalThis.SillyTavern?.getContext?.() || null;

    const state = {
        destroyed: false,
        status: null,
        createdInvite: null,
        renaming: false,
        pendingRemoveId: null,
        pendingRestoreId: null,
        pendingQuickUndoId: null,
        checkingPeers: new Set(),
        creatingBackup: false,
        restoringBackup: false,
        resolvingConflictKey: null,
        conflictPreviews: new Map(),
        openConflictPreviewKeys: new Set(),
        loadingConflictPreviewKeys: new Set(),
        cancellingPeers: new Set(),
        bundleBusy: false,
        openMorePeers: new Set(),
        reseedOpenPeers: new Set(),
        busyPeers: new Set(),
        pairingHosts: new Set(),
        scanningWifi: false,
        pollTimer: null,
        countdownTimer: null,
        qrScannerStream: null,
        qrScannerActive: false,
        acknowledgedPullKey: readAckPullKey(),
        initializedPullBaseline: false,
        latestPullKey: '',
        lastJobSnapshots: new Map(),
    };

    function getAuthHeaders(includeJson = false) {
        const ctx = resolveContext();
        const headers = typeof ctx?.getRequestHeaders === 'function'
            ? { ...ctx.getRequestHeaders() }
            : {};
        if (includeJson) {
            headers['Content-Type'] = 'application/json';
        }
        return headers;
    }

    async function apiFetch(method, subPath, body) {
        const isMutation = method !== 'GET' && method !== 'HEAD';
        const opts = {
            method,
            headers: getAuthHeaders(isMutation),
            cache: 'no-store',
        };
        if (isMutation) {
            opts.body = JSON.stringify(body === undefined ? {} : body);
        }

        const res = await fetch(`${API_BASE}${subPath}`, opts);
        let data = null;
        try {
            data = await res.json();
        } catch {
            data = null;
        }
        if (!res.ok) {
            const err = new Error(
                (data && typeof data.error === 'string') ? data.error : `HTTP ${res.status}`,
            );
            err.status = res.status;
            throw err;
        }
        return data;
    }

    clearNode(container);
    const content = el('div', 'sbsync-content');

    // 1. LocalSend-style "This device" Hero Card
    const thisDeviceCard = el('section', 'sbsync-this-device');
    const thisTop = el('div', 'sbsync-this-top');
    const thisMain = el('div', 'sbsync-this-main');
    const thisAvatar = el('div', 'sbsync-device-avatar');
    thisAvatar.appendChild(createDeviceIconSvg('laptop'));
    const thisText = el('div', 'sbsync-this-text');
    thisText.appendChild(el('div', 'sbsync-this-eyebrow', 'This device'));

    const nameRow = el('div', 'sbsync-name-row');
    const deviceNameEl = el('span', 'sbsync-device-name', 'SillyBunny Device');
    const shuffleNameBtn = el('button', 'sbsync-icon-btn');
    shuffleNameBtn.type = 'button';
    shuffleNameBtn.title = 'Roll a new masked name';
    shuffleNameBtn.setAttribute('aria-label', 'Roll a new masked name');
    shuffleNameBtn.appendChild(createShuffleSvg());
    const editNameBtn = el('button', 'sbsync-icon-btn');
    editNameBtn.type = 'button';
    editNameBtn.title = 'Rename this device';
    editNameBtn.setAttribute('aria-label', 'Rename this device');
    editNameBtn.appendChild(createPencilSvg());
    nameRow.append(deviceNameEl, shuffleNameBtn, editNameBtn);

    const renameRow = el('div', 'sbsync-rename-row sbsync-hidden');
    const renameInput = el('input', 'sbsync-input');
    renameInput.type = 'text';
    renameInput.maxLength = 64;
    renameInput.autocomplete = 'off';
    renameInput.setAttribute('aria-label', 'Device name');
    const renameSaveBtn = el('button', 'sbsync-btn sbsync-btn-primary sbsync-btn-sm', 'Save');
    renameSaveBtn.type = 'button';
    const renameCancelBtn = el('button', 'sbsync-btn sbsync-btn-sm', 'Cancel');
    renameCancelBtn.type = 'button';
    const useOsNameBtn = el('button', 'sbsync-link-btn sbsync-hidden', '');
    useOsNameBtn.type = 'button';
    renameRow.append(renameInput, renameSaveBtn, renameCancelBtn, useOsNameBtn);

    const thisMetaEl = el('div', 'sbsync-this-meta', 'Starting...');
    thisText.append(nameRow, renameRow, thisMetaEl);
    thisMain.append(thisAvatar, thisText);

    const statusControls = el('div', 'sbsync-status-controls');
    const statusPill = el('span', 'sbsync-status-pill');
    statusPill.dataset.state = 'offline';
    statusPill.setAttribute('role', 'status');
    const statusShape = el('span', 'sbsync-status-shape', '\u25C6');
    statusShape.setAttribute('aria-hidden', 'true');
    const statusText = el('span', '', 'Checking...');
    statusPill.append(statusShape, statusText);

    const autoSyncPill = el('span', 'sbsync-status-pill');
    autoSyncPill.dataset.state = 'off';
    const autoSyncShape = el('span', 'sbsync-status-shape', '\u25CB');
    autoSyncShape.setAttribute('aria-hidden', 'true');
    const autoSyncText = el('span', '', 'Auto-Sync: Off');
    autoSyncPill.append(autoSyncShape, autoSyncText);

    statusControls.append(statusPill, autoSyncPill);
    thisTop.append(thisMain, statusControls);
    thisDeviceCard.appendChild(thisTop);
    content.appendChild(thisDeviceCard);

    // 2. Plugin Unavailable Card + Offline File Bundle Fallback (Android APK / plugin-less mode)
    const unavailableCard = el('div', 'sbsync-panel sbsync-hidden');
    const restrictedNotice = el('div', 'sbsync-card sbsync-section sbsync-hidden');
    const unavailableTitle = el('div', 'sbsync-section-title', 'Access Restricted');
    const unavailableBody = el('p', 'sbsync-muted');
    restrictedNotice.append(unavailableTitle, unavailableBody);

    const bundleFallbackCard = el('div', 'sbsync-bundle-card');
    bundleFallbackCard.appendChild(el('div', 'sbsync-section-title', 'Offline File Bundle'));
    bundleFallbackCard.appendChild(
        el(
            'p',
            'sbsync-muted',
            'Move chats and character cards between devices as a single .zip file using SillyBunny routes. Never overwrites conflicting chats or character cards.',
        ),
    );
    const bundleActionsRow = el('div', 'sbsync-row');
    const bundleExportBtn = el('button', 'sbsync-btn sbsync-btn-primary', 'Export Bundle (.zip)');
    bundleExportBtn.type = 'button';
    const bundleImportBtn = el('button', 'sbsync-btn', 'Import Bundle (.zip)');
    bundleImportBtn.type = 'button';
    const bundleFileInput = el('input', 'sbsync-file-input sbsync-hidden');
    bundleFileInput.type = 'file';
    bundleFileInput.accept = '.zip,application/zip';
    bundleFileInput.setAttribute('aria-label', 'Choose a SillyBunny Sync bundle file');
    bundleActionsRow.append(bundleExportBtn, bundleImportBtn, bundleFileInput);
    const bundleStatusEl = el('div', 'sbsync-bundle-summary sbsync-hidden');
    bundleStatusEl.setAttribute('role', 'status');
    const bundleReloadBtn = el('button', 'sbsync-btn sbsync-btn-primary sbsync-btn-sm sbsync-hidden', 'Reload Page');
    bundleReloadBtn.type = 'button';
    bundleReloadBtn.addEventListener('click', () => globalThis.location?.reload());
    bundleFallbackCard.append(bundleActionsRow, bundleStatusEl, bundleReloadBtn);

    const bundleFallbackHost = el('div', '');

    const desktopPluginDetails = el('details', 'sbsync-details');
    desktopPluginDetails.appendChild(el('summary', '', 'Enable live Wi-Fi sync (Desktop / Docker / Termux)'));
    const desktopPluginBody = el('div', 'sbsync-details-body');
    const unavailableDesktop = el(
        'p',
        'sbsync-muted',
        'Run "node scripts/install-plugin.mjs" inside the extension folder (or enable server plugins in config.yaml) and restart SillyBunny for automatic Wi-Fi & Tailscale sync.',
    );
    const retryBtn = el('button', 'sbsync-btn', 'Check for Plugin');
    retryBtn.type = 'button';
    desktopPluginBody.append(unavailableDesktop, retryBtn);
    desktopPluginDetails.appendChild(desktopPluginBody);

    unavailableCard.append(restrictedNotice, bundleFallbackHost, desktopPluginDetails);
    content.appendChild(unavailableCard);

    // Main panel (shown when server plugin is active)
    const mainPanel = el('div', 'sbsync-panel sbsync-hidden');

    // 3. Incoming Pair Requests Container
    const incomingPairWrap = el('div', 'sbsync-list sbsync-hidden');
    mainPanel.appendChild(incomingPairWrap);

    // 4. Outgoing Pair Waiting Container
    const outgoingPairWrap = el('div', 'sbsync-list sbsync-hidden');
    mainPanel.appendChild(outgoingPairWrap);

    // 5. Synced Update Notice
    const updateNotice = el('div', 'sbsync-update-banner sbsync-hidden');
    updateNotice.setAttribute('role', 'status');
    const updateNoticeText = el('span', 'sbsync-update-text');
    const updateNoticeActions = el('div', 'sbsync-row');
    const reloadPageBtn = el('button', 'sbsync-btn sbsync-btn-primary sbsync-btn-sm', 'Reload');
    reloadPageBtn.type = 'button';
    const dismissNoticeBtn = el('button', 'sbsync-btn sbsync-btn-sm', 'Dismiss');
    dismissNoticeBtn.type = 'button';
    updateNoticeActions.append(reloadPageBtn, dismissNoticeBtn);
    updateNotice.append(updateNoticeText, updateNoticeActions);
    mainPanel.appendChild(updateNotice);

    // 6. Nearby on Wi-Fi (PRIMARY pairing surface)
    const nearbySection = el('section', 'sbsync-card sbsync-section');
    const nearbyHeader = el('div', 'sbsync-section-header');
    nearbyHeader.appendChild(el('div', 'sbsync-section-title', 'Nearby on Wi-Fi'));
    const scanWifiBtn = el('button', 'sbsync-btn sbsync-btn-sm', 'Scan');
    scanWifiBtn.type = 'button';
    nearbyHeader.appendChild(scanWifiBtn);
    const nearbyList = el('div', 'sbsync-list');
    nearbySection.append(nearbyHeader, nearbyList);
    mainPanel.appendChild(nearbySection);

    // 7. Paired Devices
    const peersSection = el('section', 'sbsync-card sbsync-section');
    peersSection.appendChild(el('div', 'sbsync-section-title', 'Paired Devices'));
    const peersList = el('div', 'sbsync-list');
    peersSection.appendChild(peersList);
    mainPanel.appendChild(peersSection);

    // 8. Conflicts (hidden when empty) — 1-click Keep Mine / Keep Theirs / Keep Both
    const conflictsSection = el('section', 'sbsync-card sbsync-section sbsync-hidden');
    conflictsSection.appendChild(el('div', 'sbsync-section-title', 'Conflicts'));
    conflictsSection.appendChild(
        el(
            'div',
            'sbsync-banner sbsync-banner-warn',
            'Nothing was overwritten. Pick which version to keep (your current file is always backed up first).',
        ),
    );
    const conflictsList = el('div', 'sbsync-list');
    conflictsSection.appendChild(conflictsList);
    mainPanel.appendChild(conflictsSection);

    // 8b. Backups & Undo (collapsed <details> with live restore-point count + 4 scope toggles)
    const backupsDetails = el('details', 'sbsync-details');
    const backupsSummaryEl = el('summary', '', 'Backups & Undo Sync');
    backupsDetails.appendChild(backupsSummaryEl);
    const backupsBody = el('div', 'sbsync-details-body');
    const backupsTopRow = el('div', 'sbsync-section-header');
    backupsTopRow.appendChild(
        el('div', 'sbsync-muted', 'Choose what gets backed up (applies to both automatic pre-sync backups and manual checkpoints):'),
    );
    const createBackupBtn = el('button', 'sbsync-btn sbsync-btn-primary sbsync-btn-sm', 'Save Backup Now');
    createBackupBtn.type = 'button';
    backupsTopRow.appendChild(createBackupBtn);

    const backupScopeBox = el('div', 'sbsync-scope-grid');
    function buildScopeToggle(scopeKey, labelText, defaultChecked) {
        const label = el('label', 'sbsync-checkbox sbsync-scope-item');
        const input = el('input');
        input.type = 'checkbox';
        input.checked = defaultChecked;
        const textSpan = el('span', '', labelText);
        const sizeSpan = el('span', 'sbsync-muted sbsync-scope-size', '');
        label.append(input, textSpan, sizeSpan);
        return { key: scopeKey, label, input, sizeSpan };
    }
    const scopeChats = buildScopeToggle('chats', 'Chats', true);
    const scopeSettings = buildScopeToggle('settings', 'Settings & Presets', true);
    const scopeCharacters = buildScopeToggle('characters', 'Characters', true);
    const scopeMedia = buildScopeToggle('media', 'Heavy media & vectors', false);
    const scopeControls = [scopeChats, scopeSettings, scopeCharacters, scopeMedia];
    for (const sc of scopeControls) {
        backupScopeBox.appendChild(sc.label);
    }

    const backupsList = el('div', 'sbsync-list');
    backupsBody.append(backupsTopRow, backupScopeBox, backupsList);
    backupsDetails.appendChild(backupsBody);
    mainPanel.appendChild(backupsDetails);

    // 9. Not on the same Wi-Fi? (ONE unified fallback — QR, Link, or Tailscale IP)
    const fallbackDetails = el('details', 'sbsync-details');
    fallbackDetails.appendChild(el('summary', '', 'Not on the same Wi-Fi? (QR Code / Tailscale / Link)'));
    const fallbackBody = el('div', 'sbsync-details-body');

    const connectGroup = el('div', 'sbsync-field');
    const connectLabel = el('label', 'sbsync-label', 'Connect to another device');
    connectLabel.htmlFor = 'sbsync_smart_connect';
    const connectRow = el('div', 'sbsync-row');
    const smartConnectInput = el('input', 'sbsync-input sbsync-mono');
    smartConnectInput.id = 'sbsync_smart_connect';
    smartConnectInput.type = 'text';
    smartConnectInput.placeholder = 'Tailscale IP (100.x.x.x) or sbsync:// link';
    smartConnectInput.autocomplete = 'off';
    const smartConnectBtn = el('button', 'sbsync-btn sbsync-btn-primary', 'Connect');
    smartConnectBtn.type = 'button';
    connectRow.append(smartConnectInput, smartConnectBtn);

    const canScanQr = Boolean(
        typeof globalThis.BarcodeDetector === 'function' &&
        globalThis.navigator?.mediaDevices?.getUserMedia,
    );
    const scanQrBtn = el('button', 'sbsync-btn', 'Scan QR');
    scanQrBtn.type = 'button';
    if (canScanQr) {
        connectRow.appendChild(scanQrBtn);
    }

    const scannerBox = el('div', 'sbsync-scanner-box sbsync-hidden');
    const scannerVideo = el('video', 'sbsync-scanner-video');
    scannerVideo.setAttribute('playsinline', '');
    scannerVideo.muted = true;
    const stopScanBtn = el('button', 'sbsync-btn sbsync-btn-sm', 'Stop Camera');
    stopScanBtn.type = 'button';
    scannerBox.append(scannerVideo, stopScanBtn);

    const shortCodeToggle = el('button', 'sbsync-link-btn', 'Have a short code (XXXX-XXXX)?');
    shortCodeToggle.type = 'button';
    const shortCodeWrap = el('div', 'sbsync-subbox sbsync-hidden');
    const manualHostInput = el('input', 'sbsync-input');
    manualHostInput.type = 'text';
    manualHostInput.placeholder = 'Host or IP (e.g. 192.168.1.42 or 100.x.y.z)';
    manualHostInput.autocomplete = 'off';
    const manualCodeRow = el('div', 'sbsync-row');
    const manualCodeInput = el('input', 'sbsync-input sbsync-mono');
    manualCodeInput.type = 'text';
    manualCodeInput.placeholder = 'XXXX-XXXX';
    manualCodeInput.autocomplete = 'off';
    const manualPairBtn = el('button', 'sbsync-btn sbsync-btn-primary', 'Pair');
    manualPairBtn.type = 'button';
    manualCodeRow.append(manualCodeInput, manualPairBtn);
    shortCodeWrap.append(manualHostInput, manualCodeRow);

    connectGroup.append(
        connectLabel,
        connectRow,
        el('div', 'sbsync-muted', 'Tip: typing a Tailscale IP sends a 1-tap Accept prompt to that device.'),
        scannerBox,
        shortCodeToggle,
        shortCodeWrap,
    );
    fallbackBody.appendChild(connectGroup);

    const shareGroup = el('div', 'sbsync-field');
    const shareActionRow = el('div', 'sbsync-row');
    const showQrBtn = el('button', 'sbsync-btn', 'Show QR & Pairing Code');
    showQrBtn.type = 'button';
    const revokeInviteBtn = el('button', 'sbsync-btn sbsync-hidden', 'Close Code');
    revokeInviteBtn.type = 'button';
    shareActionRow.append(showQrBtn, revokeInviteBtn);

    const inviteBox = el('div', 'sbsync-subbox sbsync-hidden');
    const qrBox = el('div', 'sbsync-qr-box');
    const inviteCodeRow = el('div', 'sbsync-sas-row');
    const inviteCodeEl = el('span', 'sbsync-short-code', '----');
    const copyLinkBtn = el('button', 'sbsync-btn sbsync-btn-sm', 'Copy Link');
    copyLinkBtn.type = 'button';
    inviteCodeRow.append(inviteCodeEl, copyLinkBtn);
    const inviteCountdownEl = el('div', 'sbsync-muted');
    inviteBox.append(qrBox, inviteCodeRow, inviteCountdownEl);
    shareGroup.append(shareActionRow, inviteBox);
    fallbackBody.appendChild(shareGroup);

    fallbackDetails.appendChild(fallbackBody);
    mainPanel.appendChild(fallbackDetails);

    // 10. Sync Options (collapsed <details>)
    const optionsDetails = el('details', 'sbsync-details');
    optionsDetails.appendChild(el('summary', '', 'Options'));
    const optionsBody = el('div', 'sbsync-details-body');

    function buildToggleOption(labelText, helpText, defaultChecked = false) {
        const group = el('div', 'sbsync-option-group');
        const label = el('label', 'sbsync-checkbox');
        const input = el('input');
        input.type = 'checkbox';
        input.checked = defaultChecked;
        label.append(input, el('span', '', labelText));
        group.appendChild(label);
        if (helpText) {
            group.appendChild(el('div', 'sbsync-muted', helpText));
        }
        return { group, input };
    }

    const optAutoSync = buildToggleOption(
        'Auto-sync changes automatically',
        'Keeps paired devices in sync in the background (pauses during chat generation).',
        false,
    );
    const optAutoBackup = buildToggleOption(
        'Auto-backup changed files before syncing',
        'On by default. Saves a compact restore point before overwriting files so you can Undo in 1 click. Turn off to save disk space.',
        true,
    );
    const optFilterSettings = buildToggleOption(
        'Keep screen layout local (phone vs desktop)',
        'Syncs presets and shared settings without letting phone and desktop fight over UI layout.',
        true,
    );
    const optSkipVectors = buildToggleOption(
        'Skip vectors folder (saves space on phones)',
        'Skips regenerable RAG vector files so mobile sync stays fast and lightweight.',
        false,
    );
    const optSecrets = buildToggleOption(
        'Sync API keys (secrets.json)',
        'Off by default. Both devices must turn this on before API keys are exchanged.',
        false,
    );
    const optDeletes = buildToggleOption(
        'Propagate deletes to Trash',
        'Off by default. Moves deleted files to .sb-sync/trash/ on the other device.',
        false,
    );

    const syncScopesGroup = el('div', 'sbsync-option-group');
    syncScopesGroup.appendChild(el('div', 'sbsync-label', 'What to sync with paired devices'));
    syncScopesGroup.appendChild(
        el('div', 'sbsync-muted', 'Only categories enabled on both devices are transferred. Turn off media on a phone to keep it lightweight.'),
    );
    const syncScopeBox = el('div', 'sbsync-scope-grid');
    const syncScopeChats = buildScopeToggle('chats', 'Chats', true);
    const syncScopeSettings = buildScopeToggle('settings', 'Settings & Presets', true);
    const syncScopeCharacters = buildScopeToggle('characters', 'Characters', true);
    const syncScopeMedia = buildScopeToggle('media', 'Media & Vectors', true);
    const syncScopeControls = [syncScopeChats, syncScopeSettings, syncScopeCharacters, syncScopeMedia];
    for (const sc of syncScopeControls) {
        syncScopeBox.appendChild(sc.label);
    }
    syncScopesGroup.appendChild(syncScopeBox);

    optionsBody.append(
        syncScopesGroup,
        optAutoSync.group,
        optAutoBackup.group,
        optFilterSettings.group,
        optSkipVectors.group,
        optSecrets.group,
        optDeletes.group,
    );
    optionsDetails.appendChild(optionsBody);
    mainPanel.appendChild(optionsDetails);

    // 10b. Offline File Bundle (collapsed <details> for Desktop <-> Android APK transfer)
    const bundleDetails = el('details', 'sbsync-details');
    bundleDetails.appendChild(el('summary', '', 'Offline File Bundle (Android / Manual)'));
    const bundleMainHost = el('div', 'sbsync-details-body');
    bundleDetails.appendChild(bundleMainHost);
    mainPanel.appendChild(bundleDetails);

    // 11. Activity Log (collapsed <details>)
    const logDetails = el('details', 'sbsync-details');
    logDetails.appendChild(el('summary', '', 'Activity Log'));
    const logBody = el('div', 'sbsync-details-body');
    const logBox = el('div', 'sbsync-log');
    logBox.setAttribute('role', 'log');
    logBox.setAttribute('aria-live', 'polite');
    logBody.appendChild(logBox);
    logDetails.appendChild(logBody);
    mainPanel.appendChild(logDetails);

    content.appendChild(mainPanel);
    container.appendChild(content);

    function appendLog(message, tone = 'info') {
        if (state.destroyed) {
            return;
        }
        const line = el('div', 'sbsync-log-line', `[${new Date().toLocaleTimeString()}] ${message}`);
        if (tone !== 'info') {
            line.dataset.tone = tone;
        }
        logBox.insertBefore(line, logBox.firstChild);
        while (logBox.childNodes.length > MAX_LOG_LINES) {
            logBox.removeChild(logBox.lastChild);
        }
    }

    async function copyText(value, label) {
        if (!value) {
            return;
        }
        try {
            if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
                await navigator.clipboard.writeText(value);
                appendLog(`Copied ${label}.`, 'success');
                return;
            }
        } catch {
            // Fall through
        }
        appendLog(`Select and copy the ${label} manually.`, 'warn');
    }

    function stopQrScanner() {
        state.qrScannerActive = false;
        if (state.qrScannerStream) {
            for (const track of state.qrScannerStream.getTracks()) {
                try {
                    track.stop();
                } catch {
                    // Ignore stop errors
                }
            }
            state.qrScannerStream = null;
        }
        scannerVideo.srcObject = null;
        scannerBox.classList.add('sbsync-hidden');
    }

    async function startQrScanner() {
        if (!canScanQr || state.qrScannerActive) {
            return;
        }
        try {
            const stream = await navigator.mediaDevices.getUserMedia({
                video: { facingMode: 'environment' },
            });
            if (state.destroyed) {
                for (const track of stream.getTracks()) {
                    track.stop();
                }
                return;
            }
            state.qrScannerStream = stream;
            state.qrScannerActive = true;
            scannerVideo.srcObject = stream;
            scannerBox.classList.remove('sbsync-hidden');
            await scannerVideo.play();

            const detector = new globalThis.BarcodeDetector({ formats: ['qr_code'] });
            const scanLoop = async () => {
                if (!state.qrScannerActive || state.destroyed) {
                    return;
                }
                try {
                    const codes = await detector.detect(scannerVideo);
                    if (Array.isArray(codes) && codes.length > 0 && codes[0]?.rawValue) {
                        const scanned = codes[0].rawValue.trim();
                        stopQrScanner();
                        smartConnectInput.value = scanned;
                        appendLog('QR code scanned. Connecting...', 'success');
                        await handleSmartConnect();
                        return;
                    }
                } catch {
                    // Ignore frame decode errors
                }
                if (state.qrScannerActive && !state.destroyed) {
                    setTimeout(scanLoop, 250);
                }
            };
            setTimeout(scanLoop, 250);
        } catch (err) {
            stopQrScanner();
            appendLog(`Camera unavailable: ${err.message}`, 'warn');
        }
    }

    function updateInviteCountdown() {
        if (state.destroyed || !state.createdInvite) {
            return;
        }
        if (Date.now() >= state.createdInvite.expiresAt) {
            state.createdInvite = null;
            renderInvite();
            return;
        }
        const hostCount = Array.isArray(state.createdInvite.hosts) ? state.createdInvite.hosts.length : 1;
        const addrNote = hostCount > 1
            ? `${state.createdInvite.host} + ${hostCount - 1} fallback`
            : `${state.createdInvite.host}:${state.createdInvite.port}`;
        inviteCountdownEl.textContent = `Expires in ${formatRemaining(state.createdInvite.expiresAt)} · ${addrNote}`;
    }

    function renderInvite() {
        const created = state.createdInvite;
        if (created && Date.now() < created.expiresAt) {
            inviteBox.classList.remove('sbsync-hidden');
            revokeInviteBtn.classList.remove('sbsync-hidden');
            inviteCodeEl.textContent = created.shortCode;
            if (qrBox.dataset.uri !== created.inviteUri) {
                clearNode(qrBox);
                try {
                    qrBox.appendChild(createQrSvgElement(created.inviteUri, { pixelSize: 184 }));
                    qrBox.dataset.uri = created.inviteUri;
                } catch {
                    qrBox.appendChild(el('div', 'sbsync-muted', 'QR unavailable; use Copy Link.'));
                }
            }
            updateInviteCountdown();
        } else {
            state.createdInvite = null;
            inviteBox.classList.add('sbsync-hidden');
            revokeInviteBtn.classList.add('sbsync-hidden');
        }
    }

    function renderIncomingPairRequests(status) {
        clearNode(incomingPairWrap);
        const list = Array.isArray(status?.pendingPairRequests) ? status.pendingPairRequests : [];
        if (list.length === 0) {
            incomingPairWrap.classList.add('sbsync-hidden');
            return;
        }
        incomingPairWrap.classList.remove('sbsync-hidden');

        for (const req of list) {
            const card = el('div', 'sbsync-pair-banner');
            const top = el('div', 'sbsync-nearby-info');
            const avatar = el('div', 'sbsync-device-avatar-peer');
            avatar.appendChild(createDeviceIconSvg(req.formFactor));
            const textWrap = el('div', 'sbsync-nearby-text');
            textWrap.appendChild(el('div', 'sbsync-peer-name', `${req.deviceName || req.deviceId} wants to pair`));
            const metaBits = [];
            if (req.osLabel) {
                metaBits.push(req.osLabel);
            }
            if (req.host) {
                metaBits.push(req.host);
            }
            const libTag = formatLibraryTag(req.summary);
            if (libTag) {
                metaBits.push(libTag);
            }
            textWrap.appendChild(el('div', 'sbsync-muted', metaBits.join(' · ')));
            top.append(avatar, textWrap);

            const sasRow = el('div', 'sbsync-sas-row');
            sasRow.append(
                el('span', 'sbsync-sas-code', req.sasFormatted || req.sasCode || ''),
                el('span', 'sbsync-muted', 'Check this code matches the other screen'),
            );

            const actions = el('div', 'sbsync-row');
            const acceptBtn = el('button', 'sbsync-btn sbsync-btn-primary', 'Accept');
            acceptBtn.type = 'button';
            const declineBtn = el('button', 'sbsync-btn', 'Decline');
            declineBtn.type = 'button';

            const respond = async (decision) => {
                acceptBtn.disabled = true;
                declineBtn.disabled = true;
                try {
                    await apiFetch('POST', `/pair-requests/${encodeURIComponent(req.requestId)}/respond`, { decision });
                    appendLog(
                        decision === 'accept'
                            ? `Paired with ${req.deviceName || req.deviceId}.`
                            : `Declined pair request from ${req.deviceName || req.deviceId}.`,
                        decision === 'accept' ? 'success' : 'warn',
                    );
                    await refresh({ silent: true });
                } catch (err) {
                    appendLog(`Pair response failed: ${err.message}`, 'error');
                    acceptBtn.disabled = false;
                    declineBtn.disabled = false;
                }
            };

            acceptBtn.addEventListener('click', () => respond('accept'));
            declineBtn.addEventListener('click', () => respond('decline'));
            actions.append(acceptBtn, declineBtn);
            card.append(top, sasRow, actions);
            incomingPairWrap.appendChild(card);
        }
    }

    function renderOutgoingPairRequests(status) {
        clearNode(outgoingPairWrap);
        const list = (Array.isArray(status?.outgoingPairRequests) ? status.outgoingPairRequests : [])
            .filter((req) => req && (req.status === 'pending' || req.status === 'declined' || req.status === 'error'));
        if (list.length === 0) {
            outgoingPairWrap.classList.add('sbsync-hidden');
            return;
        }
        outgoingPairWrap.classList.remove('sbsync-hidden');

        for (const req of list) {
            const card = el('div', 'sbsync-pair-banner');
            if (req.status === 'pending') {
                card.appendChild(
                    el('div', 'sbsync-peer-name', `Waiting for ${req.serverDeviceName || req.host} to accept...`),
                );
                const sasRow = el('div', 'sbsync-sas-row');
                sasRow.append(
                    el('span', 'sbsync-sas-code', req.sasFormatted || req.sasCode || ''),
                    el('span', 'sbsync-muted', 'Tap Accept on the other device'),
                );
                const cancelBtn = el('button', 'sbsync-btn sbsync-btn-sm', 'Cancel');
                cancelBtn.type = 'button';
                cancelBtn.addEventListener('click', async () => {
                    cancelBtn.disabled = true;
                    try {
                        await apiFetch('DELETE', `/pair-request/${encodeURIComponent(req.requestId)}`, {});
                        await refresh({ silent: true });
                    } catch {
                        cancelBtn.disabled = false;
                    }
                });
                card.append(sasRow, cancelBtn);
            } else if (req.status === 'declined') {
                card.appendChild(el('div', 'sbsync-muted', `${req.serverDeviceName || req.host} declined pairing.`));
            } else {
                card.appendChild(el('div', 'sbsync-muted', `Pair request failed: ${req.error || 'Unable to connect'}`));
            }
            outgoingPairWrap.appendChild(card);
        }
    }

    function renderUpdateNotice(status) {
        const lp = status?.lastPulledPaths;
        const pullKey = computePullKey(lp);
        state.latestPullKey = pullKey;

        if (!pullKey) {
            updateNotice.classList.add('sbsync-hidden');
            return;
        }

        if (!state.initializedPullBaseline) {
            state.initializedPullBaseline = true;
            const pulledMs = lp.at ? Date.parse(lp.at) : 0;
            if (!state.acknowledgedPullKey && (!Number.isFinite(pulledMs) || pulledMs <= MODULE_LOADED_AT)) {
                state.acknowledgedPullKey = pullKey;
                writeAckPullKey(pullKey);
            }
        }

        if (pullKey === state.acknowledgedPullKey) {
            updateNotice.classList.add('sbsync-hidden');
            return;
        }

        const peer = (status.peers || []).find((item) => item.deviceId === lp.peerId);
        const peerName = lp.peerId === '__restore__'
            ? 'backup restore'
            : (peer?.deviceName || lp.peerId || 'peer');
        const count = lp.paths.length;
        if (lp.peerId !== '__restore__' && isChatOnlyUpdate(lp.paths)) {
            updateNoticeText.textContent = `Synced ${count.toLocaleString()} ${count === 1 ? 'chat' : 'chats'} from ${peerName} — refresh this tab to see the latest messages.`;
            reloadPageBtn.textContent = 'Refresh Tab';
        } else {
            updateNoticeText.textContent = `Updated ${count.toLocaleString()} ${count === 1 ? 'file' : 'files'} from ${peerName} — restart SillyBunny and refresh this tab so all changes load cleanly.`;
            reloadPageBtn.textContent = 'Reload Page';
        }
        updateNotice.classList.remove('sbsync-hidden');
    }

    function renderNearbyPeers(status) {
        clearNode(nearbyList);
        const rawList = Array.isArray(status?.discoveredPeers) ? status.discoveredPeers : [];
        const pairedIds = new Set((status?.peers || []).map((peer) => peer.deviceId));
        const outgoingIds = new Set(
            (status?.outgoingPairRequests || [])
                .filter((r) => r && r.status === 'pending')
                .map((r) => r.serverDeviceId),
        );

        const nearbyUnpaired = rawList.filter((dp) => (
            dp &&
            dp.deviceId &&
            dp.deviceId !== status?.deviceId &&
            !dp.isPaired &&
            !pairedIds.has(dp.deviceId)
        ));
        const nearbyPairedCount = rawList.filter((dp) => dp && (dp.isPaired || pairedIds.has(dp.deviceId))).length;

        if (nearbyUnpaired.length === 0) {
            nearbyList.appendChild(
                el(
                    'div',
                    'sbsync-muted',
                    nearbyPairedCount > 0
                        ? `All nearby devices (${nearbyPairedCount}) are already paired below.`
                        : 'No unpaired devices found on Wi-Fi yet. Open SillyBunny on another device on the same Wi-Fi, or tap Scan.',
                ),
            );
            return;
        }

        for (const dp of nearbyUnpaired) {
            const row = el('div', 'sbsync-nearby-row');
            const info = el('div', 'sbsync-nearby-info');
            const avatar = el('div', 'sbsync-device-avatar-peer');
            avatar.appendChild(createDeviceIconSvg(dp.formFactor));

            const text = el('div', 'sbsync-nearby-text');
            text.appendChild(el('div', 'sbsync-peer-name', dp.deviceName || dp.deviceId));
            const metaBits = [];
            if (dp.osLabel) {
                metaBits.push(dp.osLabel);
            }
            if (dp.host) {
                metaBits.push(dp.host);
            }
            const libTag = formatLibraryTag(dp.summary);
            if (libTag) {
                metaBits.push(libTag);
            }
            text.appendChild(el('div', 'sbsync-muted', metaBits.join(' · ')));
            info.append(avatar, text);

            const isPending = outgoingIds.has(dp.deviceId) || state.pairingHosts.has(dp.host);
            const pairBtn = el('button', 'sbsync-btn sbsync-btn-primary', isPending ? 'Waiting...' : 'Pair');
            pairBtn.type = 'button';
            pairBtn.disabled = isPending;
            pairBtn.addEventListener('click', async () => {
                state.pairingHosts.add(dp.host);
                pairBtn.disabled = true;
                pairBtn.textContent = 'Sending...';
                try {
                    const res = await apiFetch('POST', '/pair-request', {
                        host: dp.host,
                        port: dp.port,
                        expectedFp: dp.deviceId,
                    });
                    appendLog(
                        `Sent pair request to ${dp.deviceName || dp.host} (code ${res.request?.sasFormatted || ''}).`,
                        'success',
                    );
                    await refresh({ silent: true });
                } catch (err) {
                    appendLog(`Pair request failed: ${err.message}`, 'error');
                } finally {
                    state.pairingHosts.delete(dp.host);
                }
            });

            row.append(info, pairBtn);
            nearbyList.appendChild(row);
        }
    }

    function renderProgressBlock(job, peerName = 'the other device') {
        const box = el('div', 'sbsync-progress');
        if (job.status === 'running') {
            const pct = job.totalBytes > 0
                ? Math.min(100, Math.round((job.bytesTransferred / job.totalBytes) * 100))
                : (job.total > 0 ? Math.min(100, Math.round((job.done / job.total) * 100)) : 0);
            const phaseLabel = job.phase === 'scanning'
                ? 'Comparing files...'
                : (job.phase === 'pulling'
                    ? 'Copying to this device...'
                    : (job.phase === 'pushing'
                        ? 'Sending files...'
                        : 'Finishing up...'));
            const top = el('div', 'sbsync-progress-top');
            const topRight = el('div', 'sbsync-row');
            topRight.appendChild(el('span', 'sbsync-mono', job.total > 0 ? `${pct}%` : '...'));
            if (job.peerId) {
                const isCancelling = state.cancellingPeers.has(job.peerId);
                const cancelSyncBtn = el(
                    'button',
                    'sbsync-btn sbsync-btn-sm sbsync-btn-cancel',
                    isCancelling ? 'Cancelling...' : 'Cancel',
                );
                cancelSyncBtn.type = 'button';
                cancelSyncBtn.disabled = isCancelling;
                cancelSyncBtn.addEventListener('click', async () => {
                    state.cancellingPeers.add(job.peerId);
                    renderPeers(state.status);
                    try {
                        await apiFetch('POST', '/sync/cancel', { peerId: job.peerId });
                        appendLog(`Cancelling sync with ${peerName}...`, 'warn');
                        await refresh({ silent: true });
                    } catch (err) {
                        appendLog(`Cancel failed: ${err.message}`, 'error');
                    } finally {
                        state.cancellingPeers.delete(job.peerId);
                        if (!state.destroyed) {
                            renderPeers(state.status);
                        }
                    }
                });
                topRight.appendChild(cancelSyncBtn);
            }
            top.append(
                el('span', '', phaseLabel),
                topRight,
            );
            const track = el('div', 'sbsync-progress-track');
            const fill = el('div', 'sbsync-progress-fill');
            fill.style.width = `${Math.max(4, pct)}%`;
            track.appendChild(fill);

            const countText = job.total > 0 ? `${job.done.toLocaleString()} / ${job.total.toLocaleString()} files` : 'Scanning...';
            const sizeText = job.totalBytes > 0
                ? `${formatBytes(job.bytesTransferred)} / ${formatBytes(job.totalBytes)}`
                : (job.bytesTransferred > 0 ? formatBytes(job.bytesTransferred) : '');
            const metaLine = [countText, sizeText, job.currentFile || ''].filter(Boolean).join(' · ');
            box.append(top, track, el('div', 'sbsync-progress-meta', metaLine));
            return box;
        }

        if (job.status === 'done' && job.summary) {
            const s = job.summary;
            const savedPct = (s.bytesTransferred > 0 && s.wireBytes > 0 && s.wireBytes < s.bytesTransferred)
                ? Math.round((1 - (s.wireBytes / s.bytesTransferred)) * 100)
                : 0;
            const parts = [];
            if (s.pulled > 0) {
                parts.push(`pulled ${s.pulled}`);
            }
            if (s.pushed > 0) {
                parts.push(`sent ${s.pushed}`);
            }
            if (s.pulled === 0 && s.pushed === 0) {
                parts.push('already up to date');
            }
            if (s.conflicts > 0) {
                parts.push(`${s.conflicts} conflict${s.conflicts === 1 ? '' : 's'}`);
            }
            if (s.errors > 0) {
                parts.push(`${s.errors} error${s.errors === 1 ? '' : 's'}`);
            }
            if (savedPct >= 10) {
                parts.push(`${savedPct}% smaller over Wi-Fi`);
            }
            if (s.backupSnapshotId) {
                parts.push('backup saved just in case');
            } else if (s.autoBackupEnabled === false && ((s.pulled || 0) > 0 || (s.deletedLocal || 0) > 0)) {
                parts.push('auto-backup off');
            }
            const wrap = el('div', 'sbsync-list');
            const finishBar = el(
                'div',
                `sbsync-banner sbsync-restart-callout ${s.errors > 0 ? 'sbsync-banner-warn' : 'sbsync-banner-ok'}`,
            );
            finishBar.appendChild(el('span', 'sbsync-update-text', `Sync finished: ${parts.join(' · ')}`));
            if (s.backupSnapshotId) {
                const quickUndoBtn = el('button', 'sbsync-btn sbsync-btn-sm', 'Undo');
                quickUndoBtn.type = 'button';
                quickUndoBtn.disabled = state.restoringBackup;
                quickUndoBtn.addEventListener('click', () => {
                    state.pendingQuickUndoId = s.backupSnapshotId;
                    renderPeers(state.status);
                });
                finishBar.appendChild(quickUndoBtn);
            }
            wrap.appendChild(finishBar);

            if (s.backupSnapshotId && state.pendingQuickUndoId === s.backupSnapshotId) {
                const undoConfirm = el('div', 'sbsync-confirm');
                undoConfirm.appendChild(
                    el('span', '', 'Undo this sync? Current files are backed up first and Auto-Sync will pause.'),
                );
                const confirmBtn = el('button', 'sbsync-btn sbsync-btn-primary sbsync-btn-sm', 'Confirm Undo');
                confirmBtn.type = 'button';
                confirmBtn.disabled = state.restoringBackup;
                confirmBtn.addEventListener('click', async () => {
                    state.restoringBackup = true;
                    state.pendingQuickUndoId = null;
                    renderPeers(state.status);
                    try {
                        const res = await apiFetch('POST', '/backups/restore', { snapshotId: s.backupSnapshotId });
                        const count = (res.restoredFiles?.length || 0) + (res.removedCreatedFiles?.length || 0);
                        appendLog(`Undid sync (${count} files restored). Auto-Sync paused — please restart SillyBunny.`, 'success');
                        await refresh({ silent: true });
                    } catch (err) {
                        appendLog(`Undo failed: ${err.message}`, 'error');
                    } finally {
                        state.restoringBackup = false;
                        if (!state.destroyed) {
                            renderPeers(state.status);
                        }
                    }
                });
                const cancelBtn = el('button', 'sbsync-btn sbsync-btn-sm', 'Cancel');
                cancelBtn.type = 'button';
                cancelBtn.addEventListener('click', () => {
                    state.pendingQuickUndoId = null;
                    renderPeers(state.status);
                });
                undoConfirm.append(confirmBtn, cancelBtn);
                wrap.appendChild(undoConfirm);
            }
            const changedLocal = (s.pulled || 0) > 0 || (s.deletedLocal || 0) > 0;
            const changedRemote = (s.pushed || 0) > 0 || (s.deletedRemote || 0) > 0;
            if (changedLocal || changedRemote) {
                const restartBanner = el('div', 'sbsync-banner sbsync-banner-warn sbsync-restart-callout');
                const targetText = changedLocal && changedRemote
                    ? `Restart SillyBunny on this device and ${peerName} so all synced characters, chats, and settings load cleanly.`
                    : (changedLocal
                        ? 'Restart SillyBunny and refresh this tab so synced characters, chats, and settings load cleanly.'
                        : `Restart SillyBunny on ${peerName} so the synced files load cleanly there.`);
                restartBanner.appendChild(el('span', 'sbsync-restart-text', targetText));
                if (changedLocal) {
                    const reloadNowBtn = el('button', 'sbsync-btn sbsync-btn-primary sbsync-btn-sm', 'Reload Page');
                    reloadNowBtn.type = 'button';
                    reloadNowBtn.addEventListener('click', () => globalThis.location?.reload());
                    restartBanner.appendChild(reloadNowBtn);
                }
                wrap.appendChild(restartBanner);
            }
            return wrap;
        }

        if (job.status === 'cancelled') {
            return el('div', 'sbsync-banner sbsync-banner-warn', 'Sync cancelled.');
        }

        if (job.status === 'error') {
            return el('div', 'sbsync-banner sbsync-banner-error', `Sync failed: ${job.error || 'Unable to reach peer'}`);
        }
        return null;
    }

    function renderPeers(status) {
        clearNode(peersList);
        const peers = Array.isArray(status?.peers) ? status.peers : [];
        if (peers.length === 0) {
            peersList.appendChild(
                el(
                    'div',
                    'sbsync-muted',
                    'No paired devices yet. When another SillyBunny device appears under Nearby on Wi-Fi, tap Pair to connect.',
                ),
            );
            return;
        }

        const discoveredMap = new Map();
        for (const dp of (status?.discoveredPeers || [])) {
            if (dp && dp.deviceId) {
                discoveredMap.set(dp.deviceId, dp);
            }
        }
        const syncJobs = status?.syncJobs || {};
        const myName = status?.deviceName || 'This device';
        const localSummary = status?.librarySummary || null;

        for (const peer of peers) {
            const card = el('div', 'sbsync-peer-card');
            const discovered = discoveredMap.get(peer.deviceId) || null;
            const peerName = peer.deviceName || peer.deviceId;
            const job = syncJobs[peer.deviceId] || null;
            const isRunning = job?.status === 'running' || state.busyPeers.has(peer.deviceId);
            const remoteSummary = discovered?.summary || peer.remoteSummary || null;

            const top = el('div', 'sbsync-peer-top');
            const info = el('div', 'sbsync-nearby-info');
            const avatar = el('div', 'sbsync-device-avatar-peer');
            avatar.appendChild(createDeviceIconSvg(peer.formFactor || discovered?.formFactor));

            const text = el('div', 'sbsync-nearby-text');
            text.appendChild(el('div', 'sbsync-peer-name', peerName));
            const subBits = [];
            if (peer.osLabel || discovered?.osLabel) {
                subBits.push(peer.osLabel || discovered.osLabel);
            }
            if (peer.host) {
                subBits.push(peer.host);
            }
            if (Array.isArray(peer.hosts) && peer.hosts.length > 1) {
                subBits.push(`+${peer.hosts.length - 1} route`);
            }
            text.appendChild(el('div', 'sbsync-muted', subBits.join(' · ')));
            info.append(avatar, text);

            const reachPill = el('span', 'sbsync-status-pill');
            if (discovered) {
                reachPill.dataset.state = 'online';
                reachPill.append(el('span', 'sbsync-status-shape', '\u25CF'), el('span', '', 'Online on Wi-Fi'));
            } else {
                reachPill.dataset.state = 'off';
                reachPill.append(el('span', 'sbsync-status-shape', '\u25CB'), el('span', '', 'Saved'));
            }
            top.append(info, reachPill);
            card.appendChild(top);

            if (job) {
                const progressEl = renderProgressBlock(job, peerName);
                if (progressEl) {
                    card.appendChild(progressEl);
                }
            }

            if (!peer.initialSyncDone && !isRunning) {
                const firstBox = el('div', 'sbsync-first-sync');
                const rec = inferFirstSyncRecommendation(localSummary, remoteSummary);
                const myTag = formatLibraryTag(localSummary);
                const peerTag = formatLibraryTag(remoteSummary);

                firstBox.appendChild(el('div', 'sbsync-first-sync-title', 'First-time copy'));

                if (rec === 'seed-push') {
                    firstBox.appendChild(
                        el(
                            'div',
                            'sbsync-muted',
                            `${myName} has ${myTag || 'your library'}; ${peerName} looks ${peerTag || 'fresh'}. After this first copy, both devices stay in sync automatically.`,
                        ),
                    );
                    const primaryBtn = el('button', 'sbsync-btn sbsync-btn-primary', `Copy ${myName} \u2192 ${peerName}`);
                    primaryBtn.type = 'button';
                    primaryBtn.addEventListener('click', () => runAsyncSync(peer, 'seed-push', true));
                    firstBox.appendChild(primaryBtn);

                    const links = el('div', 'sbsync-link-row');
                    const swapLink = el('button', 'sbsync-link-btn', `Copy from ${peerName} instead`);
                    swapLink.type = 'button';
                    swapLink.addEventListener('click', () => runAsyncSync(peer, 'seed-pull', true));
                    const mergeLink = el('button', 'sbsync-link-btn', 'Merge both');
                    mergeLink.type = 'button';
                    mergeLink.addEventListener('click', () => runAsyncSync(peer, 'merge', true));
                    const previewLink = el('button', 'sbsync-link-btn', 'Preview');
                    previewLink.type = 'button';
                    previewLink.addEventListener('click', () => runPreview(peer, 'seed-push'));
                    links.append(swapLink, mergeLink, previewLink);
                    firstBox.appendChild(links);
                } else if (rec === 'seed-pull') {
                    firstBox.appendChild(
                        el(
                            'div',
                            'sbsync-muted',
                            `${peerName} has ${peerTag || 'a library'}; ${myName} looks ${myTag || 'fresh'}. After this first copy, both devices stay in sync automatically.`,
                        ),
                    );
                    const primaryBtn = el(
                        'button',
                        'sbsync-btn sbsync-btn-primary',
                        `Copy from ${peerName}${peerTag ? ` (${peerTag})` : ''}`,
                    );
                    primaryBtn.type = 'button';
                    primaryBtn.addEventListener('click', () => runAsyncSync(peer, 'seed-pull', true));
                    firstBox.appendChild(primaryBtn);

                    const links = el('div', 'sbsync-link-row');
                    const swapLink = el('button', 'sbsync-link-btn', `Send from ${myName} instead`);
                    swapLink.type = 'button';
                    swapLink.addEventListener('click', () => runAsyncSync(peer, 'seed-push', true));
                    const mergeLink = el('button', 'sbsync-link-btn', 'Merge both');
                    mergeLink.type = 'button';
                    mergeLink.addEventListener('click', () => runAsyncSync(peer, 'merge', true));
                    const previewLink = el('button', 'sbsync-link-btn', 'Preview');
                    previewLink.type = 'button';
                    previewLink.addEventListener('click', () => runPreview(peer, 'seed-pull'));
                    links.append(swapLink, mergeLink, previewLink);
                    firstBox.appendChild(links);
                } else if (rec === 'merge') {
                    firstBox.appendChild(
                        el(
                            'div',
                            'sbsync-muted',
                            `Both ${myName} (${myTag}) and ${peerName} (${peerTag}) already have a library. Merge & Link matches identical files with zero re-downloads and keeps both in sync automatically.`,
                        ),
                    );
                    const primaryBtn = el('button', 'sbsync-btn sbsync-btn-primary', 'Merge & Link Both');
                    primaryBtn.type = 'button';
                    primaryBtn.addEventListener('click', () => runAsyncSync(peer, 'merge', true));
                    firstBox.appendChild(primaryBtn);

                    const links = el('div', 'sbsync-link-row');
                    const pushLink = el('button', 'sbsync-link-btn', `${myName} is Master \u2192`);
                    pushLink.type = 'button';
                    pushLink.addEventListener('click', () => runAsyncSync(peer, 'seed-push', true));
                    const pullLink = el('button', 'sbsync-link-btn', `${peerName} is Master \u2190`);
                    pullLink.type = 'button';
                    pullLink.addEventListener('click', () => runAsyncSync(peer, 'seed-pull', true));
                    const previewLink = el('button', 'sbsync-link-btn', 'Preview');
                    previewLink.type = 'button';
                    previewLink.addEventListener('click', () => runPreview(peer, 'merge'));
                    links.append(pushLink, pullLink, previewLink);
                    firstBox.appendChild(links);
                } else {
                    const sizeNote = (myTag && peerTag)
                        ? `${myName}: ${myTag} · ${peerName}: ${peerTag}. `
                        : '';
                    firstBox.appendChild(
                        el(
                            'div',
                            'sbsync-muted',
                            `${sizeNote}Pick who is Master for the first copy, or merge both. After that, both compare and update automatically.`,
                        ),
                    );
                    const seedBtns = el('div', 'sbsync-seed-actions');
                    const pushBtn = el('button', 'sbsync-btn sbsync-btn-primary', `${myName} is Master \u2192`);
                    pushBtn.type = 'button';
                    pushBtn.addEventListener('click', () => runAsyncSync(peer, 'seed-push', true));

                    const pullBtn = el('button', 'sbsync-btn', `${peerName} is Master \u2190`);
                    pullBtn.type = 'button';
                    pullBtn.addEventListener('click', () => runAsyncSync(peer, 'seed-pull', true));

                    const mergeBtn = el('button', 'sbsync-btn', 'Merge Both');
                    mergeBtn.type = 'button';
                    mergeBtn.addEventListener('click', () => runAsyncSync(peer, 'merge', true));

                    const previewBtn = el('button', 'sbsync-btn sbsync-btn-sm', 'Preview');
                    previewBtn.type = 'button';
                    previewBtn.addEventListener('click', () => runPreview(peer, 'merge'));

                    seedBtns.append(pushBtn, pullBtn, mergeBtn, previewBtn);
                    firstBox.appendChild(seedBtns);
                }

                card.appendChild(firstBox);
            } else {
                const peerDiff = status?.peerDiffs?.[peer.deviceId] || null;
                const isChecking = state.checkingPeers.has(peer.deviceId);
                const modeLabel = peer.mode === 'send-only'
                    ? ' · Send Only'
                    : (peer.mode === 'receive-only' ? ' · Receive Only' : '');
                card.appendChild(
                    el('div', 'sbsync-muted', `Last synced: ${formatRelativeTime(peer.lastSync?.at)}${modeLabel}`),
                );

                // Live ahead/behind status banner ("Hey, Machine C has newer chats!")
                let syncBtnLabel = isRunning ? 'Syncing...' : 'Sync Now';
                if (peerDiff && !isRunning) {
                    if (!peerDiff.reachable) {
                        card.appendChild(el('div', 'sbsync-muted', 'Peer currently offline or unreachable.'));
                    } else if (peerDiff.conflicts > 0 || peerDiff.aheadRemote > 0 || peerDiff.aheadLocal > 0) {
                        const aheadParts = [];
                        if (peerDiff.aheadRemote > 0) {
                            const unit = peerDiff.remoteChats === peerDiff.aheadRemote
                                ? (peerDiff.remoteChats === 1 ? 'chat' : 'chats')
                                : (peerDiff.aheadRemote === 1 ? 'file' : 'files');
                            aheadParts.push(`${peerDiff.aheadRemote} ${unit} newer on ${peerName}`);
                        }
                        if (peerDiff.aheadLocal > 0) {
                            const unit = peerDiff.localChats === peerDiff.aheadLocal
                                ? (peerDiff.localChats === 1 ? 'chat' : 'chats')
                                : (peerDiff.aheadLocal === 1 ? 'file' : 'files');
                            aheadParts.push(`${peerDiff.aheadLocal} ${unit} newer here`);
                        }
                        if (peerDiff.conflicts > 0) {
                            aheadParts.push(`${peerDiff.conflicts} conflict${peerDiff.conflicts === 1 ? '' : 's'}`);
                        }
                        const diffBox = el(
                            'div',
                            `sbsync-banner ${peerDiff.conflicts > 0 ? 'sbsync-banner-warn' : 'sbsync-ahead-banner'}`,
                        );
                        diffBox.appendChild(el('div', 'sbsync-ahead-title', aheadParts.join(' · ')));
                        const samples = [
                            ...(peerDiff.sampleRemote || []).map((p) => `\u2193 ${p}`),
                            ...(peerDiff.sampleLocal || []).map((p) => `\u2191 ${p}`),
                        ].slice(0, 3);
                        if (samples.length > 0) {
                            diffBox.appendChild(el('div', 'sbsync-muted sbsync-mono', samples.join('  ·  ')));
                        }
                        card.appendChild(diffBox);

                        if (peerDiff.aheadRemote > 0 && peerDiff.aheadLocal === 0) {
                            syncBtnLabel = `Sync (Pull ${peerDiff.aheadRemote})`;
                        } else if (peerDiff.aheadLocal > 0 && peerDiff.aheadRemote === 0) {
                            syncBtnLabel = `Sync (Send ${peerDiff.aheadLocal})`;
                        } else {
                            syncBtnLabel = `Sync Now (${peerDiff.aheadRemote + peerDiff.aheadLocal})`;
                        }
                    } else {
                        card.appendChild(el('div', 'sbsync-banner sbsync-banner-ok', 'Up to date with this device'));
                    }
                }

                const actions = el('div', 'sbsync-row');
                const syncBtn = el('button', 'sbsync-btn sbsync-btn-primary', syncBtnLabel);
                syncBtn.type = 'button';
                syncBtn.disabled = isRunning;
                syncBtn.addEventListener('click', () => runAsyncSync(peer, null, false));

                const checkBtn = el('button', 'sbsync-btn sbsync-btn-sm', isChecking ? 'Checking...' : 'Check');
                checkBtn.type = 'button';
                checkBtn.disabled = isRunning || isChecking;
                checkBtn.addEventListener('click', async () => {
                    state.checkingPeers.add(peer.deviceId);
                    renderPeers(state.status);
                    try {
                        await apiFetch('POST', '/peers/check', { peerId: peer.deviceId });
                        await refresh({ silent: true });
                    } catch (err) {
                        appendLog(`Check failed (${peerName}): ${err.message}`, 'error');
                    } finally {
                        state.checkingPeers.delete(peer.deviceId);
                        if (!state.destroyed) {
                            renderPeers(state.status);
                        }
                    }
                });

                actions.append(syncBtn, checkBtn);
                card.appendChild(actions);
            }

            const moreDetails = el('details', 'sbsync-details sbsync-details-inline');
            moreDetails.open = state.openMorePeers.has(peer.deviceId);
            moreDetails.addEventListener('toggle', () => {
                if (moreDetails.open) {
                    state.openMorePeers.add(peer.deviceId);
                } else {
                    state.openMorePeers.delete(peer.deviceId);
                }
            });
            moreDetails.appendChild(el('summary', '', 'More'));
            const moreBody = el('div', 'sbsync-details-body');

            const modeField = el('div', 'sbsync-field');
            modeField.appendChild(el('label', 'sbsync-muted', 'Sync direction'));
            const modeSelect = el('select', 'sbsync-mode-select');
            modeSelect.disabled = isRunning;
            for (const opt of PEER_MODE_OPTIONS) {
                const optionEl = el('option', '', opt.label);
                optionEl.value = opt.value;
                modeSelect.appendChild(optionEl);
            }
            modeSelect.value = peer.mode || 'two-way';
            modeSelect.addEventListener('change', async () => {
                modeSelect.disabled = true;
                try {
                    await apiFetch('POST', '/peers/mode', { peerId: peer.deviceId, mode: modeSelect.value });
                    appendLog(`Set ${peerName} to ${modeSelect.value}.`, 'success');
                    await refresh({ silent: true });
                } catch (err) {
                    appendLog(`Mode update failed: ${err.message}`, 'error');
                    modeSelect.disabled = false;
                }
            });
            modeField.appendChild(modeSelect);
            moreBody.appendChild(modeField);

            const moreActions = el('div', 'sbsync-row');
            const previewBtn = el('button', 'sbsync-btn sbsync-btn-sm', 'Preview changes');
            previewBtn.type = 'button';
            previewBtn.disabled = isRunning;
            previewBtn.addEventListener('click', () => runPreview(peer, null));

            const reseedBtn = el('button', 'sbsync-btn sbsync-btn-sm', 'Re-run Master copy');
            reseedBtn.type = 'button';
            reseedBtn.disabled = isRunning;
            reseedBtn.addEventListener('click', () => {
                if (state.reseedOpenPeers.has(peer.deviceId)) {
                    state.reseedOpenPeers.delete(peer.deviceId);
                } else {
                    state.reseedOpenPeers.add(peer.deviceId);
                }
                renderPeers(state.status);
            });

            const removeBtn = el('button', 'sbsync-btn sbsync-btn-danger sbsync-btn-sm', 'Unpair');
            removeBtn.type = 'button';
            removeBtn.disabled = isRunning;
            removeBtn.addEventListener('click', () => {
                state.pendingRemoveId = peer.deviceId;
                renderPeers(state.status);
            });

            moreActions.append(previewBtn, reseedBtn, removeBtn);
            moreBody.appendChild(moreActions);

            if (state.reseedOpenPeers.has(peer.deviceId)) {
                const reseedRow = el('div', 'sbsync-row');
                const pushSeedBtn = el('button', 'sbsync-btn sbsync-btn-sm', `Overwrite ${peerName} \u2192`);
                pushSeedBtn.type = 'button';
                pushSeedBtn.disabled = isRunning;
                pushSeedBtn.addEventListener('click', () => {
                    state.reseedOpenPeers.delete(peer.deviceId);
                    runAsyncSync(peer, 'seed-push', false);
                });
                const pullSeedBtn = el('button', 'sbsync-btn sbsync-btn-sm', `Copy from ${peerName} \u2190`);
                pullSeedBtn.type = 'button';
                pullSeedBtn.disabled = isRunning;
                pullSeedBtn.addEventListener('click', () => {
                    state.reseedOpenPeers.delete(peer.deviceId);
                    runAsyncSync(peer, 'seed-pull', false);
                });
                reseedRow.append(pushSeedBtn, pullSeedBtn);
                moreBody.appendChild(reseedRow);
            }

            if (state.pendingRemoveId === peer.deviceId) {
                const confirmRow = el('div', 'sbsync-confirm');
                confirmRow.appendChild(el('span', '', `Unpair ${peerName}? Local files stay untouched.`));
                const confirmBtn = el('button', 'sbsync-btn sbsync-btn-danger sbsync-btn-sm', 'Confirm Unpair');
                confirmBtn.type = 'button';
                confirmBtn.addEventListener('click', () => runRemovePeer(peer));
                const cancelBtn = el('button', 'sbsync-btn sbsync-btn-sm', 'Cancel');
                cancelBtn.type = 'button';
                cancelBtn.addEventListener('click', () => {
                    state.pendingRemoveId = null;
                    renderPeers(state.status);
                });
                confirmRow.append(confirmBtn, cancelBtn);
                moreBody.appendChild(confirmRow);
            }

            moreDetails.appendChild(moreBody);
            card.appendChild(moreDetails);
            peersList.appendChild(card);
        }
    }

    function renderDiffColumn(headingText, side, kind) {
        const col = el('div', 'sbsync-diff-col');
        col.appendChild(el('div', 'sbsync-diff-heading', headingText));
        if (!side || !side.exists) {
            col.appendChild(el('div', 'sbsync-diff-meta', 'File not present on disk.'));
            return col;
        }
        const metaBits = [formatBytes(side.size || 0)];
        if (kind === 'chat' && typeof side.messageCount === 'number') {
            metaBits.push(`${side.messageCount.toLocaleString()} ${side.messageCount === 1 ? 'message' : 'messages'}`);
        }
        if (side.mtimeMs) {
            metaBits.push(new Date(side.mtimeMs).toLocaleString());
        }
        col.appendChild(el('div', 'sbsync-diff-meta', metaBits.join(' · ')));
        if (side.truncated) {
            col.appendChild(el('div', 'sbsync-diff-meta', 'Chat file too large for inline preview.'));
            return col;
        }
        if (kind === 'chat' && Array.isArray(side.tailMessages) && side.tailMessages.length > 0) {
            for (const msg of side.tailMessages) {
                const msgBox = el('div', 'sbsync-diff-msg');
                const who = el('div', 'sbsync-diff-meta', msg.sendDate ? `${msg.name} · ${msg.sendDate}` : msg.name);
                const text = el('div', '', msg.snippet || '(empty message)');
                msgBox.append(who, text);
                col.appendChild(msgBox);
            }
        } else if (kind === 'chat') {
            col.appendChild(el('div', 'sbsync-diff-meta', 'No messages found in file.'));
        }
        return col;
    }

    function renderConflicts(conflicts) {
        clearNode(conflictsList);
        if (!Array.isArray(conflicts) || conflicts.length === 0) {
            conflictsSection.classList.add('sbsync-hidden');
            return;
        }
        conflictsSection.classList.remove('sbsync-hidden');
        for (const item of conflicts.slice(-20).reverse()) {
            const box = el('div', 'sbsync-subbox');
            const itemKey = `${item.path}|${item.savedPath || ''}`;
            const isBusy = state.resolvingConflictKey === itemKey;
            const isPreviewOpen = state.openConflictPreviewKeys.has(itemKey);
            const isPreviewLoading = state.loadingConflictPreviewKeys.has(itemKey);
            box.appendChild(el('div', 'sbsync-peer-name sbsync-mono', item.path || '(unknown file)'));
            const saved = item.savedPath || item.remoteSavedPath || '';
            const detailLine = saved
                ? `Incoming copy: ${saved}`
                : 'Preserved on the other device.';
            box.appendChild(el('div', 'sbsync-muted', detailLine));

            const actions = el('div', 'sbsync-row');
            const resolve = async (resolution) => {
                state.resolvingConflictKey = itemKey;
                renderConflicts(state.status?.conflicts || []);
                try {
                    const res = await apiFetch('POST', '/conflicts/resolve', {
                        path: item.path,
                        savedPath: item.savedPath || null,
                        resolution,
                    });
                    state.conflictPreviews.delete(itemKey);
                    state.openConflictPreviewKeys.delete(itemKey);
                    const suffix = res?.keptCopyPath ? ` — saved copy as ${res.keptCopyPath}` : '';
                    appendLog(`Resolved conflict on ${item.path} (${resolution})${suffix}.`, 'success');
                    await refresh({ silent: true });
                } catch (err) {
                    appendLog(`Conflict resolve failed: ${err.message}`, 'error');
                } finally {
                    state.resolvingConflictKey = null;
                    if (!state.destroyed) {
                        renderConflicts(state.status?.conflicts || []);
                    }
                }
            };

            if (item.savedPath) {
                const compareBtn = el(
                    'button',
                    'sbsync-btn sbsync-btn-sm',
                    isPreviewLoading ? 'Loading...' : (isPreviewOpen ? 'Hide Diff' : 'Compare'),
                );
                compareBtn.type = 'button';
                compareBtn.disabled = isBusy || isPreviewLoading;
                compareBtn.addEventListener('click', async () => {
                    if (state.openConflictPreviewKeys.has(itemKey)) {
                        state.openConflictPreviewKeys.delete(itemKey);
                        renderConflicts(state.status?.conflicts || []);
                        return;
                    }
                    state.openConflictPreviewKeys.add(itemKey);
                    if (!state.conflictPreviews.has(itemKey)) {
                        state.loadingConflictPreviewKeys.add(itemKey);
                        renderConflicts(state.status?.conflicts || []);
                        try {
                            const preview = await apiFetch('POST', '/conflicts/preview', {
                                path: item.path,
                                savedPath: item.savedPath,
                            });
                            state.conflictPreviews.set(itemKey, preview);
                        } catch (err) {
                            state.openConflictPreviewKeys.delete(itemKey);
                            appendLog(`Could not load conflict preview: ${err.message}`, 'error');
                        } finally {
                            state.loadingConflictPreviewKeys.delete(itemKey);
                        }
                    }
                    if (!state.destroyed) {
                        renderConflicts(state.status?.conflicts || []);
                    }
                });
                actions.appendChild(compareBtn);
            }

            const keepLocalBtn = el('button', 'sbsync-btn sbsync-btn-sm', 'Keep Mine');
            keepLocalBtn.type = 'button';
            keepLocalBtn.disabled = isBusy;
            keepLocalBtn.addEventListener('click', () => resolve('keep-local'));

            actions.appendChild(keepLocalBtn);
            if (item.savedPath) {
                const keepRemoteBtn = el('button', 'sbsync-btn sbsync-btn-primary sbsync-btn-sm', 'Keep Theirs');
                keepRemoteBtn.type = 'button';
                keepRemoteBtn.disabled = isBusy;
                keepRemoteBtn.addEventListener('click', () => resolve('keep-remote'));
                actions.appendChild(keepRemoteBtn);

                if (typeof item.path === 'string' && item.path.includes('/')) {
                    const keepBothBtn = el('button', 'sbsync-btn sbsync-btn-sm', 'Keep Both');
                    keepBothBtn.type = 'button';
                    keepBothBtn.disabled = isBusy;
                    keepBothBtn.addEventListener('click', () => resolve('keep-both'));
                    actions.appendChild(keepBothBtn);
                }
            }

            box.appendChild(actions);

            if (isPreviewOpen && state.conflictPreviews.has(itemKey)) {
                const preview = state.conflictPreviews.get(itemKey);
                const previewWrap = el('div', 'sbsync-diff-preview');
                const grid = el('div', 'sbsync-diff-grid');
                grid.append(
                    renderDiffColumn('Mine (This device)', preview.local, preview.kind),
                    renderDiffColumn('Theirs (Incoming)', preview.remote, preview.kind),
                );
                previewWrap.appendChild(grid);
                box.appendChild(previewWrap);
            }

            conflictsList.appendChild(box);
        }
    }

    function renderBackups(backups) {
        clearNode(backupsList);
        const list = Array.isArray(backups) ? backups : [];
        backupsSummaryEl.textContent = list.length > 0
            ? `Backups & Undo Sync (${list.length} restore ${list.length === 1 ? 'point' : 'points'})`
            : 'Backups & Undo Sync';

        if (list.length === 0) {
            backupsList.appendChild(
                el('div', 'sbsync-muted', 'No restore points yet. One is created automatically whenever a sync overwrites or removes files, or tap Save Backup Now.'),
            );
            return;
        }

        for (const snap of list) {
            const row = el('div', 'sbsync-subbox');
            const top = el('div', 'sbsync-peer-top');
            const info = el('div', 'sbsync-nearby-text');

            const titleText = snap.strategy === 'manual'
                ? (snap.reason || 'Manual backup')
                : (snap.strategy === 'pre-restore'
                    ? (snap.reason || 'Before undo')
                    : (snap.peerName ? `Before sync with ${snap.peerName}` : (snap.reason || 'Before sync')));
            info.appendChild(el('div', 'sbsync-peer-name', titleText));

            const metaBits = [];
            if (snap.createdAt) {
                metaBits.push(formatRelativeTime(snap.createdAt));
            }
            const countParts = [];
            if (snap.overwrittenCount > 0) {
                countParts.push(`${snap.overwrittenCount} overwritten`);
            }
            if (snap.deletedCount > 0) {
                countParts.push(`${snap.deletedCount} deleted`);
            }
            if (snap.createdCount > 0) {
                countParts.push(`${snap.createdCount} added`);
            }
            metaBits.push(countParts.length > 0 ? countParts.join(', ') : `${snap.fileCount} files`);
            if (snap.totalBytes > 0) {
                metaBits.push(formatBytes(snap.totalBytes));
            }
            info.appendChild(el('div', 'sbsync-muted', metaBits.join(' · ')));

            const btnRow = el('div', 'sbsync-row');
            const restoreBtn = el('button', 'sbsync-btn sbsync-btn-sm', 'Restore');
            restoreBtn.type = 'button';
            restoreBtn.disabled = state.restoringBackup;
            restoreBtn.addEventListener('click', () => {
                state.pendingRestoreId = snap.id;
                renderBackups(state.status?.backups || []);
            });

            const deleteBtn = el('button', 'sbsync-btn sbsync-btn-sm', 'Delete');
            deleteBtn.type = 'button';
            deleteBtn.disabled = state.restoringBackup;
            deleteBtn.addEventListener('click', async () => {
                deleteBtn.disabled = true;
                try {
                    await apiFetch('DELETE', `/backups/${encodeURIComponent(snap.id)}`, {});
                    appendLog(`Deleted backup ${snap.id}.`, 'warn');
                    await refresh({ silent: true });
                } catch (err) {
                    appendLog(`Delete backup failed: ${err.message}`, 'error');
                    deleteBtn.disabled = false;
                }
            });
            btnRow.append(restoreBtn, deleteBtn);
            top.append(info, btnRow);
            row.appendChild(top);

            if (state.pendingRestoreId === snap.id) {
                const confirmBox = el('div', 'sbsync-confirm');
                confirmBox.appendChild(
                    el(
                        'span',
                        '',
                        'Undo to this restore point? Current files are backed up first, Auto-Sync will pause, and you should restart SillyBunny after.',
                    ),
                );
                const confirmBtn = el('button', 'sbsync-btn sbsync-btn-primary sbsync-btn-sm', 'Confirm Restore');
                confirmBtn.type = 'button';
                confirmBtn.disabled = state.restoringBackup;
                confirmBtn.addEventListener('click', async () => {
                    state.restoringBackup = true;
                    state.pendingRestoreId = null;
                    renderBackups(state.status?.backups || []);
                    try {
                        const res = await apiFetch('POST', '/backups/restore', { snapshotId: snap.id });
                        const totalTouched = (res.restoredFiles?.length || 0) + (res.removedCreatedFiles?.length || 0);
                        appendLog(
                            `Restored ${totalTouched} files from "${titleText}". Auto-Sync paused — please restart SillyBunny.`,
                            'success',
                        );
                        await refresh({ silent: true });
                    } catch (err) {
                        appendLog(`Restore failed: ${err.message}`, 'error');
                    } finally {
                        state.restoringBackup = false;
                        if (!state.destroyed) {
                            renderBackups(state.status?.backups || []);
                        }
                    }
                });
                const cancelBtn = el('button', 'sbsync-btn sbsync-btn-sm', 'Cancel');
                cancelBtn.type = 'button';
                cancelBtn.addEventListener('click', () => {
                    state.pendingRestoreId = null;
                    renderBackups(state.status?.backups || []);
                });
                confirmBox.append(confirmBtn, cancelBtn);
                row.appendChild(confirmBox);
            }

            backupsList.appendChild(row);
        }
    }

    function scheduleNextPoll(status) {
        if (state.destroyed) {
            return;
        }
        if (state.pollTimer !== null) {
            clearTimeout(state.pollTimer);
            state.pollTimer = null;
        }
        const jobs = Object.values(status?.syncJobs || {});
        const hasActiveJob = jobs.some((j) => j && j.status === 'running');
        const hasPendingPair = (status?.pendingPairRequests?.length || 0) > 0 ||
            (status?.outgoingPairRequests || []).some((r) => r && r.status === 'pending');
        const delay = (hasActiveJob || hasPendingPair) ? POLL_INTERVAL_ACTIVE_MS : POLL_INTERVAL_IDLE_MS;
        state.pollTimer = setTimeout(() => {
            state.pollTimer = null;
            if (!state.destroyed) {
                refresh({ silent: true });
            }
        }, delay);
    }

    function logFinishedJobs(status) {
        const jobs = status?.syncJobs || {};
        for (const [peerId, job] of Object.entries(jobs)) {
            if (!job || !job.jobId) {
                continue;
            }
            const prevStatus = state.lastJobSnapshots.get(job.jobId);
            if (prevStatus !== job.status) {
                state.lastJobSnapshots.set(job.jobId, job.status);
                if (prevStatus === 'running' && job.status === 'done' && job.summary) {
                    const peer = (status.peers || []).find((p) => p.deviceId === peerId);
                    const name = peer?.deviceName || peerId;
                    const s = job.summary;
                    appendLog(
                        `Synced with ${name}: pulled ${s.pulled || 0}, sent ${s.pushed || 0}, unchanged ${s.unchanged || 0}, errors ${s.errors || 0}.`,
                        (s.errors || 0) > 0 ? 'warn' : 'success',
                    );
                } else if (prevStatus === 'running' && job.status === 'error') {
                    appendLog(`Sync failed: ${job.error || 'Unknown error'}`, 'error');
                }
            }
        }
    }

    function renderStatus(status) {
        if (state.destroyed) {
            return;
        }
        state.status = status;
        unavailableCard.classList.add('sbsync-hidden');
        mainPanel.classList.remove('sbsync-hidden');
        shuffleNameBtn.classList.remove('sbsync-hidden');
        editNameBtn.classList.remove('sbsync-hidden');
        autoSyncPill.classList.remove('sbsync-hidden');
        if (bundleFallbackCard.parentNode !== bundleMainHost) {
            bundleMainHost.appendChild(bundleFallbackCard);
        }
        bundleFallbackCard.classList.remove('sbsync-hidden');

        clearNode(thisAvatar);
        thisAvatar.appendChild(createDeviceIconSvg(status.formFactor));
        deviceNameEl.textContent = status.deviceName || 'SillyBunny Device';

        const addrs = Array.isArray(status.lanAddresses) ? status.lanAddresses : [];
        const primaryAddr = addrs[0]?.address || '127.0.0.1';
        const metaParts = [];
        const deviceKind = [status.osLabel, status.formFactor ? (status.formFactor.charAt(0).toUpperCase() + status.formFactor.slice(1)) : '']
            .filter(Boolean)
            .join(' ');
        if (deviceKind) {
            metaParts.push(deviceKind);
        }
        metaParts.push(primaryAddr);
        const libTag = formatLibraryTag(status.librarySummary);
        if (libTag) {
            metaParts.push(libTag);
        }
        thisMetaEl.textContent = metaParts.join(' · ');

        const osHost = status.detectedHostName || '';
        if (osHost && osHost.toLowerCase() !== (status.deviceName || '').toLowerCase()) {
            useOsNameBtn.textContent = `Use real name (${osHost})`;
            useOsNameBtn.classList.remove('sbsync-hidden');
        } else {
            useOsNameBtn.classList.add('sbsync-hidden');
        }

        if (status.syncListening) {
            statusPill.dataset.state = 'online';
            statusShape.textContent = '\u25CF';
            statusText.textContent = 'Ready';
        } else {
            statusPill.dataset.state = 'offline';
            statusShape.textContent = '\u25C6';
            statusText.textContent = 'Stopped';
        }

        const autoBadge = getAutoSyncBadgeInfo(status);
        autoSyncPill.dataset.state = autoBadge.state;
        autoSyncShape.textContent = autoBadge.shape;
        autoSyncText.textContent = autoBadge.text;

        if (status.settings) {
            optAutoSync.input.checked = Boolean(status.settings.autoSync);
            optAutoBackup.input.checked = status.settings.autoBackup !== false;
            optFilterSettings.input.checked = status.settings.filterDeviceSettings !== false;
            optSkipVectors.input.checked = Boolean(status.settings.skipVectors);
            optSecrets.input.checked = Boolean(status.settings.includeSecrets);
            optDeletes.input.checked = Boolean(status.settings.propagateDeletes);

            const scopes = status.settings.backupScopes || { chats: true, settings: true, characters: true, media: false };
            const syncScopes = status.settings.syncScopes || { chats: true, settings: true, characters: true, media: true };
            const breakdown = status.backupBreakdown || null;
            let estBytes = 0;
            for (const sc of scopeControls) {
                sc.input.checked = Boolean(scopes[sc.key]);
                const info = breakdown?.[sc.key];
                if (info) {
                    sc.sizeSpan.textContent = info.bytes > 0 ? `(${formatBytes(info.bytes)})` : '(empty)';
                    if (sc.input.checked) {
                        estBytes += info.bytes;
                    }
                } else {
                    sc.sizeSpan.textContent = '';
                }
            }
            for (const sc of syncScopeControls) {
                sc.input.checked = syncScopes[sc.key] !== false;
                const info = breakdown?.[sc.key];
                if (info) {
                    sc.sizeSpan.textContent = info.bytes > 0 ? `(${formatBytes(info.bytes)})` : '(empty)';
                } else {
                    sc.sizeSpan.textContent = '';
                }
            }
            if (!state.creatingBackup) {
                createBackupBtn.textContent = breakdown && estBytes > 0
                    ? `Save Backup Now (~${formatBytes(estBytes)})`
                    : 'Save Backup Now';
            }
        }

        logFinishedJobs(status);
        renderIncomingPairRequests(status);
        renderOutgoingPairRequests(status);
        renderUpdateNotice(status);
        renderInvite();
        renderNearbyPeers(status);
        renderPeers(status);
        renderConflicts(status.conflicts || []);
        renderBackups(status.backups || []);
        scheduleNextPoll(status);
    }

    function showUnavailable(err) {
        if (state.destroyed) {
            return;
        }
        mainPanel.classList.add('sbsync-hidden');
        unavailableCard.classList.remove('sbsync-hidden');
        closeInlineRename();
        shuffleNameBtn.classList.add('sbsync-hidden');
        editNameBtn.classList.add('sbsync-hidden');
        autoSyncPill.classList.add('sbsync-hidden');
        autoSyncPill.dataset.state = 'off';
        autoSyncShape.textContent = '\u25CB';
        autoSyncText.textContent = 'Auto-Sync: Off';

        if (err?.status === 403) {
            thisMetaEl.textContent = 'Access restricted';
            statusPill.dataset.state = 'error';
            statusShape.textContent = '\u25B2';
            statusText.textContent = 'Restricted';
            unavailableTitle.textContent = 'Access Restricted';
            unavailableBody.textContent = err.message || 'This account does not have permission to use SillyBunny Sync.';
            restrictedNotice.classList.remove('sbsync-hidden');
            desktopPluginDetails.classList.add('sbsync-hidden');
            bundleFallbackCard.classList.add('sbsync-hidden');
            return;
        }

        thisMetaEl.textContent = 'Offline bundle mode · no server plugin';
        statusPill.dataset.state = 'bundle';
        statusShape.textContent = '\u25CF';
        statusText.textContent = 'Offline Bundle';
        restrictedNotice.classList.add('sbsync-hidden');
        desktopPluginDetails.classList.remove('sbsync-hidden');
        if (bundleFallbackCard.parentNode !== bundleFallbackHost) {
            bundleFallbackHost.appendChild(bundleFallbackCard);
        }
        bundleFallbackCard.classList.remove('sbsync-hidden');
    }

    async function refresh({ silent = false } = {}) {
        if (state.destroyed) {
            return null;
        }
        try {
            const status = await apiFetch('GET', '/status');
            if (state.destroyed) {
                return null;
            }
            renderStatus(status);
            if (typeof onPluginAvailable === 'function') {
                onPluginAvailable(true, status);
            }
            return status;
        } catch (err) {
            if (state.destroyed) {
                return null;
            }
            showUnavailable(err);
            if (typeof onPluginAvailable === 'function') {
                onPluginAvailable(false, null);
            }
            if (!silent) {
                appendLog(`Status error: ${err.message}`, 'error');
            }
            return null;
        }
    }

    async function runPreview(peer, strategy) {
        state.busyPeers.add(peer.deviceId);
        renderPeers(state.status);
        const label = peer.deviceName || peer.deviceId;
        try {
            const body = { peerId: peer.deviceId, dryRun: true };
            if (strategy) {
                body.strategy = strategy;
            }
            const res = await apiFetch('POST', '/sync', body);
            const p = res.plan || {};
            const sizeNote = p.totalBytes ? ` (${formatBytes(p.totalBytes)})` : '';
            appendLog(
                `Preview (${label}): send ${(p.push || []).length}, pull ${(p.pull || []).length}, unchanged ${p.unchanged || 0}, conflicts ${(p.conflicts || []).length}${sizeNote}.`,
            );
            logDetails.open = true;
        } catch (err) {
            appendLog(`Preview failed (${label}): ${err.message}`, 'error');
            logDetails.open = true;
        } finally {
            state.busyPeers.delete(peer.deviceId);
            if (!state.destroyed) {
                renderPeers(state.status);
            }
        }
    }

    async function runAsyncSync(peer, strategy, enableAutoSync) {
        state.busyPeers.add(peer.deviceId);
        renderPeers(state.status);
        const label = peer.deviceName || peer.deviceId;
        try {
            const body = { peerId: peer.deviceId, async: true };
            if (strategy) {
                body.strategy = strategy;
            }
            if (enableAutoSync) {
                body.enableAutoSync = true;
            }
            await apiFetch('POST', '/sync', body);
            appendLog(`Started sync with ${label}...`);
            await refresh({ silent: true });
        } catch (err) {
            appendLog(`Sync failed (${label}): ${err.message}`, 'error');
            logDetails.open = true;
        } finally {
            state.busyPeers.delete(peer.deviceId);
            if (!state.destroyed) {
                renderPeers(state.status);
            }
        }
    }

    async function runRemovePeer(peer) {
        state.busyPeers.add(peer.deviceId);
        state.pendingRemoveId = null;
        state.openMorePeers.delete(peer.deviceId);
        renderPeers(state.status);
        try {
            await apiFetch('DELETE', `/peers/${encodeURIComponent(peer.deviceId)}`, {});
            appendLog(`Unpaired ${peer.deviceName || peer.deviceId}.`, 'warn');
            await refresh({ silent: true });
        } catch (err) {
            appendLog(`Unpair failed: ${err.message}`, 'error');
        } finally {
            state.busyPeers.delete(peer.deviceId);
            if (!state.destroyed) {
                renderPeers(state.status);
            }
        }
    }

    async function updateSetting(patch, label) {
        try {
            await apiFetch('POST', '/settings', patch);
            appendLog(`Saved ${label}.`, 'success');
            await refresh({ silent: true });
        } catch (err) {
            appendLog(`Settings error: ${err.message}`, 'error');
            await refresh({ silent: true });
        }
    }

    function openInlineRename() {
        state.renaming = true;
        renameInput.value = state.status?.deviceName || deviceNameEl.textContent || '';
        nameRow.classList.add('sbsync-hidden');
        renameRow.classList.remove('sbsync-hidden');
        setTimeout(() => {
            if (!state.destroyed) {
                renameInput.focus();
                renameInput.select();
            }
        }, 0);
    }

    function closeInlineRename() {
        state.renaming = false;
        renameRow.classList.add('sbsync-hidden');
        nameRow.classList.remove('sbsync-hidden');
    }

    async function saveInlineRename() {
        const nextName = renameInput.value.trim();
        if (!nextName) {
            appendLog('Device name cannot be empty.', 'warn');
            return;
        }
        renameSaveBtn.disabled = true;
        try {
            await updateSetting({ deviceName: nextName }, `name "${nextName}"`);
            closeInlineRename();
        } finally {
            renameSaveBtn.disabled = false;
        }
    }

    async function handleSmartConnect() {
        const raw = smartConnectInput.value.trim();
        if (!raw) {
            appendLog('Enter a Tailscale/LAN IP or paste an sbsync:// link.', 'warn');
            smartConnectInput.focus();
            return;
        }
        smartConnectBtn.disabled = true;
        try {
            if (/^sbsync:\/\//i.test(raw)) {
                const res = await apiFetch('POST', '/pair', { inviteUri: raw });
                smartConnectInput.value = '';
                appendLog(`Paired with ${res.peer?.deviceName || res.peer?.deviceId}.`, 'success');
            } else {
                const res = await apiFetch('POST', '/pair-request', { target: raw });
                smartConnectInput.value = '';
                appendLog(
                    `Sent pair request to ${res.request?.serverDeviceName || raw} (code ${res.request?.sasFormatted || ''}).`,
                    'success',
                );
            }
            await refresh({ silent: true });
        } catch (err) {
            appendLog(`Connect failed: ${err.message}`, 'error');
            logDetails.open = true;
        } finally {
            if (!state.destroyed) {
                smartConnectBtn.disabled = false;
            }
        }
    }

    // Wire events
    shuffleNameBtn.addEventListener('click', async () => {
        shuffleNameBtn.disabled = true;
        try {
            const res = await apiFetch('POST', '/settings', { randomizeName: true });
            appendLog(`New masked name: "${res.settings?.deviceName || ''}".`, 'success');
            await refresh({ silent: true });
        } catch (err) {
            appendLog(`Rename failed: ${err.message}`, 'error');
        } finally {
            if (!state.destroyed) {
                shuffleNameBtn.disabled = false;
            }
        }
    });

    useOsNameBtn.addEventListener('click', async () => {
        const osHost = state.status?.detectedHostName || '';
        if (!osHost) {
            return;
        }
        renameInput.value = osHost;
        await saveInlineRename();
    });

    editNameBtn.addEventListener('click', openInlineRename);
    renameCancelBtn.addEventListener('click', closeInlineRename);
    renameSaveBtn.addEventListener('click', saveInlineRename);
    renameInput.addEventListener('keydown', (evt) => {
        if (evt.key === 'Enter') {
            evt.preventDefault();
            saveInlineRename();
        } else if (evt.key === 'Escape') {
            evt.preventDefault();
            closeInlineRename();
        }
    });

    retryBtn.addEventListener('click', () => refresh());
    createBackupBtn.addEventListener('click', async () => {
        if (state.creatingBackup) {
            return;
        }
        state.creatingBackup = true;
        createBackupBtn.disabled = true;
        createBackupBtn.textContent = 'Saving...';
        try {
            const res = await apiFetch('POST', '/backups/create', { label: 'Manual backup' });
            const count = res.backup?.fileCount || 0;
            appendLog(`Saved manual backup (${count.toLocaleString()} files).`, 'success');
            await refresh({ silent: true });
        } catch (err) {
            appendLog(`Backup failed: ${err.message}`, 'error');
        } finally {
            state.creatingBackup = false;
            if (!state.destroyed) {
                createBackupBtn.disabled = false;
                createBackupBtn.textContent = 'Save Backup Now';
            }
        }
    });
    reloadPageBtn.addEventListener('click', () => globalThis.location?.reload());
    dismissNoticeBtn.addEventListener('click', () => {
        if (state.latestPullKey) {
            state.acknowledgedPullKey = state.latestPullKey;
            writeAckPullKey(state.latestPullKey);
        }
        updateNotice.classList.add('sbsync-hidden');
    });

    scanWifiBtn.addEventListener('click', async () => {
        if (state.scanningWifi) {
            return;
        }
        state.scanningWifi = true;
        scanWifiBtn.disabled = true;
        scanWifiBtn.textContent = 'Scanning...';
        try {
            const res = await apiFetch('POST', '/discover', {});
            appendLog(`Wi-Fi scan complete (${(res.discoveredPeers || []).length} seen).`);
            await refresh({ silent: true });
        } catch (err) {
            appendLog(`Wi-Fi scan failed: ${err.message}`, 'error');
        } finally {
            state.scanningWifi = false;
            if (!state.destroyed) {
                scanWifiBtn.disabled = false;
                scanWifiBtn.textContent = 'Scan';
            }
        }
    });

    smartConnectBtn.addEventListener('click', handleSmartConnect);
    smartConnectInput.addEventListener('keydown', (evt) => {
        if (evt.key === 'Enter') {
            evt.preventDefault();
            handleSmartConnect();
        }
    });

    if (canScanQr) {
        scanQrBtn.addEventListener('click', startQrScanner);
    }
    stopScanBtn.addEventListener('click', stopQrScanner);

    shortCodeToggle.addEventListener('click', () => {
        shortCodeWrap.classList.toggle('sbsync-hidden');
    });

    manualPairBtn.addEventListener('click', async () => {
        const host = manualHostInput.value.trim();
        const codeVal = manualCodeInput.value.trim();
        if (!host || !codeVal) {
            appendLog('Enter both host/IP and short code.', 'warn');
            return;
        }
        manualPairBtn.disabled = true;
        try {
            const res = await apiFetch('POST', '/pair', { host, secret: codeVal });
            manualCodeInput.value = '';
            shortCodeWrap.classList.add('sbsync-hidden');
            appendLog(`Paired with ${res.peer?.deviceName || res.peer?.deviceId}.`, 'success');
            await refresh({ silent: true });
        } catch (err) {
            appendLog(`Pair failed: ${err.message}`, 'error');
            logDetails.open = true;
        } finally {
            if (!state.destroyed) {
                manualPairBtn.disabled = false;
            }
        }
    });

    showQrBtn.addEventListener('click', async () => {
        showQrBtn.disabled = true;
        try {
            const invite = await apiFetch('POST', '/invite', {});
            state.createdInvite = invite;
            renderInvite();
            appendLog(`Pairing code ready (${invite.shortCode}).`, 'success');
            await refresh({ silent: true });
        } catch (err) {
            appendLog(`Could not create pairing code: ${err.message}`, 'error');
        } finally {
            if (!state.destroyed) {
                showQrBtn.disabled = false;
            }
        }
    });

    revokeInviteBtn.addEventListener('click', async () => {
        revokeInviteBtn.disabled = true;
        try {
            await apiFetch('DELETE', '/invite', {});
            state.createdInvite = null;
            renderInvite();
            appendLog('Pairing code closed.', 'warn');
        } catch (err) {
            appendLog(`Failed to close pairing code: ${err.message}`, 'error');
        } finally {
            if (!state.destroyed) {
                revokeInviteBtn.disabled = false;
            }
        }
    });

    copyLinkBtn.addEventListener('click', () => {
        if (state.createdInvite?.inviteUri) {
            copyText(state.createdInvite.inviteUri, 'pairing link');
        }
    });

    function getOrCreateLocalBundleDeviceId() {
        try {
            const existing = globalThis.localStorage?.getItem(BUNDLE_DEVICE_ID_KEY);
            if (existing && /^[0-9a-zA-Z_-]{8,64}$/.test(existing)) {
                return existing;
            }
            const generated = `sb-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
            globalThis.localStorage?.setItem(BUNDLE_DEVICE_ID_KEY, generated);
            return generated;
        } catch {
            return `sb-${Date.now().toString(36)}`;
        }
    }

    function createLocalBundleBaseStore() {
        return {
            get(peerId) {
                const ctx = resolveContext();
                const extStore = ctx?.extensionSettings?.[BUNDLE_SETTINGS_NS];
                if (extStore && typeof extStore === 'object' && extStore[peerId]) {
                    return extStore[peerId];
                }
                try {
                    const raw = globalThis.localStorage?.getItem(BUNDLE_BASES_KEY);
                    if (raw) {
                        const parsed = JSON.parse(raw);
                        if (parsed && typeof parsed === 'object' && parsed[peerId]) {
                            return parsed[peerId];
                        }
                    }
                } catch {
                    // Ignore storage read errors
                }
                return null;
            },
            set(peerId, manifestObj) {
                const ctx = resolveContext();
                if (ctx && ctx.extensionSettings && typeof ctx.extensionSettings === 'object') {
                    if (!ctx.extensionSettings[BUNDLE_SETTINGS_NS] || typeof ctx.extensionSettings[BUNDLE_SETTINGS_NS] !== 'object') {
                        ctx.extensionSettings[BUNDLE_SETTINGS_NS] = {};
                    }
                    ctx.extensionSettings[BUNDLE_SETTINGS_NS][peerId] = manifestObj;
                    ctx.saveSettingsDebounced?.();
                }
                try {
                    const raw = globalThis.localStorage?.getItem(BUNDLE_BASES_KEY);
                    const parsed = raw ? JSON.parse(raw) : {};
                    const next = (parsed && typeof parsed === 'object') ? parsed : {};
                    next[peerId] = manifestObj;
                    globalThis.localStorage?.setItem(BUNDLE_BASES_KEY, JSON.stringify(next));
                } catch {
                    // Ignore storage write errors
                }
            },
        };
    }

    function setBundleStatus(message, showReload = false) {
        bundleStatusEl.textContent = message;
        bundleStatusEl.classList.remove('sbsync-hidden');
        if (showReload) {
            bundleReloadBtn.classList.remove('sbsync-hidden');
        } else {
            bundleReloadBtn.classList.add('sbsync-hidden');
        }
    }

    bundleExportBtn.addEventListener('click', async () => {
        if (state.bundleBusy) {
            return;
        }
        state.bundleBusy = true;
        bundleExportBtn.disabled = true;
        bundleImportBtn.disabled = true;
        setBundleStatus('Exporting characters and chats...');
        try {
            const res = await exportLibraryBundle({
                getHeaders: getAuthHeaders,
                zipLib: globalThis.JSZip || null,
                sourceDeviceId: getOrCreateLocalBundleDeviceId(),
                sourceDeviceName: 'SillyBunny Device',
                onProgress: (evt) => {
                    if (evt?.phase === 'exporting-card' && evt.avatar) {
                        setBundleStatus(`Exporting ${evt.avatar} (${(evt.index || 0) + 1}/${evt.total || 1})...`);
                    }
                },
            });
            const blob = new Blob([res.bytes], { type: 'application/zip' });
            const url = URL.createObjectURL(blob);
            const anchor = document.createElement('a');
            const stamp = new Date().toISOString().slice(0, 10);
            anchor.href = url;
            anchor.download = `sillybunny-sync-${stamp}.zip`;
            document.body.appendChild(anchor);
            anchor.click();
            anchor.remove();
            setTimeout(() => URL.revokeObjectURL(url), 5_000);
            setBundleStatus(
                `Exported ${res.summary.cardsCount} ${res.summary.cardsCount === 1 ? 'character' : 'characters'} and ${res.summary.chatsCount} ${res.summary.chatsCount === 1 ? 'chat' : 'chats'} (${formatBytes(res.summary.totalBytes)}).`,
            );
        } catch (err) {
            setBundleStatus(`Export failed: ${err?.message || 'Unknown error'}`);
        } finally {
            state.bundleBusy = false;
            if (!state.destroyed) {
                bundleExportBtn.disabled = false;
                bundleImportBtn.disabled = false;
            }
        }
    });

    bundleImportBtn.addEventListener('click', () => {
        if (state.bundleBusy) {
            return;
        }
        bundleFileInput.value = '';
        bundleFileInput.click();
    });

    bundleFileInput.addEventListener('change', async () => {
        const file = bundleFileInput.files?.[0];
        if (!file || state.bundleBusy) {
            return;
        }
        state.bundleBusy = true;
        bundleExportBtn.disabled = true;
        bundleImportBtn.disabled = true;
        setBundleStatus(`Validating ${file.name}...`);
        try {
            const buf = new Uint8Array(await file.arrayBuffer());
            const summary = await importLibraryBundle(buf, {
                getHeaders: getAuthHeaders,
                zipLib: globalThis.JSZip || null,
                peerBaseStore: createLocalBundleBaseStore(),
                onProgress: (evt) => {
                    if (evt?.phase === 'validating-bundle') {
                        setBundleStatus(`Checking bundle integrity (${file.name})...`);
                    } else if (evt?.phase === 'importing-card' || evt?.phase === 'importing-cards') {
                        setBundleStatus('Importing new character cards...');
                    } else if (evt?.phase === 'importing-chat' || evt?.phase === 'importing-chats') {
                        setBundleStatus('Merging chats...');
                    }
                },
            });
            const bits = [];
            if (summary.cardsAdded > 0) bits.push(`${summary.cardsAdded} new character${summary.cardsAdded === 1 ? '' : 's'}`);
            if (summary.chatsImported > 0) bits.push(`${summary.chatsImported} new chat${summary.chatsImported === 1 ? '' : 's'}`);
            if (summary.chatsFastForwarded > 0) bits.push(`${summary.chatsFastForwarded} updated`);
            if (summary.chatsIdentical > 0) bits.push(`${summary.chatsIdentical} identical`);
            if (summary.chatsKeptBoth > 0) bits.push(`${summary.chatsKeptBoth} kept both`);
            if (summary.cardsConflicted?.length > 0) bits.push(`${summary.cardsConflicted.length} card conflict${summary.cardsConflicted.length === 1 ? '' : 's'} skipped`);
            if (summary.errors?.length > 0) bits.push(`${summary.errors.length} error${summary.errors.length === 1 ? '' : 's'}`);
            const changed = (summary.cardsAdded || 0) + (summary.chatsImported || 0) + (summary.chatsFastForwarded || 0) + (summary.chatsKeptBoth || 0);
            setBundleStatus(
                bits.length > 0 ? `Bundle imported: ${bits.join(', ')}.` : 'Bundle imported: already up to date.',
                changed > 0,
            );
        } catch (err) {
            setBundleStatus(`Import failed: ${err?.message || 'Corrupt or invalid bundle'}`);
        } finally {
            state.bundleBusy = false;
            bundleFileInput.value = '';
            if (!state.destroyed) {
                bundleExportBtn.disabled = false;
                bundleImportBtn.disabled = false;
            }
        }
    });

    for (const sc of syncScopeControls) {
        sc.input.addEventListener('change', () => {
            updateSetting(
                { syncScopes: { [sc.key]: sc.input.checked } },
                `syncScopes.${sc.key}=${sc.input.checked}`,
            );
        });
    }

    optAutoSync.input.addEventListener('change', () => {
        updateSetting({ autoSync: optAutoSync.input.checked }, `autoSync=${optAutoSync.input.checked}`);
    });
    optAutoBackup.input.addEventListener('change', () => {
        updateSetting({ autoBackup: optAutoBackup.input.checked }, `autoBackup=${optAutoBackup.input.checked}`);
    });
    for (const sc of scopeControls) {
        sc.input.addEventListener('change', () => {
            updateSetting(
                { backupScopes: { [sc.key]: sc.input.checked } },
                `backupScopes.${sc.key}=${sc.input.checked}`,
            );
        });
    }
    optFilterSettings.input.addEventListener('change', () => {
        updateSetting(
            { filterDeviceSettings: optFilterSettings.input.checked },
            `filterDeviceSettings=${optFilterSettings.input.checked}`,
        );
    });
    optSkipVectors.input.addEventListener('change', () => {
        updateSetting({ skipVectors: optSkipVectors.input.checked }, `skipVectors=${optSkipVectors.input.checked}`);
    });
    optSecrets.input.addEventListener('change', () => {
        updateSetting({ includeSecrets: optSecrets.input.checked }, `includeSecrets=${optSecrets.input.checked}`);
    });
    optDeletes.input.addEventListener('change', () => {
        updateSetting({ propagateDeletes: optDeletes.input.checked }, `propagateDeletes=${optDeletes.input.checked}`);
    });

    state.countdownTimer = setInterval(updateInviteCountdown, 1_000);

    function destroy() {
        state.destroyed = true;
        stopQrScanner();
        if (state.pollTimer !== null) {
            clearTimeout(state.pollTimer);
            state.pollTimer = null;
        }
        if (state.countdownTimer !== null) {
            clearInterval(state.countdownTimer);
            state.countdownTimer = null;
        }
        clearNode(container);
    }

    return {
        refresh,
        showOfflineFallback: () => showUnavailable({ status: 404 }),
        destroy,
    };
}
