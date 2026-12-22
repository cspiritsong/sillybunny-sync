import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
    isDeviceLocalPowerUserKey,
    projectSettingsForSync,
    mergeIncomingSettings,
} from '../src/settings-filter.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const ANDROID_STREAMING_KEYS = [
    'android_conservative_streaming',
    'android_reduce_streaming_work',
    'android_disable_smooth_streaming',
    'android_disable_stream_fade_in',
    'android_streaming_basic_markdown',
    'android_streaming_settings_initialized',
];

const IOS_WEBKIT_STREAMING_KEYS = [
    'ios_webkit_conservative_streaming',
    'ios_webkit_reduce_streaming_work',
    'ios_webkit_disable_smooth_streaming',
    'ios_webkit_disable_stream_fade_in',
];

const SHARED_POWER_USER_KEYS = [
    'auto_swipe',
    'streaming_fps',
    'smooth_streaming',
    'stream_fade_in',
    'markdown_engine',
    'sort_field',
];

function createMemoryStorage(initial = {}) {
    const map = new Map(Object.entries(initial));
    return {
        getItem(key) {
            return map.has(key) ? map.get(key) : null;
        },
        setItem(key, value) {
            map.set(String(key), String(value));
        },
        removeItem(key) {
            map.delete(String(key));
        },
        has(key) {
            return map.has(String(key));
        },
        snapshot() {
            return Object.fromEntries(map.entries());
        },
    };
}

function createFakeDom() {
    const byId = new Map();

    function makeNode(tagName) {
        const classSet = new Set();
        const syncClassName = () => {
            node._className = [...classSet].join(' ');
        };
        const node = {
            tagName: String(tagName).toUpperCase(),
            id: '',
            _className: '',
            get className() {
                return node._className;
            },
            set className(val) {
                classSet.clear();
                for (const tok of String(val || '').split(/\s+/).filter(Boolean)) {
                    classSet.add(tok);
                }
                syncClassName();
            },
            classList: {
                add(...tokens) {
                    for (const t of tokens) {
                        if (t) {
                            classSet.add(t);
                        }
                    }
                    syncClassName();
                },
                remove(...tokens) {
                    for (const t of tokens) {
                        classSet.delete(t);
                    }
                    syncClassName();
                },
                contains(token) {
                    return classSet.has(token);
                },
            },
            dataset: {},
            style: {},
            textContent: '',
            parentNode: null,
            children: [],
            attributes: new Map(),
            listeners: new Map(),
            get firstChild() {
                return node.children[0] || null;
            },
            setAttribute(name, value) {
                node.attributes.set(name, String(value));
            },
            addEventListener(type, fn) {
                if (!node.listeners.has(type)) {
                    node.listeners.set(type, new Set());
                }
                node.listeners.get(type).add(fn);
            },
            appendChild(child) {
                if (!child) {
                    return child;
                }
                if (child.parentNode && child.parentNode !== node) {
                    child.remove();
                }
                child.parentNode = node;
                node.children.push(child);
                if (child.id) {
                    byId.set(child.id, child);
                }
                return child;
            },
            removeChild(child) {
                const idx = node.children.indexOf(child);
                if (idx !== -1) {
                    node.children.splice(idx, 1);
                    child.parentNode = null;
                }
                return child;
            },
            append(...items) {
                for (const item of items) {
                    node.appendChild(item);
                }
            },
            insertBefore(child, refChild) {
                if (!child) {
                    return child;
                }
                if (child.parentNode && child.parentNode !== node) {
                    child.remove();
                }
                child.parentNode = node;
                const idx = refChild ? node.children.indexOf(refChild) : -1;
                if (idx === -1) {
                    node.children.push(child);
                } else {
                    node.children.splice(idx, 0, child);
                }
                if (child.id) {
                    byId.set(child.id, child);
                }
                return child;
            },
            remove() {
                if (node.parentNode) {
                    const idx = node.parentNode.children.indexOf(node);
                    if (idx !== -1) {
                        node.parentNode.children.splice(idx, 1);
                    }
                    node.parentNode = null;
                }
                if (node.id && byId.get(node.id) === node) {
                    byId.delete(node.id);
                }
            },
            closest() {
                return null;
            },
        };
        return node;
    }

    const host = makeNode('div');
    host.id = 'extensions_settings2';
    byId.set(host.id, host);

    const body = makeNode('body');
    body.appendChild(host);

    const document = {
        readyState: 'complete',
        body,
        documentElement: body,
        createElement(tag) {
            return makeNode(tag);
        },
        createElementNS(_ns, tag) {
            return makeNode(tag);
        },
        getElementById(id) {
            return byId.get(id) || null;
        },
    };

    return { document, host };
}

describe('Suite 9: v0.6.1 SillyBunny v2.0 RC2 compatibility', () => {
    it('1. keeps android_* and ios_webkit_* streaming perf keys device-local without affecting shared power_user settings', () => {
        for (const key of [...ANDROID_STREAMING_KEYS, ...IOS_WEBKIT_STREAMING_KEYS]) {
            assert.equal(isDeviceLocalPowerUserKey(key), true, `Expected ${key} to be treated as device-local`);
        }
        for (const key of SHARED_POWER_USER_KEYS) {
            assert.equal(isDeviceLocalPowerUserKey(key), false, `Expected shared key ${key} not to be treated as device-local`);
        }

        const desktopSettings = {
            preset_settings: 'Default',
            power_user: {
                auto_swipe: false,
                streaming_fps: 60,
                smooth_streaming: true,
                stream_fade_in: true,
                markdown_engine: 'markdown-it',
                android_conservative_streaming: false,
                android_reduce_streaming_work: false,
                android_disable_smooth_streaming: false,
                android_disable_stream_fade_in: false,
                android_streaming_basic_markdown: false,
                android_streaming_settings_initialized: false,
                ios_webkit_conservative_streaming: false,
                ios_webkit_reduce_streaming_work: false,
                ios_webkit_disable_smooth_streaming: false,
                ios_webkit_disable_stream_fade_in: false,
            },
        };

        const androidPhoneSettings = {
            preset_settings: 'Default',
            power_user: {
                auto_swipe: false,
                streaming_fps: 60,
                smooth_streaming: true,
                stream_fade_in: true,
                markdown_engine: 'markdown-it',
                android_conservative_streaming: true,
                android_reduce_streaming_work: true,
                android_disable_smooth_streaming: true,
                android_disable_stream_fade_in: true,
                android_streaming_basic_markdown: true,
                android_streaming_settings_initialized: true,
            },
        };

        const iosPhoneSettings = {
            preset_settings: 'Default',
            power_user: {
                auto_swipe: false,
                streaming_fps: 60,
                smooth_streaming: true,
                stream_fade_in: true,
                markdown_engine: 'markdown-it',
                ios_webkit_conservative_streaming: true,
                ios_webkit_reduce_streaming_work: true,
                ios_webkit_disable_smooth_streaming: true,
                ios_webkit_disable_stream_fade_in: true,
            },
        };

        const projDesktop = projectSettingsForSync(Buffer.from(JSON.stringify(desktopSettings), 'utf8'));
        const projAndroid = projectSettingsForSync(Buffer.from(JSON.stringify(androidPhoneSettings), 'utf8'));
        const projIos = projectSettingsForSync(Buffer.from(JSON.stringify(iosPhoneSettings), 'utf8'));

        assert.equal(projDesktop.ok, true);
        assert.equal(projAndroid.ok, true);
        assert.equal(projIos.ok, true);
        assert.equal(projDesktop.buffer.toString('utf8'), projAndroid.buffer.toString('utf8'));
        assert.equal(projDesktop.buffer.toString('utf8'), projIos.buffer.toString('utf8'));

        const projectedParsed = JSON.parse(projDesktop.buffer.toString('utf8'));
        assert.deepEqual(projectedParsed.power_user, {
            auto_swipe: false,
            markdown_engine: 'markdown-it',
            smooth_streaming: true,
            stream_fade_in: true,
            streaming_fps: 60,
        });

        // Desktop pushes updated shared streaming_fps=30 -> Android & iOS keep local perf flags
        const incomingFromDesktop = Buffer.from(JSON.stringify({
            preset_settings: 'Balanced',
            power_user: {
                ...desktopSettings.power_user,
                streaming_fps: 30,
                auto_swipe: true,
            },
        }), 'utf8');

        const mergedAndroid = JSON.parse(
            mergeIncomingSettings(incomingFromDesktop, Buffer.from(JSON.stringify(androidPhoneSettings), 'utf8')).toString('utf8'),
        );
        assert.equal(mergedAndroid.preset_settings, 'Balanced');
        assert.equal(mergedAndroid.power_user.streaming_fps, 30);
        assert.equal(mergedAndroid.power_user.auto_swipe, true);
        for (const key of ANDROID_STREAMING_KEYS) {
            assert.equal(mergedAndroid.power_user[key], true, `Android local ${key} must be preserved`);
        }

        const mergedIos = JSON.parse(
            mergeIncomingSettings(incomingFromDesktop, Buffer.from(JSON.stringify(iosPhoneSettings), 'utf8')).toString('utf8'),
        );
        assert.equal(mergedIos.power_user.streaming_fps, 30);
        for (const key of IOS_WEBKIT_STREAMING_KEYS) {
            assert.equal(mergedIos.power_user[key], true, `iOS local ${key} must be preserved`);
        }

        // Phone pushes back -> Desktop keeps its false values and does not absorb phone-only keys
        const incomingFromPhone = Buffer.from(JSON.stringify(androidPhoneSettings), 'utf8');
        const mergedDesktop = JSON.parse(
            mergeIncomingSettings(incomingFromPhone, Buffer.from(JSON.stringify(desktopSettings), 'utf8')).toString('utf8'),
        );
        for (const key of ANDROID_STREAMING_KEYS) {
            assert.equal(mergedDesktop.power_user[key], false, `Desktop local ${key} must stay false`);
        }
    });

    it('2. wires clean() in both manifests (v0.6.1) and clears only SillyBunny Sync browser state while calling disable()', async (t) => {
        const rootManifest = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'manifest.json'), 'utf8'));
        const extManifest = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'extension', 'manifest.json'), 'utf8'));
        assert.equal(rootManifest.version, '0.6.1');
        assert.equal(extManifest.version, '0.6.1');
        assert.equal(rootManifest.hooks.clean, 'clean');
        assert.equal(extManifest.hooks.clean, 'clean');

        const extMod = await import(pathToFileURL(path.join(REPO_ROOT, 'extension', 'index.js')).href);
        assert.equal(typeof extMod.clean, 'function');

        const savedGlobals = {
            sessionStorage: Object.getOwnPropertyDescriptor(globalThis, 'sessionStorage'),
            localStorage: Object.getOwnPropertyDescriptor(globalThis, 'localStorage'),
            SillyTavern: Object.getOwnPropertyDescriptor(globalThis, 'SillyTavern'),
            document: Object.getOwnPropertyDescriptor(globalThis, 'document'),
        };

        t.after(() => {
            extMod.disable();
            for (const [key, desc] of Object.entries(savedGlobals)) {
                if (desc) {
                    Object.defineProperty(globalThis, key, desc);
                } else {
                    delete globalThis[key];
                }
            }
        });

        const sessionStore = createMemoryStorage({
            'sbsync_ack_pull_key_v1': '2026-12-22|peerA|3',
            'sbsync:lastPulledAck': '2026-12-22|peerA|3',
            'unrelated_session_key': 'keep-me',
        });
        const localStore = createMemoryStorage({
            'sbsync:bundleDeviceId': 'sb-test-device-1',
            'sbsync:bundlePeerBases': JSON.stringify({ peer1: { format: 'sbsync-bundle/1' } }),
            'unrelated_local_key': 'keep-me-too',
        });

        const registeredListeners = new Map();
        const eventSource = {
            on(evt, fn) {
                if (!registeredListeners.has(evt)) {
                    registeredListeners.set(evt, new Set());
                }
                registeredListeners.get(evt).add(fn);
            },
            off(evt, fn) {
                registeredListeners.get(evt)?.delete(fn);
            },
        };

        let saveSettingsCalls = 0;
        const mockContext = {
            eventSource,
            event_types: {
                GENERATION_STARTED: 'generation_started',
                GENERATION_ENDED: 'generation_ended',
                GENERATION_STOPPED: 'generation_stopped',
            },
            extensionSettings: {
                sillybunny_sync_bundles: { peer1: { format: 'sbsync-bundle/1' } },
                other_extension: { enabled: true },
            },
            saveSettingsDebounced() {
                saveSettingsCalls += 1;
            },
        };

        const { document, host } = createFakeDom();
        globalThis.sessionStorage = sessionStore;
        globalThis.localStorage = localStore;
        globalThis.SillyTavern = { getContext: () => mockContext };
        globalThis.document = document;

        extMod.activate();
        assert.notEqual(document.getElementById('sbsync_extension_root'), null);
        assert.equal(host.children.length, 1);
        assert.equal(registeredListeners.get('generation_started')?.size, 1);
        assert.equal(registeredListeners.get('generation_ended')?.size, 1);
        assert.equal(registeredListeners.get('generation_stopped')?.size, 1);

        extMod.clean();

        // disable() effects: DOM removed, event listeners unregistered
        assert.equal(document.getElementById('sbsync_extension_root'), null);
        assert.equal(host.children.length, 0);
        assert.equal(registeredListeners.get('generation_started')?.size, 0);
        assert.equal(registeredListeners.get('generation_ended')?.size, 0);
        assert.equal(registeredListeners.get('generation_stopped')?.size, 0);

        // Browser storage and extensionSettings cleaned selectively
        assert.equal(sessionStore.has('sbsync_ack_pull_key_v1'), false);
        assert.equal(sessionStore.has('sbsync:lastPulledAck'), false);
        assert.equal(sessionStore.getItem('unrelated_session_key'), 'keep-me');

        assert.equal(localStore.has('sbsync:bundleDeviceId'), false);
        assert.equal(localStore.has('sbsync:bundlePeerBases'), false);
        assert.equal(localStore.getItem('unrelated_local_key'), 'keep-me-too');

        assert.equal(Object.prototype.hasOwnProperty.call(mockContext.extensionSettings, 'sillybunny_sync_bundles'), false);
        assert.deepEqual(mockContext.extensionSettings.other_extension, { enabled: true });
        assert.equal(saveSettingsCalls, 1);

        // Idempotent when called again and safe when storage/context are absent
        extMod.clean();
        assert.equal(saveSettingsCalls, 1);

        delete globalThis.sessionStorage;
        delete globalThis.localStorage;
        delete globalThis.SillyTavern;
        delete globalThis.document;
        assert.doesNotThrow(() => extMod.clean());
    });

    it('3. renders clean Offline Bundle fallback state without Starting... or redundant status checks', async (t) => {
        const savedGlobals = {
            document: Object.getOwnPropertyDescriptor(globalThis, 'document'),
            fetch: Object.getOwnPropertyDescriptor(globalThis, 'fetch'),
            SillyTavern: Object.getOwnPropertyDescriptor(globalThis, 'SillyTavern'),
        };

        const { document } = createFakeDom();
        let fetchCalls = 0;
        globalThis.document = document;
        globalThis.SillyTavern = { getContext: () => ({ getRequestHeaders: () => ({}) }) };
        globalThis.fetch = async () => {
            fetchCalls += 1;
            return {
                ok: false,
                status: 403,
                async json() {
                    return { error: 'Admin only' };
                },
            };
        };

        const container = document.createElement('div');
        const uiMod = await import(pathToFileURL(path.join(REPO_ROOT, 'extension', 'src', 'ui.js')).href);
        const panel = uiMod.mountSyncPanel({
            container,
            getContext: () => ({ getRequestHeaders: () => ({}) }),
        });

        t.after(() => {
            panel.destroy();
            for (const [key, desc] of Object.entries(savedGlobals)) {
                if (desc) {
                    Object.defineProperty(globalThis, key, desc);
                } else {
                    delete globalThis[key];
                }
            }
        });

        function collectText(node, out = []) {
            if (!node || node.classList?.contains('sbsync-hidden')) {
                return out;
            }
            if (node.textContent) {
                out.push(node.textContent);
            }
            for (const child of node.children || []) {
                collectText(child, out);
            }
            return out;
        }

        function findAll(node, pred, out = []) {
            if (!node) {
                return out;
            }
            if (pred(node)) {
                out.push(node);
            }
            for (const child of node.children || []) {
                findAll(child, pred, out);
            }
            return out;
        }

        // Calling showOfflineFallback renders Offline Bundle mode immediately with 0 fetches
        panel.showOfflineFallback();
        assert.equal(fetchCalls, 0);

        const visibleTexts = collectText(container).join(' | ');
        assert.equal(visibleTexts.includes('Starting...'), false, 'must clear Starting... subtitle');
        assert.equal(visibleTexts.includes('Offline bundle mode'), true);
        assert.equal(visibleTexts.includes('Offline Bundle'), true);
        assert.equal(visibleTexts.includes('Export Bundle (.zip)'), true);
        assert.equal(visibleTexts.includes('Import Bundle (.zip)'), true);
        assert.equal(visibleTexts.includes('Auto-Sync: Off'), false, 'must hide Auto-Sync pill without plugin');

        const statusPills = findAll(container, (n) => n.classList?.contains('sbsync-status-pill'));
        assert.equal(statusPills[0].dataset.state, 'bundle');
        assert.equal(statusPills[1].classList.contains('sbsync-hidden'), true);

        const iconBtns = findAll(container, (n) => n.classList?.contains('sbsync-icon-btn'));
        assert.equal(iconBtns.length >= 2, true);
        assert.equal(iconBtns[0].classList.contains('sbsync-hidden'), true);
        assert.equal(iconBtns[1].classList.contains('sbsync-hidden'), true);

        // 403 switches to Restricted error state and hides Offline Bundle card
        await panel.refresh({ silent: true });
        assert.equal(fetchCalls, 1);
        const restrictedTexts = collectText(container).join(' | ');
        assert.equal(statusPills[0].dataset.state, 'error');
        assert.equal(restrictedTexts.includes('Restricted'), true);
        assert.equal(restrictedTexts.includes('Access Restricted'), true);
        assert.equal(restrictedTexts.includes('Export Bundle (.zip)'), false);
    });
});
