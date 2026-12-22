import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { SyncStore } from '../src/store.js';
import { PeerServer } from '../src/peer-server.js';
import { pairWithPeer, syncWithPeer, checkPeerDiffSummary } from '../src/peer-client.js';
import { createLocalApiHandler } from '../src/local-api.js';
import { AutoSyncController } from '../src/auto-sync.js';
import { projectSettingsForSync, mergeIncomingSettings } from '../src/settings-filter.js';
import { areChatsSemanticallyEqual, extractChatTailPreview } from '../src/chat-normalize.js';
import { enableServerPluginsInYaml } from '../scripts/install-plugin.mjs';
import * as serverPlugin from '../server-plugin/index.mjs';

function makeTempDir(t, prefix = 'sbsync-v06-') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    t.after(() => {
        fs.rmSync(dir, { recursive: true, force: true });
    });
    return dir;
}

function writeRelFile(root, relPath, content) {
    const full = path.join(root, ...relPath.split('/'));
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
    return full;
}

function readRelFile(root, relPath) {
    return fs.readFileSync(path.join(root, ...relPath.split('/')), 'utf8');
}

async function createDevice(t, name) {
    const dataRoot = makeTempDir(t, `sbsync-v06-${name.replace(/\s+/g, '-')}-`);
    const store = new SyncStore({ dataRoot, deviceName: name });
    await store.init();
    const server = new PeerServer({ store, host: '127.0.0.1', port: 0 });
    const addr = await server.start();
    t.after(async () => {
        await server.stop();
    });
    return { dataRoot, store, server, port: addr.port };
}

async function pairTwo(devA, devB) {
    const inv = devA.server.createInvite({ advertiseHost: '127.0.0.1' });
    await pairWithPeer({
        store: devB.store,
        inviteUri: inv.uri,
        localHost: '127.0.0.1',
        localPort: devB.port,
    });
}

describe('Suite 8: v0.6 bugfixes, SillyBunny parity, selective sync, cancel & chunked transfer', () => {
    it('1. conflict resolution (keep-local, keep-remote, keep-both) converges cleanly with ZERO re-conflict on next sync + registers group chat', async (t) => {
        const devA = await createDevice(t, 'Laptop A');
        const devB = await createDevice(t, 'Phone B');
        await pairTwo(devA, devB);

        // Seed initial files: one character chat and one group chat
        const baseChat = '{"chat_metadata":{"integrity":"base1"}}\n{"name":"User","is_user":true,"mes":"Hello"}\n';
        writeRelFile(devA.dataRoot, 'chats/Aria/c1.jsonl', baseChat);
        writeRelFile(devA.dataRoot, 'chats/Aria/c2.jsonl', baseChat);
        writeRelFile(devA.dataRoot, 'group chats/g1.jsonl', baseChat);
        writeRelFile(devA.dataRoot, 'groups/g1.json', JSON.stringify({ id: 'g1', name: 'Party', chats: ['g1'] }, null, 4));
        await syncWithPeer({ store: devB.store, peerId: devA.store.getIdentity().deviceId, strategy: 'seed-pull' });

        // Concurrent edits on all three files
        writeRelFile(devA.dataRoot, 'chats/Aria/c1.jsonl', '{"chat_metadata":{"integrity":"a1"}}\n{"name":"User","is_user":true,"mes":"A wins keep-local"}\n');
        writeRelFile(devB.dataRoot, 'chats/Aria/c1.jsonl', '{"chat_metadata":{"integrity":"b1"}}\n{"name":"User","is_user":true,"mes":"B version"}\n');

        writeRelFile(devA.dataRoot, 'chats/Aria/c2.jsonl', '{"chat_metadata":{"integrity":"a2"}}\n{"name":"User","is_user":true,"mes":"A remote version"}\n');
        writeRelFile(devB.dataRoot, 'chats/Aria/c2.jsonl', '{"chat_metadata":{"integrity":"b2"}}\n{"name":"User","is_user":true,"mes":"B old version"}\n');

        writeRelFile(devA.dataRoot, 'group chats/g1.jsonl', '{"chat_metadata":{"integrity":"ag1"}}\n{"name":"User","is_user":true,"mes":"A group branch"}\n');
        writeRelFile(devB.dataRoot, 'group chats/g1.jsonl', '{"chat_metadata":{"integrity":"bg1"}}\n{"name":"User","is_user":true,"mes":"B group branch"}\n');

        const firstSync = await syncWithPeer({ store: devB.store, peerId: devA.store.getIdentity().deviceId });
        assert.equal(firstSync.summary.conflicts, 3);

        const apiB = createLocalApiHandler({ getStore: () => devB.store, getPeerServer: () => devB.server });
        t.after(() => apiB.cleanup());

        const conflicts = devB.store.getConflicts();
        const c1 = conflicts.find((c) => c.path === 'chats/Aria/c1.jsonl');
        const c2 = conflicts.find((c) => c.path === 'chats/Aria/c2.jsonl');
        const g1 = conflicts.find((c) => c.path === 'group chats/g1.jsonl');
        assert.ok(c1?.savedPath && c2?.savedPath && g1?.savedPath);

        // Verify POST /conflicts/preview returns real chat messages for Mine vs Theirs
        const prevRes = await apiB('POST', '/conflicts/preview', { path: c1.path, savedPath: c1.savedPath });
        assert.equal(prevRes.status, 200);
        assert.equal(prevRes.body.kind, 'chat');
        assert.equal(prevRes.body.local.messageCount, 1);
        assert.equal(prevRes.body.local.tailMessages[0].snippet, 'B version');
        assert.equal(prevRes.body.remote.messageCount, 1);
        assert.equal(prevRes.body.remote.tailMessages[0].snippet, 'A wins keep-local');

        // Resolve c1 -> keep-local (B's version wins), c2 -> keep-remote (A's version wins), g1 -> keep-both
        const r1 = await apiB('POST', '/conflicts/resolve', { path: c1.path, savedPath: c1.savedPath, resolution: 'keep-local' });
        assert.equal(r1.status, 200);
        const r2 = await apiB('POST', '/conflicts/resolve', { path: c2.path, savedPath: c2.savedPath, resolution: 'keep-remote' });
        assert.equal(r2.status, 200);
        const r3 = await apiB('POST', '/conflicts/resolve', { path: g1.path, savedPath: g1.savedPath, resolution: 'keep-both' });
        assert.equal(r3.status, 200);
        assert.ok(r3.body.keptCopyPath && !r3.body.keptCopyPath.includes('.sync-conflict-'));

        // Verify group chats keep-both registered the promoted copy inside groups/g1.json
        const groupJsonB = JSON.parse(readRelFile(devB.dataRoot, 'groups/g1.json'));
        const keptId = path.posix.basename(r3.body.keptCopyPath, '.jsonl');
        assert.ok(groupJsonB.chats.includes('g1'));
        assert.ok(groupJsonB.chats.includes(keptId));

        // Follow-up sync MUST converge with ZERO conflicts and push B's resolutions to A!
        const followUp = await syncWithPeer({ store: devB.store, peerId: devA.store.getIdentity().deviceId });
        assert.equal(followUp.summary.conflicts, 0);
        assert.equal(followUp.summary.errors, 0);
        assert.ok(readRelFile(devA.dataRoot, 'chats/Aria/c1.jsonl').includes('B version'));
        assert.ok(readRelFile(devA.dataRoot, 'chats/Aria/c2.jsonl').includes('A remote version'));
        assert.ok(readRelFile(devA.dataRoot, r3.body.keptCopyPath).includes('A group branch'));

        // Third sync is completely idle
        const idleSync = await syncWithPeer({ store: devB.store, peerId: devA.store.getIdentity().deviceId });
        assert.equal(idleSync.summary.conflicts, 0);
        assert.equal(idleSync.summary.pulled, 0);
        assert.equal(idleSync.summary.pushed, 0);
    });

    it('2. eliminates phantom .jsonl conflicts when only chat_metadata.integrity slug differs, while preserving real conflicts', async (t) => {
        const aBuf = Buffer.from('{"chat_metadata":{"integrity":"slug-A","note":"hi"}}\n{"name":"Aria","mes":"Same"}\n', 'utf8');
        const bBuf = Buffer.from('{"chat_metadata":{"integrity":"slug-B","note":"hi"}}\n{"name":"Aria","mes":"Same"}\n', 'utf8');
        const cBuf = Buffer.from('{"chat_metadata":{"integrity":"slug-B","note":"hi"}}\n{"name":"Aria","mes":"Changed!"}\n', 'utf8');
        assert.equal(areChatsSemanticallyEqual(aBuf, bBuf), true);
        assert.equal(areChatsSemanticallyEqual(aBuf, cBuf), false);

        const tail = extractChatTailPreview(aBuf);
        assert.equal(tail.messageCount, 1);
        assert.equal(tail.tailMessages[0].name, 'Aria');

        const devA = await createDevice(t, 'Slug A');
        const devB = await createDevice(t, 'Slug B');
        await pairTwo(devA, devB);

        writeRelFile(devA.dataRoot, 'chats/Aria/slug.jsonl', aBuf);
        writeRelFile(devB.dataRoot, 'chats/Aria/slug.jsonl', bBuf);

        const res = await syncWithPeer({ store: devB.store, peerId: devA.store.getIdentity().deviceId });
        assert.equal(res.summary.conflicts, 0);
        assert.equal(devB.store.getConflicts().length, 0);

        // Adversary F1 regression: disk bytes must converge so follow-up sync and checkPeerDiffSummary report 0 conflicts
        assert.equal(readRelFile(devA.dataRoot, 'chats/Aria/slug.jsonl'), readRelFile(devB.dataRoot, 'chats/Aria/slug.jsonl'));
        const diffCheck = await checkPeerDiffSummary({ store: devB.store, peerId: devA.store.getIdentity().deviceId });
        assert.equal(diffCheck.conflicts, 0);
        assert.equal(diffCheck.aheadRemote, 0);
        assert.equal(diffCheck.aheadLocal, 0);
        const res2 = await syncWithPeer({ store: devB.store, peerId: devA.store.getIdentity().deviceId });
        assert.equal(res2.summary.conflicts, 0);
        assert.equal(res2.summary.pulled, 0);
        assert.equal(res2.summary.pushed, 0);
    });

    it('3. preserves and bumps settings.json _version, syncs SillyBunny entity sidecars, and honors globalThis.DATA_ROOT', async (t) => {
        // settings.json _version projection & bump
        const sA = Buffer.from(JSON.stringify({ _version: 50, preset_settings: 'Novel', active_character: 'A' }), 'utf8');
        const sB = Buffer.from(JSON.stringify({ _version: 3, preset_settings: 'Novel', active_character: 'B' }), 'utf8');
        assert.equal(projectSettingsForSync(sA).buffer.toString('utf8'), projectSettingsForSync(sB).buffer.toString('utf8'));
        const merged = JSON.parse(mergeIncomingSettings(
            Buffer.from(JSON.stringify({ _version: 2, preset_settings: 'Story' }), 'utf8'),
            Buffer.from(JSON.stringify({ _version: 12, preset_settings: 'Old', active_character: 'LocalChar' }), 'utf8'),
        ).toString('utf8'));
        assert.equal(merged.preset_settings, 'Story');
        assert.equal(merged.active_character, 'LocalChar');
        assert.equal(merged._version, 13);

        // entity-date-added.json and entity-last-chat.json sync end-to-end
        const devA = await createDevice(t, 'Meta A');
        const devB = await createDevice(t, 'Meta B');
        await pairTwo(devA, devB);
        writeRelFile(devA.dataRoot, 'entity-date-added.json', JSON.stringify({ version: 1, characters: { initialized: true, entries: { 'Aria.png': 1700000000000 }, deleted: {} }, groups: { initialized: true, entries: {}, deleted: {} } }));
        writeRelFile(devA.dataRoot, 'entity-last-chat.json', JSON.stringify({ version: 1, characters: { entries: { 'Aria.png': 'chat-1' } } }));

        const syncRes = await syncWithPeer({ store: devB.store, peerId: devA.store.getIdentity().deviceId });
        assert.equal(syncRes.summary.errors, 0);
        assert.ok(readRelFile(devB.dataRoot, 'entity-date-added.json').includes('Aria.png'));
        assert.ok(readRelFile(devB.dataRoot, 'entity-last-chat.json').includes('chat-1'));

        // server-plugin/index.mjs honors globalThis.DATA_ROOT when SBSYNC_DATA_DIR is unset
        const customBase = makeTempDir(t, 'sbsync-custom-dataroot-');
        const defaultUserDir = path.join(customBase, 'default-user');
        fs.mkdirSync(defaultUserDir, { recursive: true });

        const prevDataDir = process.env.SBSYNC_DATA_DIR;
        const prevHost = process.env.SBSYNC_HOST;
        const prevPort = process.env.SBSYNC_PORT;
        const prevDisc = process.env.SBSYNC_DISCOVERY;
        const prevAuto = process.env.SBSYNC_AUTOSTART;
        const prevGlobalRoot = globalThis.DATA_ROOT;

        delete process.env.SBSYNC_DATA_DIR;
        process.env.SBSYNC_HOST = '127.0.0.1';
        process.env.SBSYNC_PORT = '0';
        process.env.SBSYNC_DISCOVERY = '0';
        process.env.SBSYNC_AUTOSTART = '0';
        globalThis.DATA_ROOT = customBase;

        t.after(async () => {
            await serverPlugin.exit();
            if (prevDataDir === undefined) delete process.env.SBSYNC_DATA_DIR; else process.env.SBSYNC_DATA_DIR = prevDataDir;
            if (prevHost === undefined) delete process.env.SBSYNC_HOST; else process.env.SBSYNC_HOST = prevHost;
            if (prevPort === undefined) delete process.env.SBSYNC_PORT; else process.env.SBSYNC_PORT = prevPort;
            if (prevDisc === undefined) delete process.env.SBSYNC_DISCOVERY; else process.env.SBSYNC_DISCOVERY = prevDisc;
            if (prevAuto === undefined) delete process.env.SBSYNC_AUTOSTART; else process.env.SBSYNC_AUTOSTART = prevAuto;
            if (prevGlobalRoot === undefined) delete globalThis.DATA_ROOT; else globalThis.DATA_ROOT = prevGlobalRoot;
        });

        const routes = new Map();
        const mockRouter = {
            get: (p, h) => routes.set(`GET ${p}`, h),
            post: (p, h) => routes.set(`POST ${p}`, h),
            delete: (p, h) => routes.set(`DELETE ${p}`, h),
        };
        await serverPlugin.init(mockRouter);

        let statusCode = 0;
        let jsonBody = null;
        const resMock = {
            writableEnded: false,
            setHeader() {},
            status(code) { statusCode = code; return this; },
            json(body) { jsonBody = body; this.writableEnded = true; },
        };
        await routes.get('GET /status')({
            user: { directories: { root: defaultUserDir }, profile: { admin: true } },
        }, resMock);
        assert.equal(statusCode, 200);
        assert.equal(jsonBody.dataRoot, path.resolve(defaultUserDir));
        assert.ok(routes.has('POST /sync/cancel'));
        assert.ok(routes.has('POST /conflicts/preview'));
    });

    it('4. watches nested character chat directories and newly created subdirectories in AutoSyncController', async (t) => {
        const dataRoot = makeTempDir(t, 'sbsync-watch-');
        writeRelFile(dataRoot, 'chats/Aria/c1.jsonl', '{"mes":"init"}\n');
        const store = new SyncStore({ dataRoot, deviceName: 'Watcher' });
        await store.init();
        await store.updateSettings({ autoSync: true });
        await store.upsertPeer({
            deviceId: 'aaaaaaaaaaaaaaaa',
            deviceName: 'Peer',
            host: '127.0.0.1',
            port: 4449,
            sessionKey: Buffer.alloc(32, 1).toString('base64'),
            initialSyncDone: true,
        });

        let syncCalls = 0;
        const ctrl = new AutoSyncController({
            store,
            debounceMs: 60,
            tickMs: 60_000,
            syncFn: async () => {
                syncCalls += 1;
                return { summary: { pulled: 0, pushed: 1 }, pulledPaths: [] };
            },
        });
        ctrl.start();
        t.after(() => ctrl.stop());

        // Edit file inside nested chats/Aria/ subdir (previously missed by non-recursive fs.watch!)
        writeRelFile(dataRoot, 'chats/Aria/c1.jsonl', '{"mes":"updated inside nested dir"}\n');
        await new Promise((r) => setTimeout(r, 260));
        assert.ok(syncCalls >= 1, `Expected nested chat edit to trigger watcher (syncCalls=${syncCalls})`);

        const beforeNewDir = syncCalls;
        // Create brand-new character dir after startup, wait briefly for dynamic watcher attach, then write chat
        fs.mkdirSync(path.join(dataRoot, 'chats', 'BrandNewChar'), { recursive: true });
        await new Promise((r) => setTimeout(r, 120));
        writeRelFile(dataRoot, 'chats/BrandNewChar/first.jsonl', '{"mes":"new char chat"}\n');
        await new Promise((r) => setTimeout(r, 260));
        assert.ok(syncCalls > beforeNewDir, `Expected newly created character dir edit to trigger watcher (before=${beforeNewDir}, after=${syncCalls})`);
    });

    it('5. enforces selective syncScopes (chats+characters only skips media & settings)', async (t) => {
        const devA = await createDevice(t, 'Desktop Scope');
        const devB = await createDevice(t, 'Phone Scope');
        await pairTwo(devA, devB);

        writeRelFile(devA.dataRoot, 'chats/Aria/c1.jsonl', '{"mes":"synced chat"}\n');
        writeRelFile(devA.dataRoot, 'characters/Aria.png', Buffer.from([137, 80, 78, 71, 1, 2, 3]));
        writeRelFile(devA.dataRoot, 'backgrounds/heavy.png', Buffer.alloc(2048, 9));
        writeRelFile(devA.dataRoot, 'settings.json', JSON.stringify({ preset_settings: 'DesktopOnly' }));

        await devB.store.updateSettings({
            syncScopes: { chats: true, characters: true, settings: false, media: false },
        });

        const res = await syncWithPeer({ store: devB.store, peerId: devA.store.getIdentity().deviceId });
        assert.equal(res.summary.errors, 0);
        assert.ok(fs.existsSync(path.join(devB.dataRoot, 'chats/Aria/c1.jsonl')));
        assert.ok(fs.existsSync(path.join(devB.dataRoot, 'characters/Aria.png')));
        assert.equal(fs.existsSync(path.join(devB.dataRoot, 'backgrounds/heavy.png')), false);
        assert.equal(fs.existsSync(path.join(devB.dataRoot, 'settings.json')), false);
    });

    it('6. streams large files in chunks (chunked-v1) on both pull and push with SHA-256 verification and zero temp leaks', async (t) => {
        const devA = await createDevice(t, 'Chunk A');
        const devB = await createDevice(t, 'Chunk B');
        await pairTwo(devA, devB);

        const bigPullBuf = crypto.randomBytes(45 * 1024);
        const bigPushBuf = crypto.randomBytes(42 * 1024);
        writeRelFile(devA.dataRoot, 'assets/big-pull.bin', bigPullBuf);
        writeRelFile(devB.dataRoot, 'assets/big-push.bin', bigPushBuf);

        const res = await syncWithPeer({
            store: devB.store,
            peerId: devA.store.getIdentity().deviceId,
            chunkThresholdBytes: 8 * 1024,
            chunkSizeBytes: 6 * 1024,
        });
        assert.equal(res.summary.errors, 0);
        assert.equal(res.summary.pulled, 1);
        assert.equal(res.summary.pushed, 1);

        const gotPull = fs.readFileSync(path.join(devB.dataRoot, 'assets/big-pull.bin'));
        const gotPush = fs.readFileSync(path.join(devA.dataRoot, 'assets/big-push.bin'));
        assert.ok(gotPull.equals(bigPullBuf));
        assert.ok(gotPush.equals(bigPushBuf));

        // Zero leftover .tmp files in either assets dir
        for (const root of [devA.dataRoot, devB.dataRoot]) {
            const entries = fs.readdirSync(path.join(root, 'assets'));
            assert.equal(entries.some((f) => f.endsWith('.tmp')), false);
        }
    });

    it('7. supports AbortSignal sync cancellation and POST /sync/cancel without leaking activeSyncs lock', async (t) => {
        const devA = await createDevice(t, 'Cancel A');
        const devB = await createDevice(t, 'Cancel B');
        await pairTwo(devA, devB);

        for (let i = 0; i < 8; i += 1) {
            writeRelFile(devA.dataRoot, `chats/Aria/c${i}.jsonl`, `{"mes":"line ${i}"}\n`);
        }

        const ac = new AbortController();
        await assert.rejects(
            () => syncWithPeer({
                store: devB.store,
                peerId: devA.store.getIdentity().deviceId,
                signal: ac.signal,
                onProgress: (evt) => {
                    if (evt.phase === 'pulling' && evt.done >= 1 && !ac.signal.aborted) {
                        ac.abort();
                    }
                },
            }),
            (err) => err && (err.code === 'ABORT_ERR' || err.name === 'AbortError'),
        );

        // Lock must be released so a subsequent sync succeeds cleanly
        const recovery = await syncWithPeer({
            store: devB.store,
            peerId: devA.store.getIdentity().deviceId,
        });
        assert.equal(recovery.summary.errors, 0);
        assert.ok(fs.existsSync(path.join(devB.dataRoot, 'chats/Aria/c7.jsonl')));

        // POST /sync/cancel works cleanly when idle (returns cancelled: false)
        const apiB = createLocalApiHandler({ getStore: () => devB.store, getPeerServer: () => devB.server });
        t.after(() => apiB.cleanup());
        const cancelIdle = await apiB('POST', '/sync/cancel', { peerId: devA.store.getIdentity().deviceId });
        assert.equal(cancelIdle.status, 200);
        assert.equal(cancelIdle.body.cancelled, false);
    });

    it('8. Adversary hardening: chunked pull/push conflicts, oversized v0.5 filter, singleton keep-both refusal, handle traversal & BOM YAML', async (t) => {
        // F4: resolveConflict refuses keep-both on singleton root files and on missing savedPath, and preserves _version on settings.json keep-remote
        const devS = await createDevice(t, 'Singleton');
        writeRelFile(devS.dataRoot, 'settings.json', JSON.stringify({ _version: 7, active_character: 'KeepMe', preset_settings: 'Local' }));
        const conflictSettingsRel = 'settings.sync-conflict-abcd1234-20261221T000000Z.json';
        writeRelFile(devS.dataRoot, conflictSettingsRel, JSON.stringify({ _version: 1, active_character: 'IgnoreMe', preset_settings: 'Remote' }));
        await assert.rejects(
            () => devS.store.resolveConflict({ conflictPath: 'settings.json', savedPath: conflictSettingsRel, resolution: 'keep-both' }),
            /singleton root files/i,
        );
        await assert.rejects(
            () => devS.store.resolveConflict({ conflictPath: 'chats/Aria/c1.jsonl', savedPath: null, resolution: 'keep-both' }),
            /savedPath is required/i,
        );
        const krSettings = await devS.store.resolveConflict({ conflictPath: 'settings.json', savedPath: conflictSettingsRel, resolution: 'keep-remote' });
        assert.equal(krSettings.ok, true);
        const resolvedSettings = JSON.parse(readRelFile(devS.dataRoot, 'settings.json'));
        assert.equal(resolvedSettings.preset_settings, 'Remote');
        assert.equal(resolvedSettings.active_character, 'KeepMe');
        assert.equal(resolvedSettings._version, 8);

        // F5: reconcileManifest with smaller maxFileBytes omits previously indexed oversized files
        writeRelFile(devS.dataRoot, 'assets/over.bin', crypto.randomBytes(2048));
        const wide = await devS.store.reconcileManifest({ maxFileBytes: 4096 });
        assert.ok(wide.entries['assets/over.bin']);
        const narrow = await devS.store.reconcileManifest({ maxFileBytes: 1024 });
        assert.equal(narrow.entries['assets/over.bin'], undefined);

        // F2: pullFileChunked preserves concurrent local edit as conflict copy instead of overwriting silently
        const devA = await createDevice(t, 'ChunkConflict A');
        const devB = await createDevice(t, 'ChunkConflict B');
        await pairTwo(devA, devB);
        const v1 = crypto.randomBytes(24 * 1024);
        writeRelFile(devA.dataRoot, 'assets/shared.bin', v1);
        await syncWithPeer({ store: devB.store, peerId: devA.store.getIdentity().deviceId, chunkThresholdBytes: 8 * 1024, chunkSizeBytes: 6 * 1024 });

        const v2Remote = crypto.randomBytes(24 * 1024);
        const v2Local = crypto.randomBytes(24 * 1024);
        writeRelFile(devA.dataRoot, 'assets/shared.bin', v2Remote);
        let mutatedDuringPull = false;
        const pullRace = await syncWithPeer({
            store: devB.store,
            peerId: devA.store.getIdentity().deviceId,
            chunkThresholdBytes: 8 * 1024,
            chunkSizeBytes: 6 * 1024,
            onProgress: (evt) => {
                if (!mutatedDuringPull && evt.phase === 'pulling' && evt.path === 'assets/shared.bin') {
                    mutatedDuringPull = true;
                    writeRelFile(devB.dataRoot, 'assets/shared.bin', v2Local);
                }
            },
        });
        assert.equal(pullRace.summary.conflicts, 1);
        assert.ok(fs.readFileSync(path.join(devB.dataRoot, 'assets/shared.bin')).equals(v2Local));
        assert.ok(devB.store.getConflicts().some((c) => c.path === 'assets/shared.bin' && c.savedPath));

        // F3 & F6 & F8: chunked seed-push persists bumped VC locally and cleans up server upload sessions
        const devC = await createDevice(t, 'ChunkSeed A');
        const devD = await createDevice(t, 'ChunkSeed B');
        await pairTwo(devC, devD);
        const seedBuf1 = crypto.randomBytes(20 * 1024);
        const seedBuf2 = crypto.randomBytes(20 * 1024);
        writeRelFile(devC.dataRoot, 'assets/seed.bin', seedBuf1);
        writeRelFile(devD.dataRoot, 'assets/seed.bin', seedBuf2);
        const seedPushRes = await syncWithPeer({
            store: devC.store,
            peerId: devD.store.getIdentity().deviceId,
            strategy: 'seed-push',
            chunkThresholdBytes: 8 * 1024,
            chunkSizeBytes: 6 * 1024,
        });
        assert.equal(seedPushRes.summary.errors, 0);
        assert.equal(devD.server._chunkUploads.size, 0);
        // Subsequent edit on C must dominate D cleanly with 0 conflicts (F8)
        const seedBuf3 = crypto.randomBytes(20 * 1024);
        writeRelFile(devC.dataRoot, 'assets/seed.bin', seedBuf3);
        const afterSeed = await syncWithPeer({
            store: devC.store,
            peerId: devD.store.getIdentity().deviceId,
            chunkThresholdBytes: 8 * 1024,
            chunkSizeBytes: 6 * 1024,
        });
        assert.equal(afterSeed.summary.conflicts, 0);
        assert.ok(fs.readFileSync(path.join(devD.dataRoot, 'assets/seed.bin')).equals(seedBuf3));

        // F7: SBSYNC_USER_HANDLE=.. must NEVER escape globalThis.DATA_ROOT
        const customBase = makeTempDir(t, 'sbsync-handle-guard-');
        const safeDefaultDir = path.join(customBase, 'default-user');
        fs.mkdirSync(safeDefaultDir, { recursive: true });
        const prevDataDir = process.env.SBSYNC_DATA_DIR;
        const prevHandle = process.env.SBSYNC_USER_HANDLE;
        const prevHost = process.env.SBSYNC_HOST;
        const prevPort = process.env.SBSYNC_PORT;
        const prevDisc = process.env.SBSYNC_DISCOVERY;
        const prevAuto = process.env.SBSYNC_AUTOSTART;
        const prevGlobalRoot = globalThis.DATA_ROOT;

        delete process.env.SBSYNC_DATA_DIR;
        process.env.SBSYNC_USER_HANDLE = '..';
        process.env.SBSYNC_HOST = '127.0.0.1';
        process.env.SBSYNC_PORT = '0';
        process.env.SBSYNC_DISCOVERY = '0';
        process.env.SBSYNC_AUTOSTART = '0';
        globalThis.DATA_ROOT = customBase;
        t.after(async () => {
            await serverPlugin.exit();
            if (prevDataDir === undefined) delete process.env.SBSYNC_DATA_DIR; else process.env.SBSYNC_DATA_DIR = prevDataDir;
            if (prevHandle === undefined) delete process.env.SBSYNC_USER_HANDLE; else process.env.SBSYNC_USER_HANDLE = prevHandle;
            if (prevHost === undefined) delete process.env.SBSYNC_HOST; else process.env.SBSYNC_HOST = prevHost;
            if (prevPort === undefined) delete process.env.SBSYNC_PORT; else process.env.SBSYNC_PORT = prevPort;
            if (prevDisc === undefined) delete process.env.SBSYNC_DISCOVERY; else process.env.SBSYNC_DISCOVERY = prevDisc;
            if (prevAuto === undefined) delete process.env.SBSYNC_AUTOSTART; else process.env.SBSYNC_AUTOSTART = prevAuto;
            if (prevGlobalRoot === undefined) delete globalThis.DATA_ROOT; else globalThis.DATA_ROOT = prevGlobalRoot;
        });
        const routes = new Map();
        await serverPlugin.init({
            get: (p, h) => routes.set(`GET ${p}`, h),
            post: (p, h) => routes.set(`POST ${p}`, h),
            delete: (p, h) => routes.set(`DELETE ${p}`, h),
        });
        let statusCode = 0;
        let jsonBody = null;
        await routes.get('GET /status')({
            user: { directories: { root: safeDefaultDir }, profile: { admin: true } },
        }, {
            writableEnded: false,
            setHeader() {},
            status(code) { statusCode = code; return this; },
            json(body) { jsonBody = body; this.writableEnded = true; },
        });
        assert.equal(statusCode, 200);
        assert.equal(jsonBody.dataRoot, path.resolve(safeDefaultDir));

        // F9: UTF-8 BOM config.yaml updates enableServerPlugins in place without appending duplicate
        const bomYaml = '\uFEFFenableServerPlugins: false # comment\nport: 8000\n';
        const bomRes = enableServerPluginsInYaml(bomYaml);
        assert.equal(bomRes.action, 'updated');
        assert.equal(bomRes.content, '\uFEFFenableServerPlugins: true # comment\nport: 8000\n');
    });
});
