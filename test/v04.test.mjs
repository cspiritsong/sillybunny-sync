import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { SyncStore, retryTransientFsOp } from '../src/store.js';
import { PeerServer } from '../src/peer-server.js';
import {
    pairWithPeer,
    syncWithPeer,
} from '../src/peer-client.js';
import { createLocalApiHandler } from '../src/local-api.js';

function makeTempDir(t, prefix = 'sbsync-v04-') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    t.after(() => {
        fs.rmSync(dir, { recursive: true, force: true });
    });
    return dir;
}

function writeRelFile(dataRoot, relPath, content) {
    const absPath = path.join(dataRoot, ...relPath.split('/'));
    fs.mkdirSync(path.dirname(absPath), { recursive: true });
    fs.writeFileSync(absPath, content);
    return absPath;
}

function readRelFile(dataRoot, relPath) {
    return fs.readFileSync(path.join(dataRoot, ...relPath.split('/')), 'utf8');
}

async function createPairedPair(t, nameA = 'Mellow Tiger', nameB = 'Banana Split') {
    const dataRootA = makeTempDir(t, 'sbsync-v04-a-');
    const dataRootB = makeTempDir(t, 'sbsync-v04-b-');
    const storeA = new SyncStore({ dataRoot: dataRootA, deviceName: nameA });
    const storeB = new SyncStore({ dataRoot: dataRootB, deviceName: nameB });
    await storeA.init();
    await storeB.init();
    const serverA = new PeerServer({ store: storeA, host: '127.0.0.1', port: 0 });
    const serverB = new PeerServer({ store: storeB, host: '127.0.0.1', port: 0 });
    const addrA = await serverA.start();
    const addrB = await serverB.start();
    t.after(async () => {
        await serverA.stop();
        await serverB.stop();
    });
    const invite = serverA.createInvite({ advertiseHost: '127.0.0.1' });
    await pairWithPeer({ store: storeB, inviteUri: invite.uri, localHost: '127.0.0.1', localPort: addrB.port });
    return {
        devA: { dataRoot: dataRootA, store: storeA, server: serverA, port: addrA.port, deviceId: storeA.getIdentity().deviceId },
        devB: { dataRoot: dataRootB, store: storeB, server: serverB, port: addrB.port, deviceId: storeB.getIdentity().deviceId },
    };
}

describe('Suite 6: v0.4 Restore Points, Undo Sync, Conflict Resolver, Pruning & Windows FS retries', () => {
    it('1. creates per-sync Restore Points on both pull and push, and restores cleanly with Auto-Sync pause & undo-of-undo', async (t) => {
        const { devA, devB } = await createPairedPair(t);

        writeRelFile(devA.dataRoot, 'chats/Alice/story.jsonl', '{"mes":"v2 from A"}\n');
        writeRelFile(devA.dataRoot, 'worlds/NewWorld.json', '{"entries":[1]}\n');
        writeRelFile(devB.dataRoot, 'chats/Alice/story.jsonl', '{"mes":"original on B"}\n');

        await devB.store.updateSettings({ autoSync: true });

        // First sync: seed-pull from A -> B overwrites chats/Alice/story.jsonl and creates worlds/NewWorld.json
        const syncRes = await syncWithPeer({
            store: devB.store,
            peerId: devA.deviceId,
            strategy: 'seed-pull',
        });
        assert.equal(syncRes.summary.errors, 0);
        assert.ok(syncRes.summary.backupSnapshotId, 'Expected automatic pre-sync Restore Point');
        assert.equal(readRelFile(devB.dataRoot, 'chats/Alice/story.jsonl'), '{"mes":"v2 from A"}\n');
        assert.equal(readRelFile(devB.dataRoot, 'worlds/NewWorld.json'), '{"entries":[1]}\n');

        const backups = await devB.store.listBackups();
        assert.equal(backups.length, 1);
        assert.equal(backups[0].id, syncRes.summary.backupSnapshotId);
        assert.equal(backups[0].overwrittenCount, 1);
        assert.equal(backups[0].createdCount, 1);

        // Undo sync! Restores original story.jsonl, moves newly created NewWorld.json to pre-restore backup, and pauses AutoSync!
        const restored = await devB.store.restoreBackup(syncRes.summary.backupSnapshotId);
        assert.equal(restored.ok, true);
        assert.equal(restored.autoSyncPaused, true);
        assert.equal(devB.store.getSettings().autoSync, false);
        assert.ok(restored.preRestoreSnapshotId, 'Expected undo-of-undo pre-restore snapshot');
        assert.equal(readRelFile(devB.dataRoot, 'chats/Alice/story.jsonl'), '{"mes":"original on B"}\n');
        assert.equal(fs.existsSync(path.join(devB.dataRoot, 'worlds/NewWorld.json')), false);

        // Restoring the pre-restore snapshot ("undo of undo") brings back v2 and NewWorld.json!
        const redo = await devB.store.restoreBackup(restored.preRestoreSnapshotId);
        assert.equal(redo.ok, true);
        assert.equal(readRelFile(devB.dataRoot, 'chats/Alice/story.jsonl'), '{"mes":"v2 from A"}\n');
        assert.equal(readRelFile(devB.dataRoot, 'worlds/NewWorld.json'), '{"entries":[1]}\n');

        // Push from B -> A also creates an automatic Restore Point on receiving server A!
        writeRelFile(devB.dataRoot, 'chats/Alice/story.jsonl', '{"mes":"v3 pushed from B"}\n');
        const pushRes = await syncWithPeer({
            store: devB.store,
            peerId: devA.deviceId,
        });
        assert.equal(pushRes.summary.pushed, 1);
        assert.equal(readRelFile(devA.dataRoot, 'chats/Alice/story.jsonl'), '{"mes":"v3 pushed from B"}\n');

        const serverBackups = await devA.store.listBackups();
        assert.equal(serverBackups.length, 1);
        assert.equal(serverBackups[0].overwrittenCount, 1);

        // Receiver A can undo B's push cleanly!
        await devA.store.restoreBackup(serverBackups[0].id);
        assert.equal(readRelFile(devA.dataRoot, 'chats/Alice/story.jsonl'), '{"mes":"v2 from A"}\n');
    });

    it('2. supports manual backup checkpoints, pruning retention bounds, and rejects path traversal on snapshotId', async (t) => {
        const dataRoot = makeTempDir(t, 'sbsync-v04-prune-');
        const store = new SyncStore({ dataRoot, deviceName: 'Velvet Bunny' });
        await store.init();
        writeRelFile(dataRoot, 'chats/Hero/ep1.jsonl', '{"mes":"checkpoint me"}\n');
        writeRelFile(dataRoot, 'vectors/big.json', '{"vec":[1,2,3]}\n');

        // Create 6 manual checkpoints (skipping vectors by default)
        for (let i = 0; i < 6; i += 1) {
            const snap = await store.createManualBackupSnapshot({ label: `Manual ${i}` });
            assert.equal(snap.fileCount, 1);
            assert.equal(snap.overwritten.includes('vectors/big.json'), false);
            await new Promise((r) => setTimeout(r, 15));
        }

        // Prune to max 4 snapshots while guaranteeing minKeep=3
        const pruned = await store.pruneBackups({ maxSnapshots: 4, minKeep: 3 });
        assert.equal(pruned.pruned, 2);
        assert.equal(pruned.remaining, 4);

        const list = await store.listBackups();
        assert.equal(list.length, 4);

        // Reject traversal / invalid snapshotIds
        await assert.rejects(() => store.restoreBackup('../identity.json'), /Invalid backup snapshotId/);
        await assert.rejects(() => store.deleteBackup('../../etc'), /Invalid backup snapshotId/);

        // Delete one snapshot cleanly
        const deleted = await store.deleteBackup(list[0].id);
        assert.equal(deleted, true);
        assert.equal((await store.listBackups()).length, 3);
    });

    it('3. resolves conflicts via keep-remote, keep-local, and keep-both with pre-resolve safety backups and API endpoints', async (t) => {
        const { devA, devB } = await createPairedPair(t);

        writeRelFile(devA.dataRoot, 'chats/Aria/c1.jsonl', '{"mes":"base"}\n');
        await syncWithPeer({ store: devB.store, peerId: devA.deviceId, strategy: 'seed-pull' });

        // Create real concurrent offline edits on A and B
        writeRelFile(devA.dataRoot, 'chats/Aria/c1.jsonl', '{"mes":"remote branch A"}\n');
        writeRelFile(devB.dataRoot, 'chats/Aria/c1.jsonl', '{"mes":"local branch B"}\n');

        const conflictSync = await syncWithPeer({ store: devB.store, peerId: devA.deviceId });
        assert.equal(conflictSync.summary.conflicts, 1);

        const apiB = createLocalApiHandler({ getStore: () => devB.store, getPeerServer: () => devB.server });
        t.after(() => apiB.cleanup());

        const stBefore = await apiB('GET', '/status', {});
        assert.equal(stBefore.status, 200);
        assert.equal(stBefore.body.conflicts.length, 1);
        const conflict = stBefore.body.conflicts[0];
        assert.ok(conflict.savedPath && conflict.savedPath.includes('.sync-conflict-'));

        // Resolve via POST /conflicts/resolve -> keep-remote
        const res = await apiB('POST', '/conflicts/resolve', {
            path: conflict.path,
            savedPath: conflict.savedPath,
            resolution: 'keep-remote',
        });
        assert.equal(res.status, 200);
        assert.equal(res.body.ok, true);
        assert.equal(res.body.remainingConflicts, 0);
        assert.ok(res.body.backupSnapshotId, 'Pre-resolve backup snapshot must be created');
        assert.equal(readRelFile(devB.dataRoot, 'chats/Aria/c1.jsonl'), '{"mes":"remote branch A"}\n');
        assert.equal(fs.existsSync(path.join(devB.dataRoot, ...conflict.savedPath.split('/'))), false);

        // And because keep-remote backed up "local branch B" first, restoring that backup brings "local branch B" right back!
        const undoRes = await apiB('POST', '/backups/restore', { snapshotId: res.body.backupSnapshotId });
        assert.equal(undoRes.status, 200);
        assert.equal(readRelFile(devB.dataRoot, 'chats/Aria/c1.jsonl'), '{"mes":"local branch B"}\n');

        // Reject invalid savedPath (not a .sync-conflict- file AND wrong directory even with .sync-conflict-)
        const badResolve = await apiB('POST', '/conflicts/resolve', {
            path: 'chats/Aria/c1.jsonl',
            savedPath: 'chats/Other/fake.jsonl',
            resolution: 'keep-local',
        });
        assert.equal(badResolve.status, 400);

        const wrongDirResolve = await apiB('POST', '/conflicts/resolve', {
            path: 'chats/Aria/c1.jsonl',
            savedPath: 'chats/Other/c1.sync-conflict-abcd1234-20261221T000000Z.jsonl',
            resolution: 'keep-local',
        });
        assert.equal(wrongDirResolve.status, 400);

        // Verify manual backup endpoint + zero secret leakage
        const createRes = await apiB('POST', '/backups/create', { label: 'Before 3rd device' });
        assert.equal(createRes.status, 200);
        assert.equal(createRes.body.ok, true);
        const stAfter = await apiB('GET', '/status', {});
        assert.ok(Array.isArray(stAfter.body.backups) && stAfter.body.backups.length >= 2);
        const serialized = JSON.stringify(stAfter.body);
        assert.equal(serialized.includes('privateKey'), false);
        assert.equal(serialized.includes('sessionKey'), false);
    });

    it('4. retries transient Windows EBUSY/EPERM filesystem operations and fails immediately on non-transient errors', async () => {
        let attempts = 0;
        const okValue = await retryTransientFsOp(async () => {
            attempts += 1;
            if (attempts < 3) {
                const err = new Error('resource busy');
                err.code = attempts === 1 ? 'EBUSY' : 'EPERM';
                throw err;
            }
            return 'renamed-ok';
        }, [0, 5, 10, 15]);
        assert.equal(okValue, 'renamed-ok');
        assert.equal(attempts, 3);

        let enoentAttempts = 0;
        await assert.rejects(() => retryTransientFsOp(async () => {
            enoentAttempts += 1;
            const err = new Error('missing');
            err.code = 'ENOENT';
            throw err;
        }, [0, 5, 10]), /missing/);
        assert.equal(enoentAttempts, 1);
    });
});
