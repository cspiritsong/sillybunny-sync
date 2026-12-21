import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { SyncStore } from '../src/store.js';
import { PeerServer } from '../src/peer-server.js';
import {
    pairWithPeer,
    syncWithPeer,
    checkPeerDiffSummary,
} from '../src/peer-client.js';
import { createLocalApiHandler } from '../src/local-api.js';

function makeTempDir(t, prefix = 'sbsync-v05-') {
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

async function createPairedPair(t, nameA = 'Mellow Tiger', nameB = 'Banana Split') {
    const dataRootA = makeTempDir(t, 'sbsync-v05-a-');
    const dataRootB = makeTempDir(t, 'sbsync-v05-b-');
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

describe('Suite 7: v0.5 Ahead/Behind status, Auto-Backup toggle & Backup Scopes', () => {
    it('1. skips automatic pre-sync backups on both pull and push when autoBackup is false', async (t) => {
        const { devA, devB } = await createPairedPair(t);

        writeRelFile(devA.dataRoot, 'chats/Luna/ch1.jsonl', '{"mes":"v1 from A"}\n');
        writeRelFile(devB.dataRoot, 'chats/Luna/ch1.jsonl', '{"mes":"v1 on B"}\n');

        await devA.store.updateSettings({ autoBackup: false });
        await devB.store.updateSettings({ autoBackup: false });

        const pullRes = await syncWithPeer({ store: devB.store, peerId: devA.deviceId, strategy: 'seed-pull' });
        assert.equal(pullRes.summary.errors, 0);
        assert.equal(pullRes.summary.autoBackupEnabled, false);
        assert.equal(pullRes.summary.backupSnapshotId, null);
        assert.equal((await devB.store.listBackups()).length, 0);

        // Push from B -> A with A's autoBackup: false must also create 0 snapshots on A
        writeRelFile(devB.dataRoot, 'chats/Luna/ch1.jsonl', '{"mes":"v2 from B"}\n');
        const pushRes = await syncWithPeer({ store: devB.store, peerId: devA.deviceId });
        assert.equal(pushRes.summary.pushed, 1);
        assert.equal((await devA.store.listBackups()).length, 0);
    });

    it('2. filters both automatic and manual backups by backupScopes and reports accurate breakdown sizes', async (t) => {
        const { devA, devB } = await createPairedPair(t);

        writeRelFile(devA.dataRoot, 'chats/Luna/ep1.jsonl', '{"mes":"new chat"}\n');
        writeRelFile(devA.dataRoot, 'characters/Luna.png', Buffer.alloc(2048, 0x11));
        writeRelFile(devA.dataRoot, 'backgrounds/castle.jpg', Buffer.alloc(4096, 0x22));
        writeRelFile(devA.dataRoot, 'vectors/idx.json', '{"v":[1,2,3]}\n');
        writeRelFile(devA.dataRoot, 'worlds/Realm.json', '{"entries":[]}\n');

        writeRelFile(devB.dataRoot, 'chats/Luna/ep1.jsonl', '{"mes":"old chat"}\n');
        writeRelFile(devB.dataRoot, 'characters/Luna.png', Buffer.alloc(1024, 0x33));
        writeRelFile(devB.dataRoot, 'backgrounds/castle.jpg', Buffer.alloc(1024, 0x44));

        // Configure B to back up ONLY chats (exclude characters, settings, media)
        await devB.store.updateSettings({
            autoBackup: true,
            backupScopes: { chats: true, settings: false, characters: false, media: false },
        });

        const res = await syncWithPeer({ store: devB.store, peerId: devA.deviceId, strategy: 'seed-pull' });
        assert.ok(res.summary.backupSnapshotId);

        const backups = await devB.store.listBackups();
        assert.equal(backups.length, 1);
        // Only chats/Luna/ep1.jsonl should be backed up (characters/backgrounds/worlds/vectors skipped!)
        assert.equal(backups[0].overwrittenCount, 1);
        assert.equal(backups[0].createdCount, 0);
        assert.deepEqual(backups[0].samplePaths, ['chats/Luna/ep1.jsonl']);

        // Breakdown reports exact per-category counts & bytes
        const breakdown = await devB.store.getBackupScopeBreakdown();
        assert.equal(breakdown.chats.files, 1);
        assert.equal(breakdown.characters.files, 1);
        assert.equal(breakdown.characters.bytes, 2048);
        assert.equal(breakdown.settings.files, 1); // worlds/Realm.json
        assert.equal(breakdown.media.files, 2); // backgrounds/castle.jpg + vectors/idx.json

        // Manual backup respects custom scopes override
        const manual = await devB.store.createManualBackupSnapshot({
            label: 'Chats + Settings only',
            scopes: { chats: true, settings: true, characters: false, media: false },
        });
        assert.deepEqual(manual.overwritten, ['chats/Luna/ep1.jsonl', 'worlds/Realm.json']);
    });

    it('3. detects when a remote peer has newer chats via checkPeerDiffSummary and POST /peers/check without transferring files', async (t) => {
        const { devA, devB } = await createPairedPair(t, 'MachineA', 'MachineC');

        // Baseline sync so both match
        writeRelFile(devA.dataRoot, 'chats/Aria/c1.jsonl', '{"mes":"base"}\n');
        await syncWithPeer({ store: devB.store, peerId: devA.deviceId, strategy: 'seed-pull' });

        // MachineC (devB) advances 2 chats further!
        writeRelFile(devB.dataRoot, 'chats/Aria/c1.jsonl', '{"mes":"base"}\n{"mes":"moved ahead on C"}\n');
        writeRelFile(devB.dataRoot, 'chats/Aria/c2.jsonl', '{"mes":"brand new chat on C"}\n');

        const apiA = createLocalApiHandler({ getStore: () => devA.store, getPeerServer: () => devA.server });
        t.after(() => apiA.cleanup());

        // Check from MachineA via POST /peers/check
        const checkRes = await apiA('POST', '/peers/check', { peerId: devB.deviceId });
        assert.equal(checkRes.status, 200);
        const diff = checkRes.body.peerDiffs[devB.deviceId];
        assert.equal(diff.reachable, true);
        assert.equal(diff.aheadRemote, 2);
        assert.equal(diff.remoteChats, 2);
        assert.equal(diff.aheadLocal, 0);
        assert.equal(diff.conflicts, 0);
        assert.ok(diff.sampleRemote.includes('chats/Aria/c1.jsonl'));
        assert.ok(diff.sampleRemote.includes('chats/Aria/c2.jsonl'));

        // Verify check was strictly read-only (c2.jsonl NOT written to devA!)
        assert.equal(fs.existsSync(path.join(devA.dataRoot, 'chats/Aria/c2.jsonl')), false);

        // Status includes cached peerDiffs & backupBreakdown without leaking keys
        const st = await apiA('GET', '/status', {});
        assert.equal(st.status, 200);
        assert.equal(st.body.peerDiffs[devB.deviceId].remoteChats, 2);
        assert.ok(st.body.backupBreakdown && typeof st.body.backupBreakdown.chats.bytes === 'number');
        const raw = JSON.stringify(st.body);
        assert.equal(raw.includes('privateKey'), false);
        assert.equal(raw.includes('sessionKey'), false);

        // Once MachineA syncs, check reports up to date (0 ahead)!
        await syncWithPeer({ store: devA.store, peerId: devB.deviceId });
        const afterDiff = await checkPeerDiffSummary({ store: devA.store, peerId: devB.deviceId });
        assert.equal(afterDiff.reachable, true);
        assert.equal(afterDiff.aheadRemote, 0);
        assert.equal(afterDiff.aheadLocal, 0);

        // When MachineC goes offline, check reports reachable: false cleanly instead of throwing
        await devB.server.stop();
        const offlineDiff = await checkPeerDiffSummary({ store: devA.store, peerId: devB.deviceId });
        assert.equal(offlineDiff.reachable, false);
        assert.ok(offlineDiff.error);
    });
});
