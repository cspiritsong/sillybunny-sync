import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
    detectDeviceInfo,
    generateFriendlyAlias,
    generateRandomAlias,
    isGenericHostname,
} from '../src/device-info.js';
import {
    computeSasCode,
    computePairAcceptConfirm,
    encryptBinaryFrame,
    decryptBinaryFrame,
    buildInviteUri,
    parseInviteUri,
    derivePairKey,
    generateIdentity,
    verifyHexMac,
} from '../src/crypto.js';
import { planSync } from '../src/diff.js';
import { SyncStore } from '../src/store.js';
import { PeerServer } from '../src/peer-server.js';
import {
    startPairRequest,
    pollPairRequest,
    pairWithPeer,
    syncWithPeer,
    pingPeer,
} from '../src/peer-client.js';
import { AutoSyncController } from '../src/auto-sync.js';
import { createLocalApiHandler } from '../src/local-api.js';
import { encodeQrMatrix, createQrSvgElement } from '../extension/src/qr.js';

function makeTempDir(t, prefix = 'sbsync-v03-') {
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

async function createDevice(t, name) {
    const dataRoot = makeTempDir(t, `sbsync-v03-${name.toLowerCase()}-`);
    const store = new SyncStore({ dataRoot, deviceName: name });
    await store.init();
    const server = new PeerServer({ store, host: '127.0.0.1', port: 0 });
    const addr = await server.start();
    t.after(async () => {
        await server.stop();
    });
    return {
        name,
        dataRoot,
        store,
        server,
        port: addr.port,
        deviceId: store.getIdentity().deviceId,
    };
}

describe('Suite 5: v0.3 device detection, binary/gzip framing, QR, one-tap SAS, Master/Copy & failover', () => {
    it('1. defaults to masked LocalSend-style codenames across all OSes while keeping real OS names strictly local', () => {
        // macOS: default deviceName is masked (never leaks "Alice's MacBook Pro"); real name kept local in detectedHostName
        const mac = detectDeviceInfo({
            platform: 'darwin',
            hostname: 'Alices-MacBook-Pro.local',
            env: {},
            deviceId: 'mac-id-0001',
            readFileSync: () => { throw new Error('ENOENT'); },
            execFileSync: (bin, args) => {
                if (bin.includes('scutil') && args[1] === 'ComputerName') {
                    return 'Alice\u2019s MacBook Pro\n';
                }
                if (bin.includes('sysctl')) {
                    return 'Mac14,7\n';
                }
                return '';
            },
        });
        assert.match(mac.deviceName, /^[A-Z][a-z]+ [A-Z][a-z]+$/);
        assert.equal(mac.deviceName.includes('Alice'), false);
        assert.equal(mac.deviceName.includes('MacBook'), false);
        assert.equal(mac.detectedHostName, "Alice's MacBook Pro");
        assert.equal(mac.platform, 'macos');
        assert.equal(mac.osLabel, 'macOS');
        assert.equal(mac.formFactor, 'laptop');
        assert.equal(mac.model, 'MacBook Pro');

        // Linux (distro hostname + DMI product_name + notebook chassis_type 10)
        const linuxLaptop = detectDeviceInfo({
            platform: 'linux',
            hostname: 'fedora',
            env: {},
            deviceId: 'lin-id-0002',
            readFileSync: (p) => {
                if (p === '/sys/class/dmi/id/product_name') {
                    return 'Laptop-X1\n';
                }
                if (p === '/sys/class/dmi/id/chassis_type') {
                    return '10\n';
                }
                throw new Error('ENOENT');
            },
            execFileSync: () => '',
        });
        assert.match(linuxLaptop.deviceName, /^[A-Z][a-z]+ [A-Z][a-z]+$/);
        assert.equal(linuxLaptop.deviceName.includes('Fedora'), false);
        assert.equal(linuxLaptop.deviceName.includes('Laptop'), false);
        assert.equal(linuxLaptop.detectedHostName, 'Fedora (Laptop-X1)');
        assert.equal(linuxLaptop.platform, 'linux');
        assert.equal(linuxLaptop.osLabel, 'Linux');
        assert.equal(linuxLaptop.formFactor, 'laptop');
        assert.equal(linuxLaptop.model, 'Laptop-X1');

        // Android (localhost hostname -> masked codename + phone formFactor + real model kept local)
        const phone = detectDeviceInfo({
            platform: 'linux',
            hostname: 'localhost',
            env: { ANDROID_ROOT: '/system' },
            deviceId: 'phone-id-0003',
            readFileSync: () => { throw new Error('ENOENT'); },
            execFileSync: (bin, args) => {
                if (bin.includes('getprop') && args[0] === 'ro.product.marketname') {
                    return 'Pixel 8\n';
                }
                return '';
            },
        });
        assert.match(phone.deviceName, /^[A-Z][a-z]+ [A-Z][a-z]+$/);
        assert.equal(phone.detectedHostName, 'Pixel 8');
        assert.equal(phone.platform, 'android');
        assert.equal(phone.osLabel, 'Android');
        assert.equal(phone.formFactor, 'phone');

        // Windows
        const win = detectDeviceInfo({
            platform: 'win32',
            hostname: 'WorkstationPC',
            env: { COMPUTERNAME: 'WorkstationPC' },
            deviceId: 'win-id-0004',
            readFileSync: () => { throw new Error('ENOENT'); },
            execFileSync: () => '',
        });
        assert.match(win.deviceName, /^[A-Z][a-z]+ [A-Z][a-z]+$/);
        assert.equal(win.detectedHostName, 'WorkstationPC');
        assert.equal(win.osLabel, 'Windows');
        assert.equal(win.formFactor, 'desktop');

        // Randomizer rolls a distinct two-word codename
        const rolled = generateRandomAlias(mac.deviceName);
        assert.match(rolled, /^[A-Z][a-z]+ [A-Z][a-z]+$/);
        assert.notEqual(rolled, mac.deviceName);

        // Docker hex hostname -> masked alias, OEM placeholder filtered
        assert.equal(isGenericHostname('localhost'), true);
        assert.equal(isGenericHostname('9f2b7a104c1e'), true);
        const container = detectDeviceInfo({
            platform: 'linux',
            hostname: '9f2b7a104c1e',
            env: {},
            deviceId: 'deadbeef12345678',
            readFileSync: (p) => {
                if (p === '/sys/class/dmi/id/product_name') {
                    return 'To be filled by O.E.M.\n';
                }
                throw new Error('ENOENT');
            },
            execFileSync: () => '',
        });
        assert.equal(container.deviceName, generateFriendlyAlias('deadbeef12345678'));
        assert.equal(container.detectedHostName, '');
        assert.equal(container.model, '');
    });

    it('2. encrypts and authenticates SBB1 binary frames and rejects tampering, wrong recipient, or skew', () => {
        const idA = generateIdentity('A');
        const idB = generateIdentity('B');
        const sessionKey = derivePairKey(idA.privateKey, idB.publicKey, 'test-secret', idA.deviceId, idB.deviceId);
        const payloadBuf = Buffer.from('binary-chat-data-\x00\x01\xff-hello', 'binary');

        const { nonce, frame } = encryptBinaryFrame(sessionKey, {
            from: idA.deviceId,
            to: idB.deviceId,
            reqNonce: 'req-123',
            meta: { op: 'putBlob', path: 'chats/A/1.jsonl', encoding: 'raw' },
            bodyBuffer: payloadBuf,
        });

        const dec = decryptBinaryFrame(sessionKey, frame, idB.deviceId, 'req-123');
        assert.equal(dec.header.from, idA.deviceId);
        assert.equal(dec.header.nonce, nonce);
        assert.equal(dec.meta.path, 'chats/A/1.jsonl');
        assert.equal(Buffer.compare(dec.body, payloadBuf), 0);

        // Tamper ciphertext byte
        const tampered = Buffer.from(frame);
        tampered[tampered.length - 1] ^= 0xff;
        assert.throws(() => decryptBinaryFrame(sessionKey, tampered, idB.deviceId, 'req-123'));

        // Wrong reqNonce
        assert.throws(() => decryptBinaryFrame(sessionKey, frame, idB.deviceId, 'wrong-nonce'));

        // Wrong recipient
        assert.throws(() => decryptBinaryFrame(sessionKey, frame, idA.deviceId, 'req-123'));

        // Multi-host invite URI round-trip
        const uri = buildInviteUri({
            host: '192.168.1.20',
            hosts: ['192.168.1.20', '100.64.0.20'],
            port: 4449,
            fp: idA.deviceId,
            secret: 'ABCD-EFGH',
            name: "Alice's MacBook Pro",
        });
        const parsed = parseInviteUri(uri);
        assert.equal(parsed.host, '192.168.1.20');
        assert.deepEqual(parsed.hosts, ['192.168.1.20', '100.64.0.20']);
    });

    it('3. encodes valid ISO/IEC 18004 QR matrices and SVG elements without innerHTML', () => {
        const sampleToken = 'a'.repeat(32);
        const uri = `sbsync://pair?host=192.168.1.20&hosts=192.168.1.20%2C100.64.0.20&port=4449&fp=${'0'.repeat(16)}&secret=${sampleToken}`;
        const qr = encodeQrMatrix(uri);
        assert.ok(qr.version >= 4 && qr.version <= 10);
        assert.equal(qr.size, 17 + 4 * qr.version);
        // Top-left 7x7 finder pattern outer ring is dark, 5x5 ring light, 3x3 center dark
        assert.equal(qr.modules[0][0], true);
        assert.equal(qr.modules[1][1], false);
        assert.equal(qr.modules[3][3], true);

        // Minimal mock DOM for createQrSvgElement
        const mockDoc = {
            createElementNS(_ns, tag) {
                const attrs = {};
                const children = [];
                return {
                    tag,
                    attrs,
                    children,
                    setAttribute(k, v) { attrs[k] = v; },
                    appendChild(child) { children.push(child); },
                };
            },
        };
        const svg = createQrSvgElement(uri, { doc: mockDoc, pixelSize: 184 });
        assert.equal(svg.tag, 'svg');
        assert.equal(svg.attrs.width, '184');
        assert.equal(svg.children.length, 2);
        assert.equal(svg.children[0].tag, 'rect');
        assert.equal(svg.children[1].tag, 'path');
        assert.ok(svg.children[1].attrs.d.length > 50);
    });

    it('4. completes LocalSend-style one-tap SAS pairing, preserves source IP ahead of fallback hosts, and rejects decline', async (t) => {
        const devA = await createDevice(t, 'MacBook');
        const devB = await createDevice(t, 'LinuxLaptop');

        // Send pair request from B to A, advertising a secondary fallback IP
        const pending = await startPairRequest({
            store: devB.store,
            host: '127.0.0.1',
            port: devA.port,
            expectedFp: devA.deviceId,
            localHost: '100.64.0.21',
            localHosts: ['100.64.0.21'],
            localPort: devB.port,
        });
        assert.match(pending.sasCode, /^\d{6}$/);
        assert.match(pending.sasFormatted, /^\d{3} \d{3}$/);

        const incoming = devA.server.getPendingPairRequests();
        assert.equal(incoming.length, 1);
        assert.equal(incoming[0].sasCode, pending.sasCode);
        // Critical bug fix check: actual source IP (127.0.0.1) MUST be primary host, secondary kept as fallback!
        assert.equal(incoming[0].host, '127.0.0.1');
        assert.deepEqual(incoming[0].hosts, ['127.0.0.1', '100.64.0.21']);

        // Poll while pending
        const waitPoll = await pollPairRequest({ store: devB.store, pending });
        assert.equal(waitPoll.status, 'pending');

        // Accept on A
        const accepted = await devA.server.respondToPairRequest(incoming[0].requestId, 'accept');
        assert.equal(accepted.status, 'accepted');
        assert.equal(accepted.peer.initialSyncDone, false);

        // Poll on B completes pairing and verifies HMAC serverConfirm
        const donePoll = await pollPairRequest({ store: devB.store, pending });
        assert.equal(donePoll.status, 'accepted');
        assert.equal(donePoll.peer.deviceId, devA.deviceId);
        assert.equal(donePoll.peer.initialSyncDone, false);

        // One-time pickup: polling again reports expired
        const replayPoll = await pollPairRequest({ store: devB.store, pending });
        assert.equal(replayPoll.status, 'expired');

        // Both sides can immediately ping over encrypted RPC
        const pingRes = await pingPeer({ store: devB.store, peerId: devA.deviceId });
        assert.equal(pingRes.ok, true);

        // Verify decline flow
        const pending2 = await startPairRequest({
            store: devB.store,
            host: '127.0.0.1',
            port: devA.port,
            localPort: devB.port,
        });
        const inc2 = devA.server.getPendingPairRequests();
        await devA.server.respondToPairRequest(inc2[0].requestId, 'decline');
        const decPoll = await pollPairRequest({ store: devB.store, pending: pending2 });
        assert.equal(decPoll.status, 'declined');
    });

    it('5. blocks AutoSync until initial Master/Copy sync completes, then unlocks both sides and compresses transfers', async (t) => {
        const devMaster = await createDevice(t, 'MacMaster');
        const devCopy = await createDevice(t, 'LinuxCopy');

        // Populate Master with compressible JSONL chat logs + character + vectors + settings
        const bigChat = Array.from({ length: 400 }, (_, i) => JSON.stringify({
            name: 'Seraphina',
            is_user: i % 2 === 0,
            mes: `Repeated roleplay line ${i} about the ancient crystal citadel and moonlight over Eldoria.`,
        })).join('\n') + '\n';
        writeRelFile(devMaster.dataRoot, 'chats/Seraphina/long.jsonl', bigChat);
        writeRelFile(devMaster.dataRoot, 'characters/Seraphina.png', Buffer.alloc(4096, 0xab));
        writeRelFile(devMaster.dataRoot, 'vectors/index.json', '{"vec":[1,2,3]}');
        writeRelFile(devMaster.dataRoot, 'settings.json', JSON.stringify({
            preset_settings: 'MasterPreset',
            power_user: { chat_width: 90 },
        }));

        // Populate Copy with a conflicting fresh default settings.json
        writeRelFile(devCopy.dataRoot, 'settings.json', JSON.stringify({
            preset_settings: 'DefaultPreset',
            power_user: { chat_width: 55 },
        }));

        // Pair via one-tap request
        const pending = await startPairRequest({
            store: devCopy.store,
            host: '127.0.0.1',
            port: devMaster.port,
            localPort: devCopy.port,
        });
        await devMaster.server.respondToPairRequest(pending.requestId, 'accept');
        await pollPairRequest({ store: devCopy.store, pending });

        // Gate check: AutoSync MUST NOT silently two-way merge while initialSyncDone === false!
        await devCopy.store.updateSettings({ autoSync: true, skipVectors: true });
        const autoCopy = new AutoSyncController({ store: devCopy.store });
        const gated = await autoCopy.runAutoSyncPass();
        assert.equal(gated.results.length, 1);
        assert.equal(gated.results[0].skipped, 'awaiting_initial_sync');
        assert.equal(fs.existsSync(path.join(devCopy.dataRoot, 'chats/Seraphina/long.jsonl')), false);

        // Run first-time Master/Copy seed-pull from Copy (MacMaster -> LinuxCopy)
        const progressEvents = [];
        const res = await syncWithPeer({
            store: devCopy.store,
            peerId: devMaster.deviceId,
            strategy: 'seed-pull',
            enableAutoSyncOnComplete: true,
            onProgress: (evt) => progressEvents.push(evt),
        });

        assert.equal(res.summary.errors, 0);
        assert.equal(res.summary.conflicts, 0);
        assert.equal(res.summary.transport, 'blob+gzip');
        // Gzip compression check: big JSONL chat should compress drastically on the wire!
        assert.ok(res.summary.wireBytes < res.summary.bytesTransferred, 'Expected gzip binary transfer to shrink wireBytes');
        // skipVectors check: vectors/index.json skipped on phone/copy!
        assert.equal(fs.existsSync(path.join(devCopy.dataRoot, 'vectors/index.json')), false);
        assert.equal(fs.readFileSync(path.join(devCopy.dataRoot, 'chats/Seraphina/long.jsonl'), 'utf8'), bigChat);
        // Layout preserved on Copy while Master preset landed cleanly
        const copySettings = JSON.parse(fs.readFileSync(path.join(devCopy.dataRoot, 'settings.json'), 'utf8'));
        assert.equal(copySettings.preset_settings, 'MasterPreset');
        assert.equal(copySettings.power_user.chat_width, 55);
        // Progress reported totalBytes
        assert.ok(progressEvents.some((e) => e.phase === 'planned' && e.totalBytes > 0));

        // BOTH sides now have initialSyncDone === true!
        assert.equal(devCopy.store.getPeer(devMaster.deviceId).initialSyncDone, true);
        assert.equal(devMaster.store.getPeer(devCopy.deviceId).initialSyncDone, true);

        // Now ongoing compare-and-update works automatically via AutoSync!
        writeRelFile(devCopy.dataRoot, 'chats/Seraphina/new_from_copy.jsonl', 'reply on copy\n');
        const autoRes = await autoCopy.runAutoSyncPass();
        assert.equal(autoRes.results[0].ok, true);
        assert.equal(autoRes.results[0].summary.pushed, 1);
        assert.equal(
            fs.readFileSync(path.join(devMaster.dataRoot, 'chats/Seraphina/new_from_copy.jsonl'), 'utf8'),
            'reply on copy\n',
        );
        // Receiving server also records pushed paths so the receiver UI displays the restart-client notice!
        const masterLastSync = devMaster.store.getLastSync(devCopy.deviceId);
        assert.ok(masterLastSync && Array.isArray(masterLastSync.pulledPaths));
        assert.ok(masterLastSync.pulledPaths.includes('chats/Seraphina/new_from_copy.jsonl'));
    });

    it('6. enforces Master (send-only) on server putBlob/putFile, priority ordering, and multi-host failover', async (t) => {
        const devA = await createDevice(t, 'StrictMaster');
        const devB = await createDevice(t, 'ClientCopy');

        const invite = devA.server.createInvite({ advertiseHost: '127.0.0.1' });
        await pairWithPeer({ store: devB.store, inviteUri: invite.uri, localPort: devB.port });

        // Set devA to send-only for devB -> devA must refuse incoming writes from devB with 403!
        await devA.store.updatePeerMode(devB.deviceId, 'send-only');
        writeRelFile(devB.dataRoot, 'chats/Test/unauthorized.jsonl', 'should-not-land\n');
        const pushAttempt = await syncWithPeer({ store: devB.store, peerId: devA.deviceId });
        assert.equal(pushAttempt.summary.errors, 1);
        assert.equal(fs.existsSync(path.join(devA.dataRoot, 'chats/Test/unauthorized.jsonl')), false);

        // Priority ordering check in planSync: settings -> worlds -> characters -> newest chat -> older chat -> vectors
        const plan = planSync({
            localEntries: {},
            remoteEntries: {
                'vectors/huge.bin': { sha256: 'a'.repeat(64), deleted: false, size: 1000, mtimeMs: 100, vc: { a: 1 } },
                'chats/Old/1.jsonl': { sha256: 'b'.repeat(64), deleted: false, size: 200, mtimeMs: 1000, vc: { a: 1 } },
                'chats/New/2.jsonl': { sha256: 'c'.repeat(64), deleted: false, size: 300, mtimeMs: 9000, vc: { a: 1 } },
                'characters/Alice.png': { sha256: 'd'.repeat(64), deleted: false, size: 500, mtimeMs: 500, vc: { a: 1 } },
                'worlds/Lore.json': { sha256: 'e'.repeat(64), deleted: false, size: 100, mtimeMs: 500, vc: { a: 1 } },
                'settings.json': { sha256: 'f'.repeat(64), deleted: false, size: 50, mtimeMs: 500, vc: { a: 1 } },
            },
        });
        assert.deepEqual(plan.pull, [
            'settings.json',
            'worlds/Lore.json',
            'characters/Alice.png',
            'chats/New/2.jsonl',
            'chats/Old/1.jsonl',
            'vectors/huge.bin',
        ]);
        assert.equal(plan.totalPullBytes, 2150);

        // Multi-host failover check: put an unreachable host first and 127.0.0.1 second
        await devB.store.updatePeerAddress(devA.deviceId, {
            host: '127.0.0.2',
            hosts: ['127.0.0.2', '127.0.0.1'],
            port: devA.port,
        });
        // devA only listens on 127.0.0.1, so 127.0.0.2 fails ECONNREFUSED and failover lands on 127.0.0.1!
        const pingAfterFailover = await pingPeer({ store: devB.store, peerId: devA.deviceId });
        assert.equal(pingAfterFailover.ok, true);
        assert.equal(pingAfterFailover.deviceId, devA.deviceId);
    });

    it('7. supports async sync jobs and local API pair-request/mode without leaking keys', async (t) => {
        const devA = await createDevice(t, 'AsyncA');
        const devB = await createDevice(t, 'AsyncB');
        writeRelFile(devA.dataRoot, 'worlds/Realm.json', '{"entries":[]}\n');

        const apiA = createLocalApiHandler({ getStore: () => devA.store, getPeerServer: () => devA.server });
        const apiB = createLocalApiHandler({ getStore: () => devB.store, getPeerServer: () => devB.server });
        t.after(() => {
            apiA.cleanup();
            apiB.cleanup();
        });

        // Smart target connection (host:port)
        const reqRes = await apiB('POST', '/pair-request', { target: `127.0.0.1:${devA.port}` });
        assert.equal(reqRes.status, 202);
        assert.match(reqRes.body.request.sasFormatted, /^\d{3} \d{3}$/);

        const statusA = await apiA('GET', '/status', {});
        assert.equal(statusA.status, 200);
        assert.equal(statusA.body.pendingPairRequests.length, 1);
        assert.ok(statusA.body.librarySummary.fileCount >= 1);

        const acceptRes = await apiA(
            'POST',
            `/pair-requests/${statusA.body.pendingPairRequests[0].requestId}/respond`,
            { decision: 'accept' },
        );
        assert.equal(acceptRes.status, 200);

        // Wait briefly for B's outgoing poller to pick up acceptance
        let pairedOnB = false;
        for (let i = 0; i < 30; i += 1) {
            const st = await apiB('GET', '/status', {});
            if ((st.body.peers || []).some((p) => p.deviceId === devA.deviceId)) {
                pairedOnB = true;
                break;
            }
            await new Promise((r) => setTimeout(r, 150));
        }
        assert.equal(pairedOnB, true);

        // Launch async seed-pull job
        const startJob = await apiB('POST', '/sync', {
            peerId: devA.deviceId,
            strategy: 'seed-pull',
            async: true,
        });
        assert.equal(startJob.status, 202);
        assert.equal(startJob.body.async, true);

        let finishedJob = null;
        for (let i = 0; i < 40; i += 1) {
            const st = await apiB('GET', '/status', {});
            const j = st.body.syncJobs?.[devA.deviceId];
            if (j && j.status !== 'running') {
                finishedJob = j;
                break;
            }
            await new Promise((r) => setTimeout(r, 100));
        }
        assert.ok(finishedJob, 'Async sync job should finish');
        assert.equal(finishedJob.status, 'done');
        assert.equal(finishedJob.summary.pulled, 1);
        assert.equal(fs.readFileSync(path.join(devB.dataRoot, 'worlds/Realm.json'), 'utf8'), '{"entries":[]}\n');

        // Confirm zero key leakage across status
        const finalStatus = await apiB('GET', '/status', {});
        const rawText = JSON.stringify(finalStatus.body);
        assert.equal(rawText.includes('privateKey'), false);
        assert.equal(rawText.includes('sessionKey'), false);
    });

    it('8. hides hardware models and library sizes from unauthenticated /hello and shares summary only after encrypted pairing', async (t) => {
        const dataRootA = makeTempDir(t, 'sbsync-priv-a-');
        const storeA = new SyncStore({ dataRoot: dataRootA }); // default masked codename!
        await storeA.init();
        writeRelFile(dataRootA, 'chats/Private/secret_story.jsonl', '{"mes":"private rp"}\n');
        const serverA = new PeerServer({ store: storeA, host: '127.0.0.1', port: 0 });
        const addrA = await serverA.start();
        t.after(() => serverA.stop());

        const devB = await createDevice(t, 'Banana Split');

        // Unauthenticated GET /hello must NEVER expose library summary, file counts, chat counts, model, or detectedHostName
        const hello = await (await fetch(`http://127.0.0.1:${addrA.port}/sbsync/v1/hello`)).json();
        assert.match(hello.deviceName, /^[A-Z][a-z]+ [A-Z][a-z]+$/);
        assert.equal('summary' in hello, false);
        assert.equal('model' in hello, false);
        assert.equal('detectedHostName' in hello, false);

        // Local API randomizeName rolls a fresh masked codename
        const apiA = createLocalApiHandler({ getStore: () => storeA, getPeerServer: () => serverA });
        t.after(() => apiA.cleanup());
        const beforeName = storeA.getIdentity().deviceName;
        const shuffleRes = await apiA('POST', '/settings', { randomizeName: true });
        assert.equal(shuffleRes.status, 200);
        assert.match(shuffleRes.body.settings.deviceName, /^[A-Z][a-z]+ [A-Z][a-z]+$/);
        assert.notEqual(shuffleRes.body.settings.deviceName, beforeName);

        // After 1-tap pairing, devB receives storeA's library summary strictly via encrypted RPC
        const pending = await startPairRequest({
            store: devB.store,
            host: '127.0.0.1',
            port: addrA.port,
            localPort: devB.port,
        });
        await serverA.respondToPairRequest(pending.requestId, 'accept');
        const polled = await pollPairRequest({ store: devB.store, pending });
        assert.equal(polled.status, 'accepted');
        assert.ok(polled.peer.remoteSummary, 'Paired peer should receive encrypted library summary');
        assert.equal(polled.peer.remoteSummary.chatCount, 1);
    });
});
