import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { describe, it } from 'node:test';

import { sha256Hex, sha256Bytes } from '../extension/src/sha256.js';
import {
    BUNDLE_FORMAT,
    createSimpleZip,
    exportLibraryBundle,
    hashChatContent,
    hashNormalizedChatJsonl,
    importLibraryBundle,
    normalizeChatJsonlForHash,
    normalizeChatRecordsForHash,
    planBundleImport,
    readSimpleZip,
    sanitizeChatFileName,
    validateBundleManifest,
    validateBundlePath,
} from '../extension/src/bundle-engine.js';

function nodeSha256(input) {
    return crypto.createHash('sha256').update(input).digest('hex');
}

function makeChatHeader({
    userName = 'You',
    charName = 'Seraphina',
    createDate = '2026-12-22@00h00m00s',
    integrity = 'slug-1',
    chatIdHash = 'hash-1',
    variables = {},
    extraMeta = {},
} = {}) {
    return {
        user_name: userName,
        character_name: charName,
        create_date: createDate,
        chat_metadata: {
            integrity,
            chat_id_hash: chatIdHash,
            variables,
            ...extraMeta,
        },
    };
}

function makeMsg(index, text, extra = {}) {
    return {
        name: index % 2 === 1 ? 'Seraphina' : 'You',
        is_user: index % 2 === 0,
        is_system: false,
        send_date: `2026-12-22T00:00:${String(index).padStart(2, '0')}.000Z`,
        mes: text,
        extra,
    };
}

function toJsonl(records) {
    return records.map((r) => JSON.stringify(r)).join('\n');
}

function createMockSillyBunnyServer({
    csrfToken = 'test-csrf-token-123',
    initialCards = [],
    initialChats = {},
} = {}) {
    // cards: Map<avatar, { avatar, name, bytes: Uint8Array }>
    const cards = new Map();
    for (const c of initialCards) {
        cards.set(c.avatar, {
            avatar: c.avatar,
            name: c.name || c.avatar.replace(/\.png$/i, ''),
            bytes: new Uint8Array(c.bytes),
        });
    }

    // chats: Map<avatar, Map<fileNameWithJsonl, string>>
    const chats = new Map();
    for (const [avatar, mapObj] of Object.entries(initialChats)) {
        const inner = new Map();
        for (const [fileName, text] of Object.entries(mapObj)) {
            inner.set(fileName.endsWith('.jsonl') ? fileName : `${fileName}.jsonl`, text);
        }
        chats.set(avatar, inner);
    }

    let importSeq = 0;
    let slugSeq = 0;
    const requests = [];
    const writeCalls = [];
    const hooks = {
        beforeChatSave: null,
        beforePreWriteGet: null,
    };

    const getHeaders = (json = false) => {
        const h = { 'X-CSRF-Token': csrfToken };
        if (json) {
            h['Content-Type'] = 'application/json';
        }
        return h;
    };

    const jsonResponse = (status, data) => new Response(JSON.stringify(data), {
        status,
        headers: { 'Content-Type': 'application/json' },
    });

    const bytesResponse = (status, bytes) => new Response(bytes, {
        status,
        headers: { 'Content-Type': 'application/octet-stream' },
    });

    const fetchFn = async (url, init = {}) => {
        const reqHeaders = init.headers || {};
        const token = reqHeaders['X-CSRF-Token'] || reqHeaders['x-csrf-token'];
        if (token !== csrfToken) {
            return jsonResponse(403, { error: 'Forbidden: missing or invalid CSRF token' });
        }

        let bodyObj = null;
        if (typeof init.body === 'string') {
            bodyObj = JSON.parse(init.body);
        }
        requests.push({ url, method: init.method || 'GET', isFormData: init.body instanceof FormData, body: bodyObj });

        if (url === '/api/characters/all') {
            const list = Array.from(cards.values()).map((c) => ({
                avatar: c.avatar,
                name: c.name,
            }));
            return jsonResponse(200, list);
        }

        if (url === '/api/characters/export') {
            const card = cards.get(bodyObj.avatar_url);
            if (!card) {
                return new Response('', { status: 404 });
            }
            // Simulate deterministic SillyBunny character export bytes.
            return bytesResponse(200, card.bytes);
        }

        if (url === '/api/characters/import') {
            writeCalls.push({ url, isFormData: true });
            const form = init.body;
            const preserved = form.get('preserved_name');
            if (preserved) {
                throw new Error('Test invariant violated: preserved_name must NEVER be sent!');
            }
            const file = form.get('avatar');
            const origName = file.name || 'Imported.png';
            const stemBase = origName.replace(/\.[^.]+$/, '');
            let stem = stemBase;
            let suffix = 1;
            while (cards.has(`${stem}.png`)) {
                stem = `${stemBase}${suffix}`;
                suffix += 1;
            }
            const bytes = new Uint8Array(await file.arrayBuffer());
            cards.set(`${stem}.png`, { avatar: `${stem}.png`, name: stemBase, bytes });
            return jsonResponse(200, { file_name: stem });
        }

        if (url === '/api/characters/chats') {
            const inner = chats.get(bodyObj.avatar_url);
            if (!inner) {
                // Real SillyBunny returns 200 { error: true } when character has no chat dir yet.
                return jsonResponse(200, { error: true });
            }
            const list = Array.from(inner.keys()).map((fileName) => ({
                file_name: fileName,
                file_id: fileName.replace(/\.jsonl$/i, ''),
                last_mes: Date.now(),
            }));
            return jsonResponse(200, list);
        }

        if (url === '/api/chats/export') {
            const inner = chats.get(bodyObj.avatar_url);
            const raw = inner?.get(bodyObj.file);
            if (raw === undefined) {
                return jsonResponse(404, { message: 'Not found' });
            }
            return jsonResponse(200, { message: 'ok', result: raw });
        }

        if (url === '/api/chats/get') {
            if (hooks.beforePreWriteGet) {
                await hooks.beforePreWriteGet(bodyObj, { cards, chats });
            }
            const inner = chats.get(bodyObj.avatar_url);
            const fileName = `${bodyObj.file_name}.jsonl`;
            const raw = inner?.get(fileName);
            if (raw === undefined) {
                return jsonResponse(200, []);
            }
            const records = raw.trim().split('\n').map((l) => JSON.parse(l));
            return jsonResponse(200, records);
        }

        if (url === '/api/chats/save') {
            writeCalls.push({ url, body: bodyObj });
            if (bodyObj.force === true) {
                throw new Error('Test invariant violated: force: true must NEVER be sent!');
            }
            if (hooks.beforeChatSave) {
                await hooks.beforeChatSave(bodyObj, { cards, chats });
            }
            let inner = chats.get(bodyObj.avatar_url);
            if (!inner) {
                inner = new Map();
                chats.set(bodyObj.avatar_url, inner);
            }
            const fileName = `${bodyObj.file_name}.jsonl`;
            const existingRaw = inner.get(fileName);
            const incoming = bodyObj.chat;
            if (existingRaw !== undefined) {
                const existingRecords = existingRaw.trim().split('\n').map((l) => JSON.parse(l));
                const existingSlug = existingRecords[0]?.chat_metadata?.integrity;
                const incomingSlug = incoming[0]?.chat_metadata?.integrity;
                if (existingSlug && incomingSlug !== existingSlug) {
                    return jsonResponse(400, { error: 'integrity' });
                }
                if (existingRecords.length > 5 && incoming.length < existingRecords.length * 0.5) {
                    return jsonResponse(409, { error: 'destructive', reason: 'shrink' });
                }
            }
            slugSeq += 1;
            const newSlug = `srv-slug-${slugSeq}`;
            const saved = JSON.parse(JSON.stringify(incoming));
            saved[0].chat_metadata = { ...(saved[0].chat_metadata || {}), integrity: newSlug };
            inner.set(fileName, toJsonl(saved));
            return jsonResponse(200, { ok: true, integrity: newSlug });
        }

        if (url === '/api/chats/import') {
            writeCalls.push({ url, isFormData: true });
            const form = init.body;
            const avatarUrl = form.get('avatar_url');
            const charName = form.get('character_name') || 'Character';
            const file = form.get('avatar');
            const rawText = await file.text();
            importSeq += 1;
            const chosenName = `${charName} - 2026-12-22@00h00m${String(importSeq).padStart(2, '0')}s000ms imported.jsonl`;
            let inner = chats.get(avatarUrl);
            if (!inner) {
                inner = new Map();
                chats.set(avatarUrl, inner);
            }
            inner.set(chosenName, rawText);
            return jsonResponse(200, { res: true, fileNames: [chosenName] });
        }

        return jsonResponse(404, { error: `Unknown route ${url}` });
    };

    return {
        fetchFn,
        getHeaders,
        cards,
        chats,
        requests,
        writeCalls,
        hooks,
    };
}

describe('sha256 pure-JS implementation', () => {
    it('matches Node crypto.createHash("sha256") on empty, short, boundary, UTF-8, and binary inputs', () => {
        const textCases = [
            '',
            'a',
            'abc',
            'message digest',
            'a'.repeat(55),
            'a'.repeat(56),
            'a'.repeat(63),
            'a'.repeat(64),
            'a'.repeat(65),
            'a'.repeat(128),
            'a'.repeat(129),
            'a'.repeat(4096),
            '🐰✨ SillyBunny LAN sync — 你好世界 café 🚀',
        ];
        for (const text of textCases) {
            assert.equal(sha256Hex(text), nodeSha256(Buffer.from(text, 'utf8')), `Failed for length=${text.length}`);
        }

        // Binary buffers & sliced views
        const binary = new Uint8Array(300);
        for (let i = 0; i < binary.length; i++) {
            binary[i] = (i * 131 + 17) & 0xff;
        }
        assert.equal(sha256Hex(binary), nodeSha256(binary));
        assert.equal(sha256Hex(binary.buffer), nodeSha256(binary));

        const subView = binary.subarray(19, 211);
        assert.equal(sha256Hex(subView), nodeSha256(subView));
        assert.equal(sha256Bytes(subView).byteLength, 32);
    });
});

describe('chat normalization & path sanitization', () => {
    it('hashes identical chats with different integrity slugs, outer wrappers, key order, and BOM/CRLF equal', () => {
        const chatDeviceA = '\uFEFF' + [
            JSON.stringify({
                user_name: 'Alice',
                character_name: 'Seraphina',
                create_date: '2026-12-19@10h00m00s',
                chat_metadata: {
                    integrity: 'slug-device-a-1111',
                    chat_id_hash: 'hash-aaa',
                    variables: {},
                    customExt: { z: 2, a: 1 },
                },
            }),
            JSON.stringify({ mes: 'Hello!', is_user: true, name: 'Alice', extra: { b: 2, a: 1 } }),
            JSON.stringify({ name: 'Seraphina', is_user: false, mes: 'Hi there!', extra: {} }),
        ].join('\r\n') + '\r\n\r\n';

        const chatDeviceB = [
            JSON.stringify({
                chat_metadata: {
                    customExt: { a: 1, z: 2 },
                    integrity: 'slug-device-b-9999',
                    chat_id_hash: 'hash-bbb',
                },
                create_date: '2026-12-20@15h30m00s',
                character_name: 'Seraphina (Renamed)',
                user_name: 'Bob',
            }),
            JSON.stringify({ extra: { a: 1, b: 2 }, name: 'Alice', mes: 'Hello!', is_user: true }),
            JSON.stringify({ extra: {}, mes: 'Hi there!', is_user: false, name: 'Seraphina' }),
        ].join('\n');

        assert.equal(normalizeChatJsonlForHash(chatDeviceA), normalizeChatJsonlForHash(chatDeviceB));
        assert.equal(hashNormalizedChatJsonl(chatDeviceA), hashNormalizedChatJsonl(chatDeviceB));

        // Parsed record array from /api/chats/get hashes identically to raw JSONL from /api/chats/export
        const recordsB = chatDeviceB.split('\n').map((l) => JSON.parse(l));
        assert.equal(sha256Hex(normalizeChatRecordsForHash(recordsB)), hashNormalizedChatJsonl(chatDeviceA));

        // Unknown header metadata fields and genuine message edits DO change the hash
        const editedMessage = chatDeviceB.replace('Hi there!', 'Hi there!!');
        assert.notEqual(hashNormalizedChatJsonl(editedMessage), hashNormalizedChatJsonl(chatDeviceA));

        const editedUnknownMeta = chatDeviceB.replace('"z": 2', '"z": 3').replace('"z":2', '"z":3');
        assert.notEqual(hashNormalizedChatJsonl(editedUnknownMeta), hashNormalizedChatJsonl(chatDeviceA));
    });

    it('falls back to raw UTF-8 hash for malformed or non-JSONL inputs', () => {
        const malformed = 'not valid json\n{"mes":"hi"}\n';
        assert.equal(normalizeChatJsonlForHash(malformed), malformed);
        assert.equal(hashNormalizedChatJsonl(malformed), nodeSha256(malformed));

        const missingHeader = '{"random":123}\n{"mes":"hi"}\n';
        assert.equal(normalizeChatJsonlForHash(missingHeader), missingHeader);
        assert.equal(hashNormalizedChatJsonl(missingHeader), nodeSha256(missingHeader));

        const info = hashChatContent(malformed);
        assert.equal(info.isValidJsonl, false);
        assert.equal(info.rawSha256, nodeSha256(malformed));
        assert.equal(info.normalizedSha256, info.rawSha256);
    });

    it('sanitizes chat filenames and rejects path traversal, control chars, and Windows reserved names', () => {
        assert.equal(sanitizeChatFileName('sync-a.jsonl'), 'sync-a');
        assert.equal(sanitizeChatFileName('sync-a.JSONL'), 'sync-a');
        assert.equal(sanitizeChatFileName('Seraphina - 2026-12-22@01h00m00s'), 'Seraphina - 2026-12-22@01h00m00s');

        for (const bad of ['../evil', 'a/b', 'a\\b', 'CON', 'con.jsonl', 'PRN', 'AUX', 'NUL', 'COM1', 'LPT9', 'x\x00y', 'bad.', '.', '..', '', 'x'.repeat(250)]) {
            assert.throws(() => sanitizeChatFileName(bad), /Invalid chat file name/, `Expected rejection for "${bad}"`);
        }

        assert.equal(validateBundlePath('cards/Seraphina.png'), 'cards/Seraphina.png');
        assert.equal(validateBundlePath('chats/Seraphina.png/chat 1.jsonl'), 'chats/Seraphina.png/chat 1.jsonl');

        for (const badPath of ['/etc/passwd', 'C:\\foo', 'cards/../secrets.json', 'chats/CON/a.jsonl', 'chats//a.jsonl', 'cards/a\\b.png', 'cards/bad\x01.png']) {
            assert.throws(() => validateBundlePath(badPath), /Invalid/, `Expected path rejection for "${badPath}"`);
        }
    });
});

describe('simple ZIP writer and reader', () => {
    it('round-trips binary and UTF-8 entries cleanly', () => {
        const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4]);
        const chatBytes = new TextEncoder().encode('{"chat_metadata":{}}\n{"mes":"こんにちは 🐰"}\n');
        const zipBytes = createSimpleZip([
            ['manifest.json', '{"format":"sbsync-bundle/1"}'],
            ['cards/Seraphina 🐰.png', pngBytes],
            ['chats/Seraphina 🐰.png/ep1.jsonl', chatBytes],
        ]);

        const extracted = readSimpleZip(zipBytes);
        assert.equal(extracted.size, 3);
        assert.deepEqual(extracted.get('cards/Seraphina 🐰.png'), pngBytes);
        assert.deepEqual(extracted.get('chats/Seraphina 🐰.png/ep1.jsonl'), chatBytes);
    });

    it('rejects corrupt, truncated, CRC-tampered, traversal, and symlink ZIP archives', () => {
        const zipBytes = createSimpleZip([
            ['manifest.json', '{"ok":true}'],
            ['cards/Test.png', new Uint8Array([1, 2, 3, 4, 5])],
        ]);

        // Truncated archive
        assert.throws(() => readSimpleZip(zipBytes.subarray(0, zipBytes.length - 10)), /Corrupt ZIP/);

        // Bit-flip in payload -> CRC mismatch
        const tampered = new Uint8Array(zipBytes);
        tampered[45] ^= 0xff;
        assert.throws(() => readSimpleZip(tampered), /CRC-32 mismatch/);

        // Hand-craft a ZIP with a symlink (externalAttr Unix mode 0o120777)
        const symlinkZip = new Uint8Array(zipBytes);
        const view = new DataView(symlinkZip.buffer);
        // Find Central Directory signature 0x02014b50
        let cdOff = -1;
        for (let i = 0; i <= symlinkZip.length - 46; i++) {
            if (view.getUint32(i, true) === 0x02014b50) {
                cdOff = i;
                break;
            }
        }
        assert.ok(cdOff > 0);
        view.setUint32(cdOff + 38, (0o120777 << 16) >>> 0, true);
        assert.throws(() => readSimpleZip(symlinkZip), /symbolic links are not allowed/);

        // Hand-craft a ZIP with path traversal entry name (`../evil.txt` same length as `cards/a.p`)
        const travZip = createSimpleZip([['cards/aaa.png', new Uint8Array([9, 9])]]);
        const travStr = new TextEncoder().encode('../evil12.png');
        // Replace both local header name and CD name occurrences
        for (let i = 0; i <= travZip.length - travStr.length; i++) {
            const slice = new TextDecoder().decode(travZip.subarray(i, i + travStr.length));
            if (slice === 'cards/aaa.png') {
                travZip.set(travStr, i);
            }
        }
        assert.throws(() => readSimpleZip(travZip), /path traversal/);
    });
});

describe('planBundleImport pure 3-way merge planner', () => {
    const cardHashA = nodeSha256('card-a-v1');
    const cardHashB = nodeSha256('card-b-different');
    const chatH1 = hashNormalizedChatJsonl(toJsonl([makeChatHeader({ integrity: 's1' }), makeMsg(1, 'hi')]));
    const chatH2 = hashNormalizedChatJsonl(toJsonl([makeChatHeader({ integrity: 's2' }), makeMsg(1, 'hi'), makeMsg(2, 'next')]));
    const chatH3 = hashNormalizedChatJsonl(toJsonl([makeChatHeader({ integrity: 's3' }), makeMsg(1, 'hi'), makeMsg(2, 'other edit')]));

    const bundleManifest = {
        format: BUNDLE_FORMAT,
        sourceDeviceId: 'dev-a',
        sourceDeviceName: 'Phone',
        createdAt: '2026-12-22T00:00:00.000Z',
        cards: [
            { avatar: 'NewChar.png', name: 'NewChar', sha256: cardHashA, filePath: 'cards/NewChar.png', size: 9 },
            { avatar: 'SameChar.png', name: 'SameChar', sha256: cardHashA, filePath: 'cards/SameChar.png', size: 9 },
            { avatar: 'ConflictChar.png', name: 'ConflictChar', sha256: cardHashB, filePath: 'cards/ConflictChar.png', size: 16 },
        ],
        chats: [
            { characterAvatar: 'NewChar.png', characterName: 'NewChar', fileName: 'c1.jsonl', normalizedSha256: chatH1, messageCount: 1, filePath: 'chats/NewChar.png/c1.jsonl', size: 10 },
            { characterAvatar: 'SameChar.png', characterName: 'SameChar', fileName: 'c2.jsonl', normalizedSha256: chatH1, messageCount: 1, filePath: 'chats/SameChar.png/c2.jsonl', size: 10 },
            { characterAvatar: 'SameChar.png', characterName: 'SameChar', fileName: 'c3.jsonl', normalizedSha256: chatH2, messageCount: 2, filePath: 'chats/SameChar.png/c3.jsonl', size: 20 },
            { characterAvatar: 'SameChar.png', characterName: 'SameChar', fileName: 'c4.jsonl', normalizedSha256: chatH2, messageCount: 2, filePath: 'chats/SameChar.png/c4.jsonl', size: 20 },
            { characterAvatar: 'SameChar.png', characterName: 'SameChar', fileName: 'c5-shrink.jsonl', normalizedSha256: chatH1, messageCount: 7, filePath: 'chats/SameChar.png/c5-shrink.jsonl', size: 20 },
        ],
    };

    it('plans cards first and handles import-new, skip-identical, fast-forward, shrink-guard, keep-both, and card conflicts', () => {
        const plan = planBundleImport({
            bundleManifest,
            localCards: [
                { avatar: 'ExistingSameHash.png', name: 'SameChar', sha256: cardHashA },
                { avatar: 'ConflictChar.png', name: 'ConflictChar', sha256: nodeSha256('local-different-card') },
            ],
            localChats: [
                { characterAvatar: 'ExistingSameHash.png', fileName: 'c2.jsonl', normalizedSha256: chatH1, messageCount: 1 },
                { characterAvatar: 'ExistingSameHash.png', fileName: 'c3.jsonl', normalizedSha256: chatH1, messageCount: 1 },
                { characterAvatar: 'ExistingSameHash.png', fileName: 'c4.jsonl', normalizedSha256: chatH3, messageCount: 2 },
                { characterAvatar: 'ExistingSameHash.png', fileName: 'c5-shrink.jsonl', normalizedSha256: chatH1 === chatH2 ? chatH2 : chatH3, messageCount: 12 },
            ],
            baseManifest: {
                chats: [
                    { characterAvatar: 'SameChar.png', fileName: 'c3.jsonl', normalizedSha256: chatH1, messageCount: 1 },
                    { characterAvatar: 'SameChar.png', fileName: 'c4.jsonl', normalizedSha256: chatH1, messageCount: 1 },
                    { characterAvatar: 'SameChar.png', fileName: 'c5-shrink.jsonl', normalizedSha256: chatH3, messageCount: 12 },
                ],
            },
        });

        assert.deepEqual(plan.cardActions.map((a) => a.action), [
            'skip-identical', // NewChar matched SameChar hash locally -> skip! Wait: NewChar has cardHashA which matches ExistingSameHash.png!
            'skip-identical',
            'card-conflict',
        ]);

        const byFile = Object.fromEntries(plan.chatActions.map((a) => [a.chat.fileName, a]));
        assert.equal(byFile['c1.jsonl'].action, 'import-new');
        assert.equal(byFile['c2.jsonl'].action, 'skip-identical');
        assert.equal(byFile['c3.jsonl'].action, 'fast-forward');
        assert.equal(byFile['c4.jsonl'].action, 'keep-both');
        assert.equal(byFile['c5-shrink.jsonl'].action, 'keep-both');
        assert.equal(byFile['c5-shrink.jsonl'].reason, 'shrink_guard');
    });

    it('rejects invalid manifests before planning', () => {
        assert.throws(() => validateBundleManifest({ format: 'wrong/0', cards: [], chats: [] }), /Unsupported bundle format/);
        assert.throws(() => validateBundleManifest({
            format: BUNDLE_FORMAT,
            cards: [{ avatar: '../evil.png', sha256: cardHashA, filePath: 'cards/../evil.png', size: 1 }],
            chats: [],
        }), /Invalid/);
    });
});

describe('exportLibraryBundle and importLibraryBundle end-to-end route execution', () => {
    it('rejects corrupt/truncated bundles with ZERO writes or local reads', async () => {
        const srv = createMockSillyBunnyServer();
        const valid = createSimpleZip([
            ['manifest.json', JSON.stringify({
                format: BUNDLE_FORMAT,
                sourceDeviceId: 'dev-a',
                sourceDeviceName: 'Phone',
                createdAt: '2026-12-22T00:00:00.000Z',
                cards: [{ avatar: 'S.png', name: 'S', sha256: nodeSha256('real'), filePath: 'cards/S.png', size: 4 }],
                chats: [],
            })],
            ['cards/S.png', 'FAKE'],
        ]);

        await assert.rejects(
            () => importLibraryBundle(valid, { fetchFn: srv.fetchFn, getHeaders: srv.getHeaders }),
            /SHA-256 mismatch/,
        );
        assert.equal(srv.requests.length, 0);
        assert.equal(srv.writeCalls.length, 0);

        const truncated = valid.subarray(0, valid.length - 12);
        await assert.rejects(
            () => importLibraryBundle(truncated, { fetchFn: srv.fetchFn, getHeaders: srv.getHeaders }),
            /Corrupt ZIP/,
        );
        assert.equal(srv.requests.length, 0);
        assert.equal(srv.writeCalls.length, 0);
    });

    it('imports new card BEFORE its chat, skips identical chat with 0 writes, avoids Seraphina1 duplicate, and reports card conflict without overwriting', async () => {
        const cardA = new TextEncoder().encode('PNG_CARD_SERAPHINA_BYTES');
        const cardConflictRemote = new TextEncoder().encode('PNG_CARD_ALICE_REMOTE');
        const cardConflictLocal = new TextEncoder().encode('PNG_CARD_ALICE_LOCAL');
        const chat1Text = toJsonl([makeChatHeader({ integrity: 'slug-dev-a' }), makeMsg(1, 'hello'), makeMsg(2, 'world')]);
        const chatIdenticalLocal = toJsonl([makeChatHeader({ integrity: 'slug-dev-b-different', chatIdHash: 'other-hash' }), makeMsg(1, 'hello'), makeMsg(2, 'world')]);

        // Source server (Device A)
        const devA = createMockSillyBunnyServer({
            initialCards: [
                { avatar: 'Seraphina.png', name: 'Seraphina', bytes: cardA },
                { avatar: 'Alice.png', name: 'Alice', bytes: cardConflictRemote },
            ],
            initialChats: {
                'Seraphina.png': { 'ep1.jsonl': chat1Text },
                'Alice.png': { 'shared.jsonl': chat1Text },
            },
        });

        const exported = await exportLibraryBundle({
            fetchFn: devA.fetchFn,
            getHeaders: devA.getHeaders,
            sourceDeviceId: 'dev-a',
            sourceDeviceName: 'Phone A',
        });
        assert.equal(exported.summary.cardsCount, 2);
        assert.equal(exported.summary.chatsCount, 2);

        // Target server (Device B) already has Alice.png (different bytes!) and Alice's identical chat (different slug!)
        const devB = createMockSillyBunnyServer({
            initialCards: [
                { avatar: 'Alice.png', name: 'Alice', bytes: cardConflictLocal },
            ],
            initialChats: {
                'Alice.png': { 'shared.jsonl': chatIdenticalLocal },
            },
        });

        const summary1 = await importLibraryBundle(exported.bytes, {
            fetchFn: devB.fetchFn,
            getHeaders: devB.getHeaders,
        });

        assert.equal(summary1.cardsAdded, 1); // Seraphina.png added
        assert.equal(summary1.cardsSkipped, 0);
        assert.equal(summary1.cardsConflicted, 1); // Alice.png reported, NOT overwritten
        assert.equal(summary1.conflictedCards[0].avatar, 'Alice.png');
        assert.deepEqual(devB.cards.get('Alice.png').bytes, cardConflictLocal);

        assert.equal(summary1.chatsImported, 1); // Seraphina ep1 imported
        assert.equal(summary1.chatsIdentical, 1); // Alice shared skipped despite different slug
        assert.equal(summary1.errors.length, 0);

        // Verify card import happened BEFORE Seraphina chat import
        const charImportIdx = devB.writeCalls.findIndex((c) => c.url === '/api/characters/import');
        const chatImportIdx = devB.writeCalls.findIndex((c) => c.url === '/api/chats/import');
        assert.ok(charImportIdx !== -1 && chatImportIdx !== -1 && charImportIdx < chatImportIdx);

        // Re-importing the exact same bundle on Device B: Seraphina.png skipped by hash (no Seraphina1!), 0 writes!
        const writesBefore = devB.writeCalls.length;
        const summary2 = await importLibraryBundle(exported.bytes, {
            fetchFn: devB.fetchFn,
            getHeaders: devB.getHeaders,
            peerBaseStore: {
                get: async () => summary1.updatedBaseManifest,
                set: async () => {},
            },
        });
        assert.equal(summary2.cardsAdded, 0);
        assert.equal(summary2.cardsSkipped, 1);
        assert.equal(summary2.cardsConflicted, 1);
        assert.equal(summary2.chatsIdentical, 2);
        assert.equal(devB.cards.has('Seraphina1.png'), false);
        assert.equal(devB.writeCalls.length, writesBefore); // 0 new writes!
    });

    it('performs fast-forward via /api/chats/save with live integrity slug (never force: true) and supports multi-round two-device sync', async () => {
        const cardBytes = new TextEncoder().encode('PNG_CARD_LUNA');
        const baseChat = toJsonl([makeChatHeader({ charName: 'Luna', integrity: 'slug-a-1' }), makeMsg(1, 'm1'), makeMsg(2, 'm2')]);

        const devA = createMockSillyBunnyServer({
            initialCards: [{ avatar: 'Luna.png', name: 'Luna', bytes: cardBytes }],
            initialChats: { 'Luna.png': { 'main.jsonl': baseChat } },
        });
        const devB = createMockSillyBunnyServer();
        const peerStoreB = new Map();
        const peerBaseStoreB = {
            get: async (id) => peerStoreB.get(id) ?? null,
            set: async (id, val) => { peerStoreB.set(id, val); },
        };

        // Round 1: A -> B initial export & import (B gets server-chosen "... imported.jsonl" filename)
        const b1 = await exportLibraryBundle({
            fetchFn: devA.fetchFn,
            getHeaders: devA.getHeaders,
            sourceDeviceId: 'device-a',
            sourceDeviceName: 'Desktop A',
        });
        const imp1 = await importLibraryBundle(b1.bytes, {
            fetchFn: devB.fetchFn,
            getHeaders: devB.getHeaders,
            peerBaseStore: peerBaseStoreB,
        });
        assert.equal(imp1.cardsAdded, 1);
        assert.equal(imp1.chatsImported, 1);
        assert.equal(devB.chats.get('Luna.png').size, 1);

        // Round 2: A appends 2 more messages; B has not changed. B fast-forwards in place!
        const updatedOnA = toJsonl([
            makeChatHeader({ charName: 'Luna', integrity: 'slug-a-2' }),
            makeMsg(1, 'm1'),
            makeMsg(2, 'm2'),
            makeMsg(3, 'm3 from A'),
            makeMsg(4, 'm4 from A'),
        ]);
        devA.chats.get('Luna.png').set('main.jsonl', updatedOnA);

        const b2 = await exportLibraryBundle({
            fetchFn: devA.fetchFn,
            getHeaders: devA.getHeaders,
            sourceDeviceId: 'device-a',
            sourceDeviceName: 'Desktop A',
        });
        const imp2 = await importLibraryBundle(b2.bytes, {
            fetchFn: devB.fetchFn,
            getHeaders: devB.getHeaders,
            peerBaseStore: peerBaseStoreB,
        });

        assert.equal(imp2.cardsSkipped, 1);
        assert.equal(imp2.chatsFastForwarded, 1);
        assert.equal(imp2.chatsKeptBoth, 0);
        assert.equal(devB.chats.get('Luna.png').size, 1); // Updated in place, no duplicate!

        const saveCall = devB.writeCalls.find((c) => c.url === '/api/chats/save');
        assert.ok(saveCall, 'Expected /api/chats/save to be called');
        assert.equal(saveCall.body.force, undefined);
        assert.equal(saveCall.body.file_name.endsWith('.jsonl'), false);

        const storedOnB = Array.from(devB.chats.get('Luna.png').values())[0];
        assert.equal(storedOnB.includes('m4 from A'), true);
    });

    it('creates keep-both copy via /api/chats/import on concurrent edits and falls back to keep-both if target mutates right before fast-forward write', async () => {
        const cardBytes = new TextEncoder().encode('PNG_CARD_KAI');
        const commonBase = toJsonl([makeChatHeader({ charName: 'Kai', integrity: 'base-slug' }), makeMsg(1, 'hello')]);
        const editedA = toJsonl([makeChatHeader({ charName: 'Kai', integrity: 'a-slug' }), makeMsg(1, 'hello'), makeMsg(2, 'from A')]);
        const editedB = toJsonl([makeChatHeader({ charName: 'Kai', integrity: 'b-slug' }), makeMsg(1, 'hello'), makeMsg(2, 'from B')]);

        // Case 1: Concurrent edit known at plan time -> keep-both
        const devA = createMockSillyBunnyServer({
            initialCards: [{ avatar: 'Kai.png', name: 'Kai', bytes: cardBytes }],
            initialChats: {
                'Kai.png': {
                    'concurrent.jsonl': editedA,
                    'race.jsonl': editedA,
                },
            },
        });
        const devB = createMockSillyBunnyServer({
            initialCards: [{ avatar: 'Kai.png', name: 'Kai', bytes: cardBytes }],
            initialChats: {
                'Kai.png': {
                    'concurrent.jsonl': editedB,
                    'race.jsonl': commonBase,
                },
            },
        });

        const baseManifest = {
            format: BUNDLE_FORMAT,
            sourceDeviceId: 'dev-a',
            chats: [
                { characterAvatar: 'Kai.png', fileName: 'concurrent.jsonl', normalizedSha256: hashNormalizedChatJsonl(commonBase), messageCount: 1 },
                { characterAvatar: 'Kai.png', fileName: 'race.jsonl', normalizedSha256: hashNormalizedChatJsonl(commonBase), messageCount: 1 },
            ],
        };

        // Simulate race condition on `race.jsonl`: target mutates right before pre-write verification!
        let raceMutated = false;
        devB.hooks.beforePreWriteGet = async (body, state) => {
            // Second /api/chats/get for race.jsonl is the pre-write verification right before /api/chats/save
            if (body.file_name === 'race') {
                const callsForRace = devB.requests.filter((r) => r.url === '/api/chats/get' && r.body?.file_name === 'race').length;
                if (callsForRace >= 2 && !raceMutated) {
                    raceMutated = true;
                    state.chats.get('Kai.png').set('race.jsonl', editedB);
                }
            }
        };

        const bundle = await exportLibraryBundle({
            fetchFn: devA.fetchFn,
            getHeaders: devA.getHeaders,
            sourceDeviceId: 'dev-a',
            sourceDeviceName: 'Phone',
        });

        const res = await importLibraryBundle(bundle.bytes, {
            fetchFn: devB.fetchFn,
            getHeaders: devB.getHeaders,
            peerBaseStore: {
                get: async () => baseManifest,
                set: async () => {},
            },
        });

        assert.equal(raceMutated, true);
        assert.equal(res.chatsFastForwarded, 0);
        assert.equal(res.chatsKeptBoth, 2); // Both concurrent AND raced fast-forward kept both!
        assert.equal(devB.writeCalls.some((c) => c.url === '/api/chats/save'), false);
        assert.equal(devB.chats.get('Kai.png').size, 4); // 2 originals + 2 imported keep-both copies
    });

    it('works with an injectable JSZip-compatible zipLib', async () => {
        // Minimal JSZip-compatible mock delegating to createSimpleZip/readSimpleZip
        class MockJSZip {
            constructor() {
                this._files = new Map();
            }
            file(name, data) {
                this._files.set(name, data);
                return this;
            }
            async generateAsync() {
                return createSimpleZip(this._files);
            }
            static async loadAsync(bytes) {
                const map = readSimpleZip(bytes);
                const files = {};
                for (const [k, v] of map.entries()) {
                    files[k] = {
                        dir: false,
                        unixPermissions: 0o100644,
                        async: async () => v,
                    };
                }
                return { files };
            }
        }

        const srvA = createMockSillyBunnyServer({
            initialCards: [{ avatar: 'Z.png', name: 'Z', bytes: new TextEncoder().encode('CARD_Z') }],
            initialChats: { 'Z.png': { 'c.jsonl': toJsonl([makeChatHeader({ charName: 'Z' }), makeMsg(1, 'hi')]) } },
        });
        const srvB = createMockSillyBunnyServer();

        const exp = await exportLibraryBundle({
            fetchFn: srvA.fetchFn,
            getHeaders: srvA.getHeaders,
            zipLib: MockJSZip,
            sourceDeviceId: 'a',
        });
        const imp = await importLibraryBundle(exp.bytes, {
            fetchFn: srvB.fetchFn,
            getHeaders: srvB.getHeaders,
            zipLib: MockJSZip,
        });
        assert.equal(imp.cardsAdded, 1);
        assert.equal(imp.chatsImported, 1);
    });
});
