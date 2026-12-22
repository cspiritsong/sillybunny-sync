import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
    findSillyBunnyRoot,
    enableServerPluginsInYaml,
    installPlugin,
    uninstallPlugin,
} from '../scripts/install-plugin.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const INSTALL_SCRIPT = path.join(REPO_ROOT, 'scripts', 'install-plugin.mjs');

function makeTempDir(t, prefix = 'sbsync-install-test-') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    t.after(() => {
        fs.rmSync(dir, { recursive: true, force: true });
    });
    return dir;
}

function writeText(filePath, content) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.writeFileSync(filePath, content, 'utf8');
}

function createMockSillyBunny(t, options = {}) {
    const rootDir = makeTempDir(t, 'mock-sb-');
    writeText(path.join(rootDir, 'package.json'), JSON.stringify({ name: 'sillybunny-mock', version: '1.0.0' }));
    if (options.useServerJsOnly) {
        writeText(path.join(rootDir, 'server.js'), '// mock server.js\n');
    } else {
        writeText(path.join(rootDir, 'src', 'plugin-loader.js'), '// mock plugin-loader\n');
    }
    if (options.configYaml !== undefined) {
        writeText(path.join(rootDir, 'config.yaml'), options.configYaml);
    }
    if (options.defaultConfigYaml !== undefined) {
        writeText(path.join(rootDir, 'default', 'config.yaml'), options.defaultConfigYaml);
    }
    return rootDir;
}

function createMockPluginSource(t, options = {}) {
    const srcRoot = makeTempDir(t, 'mock-plugin-src-');
    writeText(path.join(srcRoot, 'package.json'), JSON.stringify({ name: 'sillybunny-sync', version: '0.6.0' }));
    writeText(path.join(srcRoot, 'manifest.json'), JSON.stringify({ display_name: 'SillyBunny Sync', version: '0.6.0' }));
    writeText(path.join(srcRoot, 'LICENSE'), 'MIT License\n');
    writeText(path.join(srcRoot, 'README.md'), '# SillyBunny Sync\n');
    writeText(
        path.join(srcRoot, 'server-plugin', 'index.mjs'),
        options.pluginCode ?? "export const info = { id: 'sillybunny-sync', name: 'SillyBunny Sync' };\nexport async function init() {}\n",
    );
    writeText(path.join(srcRoot, 'src', 'constants.js'), 'export const DEFAULT_SYNC_PORT = 4455;\n');
    writeText(path.join(srcRoot, 'extension', 'index.js'), '// extension\n');

    // Non-runtime / excluded files that must NEVER be copied
    writeText(path.join(srcRoot, '.git', 'HEAD'), 'ref: refs/heads/main\n');
    writeText(path.join(srcRoot, 'node_modules', 'fake-pkg', 'index.js'), 'module.exports = {};\n');
    writeText(path.join(srcRoot, '.sb-sync', 'identity.json'), '{"deviceId":"secret"}\n');
    writeText(path.join(srcRoot, 'src', 'scratch.tmp'), 'temp\n');
    writeText(path.join(srcRoot, 'src', '.sb-sync', 'stale.json'), '{}');
    writeText(path.join(srcRoot, 'test', 'should-not-copy.test.mjs'), '// test\n');
    writeText(path.join(srcRoot, 'scripts', 'should-not-copy.mjs'), '// script\n');
    return srcRoot;
}

describe('scripts/install-plugin.mjs', () => {
    describe('findSillyBunnyRoot', () => {
        it('detects SillyBunny root from public/scripts/extensions/third-party/sillybunny-sync and data/*/extensions/third-party/sillybunny-sync', (t) => {
            const sbPublic = createMockSillyBunny(t);
            const publicExtDir = path.join(sbPublic, 'public', 'scripts', 'extensions', 'third-party', 'sillybunny-sync');
            fs.mkdirSync(publicExtDir, { recursive: true });
            assert.equal(findSillyBunnyRoot(publicExtDir), sbPublic);

            const sbData = createMockSillyBunny(t, { useServerJsOnly: true });
            const dataExtDir = path.join(sbData, 'data', 'default-user', 'extensions', 'third-party', 'sillybunny-sync');
            fs.mkdirSync(dataExtDir, { recursive: true });
            assert.equal(findSillyBunnyRoot(dataExtDir), sbData);
        });

        it('returns null when no parent looks like a SillyBunny checkout', (t) => {
            const randomDir = makeTempDir(t, 'not-sb-');
            writeText(path.join(randomDir, 'package.json'), '{"name":"unrelated"}');
            writeText(path.join(randomDir, 'src', 'index.js'), '// not plugin-loader');
            assert.equal(findSillyBunnyRoot(randomDir), null);
        });
    });

    describe('enableServerPluginsInYaml', () => {
        it('1. enables enableServerPlugins: false while preserving inline comments and unrelated keys', () => {
            const input = [
                '# -- SERVER PLUGIN CONFIGURATION --',
                'enableServerPlugins: false # turn on for plugins',
                '# Attempt to automatically update server plugins on startup',
                'enableServerPluginsAutoUpdate: false',
                '',
            ].join('\n');

            const res = enableServerPluginsInYaml(input);
            assert.equal(res.changed, true);
            assert.equal(res.action, 'updated');
            assert.equal(
                res.content,
                [
                    '# -- SERVER PLUGIN CONFIGURATION --',
                    'enableServerPlugins: true # turn on for plugins',
                    '# Attempt to automatically update server plugins on startup',
                    'enableServerPluginsAutoUpdate: false',
                    '',
                ].join('\n'),
            );
        });

        it('2. leaves enableServerPlugins: true completely untouched (no-op)', () => {
            const input = [
                '# Header comment',
                'enableServerPlugins: true',
                'enableServerPluginsAutoUpdate: false',
                '',
            ].join('\n');

            const res = enableServerPluginsInYaml(input);
            assert.equal(res.changed, false);
            assert.equal(res.action, 'unchanged');
            assert.equal(res.content, input);
        });

        it('3. uncomments # enableServerPlugins: false while keeping enableServerPluginsAutoUpdate: false untouched', () => {
            const input = [
                '# Plugin settings',
                '# enableServerPlugins: false # commented out',
                'enableServerPluginsAutoUpdate: false',
                '',
            ].join('\n');

            const res = enableServerPluginsInYaml(input);
            assert.equal(res.changed, true);
            assert.equal(res.action, 'uncommented');
            assert.equal(
                res.content,
                [
                    '# Plugin settings',
                    'enableServerPlugins: true # commented out',
                    'enableServerPluginsAutoUpdate: false',
                    '',
                ].join('\n'),
            );
        });

        it('4. appends \\nenableServerPlugins: true\\n cleanly when key is absent', () => {
            const input = [
                'port: 4444',
                'enableServerPluginsAutoUpdate: false',
                '',
            ].join('\n');

            const res = enableServerPluginsInYaml(input);
            assert.equal(res.changed, true);
            assert.equal(res.action, 'appended');
            assert.equal(
                res.content,
                'port: 4444\nenableServerPluginsAutoUpdate: false\n\nenableServerPlugins: true\n',
            );
        });

        it('5. handles enableServerPluginsAutoUpdate: false without ever matching or modifying it', () => {
            const input = 'enableServerPluginsAutoUpdate: false\n# enableServerPluginsAutoUpdate: true\n';
            const res = enableServerPluginsInYaml(input);
            assert.equal(res.changed, true);
            assert.equal(res.action, 'appended');
            assert.ok(res.content.startsWith('enableServerPluginsAutoUpdate: false\n# enableServerPluginsAutoUpdate: true\n'));
            assert.ok(res.content.endsWith('\nenableServerPlugins: true\n'));
        });
    });

    describe('installPlugin & uninstallPlugin', () => {
        it('performs a fresh install copying only runtime files, backs up config.yaml, and passes node --check', (t) => {
            const sbRoot = createMockSillyBunny(t, {
                configYaml: [
                    'port: 4444',
                    'enableServerPlugins: false',
                    'enableServerPluginsAutoUpdate: false',
                    '',
                ].join('\n'),
            });
            const srcRoot = createMockPluginSource(t);

            const res = installPlugin({ dir: sbRoot, sourceDir: srcRoot });
            assert.equal(res.ok, true);
            assert.equal(res.action, 'install');
            assert.equal(res.verified, true);
            assert.equal(res.configChanged, true);
            assert.ok(res.configBackupPath && fs.existsSync(res.configBackupPath));
            assert.ok(path.basename(res.configBackupPath).startsWith('config.yaml.sbsync-bak'));

            // Runtime files present
            const installedDir = path.join(sbRoot, 'plugins', 'sillybunny-sync');
            assert.equal(fs.existsSync(path.join(installedDir, 'package.json')), true);
            assert.equal(fs.existsSync(path.join(installedDir, 'manifest.json')), true);
            assert.equal(fs.existsSync(path.join(installedDir, 'server-plugin', 'index.mjs')), true);
            assert.equal(fs.existsSync(path.join(installedDir, 'src', 'constants.js')), true);
            assert.equal(fs.existsSync(path.join(installedDir, 'extension', 'index.js')), true);
            assert.equal(fs.existsSync(path.join(installedDir, 'LICENSE')), true);
            assert.equal(fs.existsSync(path.join(installedDir, 'README.md')), true);

            // Excluded files never copied
            assert.equal(fs.existsSync(path.join(installedDir, '.git')), false);
            assert.equal(fs.existsSync(path.join(installedDir, 'node_modules')), false);
            assert.equal(fs.existsSync(path.join(installedDir, '.sb-sync')), false);
            assert.equal(fs.existsSync(path.join(installedDir, 'src', 'scratch.tmp')), false);
            assert.equal(fs.existsSync(path.join(installedDir, 'src', '.sb-sync')), false);
            assert.equal(fs.existsSync(path.join(installedDir, 'test')), false);
            assert.equal(fs.existsSync(path.join(installedDir, 'scripts')), false);

            // Backup kept original config.yaml, new config.yaml enabled plugins
            assert.ok(fs.readFileSync(res.configBackupPath, 'utf8').includes('enableServerPlugins: false'));
            const nextYaml = fs.readFileSync(path.join(sbRoot, 'config.yaml'), 'utf8');
            assert.ok(nextYaml.includes('enableServerPlugins: true'));
            assert.ok(nextYaml.includes('enableServerPluginsAutoUpdate: false'));
        });

        it('is idempotent on re-run/update, removes stale files, and skips backup when already enabled', (t) => {
            const sbRoot = createMockSillyBunny(t, {
                configYaml: 'enableServerPlugins: true\nenableServerPluginsAutoUpdate: false\n',
            });

            // First install from real repo
            const first = installPlugin({ dir: sbRoot, sourceDir: REPO_ROOT });
            assert.equal(first.action, 'install');
            assert.equal(first.configChanged, false);
            assert.equal(first.configBackupPath, null);
            assert.equal(first.verified, true);

            // Drop a stale file into installed plugin to verify clean atomic replacement
            const installedDir = path.join(sbRoot, 'plugins', 'sillybunny-sync');
            writeText(path.join(installedDir, 'stale-old-file.js'), '// stale\n');

            // Second run (update)
            const second = installPlugin({ dir: sbRoot, sourceDir: REPO_ROOT });
            assert.equal(second.action, 'update');
            assert.equal(second.configChanged, false);
            assert.equal(second.configBackupPath, null);
            assert.equal(second.verified, true);
            assert.equal(fs.existsSync(path.join(installedDir, 'stale-old-file.js')), false);
            assert.equal(fs.existsSync(path.join(installedDir, 'server-plugin', 'index.mjs')), true);

            // No leftover staging/backup dirs in plugins/ and no config backup created
            const pluginEntries = fs.readdirSync(path.join(sbRoot, 'plugins'));
            assert.deepEqual(pluginEntries, ['sillybunny-sync']);
            const rootBackups = fs.readdirSync(sbRoot).filter((f) => f.startsWith('config.yaml.sbsync-bak'));
            assert.deepEqual(rootBackups, []);
        });

        it('rolls back to the previous plugin directory if verification fails during update', (t) => {
            const sbRoot = createMockSillyBunny(t, {
                configYaml: 'enableServerPlugins: true\n',
            });
            const goodSrc = createMockPluginSource(t, {
                pluginCode: "export const info = { id: 'sillybunny-sync', version: 'good' };\n",
            });
            const badSrc = createMockPluginSource(t, {
                pluginCode: 'export const broken = ;\n',
            });

            installPlugin({ dir: sbRoot, sourceDir: goodSrc });
            const installedEntry = path.join(sbRoot, 'plugins', 'sillybunny-sync', 'server-plugin', 'index.mjs');
            const goodContent = fs.readFileSync(installedEntry, 'utf8');

            assert.throws(
                () => installPlugin({ dir: sbRoot, sourceDir: badSrc }),
                /failed syntax check/i,
            );

            // Previous good plugin is intact and no leftover staging/backup dirs remain
            assert.equal(fs.readFileSync(installedEntry, 'utf8'), goodContent);
            assert.deepEqual(fs.readdirSync(path.join(sbRoot, 'plugins')), ['sillybunny-sync']);
        });

        it('--dry-run prints planned actions and makes zero filesystem mutations', (t) => {
            const initialYaml = 'port: 4444\nenableServerPlugins: false\n';
            const sbRoot = createMockSillyBunny(t, { configYaml: initialYaml });
            const beforeEntries = fs.readdirSync(sbRoot).sort();

            const stdout = execFileSync(
                process.execPath,
                [INSTALL_SCRIPT, '--dir', sbRoot, '--dry-run'],
                { encoding: 'utf8' },
            );

            assert.match(stdout, /\[dry-run\]/);
            assert.match(stdout, /Install plugin runtime files/);
            assert.match(stdout, /enableServerPlugins: true/);
            assert.equal(fs.existsSync(path.join(sbRoot, 'plugins')), false);
            assert.equal(fs.readFileSync(path.join(sbRoot, 'config.yaml'), 'utf8'), initialYaml);
            assert.deepEqual(fs.readdirSync(sbRoot).sort(), beforeEntries);
        });

        it('--no-config skips config.yaml modifications and backups', (t) => {
            const initialYaml = 'enableServerPlugins: false\n';
            const sbRoot = createMockSillyBunny(t, { configYaml: initialYaml });

            const res = installPlugin({ dir: sbRoot, sourceDir: REPO_ROOT, noConfig: true });
            assert.equal(res.configChanged, false);
            assert.equal(res.configBackupPath, null);
            assert.equal(fs.readFileSync(path.join(sbRoot, 'config.yaml'), 'utf8'), initialYaml);
            assert.equal(
                fs.readdirSync(sbRoot).some((f) => f.startsWith('config.yaml.sbsync-bak')),
                false,
            );
            assert.equal(fs.existsSync(path.join(sbRoot, 'plugins', 'sillybunny-sync', 'server-plugin', 'index.mjs')), true);
        });

        it('rejects an invalid target directory for both install and uninstall', (t) => {
            const badDir = makeTempDir(t, 'bad-target-');
            writeText(path.join(badDir, 'package.json'), '{"name":"random"}');

            assert.throws(
                () => installPlugin({ dir: badDir, sourceDir: REPO_ROOT }),
                /not a valid SillyBunny checkout/i,
            );
            assert.throws(
                () => uninstallPlugin({ dir: badDir }),
                /not a valid SillyBunny checkout/i,
            );
            assert.equal(fs.existsSync(path.join(badDir, 'plugins')), false);
        });

        it('--uninstall removes plugins/sillybunny-sync while preserving user data/, .sb-sync/, other plugins, and config.yaml', (t) => {
            const sbRoot = createMockSillyBunny(t, {
                configYaml: 'enableServerPlugins: false\n',
            });
            writeText(path.join(sbRoot, 'data', 'default-user', 'chats', 'Alice.jsonl'), '{"mes":"hi"}\n');
            writeText(path.join(sbRoot, 'data', 'default-user', '.sb-sync', 'peers.json'), '{"peers":{"p1":{}}}\n');
            writeText(path.join(sbRoot, 'plugins', 'other-plugin', 'index.js'), '// keep me\n');

            installPlugin({ dir: sbRoot, sourceDir: REPO_ROOT });
            assert.equal(fs.existsSync(path.join(sbRoot, 'plugins', 'sillybunny-sync')), true);

            // --uninstall --dry-run must NOT remove anything
            const dryOut = execFileSync(
                process.execPath,
                [INSTALL_SCRIPT, '--dir', sbRoot, '--uninstall', '--dry-run'],
                { encoding: 'utf8' },
            );
            assert.match(dryOut, /\[dry-run\]/);
            assert.equal(fs.existsSync(path.join(sbRoot, 'plugins', 'sillybunny-sync')), true);

            // Real --uninstall
            const out = execFileSync(
                process.execPath,
                [INSTALL_SCRIPT, '--dir', sbRoot, '--uninstall'],
                { encoding: 'utf8' },
            );
            assert.match(out, /Remove plugin directory/);
            assert.equal(fs.existsSync(path.join(sbRoot, 'plugins', 'sillybunny-sync')), false);
            assert.equal(fs.existsSync(path.join(sbRoot, 'plugins', 'other-plugin', 'index.js')), true);
            assert.equal(
                fs.readFileSync(path.join(sbRoot, 'data', 'default-user', 'chats', 'Alice.jsonl'), 'utf8'),
                '{"mes":"hi"}\n',
            );
            assert.equal(
                fs.readFileSync(path.join(sbRoot, 'data', 'default-user', '.sb-sync', 'peers.json'), 'utf8'),
                '{"peers":{"p1":{}}}\n',
            );
            assert.ok(fs.readFileSync(path.join(sbRoot, 'config.yaml'), 'utf8').includes('enableServerPlugins: true'));

            // Second uninstall is a clean no-op
            const second = uninstallPlugin({ dir: sbRoot });
            assert.equal(second.ok, true);
            assert.equal(second.removed, false);
        });
    });
});
