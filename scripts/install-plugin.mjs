import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PACKAGE_ROOT = path.resolve(__dirname, '..');

const PLUGIN_DIR_NAME = 'sillybunny-sync';
const RUNTIME_ENTRIES = [
    'package.json',
    'manifest.json',
    'server-plugin',
    'src',
    'extension',
    'LICENSE',
    'README.md',
];
const REQUIRED_ENTRIES = [
    'package.json',
    path.join('server-plugin', 'index.mjs'),
    'src',
];
const EXCLUDED_NAMES = new Set([
    '.git',
    'node_modules',
    '.sb-sync',
    '.DS_Store',
    'Thumbs.db',
]);
const RETRYABLE_RENAME_CODES = new Set(['EBUSY', 'EPERM', 'EACCES']);

function isFile(targetPath) {
    try {
        return fs.statSync(targetPath).isFile();
    } catch {
        return false;
    }
}

function isDirectory(targetPath) {
    try {
        return fs.statSync(targetPath).isDirectory();
    } catch {
        return false;
    }
}

function shouldExcludeEntry(name) {
    if (EXCLUDED_NAMES.has(name)) {
        return true;
    }
    if (
        name.endsWith('.tmp') ||
        name.endsWith('.bak') ||
        name.startsWith('.sbsync-tmp') ||
        name.startsWith('.sbsync-bak')
    ) {
        return true;
    }
    return false;
}

function formatTimestamp(date = new Date()) {
    const pad = (n) => String(n).padStart(2, '0');
    return (
        `${date.getUTCFullYear()}` +
        `${pad(date.getUTCMonth() + 1)}` +
        `${pad(date.getUTCDate())}-` +
        `${pad(date.getUTCHours())}` +
        `${pad(date.getUTCMinutes())}` +
        `${pad(date.getUTCSeconds())}`
    );
}

function sleepSync(ms) {
    if (ms <= 0) {
        return;
    }
    try {
        const sab = new SharedArrayBuffer(4);
        const view = new Int32Array(sab);
        Atomics.wait(view, 0, 0, ms);
    } catch {
        const deadline = Date.now() + ms;
        while (Date.now() < deadline) {
            // Busy-wait fallback when SharedArrayBuffer is unavailable
        }
    }
}

function renameWithRetry(fromPath, toPath, maxAttempts = 5) {
    let lastError = null;
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        try {
            fs.renameSync(fromPath, toPath);
            return;
        } catch (err) {
            lastError = err;
            if (!RETRYABLE_RENAME_CODES.has(err?.code) || attempt === maxAttempts) {
                throw err;
            }
            sleepSync(25 * attempt);
        }
    }
    throw lastError;
}

function writeFileAtomic(filePath, content) {
    const dirPath = path.dirname(filePath);
    const baseName = path.basename(filePath);
    const tempPath = path.join(
        dirPath,
        `.${baseName}.sbsync-tmp-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    );
    try {
        fs.writeFileSync(tempPath, content, 'utf8');
        renameWithRetry(tempPath, filePath);
    } catch (err) {
        try {
            fs.rmSync(tempPath, { force: true });
        } catch {
            // Ignore cleanup failure
        }
        throw err;
    }
}

function copyRuntimeEntry(srcPath, destPath) {
    const lstat = fs.lstatSync(srcPath);
    if (lstat.isSymbolicLink()) {
        return;
    }
    if (lstat.isDirectory()) {
        fs.mkdirSync(destPath, { recursive: true });
        const entries = fs.readdirSync(srcPath, { withFileTypes: true });
        entries.sort((left, right) => left.name.localeCompare(right.name));
        for (const entry of entries) {
            if (shouldExcludeEntry(entry.name)) {
                continue;
            }
            copyRuntimeEntry(
                path.join(srcPath, entry.name),
                path.join(destPath, entry.name),
            );
        }
        return;
    }
    if (lstat.isFile()) {
        fs.mkdirSync(path.dirname(destPath), { recursive: true });
        fs.copyFileSync(srcPath, destPath);
    }
}

function verifyServerPluginSyntax(pluginEntryPath) {
    const runner = process.versions?.bun ? 'node' : process.execPath;
    try {
        execFileSync(runner, ['--check', pluginEntryPath], {
            stdio: 'pipe',
        });
    } catch (err) {
        if (process.versions?.bun && err?.code === 'ENOENT') {
            return { checked: false, reason: 'node binary not found in PATH under Bun' };
        }
        const stderr = err?.stderr ? String(err.stderr).trim() : '';
        const detail = stderr || err?.message || 'Syntax check failed';
        throw new Error(`Installed plugin failed syntax check (${pluginEntryPath}): ${detail}`);
    }
    return { checked: true };
}

export function isSillyBunnyRoot(dirPath) {
    if (typeof dirPath !== 'string' || !dirPath.trim()) {
        return false;
    }
    const resolved = path.resolve(dirPath);
    if (!isDirectory(resolved)) {
        return false;
    }
    if (!isFile(path.join(resolved, 'package.json'))) {
        return false;
    }
    return (
        isFile(path.join(resolved, 'src', 'plugin-loader.js')) ||
        isFile(path.join(resolved, 'server.js'))
    );
}

function searchParentsForRoot(startDir) {
    let current = path.resolve(startDir);
    while (true) {
        if (isSillyBunnyRoot(current)) {
            return current;
        }
        const parent = path.dirname(current);
        if (parent === current) {
            return null;
        }
        current = parent;
    }
}

export function findSillyBunnyRoot(startDirOrOptions) {
    let candidates;
    if (typeof startDirOrOptions === 'string') {
        candidates = [startDirOrOptions];
    } else if (Array.isArray(startDirOrOptions)) {
        candidates = startDirOrOptions;
    } else if (startDirOrOptions && typeof startDirOrOptions === 'object') {
        candidates = [
            startDirOrOptions.cwd ?? process.cwd(),
            startDirOrOptions.sourceDir ?? PACKAGE_ROOT,
        ];
    } else {
        candidates = [process.cwd(), PACKAGE_ROOT];
    }

    const seen = new Set();
    for (const candidate of candidates) {
        if (typeof candidate !== 'string' || !candidate.trim()) {
            continue;
        }
        const resolved = path.resolve(candidate);
        if (seen.has(resolved)) {
            continue;
        }
        seen.add(resolved);
        const found = searchParentsForRoot(resolved);
        if (found) {
            return found;
        }
    }
    return null;
}

function resolveValidatedTargetRoot(explicitDir, options = {}) {
    if (explicitDir !== undefined && explicitDir !== null && explicitDir !== '') {
        const resolved = path.resolve(explicitDir);
        if (!isSillyBunnyRoot(resolved)) {
            throw new Error(
                `Target directory is not a valid SillyBunny checkout (expected package.json and src/plugin-loader.js or server.js): ${resolved}`,
            );
        }
        return resolved;
    }

    const detected = findSillyBunnyRoot({
        cwd: options.cwd,
        sourceDir: options.sourceDir,
    });
    if (!detected) {
        throw new Error(
            'Could not auto-detect SillyBunny root directory. Pass --dir <sillybunny-root> explicitly.',
        );
    }
    return detected;
}

export function enableServerPluginsInYaml(yamlText) {
    if (typeof yamlText !== 'string') {
        throw new TypeError('yamlText must be a string');
    }

    const bom = yamlText.startsWith('\uFEFF') ? '\uFEFF' : '';
    const body = bom ? yamlText.slice(1) : yamlText;
    const eol = body.includes('\r\n') ? '\r\n' : '\n';
    const hasTrailingNewline = body.endsWith('\n') || body.endsWith('\r\n');
    const lines = body.split(/\r?\n/);

    const activeRegex = /^(enableServerPlugins)(\s*:\s*)([^#\r\n]*?)([ \t]*(?:#.*)?)$/;
    const commentedRegex = /^[ \t]*#[ \t]*(enableServerPlugins)(\s*:\s*)([^#\r\n]*?)([ \t]*(?:#.*)?)$/;

    // Pass 1: Look for an active top-level enableServerPlugins key first
    for (let i = 0; i < lines.length; i++) {
        const match = activeRegex.exec(lines[i]);
        if (!match) {
            continue;
        }
        const rawValue = match[3].trim();
        const commentSuffix = match[4] && match[4].includes('#') ? match[4] : '';
        if (rawValue === 'true') {
            return {
                content: yamlText,
                changed: false,
                action: 'unchanged',
            };
        }
        lines[i] = `enableServerPlugins: true${commentSuffix}`;
        return {
            content: `${bom}${lines.join(eol)}`,
            changed: true,
            action: 'updated',
        };
    }

    // Pass 2: Look for a commented-out # enableServerPlugins: ... line
    for (let i = 0; i < lines.length; i++) {
        const match = commentedRegex.exec(lines[i]);
        if (!match) {
            continue;
        }
        const commentSuffix = match[4] && match[4].includes('#') ? match[4] : '';
        lines[i] = `enableServerPlugins: true${commentSuffix}`;
        return {
            content: `${bom}${lines.join(eol)}`,
            changed: true,
            action: 'uncommented',
        };
    }

    // Pass 3: Key absent — append cleanly
    if (body.length === 0) {
        return {
            content: `${bom}enableServerPlugins: true${eol}`,
            changed: true,
            action: 'appended',
        };
    }

    let updatedContent;
    if (hasTrailingNewline) {
        updatedContent = `${bom}${body}${eol}enableServerPlugins: true${eol}`;
    } else {
        updatedContent = `${bom}${body}${eol}${eol}enableServerPlugins: true${eol}`;
    }

    return {
        content: updatedContent,
        changed: true,
        action: 'appended',
    };
}

function validateSourceDirectory(sourceDir) {
    for (const relPath of REQUIRED_ENTRIES) {
        const fullPath = path.join(sourceDir, relPath);
        if (!fs.existsSync(fullPath)) {
            throw new Error(`Plugin source directory is missing required entry "${relPath}": ${sourceDir}`);
        }
    }
}

export function installPlugin(options = {}) {
    const sourceDir = path.resolve(options.sourceDir ?? PACKAGE_ROOT);
    const dryRun = Boolean(options.dryRun);
    const noConfig = Boolean(options.noConfig);

    validateSourceDirectory(sourceDir);
    const rootDir = resolveValidatedTargetRoot(options.dir, {
        cwd: options.cwd,
        sourceDir,
    });

    const pluginsDir = path.join(rootDir, 'plugins');
    const targetDir = path.join(pluginsDir, PLUGIN_DIR_NAME);
    const isUpdate = fs.existsSync(targetDir);
    const entriesToCopy = RUNTIME_ENTRIES.filter((entry) => fs.existsSync(path.join(sourceDir, entry)));
    const actions = [];

    actions.push(
        `${isUpdate ? 'Update' : 'Install'} plugin runtime files (${entriesToCopy.join(', ')}) -> ${targetDir}`,
    );

    const configPath = path.join(rootDir, 'config.yaml');
    const defaultConfigPath = path.join(rootDir, 'default', 'config.yaml');
    let configPlan = {
        exists: isFile(configPath),
        seededFromDefault: false,
        changed: false,
        action: noConfig ? 'skipped' : 'unchanged',
        nextContent: null,
        backupPath: null,
    };

    if (noConfig) {
        actions.push('Skip config.yaml (--no-config)');
    } else {
        let baseYaml = '';
        if (configPlan.exists) {
            baseYaml = fs.readFileSync(configPath, 'utf8');
        } else if (isFile(defaultConfigPath)) {
            baseYaml = fs.readFileSync(defaultConfigPath, 'utf8');
            configPlan.seededFromDefault = true;
        }
        const yamlResult = enableServerPluginsInYaml(baseYaml);
        configPlan.changed = yamlResult.changed || !configPlan.exists;
        configPlan.action = !configPlan.exists ? 'created' : yamlResult.action;
        configPlan.nextContent = yamlResult.content;

        if (!configPlan.exists) {
            actions.push(`Create ${configPath} with enableServerPlugins: true`);
        } else if (yamlResult.changed) {
            const stamp = formatTimestamp();
            let backupPath = path.join(rootDir, `config.yaml.sbsync-bak-${stamp}`);
            let suffix = 1;
            while (fs.existsSync(backupPath)) {
                backupPath = path.join(rootDir, `config.yaml.sbsync-bak-${stamp}-${suffix}`);
                suffix += 1;
            }
            configPlan.backupPath = backupPath;
            actions.push(`Backup ${configPath} -> ${configPlan.backupPath}`);
            actions.push(`Update ${configPath} (${yamlResult.action} enableServerPlugins: true)`);
        } else {
            actions.push(`Keep ${configPath} unchanged (enableServerPlugins already true)`);
        }
    }

    if (dryRun) {
        return {
            ok: true,
            dryRun: true,
            action: isUpdate ? 'update' : 'install',
            rootDir,
            sourceDir,
            targetDir,
            copiedEntries: entriesToCopy,
            configPath: noConfig ? null : configPath,
            configBackupPath: configPlan.backupPath,
            configAction: configPlan.action,
            configChanged: configPlan.changed,
            verified: false,
            actions,
        };
    }

    fs.mkdirSync(pluginsDir, { recursive: true });
    const nonce = `${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const stagingDir = path.join(pluginsDir, `.${PLUGIN_DIR_NAME}.staging-${nonce}`);
    const backupDir = path.join(pluginsDir, `.${PLUGIN_DIR_NAME}.bak-${nonce}`);

    // Phase 1: Populate staging directory cleanly without touching targetDir
    try {
        fs.mkdirSync(stagingDir, { recursive: true });
        for (const entry of entriesToCopy) {
            copyRuntimeEntry(
                path.join(sourceDir, entry),
                path.join(stagingDir, entry),
            );
        }
    } catch (err) {
        fs.rmSync(stagingDir, { recursive: true, force: true });
        throw err;
    }

    // Phase 2: Atomic swap + syntax verification with full rollback on failure
    let movedPreviousToBackup = false;
    try {
        if (fs.existsSync(targetDir)) {
            renameWithRetry(targetDir, backupDir);
            movedPreviousToBackup = true;
        }
        renameWithRetry(stagingDir, targetDir);
        verifyServerPluginSyntax(path.join(targetDir, 'server-plugin', 'index.mjs'));
    } catch (err) {
        try {
            if (movedPreviousToBackup && fs.existsSync(backupDir)) {
                if (fs.existsSync(targetDir)) {
                    fs.rmSync(targetDir, { recursive: true, force: true });
                }
                renameWithRetry(backupDir, targetDir);
            }
        } catch {
            // Preserve original error
        }
        try {
            fs.rmSync(stagingDir, { recursive: true, force: true });
        } catch {
            // Ignore cleanup failure
        }
        throw err;
    }

    if (movedPreviousToBackup && fs.existsSync(backupDir)) {
        fs.rmSync(backupDir, { recursive: true, force: true });
    }

    // Phase 3: Update config.yaml if needed
    if (!noConfig && configPlan.changed) {
        if (configPlan.exists && configPlan.backupPath) {
            fs.copyFileSync(configPath, configPlan.backupPath);
        }
        writeFileAtomic(configPath, configPlan.nextContent);
    }

    return {
        ok: true,
        dryRun: false,
        action: isUpdate ? 'update' : 'install',
        rootDir,
        sourceDir,
        targetDir,
        copiedEntries: entriesToCopy,
        configPath: noConfig ? null : configPath,
        configBackupPath: configPlan.backupPath,
        configAction: configPlan.action,
        configChanged: configPlan.changed,
        verified: true,
        actions,
    };
}

export function uninstallPlugin(options = {}) {
    const dryRun = Boolean(options.dryRun);
    const rootDir = resolveValidatedTargetRoot(options.dir, {
        cwd: options.cwd,
        sourceDir: options.sourceDir,
    });
    const targetDir = path.join(rootDir, 'plugins', PLUGIN_DIR_NAME);
    const existed = fs.existsSync(targetDir);
    const actions = existed
        ? [
            `Remove plugin directory ${targetDir}`,
            'Preserve user data/ and .sb-sync/ directories',
            'Keep config.yaml enableServerPlugins setting unchanged',
        ]
        : [
            `Plugin not installed at ${targetDir} (nothing to remove)`,
        ];

    if (!dryRun && existed) {
        fs.rmSync(targetDir, { recursive: true, force: true });
    }

    return {
        ok: true,
        dryRun,
        action: 'uninstall',
        removed: existed,
        rootDir,
        targetDir,
        actions,
    };
}

function printUsage() {
    console.log(
        [
            'Usage: node scripts/install-plugin.mjs [options]',
            '',
            'Options:',
            '  --dir <path>    Path to SillyBunny root directory (auto-detected if omitted)',
            '  --dry-run       Print planned actions without modifying any files',
            '  --no-config     Skip updating config.yaml',
            '  --uninstall     Remove plugins/sillybunny-sync (preserves data/ and config.yaml)',
            '  -h, --help      Show this help message',
        ].join('\n'),
    );
}

function parseCliArgs(argv) {
    const parsed = {
        dir: undefined,
        dryRun: false,
        noConfig: false,
        uninstall: false,
        help: false,
    };

    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '--dry-run') {
            parsed.dryRun = true;
        } else if (arg === '--no-config') {
            parsed.noConfig = true;
        } else if (arg === '--uninstall') {
            parsed.uninstall = true;
        } else if (arg === '-h' || arg === '--help') {
            parsed.help = true;
        } else if (arg === '--dir' || arg === '-d') {
            const next = argv[i + 1];
            if (!next || next.startsWith('-')) {
                throw new Error(`Option ${arg} requires a directory path`);
            }
            parsed.dir = next;
            i += 1;
        } else if (arg.startsWith('--dir=')) {
            const value = arg.slice('--dir='.length);
            if (!value) {
                throw new Error('Option --dir= requires a non-empty directory path');
            }
            parsed.dir = value;
        } else {
            throw new Error(`Unknown argument: ${arg}`);
        }
    }

    return parsed;
}

export function main(argv = process.argv.slice(2)) {
    let options;
    try {
        options = parseCliArgs(argv);
    } catch (err) {
        console.error(`Error: ${err.message}`);
        return 1;
    }

    if (options.help) {
        printUsage();
        return 0;
    }

    try {
        const result = options.uninstall
            ? uninstallPlugin({
                dir: options.dir,
                dryRun: options.dryRun,
            })
            : installPlugin({
                dir: options.dir,
                dryRun: options.dryRun,
                noConfig: options.noConfig,
            });

        const prefix = result.dryRun ? '[dry-run] ' : '';
        console.log(`${prefix}SillyBunny root: ${result.rootDir}`);
        for (const line of result.actions) {
            console.log(`${prefix}- ${line}`);
        }
        if (!result.dryRun && !options.uninstall && result.verified) {
            console.log('Verified server-plugin/index.mjs with node --check.');
        }
        return 0;
    } catch (err) {
        console.error(`Error: ${err.message}`);
        return 1;
    }
}

function isMainModule() {
    if (!process.argv[1]) {
        return false;
    }
    try {
        return fs.realpathSync(path.resolve(process.argv[1])) === fs.realpathSync(__filename);
    } catch {
        return path.resolve(process.argv[1]) === path.resolve(__filename);
    }
}

if (isMainModule()) {
    const exitCode = main(process.argv.slice(2));
    if (exitCode !== 0) {
        process.exit(exitCode);
    }
}
