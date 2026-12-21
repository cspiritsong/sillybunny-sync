import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

const TARGET_DIRS = [
    'src',
    'server-plugin',
    'extension',
    'test',
    'scripts',
];

const JSON_FILES = [
    'package.json',
    'package-lock.json',
    'manifest.json',
    path.join('extension', 'manifest.json'),
];

const MANIFEST_SHARED_KEYS = [
    'display_name',
    'author',
    'version',
    'description',
    'manifest_version',
    'loading_order',
    'requires',
    'optional',
    'dependencies',
    'homePage',
    'auto_update',
    'hooks',
];

function collectJsFiles(dirPath, results) {
    if (!fs.existsSync(dirPath)) {
        return;
    }
    const entries = fs.readdirSync(dirPath, { withFileTypes: true });
    entries.sort((left, right) => left.name.localeCompare(right.name));
    for (const entry of entries) {
        if (entry.name === 'node_modules' || entry.name.startsWith('.')) {
            continue;
        }
        const fullPath = path.join(dirPath, entry.name);
        if (entry.isDirectory()) {
            collectJsFiles(fullPath, results);
        } else if (entry.isFile() && (entry.name.endsWith('.js') || entry.name.endsWith('.mjs'))) {
            results.push(fullPath);
        }
    }
}

function main() {
    const files = [];
    for (const dirName of TARGET_DIRS) {
        collectJsFiles(path.join(ROOT_DIR, dirName), files);
    }

    if (files.length === 0) {
        console.error('No JavaScript files found to check.');
        process.exit(1);
    }

    const failed = [];
    for (const filePath of files) {
        const rel = path.relative(ROOT_DIR, filePath);
        try {
            execFileSync(process.execPath, ['--check', filePath], {
                stdio: 'pipe',
            });
            console.log(`OK   ${rel}`);
        } catch (err) {
            failed.push(rel);
            console.error(`FAIL ${rel}`);
            if (err.stderr) {
                process.stderr.write(err.stderr);
            }
        }
    }

    const parsedJson = new Map();
    for (const relPath of JSON_FILES) {
        const fullPath = path.join(ROOT_DIR, relPath);
        const rel = path.relative(ROOT_DIR, fullPath);
        try {
            const raw = fs.readFileSync(fullPath, 'utf8');
            const parsed = JSON.parse(raw);
            if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
                throw new Error('Top-level JSON value must be an object');
            }
            parsedJson.set(relPath, parsed);
            console.log(`OK   ${rel}`);
        } catch (err) {
            failed.push(rel);
            console.error(`FAIL ${rel}`);
            console.error(`     ${err?.message || 'Invalid JSON'}`);
        }
    }

    const pkg = parsedJson.get('package.json');
    const pkgLock = parsedJson.get('package-lock.json');
    const rootManifest = parsedJson.get('manifest.json');
    const extManifest = parsedJson.get(path.join('extension', 'manifest.json'));

    const metadataChecks = [];
    if (pkg && pkgLock) {
        metadataChecks.push({
            label: 'package-lock.json version parity',
            run() {
                if (pkgLock.version !== pkg.version || pkgLock.packages?.['']?.version !== pkg.version) {
                    throw new Error(`package-lock.json version (${pkgLock.version} / ${pkgLock.packages?.['']?.version}) does not match package.json (${pkg.version})`);
                }
            },
        });
    }
    if (pkg && rootManifest && extManifest) {
        metadataChecks.push({
            label: 'manifest.json & extension/manifest.json parity',
            run() {
                if (rootManifest.version !== pkg.version) {
                    throw new Error(`manifest.json version (${rootManifest.version}) does not match package.json (${pkg.version})`);
                }
                for (const key of MANIFEST_SHARED_KEYS) {
                    if (JSON.stringify(rootManifest[key]) !== JSON.stringify(extManifest[key])) {
                        throw new Error(`manifest.json and extension/manifest.json differ on "${key}"`);
                    }
                }
                for (const [label, baseDir, manifest] of [
                    ['manifest.json', ROOT_DIR, rootManifest],
                    ['extension/manifest.json', path.join(ROOT_DIR, 'extension'), extManifest],
                ]) {
                    for (const assetField of ['js', 'css']) {
                        const target = manifest[assetField];
                        if (typeof target !== 'string' || !target.trim()) {
                            throw new Error(`${label} is missing "${assetField}"`);
                        }
                        const resolved = path.resolve(baseDir, target);
                        if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
                            throw new Error(`${label} ${assetField} target not found: ${target}`);
                        }
                    }
                }
            },
        });
    }

    for (const check of metadataChecks) {
        try {
            check.run();
            console.log(`OK   ${check.label}`);
        } catch (err) {
            failed.push(check.label);
            console.error(`FAIL ${check.label}`);
            console.error(`     ${err?.message || 'Metadata check failed'}`);
        }
    }

    const totalChecked = files.length + JSON_FILES.length + metadataChecks.length;
    if (failed.length > 0) {
        console.error(`\nCheck failed for ${failed.length} of ${totalChecked} checks.`);
        process.exit(1);
    }

    console.log(`\nCheck passed for all ${files.length} JS/MJS files, ${JSON_FILES.length} JSON files, and ${metadataChecks.length} metadata checks.`);
    process.exit(0);
}

main();
