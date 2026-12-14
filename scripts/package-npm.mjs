#!/usr/bin/env node

import { copyFileSync, rmSync } from 'node:fs';
import { dirname, isAbsolute, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const npmArguments = process.argv.slice(2);
const destinationIndex = npmArguments.indexOf('--pack-destination');

if (destinationIndex >= 0) {
	const destination = npmArguments[destinationIndex + 1];
	if (!destination) throw new Error('--pack-destination requires a directory');
	if (!isAbsolute(destination))
		npmArguments[destinationIndex + 1] = resolve(repositoryRoot, destination);
}

function pack(directory) {
	const result = spawnSync('npm', ['pack', ...npmArguments], {
		cwd: directory,
		stdio: 'inherit'
	});
	if (result.error) throw result.error;
	return result.status ?? 1;
}

// npm packs only what a package's directory holds, so each WebAssembly package holds a copy of the
// notices of the crates that it compiles in while npm packs it.
function packWithNotices(directory) {
	const copy = resolve(repositoryRoot, directory, 'THIRD-PARTY-NOTICES');
	copyFileSync(resolve(repositoryRoot, 'THIRD-PARTY-NOTICES'), copy);
	try {
		return pack(resolve(repositoryRoot, directory));
	} finally {
		rmSync(copy);
	}
}

process.exit(
	pack(repositoryRoot) ||
		packWithNotices('packages/sev-snp') ||
		packWithNotices('packages/sigstore')
);
