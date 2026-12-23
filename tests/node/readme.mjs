import { readFileSync } from 'node:fs';

/**
 * Run the program in a package's README and return its result. `names` holds what the program
 * imports and the values that a reader fills in.
 */
export function runReadme(name, names) {
	const readme = readFileSync(new URL(`../../packages/${name}/README.md`, import.meta.url), 'utf8');
	const program = readme.match(/^```js\n([\s\S]*?)^```$/m)[1].replace(/^import .*\n/gm, '');
	const run = new Function(...Object.keys(names), `${program}\nreturn verified;`);
	return run(...Object.values(names));
}
