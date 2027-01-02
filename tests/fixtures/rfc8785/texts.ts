// Writes texts.json: odd content in every way that a client or a file can write it, with the form
// that ECMAScript's JSON.stringify gives it, which RFC 8785 requires, and its SHA-512. Run with
// `bun tests/fixtures/rfc8785/texts.ts`.
import { createHash } from 'node:crypto';

type Json = null | boolean | number | string | Json[] | { [name: string]: Json };

const canonical = (value: Json): string => {
	if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
	if (value === null || typeof value !== 'object') return JSON.stringify(value);
	const names = Object.keys(value).sort();
	return `{${names.map((name) => `${JSON.stringify(name)}:${canonical(value[name]!)}`).join(',')}}`;
};
const reversed = (value: Json): Json => {
	if (Array.isArray(value)) return value.map(reversed);
	if (value === null || typeof value !== 'object') return value;
	return Object.fromEntries(
		Object.entries(value)
			.reverse()
			.map(([name, member]) => [name, reversed(member)])
	);
};
const escaped = (text: string, hex: (unit: string) => string) =>
	text.replace(/[^\x20-\x7e]/g, (unit) =>
		unit === '\n' ? unit : `\\u${hex(unit.charCodeAt(0).toString(16).padStart(4, '0'))}`
	);
/** What clients, formatters and editors make of one value. */
const written = (value: Json) => {
	const compact = JSON.stringify(value);
	const indented = JSON.stringify(value, null, 2);
	return [
		compact,
		`${indented}\n`,
		`${JSON.stringify(reversed(value), null, '\t')}\n`.replaceAll('\n', '\r\n'),
		escaped(compact, (hex) => hex),
		escaped(indented, (hex) => hex.toUpperCase()),
		compact.replaceAll('/', '\\/')
	];
};
const text = (content: string): Json => ({ messages: [{ role: 'user', content }], n: 1 });

/** A case's name, its values, and others that a reader could take for it. */
const cases: [string, Json | string[], Json[] | string[]][] = [
	['emoji', text('👩🏽‍🚀 🇺🇳 ❤️ 👨‍👩‍👧‍👦 🫠'), [text('👩🏽‍🚀 🇺🇳 ❤ 👨‍👩‍👧‍👦 🫠'), text('👩‍🚀 🇺🇳 ❤️ 👨‍👩‍👧‍👦 🫠')]],
	[
		'one letter and a combining mark',
		text('Caf\u00e9 \u1112\u1161\u11ab'),
		[text('Cafe\u0301 \u1112\u1161\u11ab'), text('Caf\u00e9 \ud55c')]
	],
	[
		'nothing',
		{ text: '', list: [], object: {}, nothing: null },
		[
			{ list: [], object: {}, nothing: null },
			{ text: null, list: [], object: {}, nothing: null },
			{ text: ' ', list: [], object: {}, nothing: null },
			{ text: '', list: [''], object: {}, nothing: null },
			{ text: '', list: [], object: {} }
		]
	],
	[
		'characters that nobody sees',
		text('a\u200bb\u200cc\u2060d\u00ade\ufefff\u00a0'),
		[text('abcdef\u00a0'), text('a\u200bb\u200cc\u2060d\u00ade\ufefff ')]
	],
	[
		'control characters',
		text(
			Array.from({ length: 160 }, (_, code) => String.fromCharCode(code)).join('') + '\u2028\u2029'
		),
		[text('')]
	],
	['line ends', text('a\r\nb\n\nc\r'), [text('a\nb\n\nc\r'), text('a\r\nb\n\nc')]],
	[
		'both directions',
		text('\u202eabc\u202c \u05e9\u05dc\u05d5\u05dd \u0645\u0631\u062d\u0628\u0627'),
		[text('abc \u05e9\u05dc\u05d5\u05dd \u0645\u0631\u062d\u0628\u0627')]
	],
	[
		'the edges of Unicode',
		text('\ufffd\ufffe\uffff\ue000\u{10000}\u{1fffe}\u{10ffff}𠮷𝕳'),
		[text('\ufffd\ufffd\ufffd\ue000\u{10000}\u{1fffe}\u{10ffff}𠮷𝕳')]
	],
	[
		'names',
		{
			'': 1,
			'😀': 2,
			'\ufb33': 3,
			'a\u0301': 4,
			'\u00e1': 5,
			1: 6,
			10: 7,
			9: 8,
			'a"\\b': 9,
			constructor: 10
		},
		[
			{
				'': 1,
				'😀': 2,
				'\ufb33': 3,
				'a\u0301': 5,
				'\u00e1': 4,
				1: 6,
				10: 7,
				9: 8,
				'a"\\b': 9,
				constructor: 10
			}
		]
	],
	[
		'markup and code',
		text('</script><!-- & \' " \\ / \\u0041 ```js\n\tconst a = `${b}`;\n```'),
		[text('</script><!-- & \' " \\ / A ```js\n\tconst a = `${b}`;\n```')]
	],
	[
		'JSON inside a string',
		text('{"city": "Zürich", "n": 1.0}'),
		[text('{"city":"Zürich","n":1.0}'), text('{"city": "Zürich", "n": 1}')]
	],
	[
		'one',
		['{"n":1}', '{"n":1.0}', '{"n":1e0}', '{"n":10E-1}', ' {\t"n" :\r\n0.1e+1 } '],
		['{"n":"1"}', '{"n":true}', '{"n":1.0000000000000002}']
	],
	[
		'zero',
		['{"n":0}', '{"n":-0}', '{"n":0.0}', '{"n":-0.0e9}'],
		['{"n":5e-324}', '{"n":null}', '{"n":false}']
	],
	[
		'a fraction',
		['{"n":0.3}', '{"n":0.30}', '{"n":3e-1}', '{"n":0.299999999999999988897769753748}'],
		['{"n":0.30000000000000004}']
	],
	[
		'a large number',
		['{"n":1e21}', '{"n":1000000000000000000000.0}', '{"n":1E+21}'],
		['{"n":1.0000000000000001e21}', '{"n":"1e21"}']
	]
];

const entries = cases.map(([name, value, others]) => {
	const same = Array.isArray(value) ? (value as string[]) : written(value);
	const [form] = same.map((text) => canonical(JSON.parse(text)));
	const different = others.map((other) =>
		typeof other === 'string' ? other : JSON.stringify(other)
	);
	for (const text of same)
		if (canonical(JSON.parse(text)) !== form) throw new Error(`${name}: ${text}`);
	for (const text of different)
		if (canonical(JSON.parse(text)) === form) throw new Error(`${name}: ${text}`);
	return {
		name,
		canonical: form!,
		sha512: createHash('sha512').update(form!).digest('hex'),
		same: [...new Set(same)],
		different
	};
});

/** Text that two readers could take for different content, or that is no JSON. */
const refused = [
	// Half of a pair, which UTF-8 cannot hold.
	String.raw`{"a":"\ud83d"}`,
	String.raw`{"a":"\ude00"}`,
	String.raw`{"a":"\ude00\ud83d"}`,
	String.raw`{"\ud83d":1}`,
	String.raw`{"a":"\ud83dx"}`,
	'{"a":1,"a":1}',
	String.raw`{"a":1,"\u0061":2}`,
	'{"a":{"b":1,"b":2}}',
	'{"a":"line\nend"}',
	'{"a":"\t"}',
	'{"a":"\0"}',
	'\ufeff{"a":1}',
	'{"a":1,}',
	"{'a':1}",
	'{"a":1} // note',
	'{"a":NaN}',
	'{"a":Infinity}',
	'{"a":+1}',
	'{"a":01}',
	'{"a":.5}',
	'{"a":1.}',
	'{"a":1e999}',
	String.raw`{"a":"\x41"}`,
	String.raw`{"a":"\u00g0"}`,
	'{"a":1',
	'[]',
	'""',
	'null',
	''
];
await Bun.write(
	new URL('texts.json', import.meta.url),
	`${JSON.stringify({ cases: entries, refused }, null, '\t')}\n`
);
console.log(`${entries.length} cases`);
