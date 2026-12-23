import { expect, test } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import { createServer, type IncomingMessage, type RequestListener } from 'node:http';
import type { AddressInfo } from 'node:net';
import { resolve } from 'node:path';

const ROOT = resolve(import.meta.dirname, '../..');

async function serve(listener: RequestListener) {
	const server = createServer(listener);
	await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
	return {
		origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
		async close() {
			server.closeAllConnections();
			await new Promise<void>((done) => server.close(() => done()));
		}
	};
}

async function text(request: IncomingMessage) {
	let body = '';
	for await (const chunk of request) body += chunk;
	return body;
}

// The dashboard is another origin than the page. It lets every origin read the token endpoint's
// answers and answers no preflight, so an exchange must be a request that browsers send without one.
test('a page exchanges the token of its own sign-in at the dashboard', async ({ page }) => {
	const requests: { method?: string; url?: string; form: Record<string, string> }[] = [];
	const dashboard = await serve(async (request, response) => {
		const form = Object.fromEntries(new URLSearchParams(await text(request)));
		requests.push({ method: request.method, url: request.url, form });
		response.setHeader('access-control-allow-origin', '*');
		// The dashboard's own pages are for itself alone, which must not hide this answer.
		response.setHeader('cross-origin-resource-policy', 'same-origin');
		response.setHeader('content-security-policy', "default-src 'none'; sandbox");
		response.setHeader('x-content-type-options', 'nosniff');
		if (form.subject_token === 'moved')
			return response.writeHead(307, { location: '/elsewhere' }).end();
		response.setHeader('content-type', 'application/json');
		if (form.subject_token === 'unknown')
			return response.writeHead(400).end(
				JSON.stringify({
					error: 'invalid_request',
					error_description: 'No identity matches'
				})
			);
		response.end(
			JSON.stringify({ access_token: 'granted', token_type: 'Bearer', expires_in: 3600 })
		);
	});
	const site = await serve((request, response) => {
		if (!request.url?.startsWith('/bindings/shared/'))
			return response.end('<!doctype html><title>SDK consumer</title>');
		response.setHeader('content-type', 'text/javascript');
		readFile(resolve(ROOT, `.${request.url}`)).then(
			(body) => response.end(body),
			() => response.writeHead(404).end()
		);
	});
	try {
		await page.goto(site.origin);
		const exchange = (subject: string) =>
			page.evaluate(
				async ({ origin, dashboard, subject }) => {
					const { Workload, workloadIdentity } = await import(
						`${origin}/bindings/shared/workload.js`
					);
					const workload = new Workload(
						workloadIdentity({
							apiKeyId: '0190c3f4-5b6a-7c8d-9e0f-a1b2c3d4e5f6',
							identityToken: () => subject
						}),
						{ origin: dashboard, fetch: (url: string, init: RequestInit) => fetch(url, init) }
					);
					return workload.token().catch((error: Error) => error.message);
				},
				{ origin: site.origin, dashboard: dashboard.origin, subject }
			);
		expect(await exchange('platform-token')).toBe('granted');
		expect(await exchange('unknown')).toBe('the token exchange was refused: No identity matches');
		// The form holds the platform's token, so it goes to no other address.
		expect(await exchange('moved')).toMatch(/^the token endpoint answered/);
		expect(requests.map(({ method, url, form }) => [method, url, form.subject_token])).toEqual([
			['POST', '/api/auth/token', 'platform-token'],
			['POST', '/api/auth/token', 'unknown'],
			['POST', '/api/auth/token', 'moved']
		]);
	} finally {
		await site.close();
		await dashboard.close();
	}
});
