// Shared by every JavaScript runtime. Sends an invalid API key through the environment's
// encrypted gateway with each key exchange, reads its model list, then checks refresh and close.
export async function checkLiveGateway(StogasTransport, environment) {
	for (const keyExchange of [
		'mlkem1024',
		'mlkem1024-p384',
		'mlkem1024-p384-x448-frodokem1344-sntrup1277'
	])
		await checkKeyExchange(StogasTransport, environment, keyExchange);
}

async function checkKeyExchange(StogasTransport, environment, keyExchange) {
	const transport = await StogasTransport.create({ environment, keyExchange });
	try {
		const response = await transport.fetch(`${transport.baseURL}/chat/completions`, {
			method: 'POST',
			headers: {
				authorization: 'Bearer stogas-status-monitor-uncredentialed',
				'content-type': 'application/json'
			},
			body: JSON.stringify({
				model: 'stogas-status-monitor',
				messages: [{ role: 'user', content: 'ping' }]
			})
		});
		const body = await response.json();
		if (response.status !== 401 || body.error?.type !== 'authentication_error')
			throw new Error(`The gateway did not reject the invalid key: ${response.status}`);
		// A catalog read is a GET without content, which the gateway answers without a key.
		const models = await transport.fetch(`${transport.baseURL}/models`);
		if (models.status !== 200 || !(await models.json()).data?.length)
			throw new Error(`The gateway did not list its models: ${models.status}`);
		await Promise.all([transport.refreshEvidence(), transport.refreshEvidence()]);
	} finally {
		await transport.close();
	}
	await transport.close();
	const refused = await transport.refreshEvidence().then(
		() => false,
		(error) => error.message === 'Transport closed'
	);
	if (!refused) throw new Error('A closed transport accepted a refresh');
}
