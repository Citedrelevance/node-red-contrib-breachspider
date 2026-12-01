'use strict';

const { createClient, devicesFrom, summarize } = require('./lib/api');

module.exports = function (RED) {
	function BreachSpiderConfigNode(config) {
		RED.nodes.createNode(this, config);
		this.name = config.name;
		this.baseUrl = config.baseUrl || 'https://breachspider.com';
	}
	RED.nodes.registerType('breachspider-config', BreachSpiderConfigNode, {
		credentials: { apiKey: { type: 'password' } },
	});

	function clientFor(node, configId) {
		const cfg = RED.nodes.getNode(configId);
		const apiKey = cfg && cfg.credentials ? (cfg.credentials.apiKey || '').trim() : '';
		return createClient({ apiKey, baseUrl: cfg ? cfg.baseUrl : undefined });
	}

	function showStatus(node, client) {
		node.status(client.demo ? { fill: 'yellow', shape: 'ring', text: 'demo mode: example devices only' } : {});
	}

	// Device check: msg.payload is one device or an array of up to 25 ({ vendor, product, version, asset_id? }).
	// With "changes" mode, each device also carries result_hash (and optionally status_hash) from an earlier check.
	function BreachSpiderCheckNode(config) {
		RED.nodes.createNode(this, config);
		const node = this;
		const client = clientFor(node, config.server);
		showStatus(node, client);
		node.on('input', async (msg, send, done) => {
			try {
				const assets = devicesFrom(msg.payload);
				if (config.mode === 'changes') {
					const missing = assets.findIndex((a) => !a.result_hash);
					if (missing >= 0) throw new Error(`Device ${missing + 1} needs result_hash for a change check.`);
					msg.payload = await client.checkChanges(assets);
				} else {
					const data = await client.checkDevices(assets, {
						confirmed_only: config.confirmedOnly === true,
						known_exploited_only: config.knownExploitedOnly === true,
						include_capec: false,
					});
					const results = Array.isArray(data.results) ? data.results : [];
					msg.payload = config.simplify === false ? results : results.map(summarize);
				}
				send(msg);
				done();
			} catch (err) {
				node.status({ fill: 'red', shape: 'dot', text: err.code || 'error' });
				done(err);
			}
		});
	}
	RED.nodes.registerType('breachspider-check', BreachSpiderCheckNode);

	// CVE lookup: msg.payload (or msg.cve_id) is a CVE id such as CVE-2024-9137.
	function BreachSpiderCveNode(config) {
		RED.nodes.createNode(this, config);
		const node = this;
		const client = clientFor(node, config.server);
		showStatus(node, client);
		node.on('input', async (msg, send, done) => {
			try {
				const cveId = String(msg.cve_id || msg.payload || '').trim().toUpperCase();
				if (!/^CVE-\d{4}-\d{4,}$/.test(cveId)) throw new Error(`"${cveId.slice(0, 40)}" is not a CVE id.`);
				msg.payload = await client.getCve(cveId);
				send(msg);
				done();
			} catch (err) {
				node.status({ fill: 'red', shape: 'dot', text: err.code || 'error' });
				done(err);
			}
		});
	}
	RED.nodes.registerType('breachspider-cve', BreachSpiderCveNode);
};
