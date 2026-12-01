'use strict';

// Loads the nodes into a Node-RED runtime (node-red-node-test-helper). The live tests call the production API in
// demo mode (no key: a public demo token, example devices only).

const assert = require('assert');
const helper = require('node-red-node-test-helper');
const nodes = require('../breachspider.js');
const { devicesFrom, summarize, createClient } = require('../lib/api');

helper.init(require.resolve('node-red'));

const DEMO_DEVICE = { asset_id: 'SWITCH-01', vendor: 'Moxa', product: 'EDS-518A', version: 'V3.5' };

function flow(type, extra = {}) {
	return [
		{ id: 'cfg', type: 'breachspider-config', name: 'demo' },
		{ id: 'n1', type, server: 'cfg', wires: [['out']], ...extra },
		{ id: 'out', type: 'helper' },
	];
}

describe('breachspider nodes', function () {
	beforeEach(function (done) {
		helper.startServer(done);
	});
	afterEach(function (done) {
		helper.unload().then(function () {
			helper.stopServer(done);
		});
	});

	it('loads all three node types', function (done) {
		helper.load(nodes, flow('breachspider-check'), () => {
			assert.ok(helper.getNode('cfg'));
			assert.ok(helper.getNode('n1'));
			done();
		});
	});

	it('checks a demo device against the live API (demo mode, no key)', function (done) {
		helper.load(nodes, flow('breachspider-check', { mode: 'check', simplify: true }), () => {
			helper.getNode('out').on('input', (msg) => {
				try {
					assert.strictEqual(msg.payload.length, 1);
					const r = msg.payload[0];
					assert.strictEqual(r.asset_id, 'SWITCH-01');
					assert.strictEqual(r.resolution_status, 'resolved');
					assert.ok(['affected', 'needs_review', 'no_confirmed_cves'].includes(r.assessment));
					assert.ok(r.cves.length > 0 && r.cves[0].cve_id.startsWith('CVE-'));
					assert.match(r.result_hash, /^sha256:/);
					done();
				} catch (e) {
					done(e);
				}
			});
			helper.getNode('n1').receive({ payload: DEMO_DEVICE });
		});
	});

	it('checks for changes with the hash of an earlier check (live)', async function () {
		const client = createClient({});
		const first = await client.checkDevices([DEMO_DEVICE], { include_capec: false });
		const hash = first.results[0].result_hash;
		await new Promise((resolve, reject) => {
			helper.load(nodes, flow('breachspider-check', { mode: 'changes' }), () => {
				helper.getNode('out').on('input', (msg) => {
					try {
						assert.strictEqual(msg.payload.results[0].changed, false);
						resolve();
					} catch (e) {
						reject(e);
					}
				});
				helper.getNode('n1').receive({ payload: { ...DEMO_DEVICE, result_hash: hash } });
			});
		});
	});

	it('looks up a CVE (live)', function (done) {
		helper.load(nodes, flow('breachspider-cve'), () => {
			helper.getNode('out').on('input', (msg) => {
				try {
					assert.strictEqual(msg.payload.cve_id, 'CVE-2024-9137');
					done();
				} catch (e) {
					done(e);
				}
			});
			helper.getNode('n1').receive({ payload: ' cve-2024-9137 ' });
		});
	});

	it('reports a bad CVE id as an error without calling the API', function (done) {
		helper.load(nodes, flow('breachspider-cve'), () => {
			const n1 = helper.getNode('n1');
			n1.on('call:error', (call) => {
				try {
					assert.match(String(call.firstArg), /is not a CVE id/);
					done();
				} catch (e) {
					done(e);
				}
			});
			n1.receive({ payload: '../health' });
		});
	});
});

describe('input and result handling', function () {
	it('validates devices', function () {
		assert.throws(() => devicesFrom([]), /no devices/);
		assert.throws(() => devicesFrom({ vendor: 'Moxa', product: 'EDS-518A' }), /needs vendor, product and version/);
		assert.throws(() => devicesFrom(Array(26).fill(DEMO_DEVICE)), /At most 25/);
		assert.strictEqual(devicesFrom({ vendor: 'a', product: 'b', version: '1' })[0].asset_id, 'DEVICE-1');
	});

	it('never reports an unresolved or review-flagged device as clean', function () {
		assert.strictEqual(summarize({ resolution: { status: 'unresolved' }, cves: [] }).assessment, 'needs_review');
		assert.strictEqual(summarize({ resolution: { status: 'resolved' }, needs_review: true, cves: [] }).assessment,
			'needs_review');
		const clean = summarize({ resolution: { status: 'resolved' }, cves: [] });
		assert.strictEqual(clean.assessment, 'no_confirmed_cves');
		assert.match(clean.assessment_note, /not a statement that the device is secure/);
	});

	it('turns API errors into readable messages', async function () {
		const fetchImpl = async () => ({
			ok: false,
			status: 403,
			json: async () => ({ error: { code: 'TRIAL_SCOPE', message: 'Trial keys can check devices only.' } }),
		});
		const client = createClient({ apiKey: 'bs_live_test', fetchImpl });
		await assert.rejects(() => client.getCve('CVE-2024-9137'),
			/BreachSpider CVE lookup failed \(403 TRIAL_SCOPE\): Trial keys can check devices only\./);
	});

	it('sends the key as a Bearer token', async function () {
		let seen;
		const fetchImpl = async (url, init) => {
			seen = { url, init };
			return { ok: true, status: 200, json: async () => ({ data: { cve_id: 'CVE-2024-9137' } }) };
		};
		await createClient({ apiKey: 'bs_live_test', fetchImpl }).getCve('CVE-2024-9137');
		assert.strictEqual(seen.url, 'https://breachspider.com/api/v1/cves/CVE-2024-9137');
		assert.strictEqual(seen.init.headers.Authorization, 'Bearer bs_live_test');
	});
});
