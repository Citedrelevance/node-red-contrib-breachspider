'use strict';

// Small client for the BreachSpider REST API (https://breachspider.com/docs/api/overview/). No dependencies: it uses
// the fetch built into Node.js 18+. Without an API key it uses a public demo token, which checks the published
// example devices only.

const DEFAULT_BASE_URL = 'https://breachspider.com';
const MAX_DEVICES = 25;

class BreachSpiderError extends Error {
	constructor(operation, status, body) {
		const err = body && typeof body === 'object' && body.error && typeof body.error === 'object' ? body.error : {};
		const code = typeof err.code === 'string' ? err.code : undefined;
		const message = typeof err.message === 'string' ? err.message : `HTTP ${status}`;
		super(`BreachSpider ${operation} failed (${status}${code ? ' ' + code : ''}): ${message}`);
		this.name = 'BreachSpiderError';
		this.status = status;
		this.code = code;
		this.retryable = err.retryable === true;
	}
}

function createClient({ apiKey, baseUrl, fetchImpl }) {
	const base = String(baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, '');
	const doFetch = fetchImpl || globalThis.fetch;
	let demoToken = null;

	async function token() {
		if (apiKey) return apiKey;
		if (!demoToken) {
			const res = await doFetch(`${base}/api/v1/auth/demo-token`, { method: 'POST' });
			const body = await res.json().catch(() => ({}));
			if (!res.ok || typeof body.token !== 'string') throw new BreachSpiderError('demo token', res.status, body);
			demoToken = body.token;
		}
		return demoToken;
	}

	async function request(operation, method, path, body) {
		const headers = { Accept: 'application/json', Authorization: `Bearer ${await token()}` };
		if (body !== undefined) headers['Content-Type'] = 'application/json';
		const res = await doFetch(`${base}${path}`, {
			method,
			headers,
			body: body === undefined ? undefined : JSON.stringify(body),
		});
		const parsed = await res.json().catch(() => ({}));
		if (!res.ok) {
			if (res.status === 401 && !apiKey && demoToken) demoToken = null; // demo tokens last 24 h
			throw new BreachSpiderError(operation, res.status, parsed);
		}
		return parsed.data;
	}

	return {
		demo: !apiKey,
		checkDevices: (assets, options) =>
			request('device check', 'POST', '/api/v1/assets/correlate-cves', { assets, options }),
		checkChanges: (assets) => request('change check', 'POST', '/api/v1/assets/correlate-cves/check', { assets }),
		getCve: (cveId) => request('CVE lookup', 'GET', `/api/v1/cves/${encodeURIComponent(cveId)}`),
	};
}

// Accepts one device object or an array of them; returns the API's asset list or throws a clear error.
function devicesFrom(payload) {
	const list = Array.isArray(payload) ? payload : [payload];
	if (list.length === 0) throw new Error('msg.payload has no devices.');
	if (list.length > MAX_DEVICES) throw new Error(`At most ${MAX_DEVICES} devices per message (got ${list.length}).`);
	return list.map((d, i) => {
		if (!d || typeof d !== 'object') throw new Error(`Device ${i + 1} is not an object.`);
		const pick = (k) => (d[k] === undefined || d[k] === null ? '' : String(d[k]).trim());
		const vendor = pick('vendor');
		const product = pick('product');
		const version = pick('version');
		if (!vendor || !product || !version) throw new Error(`Device ${i + 1} needs vendor, product and version.`);
		const asset = { asset_id: pick('asset_id') || `DEVICE-${i + 1}`, vendor, product, version };
		if (pick('result_hash')) asset.result_hash = pick('result_hash');
		if (pick('status_hash')) asset.status_hash = pick('status_hash');
		return asset;
	});
}

const NOTES = {
	affected: 'At least one CVE is confirmed for this exact version. Each finding gives its source and the fix.',
	needs_review:
		'The device could not be checked completely (product not resolved, matched only as a family, or the version could not be compared). This is not a clean result.',
	no_confirmed_cves:
		'No CVE is confirmed for this version in the sources BreachSpider holds. This is not a statement that the device is secure.',
};

const rec = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});
const txt = (v) => (typeof v === 'string' && v.trim() !== '' ? v : null);

// Flattens one device result. Unresolved or review-flagged results are `needs_review`, never clean.
function summarize(r) {
	const resolution = rec(r.resolution);
	const status = txt(resolution.status) || 'unresolved';
	const cves = (Array.isArray(r.cves) ? r.cves : []).map((c) => {
		const scoring = rec(c.scoring);
		const fix = rec(c.fix);
		const refs = rec(c.references);
		return {
			cve_id: txt(c.cve_id),
			applicability: txt(c.applicability),
			reason: txt(c.applicability_reason) || txt(c.priority_reason),
			severity: txt(rec(scoring.cvss).severity),
			cvss_score: typeof rec(scoring.cvss).score === 'number' ? rec(scoring.cvss).score : null,
			epss_score: typeof rec(scoring.epss).score === 'number' ? rec(scoring.epss).score : null,
			known_exploited: rec(c.exploitation).kev_flagged === true,
			fix_action: txt(fix.action),
			fix_source: txt(fix.source),
			fix_document: txt(fix.document),
			vendor_advisories: (Array.isArray(refs.vendor_advisories) ? refs.vendor_advisories : [])
				.map((a) => txt(rec(a).url))
				.filter(Boolean),
			breachspider_url: txt(refs.breachspider_url),
		};
	});
	const confirmed = cves.filter((c) => c.applicability === 'CONFIRMED_AFFECTED');
	const assessment =
		status !== 'resolved' || r.needs_review === true
			? 'needs_review'
			: confirmed.length > 0
				? 'affected'
				: 'no_confirmed_cves';
	return {
		asset_id: txt(r.asset_id),
		assessment,
		assessment_note: NOTES[assessment],
		resolution_status: status,
		matched_vendor: txt(rec(resolution.vendor).name),
		matched_product: txt(rec(resolution.product).name),
		confirmed_cves: confirmed.length,
		known_exploited_cves: confirmed.filter((c) => c.known_exploited).length,
		total_cves: typeof rec(r.cves_page).total === 'number' ? r.cves_page.total : cves.length,
		cves,
		result_hash: txt(r.result_hash),
		status_hash: txt(r.status_hash),
	};
}

module.exports = { createClient, devicesFrom, summarize, BreachSpiderError, MAX_DEVICES };
