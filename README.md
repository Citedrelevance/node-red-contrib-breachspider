# node-red-contrib-breachspider

<p align="center"><img src="https://raw.githubusercontent.com/Citedrelevance/node-red-contrib-breachspider/main/assets/breachspider-logo-800w.jpg" alt="BreachSpider logo" width="400" height="225"></p>

Node-RED nodes for [BreachSpider](https://breachspider.com): find the CVEs that affect industrial (ICS/OT) and IT
devices at their **exact firmware version**, with the source and the vendor's fix for each finding.

## Install

In Node-RED: **Menu > Manage palette > Install**, search `node-red-contrib-breachspider`. Or in your Node-RED folder:

```
npm install node-red-contrib-breachspider
```

Requires Node.js 18+ and Node-RED 3.0+. No other dependencies.

## Nodes

- **breachspider check**: `msg.payload` is one device or an array of up to 25:
  `{ "vendor": "Moxa", "product": "EDS-518A", "version": "V3.5", "asset_id": "SWITCH-01" }`, written as your
  inventory writes them (no CPE needed). Outputs one result per device. Simplified results carry an `assessment`:
  - `affected`: at least one CVE is confirmed for this exact version;
  - `needs_review`: the device could not be checked completely. This is **not** a clean result;
  - `no_confirmed_cves`: no CVE confirmed for this version. Not a statement that the device is secure.

  Each CVE has its reason, CVSS, EPSS, CISA known-exploited flag, the fix (vendor-stated or derived, with the
  advisory id) and vendor advisory links. **Check for changes** mode re-checks devices by the `result_hash` (and
  optional `status_hash`) of an earlier check, which is much cheaper than a full check.
- **breachspider cve**: `msg.payload` is a CVE id such as `CVE-2024-9137`.
- **breachspider-config**: your API key, stored as a Node-RED credential and sent only to `https://breachspider.com`.

Use a neutral `asset_id` (for example `PLC-01`). Never send host names, IP or MAC addresses or serial numbers.

## Try it without a key

Leave the API key empty: the nodes use a public demo token and can check the published example devices (Moxa
EDS-518A V3.5, Siemens SCALANCE XC208 V4.2.0, Siemens SCALANCE X200 5.2.0, Rockwell 1756-EN2TR Series C 11.002,
Schneider EGX150/Link150 5.0.24, ABB AC500 CPU Firmware 3.8.0). Import **Menu > Import > Examples >
node-red-contrib-breachspider > check-inventory**. For your own devices, get a key (free 14-day trial) at
https://breachspider.com/developers.

## Free trial and plans

[Start a free 14-day trial](https://breachspider.com/developers/start?from=github-node-red): 750 device checks, no card needed.
Monthly plans cover every integration: [see plans and pricing](https://breachspider.com/developers/pricing).

## Links

- API docs: https://breachspider.com/docs/api/overview/ · OpenAPI: https://breachspider.com/openapi.json
- Support: https://breachspider.com/support

## License

MIT
