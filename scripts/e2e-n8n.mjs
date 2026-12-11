/**
 * Drives the built node through a real n8n in Docker over n8n's REST API.
 *
 * `scripts/smoke.mjs` calls the node with a fake context, so it cannot see n8n's parameter
 * resolution (expressions in json parameters, collections, credentials hidden by displayOptions,
 * the CUSTOM. type prefix). This script imports `e2e/anonymizator-e2e.workflow.json` into the
 * Docker n8n, runs it and checks every node's output, so those failures are reproducible without a
 * browser. The workflow's Code nodes assert each branch and throw when a branch is wrong.
 *
 * Usage:
 *   npm run build
 *   npm run n8n:reset             a fresh volume; reuse only for debugging
 *   npm run e2e
 *   docker compose logs n8n | grep 'Running node'
 *
 * Environment:
 *   ANON_CLIENT_ID, ANON_CLIENT_SECRET   the service identity's Client ID and Client Secret; fall
 *                     back to NAME=... in .env.dev. The secret and access tokens are never printed.
 *   N8N_BASE_URL      default http://localhost:5678
 *   N8N_EMAIL / N8N_PASSWORD   owner account, created on a fresh instance
 *   KEEP_WORKFLOW=1   keep the imported workflow (and its execution) for inspection in the editor
 *
 * Exit status is 0 only when every node in the workflow ran, produced items and none failed. Still
 * confirm with the container log: a node that is never reached leaves no trace in the API either.
 *
 * It also imports every example under examples/ (without running it), with the package type prefix
 * rewritten to CUSTOM., and checks that n8n knows every node type and version the example uses, so
 * an example never opens with unknown "?" nodes.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const BASE = process.env.N8N_BASE_URL ?? 'http://localhost:5678';
const EMAIL = process.env.N8N_EMAIL ?? 'admin@example.com';
const PASSWORD = process.env.N8N_PASSWORD ?? 'AnonymizatorTest123!';
const NODE_TYPE = 'CUSTOM.anonymizator';
const CREDENTIAL_TYPE = 'anonymizatorOAuth2Api';
const CREDENTIAL_NAME = 'Anonymizator OAuth2 API';
const WORKFLOW_FILE = resolve(here, '../e2e/anonymizator-e2e.workflow.json');
const EXAMPLES_DIR = resolve(here, '../examples');
const PACKAGE_TYPE_PREFIX = 'n8n-nodes-anonymizator.';

/** A value from the environment, else from NAME=... in .env.dev. */
function loadSetting(name) {
	if (process.env[name]) return process.env[name].trim();
	try {
		const line = readFileSync(resolve(here, '../.env.dev'), 'utf8')
			.split('\n')
			.find((entry) => entry.startsWith(`${name}=`));
		if (!line) return undefined;
		return line
			.slice(name.length + 1)
			.trim()
			.replace(/^(['"])(.*)\1$/, '$2');
	} catch {
		return undefined;
	}
}

const clientId = loadSetting('ANON_CLIENT_ID');
const clientSecret = loadSetting('ANON_CLIENT_SECRET');
if (!clientId || !clientSecret) {
	console.error('Set ANON_CLIENT_ID and ANON_CLIENT_SECRET, or put both in .env.dev');
	process.exit(1);
}

/**
 * Never let the Client Secret or an access token n8n stored reach the console, whatever a response
 * contains.
 */
function redact(value) {
	const text = typeof value === 'string' ? value : JSON.stringify(value);
	return (text === undefined ? String(value) : text)
		.split(clientSecret)
		.join('<redacted>')
		.replace(/("(?:access|refresh|id)_?[tT]oken"\s*:\s*")[^"]*/g, '$1<redacted>');
}
const log = (...parts) => console.log(parts.map((p) => redact(p)).join(' '));

let failures = 0;
function check(ok, label, detail = '') {
	if (!ok) failures++;
	log(`${ok ? 'PASS' : 'FAIL'}  ${label}${detail ? `  ${detail}` : ''}`);
	return ok;
}

async function req(path, { method = 'GET', body, cookie, raw = false } = {}) {
	const res = await fetch(`${BASE}${path}`, {
		method,
		headers: {
			'Content-Type': 'application/json',
			...(cookie ? { Cookie: cookie } : {}),
		},
		...(body === undefined ? {} : { body: JSON.stringify(body) }),
	});
	if (raw) {
		return {
			status: res.status,
			type: res.headers.get('content-type') ?? '',
			text: await res.text(),
		};
	}
	const text = await res.text();
	let data;
	try {
		data = JSON.parse(text);
	} catch {
		data = text;
	}
	return { status: res.status, data, setCookie: res.headers.getSetCookie?.() ?? [] };
}

/** Creates the first owner account, or logs in when one already exists. */
async function authenticate() {
	const login = await req('/rest/login', {
		method: 'POST',
		body: { emailOrLdapLoginId: EMAIL, password: PASSWORD },
	});
	if (login.status === 200 && login.setCookie.length) {
		return login.setCookie.map((c) => c.split(';')[0]).join('; ');
	}

	const setup = await req('/rest/owner/setup', {
		method: 'POST',
		body: { email: EMAIL, firstName: 'Test', lastName: 'Owner', password: PASSWORD },
	});
	if (setup.status === 200 && setup.setCookie.length) {
		return setup.setCookie.map((c) => c.split(';')[0]).join('; ');
	}

	throw new Error(`Could not authenticate: login ${login.status}, setup ${setup.status}`);
}

/**
 * n8n stores execution data with `flatted`: one array where every object and string lives at an
 * index and references are index strings. Resolves it back into a plain tree.
 */
function unflatten(serialized) {
	const table = JSON.parse(serialized);
	const done = new Map();
	const resolveAt = (index) => {
		const value = table[index];
		if (typeof value !== 'object' || value === null) return value;
		if (done.has(index)) return done.get(index);
		const out = Array.isArray(value) ? [] : {};
		done.set(index, out);
		for (const [k, v] of Object.entries(value)) {
			out[k] = typeof v === 'string' ? resolveAt(Number(v)) : v;
		}
		return out;
	};
	return resolveAt(0);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const cookie = await authenticate();
log('authenticated as', EMAIL);

// --- The node as n8n loaded it -------------------------------------------------------------
// The editor reads node descriptions from /types/nodes.json; checking it proves the package loaded
// from the custom folder, that Reveal shows no credential, and that both icons are served.
let all = [];
{
	const types = await req('/types/nodes.json', { cookie });
	all = Array.isArray(types.data) ? types.data : [];
	const node = all.find((t) => t.name === NODE_TYPE);
	if (!check(Boolean(node), `node type ${NODE_TYPE} is loaded`, `(${all.length} types listed)`)) {
		log(
			'Is dist/ built, and was n8n started after the build? Try npm run build && npm run n8n:reset.',
		);
		process.exit(1);
	}
	const toolVariant = all.find((t) => t.name === `${NODE_TYPE}Tool`);
	check(Boolean(toolVariant), `AI tool variant ${NODE_TYPE}Tool is loaded`);

	const creds = node.credentials ?? [];
	const anonCred = creds.find((c) => c.name === CREDENTIAL_TYPE);
	const shownFor = anonCred?.displayOptions?.show?.operation;
	check(
		creds.length === 1 && JSON.stringify(shownFor) === '["protect","detect"]',
		'credential is shown only for Protect and Detect (Reveal needs none)',
		JSON.stringify(creds.map((c) => ({ name: c.name, show: c.displayOptions?.show }))),
	);

	const icons = node.iconUrl ?? {};
	for (const theme of ['light', 'dark']) {
		const url = typeof icons === 'string' ? icons : icons[theme];
		if (!check(typeof url === 'string', `node ${theme} iconUrl present`, String(url))) continue;
		const icon = await req(`/${url.replace(/^\//, '')}`, { cookie, raw: true });
		check(
			icon.status === 200 && icon.text.includes('<svg'),
			`node ${theme} icon is served`,
			`${icon.status} ${icon.type}`,
		);
	}
	check(
		typeof icons === 'object' && icons.light !== icons.dark,
		'light and dark node icons differ',
	);

	const credTypes = await req('/types/credentials.json', { cookie });
	const credType = (Array.isArray(credTypes.data) ? credTypes.data : []).find(
		(t) => t.name === CREDENTIAL_TYPE,
	);
	check(Boolean(credType), `credential type ${CREDENTIAL_TYPE} is loaded`);
	const credIcon = credType?.iconUrl;
	const credIconUrl = typeof credIcon === 'string' ? credIcon : credIcon?.light;
	if (check(typeof credIconUrl === 'string', 'credential iconUrl present', String(credIconUrl))) {
		const icon = await req(`/${credIconUrl.replace(/^\//, '')}`, { cookie, raw: true });
		check(
			icon.status === 200 && icon.text.includes('<svg'),
			'credential icon is served',
			`${icon.status}`,
		);
	}
}

// --- Ensure the credential exists ----------------------------------------------------------
let credentialId;
{
	const list = await req('/rest/credentials', { cookie });
	credentialId = (list.data?.data ?? []).find((c) => c.type === CREDENTIAL_TYPE)?.id;
	if (!credentialId) {
		const created = await req('/rest/credentials', {
			method: 'POST',
			cookie,
			// grantType goes in the data too: n8n drops the stored token when a credential of the
			// client credentials grant changes only if the data names the grant, so without it a
			// changed secret would keep the old token.
			body: {
				name: CREDENTIAL_NAME,
				type: CREDENTIAL_TYPE,
				data: { clientId, clientSecret, grantType: 'clientCredentials' },
			},
		});
		if (created.status !== 200) {
			throw new Error(
				`credential create failed: ${created.status} ${redact(created.data).slice(0, 300)}`,
			);
		}
		credentialId = created.data.data.id;
		log('credential created:', credentialId);
	} else {
		log('credential reused:', credentialId);
	}

	// The credential test the editor's "Test" button runs, sent the way the editor sends it: with
	// the redacted data from GET ?includeData=true. n8n only restores stored values for fields that
	// carry the blanking sentinel, so sending `data: {}` would test an empty secret and fail.
	const stored = await req(`/rest/credentials/${credentialId}?includeData=true`, { cookie });
	const tested = await req('/rest/credentials/test', {
		method: 'POST',
		cookie,
		body: {
			credentials: {
				id: credentialId,
				name: CREDENTIAL_NAME,
				type: CREDENTIAL_TYPE,
				data: stored.data?.data?.data ?? {},
			},
		},
	});
	const result = tested.data?.data ?? tested.data;
	check(
		result?.status === 'OK',
		'credential test (editor Test button) passes',
		redact(result).slice(0, 200),
	);
}

// --- Entity Types load-options method ------------------------------------------------------
// The editor fills Entity Types through the node's getEntityTypes method. With the credential it
// must return the bundled rows plus the server-only types of the verified capabilities document;
// only the bundled rows means the document did not fetch or verify inside n8n.
{
	const { ENTITY_CATALOG } = createRequire(import.meta.url)(
		resolve(here, '../dist/nodes/Anonymizator/shared/entities.js'),
	);
	const bundled = ENTITY_CATALOG.map((row) => row.id);
	const loaded = await req('/rest/dynamic-node-parameters/options', {
		method: 'POST',
		cookie,
		body: {
			path: 'parameters.entityTypes',
			methodName: 'getEntityTypes',
			nodeTypeAndVersion: { name: NODE_TYPE, version: 1 },
			currentNodeParameters: { operation: 'protect', detect: 'selected', entityTypes: [] },
			credentials: { [CREDENTIAL_TYPE]: { id: credentialId, name: CREDENTIAL_NAME } },
		},
	});
	const options = loaded.data?.data ?? loaded.data;
	const values = Array.isArray(options) ? options.map((o) => o.value) : [];
	const serverOnly = values.filter((v) => !bundled.includes(v));
	check(
		loaded.status === 200 && bundled.every((id) => values.includes(id)) && serverOnly.length > 0,
		'getEntityTypes returns the bundled rows plus server-only types',
		`HTTP ${loaded.status}, ${values.length} rows, server-only: ${serverOnly.join(', ') || 'none'}`,
	);
}

// --- Import and run the workflow -------------------------------------------------------------
const workflow = JSON.parse(readFileSync(WORKFLOW_FILE, 'utf8'));
for (const node of workflow.nodes) {
	if (node.credentials?.[CREDENTIAL_TYPE]) {
		node.credentials[CREDENTIAL_TYPE] = { id: credentialId, name: CREDENTIAL_NAME };
	}
}
const expectedNodes = workflow.nodes.map((n) => n.name);

const created = await req('/rest/workflows', { method: 'POST', cookie, body: workflow });
if (created.status !== 200) {
	throw new Error(
		`workflow create failed: ${created.status} ${redact(created.data).slice(0, 400)}`,
	);
}
const saved = created.data.data;
log('workflow created:', saved.id);

const run = await req(`/rest/workflows/${saved.id}/run`, {
	method: 'POST',
	cookie,
	body: { workflowData: saved, triggerToStartFrom: { name: 'Start' } },
});
const executionId = run.data?.data?.executionId ?? run.data?.data?.id;
if (!executionId) {
	log('run response:', run.status, redact(run.data).slice(0, 400));
	process.exit(1);
}
log('execution started:', executionId);

let execution;
for (let attempt = 0; attempt < 80; attempt++) {
	const got = await req(`/rest/executions/${executionId}`, { cookie });
	execution = got.data?.data;
	if (execution?.status && !['running', 'new', 'waiting'].includes(execution.status)) break;
	await sleep(1500);
}
const data = typeof execution?.data === 'string' ? unflatten(execution.data) : execution?.data;
const runData = data?.resultData?.runData ?? {};
const topError = data?.resultData?.error;

check(
	execution?.status === 'success',
	`execution ${executionId} status`,
	String(execution?.status),
);
if (topError) log('  workflow error:', topError.message, topError.node?.name ?? '');

// Every node must have run once, without error, and produced at least one item. A node that returns
// no items ends its branch silently, so a missing downstream node is the signal to look for.
for (const name of expectedNodes) {
	const runs = runData[name];
	if (!runs) {
		check(false, `node ran: ${name}`, 'never executed');
		continue;
	}
	const last = runs[runs.length - 1];
	const items = last?.data?.main?.[0] ?? [];
	if (last?.error) {
		check(
			false,
			`node ran: ${name}`,
			`error: ${last.error.message} ${last.error.description ?? ''}`,
		);
		continue;
	}
	check(items.length > 0, `node ran: ${name}`, `${items.length} item(s)`);
	if (name.startsWith('Check')) log(`      ${redact(items[0]?.json ?? {}).slice(0, 300)}`);
}

// --- Import the examples (no run: they call an LLM) ---------------------------------------------
for (const dir of readdirSync(EXAMPLES_DIR, { withFileTypes: true })) {
	if (!dir.isDirectory()) continue;
	const example = JSON.parse(
		readFileSync(resolve(EXAMPLES_DIR, dir.name, 'workflow.json'), 'utf8'),
	);
	// Examples ship the type a Settings → Community Nodes install registers; the Docker n8n loads the
	// package from the custom folder, which registers it as CUSTOM.<node>.
	for (const node of example.nodes) {
		if (node.type.startsWith(PACKAGE_TYPE_PREFIX)) {
			node.type = `CUSTOM.${node.type.slice(PACKAGE_TYPE_PREFIX.length)}`;
		}
		if (node.credentials?.[CREDENTIAL_TYPE]) {
			node.credentials[CREDENTIAL_TYPE] = { id: credentialId, name: CREDENTIAL_NAME };
		}
	}
	const unknown = example.nodes.filter((node) => {
		const type = all.find((t) => t.name === node.type);
		const versions = [type?.version ?? []].flat();
		return !type || !versions.includes(node.typeVersion);
	});
	check(
		unknown.length === 0,
		`example ${dir.name}: every node type and version is known to n8n`,
		unknown.map((n) => `${n.name} (${n.type} v${n.typeVersion})`).join(', '),
	);
	const imported = await req('/rest/workflows', { method: 'POST', cookie, body: example });
	const importedNodes = imported.data?.data?.nodes ?? [];
	check(
		imported.status === 200 && importedNodes.length === example.nodes.length,
		`example ${dir.name}: imports`,
		`HTTP ${imported.status}, ${importedNodes.length} of ${example.nodes.length} nodes`,
	);
	const exampleId = imported.data?.data?.id;
	if (exampleId) {
		await req(`/rest/workflows/${exampleId}/archive`, { method: 'POST', cookie });
		await req(`/rest/workflows/${exampleId}`, { method: 'DELETE', cookie });
	}
}

if (process.env.KEEP_WORKFLOW === '1') {
	log(`kept workflow ${saved.id}: ${BASE}/workflow/${saved.id}`);
} else {
	// n8n 2.x only deletes archived workflows.
	await req(`/rest/workflows/${saved.id}/archive`, { method: 'POST', cookie });
	const removed = await req(`/rest/workflows/${saved.id}`, { method: 'DELETE', cookie });
	log(`workflow ${saved.id} deleted: HTTP ${removed.status} (KEEP_WORKFLOW=1 keeps it)`);
	// The credential holds the real Client Secret; do not leave it in the volume between runs.
	const dropped = await req(`/rest/credentials/${credentialId}`, { method: 'DELETE', cookie });
	log(`credential ${credentialId} deleted: HTTP ${dropped.status} (KEEP_WORKFLOW=1 keeps it)`);
}

log('');
log('Confirm node coverage in the container log:');
log("  docker compose logs n8n | grep 'Running node'");
log(failures === 0 ? 'E2E PASS' : `E2E FAIL (${failures} check(s) failed)`);
process.exit(failures === 0 ? 0 : 1);
