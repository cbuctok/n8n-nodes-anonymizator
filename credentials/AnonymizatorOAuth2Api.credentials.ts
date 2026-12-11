import { GATEWAY_BASE_URL } from '../nodes/Anonymizator/shared/types';

import type { ICredentialTestRequest, ICredentialType, Icon, INodeProperties } from 'n8n-workflow';

/**
 * The organisation's Anonymizator service identity: OAuth2 client credentials with the Client ID and
 * Client Secret its Anonymizator administrator issued. There is no browser step; n8n fetches an
 * access token from the identity provider on first use and fetches a new one after a 401.
 */
export class AnonymizatorOAuth2Api implements ICredentialType {
	name = 'anonymizatorOAuth2Api';

	extends = ['oAuth2Api'];

	displayName = 'Anonymizator OAuth2 API';

	icon: Icon = {
		light: 'file:../icons/anonymizator.svg',
		dark: 'file:../icons/anonymizator.dark.svg',
	};

	documentationUrl =
		'https://github.com/cbuctok/n8n-nodes-anonymizator?tab=readme-ov-file#credentials';

	// Client ID and Client Secret come visible from oAuth2Api; the rest of oAuth2Api is fixed here.
	// `authentication: header` sends the client ID and secret as HTTP Basic and keeps oAuth2Api's
	// body-only fields hidden. The scope asks for a token whose audience is the Anonymizator project.
	properties: INodeProperties[] = [
		{ displayName: 'Grant Type', name: 'grantType', type: 'hidden', default: 'clientCredentials' },
		{
			displayName: 'Access Token URL',
			name: 'accessTokenUrl',
			type: 'hidden',
			default: 'https://auth.prosecco37.com/oauth/v2/token',
		},
		{
			displayName: 'Scope',
			name: 'scope',
			type: 'hidden',
			default: 'openid urn:zitadel:iam:org:project:id:385228420042195233:aud',
		},
		{ displayName: 'Authentication', name: 'authentication', type: 'hidden', default: 'header' },
		// Encryption (gateway docs/HPKE-V3-EXPERIMENTAL.md, section 9.3). Kept last and behind a
		// gate: it is a property of the connection (how the text is encrypted to the gateway), so it
		// belongs here rather than in every node's options, and the default needs no attention.
		// `postQuantum` keeps its name and values from the API key credential of 0.4.0 and 0.5.0
		// (a boolean in 0.4.0): `false` or absent is Automatic, `true` is Always Post-Quantum. Hiding
		// the gate hides the field, and n8n then passes no value, which is Automatic.
		{
			displayName: 'Show Experimental Options',
			name: 'showExperimental',
			type: 'boolean',
			default: false,
			description:
				'Whether to show the Encryption setting, whose Always Post-Quantum choice is experimental',
		},
		{
			displayName: 'Encryption',
			name: 'postQuantum',
			type: 'options',
			options: [
				{
					name: 'Always Post-Quantum (Experimental)',
					value: true,
					description:
						"Always the post-quantum protocol. Where Node.js has no ML-KEM of its own, uses a bundled copy of @noble/post-quantum, which has not been independently audited. Protect and Detect fail instead of using standard encryption when the gateway doesn't offer it.",
				},
				{
					name: 'Automatic',
					value: false,
					description:
						'Post-quantum (X-Wing) when Node.js has ML-KEM built in (24.7.0 and later) and the gateway offers it, standard encryption otherwise. Never uses bundled post-quantum code.',
				},
			],
			default: false,
			displayOptions: { show: { showExperimental: [true] } },
			description:
				'How Protect and Detect encrypt the text for the gateway. Each output item reports the encryption used in its encryption field. The connection test checks standard encryption only.',
		},
	];

	// Runs through n8n's OAuth2 path: fetches a token with the Client ID and Client Secret, then
	// calls the gateway with it. A rejected Client ID or Client Secret fails at the token request,
	// with the identity provider's answer. The gateway answers a rejected token with a 302 to its
	// login page when the request does not ask for JSON (a 401 when it does), so redirects are not
	// followed and both are mapped.
	test: ICredentialTestRequest = {
		request: {
			baseURL: GATEWAY_BASE_URL,
			url: '/v1/keyconfig',
			method: 'GET',
			disableFollowRedirect: true,
		},
		rules: [
			{
				type: 'responseCode',
				properties: {
					value: 302,
					message:
						"The gateway refused the access token issued for this Client ID. Ask your organisation's Anonymizator administrator to check the Client ID.",
				},
			},
			{
				type: 'responseCode',
				properties: {
					value: 401,
					message:
						"The gateway refused the access token issued for this Client ID. Ask your organisation's Anonymizator administrator to check the Client ID.",
				},
			},
			{
				type: 'responseCode',
				properties: {
					value: 403,
					message:
						"The Client ID is valid but has no access to Anonymizator (missing role). Ask your organisation's Anonymizator administrator to grant it.",
				},
			},
		],
	};
}
