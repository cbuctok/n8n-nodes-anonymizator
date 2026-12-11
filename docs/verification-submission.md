# n8n-nodes-anonymizator verification submission

Cover note, reviewer notes and video outline for the community node verification request. This file
is not part of the npm package (`files` lists only `dist` and `NOTICE`).

## What to submit

| Field | Value |
| --- | --- |
| Package | `n8n-nodes-anonymizator` |
| Version | `0.3.0` (long texts split into parts), **pending**: approve the staged version on npmjs.com, so it carries a provenance attestation from GitHub Actions. Also the version installed in the video. |
| Repository | https://github.com/cbuctok/n8n-nodes-anonymizator |
| Video | `<link>` |
| Node API version | 1 |
| Credential type | `anonymizatorOAuth2Api` (OAuth2 client credentials: Client ID and Client Secret) |
| Reviewer service identity | TODO(reviewer-key): how the reviewer gets a working Client ID and Client Secret |

**Do not submit `0.1.0` or `0.1.1`.** `0.1.0` was published by hand (npm only lets a trusted publisher
be added to a package that already exists), so it has no provenance attestation. Both speak only
version 1 of the gateway's protocol, which the gateway stops accepting before 2027-02-16, so a
reviewer installing them would test a node that is about to stop working. Every version from `0.1.1`
on is staged by `publish.yml` from a tag.

Before sending, check:

- `npm view n8n-nodes-anonymizator@0.3.0 dist.attestations` is not empty;
- `npm run smoke` and `npm run n8n:reset && npm run e2e` passed on the tagged commit (they need the
  service identity and Docker, so CI cannot run them);
- the README's Credentials section names where to get a Client ID and Client Secret;
- the reviewer has a Client ID and Client Secret (TODO(reviewer-key)).

## Cover note

> Hello,
>
> Attached is the walkthrough video for `n8n-nodes-anonymizator`, plus the notes below on what it
> demonstrates and how it was verified.
>
> The node keeps personal data out of LLM prompts. **Protect** finds names, email addresses, IBANs,
> national ID numbers and similar data in a text and replaces them with placeholders such as
> `[PERSON_a7k2q]`; **Reveal** puts the real values back into the model's answer; **Detect** reports
> what a text contains without changing it, for routing. Detection runs on the Anonymizator privacy
> gateway operated by Prosecco 37: the text is HPKE-encrypted to the gateway, which answers with
> positions only. The placeholders, the map and Reveal are computed inside n8n, by the same engine as
> the Anonymizator browser extension, so ID files move between the two. The list of entity types
> comes from a document the gateway signs, so installs pick up new types without an update.
>
> The video installs version 0.3.0 from npm through **Settings → Community Nodes**, creates the
> credential and runs its test, then runs the example workflow from the repository (Protect, a Basic
> LLM Chain, Reveal) and shows the round trip. Nothing is loaded from a local folder and nothing is
> patched on the instance.
>
> Happy to answer anything about the design, the encryption or the parts the video does not cover.
>
> Greg Evseev
> greg@digitaliziran.si

## How it differs from the built-in Guardrails node

The verification guidelines ask that a node not duplicate an existing one. Guardrails' **Sanitize
Text** overlaps in purpose, not in function (checked against `@n8n/n8n-nodes-langchain` 2.44.3, the version n8n 2.44.5 ships):

- **Detection.** Guardrails' PII check is 36 regular expressions with no validation (no Luhn or
  mod-97 check), and none of its types is a person name; a name is caught only by a custom regex that
  lists it. Its LOCATION type is a street-suffix pattern. Anonymizator uses named-entity recognition
  on the gateway for names and locations, and recognisers for regional identifiers that Guardrails
  does not cover (Slovenian EMŠO, tax and ZZZS numbers, Croatian OIB, Austrian social insurance
  number). NER is statistical and can miss a name; the README says so.
- **Reversibility.** Guardrails replaces every value of a type with the same tag (`<EMAIL_ADDRESS>`)
  and has no restore step; it does list the matched originals in its `checks` output. Anonymizator
  gives each value its own placeholder, outputs a placeholder map, and has a Reveal operation that
  runs without a credential or network access. Masking styles (`[PERSON]`, `[REDACTED]`) exist too.
- **Where things run.** Guardrails' Sanitize Text runs inside n8n and sends nothing (its LLM-based
  checks are in Check Text for Violations and use the connected chat model). Anonymizator sends the
  encrypted text to its gateway for detection; the map is created and kept inside n8n.

## Similar verified community nodes

Each sentence is from reading the latest published package (checked 2026-10-22); none is a criticism.

- **Privent** (`n8n-nodes-privent`): defaults to a local regex mode and offers cloud modes that by default send
  the text over TLS to its backend, where the API-key mode also keeps the values; Anonymizator always sends
  the text HPKE-encrypted to a gateway that returns positions only, and keeps the map on the n8n item
  where it can be continued, shared across items or exported as an ID file.
- **Miravig** (`n8n-nodes-miravig`): detects entirely inside n8n with checksum-validated patterns and
  heuristic name and address rules, and (with a licence) masks with one-way tokens, numbered for
  names (its Unmask restores only user-supplied glossary terms); Anonymizator sends text to a remote
  gateway for NER-based detection of names and locations and pseudonymises the detected values
  reversibly.
- **doccape** (`@scitlab/n8n-nodes-doccape`): its server performs the anonymisation and returns the
  result; Anonymizator's gateway returns positions only, and substitution, the map and the restore
  step run inside n8n.
- **PromptLock Guard** (`n8n-nodes-promptlock-guard`): scores text for compliance and prompt-injection
  risk, routes it to four outputs and redacts server-side with type tags; Anonymizator does no risk
  scoring or injection screening and focuses on reversible pseudonymisation with a local Reveal.
- **PII Guardrails** (`n8n-nodes-piiguardrails`): its server masks the text and returns the
  placeholder map, and its Unmask sends the text and that map back to the server; Anonymizator's
  gateway returns positions only, and substitution, the map and Reveal run inside n8n.
- **SoterAI** (`n8n-nodes-soterai`): screens prompts and outputs for injection, jailbreaks, secrets
  and PII and redacts one-way, with a local mode; Anonymizator does no threat screening and focuses
  on reversible pseudonymisation with a local Reveal.

## Notes for the reviewer

- **Scope**: no runtime dependencies. `dist/` requires only `n8n-workflow` and Node.js's built-in
  `node:crypto`; `npm pack` yields 75 files (147 kB). No `eslint-disable` comments anywhere. The
  scanner (`@n8n/scan-community-package` 0.40.0) runs in CI on the source and on the packed tarball.
- **Transport**: every request goes through `helpers.httpRequestWithAuthentication`, so n8n's proxy
  settings and timeouts apply. There is no base URL field: the node only talks to
  `https://anon.prosecco37.com`, because it only trusts keys signed through a chain from the root
  keys pinned in the node.
- **Encryption, fail closed**: the text is sealed with HPKE (RFC 9180, X25519 / HKDF-SHA256 /
  AES-256-GCM, the gateway's protocol v2) to the gateway's current key, padded to fixed size
  buckets, and freshly sealed for every attempt. The key configuration must verify through an
  Ed25519 chain: one of two pinned roots (primary and backup) signs a delegation for this host
  (at most 32 days), the delegated key signs the key list, and each key carries a signed expiry. If the
  check fails (for example behind a TLS-inspecting proxy), nothing is sent and the item stops with
  an explanation. The implementation is checked against the RFC 9180 test vector, every case of the
  gateway's published protocol vectors, an independent HPKE recipient, and the browser extension's
  own HPKE code in the unit tests.
- **Ranges only, stateless gateway**: the gateway receives the encrypted text (plus an optional
  entity-type filter, and a flag asking for review-only spans when the user opts in) and answers
  with entity types, positions and scores. It never sees placeholders or the map. A signed
  capabilities document from the gateway can add entity types to the node's list but never remove
  any. The README's "What leaves n8n" section lists every request and field sent.
- **Credential**: OAuth2 client credentials (it extends `oAuth2Api`); only Client ID and Client
  Secret are shown, the token URL and scope are fixed. n8n fetches and renews the tokens.
- **Credential test**: n8n fetches a token, then `GET /v1/keyconfig` with redirects disabled. The
  gateway's front end answers a refused token with a 302 to its login page (or 401 when JSON is
  asked for), so the test maps 302 and 401 to "The gateway refused the access token" and 403 to "no
  access to Anonymizator"; following the redirect would make a refused token look valid.
- **Reveal needs no credential**: the credential is declared only for Protect and Detect
  (`displayOptions`, as n8n's own Crypto node does), and Reveal makes no request.
- **Tool use**: `usableAsTool: true`. Everything a tool returns goes back to the model, so Protect
  has an **Include Placeholder Map** option (on by default for normal workflows): turned off, the
  tool returns only placeholders. Detect returns no values unless **Include Values** is on. Reveal
  carries a notice not to expose it as a tool where the agent's output leaves the user's control.
  The README has a safe recipe; the recommended layout is Protect before the agent and Reveal after.
- **Cost**: one gateway request per item for Protect and Detect, or one per part for a text longer
  than the gateway's per-request limit (14,000 characters on the hosted gateway; the node splits at
  line ends and merges the results, see the README's "Long texts"), plus a key fetch at most every
  ten minutes and a capabilities fetch at most every five; Reveal is free and offline. Items and
  parts run one after another.
- **Execution data**: n8n stores the original text and the map in execution data like any output;
  the Protect notice says so, and the example workflow does not save successful production runs.

## Measured checks

Run on the commit to be tagged:

- `npm run lint`, `npx tsc --noEmit -p .`, `node scripts/check-node-fields.mjs`: pass.
- `npm test`: unit tests against `dist/` (1043 on 2026-10-24, none skipped), including the RFC 9180 vector, the
  gateway's protocol and capabilities vectors, a fake HPKE gateway for every status and retry path,
  and differential and interop tests against the Anonymizator browser extension's own files.
- `npm run scan` (`@n8n/scan-community-package` 0.40.0): `[PASS] source` and `[PASS] packed tarball`.
- `npm run smoke`: the built node against the production gateway with synthetic data (24 scenarios:
  key configuration and capabilities verification, a ~40,000-character Protect and a Detect sent in
  parts, Protect in every style, Detect,
  Ignore Terms, Include Placeholder Map off, Additionally Protect, Include Possible IDs, the entity
  type list, Reveal, a rejected key).
- `npm run e2e`: a real n8n 2.44.5 in Docker runs a 19-node workflow covering every operation and
  option, checks the credential test, the entity type list and the tool variant, and imports the
  example workflow.

## Video outline

1. **Install**: Settings → Community Nodes → Install → `n8n-nodes-anonymizator` (version 0.3.0).
   Show the node in the nodes panel (search "PII" or "anonymize").
2. **Credential**: create an **Anonymizator OAuth2 API** credential, enter the Client ID and
   Client Secret, save, and show the successful test.
3. **Example workflow**: import `examples/protect-llm-reveal/workflow.json`, select the credential
   on *Protect* and an OpenAI credential on the chat model.
4. **Run**: open *Protect* and show `protectedText` with placeholders and the `placeholderMap`; open
   *Draft Reply* and show the model saw only placeholders; open *Reveal* and show `revealedText`
   with the real values and an empty `unresolvedPlaceholders`.
5. **Detect**: add a Detect node on the same text and show `hasPersonalData` and `countsByType`.
   Switch Detect to *Selected Types* and open **Entity Type Names or IDs**: the list holds the
   built-in types plus the ones the gateway's signed capabilities add (for example *Social handles*).
6. **Additionally Protect (short)**: on Protect, tick *All Currency Values* and *Company Names (With
   Legal Suffixes Only)* and show `[AMOUNT_…]` and `[COMPANY_…]` for "EUR 1,250.00" and
   "Sonce d.o.o."; these are found inside n8n and never sent.
7. **Tool use (short)**: attach Anonymizator to an AI Agent as a tool with Include Placeholder Map
   off and show the tool output carries no map.

## Placeholders to replace before sending

- `<link>`: the video URL.
- Where users and reviewers get a Client ID and Client Secret: their organisation's administrator
  creates the pair at <https://billing.prosecco37.com>, under **Service identities**.
- TODO(reviewer-key): a working Client ID and Client Secret for the reviewer, and how they are
  delivered.
- If the video was recorded against a version other than 0.3.0, correct the version row.
