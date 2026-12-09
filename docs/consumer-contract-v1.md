# Identity consumer contracts

Status: released with application/chart **0.7.9**. This document defines the
normative GitHub exchange protocol and the two supported Steward token
contracts. It does not deploy a consumer. See the
[integration guide](integration.md) for end-to-end examples.

## Version compatibility

| Application/chart | Selected policy | Output contract | Status |
| --- | --- | --- | --- |
| 0.7.9 / 0.7.9 | `github-oidc-exchange.apelogic.io/v5` | `steward-task-v2` | Default; behavior and token claims preserved |
| 0.7.9 / 0.7.9 | `github-oidc-exchange.apelogic.io/v6` | `steward-task-v3` | Explicit opt-in |
| 0.7.8 / 0.7.8 | v5 | v2 | Historical pair; same runtime token contract |
| 0.7.8 / 0.7.8 | v6 | v3 | Historical pair; same runtime token contract |
| 0.7.7 / 0.7.7 | v5 | v2 | Historical pair; same runtime token contract |
| 0.7.7 / 0.7.7 | v6 | v3 | Historical pair; same runtime token contract |
| 0.7.6 / 0.7.6 | v5 | v2 | Historical pair; same runtime token contract |
| 0.7.6 / 0.7.6 | v6 | v3 | Historical pair; same runtime token contract |
| 0.7.5 / 0.7.5 | v5 | v2 | Historical pair; same runtime token contract |
| 0.7.5 / 0.7.5 | v6 | v3 | Historical pair; same runtime token contract |
| 0.7.2 / 0.7.2 | v5 | v2 | Historical pair; same runtime token contracts |
| 0.7.2 / 0.7.2 | v6 | v3 | Historical pair; same runtime token contracts |
| 0.7.1 / 0.7.1 | v5 | v2 | Historical pair; same runtime token contracts |
| 0.7.1 / 0.7.1 | v6 | v3 | Historical pair; same runtime token contracts |
| 0.7.0 / 0.7.0 | v5 | v2 | Historical pair; RFC 8414 and OpenID discovery |
| 0.7.0 / 0.7.0 | v6 | v3 | Historical pair; RFC 8414 and OpenID discovery |
| 0.6.0 / 0.6.0 | v5 | v2 | Historical pair; OpenID discovery only |
| 0.6.0 / 0.6.0 | v6 | v3 | Historical pair; OpenID discovery only |
| 0.5.1 / 0.5.1 | v5 | v2 | Historical supported pair; cannot read v6 |

Do not combine an older application with v6. Activation and rollback use the
application/chart revision and policy reference as one unit, with distinct v5
and v6 ConfigMaps. See the [0.7.9 upgrade guide](upgrade-v0.7.9.md).

## Common protocol

| Item | Contract |
| --- | --- |
| Issuer | Exact HTTPS origin in `config.issuerUrl`, without a path, query, fragment, or trailing slash. Runtime and chart validation reject path-bearing issuer URLs. Consumers pin the issuer exactly. |
| Discovery | `GET {issuer}/.well-known/oauth-authorization-server` (RFC 8414). The retained `GET {issuer}/.well-known/openid-configuration` endpoint returns the same document. `issuer`, `jwks_uri`, `token_endpoint`, `github_oidc_exchange_endpoint`, `github_oidc_audience`, `identity_contracts_supported`, and `policy_versions_supported` are authoritative. `generic_oidc_exchange_endpoint` is present only when that profile is enabled. |
| Public keys | `GET {issuer}/jwks.json`. ES256 P-256 keys are always present; RS256 keys appear only with workload exchange. Consumers pin the accepted algorithm per token type. |
| GitHub exchange | `POST {issuer}/v1/exchange` with `Authorization: Bearer <GitHub OIDC JWT>` and an empty body. Success returns `access_token`, `token_type=Bearer`, and `expires_in=120` with `Cache-Control: no-store`. Rejected assertions return 401; unavailable dependencies return 503. |
| GitHub input trust | Exact GitHub issuer `https://token.actions.githubusercontent.com`, configured `github_oidc_audience`, RS256 signature/key, bounded time claims, single-use `jti`, numeric actor/owner/repository IDs, and consistent signed provenance. The job needs `permissions: id-token: write`. |
| Output invariants | ES256; `iss={issuer}`; `aud=["steward-task-api"]`; 120-second TTL; stable `sub=github-actions:actor:{actor_id}`; `jti`, `iat`, `nbf`, `exp`; and `source_provenance` contract `steward.source-provenance/v1`. The caller cannot select any output claim. |
| Replay | Each accepted GitHub assertion `jti` is single-use in namespaced Kubernetes Leases. |

## Optional generic OIDC contract

When `genericOidc.enabled=true`, the public endpoint is
`POST {issuer}/v1/oidc/exchange` with an empty body and
`Authorization: Bearer <source OIDC JWT>`. Only administrator-configured HTTPS
issuers on TCP 443, exact audiences, RS256 signatures, and non-overlapping exact
string claim bindings are accepted. Discovery and JWKS must remain on the
issuer's exact scheme, host, and port. Provider availability does not affect
global `/readyz`; an assertion for an unavailable or hard-stale provider gets
503 without disabling GitHub exchange or a different ready provider. Background
refresh and request-triggered retries are rate-limited.

The request never selects identity. The matched binding supplies the service,
canonical owner ID, and owner email. Success emits an ES256
`steward-task-v2` token for `steward-task-api` with exactly the bound
`service-principal:`, `canonical-user:`, and `task-owner:` groups, and no
`acting-user:` group or source provenance. Its opaque `sub` is derived from
both verified source issuer and source subject, so two providers cannot collide.
A source `jti` is single-use. When
the source has no `jti`, the Jenkins profile requires integer `build_number`
and uses verified issuer, subject, issued-at time, and build number as the
single-use replay identity. Source lifetime must be at most 600 seconds.
API keys are not accepted.

`sub`, `ref`, `workflow_ref`, and `job_workflow_ref` are validated for shape
and internal consistency and retained in signed source provenance. Their
presence does not by itself grant Task authority.

## `steward-task-v2` under policy v5

Policy v5 preserves the existing exact semantics:

- exactly one repository locator: an exact numeric owner/repository ID pair,
  a case-insensitive exact `repository: "owner/repository"`, or a
  case-insensitive owner-wide `owner: "owner"`;
- exact `subjects`, `events`, and `refs` selectors;
- a required verified numeric actor mapping;
- required validated email and canonical-user mapping; and
- policy-owned `groups`, `email`, and `email_verified=true` claims.

The output does not add `actor_login`; its claim set remains compatible with
the existing v2 consumer.

## `steward-task-v3` under policy v6

Policy v6 requires exactly one repository locator: a numeric owner/repository
ID pair, a case-insensitive exact `repository: "owner/repository"`, or a
case-insensitive owner-wide `owner: "owner"`. A numeric rule may use `"*"` as
its repository ID to admit every repository under that exact numeric owner.
Name-based rules require a nonempty exact `events` selector; selectors remain
optional for numeric rules. Rules may overlap; authorization succeeds when any
matching rule passes all its configured selectors. `subjects`, `refs`,
`job_workflow_refs`, and `job_workflow_shas` are optional exact selectors.
`actors`, `allowed_email_domains`, and `acting_group_prefix` form one optional
all-or-none actor-compatibility bundle.

When a selector is present, Identity validates and enforces it. When
these selectors are absent, Identity does not decide which
workflow subjects, events, branches, tags, or pull requests may submit a run.
When the actor compatibility bundle is absent, any positive canonical numeric
actor from the admitted repository can be authenticated without an
Identity actor authorization decision.

The v3 token:

- keeps `sub=github-actions:actor:<positive canonical numeric actor ID>`;
- includes the required bounded signed login as `actor_login` display/audit
  metadata;
- omits `email`, `email_verified`, and `groups` together when the actor
  compatibility bundle is absent;
- includes a complete v2-compatible email and service/acting/canonical group
  set only from a validated configured actor compatibility bundle; and
- always preserves signed source provenance.

The GitHub login is never a durable identity or authorization selector.
Identity authenticates the signed source; Steward performs any user binding
and determines Task authority. Identity does not call Steward or depend on its
runtime state; Steward is a downstream verifier and authorization boundary.

## Source provenance

Both token contracts sign the same `source_provenance` structure:

- contract version and provider;
- numeric repository ID, numeric owner ID, and repository name;
- triggered SHA, run ID, and run attempt;
- event, ref, positive canonical numeric actor ID, and required actor login;
- caller workflow ref/SHA; and
- reusable workflow ref/SHA.

Consumers must validate issuer, audience, ES256, expiry, the selected
`identity_contract`, and source-provenance structure. A v3 consumer must accept
either no `email`/`email_verified`/`groups` claims or a complete valid
v2-compatible set; partial compatibility identity is invalid. It must read the
login from `actor_login` and must not treat repository provenance or display
metadata as sufficient Task authorization. The checked-in
[`steward-task-v3` fixture](steward-task-v3.example.json) is the normative
copy-ready claim shape for the no-compatibility path.

## Optional workload and browser contracts

The internal workload endpoint is
`POST https://{service}.{namespace}.svc.cluster.local:8443/v1/workload/exchange`.
It uses Kubernetes TokenReview with an exact configured input audience and
selects the output solely from the exact service-account policy entry. A role
entry issues an RS256 `openshell-workload-v1` token. An entry with `task`
issues an ES256 `steward-task-v2` token for `steward-task-api`, with the bound
owner as verified email and exactly one service, canonical-user, and task-owner
group. The task profile has no acting-user group or source provenance and
consumes the projected token `jti` once through the replay ledger. The route is
never public. Standard values and exact cross-product joins are documented in the
[workload-exchange pairing guide](steward-openshell-workload-pairing.md).

The optional browser HOP-1 profile requires workload exchange and follows its
separate [v1 contract](browser-hop1-contract-v1.md). Neither optional profile
changes the GitHub v5/v6 selection.

The steward-run reusable workflow defaults to discovery from the exact
`steward-api-url`. It reads that server's RFC 9728 protected-resource metadata,
requires one Identity issuer, then reads Identity's RFC 8414 metadata and uses
the advertised `token_endpoint` and `github_oidc_audience`. Callers omit
`identity-exchange-url` and `identity-exchange-audience` in the normal path.
Those two inputs remain deprecated compatibility controls: a nonempty URL
bypasses discovery, the audience is valid only with that URL, and both reviewed
values should be supplied together for an intentional rollback.

During key rotation, consumers accept all published overlapping JWKS `kid`s
until the old 120-second token lifetime plus clock skew has elapsed. A
consumer that fetches the issuer JWKS may refresh on an unknown `kid`. A
consumer that reads a mounted or otherwise static JWKS cannot do that: its
operator must publish the exported overlap set and reload every verifier
before Identity activates the new signing key. Never disable signature,
issuer, audience, algorithm, or contract-version verification.
