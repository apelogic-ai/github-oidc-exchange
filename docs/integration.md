# Integration guide — github-oidc-exchange 0.7.9

This guide connects GitHub Actions to Identity and then to Steward through
steward-run. It complements the [quickstart](quickstart.md),
[installation guide](installation.md), and normative
[consumer contracts](consumer-contract-v1.md).
Operational probes, log reasons, and metrics are defined by the
[operator observability contract](operator-observability-contract-v1.md).

## 1. Discover the exchange contract

Pin the issuer URL, then obtain the exchange endpoint and exact GitHub input
audience from discovery:

```sh
export IDENTITY_ISSUER=https://identity.example.org
discovery_file="$(mktemp)"
chmod 0600 "$discovery_file"
curl -fsS "$IDENTITY_ISSUER/.well-known/oauth-authorization-server" >"$discovery_file"
jq -e --arg issuer "$IDENTITY_ISSUER" '
  .issuer == $issuer and
  .github_oidc_exchange_endpoint == ($issuer + "/v1/exchange") and
  (.github_oidc_audience | type == "string" and length > 0) and
  (.identity_contracts_supported | index("steward-task-v2")) and
  (.identity_contracts_supported | index("steward-task-v3"))
' "$discovery_file" >/dev/null
export IDENTITY_EXCHANGE_URL="$(jq -er .github_oidc_exchange_endpoint "$discovery_file")"
export IDENTITY_AUDIENCE="$(jq -er .github_oidc_audience "$discovery_file")"
rm "$discovery_file"
```

Identity requires `IDENTITY_ISSUER` to be an HTTPS origin without a path, query,
or fragment. The retained `/.well-known/openid-configuration` endpoint returns
the same metadata document for integrations that already use OpenID discovery.

The GitHub input audience differs from the fixed output audience
`steward-task-api`. Neither flow uses a GitHub OAuth App.

## Jenkins OIDC Provider profile

Jenkins callers use an OIDC assertion from the Jenkins OIDC Provider plugin;
there is no API-key or request-selected identity path. Configure a dedicated
audience for Identity and these source claims:

- exact issuer `<jenkins-base-url>/oidc`;
- exact audience matching the policy provider;
- default exact job-URL `sub`;
- integer `build_number`; and
- token lifetime no greater than 600 seconds.

The current plugin signs `iss`, `aud`, `iat`, `exp`, the job URL `sub`, and
`build_number`, but does not emit `jti` or `nbf`. Identity therefore derives a
single-use replay identity from the verified issuer, subject, issued-at time,
and build number. Two tokens for the same build issued in the same second fail
closed as a replay. If a future provider supplies `jti`, Identity requires it
to be nonempty and at most 128 bytes and never falls back when it is malformed.

Start from [`oidc-policy-contract.example.json`](oidc-policy-contract.example.json).
Each binding must include exact `sub`; additional exact signed string claims
may narrow it. Two bindings for one provider must differ on at least one claim
they both contain. The `task` block is the only source of the issued service
and owner:

```json
{
  "claims": {"sub": "https://ci.example.invalid/job/release/"},
  "task": {
    "service": "automation-worker",
    "owner_canonical_user_id": "usr_0123456789abcdef0123456789abcdef",
    "owner_email": "owner@example.invalid"
  }
}
```

Keep the assertion in a masked, job-scoped variable supplied by the Jenkins
OIDC credential binding, disable shell tracing, and exchange it directly:

```sh
set +x
umask 077
status="$(curl -sS -o identity-token.json -w '%{http_code}' \
  -X POST -H "Authorization: Bearer $JENKINS_OIDC_TOKEN" --data-binary '' \
  "$IDENTITY_ISSUER/v1/oidc/exchange")"
unset JENKINS_OIDC_TOKEN
test "$status" = 200
jq -e '.token_type=="Bearer" and .expires_in==120' identity-token.json >/dev/null
rm -f identity-token.json
```

Never print or archive either token. The provider discovery document and JWKS
must be HTTPS on the issuer's exact scheme and host on TCP 443; configure
`networkPolicy.httpsEgressCidrs` accordingly. A Jenkins instance whose
certificate chains to a private CA needs that CA's public certificate in
`genericOidc.additionalCaSecret`; see the
[installation guide](installation.md#enable-optional-generic-oidc-exchange).

## 2. Observe signed GitHub claims

Do not infer `sub`, numeric IDs, refs, or reusable-workflow claims. Copy
[`github-oidc-claim-probe.yml`](examples/github-oidc-claim-probe.yml) into
an access-restricted workflow repository, pin it to a reviewed 40-character
commit, and call it from the intended repository:

```yaml
name: Observe Identity claims
on: workflow_dispatch
permissions: {}
jobs:
  claims:
    permissions:
      contents: read
      id-token: write
    uses: ORG/IDENTITY_WORKFLOWS/.github/workflows/identity-claim-probe.yml@REVIEWED_40_HEX_COMMIT
    with:
      identity-exchange-audience: EXACT_DISCOVERED_AUDIENCE
```

The reusable workflow exposes only an allowlisted claim projection. Review:

- exact `iss`, requested `aud`, `sub`, `ref`, and `event_name`;
- numeric `repository_owner_id`, `repository_id`, and `actor_id`;
- `workflow_ref`, `workflow_sha`, `job_workflow_ref`, and the 40-character
  `job_workflow_sha`; and
- run ID, attempt, and triggered SHA.

Remove the probe after verification. Never print, upload, or retain the raw
assertion.

GitHub's classic branch subject is
`repo:ORG/REPO:ref:refs/heads/BRANCH`. A repository with an immutable-ID
subject template may emit
`repo:ORG@<owner-id>/REPO@<repo-id>:ref:refs/heads/BRANCH` instead. Check the
live customization with `gh api repos/OWNER/REPO/actions/oidc/customization/sub`;
custom templates can select different keys or ordering, so only the probed
exact `sub` belongs in a `subjects` selector.

The corresponding selector fragments are deliberately literal:

```json
{"subjects":["repo:ORG/REPO:ref:refs/heads/main"]}
```

```json
{"subjects":["repo:ORG@123456/REPO@789012:ref:refs/heads/main"]}
```

## 3. Select and install a policy

The chart defaults to v5. Choose exactly one path.

### Preserve v5 and `steward-task-v2`

Copy `docs/policy-contract.example.json`. Replace every example value with
reviewed values. v5 requires exact subject, event, ref, one repository locator,
and a verified numeric actor mapping. The locator may be the existing exact
`owner_id` plus `repository_id` pair, a case-insensitive
`repository: "owner/repo"`, or a case-insensitive `owner: "org"`. Name-based
rules retain the required event boundary.

```sh
umask 077
install -m 0600 docs/policy-contract.example.json ./private/policy-v5.json
jq empty ./private/policy-v5.json
kubectl --kubeconfig "$IDENTITY_KUBECONFIG" --context "$IDENTITY_CONTEXT" \
  -n "$IDENTITY_NAMESPACE" create configmap github-oidc-exchange-policy \
  --from-file=policy.json=./private/policy-v5.json
```

Set:

```yaml
config:
  policyContract: github-oidc-exchange.apelogic.io/v5
  policyConfigMapName: github-oidc-exchange-policy
```

### Opt in to v6 and `steward-task-v3`

Copy `docs/policy-contract-v6.example.json`. Each v6 entry uses exactly one
locator: the existing numeric ID pair, a case-insensitive
`repository: "owner/repo"`, or a case-insensitive `owner: "org"`. Both
name-based forms require nonempty `events`. To deliberately admit every
repository under one immutable numeric owner, retain its numeric `owner_id`
and set `repository_id` to `"*"`. Owner-wide and exact rules may overlap;
authorization succeeds when any matching rule passes all its configured
selectors. Omitted actors or other selectors mean Identity does not choose
which actors, branches, tags, pull requests, events, or workflow subjects may
submit. Signed provenance is still checked and preserves the concrete
repository ID. This wider trust boundary includes repositories created after
the policy was deployed; use exact repository IDs unless that behavior is
intended.

For example, these name-based entries admit one repository and one different
organization while retaining an event boundary:

```json
{"repository":"example-org/example-repo","events":["workflow_dispatch"]}
```

```json
{"owner":"another-example-org","events":["workflow_dispatch"]}
```

For example, this v6 repository entry admits one immutable owner while keeping
an exact event, branch, reusable-workflow reference, and reusable-workflow
commit boundary:

```json
{
  "owner_id": "227278099",
  "repository_id": "*",
  "events": ["workflow_dispatch"],
  "refs": ["refs/heads/main"],
  "job_workflow_refs": [
    "apelogic-ai/identity-workflows/.github/workflows/exchange.yml@refs/heads/main"
  ],
  "job_workflow_shas": ["23456789abcdef0123456789abcdef0123456789"]
}
```

Add `subjects`, `events`, `refs`, `job_workflow_refs`, or
`job_workflow_shas` only when Identity must retain that exact restriction.
Actor compatibility is an all-or-none bundle:
`actors`, `allowed_email_domains`, and `acting_group_prefix` must either all be
present or all be absent. When present, only mapped verified actors are
accepted and Identity emits a complete v2-compatible email/group identity.
When absent, `email`, `email_verified`, and `groups` are all omitted.

```sh
umask 077
install -m 0600 docs/policy-contract-v6.example.json ./private/policy-v6.json
jq empty ./private/policy-v6.json
kubectl --kubeconfig "$IDENTITY_KUBECONFIG" --context "$IDENTITY_CONTEXT" \
  -n "$IDENTITY_NAMESPACE" create configmap github-oidc-exchange-policy-v6 \
  --from-file=policy.json=./private/policy-v6.json
```

Set all three fields explicitly in one Helm revision:

```yaml
config:
  policyContract: github-oidc-exchange.apelogic.io/v6
  policyConfigMapName: github-oidc-exchange-policy-v6
rolloutRevisions:
  githubPolicy: v6-rev-1
```

Do not modify or delete the v5 ConfigMap. Follow the
[0.7.9 upgrade guide](upgrade-v0.7.9.md) for preflight and atomic rollback.

## 4. Prove exchange behavior

Copy [`github-oidc-exchange-smoke.yml`](examples/github-oidc-exchange-smoke.yml)
into the controlled reusable-workflow repository and pin its commit:

```yaml
name: Verify Identity exchange
on: workflow_dispatch
permissions: {}
jobs:
  admitted:
    permissions:
      contents: read
      id-token: write
    uses: ORG/IDENTITY_WORKFLOWS/.github/workflows/identity-exchange-smoke.yml@REVIEWED_40_HEX_COMMIT
    with:
      identity-exchange-url: https://identity.example.org/v1/exchange
      identity-exchange-audience: EXACT_DISCOVERED_AUDIENCE
      expected-http-status: "200"
```

Use a fresh assertion for each negative case. Both policies must reject a
wrong issuer, wrong audience, wrong configured numeric owner/repository pair
or repository/owner name, malformed provenance, invalid
signature/key/algorithm, expired assertion, and replayed `jti`. For v5, also
prove disallowed subject/event/ref and unmapped actor are rejected. For v6,
test only the optional selectors actually configured; an omitted selector
intentionally does not restrict that dimension.

Treat 503 as dependency failure, not admission denial. Do not edit JWTs as a
substitute for real signed test cases and never upload response bodies.

## 5. Connect Steward

Before selecting v6, verify the deployed Steward consumer accepts
`steward-task-v3`, reads the bounded `actor_login` metadata field, and accepts
either no compatibility identity claims or the complete validated set. Use
the checked-in [v3 conformance fixture](steward-task-v3.example.json). Steward
must validate:

- exact Identity issuer and `aud=["steward-task-api"]`;
- ES256 signature from the issuer JWKS;
- current `iat`, `nbf`, and `exp` within the two-minute lifetime;
- the selected `identity_contract`; and
- signed source provenance.

Identity authenticates the signed GitHub source. Steward owns any user binding
and the decision that the authenticated source may create or operate a Task.
Repository identity, actor login, and provenance are not sufficient Task
authority by themselves. Identity has no runtime dependency on Steward and
does not query Steward users, Tasks, or authorization policy.

A minimal pinned steward-run caller is:

```yaml
name: Governed Steward task
on: workflow_dispatch
permissions: {}
jobs:
  governed:
    permissions:
      contents: read
      id-token: write
    uses: ORG/steward-run/.github/workflows/steward-task-customer.yml@REVIEWED_40_HEX_COMMIT
    with:
      runner-label: steward-run
      workflow: REVIEWED_STEWARD_WORKFLOW_REFERENCE
      input-artifact: request
      output-artifact: result
      steward-api-url: https://steward.example.org
```

Authentication discovery is the default. steward-run starts from the exact
`steward-api-url`, reads its RFC 9728 protected-resource metadata, requires one
Identity authorization server, then reads Identity's RFC 8414 metadata and
uses its `token_endpoint` and `github_oidc_audience`. The reusable workflow
requests GitHub OIDC, exchanges it for the fixed Steward token, and sends that
token to Steward. The caller therefore does not pass Identity's endpoint or
input audience in the normal path.

`steward-api-url` must equal Steward's `taskIdentity.resource` exactly;
trailing-slash and other string differences are rejected. The pinned
[Steward 0.3.2 values contract](https://github.com/apelogic-ai/steward/blob/v0.3.2/charts/steward/values.yaml)
and
[steward-run 0.7.2 discovery contract](https://github.com/apelogic-ai/steward-run/blob/v0.7.2/docs/installation.md#authentication-discovery-contract)
are authoritative for the two sides of this join.

The optional `identity-exchange-url` and `identity-exchange-audience` inputs
are deprecated compatibility controls. A nonempty URL bypasses discovery; if
used for rollback, supply both reviewed values. An audience without the URL is
rejected. Pin the reusable workflow commit and Steward API origin in either
path. An ARC registration secret is unrelated to this exchange, and Identity
does not call Steward during discovery or exchange.

For internal Kubernetes callers using the OpenShell role profile or the
pure-service Steward task profile, use the exact audience, ServiceAccount,
policy, TLS, and claim joins in the
[workload-exchange pairing guide](steward-openshell-workload-pairing.md).

## Completion checklist

- Both metadata endpoints return the same exact exchange endpoint/audience and
  both supported contract versions.
- One real assertion exchanges successfully and replay is denied.
- Wrong issuer, audience, owner ID, and repository ID are denied.
- Configured optional selectors are each proven exact; omitted selectors are
  verified not to impose an Identity authorization decision.
- Steward verifies the chosen v2 or v3 contract and source provenance.
- steward-run discovers Identity from the exact Steward API origin without
  explicit exchange inputs in the normal path.
- The Steward workload audience, controller ServiceAccount, Identity policy,
  and OpenShell issuer/audience/role settings match exactly.
- v3 operation succeeds with `actor_login` and with `email`, `email_verified`,
  and `groups` all absent when the actor compatibility bundle is absent.
- Evidence contains immutable revisions and public key IDs, never tokens,
  policy mappings, or authorization headers.
