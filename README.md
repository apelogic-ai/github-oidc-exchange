# github-oidc-exchange

`github-oidc-exchange` 0.7.9 is an MIT-licensed, fork-installable Kubernetes
identity service. It verifies short-lived GitHub Actions OIDC assertions and
issues two-minute ES256 tokens for Steward. An optional internal workload
profile uses Kubernetes TokenReview and policy-selected bindings to issue
RS256 OpenShell tokens or pure-service ES256 Steward task tokens. The optional
generic OIDC profile admits exact administrator-bound service identities from
issuers such as Jenkins. The optional Steward browser HOP-1 bridge is disabled
by default. This service is not a general OAuth provider or GitHub OAuth App.

Start with the [baseline quickstart](docs/quickstart.md). The
[installation guide](docs/installation.md) covers artifact publication,
Kubernetes inputs, exposure, TLS, activation, rollback, rotation, and
uninstall. The [integration guide](docs/integration.md) provides GitHub Actions
and steward-run examples. The [consumer contract](docs/consumer-contract-v1.md)
defines the normative routes, audiences, token contracts, and verification
requirements.

The signed OCI Helm chart is also listed on
[Artifact Hub](https://artifacthub.io/packages/helm/github-oidc-exchange/github-oidc-exchange).

Release 0.7.9 supports two GitHub policy/token paths:

| Policy | Activation | Identity decision | Issued contract |
| --- | --- | --- | --- |
| `github-oidc-exchange.apelogic.io/v5` | Default and upgrade-safe | Exact subject, event, ref, and mapped numeric actor, plus one repository locator | `steward-task-v2`, unchanged |
| `github-oidc-exchange.apelogic.io/v6` | Explicit opt-in | One repository locator plus only the optional selectors that are present | `steward-task-v3` |

The chart defaults to v5. Upgrading the 0.7.9 application while retaining the
existing v5 ConfigMap therefore preserves the v5 authorization decisions and
v2 token shape. Activating v6 requires `config.policyContract`,
`config.policyConfigMapName`, and `rolloutRevisions.githubPolicy` to select and
roll out a separately created v6 policy object. Never rewrite or delete the v5
object during activation. Rollback after v6 activation switches the
application/chart revision and policy reference back together. See the
[0.7.9 upgrade guide](docs/upgrade-v0.7.9.md).

In v6, repository `subjects`, `events`, and `refs` are independent optional
compatibility selectors. `actors`, `allowed_email_domains`, and
`acting_group_prefix` form one optional all-or-none compatibility bundle so
Identity can emit either no legacy identity claims or a complete validated v2
identity. When that bundle is absent, any positive canonical numeric actor
from the admitted repository is authenticated. When subjects, events,
or refs are absent, Identity does not decide which branches, tags, pull
requests, workflow subjects, events, or actors may submit a run. Those signed
values remain validated source provenance. Steward remains responsible for
user binding and Task authority. Identity has no runtime dependency on Steward
and does not query Steward users, policies, or Tasks; Steward is a downstream
verifier of the issued contract.

Both policies accept an exact immutable numeric ID pair or a case-insensitive
`repository: "owner/repo"` locator. They also accept a case-insensitive
`owner: "org"` locator for every repository whose verified GitHub
`repository_owner` claim names that owner. Name-based rules require a nonempty
`events` selector. A rule contains exactly one locator. Multiple rules may
overlap; a request is authorized when any matching rule passes all its selectors.

Policy v6 may also set `repository_id` to `"*"` for one numeric `owner_id`. That
explicit rule admits repositories owned by that immutable owner while still
enforcing every configured subject, event, ref, reusable-workflow ref, and
reusable-workflow SHA selector. Per-repository numeric IDs remain the default,
overlapping owner-wide and exact rules are allowed, and issued provenance always
records the concrete repository ID.

The v3 token keeps the stable subject
`github-actions:actor:<positive canonical numeric actor ID>`. The required
bounded signed GitHub login is emitted as `actor_login` display/audit metadata,
never as a durable identifier or authorization input. Without the optional
actor compatibility bundle, `email`, `email_verified`, and `groups` are all
absent. With that bundle, Identity emits the complete validated v2-compatible
email and service/acting/canonical group set. The caller cannot select subject,
audience, service identity, groups, TTL, contract version, or source
provenance.

## Runtime contract

| Surface | Current status |
| --- | --- |
| Application and OCI Helm chart | `0.7.9` together; Kubernetes >=1.32; `linux/amd64` and `linux/arm64`. |
| GitHub input | GitHub RS256 assertion; exact configured input audience; configured ID, repository-name, or owner-name boundary; short freshness; replay protection; internally consistent signed name and numeric provenance. |
| GitHub output | ES256; `aud=["steward-task-api"]`; 120-second TTL; `steward-task-v2` for v5 or `steward-task-v3` for v6. |
| Generic OIDC exchange | Off by default; exact HTTPS issuer, audience, and claim bindings; RS256 source assertions; ES256 pure-service `steward-task-v2` output. Jenkins uses OIDC, never an API key. |
| Workload exchange | Off by default; internal HTTPS port 8443; exact TokenReview audience and service-account policy; RS256 `openshell-workload-v1` or ES256 pure-service `steward-task-v2`, selected only by the binding. |
| Browser HOP-1 | Off by default; requires workload exchange and a public Steward JWKS; see its [v1 contract](docs/browser-hop1-contract-v1.md). |
| Public routes | `/.well-known/oauth-authorization-server`, `/.well-known/openid-configuration`, `/jwks.json`, and `/v1/exchange`; enabling generic OIDC also adds `/v1/oidc/exchange`. The workload route is never public. |
| Key expiry | Signing validity is checked on every use; readiness fails before expiry using a configurable threshold, with seconds-to-expiry gauges for ES256 and optional RSA keys. |

Readiness check names, structured audit events and rejection reasons, and
Prometheus metric semantics form the stable
[operator observability contract](docs/operator-observability-contract-v1.md).

The RFC 8414 and OpenID metadata endpoints return the same discovery contract:
the exact issuer, JWKS URI, GitHub exchange endpoint, exact GitHub OIDC input
audience, supported policy versions, and supported output identity contracts.
When generic OIDC is enabled, metadata also advertises its separate exchange
endpoint.
They expose no policy contents, signing material, or identity mappings.
`config.issuerUrl` must be an HTTPS origin without a path, query, or fragment,
so every advertised endpoint maps directly to one of these public routes.

The chart has no operational defaults for image digest, issuer URL, inbound
audience, policy/keyring references, or ingress source CIDRs. Copy
[`values.example.yaml`](charts/github-oidc-exchange/values.example.yaml) into
private deployment storage and fill it deliberately. The chart references
operator-owned Secrets and ConfigMaps; it never stores private keys, policy
mappings, TLS material, or registry credentials in Helm values.

By default, `image.digest` must be the immutable digest from a release handoff
or a manifest-preserving mirror whose destination descriptor was verified.
The chart rejects placeholder and homogeneous digests. A delivery platform
that owns tag immutability may explicitly set `image.requireDigest=false`;
that mode requires a nonempty `image.tag` and renders `repository:tag`. Run
`bash scripts/validate-chart-values.sh VALUES_FILE` before install or
reconciliation.

Every accepted GitHub source `jti` is single-use in a namespaced Kubernetes
Lease ledger. Neither source nor issued token is logged. Output audiences and
claims are fixed for the documented consumers. Public discovery and JWKS use
the configured HTTPS issuer. ES256 issuer keys are always present; workload
RSA keys appear only when that profile is enabled.

The AWS-independent
[portable release workflow](.github/workflows/portable-release.yml) publishes
signed native amd64/arm64 image and chart artifacts from a fork to its GHCR.
The same immutable image contains the offline administration binary at
`/usr/local/bin/keyring-tool`; invoke it with an explicit entrypoint and a
private bind mount. Each GitHub release also attaches the v5/v6 policy schemas
and examples, generic OIDC schema/example, plus the workload-policy example.
Operators may instead use another OCI registry with equivalent release gates.
Release identity is the exact source commit plus image/chart digests, never a
mutable tag.

The project license is [MIT](LICENSE). Review the
[third-party notice inventory](THIRD_PARTY_NOTICES.md), public OCI
attestations, and
[changelog](CHANGELOG.md).

## Development and release checks

Source builds require Rust 1.95 and a native C compiler/linker such as `clang`
or `gcc`. Release-contract scripts require Bash 5 or newer.

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets --all-features
bash scripts/validate-release.sh
bash scripts/test-chart.sh
bash scripts/test-install-inputs.sh
bash scripts/test-kubectl-files.sh
helm lint charts/github-oidc-exchange -f charts/github-oidc-exchange/ci/test-values.yaml --strict
helm lint charts/github-oidc-exchange -f charts/github-oidc-exchange/ci/workload-values.yaml --strict
```

The Kubernetes Lease replay regression uses a disposable Kind cluster and must
use a task-owned kubeconfig. See [SECURITY.md](SECURITY.md) for private
vulnerability reporting and release blockers.
