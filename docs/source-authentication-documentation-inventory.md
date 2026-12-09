# Source-authentication documentation inventory — 0.7.9

This inventory records the documentation currency review for policy v6 and
`steward-task-v3`.

| Surface | Disposition | Reason/evidence |
| --- | --- | --- |
| `README.md` | Updated | Current version, v5/v6 matrix, repository locators, optional-selector semantics, Steward authority, and rollback. |
| `docs/installation.md` | Updated | Versioned object bill of materials, both policy preparation paths, chart selection, activation/rollback, and policy-specific delivery tests. |
| `docs/quickstart.md` | Updated | Current 0.7.9 commands, release-attached policy asset, image-bundled key tool, and unchanged v5 default; links to explicit v6 activation. |
| `docs/integration.md` | Updated | Discovery-driven endpoint/audience, overlapping-rule enrollment, conditional negatives, v3 consumer readiness, and Task-authority boundary. |
| `docs/consumer-contract-v1.md` | Updated | Normative v2/v3 claims, discovery fields, optional compatibility claims, and compatibility matrix. Filename retained for link stability. |
| `docs/policy-contract.schema.json` and `docs/policy-contract.example.json` | Updated | v5 permits overlapping rules while retaining one locator and required subjects, events, refs, and actor mapping per rule. |
| `docs/policy-contract-v6.schema.json` and `docs/policy-contract-v6.example.json` | Updated | v6 permits overlapping exact and owner-wide rules while retaining every per-rule selector boundary. |
| `docs/steward-task-v3.example.json` | Added | Consumer conformance fixture with `actor_login`, canonical numeric actor subject, required provenance actor, and no partial compatibility identity. |
| `charts/github-oidc-exchange/README.md` | Updated | Chart default, explicit v6 selection, startup version guard, separate objects, and rollback. |
| `charts/github-oidc-exchange/values.yaml` | Updated | New `config.policyContract`; v5 is the default. |
| `charts/github-oidc-exchange/values.example.yaml` | Updated | Copy-ready v5 default with explicit v6 activation comment. |
| `charts/github-oidc-exchange/values.schema.json` | Updated | Embeds both strict policy schemas without rejecting duplicate or overlapping repository-rule arrays. |
| `charts/github-oidc-exchange/examples/production-values.yaml` | Updated | Version-neutral copyable shape with rejected image placeholders and a release-manifest handoff. |
| `CHANGELOG.md` | Updated | Records overlapping-rule support, any-complete-rule authorization, and concrete provenance. |
| `docs/releases/v0.7.3.md` | Added | Patch scope, network compatibility, rollout automation, shipped operator assets, Artifact Hub metadata, documentation corrections, and release evidence. |
| `docs/upgrade-v0.7.3.md` | Added | 0.7.3 preflight, upgrade, verification, and rollback procedure. |
| `docs/releases/v0.7.9.md` | Added | Overlapping repository-rule behavior, compatibility, and evidence scope. |
| `docs/upgrade-v0.7.9.md` | Added | 0.7.9 preflight, overlapping-rule activation, verification, and rollback procedure. |
| `docs/operator-observability-contract-v1.md` | Added | Stable readiness, audit reason, and Prometheus metric contract. |
| Versioned 0.5.0 through 0.7.8 release and upgrade documents | Marked historical | Historical claims remain intact; notices link to current contract and upgrade documents. |
| `.github/workflows/release.yml` and `portable-release.yml` | Updated | Release handoff preserves default contracts and advertises both supported lists. |
| `scripts/test-docs-drift.sh` | Updated | Validates versions, schemas/examples, current links, required semantics, release notes, and policy/object pairings. |
| `SECURITY.md` | Unaffected | Vulnerability reporting and disclosure policy do not describe GitHub policy/token semantics. |
| `docs/browser-hop1-contract-v1.md` | Unaffected | Separate browser attestation contract; v5/v6 selection does not change it. |
| Workload policy schema/example | Unaffected | Separate Kubernetes TokenReview contract; no GitHub source-policy fields. |
| GitHub claim-probe and exchange-smoke workflow examples | Updated | Neutralized operator comments; inputs remain the discovered endpoint/audience and no workflow file encodes a policy version or output entitlement requirement. |

The CI drift gate and Rust contract tests mechanically validate the copy-ready
policy JSON/schema examples, Helm examples, discovery fields, v5 compatibility,
v6 selector omission/presence, and v2/v3 output claims.
