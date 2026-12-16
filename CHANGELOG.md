# Changelog

All notable changes to `github-oidc-exchange` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Release pages remain the source for immutable image/chart coordinates,
signatures, and public-registry attestations.

## [Unreleased]

### Added

- Dependencies are scanned with the shared security scan (cargo deny on `Cargo.lock`): one issue per advisory,
  labelled `security` and `severity:*`, kept current on `main` and planned on pull requests.
- A security fix flow (`.hypershell/flows/cve-fix.yaml`) works those issues with the smallest dependency change and
  opens a pull request. When only a code change can fix an advisory, it explains why on the issue, labels it
  `needs-code-change`, and ends escalated for a person, and the next run moves on to another advisory. Before the
  fix step it checks the chosen advisory: the run ends quietly when an open pull request or the default branch already
  has the fixed version in every affected lockfile.

## [0.7.9] - 2026-12-08

### Fixed

- Allow overlapping GitHub repository policy rules and authorize a request
  when any matching rule passes all its configured selectors.

## [0.7.8] - 2026-12-08

### Added

- Allow GitHub policy entries to select an exact repository or whole owner by
  verified, case-insensitive name while preserving existing numeric locators,
  required event boundaries, and concrete numeric source provenance.

## [0.7.7] - 2026-10-26

### Added

- Add a default-off chart option for rendering the validated workload-policy
  ConfigMap directly from public authorization values.

## [0.7.6] - 2026-10-22

### Added

- Add an optional generic OIDC exchange with exact issuer, audience, and claim
  bindings, isolated provider health, Jenkins-compatible replay protection,
  and pure-service `steward-task-v2` output.
- Add optional private-CA trust for generic OIDC discovery and JWKS without
  extending that trust to GitHub, Kubernetes, or workload clients.
- Add default-off chart options for tag-promoted images and for rendering the
  validated GitHub policy ConfigMap directly from public authorization values.
- Allow exact Kubernetes workload identities to carry an administrative task
  binding and receive replay-protected, pure-service ES256 `steward-task-v2`
  tokens without acting-user authority.

### Security

- Update certificate validation and bundled trust roots to reject paths
  through distrusted emSign intermediates.

## [0.7.5] - 2026-09-29

### Added

- Allow policy v6 to admit every repository under one immutable numeric owner
  through an explicit `repository_id: "*"` rule while preserving configured
  selectors and concrete repository provenance.
- Add optional exact reusable-workflow ref and SHA selectors to policy v6.
- Publish a stable operator contract for readiness checks, structured audit
  events/reasons, Prometheus metric metadata, and exchange latency.

### Changed

- Document classic and immutable-ID GitHub OIDC subjects, live template
  discovery, OpenShell restart after workload-exchange activation, and a
  short-lived operator CLI authentication procedure.
- Generate release manifest and SLSA predicate fixtures through the same
  script used by the release workflow, and run the public-boundary guard in
  preflight before artifact publication.

### Fixed

- Detect bracket-style workflow variables, reordered or command-substituted
  registry CLI invocations, and bare private hosts without misclassifying
  versions or ordinary filenames.
- Report replay-ledger configuration failures precisely and make GitHub JWKS,
  replay ledger, and signing-key state visible through dependency-aware
  readiness.
- Keep matching cached GitHub keys usable through a configurable hard-staleness
  window, refresh idle replicas in the background, rate-limit refresh retries,
  and replace per-probe Lease listing with a cached sentinel GET while
  preserving established audit reason values.

## [0.7.4] - 2026-09-28

### Changed

- Publish intermediate release image and chart manifests by digest without
  public `candidate-*` tags, and reject existing immutable versions in
  preflight before architecture builds begin.
- Harden the public-release boundary with case-insensitive workflow scanning,
  an explicit evidence-host allowlist, Bash 5 enforcement, and named failures
  for missing workflow anchors.
- Document the native C compiler prerequisite and a single-architecture image
  build that does not require CPU emulation.
- Document direct GHCR publication and the release-manifest transition from
  `manifest_preserving_mirror` to `direct_publish`. Clarify that the attached
  `release.slsa.json` is a predicate whose authoritative form is the verified
  OCI SLSA attestation.

### Fixed

- Preserve the stage and underlying cause of GitHub JWKS failures in startup
  and exchange logs. Dependency failures now produce `exchange_failed` and
  HTTP 503 instead of being classified as invalid assertions.
- Admit peer-scoped DNS reply traffic in the chart NetworkPolicy and exercise
  Kubernetes Service-name resolution in the Kubernetes 1.36 regression.

## [0.7.3] - 2026-09-28

### Added

- Added opt-in named ConfigMap/Secret rollout automation for clusters with an
  operator-managed Stakater Reloader controller.
- Shipped the offline `keyring-tool` in the signed runtime image and attached
  policy schemas and examples to both release paths.
- Added organization-maintained Artifact Hub chart metadata and automated
  publication of the repository verification artifact.

### Changed

- Advanced the application and chart development version to `0.7.3-dev`
  after tagging 0.7.2.
- Updated CI fixtures and chart/release validation to use the published 0.7.2
  multi-platform image digest.

### Fixed

- Made the baseline rollout revision defaults schema-valid while preserving
  explicit revisions as the controller-free configuration rollout mechanism.
- Made Kubernetes API-server egress ports and CIDRs configurable, allowing TCP
  443 and 6443 plus IPv4 and IPv6 by default, with explicit NodeLocal DNSCache
  and additional proxy-egress controls.
- Added a Kubernetes 1.36 NetworkPolicy regression that proves Lease traffic
  reaches an API server after Service DNAT.
- Corrected the pinned steward-run workflow, Steward workload-exchange
  namespace pairing, v6 activation and rollback steps, discovery field names,
  Helm release name, and signing-key rotation guidance.

## [0.7.2] - 2026-09-28

### Changed

- Advanced the application and chart development version to `0.7.2-dev`
  after tagging 0.7.1.
- Updated CI fixtures and chart/release validation to use the published 0.7.1
  multi-platform image digest.
- Documented the exact Steward controller workload audience, ServiceAccount,
  Identity policy, TLS, and OpenShell audience/role pairing.
- Updated steward-run examples to use protected-resource and authorization-
  server discovery by default, with explicit exchange inputs documented only
  as deprecated compatibility controls.

### Fixed

- Kept private registry descriptors, scan reports, and SBOM inputs out of the
  public release handoff while retaining the internal security gates and
  generating public SBOM attestations from the GHCR image reference.
- Derived the OCI chart config's Kubernetes compatibility range from
  `Chart.yaml` instead of maintaining a second hardcoded value.

## [0.7.1] - 2026-09-28

### Added

- Added `keyring-tool export-jwks` and an explicit static-verifier rotation
  handoff that publishes overlapping public keys before signer activation.
- Added configurable key lifetimes to `keyring-tool`, runtime signing-window
  enforcement, readiness failure ahead of ES256 or RSA key expiry, and
  seconds-to-expiry gauges with alerting guidance.

### Changed

- Advanced the application and chart development version to `0.7.1-dev`
  after tagging 0.7.0.
- Raised the chart and documented minimum supported Kubernetes version from
  1.30 to 1.32.
- Updated CI fixtures and chart/release validation to use the published 0.7.0
  multi-platform image digest.

### Fixed

- Required nonempty namespace and Pod selectors when ServiceMonitor is enabled,
  preventing its NetworkPolicy rule from admitting every Pod to the shared
  exchange and metrics port.
- Made the packaged production-values shape version-neutral and fail closed
  until its image coordinates are populated from the verified release
  manifest, preventing a release package from carrying a stale runnable image.
- Made `keyring-tool generate-*` resolve bare output filenames in the current
  directory and report missing parent directories separately from existing
  targets.

## [0.7.0] - 2026-09-27

### Added

- Added RFC 8414 authorization-server metadata at
  `/.well-known/oauth-authorization-server`, returning the same exchange
  endpoint, GitHub audience, issuer, and supported token-contract information
  as the retained OpenID discovery endpoint.
- Added a regression fixture matching steward-run's RFC 8414 discovery
  request and chart routing coverage for both metadata endpoints.

### Fixed

- Enforced an HTTPS origin-only issuer across runtime and Helm validation so
  every advertised exchange and JWKS URL is routed by the application and
  chart. Path-, query-, and fragment-bearing issuers now fail validation.

### Preserved

- Policy v5 remains the chart default and continues to issue unchanged
  `steward-task-v2` tokens; policy v6 remains an explicit opt-in and continues
  to issue `steward-task-v3` tokens.

## [0.6.0] - 2026-09-25

### Added

- Added opt-in source-authentication policy
  `github-oidc-exchange.apelogic.io/v6` and output contract
  `steward-task-v3` while retaining the v5/v2 path.
- Added optional exact subject, event, and ref selectors to v6. Actor mapping,
  email-domain, and acting-group settings form an optional all-or-none
  compatibility bundle; without it, Identity emits no legacy identity claims.
  Omitted selectors do not create an Identity authorization decision for that
  dimension.
- Added discovery fields for the GitHub exchange endpoint, exact input
  audience, supported policy versions, and supported output contracts.
- Added the bounded `actor_login` audit field, positive canonical numeric actor
  IDs, and a checked-in `steward-task-v3` conformance fixture.
- Added v6 schema/example, compatibility tests, installation/integration
  guidance, release notes, and atomic activation/rollback documentation.

### Changed

- Validated signed subject/ref/workflow provenance for shape and consistency
  independently from whether v6 uses it as an authorization selector.
- Added explicit Helm `config.policyContract` selection and startup validation
  that the mounted document matches the selected contract.

### Preserved

- Policy v5 remains the chart default and continues to enforce exact
  subject/event/ref/actor rules and issue unchanged `steward-task-v2` claims.
- Fixed output audience, two-minute TTL, ES256 restrictions, numeric repository
  trust boundary, replay protection, and no-secret logging remain unchanged.
- v6 activation uses a separately named policy ConfigMap; rollback restores the
  application/chart and v5 policy reference atomically without modifying
  either policy object.

## [0.5.1] - 2026-09-24

### Fixed

- Reject all-zero and homogeneous hexadecimal `image.digest` sentinel values
  in the Helm schema and chart-owned values preflight before Kubernetes
  rendering. Validation now identifies `image.digest` and requires an
  immutable digest from a published release handoff or verified
  manifest-preserving mirror.

### Changed

- Replaced placeholder digest fixtures with a known published digest and
  documented the supported private-registry mirroring and verification
  boundary. Tag-only deployments remain unsupported.

## [0.5.0] - 2026-09-22

### Added

- Added an opinionated baseline operator quickstart, a GitHub Actions and
  steward-run integration guide, and reusable claim-probe and exchange-smoke
  workflow examples.
- Documented the exact AWS-free fork release invocation and the downstream
  steward-run handoff.
- Added a v4-to-v5 migration guide with atomic application/policy rollout and
  rollback instructions, plus checked-in release notes and stronger
  documentation/version drift checks.

### Removed

- Removed the Steward Service Envelope bootstrap identity profile.
- Removed `bootstrap_group` from the GitHub policy contract.
- Removed bootstrap-specific workflow selectors and the
  `agents.apelogic.ai/service-envelope-bootstrap:*` emitted group.

### Changed

- Changed the GitHub policy contract from v4 to task-only v5. Application and
  policy must be upgraded and rolled back atomically as the 0.5.0/v5 or
  0.4.0/v4 pair.
- Marked consumer contract v1 as released with application/chart 0.5.0 and
  clarified that the renderable production values file is not an install
  profile.

### Preserved

- Preserved the existing governed-task groups, fixed audience, token claims,
  two-minute lifetime, signing, source provenance, and replay protection.
- Preserved the workload exchange and browser HOP-1 contracts.

## [0.4.0] - 2026-09-21

### Added

- Added MIT licensing and third-party notice boundaries.
- Added an operator-neutral, fail-closed Helm installation contract with
  Service-only, Ingress, and Gateway API exposure; existing-PKI and
  cert-manager TLS; and conditional workload-exchange resources.
- Added offline ES256 and RSA-3072 keyring generation, validation, activation,
  overlap, and retirement tooling.
- Added an AWS-independent fork release workflow that publishes signed native
  amd64/arm64 image and chart artifacts to the fork owner's GHCR.
- Added a versioned installation guide, exact Secret/ConfigMap bill of
  materials, consumer contract v1, rotation procedure, and delivery checklist.

### Changed

- Bound GitHub admission to exact subjects plus immutable numeric owner,
  repository, and actor identities.
- Made the public chart and documentation independent of ApeLogic ECR, AWS
  Secrets Manager, ALB, and any specific ingress controller.
- Corrected the steward-run endpoint and audience handoff documentation.

## [0.3.8] - 2026-09-16

### Added

- Added native `linux/arm64` release images and native-runner smoke coverage.
- Added signed GitHub source provenance to issued task identities.
- Added hardened OSS Helm deployment documentation and repository-scoped task
  identity policy.

### Fixed

- Fixed workload NetworkPolicy selector validation and tagged digest image
  rendering.
- Built release candidates on native architecture runners before composing the
  multi-platform image.
- Removed secret-like values from public test fixtures.

## [0.3.6] - 2026-08-23

### Added

- Added a namespaced Kubernetes Lease ledger for single-use GitHub assertion
  replay protection.

## [0.3.5] - 2026-08-23

### Added

- Mirrored verified immutable release image and chart artifacts to public GHCR.

### Fixed

- Required anonymous exact-digest pulls before publishing the public release
  handoff.

## [0.3.3] - 2026-08-23

### Added

- Added canonical Steward task identity issuance.
- Added the optional browser HOP-1 exchange from signed Steward attestations.
- Added workload identity exchange coverage to the release smoke path.

### Fixed

- Tightened canonical policy, static trust-fixture, and verified-email
  behavior.

## [0.3.2] - 2026-08-08

### Fixed

- Explicitly installed the rustls AWS-LC crypto provider before TLS startup,
  preventing workload-listener startup panics in release images.

## [0.3.1] - 2026-08-08

### Added

- Added the internal workload identity exchange using Kubernetes TokenReview
  and RS256 workload tokens.

### Fixed

- Preserved the exact Helm chart digest during release promotion.

## [0.2.1] - 2026-08-07

### Fixed

- Corrected OCI chart metadata labels, chart label regression coverage, and
  Helm setup ordering in CI.

## [0.2.0] - 2026-08-07

### Added

- Added a fail-closed bootstrap identity profile with explicit caller and
  reusable-workflow binding.

## [0.1.0] - 2026-08-07

### Added

- Initial GitHub Actions OIDC exchange service and Helm chart.
- Added GitHub assertion verification, policy-based identity mapping, and
  short-lived EKS-compatible ES256 token issuance.
- Added signed image/chart release validation with immutable artifact digests.

[Unreleased]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.7.9...HEAD
[0.7.9]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.7.8...v0.7.9
[0.7.8]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.7.7...v0.7.8
[0.7.7]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.7.6...v0.7.7
[0.7.6]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.7.5...v0.7.6
[0.7.5]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.7.4...v0.7.5
[0.7.4]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.7.3...v0.7.4
[0.7.3]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.7.2...v0.7.3
[0.7.2]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.3.8...v0.4.0
[0.3.8]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.3.6...v0.3.8
[0.3.6]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.3.5...v0.3.6
[0.3.5]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.3.3...v0.3.5
[0.3.3]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.2.1...v0.3.1
[0.2.1]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/apelogic-ai/github-oidc-exchange/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/apelogic-ai/github-oidc-exchange/releases/tag/v0.1.0
