# Upgrade to 0.7.8 — repository and owner name locators

Application/chart 0.7.8 adds case-insensitive exact-repository and owner-wide
name locators to both GitHub policy versions. Existing numeric policies,
exchange routes, audiences, token lifetimes, output contracts, OCI
coordinates, signer identity, and signature filenames remain unchanged.

## Compatibility matrix

| Application/chart | Policy object | Output | Supported |
| --- | --- | --- | --- |
| 0.7.8 / 0.7.8 | `github-oidc-exchange.apelogic.io/v5` object | `steward-task-v2` | Yes; chart default |
| 0.7.8 / 0.7.8 | `github-oidc-exchange.apelogic.io/v6` object | `steward-task-v3` | Yes; explicit opt-in |
| 0.7.7 / 0.7.7 | matching v5 or v6 object | matching v2 or v3 | Rollback pair with numeric-only policies |

Keep application, chart, and GitHub policy selection together. There is no
database migration; retain the namespace so replay Leases remain intact.
Deploy 0.7.8 before adding name-based locators. Older binaries reject the new
fields as unknown instead of widening access.

## Preflight and upgrade

Download and verify the v0.7.8 release manifest and OCI attestations as
described in the [installation guide](installation.md). Set explicit cluster
coordinates, populate the verified image digest in the reviewed values file,
then render and upgrade:

```sh
export IDENTITY_VERSION=0.7.8
export IDENTITY_RELEASE=identity
export IDENTITY_NAMESPACE=identity
export IDENTITY_KUBECONFIG=/absolute/path/to/cluster-kubeconfig
export IDENTITY_CONTEXT=platform-context

bash scripts/validate-chart-values.sh /path/to/identity-values.yaml
helm lint charts/github-oidc-exchange \
  -f /path/to/identity-values.yaml --strict
helm template "$IDENTITY_RELEASE" charts/github-oidc-exchange \
  --namespace "$IDENTITY_NAMESPACE" \
  -f /path/to/identity-values.yaml >"${TMPDIR:-/tmp}/identity-0.7.8.yaml"

helm upgrade --install "$IDENTITY_RELEASE" charts/github-oidc-exchange \
  --version "$IDENTITY_VERSION" \
  --namespace "$IDENTITY_NAMESPACE" \
  --kubeconfig "$IDENTITY_KUBECONFIG" \
  --kube-context "$IDENTITY_CONTEXT" \
  -f /path/to/identity-values.yaml \
  --atomic --wait --timeout 10m
```

First upgrade the application/chart while retaining the current numeric-only
policy ConfigMap. After readiness and one numeric-policy exchange pass, create
a separately named candidate ConfigMap for any name-locator change. Each entry
uses exactly one of these forms:

- `owner_id` plus `repository_id` for the unchanged numeric boundary;
- `repository: "owner/repo"` for one verified repository name; or
- `owner: "org"` for every repository under one verified owner name.

Both name-based forms require a nonempty `events` selector. Policy v5 also
retains its required `subjects` and `refs`; policy v6 keeps those and its
reusable-workflow selectors optional. Validate the candidate against the
release schema, then change the policy ConfigMap reference and
`rolloutRevisions.githubPolicy` together.
Keep the retained numeric-only policy ConfigMap for rollback.

## Verification

```sh
kubectl --kubeconfig "$IDENTITY_KUBECONFIG" \
  --context "$IDENTITY_CONTEXT" \
  -n "$IDENTITY_NAMESPACE" rollout status \
  deployment/github-oidc-exchange --timeout=10m
```

Verify `/healthz`, `/readyz`, discovery, JWKS, and replay. For every new locator
prove one accepted exchange plus refusals for a wrong repository or owner and
a wrong event. Confirm the issued token retains the concrete numeric owner and
repository IDs from verified source provenance. Existing numeric rules should
continue to make the same authorization decisions as 0.7.7.

## Rollback

Before rolling back the binary or chart, select the retained numeric-only
policy ConfigMap and roll the Deployment. Prove one numeric-policy exchange,
then roll back the release:

```sh
helm history "$IDENTITY_RELEASE" \
  --namespace "$IDENTITY_NAMESPACE" \
  --kubeconfig "$IDENTITY_KUBECONFIG" \
  --kube-context "$IDENTITY_CONTEXT"

helm rollback "$IDENTITY_RELEASE" PREVIOUS_REVISION \
  --namespace "$IDENTITY_NAMESPACE" \
  --kubeconfig "$IDENTITY_KUBECONFIG" \
  --kube-context "$IDENTITY_CONTEXT" \
  --wait --timeout 10m
```

Restore the prior application/chart, policy reference, and rollout revision as
one unit. Do not leave a `repository` or `owner` field mounted into a 0.7.7
binary. Preserve key overlap, both policy objects, and replay Leases until the
token and operational rollback windows have expired.
