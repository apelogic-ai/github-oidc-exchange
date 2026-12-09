# Upgrade to 0.7.9 — overlapping repository rules

Application/chart 0.7.9 lets policy v5 and v6 retain overlapping repository
rules. A request is authorized when any matching rule passes every selector on
that rule. Selectors from different rules never combine, and issued source
provenance still contains the concrete verified numeric owner and repository
IDs. Existing non-overlapping policies, exchange routes, audiences, token
lifetimes, output contracts, OCI coordinates, signer identity, and signature
filenames remain unchanged.

## Compatibility matrix

| Application/chart | Policy object | Output | Supported |
| --- | --- | --- | --- |
| 0.7.9 / 0.7.9 | `github-oidc-exchange.apelogic.io/v5` object | `steward-task-v2` | Yes; chart default |
| 0.7.9 / 0.7.9 | `github-oidc-exchange.apelogic.io/v6` object | `steward-task-v3` | Yes; explicit opt-in |
| 0.7.8 / 0.7.8 | matching v5 or v6 object | matching v2 or v3 | Rollback pair after restoring a non-overlapping policy |

Keep application, chart, and GitHub policy selection together. There is no
database migration; retain the namespace so replay Leases remain intact.
Deploy 0.7.9 before adding overlapping rules. A 0.7.8 binary rejects known
owner/exact overlaps during validation or refuses an assertion that matches
the same repository through multiple rules.

## Preflight and upgrade

Download and verify the v0.7.9 release manifest and OCI attestations as
described in the [installation guide](installation.md). Set explicit cluster
coordinates, populate the verified image digest in the reviewed values file,
then render and upgrade:

```sh
export IDENTITY_VERSION=0.7.9
export IDENTITY_RELEASE=identity
export IDENTITY_NAMESPACE=identity
export IDENTITY_KUBECONFIG=/absolute/path/to/cluster-kubeconfig
export IDENTITY_CONTEXT=platform-context

bash scripts/validate-chart-values.sh /path/to/identity-values.yaml
helm lint charts/github-oidc-exchange \
  -f /path/to/identity-values.yaml --strict
helm template "$IDENTITY_RELEASE" charts/github-oidc-exchange \
  --namespace "$IDENTITY_NAMESPACE" \
  -f /path/to/identity-values.yaml >"${TMPDIR:-/tmp}/identity-0.7.9.yaml"

helm upgrade --install "$IDENTITY_RELEASE" charts/github-oidc-exchange \
  --version "$IDENTITY_VERSION" \
  --namespace "$IDENTITY_NAMESPACE" \
  --kubeconfig "$IDENTITY_KUBECONFIG" \
  --kube-context "$IDENTITY_CONTEXT" \
  -f /path/to/identity-values.yaml \
  --atomic --wait --timeout 10m
```

First upgrade application and chart while retaining the current policy
ConfigMap. After readiness and one existing exchange pass, create a separately
named candidate ConfigMap containing the desired overlaps. Each rule still
uses exactly one numeric, repository-name, or owner-name locator and keeps its
own complete selector boundary. Identical duplicate rules are allowed. An
exact repository rule may coexist with a matching owner-name rule or numeric
owner-wide rule, and the same repository may appear by numeric ID and verified
name.

Validate the candidate against the release schema, then change the policy
ConfigMap reference and `rolloutRevisions.githubPolicy` together. Keep the
retained 0.7.8-compatible policy ConfigMap for rollback.

## Verification

```sh
kubectl --kubeconfig "$IDENTITY_KUBECONFIG" \
  --context "$IDENTITY_CONTEXT" \
  -n "$IDENTITY_NAMESPACE" rollout status \
  deployment/github-oidc-exchange --timeout=10m
```

Verify `/healthz`, `/readyz`, discovery, JWKS, and replay. For each overlap,
prove an assertion allowed only by the first rule and one allowed only by the
second. Then prove a refusal where one rule passes the event but fails another
selector while the other passes that selector but fails the event. That denial
shows selectors from different rules never combine. Confirm every successful
token records the concrete verified numeric owner and repository IDs.

## Rollback

Before rolling back the binary or chart, select the retained 0.7.8-compatible
policy ConfigMap and roll the Deployment. Prove one exchange under that policy,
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
one unit. Do not leave an overlapping policy mounted into a 0.7.8 binary.
Preserve key overlap, both policy objects, and replay Leases until the token and
operational rollback windows have expired.
