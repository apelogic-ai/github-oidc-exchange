use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    io::Write,
    path::Path,
    sync::{Arc, Mutex, OnceLock, atomic::Ordering},
    time::Duration,
};

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{Duration as ChronoDuration, Utc};
use github_oidc_exchange::{
    GITHUB_ISSUER, IDENTITY_CONTRACT, KEYRING_VERSION, POLICY_VERSION, RSA_KEYRING_VERSION,
    SOURCE_AUTH_IDENTITY_CONTRACT, SOURCE_AUTH_POLICY_VERSION, SOURCE_PROVENANCE_CONTRACT,
    WORKLOAD_IDENTITY_CONTRACT, WORKLOAD_POLICY_VERSION,
    github::{Audience, GitHubClaims, GitHubVerifier},
    http::{router_with_oidc, separated_routers_with_workload},
    keys::{KeyRing, RsaKeyRing},
    oidc::{
        OIDC_POLICY_VERSION, OidcBinding, OidcExchangeService, OidcMetrics, OidcPolicy,
        OidcProviderPolicy, OidcVerifierSet,
    },
    policy::{Actor, Policy, PolicyError, RepositoryPolicy},
    replay::{ReplayError, ReplayLedger},
    service::{ExchangeError, ExchangeService, Metrics},
    workload::{
        ReviewError, ReviewedWorkload, TokenReviewer, WorkloadExchangeError,
        WorkloadExchangeService, WorkloadIdentity, WorkloadMetrics, WorkloadPolicy,
        WorkloadPolicyError, WorkloadTaskBinding,
    },
};
use http_body_util::BodyExt;
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode, get_current_timestamp,
    jwk::JwkSet,
};
use rand::thread_rng;
use rsa::{
    RsaPrivateKey,
    pkcs1::EncodeRsaPrivateKey,
    pkcs8::{EncodePrivateKey, LineEnding},
    traits::PublicKeyParts,
};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::fmt::MakeWriter;

static TEST_CRYPTO_PROVIDER: OnceLock<Result<(), &'static str>> = OnceLock::new();

fn install_test_crypto_provider() -> Result<(), Box<dyn std::error::Error>> {
    match TEST_CRYPTO_PROVIDER.get_or_init(|| {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .map_err(|_| "rustls CryptoProvider was already installed before test setup")
    }) {
        Ok(()) => Ok(()),
        Err(message) => Err(std::io::Error::other(*message).into()),
    }
}

const AUDIENCE: &str = "apelogic-github-identity-exchange";
const SUBJECT: &str = "repo:apelogic-ai@227278099/steward-run@1320906141:ref:refs/heads/main";
const CALLER_WORKFLOW: &str =
    "apelogic-ai/steward-run/.github/workflows/roundtrip.yml@refs/heads/main";
const WORKFLOW: &str =
    "apelogic-ai/steward-run/.github/workflows/steward-task-customer.yml@refs/heads/main";
const TRIGGERED_SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const CALLER_WORKFLOW_SHA: &str = "123456789abcdef0123456789abcdef012345678";
const REUSABLE_WORKFLOW_SHA: &str = "23456789abcdef0123456789abcdef0123456789";
const REPOSITORY: &str = "apelogic-ai/steward-run";
const ACTOR: &str = "alice";
const FORMER_BOOTSTRAP_CALLER_WORKFLOW: &str =
    "apelogic-ai/steward-run/.github/workflows/bootstrap.yml@refs/heads/main";
const FORMER_BOOTSTRAP_WORKFLOW: &str =
    "apelogic-ai/steward-run/.github/workflows/bootstrap-executor.yml@refs/heads/main";
const WORKLOAD_INPUT_AUDIENCE: &str = "apelogic-workload-exchange";
const WORKLOAD_OUTPUT_AUDIENCE: &str = "openshell-api";
const WORKLOAD_USERNAME: &str = "system:serviceaccount:steward:steward-controller";
const WORKLOAD_SUBJECT: &str = "kubernetes:serviceaccount:steward:steward-controller";

#[derive(Clone, Default)]
struct TestReplayLedger(Arc<Mutex<HashSet<String>>>);

#[derive(Deserialize)]
struct HttpRequestFixture {
    method: String,
    url: String,
    headers: HashMap<String, String>,
    redirect: String,
}

impl ReplayLedger for TestReplayLedger {
    async fn use_once(&self, jti: &str, _expires_at: i64) -> Result<(), ReplayError> {
        let mut used = self.0.lock().map_err(|_| ReplayError::Unavailable)?;
        if used.insert(jti.to_owned()) {
            Ok(())
        } else {
            Err(ReplayError::Replayed)
        }
    }
}

#[derive(Clone)]
struct UnreadyReplayLedger;

impl ReplayLedger for UnreadyReplayLedger {
    async fn use_once(&self, _jti: &str, _expires_at: i64) -> Result<(), ReplayError> {
        Ok(())
    }

    async fn check_ready(&self) -> Result<(), ReplayError> {
        Err(ReplayError::Unavailable)
    }
}

#[derive(Clone)]
struct UnavailableReplayLedger;

impl ReplayLedger for UnavailableReplayLedger {
    async fn use_once(&self, _jti: &str, _expires_at: i64) -> Result<(), ReplayError> {
        Err(ReplayError::Unavailable)
    }
}

fn policy() -> Policy {
    Policy {
        version: POLICY_VERSION.to_owned(),
        service_group: "agents.apelogic.ai/service-principal:steward-run".to_owned(),
        acting_group_prefix: Some("agents.apelogic.ai/acting-user:".to_owned()),
        allowed_email_domains: Some(vec!["example.invalid".to_owned()]),
        repositories: vec![RepositoryPolicy {
            owner_id: "227278099".to_owned(),
            repository_id: "1320906141".to_owned(),
            repository: None,
            owner: None,
            subjects: Some(vec![SUBJECT.to_owned()]),
            events: Some(vec!["workflow_dispatch".to_owned()]),
            refs: Some(vec!["refs/heads/main".to_owned()]),
            job_workflow_refs: None,
            job_workflow_shas: None,
        }],
        actors: Some(HashMap::from([(
            "12345".to_owned(),
            Actor {
                email: "engineer@example.invalid".to_owned(),
                canonical_user_id: "usr_0123456789abcdef0123456789abcdef".to_owned(),
                verified: true,
            },
        )])),
    }
}

fn source_auth_policy() -> Policy {
    Policy {
        version: SOURCE_AUTH_POLICY_VERSION.to_owned(),
        service_group: "agents.apelogic.ai/service-principal:steward-run".to_owned(),
        acting_group_prefix: None,
        allowed_email_domains: None,
        repositories: vec![RepositoryPolicy {
            owner_id: "227278099".to_owned(),
            repository_id: "1320906141".to_owned(),
            repository: None,
            owner: None,
            subjects: None,
            events: None,
            refs: None,
            job_workflow_refs: None,
            job_workflow_shas: None,
        }],
        actors: None,
    }
}

fn generic_oidc_policy() -> OidcPolicy {
    OidcPolicy {
        version: OIDC_POLICY_VERSION.to_owned(),
        providers: vec![OidcProviderPolicy {
            issuer: "https://ci.example.invalid/oidc".to_owned(),
            audience: "identity-oidc-exchange".to_owned(),
            bindings: vec![OidcBinding {
                claims: BTreeMap::from([(
                    "sub".to_owned(),
                    "https://ci.example.invalid/job/release/".to_owned(),
                )]),
                task: WorkloadTaskBinding {
                    service: "automation-worker".to_owned(),
                    owner_canonical_user_id: "usr_0123456789abcdef0123456789abcdef".to_owned(),
                    owner_email: "owner@example.invalid".to_owned(),
                },
            }],
        }],
    }
}

fn policy_file_error(value: &serde_json::Value) -> Result<PolicyError, Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    fs::write(file.path(), serde_json::to_vec(value)?)?;
    match Policy::load(file.path()) {
        Ok(_) => Err("policy fixture unexpectedly loaded".into()),
        Err(error) => Ok(error),
    }
}

fn policy_schema_accepts(
    schema_path: &str,
    value: &serde_json::Value,
) -> Result<bool, Box<dyn std::error::Error>> {
    let schema: serde_json::Value = serde_json::from_slice(&fs::read(schema_path)?)?;
    let validator = jsonschema::validator_for(&schema)?;
    Ok(validator.is_valid(value))
}

fn embedded_policy_schema_accepts(
    definition: &str,
    value: &serde_json::Value,
) -> Result<bool, Box<dyn std::error::Error>> {
    let chart_schema: serde_json::Value =
        serde_json::from_slice(&fs::read("charts/github-oidc-exchange/values.schema.json")?)?;
    let schema = serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": format!("#/$defs/{definition}"),
        "$defs": chart_schema
            .get("$defs")
            .ok_or("chart values schema must define $defs")?,
    });
    let validator = jsonschema::validator_for(&schema)?;
    Ok(validator.is_valid(value))
}

#[test]
fn task_only_policy_ignores_workflow_paths_and_never_grants_former_bootstrap_authority()
-> Result<(), Box<dyn std::error::Error>> {
    let policy = policy();
    let task_identity = policy.authorize(&claims())?;
    assert_eq!(
        task_identity.groups,
        Some(vec![
            "agents.apelogic.ai/acting-user:engineer@example.invalid".to_owned(),
            "agents.apelogic.ai/canonical-user:usr_0123456789abcdef0123456789abcdef".to_owned(),
            "agents.apelogic.ai/service-principal:steward-run".to_owned(),
        ])
    );

    let mut alternate_task_workflow = claims();
    alternate_task_workflow.workflow_ref =
        "apelogic-ai/steward-run/.github/workflows/developer-owned.yml@refs/heads/main".to_owned();
    alternate_task_workflow.job_workflow_ref =
        "apelogic-ai/steward-run/.github/workflows/another-job.yml@refs/heads/main".to_owned();
    assert_eq!(
        policy.authorize(&alternate_task_workflow)?.groups,
        task_identity.groups
    );

    let mut former_bootstrap_claims = claims();
    former_bootstrap_claims.workflow_ref = FORMER_BOOTSTRAP_CALLER_WORKFLOW.to_owned();
    former_bootstrap_claims.job_workflow_ref = FORMER_BOOTSTRAP_WORKFLOW.to_owned();
    assert_eq!(
        policy.authorize(&former_bootstrap_claims)?.groups,
        task_identity.groups
    );

    let mut unratified_former_bootstrap = former_bootstrap_claims;
    unratified_former_bootstrap.repository_id = "999".to_owned();
    assert_eq!(
        policy.authorize(&unratified_former_bootstrap),
        Err(PolicyError::Unauthorized)
    );

    assert!(
        task_identity
            .groups
            .as_deref()
            .ok_or("v5 identity must contain groups")?
            .iter()
            .all(|group| !group.starts_with("agents.apelogic.ai/service-envelope-bootstrap:"))
    );
    Ok(())
}

fn claims() -> GitHubClaims {
    let now = Utc::now().timestamp();
    GitHubClaims {
        iss: GITHUB_ISSUER.to_owned(),
        sub: SUBJECT.to_owned(),
        aud: Audience::One(AUDIENCE.to_owned()),
        exp: now + 300,
        iat: now,
        nbf: now - 5,
        jti: "one-time-source-token".to_owned(),
        actor_id: "12345".to_owned(),
        actor: ACTOR.to_owned(),
        repository: REPOSITORY.to_owned(),
        repository_owner: "apelogic-ai".to_owned(),
        repository_id: "1320906141".to_owned(),
        repository_owner_id: "227278099".to_owned(),
        sha: TRIGGERED_SHA.to_owned(),
        run_id: "3456789012".to_owned(),
        run_attempt: 2,
        workflow_ref: CALLER_WORKFLOW.to_owned(),
        workflow_sha: CALLER_WORKFLOW_SHA.to_owned(),
        job_workflow_ref: WORKFLOW.to_owned(),
        job_workflow_sha: REUSABLE_WORKFLOW_SHA.to_owned(),
        event_name: "workflow_dispatch".to_owned(),
        git_ref: "refs/heads/main".to_owned(),
    }
}

fn claims_with_source_provenance() -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let mut value = serde_json::to_value(claims())?;
    let object = value
        .as_object_mut()
        .ok_or("claims fixture must be an object")?;
    object.insert("repository".to_owned(), serde_json::json!(REPOSITORY));
    object.insert("sha".to_owned(), serde_json::json!(TRIGGERED_SHA));
    object.insert("run_id".to_owned(), serde_json::json!("3456789012"));
    object.insert("run_attempt".to_owned(), serde_json::json!("2"));
    object.insert("actor".to_owned(), serde_json::json!(ACTOR));
    object.insert(
        "workflow_sha".to_owned(),
        serde_json::json!(CALLER_WORKFLOW_SHA),
    );
    object.insert(
        "job_workflow_sha".to_owned(),
        serde_json::json!(REUSABLE_WORKFLOW_SHA),
    );
    Ok(value)
}

fn rsa_key() -> Result<(EncodingKey, DecodingKey), Box<dyn std::error::Error>> {
    let private = RsaPrivateKey::new(&mut thread_rng(), 2048)?;
    let document = private.to_pkcs1_der()?;
    let n = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(private.n().to_bytes_be());
    let e = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(private.e().to_bytes_be());
    Ok((
        EncodingKey::from_rsa_der(document.as_bytes()),
        DecodingKey::from_rsa_components(&n, &e)?,
    ))
}

fn signed_github_assertion<T: Serialize>(
    claims: &T,
    key: &EncodingKey,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("github-test-key".to_owned());
    header.typ = Some("JWT".to_owned());
    Ok(encode(&header, claims, key)?)
}

#[tokio::test]
async fn source_claims_cannot_select_or_override_canonical_identity()
-> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let (encoding, decoding) = rsa_key()?;
    let verifier =
        GitHubVerifier::with_test_key(AUDIENCE.to_owned(), "github-test-key".to_owned(), decoding)
            .await?;
    let mut attacker_controlled = serde_json::to_value(claims())?;
    let object = attacker_controlled
        .as_object_mut()
        .ok_or("claims fixture must be an object")?;
    object.insert(
        "canonical_user_id".to_owned(),
        serde_json::json!("usr_ffffffffffffffffffffffffffffffff"),
    );
    object.insert(
        "groups".to_owned(),
        serde_json::json!([
            "agents.apelogic.ai/canonical-user:usr_ffffffffffffffffffffffffffffffff"
        ]),
    );
    object.insert(
        "inputs".to_owned(),
        serde_json::json!({
            "canonical_user_id": "usr_ffffffffffffffffffffffffffffffff"
        }),
    );

    let reviewed = verifier
        .verify(&signed_github_assertion(&attacker_controlled, &encoding)?)
        .await?;
    let identity = policy().authorize(&reviewed)?;
    let groups = identity
        .groups
        .as_deref()
        .ok_or("v5 identity must contain groups")?;
    assert!(groups.contains(
        &"agents.apelogic.ai/canonical-user:usr_0123456789abcdef0123456789abcdef".to_owned()
    ));
    assert!(!groups.iter().any(|group| group.contains("ffffffff")));
    Ok(())
}

#[tokio::test]
async fn source_provenance_is_derived_from_verified_claims_not_an_embedded_override()
-> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let (encoding, decoding) = rsa_key()?;
    let verifier =
        GitHubVerifier::with_test_key(AUDIENCE.to_owned(), "github-test-key".to_owned(), decoding)
            .await?;
    let mut asserted = claims_with_source_provenance()?;
    asserted
        .as_object_mut()
        .ok_or("claims fixture must be an object")?
        .insert(
            "source_provenance".to_owned(),
            serde_json::json!({
                "contractVersion": SOURCE_PROVENANCE_CONTRACT,
                "provider": "github",
                "repository": {
                    "id": "999",
                    "ownerId": "999",
                    "name": "attacker/example"
                },
                "triggeredSha": "git:sha1:ffffffffffffffffffffffffffffffffffffffff",
                "run": {"id": "999", "attempt": "999"},
                "event": "pull_request_target",
                "ref": "refs/heads/attacker",
                "actorId": "999",
                "actor": "attacker",
                "callerWorkflow": {
                    "ref": "attacker/example/.github/workflows/caller.yml@refs/heads/main",
                    "sha": "git:sha1:ffffffffffffffffffffffffffffffffffffffff"
                },
                "reusableWorkflow": {
                    "ref": "attacker/example/.github/workflows/reusable.yml@refs/heads/main",
                    "sha": "git:sha1:ffffffffffffffffffffffffffffffffffffffff"
                }
            }),
        );
    let keyring = keyring()?;
    let jwks: JwkSet = serde_json::from_value(serde_json::to_value(keyring.jwks())?)?;
    let output_key = DecodingKey::from_jwk(&jwks.keys[0])?;
    let service = ExchangeService {
        verifier,
        policy: Arc::new(policy()),
        ledger: Arc::new(TestReplayLedger::default()),
        keys: Arc::new(keyring),
        issuer: "https://identity.example.com".to_owned(),
        output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: Arc::new(Metrics::default()),
    };

    let output = service
        .exchange(&signed_github_assertion(&asserted, &encoding)?)
        .await?;
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_issuer(&["https://identity.example.com"]);
    validation.set_audience(&["steward-task-api"]);
    let decoded = decode::<serde_json::Value>(&output, &output_key, &validation)?.claims;

    assert_eq!(
        decoded["source_provenance"],
        serde_json::json!({
            "contractVersion": SOURCE_PROVENANCE_CONTRACT,
            "provider": "github",
            "repository": {
                "id": "1320906141",
                "ownerId": "227278099",
                "name": REPOSITORY
            },
            "triggeredSha": format!("git:sha1:{TRIGGERED_SHA}"),
            "run": {"id": "3456789012", "attempt": 2},
            "event": "workflow_dispatch",
            "ref": "refs/heads/main",
            "actorId": "12345",
            "actor": ACTOR,
            "callerWorkflow": {
                "ref": CALLER_WORKFLOW,
                "sha": format!("git:sha1:{CALLER_WORKFLOW_SHA}")
            },
            "reusableWorkflow": {
                "ref": WORKFLOW,
                "sha": format!("git:sha1:{REUSABLE_WORKFLOW_SHA}")
            }
        })
    );
    Ok(())
}

#[tokio::test]
async fn github_assertions_require_every_source_provenance_claim()
-> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let (encoding, decoding) = rsa_key()?;
    let verifier =
        GitHubVerifier::with_test_key(AUDIENCE.to_owned(), "github-test-key".to_owned(), decoding)
            .await?;

    for required in [
        "actor_id",
        "actor",
        "repository_id",
        "repository_owner_id",
        "workflow_ref",
        "job_workflow_ref",
        "event_name",
        "ref",
        "repository",
        "repository_owner",
        "sha",
        "run_id",
        "run_attempt",
        "workflow_sha",
        "job_workflow_sha",
    ] {
        let mut missing = claims_with_source_provenance()?;
        missing
            .as_object_mut()
            .ok_or("claims fixture must be an object")?
            .remove(required);
        assert!(
            verifier
                .verify(&signed_github_assertion(&missing, &encoding)?)
                .await
                .is_err(),
            "GitHub assertion missing {required} must fail closed"
        );
    }

    let mut commit_pinned_reusable_workflow = claims();
    commit_pinned_reusable_workflow.jti = "commit-pinned-reusable-workflow".to_owned();
    commit_pinned_reusable_workflow.job_workflow_ref = format!(
        "apelogic-ai/steward-run/.github/workflows/reusable.yml@{}",
        commit_pinned_reusable_workflow.job_workflow_sha
    );
    assert!(
        verifier
            .verify(&signed_github_assertion(
                &commit_pinned_reusable_workflow,
                &encoding
            )?)
            .await
            .is_ok()
    );
    Ok(())
}

#[tokio::test]
async fn malformed_source_provenance_claims_fail_closed() -> Result<(), Box<dyn std::error::Error>>
{
    install_test_crypto_provider()?;
    let (encoding, decoding) = rsa_key()?;
    let verifier =
        GitHubVerifier::with_test_key(AUDIENCE.to_owned(), "github-test-key".to_owned(), decoding)
            .await?;

    for (claim, malformed) in [
        ("actor_id", "alice"),
        ("actor", ""),
        ("actor", "alice example"),
        ("repository", "example-org/../example-repo"),
        ("repository", "../example-repo"),
        ("repository", "./example-repo"),
        ("repository", "example-org/.."),
        ("repository", "example-org/."),
        ("repository_owner", "example org"),
        ("repository_id", "example-repo"),
        ("repository_owner_id", "example-org"),
        ("sha", "0123456789ABCDEF0123456789ABCDEF01234567"),
        ("run_id", "run-3456789012"),
        ("run_attempt", "attempt-2"),
        ("workflow_sha", "123456789abcdef0123456789abcdef01234567"),
        (
            "job_workflow_sha",
            "23456789abcdef0123456789abcdef012345678z",
        ),
        ("event_name", "workflow dispatch"),
        ("ref", "refs/heads/main branch"),
        ("ref", "refs/heads/bad~name"),
        ("ref", "refs/heads/.hidden"),
    ] {
        let mut claims = claims_with_source_provenance()?;
        claims[claim] = serde_json::json!(malformed);
        assert!(
            verifier
                .verify(&signed_github_assertion(&claims, &encoding)?)
                .await
                .is_err(),
            "GitHub assertion with malformed {claim} must fail closed"
        );
    }
    Ok(())
}

#[test]
fn repository_name_rules_are_case_insensitive_and_keep_event_boundaries()
-> Result<(), Box<dyn std::error::Error>> {
    for mut configured in [policy(), source_auth_policy()] {
        let rule = &mut configured.repositories[0];
        rule.owner_id.clear();
        rule.repository_id.clear();
        rule.repository = Some("APELOGIC-AI/STEWARD-RUN".to_owned());
        rule.owner = None;
        rule.events = Some(vec!["workflow_dispatch".to_owned()]);
        configured.validate()?;
        let schema = if configured.version == POLICY_VERSION {
            "docs/policy-contract.schema.json"
        } else {
            "docs/policy-contract-v6.schema.json"
        };
        assert!(policy_schema_accepts(
            schema,
            &serde_json::to_value(&configured)?
        )?);

        let identity = configured.authorize(&claims())?;
        assert_eq!(identity.repository, "227278099/1320906141");

        let mut wrong_repository = claims();
        wrong_repository.repository = "apelogic-ai/other".to_owned();
        assert_eq!(
            configured.authorize(&wrong_repository),
            Err(PolicyError::Unauthorized)
        );
        let mut wrong_event = claims();
        wrong_event.event_name = "push".to_owned();
        assert_eq!(
            configured.authorize(&wrong_event),
            Err(PolicyError::Unauthorized)
        );
    }
    Ok(())
}

#[test]
fn owner_name_rules_admit_only_that_verified_owner_and_listed_events()
-> Result<(), Box<dyn std::error::Error>> {
    for mut configured in [policy(), source_auth_policy()] {
        let rule = &mut configured.repositories[0];
        rule.owner_id.clear();
        rule.repository_id.clear();
        rule.repository = None;
        rule.owner = Some("APELOGIC-AI".to_owned());
        rule.events = Some(vec!["workflow_dispatch".to_owned()]);
        if configured.version == POLICY_VERSION {
            rule.subjects = Some(vec![
                SUBJECT.to_owned(),
                "repo:apelogic-ai/another-repository:ref:refs/heads/main".to_owned(),
            ]);
        }
        configured.validate()?;
        let schema = if configured.version == POLICY_VERSION {
            "docs/policy-contract.schema.json"
        } else {
            "docs/policy-contract-v6.schema.json"
        };
        assert!(policy_schema_accepts(
            schema,
            &serde_json::to_value(&configured)?
        )?);

        let mut another_repository = claims();
        another_repository.repository = "apelogic-ai/another-repository".to_owned();
        another_repository.repository_id = "24681012".to_owned();
        another_repository.sub =
            "repo:apelogic-ai/another-repository:ref:refs/heads/main".to_owned();
        another_repository.workflow_ref =
            "apelogic-ai/another-repository/.github/workflows/roundtrip.yml@refs/heads/main"
                .to_owned();
        let identity = configured.authorize(&another_repository)?;
        assert_eq!(identity.repository, "227278099/24681012");

        let mut wrong_owner = another_repository.clone();
        wrong_owner.repository = "other-org/another-repository".to_owned();
        wrong_owner.repository_owner = "other-org".to_owned();
        wrong_owner.repository_owner_id = "999".to_owned();
        assert_eq!(
            configured.authorize(&wrong_owner),
            Err(PolicyError::Unauthorized)
        );
        let mut wrong_event = another_repository;
        wrong_event.event_name = "push".to_owned();
        assert_eq!(
            configured.authorize(&wrong_event),
            Err(PolicyError::Unauthorized)
        );
    }
    Ok(())
}

#[test]
fn name_locators_require_one_bounded_locator_and_events() -> Result<(), Box<dyn std::error::Error>>
{
    let mut repository_rule = source_auth_policy();
    repository_rule.repositories[0].owner_id.clear();
    repository_rule.repositories[0].repository_id.clear();
    repository_rule.repositories[0].repository = Some(REPOSITORY.to_owned());
    repository_rule.repositories[0].events = Some(vec!["workflow_dispatch".to_owned()]);

    let mut missing_events = repository_rule.clone();
    missing_events.repositories[0].events = None;
    assert!(missing_events.validate().is_err());
    assert!(!policy_schema_accepts(
        "docs/policy-contract-v6.schema.json",
        &serde_json::to_value(&missing_events)?
    )?);

    let mut mixed = repository_rule.clone();
    mixed.repositories[0].owner_id = "227278099".to_owned();
    mixed.repositories[0].repository_id = "1320906141".to_owned();
    assert!(mixed.validate().is_err());
    assert!(!policy_schema_accepts(
        "docs/policy-contract-v6.schema.json",
        &serde_json::to_value(&mixed)?
    )?);

    let mut malformed = repository_rule.clone();
    malformed.repositories[0].repository = Some("apelogic-ai".to_owned());
    assert!(malformed.validate().is_err());

    let mut mixed = source_auth_policy();
    let mut named = mixed.repositories[0].clone();
    named.owner_id.clear();
    named.repository_id.clear();
    named.repository = Some("apelogic-ai/another-repository".to_owned());
    named.events = Some(vec!["workflow_dispatch".to_owned()]);
    mixed.repositories.push(named);
    mixed.validate()?;
    assert!(policy_schema_accepts(
        "docs/policy-contract-v6.schema.json",
        &serde_json::to_value(&mixed)?
    )?);
    assert!(mixed.authorize(&claims()).is_ok());
    let mut named_claims = claims();
    named_claims.repository = "apelogic-ai/another-repository".to_owned();
    named_claims.repository_id = "24681012".to_owned();
    named_claims.sub = "repo:apelogic-ai/another-repository:ref:refs/heads/main".to_owned();
    named_claims.workflow_ref =
        "apelogic-ai/another-repository/.github/workflows/roundtrip.yml@refs/heads/main".to_owned();
    assert!(mixed.authorize(&named_claims).is_ok());

    Ok(())
}

#[test]
fn overlapping_repository_rules_authorize_when_any_rule_allows()
-> Result<(), Box<dyn std::error::Error>> {
    for (mut configured, schema, chart_definition) in [
        (
            policy(),
            "docs/policy-contract.schema.json",
            "githubPolicyV5",
        ),
        (
            source_auth_policy(),
            "docs/policy-contract-v6.schema.json",
            "githubPolicyV6",
        ),
    ] {
        configured.repositories[0].events = Some(vec!["workflow_dispatch".to_owned()]);
        let mut same_by_name = configured.repositories[0].clone();
        same_by_name.owner_id.clear();
        same_by_name.repository_id.clear();
        same_by_name.repository = Some("APELOGIC-AI/STEWARD-RUN".to_owned());
        same_by_name.events = Some(vec!["push".to_owned()]);
        configured.repositories.push(same_by_name);
        configured.validate()?;
        let value = serde_json::to_value(&configured)?;
        assert!(policy_schema_accepts(schema, &value)?);
        assert!(embedded_policy_schema_accepts(chart_definition, &value)?);

        let identity = configured.authorize(&claims())?;
        assert_eq!(identity.repository, "227278099/1320906141");
        let mut push = claims();
        push.event_name = "push".to_owned();
        let identity = configured.authorize(&push)?;
        assert_eq!(identity.repository, "227278099/1320906141");
        let mut refused = claims();
        refused.event_name = "pull_request".to_owned();
        assert_eq!(
            configured.authorize(&refused),
            Err(PolicyError::Unauthorized)
        );

        let mut mixed_selectors = configured.clone();
        mixed_selectors.repositories[0].subjects =
            Some(vec!["repo:unused/example:ref:refs/heads/main".to_owned()]);
        assert_eq!(
            mixed_selectors.authorize(&claims()),
            Err(PolicyError::Unauthorized),
            "selectors from overlapping rules must not combine"
        );

        let mut duplicate = configured.clone();
        duplicate
            .repositories
            .push(duplicate.repositories[0].clone());
        duplicate.validate()?;
        let value = serde_json::to_value(&duplicate)?;
        assert!(policy_schema_accepts(schema, &value)?);
        assert!(embedded_policy_schema_accepts(chart_definition, &value)?);
        assert!(duplicate.authorize(&claims()).is_ok());

        let mut owner_overlap = if configured.version == POLICY_VERSION {
            policy()
        } else {
            source_auth_policy()
        };
        let exact = &mut owner_overlap.repositories[0];
        exact.owner_id.clear();
        exact.repository_id.clear();
        exact.repository = Some(REPOSITORY.to_owned());
        exact.events = Some(vec!["workflow_dispatch".to_owned()]);
        if let Some(subjects) = exact.subjects.as_mut() {
            subjects.push("repo:apelogic-ai/another-repository:ref:refs/heads/main".to_owned());
        }
        let mut owner = exact.clone();
        owner.repository = None;
        owner.owner = Some("APELOGIC-AI".to_owned());
        owner.events = Some(vec!["push".to_owned()]);
        owner_overlap.repositories.push(owner);
        owner_overlap.validate()?;
        let value = serde_json::to_value(&owner_overlap)?;
        assert!(policy_schema_accepts(schema, &value)?);
        assert!(embedded_policy_schema_accepts(chart_definition, &value)?);
        assert!(owner_overlap.authorize(&claims()).is_ok());

        let mut another_repository = claims();
        another_repository.repository = "apelogic-ai/another-repository".to_owned();
        another_repository.repository_id = "24681012".to_owned();
        another_repository.sub =
            "repo:apelogic-ai/another-repository:ref:refs/heads/main".to_owned();
        another_repository.workflow_ref =
            "apelogic-ai/another-repository/.github/workflows/roundtrip.yml@refs/heads/main"
                .to_owned();
        another_repository.event_name = "push".to_owned();
        assert!(owner_overlap.authorize(&another_repository).is_ok());
        another_repository.repository = "other-org/another-repository".to_owned();
        another_repository.repository_owner = "other-org".to_owned();
        another_repository.repository_owner_id = "999".to_owned();
        assert_eq!(
            owner_overlap.authorize(&another_repository),
            Err(PolicyError::Unauthorized)
        );
    }
    Ok(())
}

#[test]
fn name_locator_schemas_and_runtime_reject_dot_components() -> Result<(), Box<dyn std::error::Error>>
{
    for (configured, schema, chart_definition) in [
        (
            policy(),
            "docs/policy-contract.schema.json",
            "githubPolicyV5",
        ),
        (
            source_auth_policy(),
            "docs/policy-contract-v6.schema.json",
            "githubPolicyV6",
        ),
    ] {
        for repository in ["./steward-run", "apelogic-ai/.."] {
            let mut invalid = configured.clone();
            let rule = &mut invalid.repositories[0];
            rule.owner_id.clear();
            rule.repository_id.clear();
            rule.repository = Some(repository.to_owned());
            rule.owner = None;
            rule.events = Some(vec!["workflow_dispatch".to_owned()]);
            let value = serde_json::to_value(&invalid)?;

            assert!(invalid.validate().is_err());
            assert!(!policy_schema_accepts(schema, &value)?);
            assert!(!embedded_policy_schema_accepts(chart_definition, &value)?);
        }

        for owner in [".", ".."] {
            let mut invalid = configured.clone();
            let rule = &mut invalid.repositories[0];
            rule.owner_id.clear();
            rule.repository_id.clear();
            rule.repository = None;
            rule.owner = Some(owner.to_owned());
            rule.events = Some(vec!["workflow_dispatch".to_owned()]);
            let value = serde_json::to_value(&invalid)?;

            assert!(invalid.validate().is_err());
            assert!(!policy_schema_accepts(schema, &value)?);
            assert!(!embedded_policy_schema_accepts(chart_definition, &value)?);
        }
    }
    Ok(())
}

#[tokio::test]
async fn noncanonical_run_attempt_claims_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let (encoding, decoding) = rsa_key()?;
    let verifier =
        GitHubVerifier::with_test_key(AUDIENCE.to_owned(), "github-test-key".to_owned(), decoding)
            .await?;

    for malformed in ["+1", "01", "00000000001", "0"] {
        let mut claims = claims_with_source_provenance()?;
        claims["run_attempt"] = serde_json::json!(malformed);
        assert!(
            verifier
                .verify(&signed_github_assertion(&claims, &encoding)?)
                .await
                .is_err(),
            "GitHub assertion with noncanonical run_attempt {malformed:?} must fail closed"
        );
    }
    Ok(())
}

#[tokio::test]
async fn repository_name_cannot_substitute_for_a_mismatched_stable_id()
-> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let (encoding, decoding) = rsa_key()?;
    let verifier =
        GitHubVerifier::with_test_key(AUDIENCE.to_owned(), "github-test-key".to_owned(), decoding)
            .await?;
    let mut mismatched = claims_with_source_provenance()?;
    mismatched["repository_id"] = serde_json::json!("999");
    mismatched["repository"] = serde_json::json!(REPOSITORY);

    assert!(
        verifier
            .verify(&signed_github_assertion(&mismatched, &encoding)?)
            .await
            .is_err()
    );

    let mut case_variant_owner = claims_with_source_provenance()?;
    case_variant_owner["repository_owner"] = serde_json::json!("APELOGIC-AI");
    assert!(
        verifier
            .verify(&signed_github_assertion(&case_variant_owner, &encoding)?)
            .await
            .is_ok()
    );

    let mut mismatched_owner = claims_with_source_provenance()?;
    mismatched_owner["repository_owner"] = serde_json::json!("other-org");
    assert!(
        verifier
            .verify(&signed_github_assertion(&mismatched_owner, &encoding)?)
            .await
            .is_err()
    );
    Ok(())
}

#[derive(Clone, Default)]
struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

struct CapturedLogWriter(CapturedLogs);

impl Write for CapturedLogWriter {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0
            .0
            .lock()
            .map_err(|_| std::io::Error::other("captured log mutex poisoned"))?
            .extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'writer> MakeWriter<'writer> for CapturedLogs {
    type Writer = CapturedLogWriter;

    fn make_writer(&'writer self) -> Self::Writer {
        CapturedLogWriter(self.clone())
    }
}

#[tokio::test]
async fn rejected_assertions_never_enter_identity_logs() -> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let (encoding, decoding) = rsa_key()?;
    let verifier =
        GitHubVerifier::with_test_key(AUDIENCE.to_owned(), "github-test-key".to_owned(), decoding)
            .await?;
    let keyring = keyring()?;
    let service = ExchangeService {
        verifier,
        policy: Arc::new(policy()),
        ledger: Arc::new(TestReplayLedger::default()),
        keys: Arc::new(keyring),
        issuer: "https://identity.example.com".to_owned(),
        output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: Arc::new(Metrics::default()),
    };
    let mut rejected = claims_with_source_provenance()?;
    rejected["repository_id"] = serde_json::json!("999");
    let assertion = signed_github_assertion(&rejected, &encoding)?;
    let logs = CapturedLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(logs.clone())
        .finish();

    assert_eq!(
        service
            .exchange(&assertion)
            .with_subscriber(subscriber)
            .await,
        Err(ExchangeError::Unauthorized)
    );

    let mut unauthorized = claims();
    unauthorized.repository = "apelogic-ai/other".to_owned();
    unauthorized.repository_id = "999".to_owned();
    unauthorized.sub = "repo:apelogic-ai/other:ref:refs/heads/main".to_owned();
    unauthorized.workflow_ref =
        "apelogic-ai/other/.github/workflows/roundtrip.yml@refs/heads/main".to_owned();
    unauthorized.jti = "valid-but-policy-unauthorized".to_owned();
    let unauthorized_assertion = signed_github_assertion(&unauthorized, &encoding)?;
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(logs.clone())
        .finish();
    assert_eq!(
        service
            .exchange(&unauthorized_assertion)
            .with_subscriber(subscriber)
            .await,
        Err(ExchangeError::Unauthorized)
    );
    let captured = String::from_utf8(
        logs.0
            .lock()
            .map_err(|_| "captured log mutex poisoned")?
            .clone(),
    )?;
    assert!(!captured.contains(&assertion));
    assert!(!captured.contains(&unauthorized_assertion));
    assert!(!captured.contains("source_provenance"));
    assert!(captured.contains("exchange_denied"));
    assert!(captured.contains("assertion is invalid"));
    assert!(captured.contains("identity is not authorized"));
    Ok(())
}

#[tokio::test]
async fn unavailable_github_keys_log_the_failure_stage_and_cause()
-> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let (encoding, _) = rsa_key()?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let peer = tokio::spawn(async move {
        let (stream, _) = listener.accept().await?;
        drop(stream);
        Ok::<(), std::io::Error>(())
    });
    let verifier = GitHubVerifier::with_test_jwks_url(
        AUDIENCE.to_owned(),
        format!("https://{address}/.well-known/jwks"),
    )?;
    let metrics = Arc::new(Metrics::default());
    let service = ExchangeService {
        verifier,
        policy: Arc::new(policy()),
        ledger: Arc::new(TestReplayLedger::default()),
        keys: Arc::new(keyring()?),
        issuer: "https://identity.example.com".to_owned(),
        output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: metrics.clone(),
    };
    let assertion = signed_github_assertion(&claims(), &encoding)?;
    let logs = CapturedLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(logs.clone())
        .finish();

    assert_eq!(
        service
            .exchange(&assertion)
            .with_subscriber(subscriber)
            .await,
        Err(ExchangeError::Unavailable)
    );
    assert_eq!(metrics.errors.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.denied.load(Ordering::Relaxed), 0);
    let captured = String::from_utf8(
        logs.0
            .lock()
            .map_err(|_| "captured log mutex poisoned")?
            .clone(),
    )?;
    assert!(captured.contains("exchange_failed"));
    assert!(captured.contains("GitHub signing keys are unavailable"));
    assert!(captured.contains("while fetching the GitHub JWKS:"));
    assert!(captured.contains("client error (Connect)"));
    assert!(!captured.contains(&assertion));
    peer.await??;
    Ok(())
}

#[tokio::test]
async fn unavailable_replay_ledger_preserves_the_established_audit_reason()
-> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let (encoding, decoding) = rsa_key()?;
    let verifier =
        GitHubVerifier::with_test_key(AUDIENCE.to_owned(), "github-test-key".to_owned(), decoding)
            .await?;
    let service = ExchangeService {
        verifier,
        policy: Arc::new(policy()),
        ledger: Arc::new(UnavailableReplayLedger),
        keys: Arc::new(keyring()?),
        issuer: "https://identity.example.com".to_owned(),
        output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: Arc::new(Metrics::default()),
    };
    let assertion = signed_github_assertion(&claims(), &encoding)?;
    let logs = CapturedLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(logs.clone())
        .finish();

    assert_eq!(
        service
            .exchange(&assertion)
            .with_subscriber(subscriber)
            .await,
        Err(ExchangeError::Unavailable)
    );
    let captured = String::from_utf8(
        logs.0
            .lock()
            .map_err(|_| "captured log mutex poisoned")?
            .clone(),
    )?;
    assert!(captured.contains("exchange_failed"));
    assert!(captured.contains("ledger_unavailable"));
    Ok(())
}

fn keyring() -> Result<KeyRing, Box<dyn std::error::Error>> {
    let now = Utc::now();
    let file = NamedTempFile::new()?;
    let content = serde_json::json!({
        "version": KEYRING_VERSION,
        "current_kid": "current",
        "keys": [
            {
                "kid": "previous",
                "seed": STANDARD.encode([7_u8; 32]),
                "not_before": (now - ChronoDuration::days(2)).to_rfc3339(),
                "not_after": (now + ChronoDuration::hours(1)).to_rfc3339()
            },
            {
                "kid": "current",
                "seed": STANDARD.encode([9_u8; 32]),
                "not_before": (now - ChronoDuration::hours(1)).to_rfc3339(),
                "not_after": (now + ChronoDuration::days(2)).to_rfc3339()
            }
        ]
    });
    fs::write(file.path(), serde_json::to_vec(&content)?)?;
    Ok(KeyRing::load(file.path(), now)?)
}

fn keyring_near_expiry(
    now: chrono::DateTime<Utc>,
    readiness_threshold: Duration,
) -> Result<KeyRing, Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let content = serde_json::json!({
        "version": KEYRING_VERSION,
        "current_kid": "expiring",
        "keys": [{
            "kid": "expiring",
            "seed": STANDARD.encode([11_u8; 32]),
            "not_before": (now - ChronoDuration::minutes(1)).to_rfc3339(),
            "not_after": (now + ChronoDuration::minutes(10)).to_rfc3339()
        }]
    });
    fs::write(file.path(), serde_json::to_vec(&content)?)?;
    Ok(KeyRing::load_with_readiness_threshold(
        file.path(),
        now,
        readiness_threshold,
    )?)
}

fn workload_policy() -> WorkloadPolicy {
    WorkloadPolicy {
        version: WORKLOAD_POLICY_VERSION.to_owned(),
        identities: vec![WorkloadIdentity {
            username: WORKLOAD_USERNAME.to_owned(),
            subject: WORKLOAD_SUBJECT.to_owned(),
            roles: vec!["openshell-user".to_owned(), "openshell-admin".to_owned()],
            task: None,
        }],
    }
}

fn task_workload_policy() -> WorkloadPolicy {
    let mut policy = workload_policy();
    policy.identities[0].roles.clear();
    policy.identities[0].task = Some(WorkloadTaskBinding {
        service: "automation-worker".to_owned(),
        owner_canonical_user_id: "usr_0123456789abcdef0123456789abcdef".to_owned(),
        owner_email: "owner@example.invalid".to_owned(),
    });
    policy
}

fn rsa_keyring_with_bits(bits: usize) -> Result<RsaKeyRing, Box<dyn std::error::Error>> {
    let now = Utc::now();
    let private = RsaPrivateKey::new(&mut thread_rng(), bits)?;
    let pem = private.to_pkcs8_pem(LineEnding::LF)?.to_string();
    let file = NamedTempFile::new()?;
    let content = serde_json::json!({
        "version": RSA_KEYRING_VERSION,
        "current_kid": "current-rsa",
        "keys": [
            {
                "kid": "previous-rsa",
                "private_key_pkcs8_pem": pem.clone(),
                "not_before": (now - ChronoDuration::days(2)).to_rfc3339(),
                "not_after": (now + ChronoDuration::hours(1)).to_rfc3339()
            },
            {
                "kid": "current-rsa",
                "private_key_pkcs8_pem": pem,
                "not_before": (now - ChronoDuration::hours(1)).to_rfc3339(),
                "not_after": (now + ChronoDuration::days(2)).to_rfc3339()
            }
        ]
    });
    fs::write(file.path(), serde_json::to_vec(&content)?)?;
    Ok(RsaKeyRing::load(file.path(), now)?)
}

fn rsa_keyring_near_expiry(
    now: chrono::DateTime<Utc>,
    readiness_threshold: Duration,
) -> Result<RsaKeyRing, Box<dyn std::error::Error>> {
    let private = RsaPrivateKey::new(&mut thread_rng(), 3072)?;
    let pem = private.to_pkcs8_pem(LineEnding::LF)?.to_string();
    let file = NamedTempFile::new()?;
    let content = serde_json::json!({
        "version": RSA_KEYRING_VERSION,
        "current_kid": "expiring-rsa",
        "keys": [{
            "kid": "expiring-rsa",
            "private_key_pkcs8_pem": pem,
            "not_before": (now - ChronoDuration::minutes(1)).to_rfc3339(),
            "not_after": (now + ChronoDuration::minutes(10)).to_rfc3339()
        }]
    });
    fs::write(file.path(), serde_json::to_vec(&content)?)?;
    Ok(RsaKeyRing::load_with_readiness_threshold(
        file.path(),
        now,
        readiness_threshold,
    )?)
}

#[derive(Clone)]
enum MockReview {
    Accept(String),
    Invalid,
    Unavailable,
}

#[derive(Clone)]
struct MockReviewer {
    outcome: MockReview,
}

#[derive(Serialize)]
struct ProjectedSourceClaims<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    jti: Option<&'a str>,
    exp: i64,
}

fn projected_source_token(
    jti: Option<&str>,
    exp: i64,
) -> Result<String, Box<dyn std::error::Error>> {
    Ok(encode(
        &Header::new(Algorithm::HS256),
        &ProjectedSourceClaims { jti, exp },
        &EncodingKey::from_secret(b"token-review-authenticates-this-test-source"),
    )?)
}

impl TokenReviewer for MockReviewer {
    async fn review(
        &self,
        token: String,
        audience: String,
    ) -> Result<ReviewedWorkload, ReviewError> {
        if token.is_empty() || audience != WORKLOAD_INPUT_AUDIENCE {
            return Err(ReviewError::Invalid);
        }
        match &self.outcome {
            MockReview::Accept(username) => Ok(ReviewedWorkload {
                username: username.clone(),
            }),
            MockReview::Invalid => Err(ReviewError::Invalid),
            MockReview::Unavailable => Err(ReviewError::Unavailable),
        }
    }
}

#[test]
fn policy_is_default_deny_and_emits_only_ratified_groups() -> Result<(), Box<dyn std::error::Error>>
{
    let policy = policy();
    policy.validate()?;
    let identity = policy.authorize(&claims())?;
    assert_eq!(identity.email.as_deref(), Some("engineer@example.invalid"));
    assert_eq!(identity.email_verified, Some(true));
    assert_eq!(
        identity.groups,
        Some(vec![
            "agents.apelogic.ai/acting-user:engineer@example.invalid".to_owned(),
            "agents.apelogic.ai/canonical-user:usr_0123456789abcdef0123456789abcdef".to_owned(),
            "agents.apelogic.ai/service-principal:steward-run".to_owned(),
        ])
    );

    let mut wrong_repository = claims();
    wrong_repository.repository_id = "999".to_owned();
    assert_eq!(
        policy.authorize(&wrong_repository),
        Err(PolicyError::Unauthorized)
    );
    let mut wrong_owner = claims();
    wrong_owner.repository_owner_id = "999".to_owned();
    assert_eq!(
        policy.authorize(&wrong_owner),
        Err(PolicyError::Unauthorized)
    );
    let mut wrong_subject = claims();
    wrong_subject.sub = "repo:apelogic-ai@227278099/other@999:ref:refs/heads/main".to_owned();
    assert_eq!(
        policy.authorize(&wrong_subject),
        Err(PolicyError::Unauthorized)
    );
    let mut wrong_event = claims();
    wrong_event.event_name = "push".to_owned();
    assert_eq!(
        policy.authorize(&wrong_event),
        Err(PolicyError::Unauthorized)
    );
    let mut wrong_ref = claims();
    wrong_ref.git_ref = "refs/heads/feature".to_owned();
    assert_eq!(policy.authorize(&wrong_ref), Err(PolicyError::Unauthorized));
    let mut unmapped_actor = claims();
    unmapped_actor.actor_id = "999".to_owned();
    assert_eq!(
        policy.authorize(&unmapped_actor),
        Err(PolicyError::Unauthorized)
    );
    Ok(())
}

#[test]
fn standard_github_subject_is_bound_to_separate_immutable_ids()
-> Result<(), Box<dyn std::error::Error>> {
    let subject = "repo:apelogic-ai/steward-run:ref:refs/heads/main";
    let mut policy = policy();
    policy.repositories[0].subjects = Some(vec![subject.to_owned()]);
    policy.validate()?;
    let mut assertion = claims();
    assertion.sub = subject.to_owned();
    assert!(policy.authorize(&assertion).is_ok());
    assertion.repository_owner_id = "999".to_owned();
    assert_eq!(policy.authorize(&assertion), Err(PolicyError::Unauthorized));
    Ok(())
}

#[test]
fn policy_schema_and_runtime_agree_on_v5_shape_and_removed_fields()
-> Result<(), Box<dyn std::error::Error>> {
    let example_path = Path::new("docs/policy-contract.example.json");
    let example: serde_json::Value = serde_json::from_slice(&fs::read(example_path)?)?;
    assert!(policy_schema_accepts(
        "docs/policy-contract.schema.json",
        &example
    )?);
    Policy::load(example_path)?;

    let mut legacy_long_ids = policy();
    legacy_long_ids.repositories[0].owner_id = "1".repeat(21);
    let actor = legacy_long_ids
        .actors
        .as_mut()
        .and_then(|actors| actors.remove("12345"))
        .ok_or("legacy actor fixture must exist")?;
    legacy_long_ids
        .actors
        .as_mut()
        .ok_or("legacy actors fixture must exist")?
        .insert("2".repeat(21), actor);
    let legacy_long_ids_value = serde_json::to_value(&legacy_long_ids)?;
    assert!(policy_schema_accepts(
        "docs/policy-contract.schema.json",
        &legacy_long_ids_value
    )?);
    legacy_long_ids.validate()?;

    let mut v4 = serde_json::to_value(policy())?;
    v4["version"] = serde_json::json!("github-oidc-exchange.apelogic.io/v4");
    v4.as_object_mut()
        .ok_or("policy fixture must be an object")?
        .insert(
            "bootstrap_group".to_owned(),
            serde_json::json!("agents.apelogic.ai/service-envelope-bootstrap:steward-run"),
        );
    assert!(!policy_schema_accepts(
        "docs/policy-contract.schema.json",
        &v4
    )?);
    assert_eq!(
        policy_file_error(&v4)?,
        PolicyError::Invalid("unsupported policy version".to_owned())
    );

    for (field, value) in [
        ("profile", serde_json::json!("task")),
        ("workflow_refs", serde_json::json!([CALLER_WORKFLOW])),
    ] {
        let mut removed = serde_json::to_value(policy())?;
        removed["repositories"][0]
            .as_object_mut()
            .ok_or("repository fixture must be an object")?
            .insert(field.to_owned(), value);
        assert!(!policy_schema_accepts(
            "docs/policy-contract.schema.json",
            &removed
        )?);
        assert!(
            policy_file_error(&removed)?
                .to_string()
                .contains("unknown field")
        );
    }

    for (field, value) in [
        ("job_workflow_refs", serde_json::json!([WORKFLOW])),
        (
            "job_workflow_shas",
            serde_json::json!([REUSABLE_WORKFLOW_SHA]),
        ),
    ] {
        let mut v6_only = serde_json::to_value(policy())?;
        v6_only["repositories"][0]
            .as_object_mut()
            .ok_or("repository fixture must be an object")?
            .insert(field.to_owned(), value);
        assert!(!policy_schema_accepts(
            "docs/policy-contract.schema.json",
            &v6_only
        )?);
        assert_eq!(
            policy_file_error(&v6_only)?,
            PolicyError::Invalid(
                "job workflow selectors are supported only by policy v6".to_owned()
            )
        );
    }

    let mut removed = serde_json::to_value(policy())?;
    removed
        .as_object_mut()
        .ok_or("policy fixture must be an object")?
        .insert(
            "bootstrap_group".to_owned(),
            serde_json::json!("agents.apelogic.ai/service-envelope-bootstrap:steward-run"),
        );
    assert!(!policy_schema_accepts(
        "docs/policy-contract.schema.json",
        &removed
    )?);
    assert!(
        policy_file_error(&removed)?
            .to_string()
            .contains("unknown field")
    );
    Ok(())
}

#[test]
fn source_auth_policy_schema_accepts_omitted_and_present_selectors()
-> Result<(), Box<dyn std::error::Error>> {
    let example_path = Path::new("docs/policy-contract-v6.example.json");
    let example: serde_json::Value = serde_json::from_slice(&fs::read(example_path)?)?;
    assert!(policy_schema_accepts(
        "docs/policy-contract-v6.schema.json",
        &example
    )?);
    let loaded = Policy::load(example_path)?;
    assert_eq!(loaded.version, SOURCE_AUTH_POLICY_VERSION);
    assert_eq!(loaded.identity_contract(), SOURCE_AUTH_IDENTITY_CONTRACT);

    let mut compatibility = source_auth_policy();
    compatibility.acting_group_prefix = Some("agents.apelogic.ai/acting-user:".to_owned());
    compatibility.allowed_email_domains = Some(vec!["example.invalid".to_owned()]);
    compatibility.repositories[0].subjects = Some(vec![SUBJECT.to_owned()]);
    compatibility.repositories[0].events = Some(vec!["workflow_dispatch".to_owned()]);
    compatibility.repositories[0].refs = Some(vec!["refs/heads/main".to_owned()]);
    compatibility.actors = policy().actors;
    let compatibility_value = serde_json::to_value(&compatibility)?;
    assert!(policy_schema_accepts(
        "docs/policy-contract-v6.schema.json",
        &compatibility_value
    )?);
    compatibility.validate()?;

    let mut source_long_repository_id = compatibility.clone();
    source_long_repository_id.repositories[0].owner_id = "1".repeat(21);
    let source_long_repository_id_value = serde_json::to_value(&source_long_repository_id)?;
    assert!(!policy_schema_accepts(
        "docs/policy-contract-v6.schema.json",
        &source_long_repository_id_value
    )?);
    assert_eq!(
        source_long_repository_id.validate(),
        Err(PolicyError::Invalid(
            "repository numeric IDs are required".to_owned()
        ))
    );

    let mut source_long_actor_id = compatibility.clone();
    let actor = source_long_actor_id
        .actors
        .as_mut()
        .and_then(|actors| actors.remove("12345"))
        .ok_or("source-auth actor fixture must exist")?;
    source_long_actor_id
        .actors
        .as_mut()
        .ok_or("source-auth actors fixture must exist")?
        .insert("2".repeat(21), actor);
    let source_long_actor_id_value = serde_json::to_value(&source_long_actor_id)?;
    assert!(!policy_schema_accepts(
        "docs/policy-contract-v6.schema.json",
        &source_long_actor_id_value
    )?);
    assert_eq!(
        source_long_actor_id.validate(),
        Err(PolicyError::Invalid(
            "actor mappings require a numeric ID, verified canonical email, and opaque canonical user ID"
                .to_owned()
        ))
    );

    let mut unknown = serde_json::to_value(source_auth_policy())?;
    unknown
        .as_object_mut()
        .ok_or("policy fixture must be an object")?
        .insert("unexpected".to_owned(), serde_json::json!(true));
    assert!(!policy_schema_accepts(
        "docs/policy-contract-v6.schema.json",
        &unknown
    )?);
    assert!(
        policy_file_error(&unknown)?
            .to_string()
            .contains("unknown field")
    );

    let actors = serde_json::to_value(policy().actors.ok_or("actor fixture must exist")?)?;
    for partial in [
        serde_json::json!({"actors": actors.clone()}),
        serde_json::json!({
            "actors": actors.clone(),
            "acting_group_prefix": "agents.apelogic.ai/acting-user:"
        }),
        serde_json::json!({
            "actors": actors.clone(),
            "allowed_email_domains": ["example.invalid"]
        }),
        serde_json::json!({"allowed_email_domains": ["example.invalid"]}),
    ] {
        let mut incomplete = serde_json::to_value(source_auth_policy())?;
        incomplete
            .as_object_mut()
            .ok_or("policy fixture must be an object")?
            .extend(
                partial
                    .as_object()
                    .ok_or("partial compatibility fixture must be an object")?
                    .clone(),
            );
        assert!(!policy_schema_accepts(
            "docs/policy-contract-v6.schema.json",
            &incomplete
        )?);
        policy_file_error(&incomplete)?;
    }

    for actor_id in ["0", "00123"] {
        let mut noncanonical = compatibility.clone();
        let actor = noncanonical
            .actors
            .as_mut()
            .and_then(|actors| actors.remove("12345"))
            .ok_or("source-auth actor fixture must exist")?;
        noncanonical
            .actors
            .as_mut()
            .ok_or("source-auth actors fixture must exist")?
            .insert(actor_id.to_owned(), actor);
        let value = serde_json::to_value(&noncanonical)?;
        assert!(!policy_schema_accepts(
            "docs/policy-contract-v6.schema.json",
            &value
        )?);
        assert!(noncanonical.validate().is_err());
    }
    Ok(())
}

#[test]
fn source_auth_policy_omits_human_and_git_selectors_without_weakening_repository_ids()
-> Result<(), Box<dyn std::error::Error>> {
    let policy = source_auth_policy();
    policy.validate()?;
    for (actor_id, subject, event, git_ref) in [
        (
            "12345",
            "repo:apelogic-ai/steward-run:ref:refs/heads/main",
            "workflow_dispatch",
            "refs/heads/main",
        ),
        (
            "67890",
            "repo:apelogic-ai/steward-run:ref:refs/heads/feature/source-auth",
            "push",
            "refs/heads/feature/source-auth",
        ),
        (
            "12345",
            "repo:apelogic-ai/steward-run:ref:refs/tags/v1.2.3",
            "push",
            "refs/tags/v1.2.3",
        ),
        (
            "67890",
            "repo:apelogic-ai/steward-run:pull_request",
            "pull_request",
            "refs/pull/42/merge",
        ),
    ] {
        let mut assertion = claims();
        assertion.actor_id = actor_id.to_owned();
        assertion.sub = subject.to_owned();
        assertion.event_name = event.to_owned();
        assertion.git_ref = git_ref.to_owned();
        assertion.workflow_ref =
            format!("apelogic-ai/steward-run/.github/workflows/roundtrip.yml@{git_ref}");
        let identity = policy.authorize(&assertion)?;
        assert_eq!(identity.subject, format!("github-actions:actor:{actor_id}"));
        assert_eq!(identity.identity_contract, SOURCE_AUTH_IDENTITY_CONTRACT);
        assert_eq!(identity.actor_login.as_deref(), Some(ACTOR));
        assert!(identity.email.is_none());
        assert!(identity.email_verified.is_none());
        assert!(identity.groups.is_none());
    }

    let mut wrong_owner = claims();
    wrong_owner.repository_owner_id = "999".to_owned();
    assert_eq!(
        policy.authorize(&wrong_owner),
        Err(PolicyError::Unauthorized)
    );
    let mut wrong_repository = claims();
    wrong_repository.repository_id = "999".to_owned();
    assert_eq!(
        policy.authorize(&wrong_repository),
        Err(PolicyError::Unauthorized)
    );
    Ok(())
}

#[test]
fn source_auth_policy_enforces_every_configured_compatibility_selector()
-> Result<(), Box<dyn std::error::Error>> {
    let mut source_policy = source_auth_policy();
    source_policy.acting_group_prefix = Some("agents.apelogic.ai/acting-user:".to_owned());
    source_policy.allowed_email_domains = Some(vec!["example.invalid".to_owned()]);
    source_policy.actors = policy().actors;
    source_policy.repositories[0].subjects = Some(vec![SUBJECT.to_owned()]);
    source_policy.repositories[0].events = Some(vec!["workflow_dispatch".to_owned()]);
    source_policy.repositories[0].refs = Some(vec!["refs/heads/main".to_owned()]);
    source_policy.validate()?;

    let identity = source_policy.authorize(&claims())?;
    assert_eq!(identity.email.as_deref(), Some("engineer@example.invalid"));
    assert_eq!(
        identity.groups,
        Some(vec![
            "agents.apelogic.ai/acting-user:engineer@example.invalid".to_owned(),
            "agents.apelogic.ai/canonical-user:usr_0123456789abcdef0123456789abcdef".to_owned(),
            "agents.apelogic.ai/service-principal:steward-run".to_owned(),
        ])
    );

    for actor_id in ["not-numeric", "0", "00123"] {
        let mut malformed_actor = claims();
        malformed_actor.actor_id = actor_id.to_owned();
        assert_eq!(
            source_auth_policy().authorize(&malformed_actor),
            Err(PolicyError::Unauthorized)
        );
    }

    for rejected in [
        {
            let mut value = claims();
            value.actor_id = "67890".to_owned();
            value
        },
        {
            let mut value = claims();
            value.sub = "repo:apelogic-ai/steward-run:ref:refs/heads/feature".to_owned();
            value
        },
        {
            let mut value = claims();
            value.event_name = "push".to_owned();
            value
        },
        {
            let mut value = claims();
            value.git_ref = "refs/heads/feature".to_owned();
            value
        },
    ] {
        assert_eq!(
            source_policy.authorize(&rejected),
            Err(PolicyError::Unauthorized)
        );
    }

    Ok(())
}

#[test]
fn source_auth_owner_scope_is_explicit_bounded_and_preserves_concrete_repository()
-> Result<(), Box<dyn std::error::Error>> {
    let mut owner_policy = source_auth_policy();
    let rule = &mut owner_policy.repositories[0];
    rule.repository_id = "*".to_owned();
    rule.subjects = Some(vec![
        "repo:apelogic-ai@227278099/new-repository@24681012:ref:refs/heads/main".to_owned(),
    ]);
    rule.events = Some(vec!["workflow_dispatch".to_owned()]);
    rule.refs = Some(vec!["refs/heads/main".to_owned()]);
    rule.job_workflow_refs = Some(vec![WORKFLOW.to_owned()]);
    rule.job_workflow_shas = Some(vec![REUSABLE_WORKFLOW_SHA.to_owned()]);
    owner_policy.validate()?;
    assert!(policy_schema_accepts(
        "docs/policy-contract-v6.schema.json",
        &serde_json::to_value(&owner_policy)?
    )?);

    let mut admitted = claims();
    admitted.repository = "apelogic-ai/new-repository".to_owned();
    admitted.repository_id = "24681012".to_owned();
    admitted.sub =
        "repo:apelogic-ai@227278099/new-repository@24681012:ref:refs/heads/main".to_owned();
    let identity = owner_policy.authorize(&admitted)?;
    assert_eq!(identity.repository, "227278099/24681012");

    for rejected in [
        {
            let mut value = admitted.clone();
            value.repository_owner_id = "999".to_owned();
            value
        },
        {
            let mut value = admitted.clone();
            value.sub = "repo:apelogic-ai/new-repository:ref:refs/heads/main".to_owned();
            value
        },
        {
            let mut value = admitted.clone();
            value.event_name = "push".to_owned();
            value
        },
        {
            let mut value = admitted.clone();
            value.git_ref = "refs/heads/feature".to_owned();
            value
        },
        {
            let mut value = admitted.clone();
            value.job_workflow_ref = CALLER_WORKFLOW.to_owned();
            value
        },
        {
            let mut value = admitted.clone();
            value.job_workflow_sha = TRIGGERED_SHA.to_owned();
            value
        },
    ] {
        assert_eq!(
            owner_policy.authorize(&rejected),
            Err(PolicyError::Unauthorized)
        );
    }

    let mut overlap = owner_policy.clone();
    let mut exact = overlap.repositories[0].clone();
    exact.repository_id = "24681012".to_owned();
    overlap.repositories.push(exact);
    overlap.validate()?;
    let value = serde_json::to_value(&overlap)?;
    assert!(policy_schema_accepts(
        "docs/policy-contract-v6.schema.json",
        &value
    )?);
    assert!(embedded_policy_schema_accepts("githubPolicyV6", &value)?);
    let identity = overlap.authorize(&admitted)?;
    assert_eq!(identity.repository, "227278099/24681012");

    let mut wildcard_owner = owner_policy.clone();
    wildcard_owner.repositories[0].owner_id = "*".to_owned();
    assert!(wildcard_owner.validate().is_err());

    let mut legacy = policy();
    legacy.repositories[0].repository_id = "*".to_owned();
    assert!(legacy.validate().is_err());

    let mut malformed_ref = owner_policy.clone();
    malformed_ref.repositories[0].job_workflow_refs = Some(vec!["not-a-workflow".to_owned()]);
    assert!(!policy_schema_accepts(
        "docs/policy-contract-v6.schema.json",
        &serde_json::to_value(&malformed_ref)?
    )?);
    assert!(malformed_ref.validate().is_err());

    let mut malformed_sha = owner_policy;
    malformed_sha.repositories[0].job_workflow_shas =
        Some(vec!["23456789ABCDEF0123456789ABCDEF0123456789".to_owned()]);
    assert!(!policy_schema_accepts(
        "docs/policy-contract-v6.schema.json",
        &serde_json::to_value(&malformed_sha)?
    )?);
    assert!(malformed_sha.validate().is_err());
    Ok(())
}

#[test]
fn unverified_or_noncanonical_actor_mapping_fails_closed() {
    let mut unverified = policy();
    if let Some(actor) = unverified
        .actors
        .as_mut()
        .and_then(|actors| actors.get_mut("12345"))
    {
        actor.verified = false;
    }
    assert!(unverified.validate().is_err());
    assert_eq!(
        unverified.authorize(&claims()),
        Err(PolicyError::Unauthorized)
    );

    let mut profile_email = policy();
    if let Some(actor) = profile_email
        .actors
        .as_mut()
        .and_then(|actors| actors.get_mut("12345"))
    {
        actor.email = "Display Name <Engineer@example.invalid>".to_owned();
    }
    assert!(profile_email.validate().is_err());

    let mut personal_email = policy();
    if let Some(actor) = personal_email
        .actors
        .as_mut()
        .and_then(|actors| actors.get_mut("12345"))
    {
        actor.email = "engineer@example.com".to_owned();
    }
    assert!(personal_email.validate().is_err());

    for malformed in [
        "",
        "0123456789abcdef0123456789abcdef",
        "usr_0123456789abcdef0123456789abcde",
        "usr_0123456789abcdef0123456789abcdef0",
        "usr_0123456789abcdef0123456789abcdeg",
        "usr_0123456789ABCDEF0123456789ABCDEF",
    ] {
        let mut invalid_canonical_user = policy();
        if let Some(actor) = invalid_canonical_user
            .actors
            .as_mut()
            .and_then(|actors| actors.get_mut("12345"))
        {
            actor.canonical_user_id = malformed.to_owned();
        }
        assert!(invalid_canonical_user.validate().is_err());
    }

    let mut duplicate_canonical_user = policy();
    if let Some(actors) = duplicate_canonical_user.actors.as_mut() {
        actors.insert(
            "67890".to_owned(),
            Actor {
                email: "other@example.invalid".to_owned(),
                canonical_user_id: "usr_0123456789abcdef0123456789abcdef".to_owned(),
                verified: true,
            },
        );
    }
    assert!(duplicate_canonical_user.validate().is_err());
}

#[test]
fn policy_file_requires_canonical_user_mapping() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let mut content = serde_json::to_value(policy())?;
    content["actors"]["12345"]
        .as_object_mut()
        .ok_or("actor fixture must be an object")?
        .remove("canonical_user_id");
    fs::write(file.path(), serde_json::to_vec(&content)?)?;
    assert!(Policy::load(file.path()).is_err());
    Ok(())
}

#[tokio::test]
async fn github_assertions_require_exact_issuer_audience_and_freshness()
-> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let (encoding, decoding) = rsa_key()?;
    let verifier =
        GitHubVerifier::with_test_key(AUDIENCE.to_owned(), "github-test-key".to_owned(), decoding)
            .await?;
    assert!(
        verifier
            .verify(&signed_github_assertion(&claims(), &encoding)?)
            .await
            .is_ok()
    );

    for actor_id in ["0", "00123"] {
        let mut noncanonical_actor = claims();
        noncanonical_actor.actor_id = actor_id.to_owned();
        assert!(
            verifier
                .verify(&signed_github_assertion(&noncanonical_actor, &encoding)?)
                .await
                .is_err()
        );
    }

    let (wrong_encoding, _) = rsa_key()?;
    assert!(
        verifier
            .verify(&signed_github_assertion(&claims(), &wrong_encoding)?)
            .await
            .is_err()
    );
    let mut wrong_kid_header = Header::new(Algorithm::RS256);
    wrong_kid_header.kid = Some("unknown-key".to_owned());
    wrong_kid_header.typ = Some("JWT".to_owned());
    let wrong_kid = encode(&wrong_kid_header, &claims(), &encoding)?;
    assert!(verifier.verify(&wrong_kid).await.is_err());
    let mut wrong_algorithm_header = Header::new(Algorithm::HS256);
    wrong_algorithm_header.kid = Some("github-test-key".to_owned());
    wrong_algorithm_header.typ = Some("JWT".to_owned());
    let wrong_algorithm = encode(
        &wrong_algorithm_header,
        &claims(),
        &EncodingKey::from_secret(b"repository-owned-test-key"),
    )?;
    assert!(verifier.verify(&wrong_algorithm).await.is_err());

    let mut wrong_audience = claims();
    wrong_audience.aud = Audience::One("wrong".to_owned());
    assert!(
        verifier
            .verify(&signed_github_assertion(&wrong_audience, &encoding)?)
            .await
            .is_err()
    );
    let mut multiple_audiences = claims();
    multiple_audiences.aud = Audience::Many(vec![AUDIENCE.to_owned(), "other".to_owned()]);
    assert!(
        verifier
            .verify(&signed_github_assertion(&multiple_audiences, &encoding)?)
            .await
            .is_err()
    );
    let mut wrong_issuer = claims();
    wrong_issuer.iss = "https://attacker.invalid".to_owned();
    assert!(
        verifier
            .verify(&signed_github_assertion(&wrong_issuer, &encoding)?)
            .await
            .is_err()
    );
    let mut expired = claims();
    expired.iat = Utc::now().timestamp() - 600;
    expired.nbf = expired.iat;
    expired.exp = Utc::now().timestamp() - 60;
    assert!(
        verifier
            .verify(&signed_github_assertion(&expired, &encoding)?)
            .await
            .is_err()
    );
    let mut future = claims();
    future.iat = Utc::now().timestamp() + 300;
    future.nbf = Utc::now().timestamp() - 5;
    future.exp = future.iat + 300;
    assert!(
        verifier
            .verify(&signed_github_assertion(&future, &encoding)?)
            .await
            .is_err()
    );
    let mut overflowing_lifetime = claims();
    overflowing_lifetime.iat = i64::MIN;
    overflowing_lifetime.nbf = i64::MIN;
    overflowing_lifetime.exp = i64::MAX;
    assert!(
        verifier
            .verify(&signed_github_assertion(&overflowing_lifetime, &encoding)?)
            .await
            .is_err()
    );
    let mut excessive_lifetime = claims();
    excessive_lifetime.exp = excessive_lifetime.iat + 601;
    assert!(
        verifier
            .verify(&signed_github_assertion(&excessive_lifetime, &encoding)?)
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn github_source_provenance_accepts_valid_ref_kinds_and_rejects_inconsistency()
-> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let (encoding, decoding) = rsa_key()?;
    let verifier =
        GitHubVerifier::with_test_key(AUDIENCE.to_owned(), "github-test-key".to_owned(), decoding)
            .await?;

    for (index, subject, event, git_ref) in [
        (
            1,
            "repo:apelogic-ai/steward-run:ref:refs/heads/main",
            "workflow_dispatch",
            "refs/heads/main",
        ),
        (
            2,
            "repo:apelogic-ai/steward-run:ref:refs/heads/feature/source-auth",
            "push",
            "refs/heads/feature/source-auth",
        ),
        (
            3,
            "repo:apelogic-ai/steward-run:ref:refs/tags/v1.2.3",
            "push",
            "refs/tags/v1.2.3",
        ),
        (
            4,
            "repo:apelogic-ai/steward-run:pull_request",
            "pull_request",
            "refs/pull/42/merge",
        ),
    ] {
        let mut assertion = claims();
        assertion.sub = subject.to_owned();
        assertion.event_name = event.to_owned();
        assertion.git_ref = git_ref.to_owned();
        assertion.jti = format!("source-shape-{index}");
        assertion.workflow_ref =
            format!("apelogic-ai/steward-run/.github/workflows/roundtrip.yml@{git_ref}");
        assert!(
            verifier
                .verify(&signed_github_assertion(&assertion, &encoding)?)
                .await
                .is_ok()
        );
    }

    let mut commit_pinned = claims();
    commit_pinned.jti = "commit-pinned-workflows".to_owned();
    commit_pinned.workflow_ref =
        format!("apelogic-ai/steward-run/.github/workflows/roundtrip.yml@{CALLER_WORKFLOW_SHA}");
    commit_pinned.job_workflow_ref = format!(
        "apelogic-ai/identity-workflows/.github/workflows/steward-task.yml@{REUSABLE_WORKFLOW_SHA}"
    );
    assert!(
        verifier
            .verify(&signed_github_assertion(&commit_pinned, &encoding)?)
            .await
            .is_ok()
    );

    for (index, inconsistent) in [
        {
            let mut value = claims();
            value.sub = "repo:other/repository:ref:refs/heads/main".to_owned();
            value
        },
        {
            let mut value = claims();
            value.workflow_ref =
                "other/repository/.github/workflows/run.yml@refs/heads/main".to_owned();
            value
        },
        {
            let mut value = claims();
            value.git_ref = "refs/heads/feature".to_owned();
            value
        },
        {
            let mut value = claims();
            value.job_workflow_ref = "not-a-workflow-ref".to_owned();
            value
        },
        {
            let mut value = claims();
            value.job_workflow_ref =
                "apelogic-ai/steward-run/.github/workflows/reusable.yml@0123456789abcdef0123456789abcdef01234567"
                    .to_owned();
            value
        },
    ]
    .into_iter()
    .enumerate()
    {
        let mut inconsistent = inconsistent;
        inconsistent.jti = format!("inconsistent-{index}");
        assert!(
            verifier
                .verify(&signed_github_assertion(&inconsistent, &encoding)?)
                .await
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn keyring_requires_exact_seed_length_and_rejects_unknown_fields()
-> Result<(), Box<dyn std::error::Error>> {
    let now = Utc::now();
    for length in [31_usize, 33] {
        let file = NamedTempFile::new()?;
        let content = serde_json::json!({
            "version": KEYRING_VERSION,
            "current_kid": "current",
            "keys": [{
                "kid": "current",
                "seed": STANDARD.encode(vec![1_u8; length]),
                "not_before": (now - ChronoDuration::minutes(1)).to_rfc3339(),
                "not_after": (now + ChronoDuration::minutes(10)).to_rfc3339()
            }]
        });
        fs::write(file.path(), serde_json::to_vec(&content)?)?;
        assert!(KeyRing::load(file.path(), now).is_err());
    }

    let file = NamedTempFile::new()?;
    let content = serde_json::json!({
        "version": KEYRING_VERSION,
        "current_kid": "current",
        "unknown": true,
        "keys": [{
            "kid": "current",
            "seed": STANDARD.encode([1_u8; 32]),
            "not_before": (now - ChronoDuration::minutes(1)).to_rfc3339(),
            "not_after": (now + ChronoDuration::minutes(10)).to_rfc3339()
        }]
    });
    fs::write(file.path(), serde_json::to_vec(&content)?)?;
    assert!(KeyRing::load(file.path(), now).is_err());
    Ok(())
}

#[test]
fn signing_key_expiry_is_checked_after_load_and_drives_readiness()
-> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let now = Utc::now();
    let keyring = keyring_near_expiry(now, Duration::from_secs(15 * 60))?;
    assert_eq!(keyring.current_key_seconds_until_expiry(now), 10 * 60);
    assert!(!keyring.is_ready_at(now));
    assert!(
        keyring
            .sign_at(&serde_json::json!({"sub": "test"}), now)
            .is_ok()
    );
    assert!(
        keyring
            .sign_at(
                &serde_json::json!({"sub": "test"}),
                now + ChronoDuration::minutes(10),
            )
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn readiness_and_metrics_expose_the_active_signing_key_expiry()
-> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let (_, decoding) = rsa_key()?;
    let now = Utc::now();
    let application = github_oidc_exchange::http::router(ExchangeService {
        verifier: GitHubVerifier::with_test_key(
            AUDIENCE.to_owned(),
            "github-test-key".to_owned(),
            decoding,
        )
        .await?,
        policy: Arc::new(policy()),
        ledger: Arc::new(TestReplayLedger::default()),
        keys: Arc::new(keyring_near_expiry(now, Duration::from_secs(15 * 60))?),
        issuer: "https://identity.example.invalid".to_owned(),
        output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: Arc::new(Metrics::default()),
    });
    let readiness = application
        .clone()
        .oneshot(Request::get("/readyz").body(Body::empty())?)
        .await?;
    assert_eq!(readiness.status(), StatusCode::SERVICE_UNAVAILABLE);
    let readiness_body: serde_json::Value =
        serde_json::from_slice(&readiness.into_body().collect().await?.to_bytes())?;
    assert_eq!(readiness_body["status"], "not_ready");
    assert_eq!(
        readiness_body["failed_checks"],
        serde_json::json!(["github_signing_key"])
    );
    let liveness = application
        .clone()
        .oneshot(Request::get("/healthz").body(Body::empty())?)
        .await?;
    assert_eq!(liveness.status(), StatusCode::NO_CONTENT);
    let metrics = application
        .oneshot(Request::get("/metrics").body(Body::empty())?)
        .await?;
    assert_eq!(metrics.status(), StatusCode::OK);
    let body = String::from_utf8(metrics.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(body.contains("# HELP github_oidc_exchange_requests_total"));
    assert!(body.contains("# TYPE github_oidc_exchange_requests_total counter"));
    assert!(body.contains("# HELP github_oidc_exchange_duration_seconds"));
    assert!(body.contains("# TYPE github_oidc_exchange_duration_seconds histogram"));
    assert!(body.contains("# HELP github_oidc_exchange_jwks_refresh_failures_total"));
    assert!(body.contains("# TYPE github_oidc_exchange_jwks_refresh_failures_total counter"));
    assert!(body.contains("# HELP github_oidc_exchange_jwks_age_seconds"));
    assert!(body.contains("# TYPE github_oidc_exchange_jwks_age_seconds gauge"));
    assert!(body.contains("github_oidc_exchange_duration_seconds_bucket{le=\"+Inf\"} 0"));
    let seconds = body
        .lines()
        .find_map(|line| {
            line.strip_prefix("github_oidc_exchange_signing_key_seconds_until_expiry ")
        })
        .ok_or("missing key-expiry gauge")?
        .parse::<u64>()?;
    assert!((1..=600).contains(&seconds));
    Ok(())
}

#[tokio::test]
async fn generic_oidc_route_readiness_discovery_and_metrics_are_opt_in()
-> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let (_, github_decoding) = rsa_key()?;
    let (_, oidc_decoding) = rsa_key()?;
    let ledger = Arc::new(TestReplayLedger::default());
    let keys = Arc::new(keyring()?);
    let github_service = ExchangeService {
        verifier: GitHubVerifier::with_test_key(
            AUDIENCE.to_owned(),
            "github-test-key".to_owned(),
            github_decoding,
        )
        .await?,
        policy: Arc::new(policy()),
        ledger: ledger.clone(),
        keys: keys.clone(),
        issuer: "https://identity.example.invalid".to_owned(),
        output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: Arc::new(Metrics::default()),
    };
    let oidc_service = OidcExchangeService {
        verifier: OidcVerifierSet::with_test_key(
            "https://ci.example.invalid/oidc".to_owned(),
            "identity-oidc-exchange".to_owned(),
            "source".to_owned(),
            oidc_decoding,
        )?,
        policy: Arc::new(generic_oidc_policy()),
        ledger,
        keys,
        issuer: "https://identity.example.invalid".to_owned(),
        output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: Arc::new(OidcMetrics::default()),
    };
    let application = router_with_oidc(github_service, oidc_service);

    let readiness = application
        .clone()
        .oneshot(Request::get("/readyz").body(Body::empty())?)
        .await?;
    assert_eq!(readiness.status(), StatusCode::NO_CONTENT);
    let discovery = application
        .clone()
        .oneshot(Request::get("/.well-known/openid-configuration").body(Body::empty())?)
        .await?;
    let discovery: serde_json::Value =
        serde_json::from_slice(&discovery.into_body().collect().await?.to_bytes())?;
    assert_eq!(
        discovery["generic_oidc_exchange_endpoint"],
        "https://identity.example.invalid/v1/oidc/exchange"
    );
    let missing = application
        .clone()
        .oneshot(Request::post("/v1/oidc/exchange").body(Body::empty())?)
        .await?;
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
    let rejected_body = application
        .clone()
        .oneshot(
            Request::post("/v1/oidc/exchange")
                .header(header::AUTHORIZATION, "Bearer attacker-selected-identity")
                .body(Body::from(r#"{"service":"attacker"}"#))?,
        )
        .await?;
    assert_eq!(rejected_body.status(), StatusCode::BAD_REQUEST);
    let metrics = application
        .oneshot(Request::get("/metrics").body(Body::empty())?)
        .await?;
    let metrics = String::from_utf8(metrics.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(metrics.contains("github_oidc_exchange_generic_oidc_providers 1"));
    assert!(metrics.contains("github_oidc_exchange_generic_oidc_ready_providers 1"));
    assert!(metrics.contains("github_oidc_exchange_generic_oidc_provider_ready{issuer_hash="));
    assert!(metrics.contains("github_oidc_exchange_generic_oidc_requests_total 0"));
    Ok(())
}

#[tokio::test]
async fn readiness_ignores_an_unavailable_generic_oidc_provider_set()
-> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let (_, github_decoding) = rsa_key()?;
    let ledger = Arc::new(TestReplayLedger::default());
    let keys = Arc::new(keyring()?);
    let github_service = ExchangeService {
        verifier: GitHubVerifier::with_test_key(
            AUDIENCE.to_owned(),
            "github-test-key".to_owned(),
            github_decoding,
        )
        .await?,
        policy: Arc::new(policy()),
        ledger: ledger.clone(),
        keys: keys.clone(),
        issuer: "https://identity.example.invalid".to_owned(),
        output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: Arc::new(Metrics::default()),
    };
    let oidc_service = OidcExchangeService {
        verifier: OidcVerifierSet::with_unready_test_provider(
            "https://ci.example.invalid/oidc".to_owned(),
            "identity-oidc-exchange".to_owned(),
        )?,
        policy: Arc::new(generic_oidc_policy()),
        ledger,
        keys,
        issuer: "https://identity.example.invalid".to_owned(),
        output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: Arc::new(OidcMetrics::default()),
    };
    let response = router_with_oidc(github_service, oidc_service)
        .oneshot(Request::get("/readyz").body(Body::empty())?)
        .await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    Ok(())
}

#[tokio::test]
async fn readiness_reports_each_unavailable_dependency_by_stable_name()
-> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let application = github_oidc_exchange::http::router(ExchangeService {
        verifier: GitHubVerifier::with_test_jwks_url(
            AUDIENCE.to_owned(),
            "http://127.0.0.1:9/jwks".to_owned(),
        )?,
        policy: Arc::new(source_auth_policy()),
        ledger: Arc::new(UnreadyReplayLedger),
        keys: Arc::new(keyring()?),
        issuer: "https://identity.example.invalid".to_owned(),
        output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: Arc::new(Metrics::default()),
    });
    let response = application
        .clone()
        .oneshot(Request::get("/readyz").body(Body::empty())?)
        .await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: serde_json::Value =
        serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    assert_eq!(body["status"], "not_ready");
    assert_eq!(
        body["failed_checks"],
        serde_json::json!(["github_jwks", "replay_ledger"])
    );
    let liveness = application
        .oneshot(Request::get("/healthz").body(Body::empty())?)
        .await?;
    assert_eq!(liveness.status(), StatusCode::NO_CONTENT);
    Ok(())
}

#[test]
fn policy_file_rejects_unknown_fields() -> Result<(), Box<dyn std::error::Error>> {
    let mut content = serde_json::to_value(policy())?;
    content
        .as_object_mut()
        .ok_or("policy fixture must be an object")?
        .insert("unexpected".to_owned(), serde_json::json!(true));
    assert!(
        policy_file_error(&content)?
            .to_string()
            .contains("unknown field")
    );
    Ok(())
}

#[tokio::test]
async fn released_v5_fixture_preserves_authorization_v2_claims_and_replay()
-> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let (encoding, decoding) = rsa_key()?;
    let verifier =
        GitHubVerifier::with_test_key(AUDIENCE.to_owned(), "github-test-key".to_owned(), decoding)
            .await?;
    let keyring = keyring()?;
    let jwks: JwkSet = serde_json::from_value(serde_json::to_value(keyring.jwks())?)?;
    let output_key = DecodingKey::from_jwk(&jwks.keys[0])?;
    let metrics = Arc::new(Metrics::default());
    let released_v5_policy = Policy::load(Path::new("docs/policy-contract.example.json"))?;
    let service = ExchangeService {
        verifier,
        policy: Arc::new(released_v5_policy),
        ledger: Arc::new(TestReplayLedger::default()),
        keys: Arc::new(keyring),
        issuer: "https://identity.example.invalid".to_owned(),
        output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: metrics.clone(),
    };
    let mut released_v5_claims = claims();
    released_v5_claims.sub = "repo:example-org/example-repo:ref:refs/heads/main".to_owned();
    released_v5_claims.actor_id = "345678".to_owned();
    released_v5_claims.repository = "example-org/example-repo".to_owned();
    released_v5_claims.repository_owner = "example-org".to_owned();
    released_v5_claims.repository_owner_id = "123456".to_owned();
    released_v5_claims.repository_id = "789012".to_owned();
    released_v5_claims.workflow_ref =
        "example-org/example-repo/.github/workflows/caller.yml@refs/heads/main".to_owned();
    released_v5_claims.job_workflow_ref =
        "example-org/identity-workflows/.github/workflows/exchange.yml@refs/heads/main".to_owned();
    let assertion = signed_github_assertion(&released_v5_claims, &encoding)?;
    let output = service.exchange(&assertion).await?;

    #[derive(Debug, Deserialize)]
    struct OutputClaims {
        iss: String,
        sub: String,
        aud: Vec<String>,
        actor_login: Option<String>,
        email: String,
        email_verified: bool,
        groups: Vec<String>,
        identity_contract: String,
        exp: u64,
        iat: u64,
        nbf: u64,
        jti: String,
    }
    let output_header = jsonwebtoken::decode_header(&output)?;
    assert_eq!(output_header.alg, Algorithm::ES256);
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_issuer(&["https://identity.example.invalid"]);
    validation.set_audience(&["steward-task-api"]);
    let decoded = decode::<OutputClaims>(&output, &output_key, &validation)?.claims;
    assert_eq!(decoded.iss, "https://identity.example.invalid");
    assert_eq!(decoded.sub, "github-actions:actor:345678");
    assert_eq!(decoded.aud, vec!["steward-task-api"]);
    assert!(decoded.actor_login.is_none());
    assert_eq!(decoded.email, "verified-user@hypershell.ai");
    assert!(decoded.email_verified);
    assert_eq!(decoded.identity_contract, IDENTITY_CONTRACT);
    assert_eq!(decoded.exp - decoded.iat, 120);
    assert_eq!(decoded.iat - decoded.nbf, 5);
    assert_ne!(decoded.jti, released_v5_claims.jti);
    assert_eq!(
        decoded.groups,
        vec![
            "agents.apelogic.ai/acting-user:verified-user@hypershell.ai",
            "agents.apelogic.ai/canonical-user:usr_0123456789abcdef0123456789abcdef",
            "agents.apelogic.ai/service-principal:steward-run",
        ]
    );
    assert_eq!(
        service.exchange(&assertion).await,
        Err(ExchangeError::Unauthorized)
    );
    assert_eq!(metrics.issued.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.replayed.load(Ordering::Relaxed), 1);
    Ok(())
}

#[tokio::test]
async fn source_auth_policy_emits_v3_without_unmapped_entitlements()
-> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let (encoding, decoding) = rsa_key()?;
    let verifier =
        GitHubVerifier::with_test_key(AUDIENCE.to_owned(), "github-test-key".to_owned(), decoding)
            .await?;
    let keyring = keyring()?;
    let jwks: JwkSet = serde_json::from_value(serde_json::to_value(keyring.jwks())?)?;
    let output_key = DecodingKey::from_jwk(&jwks.keys[0])?;
    let metrics = Arc::new(Metrics::default());
    let mut owner_policy = source_auth_policy();
    owner_policy.repositories[0].repository_id = "*".to_owned();
    let service = ExchangeService {
        verifier,
        policy: Arc::new(owner_policy),
        ledger: Arc::new(TestReplayLedger::default()),
        keys: Arc::new(keyring),
        issuer: "https://identity.example.invalid".to_owned(),
        output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: metrics.clone(),
    };
    let mut asserted = serde_json::to_value(claims())?;
    let asserted_object = asserted
        .as_object_mut()
        .ok_or("claims fixture must be an object")?;
    asserted_object.insert(
        "email".to_owned(),
        serde_json::json!("forged@example.invalid"),
    );
    asserted_object.insert(
        "groups".to_owned(),
        serde_json::json!(["agents.apelogic.ai/canonical-user:forged"]),
    );
    asserted_object.insert("audience".to_owned(), serde_json::json!("forged-api"));
    asserted_object.insert("identity_contract".to_owned(), serde_json::json!("forged"));
    let output = service
        .exchange(&signed_github_assertion(&asserted, &encoding)?)
        .await?;
    assert_eq!(metrics.duration_snapshot().1, 1);

    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_issuer(&["https://identity.example.invalid"]);
    validation.set_audience(&["steward-task-api"]);
    let decoded = decode::<serde_json::Value>(&output, &output_key, &validation)?.claims;
    assert_eq!(decoded["sub"], "github-actions:actor:12345");
    assert_eq!(decoded["aud"], serde_json::json!(["steward-task-api"]));
    assert_eq!(decoded["identity_contract"], SOURCE_AUTH_IDENTITY_CONTRACT);
    assert_eq!(decoded["actor_login"], ACTOR);
    assert!(decoded.get("github_actor").is_none());
    assert_eq!(
        decoded["exp"].as_u64().ok_or("v3 exp must be an integer")?
            - decoded["iat"].as_u64().ok_or("v3 iat must be an integer")?,
        120
    );
    assert_ne!(decoded["jti"], claims().jti);
    assert!(decoded.get("email").is_none());
    assert!(decoded.get("email_verified").is_none());
    assert!(decoded.get("groups").is_none());
    assert_eq!(
        decoded["source_provenance"]["repository"]["id"],
        "1320906141"
    );
    assert_eq!(
        decoded["source_provenance"]["repository"]["ownerId"],
        "227278099"
    );
    assert_eq!(decoded["source_provenance"]["actor"], ACTOR);

    let mut normalized = decoded;
    normalized["exp"] = serde_json::json!(1_735_689_720_u64);
    normalized["iat"] = serde_json::json!(1_735_689_600_u64);
    normalized["nbf"] = serde_json::json!(1_735_689_595_u64);
    normalized["jti"] = serde_json::json!("fixture-output-jti");
    let fixture: serde_json::Value =
        serde_json::from_slice(&fs::read("docs/steward-task-v3.example.json")?)?;
    assert_eq!(normalized, fixture);
    Ok(())
}

#[tokio::test]
async fn source_auth_policy_emits_only_a_complete_v2_compatibility_identity()
-> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let (encoding, decoding) = rsa_key()?;
    let verifier =
        GitHubVerifier::with_test_key(AUDIENCE.to_owned(), "github-test-key".to_owned(), decoding)
            .await?;
    let keyring = keyring()?;
    let jwks: JwkSet = serde_json::from_value(serde_json::to_value(keyring.jwks())?)?;
    let output_key = DecodingKey::from_jwk(&jwks.keys[0])?;
    let mut compatibility_policy = source_auth_policy();
    compatibility_policy.acting_group_prefix = Some("agents.apelogic.ai/acting-user:".to_owned());
    compatibility_policy.allowed_email_domains = Some(vec!["example.invalid".to_owned()]);
    compatibility_policy.actors = policy().actors;
    compatibility_policy.validate()?;
    let service = ExchangeService {
        verifier,
        policy: Arc::new(compatibility_policy),
        ledger: Arc::new(TestReplayLedger::default()),
        keys: Arc::new(keyring),
        issuer: "https://identity.example.invalid".to_owned(),
        output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: Arc::new(Metrics::default()),
    };
    let output = service
        .exchange(&signed_github_assertion(&claims(), &encoding)?)
        .await?;
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_issuer(&["https://identity.example.invalid"]);
    validation.set_audience(&["steward-task-api"]);
    let decoded = decode::<serde_json::Value>(&output, &output_key, &validation)?.claims;

    assert_eq!(decoded["identity_contract"], SOURCE_AUTH_IDENTITY_CONTRACT);
    assert_eq!(decoded["actor_login"], ACTOR);
    assert_eq!(decoded["email"], "engineer@example.invalid");
    assert_eq!(decoded["email_verified"], true);
    assert_eq!(
        decoded["groups"],
        serde_json::json!([
            "agents.apelogic.ai/acting-user:engineer@example.invalid",
            "agents.apelogic.ai/canonical-user:usr_0123456789abcdef0123456789abcdef",
            "agents.apelogic.ai/service-principal:steward-run"
        ])
    );
    assert!(decoded.get("canonical_user_id").is_none());
    Ok(())
}

#[tokio::test]
async fn test_ledger_rejects_replay() {
    let ledger = TestReplayLedger::default();
    let expiry = Utc::now().timestamp() + 60;
    assert_eq!(ledger.use_once("jti", expiry).await, Ok(()));
    assert_eq!(
        ledger.use_once("jti", expiry).await,
        Err(ReplayError::Replayed)
    );
}

#[test]
fn workload_policy_is_exact_and_default_deny() -> Result<(), Box<dyn std::error::Error>> {
    let policy = workload_policy();
    policy.validate()?;
    let identity = policy.authorize(WORKLOAD_USERNAME)?;
    assert_eq!(identity.subject, WORKLOAD_SUBJECT);
    assert_eq!(identity.roles, vec!["openshell-admin", "openshell-user"]);
    assert_eq!(
        policy.authorize("system:serviceaccount:steward:other"),
        Err(WorkloadPolicyError::Unauthorized)
    );

    let mut wildcard = workload_policy();
    wildcard.identities[0].username = "system:serviceaccount:steward:*".to_owned();
    assert!(wildcard.validate().is_err());
    let mut duplicate = workload_policy();
    duplicate.identities.push(duplicate.identities[0].clone());
    assert!(duplicate.validate().is_err());
    let mut mismatched_subject = workload_policy();
    mismatched_subject.identities[0].subject = "kubernetes:serviceaccount:other:caller".to_owned();
    assert!(mismatched_subject.validate().is_err());
    let mut duplicate_role = workload_policy();
    duplicate_role.identities[0].roles = vec!["openshell-admin".to_owned(); 2];
    assert!(duplicate_role.validate().is_err());
    for invalid_task in [
        WorkloadTaskBinding {
            service: "foreign service".to_owned(),
            owner_canonical_user_id: "usr_0123456789abcdef0123456789abcdef".to_owned(),
            owner_email: "owner@example.invalid".to_owned(),
        },
        WorkloadTaskBinding {
            service: "automation-worker".to_owned(),
            owner_canonical_user_id: "not-a-canonical-user".to_owned(),
            owner_email: "owner@example.invalid".to_owned(),
        },
        WorkloadTaskBinding {
            service: "automation-worker".to_owned(),
            owner_canonical_user_id: "usr_0123456789abcdef0123456789abcdef".to_owned(),
            owner_email: "OWNER@example.invalid".to_owned(),
        },
    ] {
        let mut invalid = workload_policy();
        invalid.identities[0].task = Some(invalid_task);
        assert!(invalid.validate().is_err());
    }
    Ok(())
}

#[test]
fn workload_rsa_keyring_requires_rsa_3072_and_publishes_overlap()
-> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    assert!(rsa_keyring_with_bits(2048).is_err());
    let keyring = rsa_keyring_with_bits(3072)?;
    let jwks: JwkSet = serde_json::from_value(serde_json::to_value(keyring.jwks())?)?;
    assert_eq!(jwks.keys.len(), 2);
    assert!(
        jwks.keys.iter().all(|key| {
            key.common.key_algorithm == Some(jsonwebtoken::jwk::KeyAlgorithm::RS256)
        })
    );
    let now = Utc::now();
    let expiring = rsa_keyring_near_expiry(now, Duration::from_secs(15 * 60))?;
    assert_eq!(expiring.current_key_seconds_until_expiry(now), 10 * 60);
    assert!(!expiring.is_ready_at(now));
    assert!(
        expiring
            .sign_at(&serde_json::json!({"sub": "test"}), now)
            .is_ok()
    );
    assert!(
        expiring
            .sign_at(
                &serde_json::json!({"sub": "test"}),
                now + ChronoDuration::minutes(10),
            )
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn workload_key_expiry_fails_both_readiness_surfaces_and_has_a_gauge()
-> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let (_, decoding) = rsa_key()?;
    let github_service = ExchangeService {
        verifier: GitHubVerifier::with_test_key(
            AUDIENCE.to_owned(),
            "github-test-key".to_owned(),
            decoding,
        )
        .await?,
        policy: Arc::new(policy()),
        ledger: Arc::new(TestReplayLedger::default()),
        keys: Arc::new(keyring()?),
        issuer: "https://identity.example.invalid".to_owned(),
        output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: Arc::new(Metrics::default()),
    };
    let now = Utc::now();
    let workload_service = WorkloadExchangeService {
        reviewer: MockReviewer {
            outcome: MockReview::Accept(WORKLOAD_USERNAME.to_owned()),
        },
        policy: Arc::new(workload_policy()),
        keys: Arc::new(rsa_keyring_near_expiry(now, Duration::from_secs(15 * 60))?),
        task_keys: Arc::new(keyring()?),
        ledger: Arc::new(TestReplayLedger::default()),
        issuer: "https://identity.example.invalid".to_owned(),
        input_audience: WORKLOAD_INPUT_AUDIENCE.to_owned(),
        output_audience: WORKLOAD_OUTPUT_AUDIENCE.to_owned(),
        task_output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: Arc::new(WorkloadMetrics::default()),
    };
    let (public_application, workload_application) =
        separated_routers_with_workload(github_service, workload_service);
    for application in [public_application.clone(), workload_application] {
        let readiness = application
            .oneshot(Request::get("/readyz").body(Body::empty())?)
            .await?;
        assert_eq!(readiness.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
    let metrics = public_application
        .oneshot(Request::get("/metrics").body(Body::empty())?)
        .await?;
    let body = String::from_utf8(metrics.into_body().collect().await?.to_bytes().to_vec())?;
    let seconds = body
        .lines()
        .find_map(|line| {
            line.strip_prefix("github_oidc_exchange_workload_signing_key_seconds_until_expiry ")
        })
        .ok_or("missing workload key-expiry gauge")?
        .parse::<u64>()?;
    assert!((1..=600).contains(&seconds));
    Ok(())
}

#[tokio::test]
async fn workload_exchange_emits_only_server_selected_rs256_profile()
-> Result<(), Box<dyn std::error::Error>> {
    let keys = Arc::new(rsa_keyring_with_bits(3072)?);
    let jwks: JwkSet = serde_json::from_value(serde_json::to_value(keys.jwks())?)?;
    let output_key = DecodingKey::from_jwk(&jwks.keys[0])?;
    let metrics = Arc::new(WorkloadMetrics::default());
    let service = WorkloadExchangeService {
        reviewer: MockReviewer {
            outcome: MockReview::Accept(WORKLOAD_USERNAME.to_owned()),
        },
        policy: Arc::new(workload_policy()),
        keys,
        task_keys: Arc::new(keyring()?),
        ledger: Arc::new(TestReplayLedger::default()),
        issuer: "https://identity.example.invalid".to_owned(),
        input_audience: WORKLOAD_INPUT_AUDIENCE.to_owned(),
        output_audience: WORKLOAD_OUTPUT_AUDIENCE.to_owned(),
        task_output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: metrics.clone(),
    };
    let output = service.exchange("reviewed-non-jwt-source-token").await?;
    assert_eq!(jsonwebtoken::decode_header(&output)?.alg, Algorithm::RS256);
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&["https://identity.example.invalid"]);
    validation.set_audience(&[WORKLOAD_OUTPUT_AUDIENCE]);
    let claims = decode::<serde_json::Value>(&output, &output_key, &validation)?.claims;
    assert_eq!(claims["sub"], WORKLOAD_SUBJECT);
    assert_eq!(claims["aud"], serde_json::json!([WORKLOAD_OUTPUT_AUDIENCE]));
    assert_eq!(
        claims["roles"],
        serde_json::json!(["openshell-admin", "openshell-user"])
    );
    assert_eq!(claims["identity_contract"], WORKLOAD_IDENTITY_CONTRACT);
    assert!(claims.get("email").is_none());
    assert!(claims.get("email_verified").is_none());
    assert!(claims.get("groups").is_none());
    assert_eq!(metrics.issued.load(Ordering::Relaxed), 1);
    Ok(())
}

#[tokio::test]
async fn workload_task_exchange_matches_steward_pure_service_reader_contract()
-> Result<(), Box<dyn std::error::Error>> {
    let task_keys = Arc::new(keyring()?);
    let jwks: JwkSet = serde_json::from_value(serde_json::to_value(task_keys.jwks())?)?;
    let service = WorkloadExchangeService {
        reviewer: MockReviewer {
            outcome: MockReview::Accept(WORKLOAD_USERNAME.to_owned()),
        },
        policy: Arc::new(task_workload_policy()),
        keys: Arc::new(rsa_keyring_with_bits(3072)?),
        task_keys,
        ledger: Arc::new(TestReplayLedger::default()),
        issuer: "https://identity.example.invalid".to_owned(),
        input_audience: WORKLOAD_INPUT_AUDIENCE.to_owned(),
        output_audience: WORKLOAD_OUTPUT_AUDIENCE.to_owned(),
        task_output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: Arc::new(WorkloadMetrics::default()),
    };

    let source = projected_source_token(
        Some("projected-source-token-jti"),
        get_current_timestamp() as i64 + 600,
    )?;
    let output = service.exchange(&source).await?;
    let header = jsonwebtoken::decode_header(&output)?;
    assert_eq!(header.alg, Algorithm::ES256);
    assert_eq!(header.kid.as_deref(), Some("current"));
    let output_key = DecodingKey::from_jwk(
        jwks.keys
            .iter()
            .find(|key| key.common.key_id.as_deref() == header.kid.as_deref())
            .ok_or("missing selected ES256 task key")?,
    )?;
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_issuer(&["https://identity.example.invalid"]);
    validation.set_audience(&["steward-task-api"]);
    let claims = decode::<serde_json::Value>(&output, &output_key, &validation)?.claims;

    // Reader contract copied from Steward crates/steward-apiserver/src/tasks.rs. This prevents
    // Identity from issuing a syntactically valid token that Steward rejects or maps as a person.
    assert_eq!(claims["iss"], "https://identity.example.invalid");
    assert_eq!(claims["aud"], serde_json::json!(["steward-task-api"]));
    assert_eq!(claims["identity_contract"], IDENTITY_CONTRACT);
    assert_eq!(claims["email"], "owner@example.invalid");
    assert_eq!(claims["email_verified"], true);
    assert_eq!(
        claims["groups"],
        serde_json::json!([
            "agents.apelogic.ai/service-principal:automation-worker",
            "agents.apelogic.ai/canonical-user:usr_0123456789abcdef0123456789abcdef",
            "agents.apelogic.ai/task-owner:owner@example.invalid"
        ])
    );
    let issued_at = claims["iat"].as_u64().ok_or("missing task token iat")?;
    assert!(get_current_timestamp() <= issued_at.saturating_add(300));
    assert!(claims.get("source_provenance").is_none());
    assert!(claims.get("actor_login").is_none());
    assert!(
        claims["groups"]
            .as_array()
            .ok_or("task groups must be an array")?
            .iter()
            .all(|group| !group.as_str().unwrap_or_default().contains("/acting-user:"))
    );

    assert_eq!(
        service.exchange(&source).await,
        Err(WorkloadExchangeError::Unauthorized),
        "the authenticated projected-token jti must be single-use"
    );
    Ok(())
}

#[tokio::test]
async fn workload_task_exchange_refuses_unbound_wrong_audience_and_expired_sources()
-> Result<(), Box<dyn std::error::Error>> {
    let keys = Arc::new(rsa_keyring_with_bits(3072)?);
    let task_keys = Arc::new(keyring()?);
    let policy = Arc::new(task_workload_policy());
    let now = get_current_timestamp() as i64;
    let valid_source = projected_source_token(Some("valid-source-jti"), now + 600)?;
    let expired_source = projected_source_token(Some("expired-source-jti"), now - 1)?;
    for (reviewer, input_audience, assertion) in [
        (
            MockReviewer {
                outcome: MockReview::Accept("system:serviceaccount:example:unbound".to_owned()),
            },
            WORKLOAD_INPUT_AUDIENCE,
            valid_source.clone(),
        ),
        (
            MockReviewer {
                outcome: MockReview::Accept(WORKLOAD_USERNAME.to_owned()),
            },
            "wrong-workload-audience",
            valid_source.clone(),
        ),
        (
            MockReviewer {
                outcome: MockReview::Accept(WORKLOAD_USERNAME.to_owned()),
            },
            WORKLOAD_INPUT_AUDIENCE,
            expired_source,
        ),
    ] {
        let service = WorkloadExchangeService {
            reviewer,
            policy: policy.clone(),
            keys: keys.clone(),
            task_keys: task_keys.clone(),
            ledger: Arc::new(TestReplayLedger::default()),
            issuer: "https://identity.example.invalid".to_owned(),
            input_audience: input_audience.to_owned(),
            output_audience: WORKLOAD_OUTPUT_AUDIENCE.to_owned(),
            task_output_audience: "steward-task-api".to_owned(),
            token_ttl: Duration::from_secs(120),
            metrics: Arc::new(WorkloadMetrics::default()),
        };
        assert_eq!(
            service.exchange(&assertion).await,
            Err(WorkloadExchangeError::Unauthorized)
        );
    }
    let unavailable = WorkloadExchangeService {
        reviewer: MockReviewer {
            outcome: MockReview::Accept(WORKLOAD_USERNAME.to_owned()),
        },
        policy: policy.clone(),
        keys: keys.clone(),
        task_keys: task_keys.clone(),
        ledger: Arc::new(UnavailableReplayLedger),
        issuer: "https://identity.example.invalid".to_owned(),
        input_audience: WORKLOAD_INPUT_AUDIENCE.to_owned(),
        output_audience: WORKLOAD_OUTPUT_AUDIENCE.to_owned(),
        task_output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: Arc::new(WorkloadMetrics::default()),
    };
    assert_eq!(
        unavailable.exchange(&valid_source).await,
        Err(WorkloadExchangeError::Unavailable),
        "task exchange must fail closed when replay state is unavailable"
    );

    let foreign_username = "system:serviceaccount:example:foreign";
    let mut foreign_policy = task_workload_policy();
    foreign_policy.identities.push(WorkloadIdentity {
        username: foreign_username.to_owned(),
        subject: "kubernetes:serviceaccount:example:foreign".to_owned(),
        roles: vec!["openshell-user".to_owned()],
        task: Some(WorkloadTaskBinding {
            service: "foreign-service".to_owned(),
            owner_canonical_user_id: "usr_abcdef0123456789abcdef0123456789".to_owned(),
            owner_email: "foreign-owner@example.invalid".to_owned(),
        }),
    });
    foreign_policy.validate()?;
    let service = WorkloadExchangeService {
        reviewer: MockReviewer {
            outcome: MockReview::Accept(foreign_username.to_owned()),
        },
        policy: Arc::new(foreign_policy),
        keys,
        task_keys: task_keys.clone(),
        ledger: Arc::new(TestReplayLedger::default()),
        issuer: "https://identity.example.invalid".to_owned(),
        input_audience: WORKLOAD_INPUT_AUDIENCE.to_owned(),
        output_audience: WORKLOAD_OUTPUT_AUDIENCE.to_owned(),
        task_output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: Arc::new(WorkloadMetrics::default()),
    };
    let output = service.exchange(&valid_source).await?;
    let header = jsonwebtoken::decode_header(&output)?;
    let jwks: JwkSet = serde_json::from_value(serde_json::to_value(task_keys.jwks())?)?;
    let output_key = DecodingKey::from_jwk(
        jwks.keys
            .iter()
            .find(|key| key.common.key_id.as_deref() == header.kid.as_deref())
            .ok_or("missing selected ES256 task key")?,
    )?;
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_audience(&["steward-task-api"]);
    let claims = decode::<serde_json::Value>(&output, &output_key, &validation)?.claims;
    let groups = claims["groups"]
        .as_array()
        .ok_or("task groups must be an array")?;
    assert!(
        groups
            .iter()
            .any(|group| { group == "agents.apelogic.ai/service-principal:foreign-service" })
    );
    assert!(
        groups
            .iter()
            .all(|group| { group != "agents.apelogic.ai/service-principal:automation-worker" }),
        "a service account bound to another service must not receive target-service authority"
    );
    Ok(())
}

#[tokio::test]
async fn task_source_claims_do_not_change_the_non_task_workload_contract()
-> Result<(), Box<dyn std::error::Error>> {
    let source_without_jti = projected_source_token(None, get_current_timestamp() as i64 + 600)?;
    let keys = Arc::new(rsa_keyring_with_bits(3072)?);
    let task_keys = Arc::new(keyring()?);
    let service = WorkloadExchangeService {
        reviewer: MockReviewer {
            outcome: MockReview::Accept(WORKLOAD_USERNAME.to_owned()),
        },
        policy: Arc::new(workload_policy()),
        keys: keys.clone(),
        task_keys: task_keys.clone(),
        ledger: Arc::new(TestReplayLedger::default()),
        issuer: "https://identity.example.invalid".to_owned(),
        input_audience: WORKLOAD_INPUT_AUDIENCE.to_owned(),
        output_audience: WORKLOAD_OUTPUT_AUDIENCE.to_owned(),
        task_output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: Arc::new(WorkloadMetrics::default()),
    };
    let output = service.exchange(&source_without_jti).await?;
    assert_eq!(jsonwebtoken::decode_header(&output)?.alg, Algorithm::RS256);

    let task_service = WorkloadExchangeService {
        reviewer: MockReviewer {
            outcome: MockReview::Accept(WORKLOAD_USERNAME.to_owned()),
        },
        policy: Arc::new(task_workload_policy()),
        keys,
        task_keys,
        ledger: Arc::new(TestReplayLedger::default()),
        issuer: "https://identity.example.invalid".to_owned(),
        input_audience: WORKLOAD_INPUT_AUDIENCE.to_owned(),
        output_audience: WORKLOAD_OUTPUT_AUDIENCE.to_owned(),
        task_output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: Arc::new(WorkloadMetrics::default()),
    };
    assert_eq!(
        task_service.exchange(&source_without_jti).await,
        Err(WorkloadExchangeError::Unauthorized)
    );
    Ok(())
}

#[tokio::test]
async fn workload_exchange_separates_denial_from_token_review_outage()
-> Result<(), Box<dyn std::error::Error>> {
    let keys = Arc::new(rsa_keyring_with_bits(3072)?);
    for (outcome, expected) in [
        (MockReview::Invalid, WorkloadExchangeError::Unauthorized),
        (MockReview::Unavailable, WorkloadExchangeError::Unavailable),
        (
            MockReview::Accept("system:serviceaccount:steward:unmapped".to_owned()),
            WorkloadExchangeError::Unauthorized,
        ),
    ] {
        let service = WorkloadExchangeService {
            reviewer: MockReviewer { outcome },
            policy: Arc::new(workload_policy()),
            keys: keys.clone(),
            task_keys: Arc::new(keyring()?),
            ledger: Arc::new(TestReplayLedger::default()),
            issuer: "https://identity.example.invalid".to_owned(),
            input_audience: WORKLOAD_INPUT_AUDIENCE.to_owned(),
            output_audience: WORKLOAD_OUTPUT_AUDIENCE.to_owned(),
            task_output_audience: "steward-task-api".to_owned(),
            token_ttl: Duration::from_secs(120),
            metrics: Arc::new(WorkloadMetrics::default()),
        };
        assert_eq!(
            service.exchange("projected-source-token").await,
            Err(expected)
        );
    }
    Ok(())
}

#[tokio::test]
async fn workload_http_contract_is_empty_body_only_and_preserves_github_es256()
-> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let (github_encoding, github_decoding) = rsa_key()?;
    let verifier = GitHubVerifier::with_test_key(
        AUDIENCE.to_owned(),
        "github-test-key".to_owned(),
        github_decoding,
    )
    .await?;
    let github_service = ExchangeService {
        verifier,
        policy: Arc::new(policy()),
        ledger: Arc::new(TestReplayLedger::default()),
        keys: Arc::new(keyring()?),
        issuer: "https://identity.example.invalid".to_owned(),
        output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: Arc::new(Metrics::default()),
    };
    let workload_service = WorkloadExchangeService {
        reviewer: MockReviewer {
            outcome: MockReview::Accept(WORKLOAD_USERNAME.to_owned()),
        },
        policy: Arc::new(workload_policy()),
        keys: Arc::new(rsa_keyring_with_bits(3072)?),
        task_keys: Arc::new(keyring()?),
        ledger: Arc::new(TestReplayLedger::default()),
        issuer: "https://identity.example.invalid".to_owned(),
        input_audience: WORKLOAD_INPUT_AUDIENCE.to_owned(),
        output_audience: WORKLOAD_OUTPUT_AUDIENCE.to_owned(),
        task_output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: Arc::new(WorkloadMetrics::default()),
    };
    let (public_application, workload_application) =
        separated_routers_with_workload(github_service, workload_service);

    let discovery = public_application
        .clone()
        .oneshot(Request::get("/.well-known/openid-configuration").body(Body::empty())?)
        .await?;
    assert_eq!(discovery.status(), StatusCode::OK);
    let discovery_body = discovery.into_body().collect().await?.to_bytes();
    assert!(discovery_body.len() <= 4_096);
    let discovery: serde_json::Value = serde_json::from_slice(&discovery_body)?;
    assert_eq!(discovery["issuer"], "https://identity.example.invalid");
    assert_eq!(
        discovery["jwks_uri"],
        "https://identity.example.invalid/jwks.json"
    );
    assert_eq!(
        discovery["token_endpoint"],
        "https://identity.example.invalid/v1/exchange"
    );
    assert_eq!(
        discovery["id_token_signing_alg_values_supported"],
        serde_json::json!(["ES256", "RS256"])
    );
    assert_eq!(
        discovery["github_oidc_exchange_endpoint"],
        "https://identity.example.invalid/v1/exchange"
    );
    assert_eq!(discovery["github_oidc_audience"], AUDIENCE);
    assert_eq!(
        discovery["identity_contracts_supported"],
        serde_json::json!([IDENTITY_CONTRACT, SOURCE_AUTH_IDENTITY_CONTRACT])
    );
    assert_eq!(
        discovery["policy_versions_supported"],
        serde_json::json!([POLICY_VERSION, SOURCE_AUTH_POLICY_VERSION])
    );
    assert!(discovery.get("actors").is_none());
    assert!(discovery.get("repositories").is_none());
    assert!(discovery.get("signing_keys").is_none());

    let public_workload_route = public_application
        .clone()
        .oneshot(
            Request::post("/v1/workload/exchange")
                .header(header::AUTHORIZATION, "Bearer projected-source-token")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(public_workload_route.status(), StatusCode::NOT_FOUND);

    let public_oidc_route = public_application
        .clone()
        .oneshot(Request::post("/v1/oidc/exchange").body(Body::empty())?)
        .await?;
    assert_eq!(
        public_oidc_route.status(),
        StatusCode::NOT_FOUND,
        "generic OIDC remains opt-in and does not change the existing public router"
    );

    let internal_discovery_route = workload_application
        .clone()
        .oneshot(Request::get("/.well-known/openid-configuration").body(Body::empty())?)
        .await?;
    assert_eq!(internal_discovery_route.status(), StatusCode::NOT_FOUND);

    let internal_rfc8414_route = workload_application
        .clone()
        .oneshot(Request::get("/.well-known/oauth-authorization-server").body(Body::empty())?)
        .await?;
    assert_eq!(internal_rfc8414_route.status(), StatusCode::NOT_FOUND);

    let internal_oidc_route = workload_application
        .clone()
        .oneshot(Request::post("/v1/oidc/exchange").body(Body::empty())?)
        .await?;
    assert_eq!(
        internal_oidc_route.status(),
        StatusCode::NOT_FOUND,
        "the generic OIDC route is never added to the internal workload router"
    );

    let rejected_body = workload_application
        .clone()
        .oneshot(
            Request::post("/v1/workload/exchange")
                .header(header::AUTHORIZATION, "Bearer projected-source-token")
                .body(Body::from(r#"{"roles":["attacker"]}"#))?,
        )
        .await?;
    assert_eq!(rejected_body.status(), StatusCode::BAD_REQUEST);

    let missing_bearer = workload_application
        .clone()
        .oneshot(Request::post("/v1/workload/exchange").body(Body::empty())?)
        .await?;
    assert_eq!(missing_bearer.status(), StatusCode::UNAUTHORIZED);

    let workload_response = workload_application
        .clone()
        .oneshot(
            Request::post("/v1/workload/exchange")
                .header(header::AUTHORIZATION, "Bearer projected-source-token")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(workload_response.status(), StatusCode::OK);
    assert_eq!(
        workload_response.headers().get(header::CACHE_CONTROL),
        Some(&header::HeaderValue::from_static("no-store"))
    );
    let workload_response: serde_json::Value =
        serde_json::from_slice(&workload_response.into_body().collect().await?.to_bytes())?;
    assert_eq!(workload_response["token_type"], "Bearer");
    assert_eq!(workload_response["expires_in"], 120);
    assert_eq!(
        jsonwebtoken::decode_header(
            workload_response["access_token"]
                .as_str()
                .ok_or("missing workload access token")?
        )?
        .alg,
        Algorithm::RS256
    );

    let github_assertion = signed_github_assertion(&claims(), &github_encoding)?;
    let github_response = public_application
        .oneshot(
            Request::post("/v1/exchange")
                .header(header::AUTHORIZATION, format!("Bearer {github_assertion}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(github_response.status(), StatusCode::OK);
    let github_response: serde_json::Value =
        serde_json::from_slice(&github_response.into_body().collect().await?.to_bytes())?;
    assert_eq!(
        jsonwebtoken::decode_header(
            github_response["access_token"]
                .as_str()
                .ok_or("missing GitHub access token")?
        )?
        .alg,
        Algorithm::ES256
    );
    Ok(())
}

#[tokio::test]
async fn steward_run_rfc8414_request_receives_the_existing_discovery_contract()
-> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let (_, decoding) = rsa_key()?;
    let application = github_oidc_exchange::http::router(ExchangeService {
        verifier: GitHubVerifier::with_test_key(
            AUDIENCE.to_owned(),
            "github-test-key".to_owned(),
            decoding,
        )
        .await?,
        policy: Arc::new(source_auth_policy()),
        ledger: Arc::new(TestReplayLedger::default()),
        keys: Arc::new(keyring()?),
        issuer: "https://identity.example.invalid".to_owned(),
        output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: Arc::new(Metrics::default()),
    });
    let fixture: HttpRequestFixture = serde_json::from_slice(&fs::read(
        "tests/fixtures/steward-run-authorization-server-request.json",
    )?)?;
    assert_eq!(fixture.redirect, "manual");
    assert_eq!(
        fixture.headers.get("accept").map(String::as_str),
        Some("application/json")
    );
    let request_url = reqwest::Url::parse(&fixture.url)?;
    assert_eq!(
        request_url.origin().ascii_serialization(),
        "https://identity.example.invalid"
    );
    assert!(request_url.query().is_none());
    let method = fixture.method.parse::<axum::http::Method>()?;
    let accept = fixture
        .headers
        .get("accept")
        .ok_or("steward-run request fixture must include accept")?;
    let request = Request::builder()
        .method(method)
        .uri(request_url.path())
        .header(header::ACCEPT, accept);
    let rfc8414_response = application
        .clone()
        .oneshot(request.body(Body::empty())?)
        .await?;
    assert_eq!(rfc8414_response.status(), StatusCode::OK);
    assert_eq!(
        rfc8414_response.headers().get(header::CONTENT_TYPE),
        Some(&header::HeaderValue::from_static("application/json"))
    );
    let rfc8414_body = rfc8414_response.into_body().collect().await?.to_bytes();
    assert!(rfc8414_body.len() <= 4_096);
    let rfc8414_metadata: serde_json::Value = serde_json::from_slice(&rfc8414_body)?;

    let openid_response = application
        .oneshot(Request::get("/.well-known/openid-configuration").body(Body::empty())?)
        .await?;
    assert_eq!(openid_response.status(), StatusCode::OK);
    let openid_metadata: serde_json::Value =
        serde_json::from_slice(&openid_response.into_body().collect().await?.to_bytes())?;
    assert_eq!(rfc8414_metadata, openid_metadata);
    assert_eq!(
        rfc8414_metadata["issuer"],
        "https://identity.example.invalid"
    );
    assert_eq!(
        rfc8414_metadata["token_endpoint"],
        "https://identity.example.invalid/v1/exchange"
    );
    assert_eq!(rfc8414_metadata["github_oidc_audience"], AUDIENCE);
    assert_eq!(
        rfc8414_metadata["identity_contracts_supported"],
        serde_json::json!([IDENTITY_CONTRACT, SOURCE_AUTH_IDENTITY_CONTRACT])
    );
    assert_eq!(
        rfc8414_metadata["policy_versions_supported"],
        serde_json::json!([POLICY_VERSION, SOURCE_AUTH_POLICY_VERSION])
    );
    Ok(())
}

#[tokio::test]
async fn discovery_remains_bounded_at_the_maximum_configured_input_audience()
-> Result<(), Box<dyn std::error::Error>> {
    install_test_crypto_provider()?;
    let (_, decoding) = rsa_key()?;
    let maximum_audience = "a".repeat(255);
    let verifier = GitHubVerifier::with_test_key(
        maximum_audience.clone(),
        "github-test-key".to_owned(),
        decoding,
    )
    .await?;
    let application = github_oidc_exchange::http::router(ExchangeService {
        verifier,
        policy: Arc::new(source_auth_policy()),
        ledger: Arc::new(TestReplayLedger::default()),
        keys: Arc::new(keyring()?),
        issuer: "https://identity.example.invalid".to_owned(),
        output_audience: "steward-task-api".to_owned(),
        token_ttl: Duration::from_secs(120),
        metrics: Arc::new(Metrics::default()),
    });
    let response = application
        .oneshot(Request::get("/.well-known/openid-configuration").body(Body::empty())?)
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await?.to_bytes();
    assert!(body.len() <= 4_096);
    let discovery: serde_json::Value = serde_json::from_slice(&body)?;
    assert_eq!(discovery["github_oidc_audience"], maximum_audience);
    Ok(())
}
