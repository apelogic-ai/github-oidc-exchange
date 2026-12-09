use std::{
    collections::{HashMap, HashSet},
    fs::File,
    path::Path,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    IDENTITY_CONTRACT, POLICY_VERSION, SOURCE_AUTH_IDENTITY_CONTRACT, SOURCE_AUTH_POLICY_VERSION,
    github::{github_repository, github_slug},
};

const SERVICE_PREFIX: &str = "agents.apelogic.ai/service-principal:";
const ACTING_PREFIX: &str = "agents.apelogic.ai/acting-user:";
const CANONICAL_USER_PREFIX: &str = "agents.apelogic.ai/canonical-user:";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: String,
    pub service_group: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acting_group_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_email_domains: Option<Vec<String>>,
    pub repositories: Vec<RepositoryPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actors: Option<HashMap<String, Actor>>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryPolicy {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub repository_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subjects: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_workflow_refs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_workflow_shas: Option<Vec<String>>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Actor {
    pub email: String,
    pub canonical_user_id: String,
    pub verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub actor_id: String,
    pub actor_login: Option<String>,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub subject: String,
    pub groups: Option<Vec<String>>,
    pub identity_contract: &'static str,
    pub repository: String,
    pub workflow_ref: String,
    pub job_workflow_ref: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("policy file is invalid: {0}")]
    Invalid(String),
    #[error("identity is not authorized")]
    Unauthorized,
}

impl Policy {
    pub fn load(path: &Path) -> Result<Self, PolicyError> {
        let file = File::open(path).map_err(|error| PolicyError::Invalid(error.to_string()))?;
        let value: serde_json::Value = serde_json::from_reader(file)
            .map_err(|error| PolicyError::Invalid(error.to_string()))?;
        let version = value.get("version").and_then(serde_json::Value::as_str);
        if !matches!(version, Some(POLICY_VERSION | SOURCE_AUTH_POLICY_VERSION)) {
            return Err(invalid("unsupported policy version"));
        }
        let policy: Self = serde_json::from_value(value)
            .map_err(|error| PolicyError::Invalid(error.to_string()))?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if !matches!(
            self.version.as_str(),
            POLICY_VERSION | SOURCE_AUTH_POLICY_VERSION
        ) {
            return Err(invalid("unsupported policy version"));
        }
        if !self.service_group.starts_with(SERVICE_PREFIX) || self.service_group == SERVICE_PREFIX {
            return Err(invalid(
                "service_group must use the Steward service-principal prefix",
            ));
        }
        if self.repositories.is_empty() {
            return Err(invalid("repositories must be non-empty"));
        }
        if self.version == POLICY_VERSION {
            self.validate_v5()
        } else {
            self.validate_v6()
        }
    }

    pub fn authorize(&self, claims: &crate::github::GitHubClaims) -> Result<Identity, PolicyError> {
        if self.version == POLICY_VERSION {
            self.authorize_v5(claims)
        } else if self.version == SOURCE_AUTH_POLICY_VERSION {
            self.authorize_v6(claims)
        } else {
            Err(PolicyError::Unauthorized)
        }
    }

    pub fn identity_contract(&self) -> &'static str {
        if self.version == SOURCE_AUTH_POLICY_VERSION {
            SOURCE_AUTH_IDENTITY_CONTRACT
        } else {
            IDENTITY_CONTRACT
        }
    }

    fn validate_v5(&self) -> Result<(), PolicyError> {
        let acting_group_prefix = self
            .acting_group_prefix
            .as_deref()
            .ok_or_else(|| invalid("acting_group_prefix is required by policy v5"))?;
        if acting_group_prefix != ACTING_PREFIX {
            return Err(invalid(
                "acting_group_prefix does not match the Steward contract",
            ));
        }
        let allowed_email_domains = self
            .allowed_email_domains
            .as_deref()
            .ok_or_else(|| invalid("allowed_email_domains is required by policy v5"))?;
        validate_domains(allowed_email_domains)?;
        let actors = self
            .actors
            .as_ref()
            .filter(|actors| !actors.is_empty())
            .ok_or_else(|| invalid("actors must be non-empty in policy v5"))?;
        validate_actors(actors, Some(allowed_email_domains), false)?;

        let mut repository_rules = HashSet::new();
        let mut repository_names = HashSet::new();
        let mut owner_names = HashSet::new();
        for repository in &self.repositories {
            let locator = validate_repository_locator(repository, false)?;
            reject_ambiguous_name_locator(&locator, &mut repository_names, &mut owner_names)?;
            if repository.job_workflow_refs.is_some() || repository.job_workflow_shas.is_some() {
                return Err(invalid(
                    "job workflow selectors are supported only by policy v6",
                ));
            }
            let subjects = required_selector("subjects", &repository.subjects)?;
            let events = required_selector("events", &repository.events)?;
            let refs = required_selector("refs", &repository.refs)?;
            if !repository_rules.insert((locator.key(), subjects, events, refs)) {
                return Err(invalid("duplicate repository authorization rule"));
            }
            validate_subjects(subjects)?;
        }
        Ok(())
    }

    fn validate_v6(&self) -> Result<(), PolicyError> {
        if self
            .acting_group_prefix
            .as_deref()
            .is_some_and(|prefix| prefix != ACTING_PREFIX)
        {
            return Err(invalid(
                "acting_group_prefix does not match the Steward contract",
            ));
        }
        if let Some(domains) = self.allowed_email_domains.as_deref() {
            validate_domains(domains)?;
        }
        match (
            self.actors.as_ref(),
            self.allowed_email_domains.as_deref(),
            self.acting_group_prefix.as_deref(),
        ) {
            (None, None, None) => {}
            (Some(actors), Some(domains), Some(ACTING_PREFIX)) => {
                if actors.is_empty() {
                    return Err(invalid("actors must be non-empty when configured"));
                }
                validate_actors(actors, Some(domains), true)?;
            }
            _ => {
                return Err(invalid(
                    "actors, allowed_email_domains, and acting_group_prefix must be configured together",
                ));
            }
        }

        let mut repository_ids = HashSet::new();
        let mut owner_scopes = HashSet::new();
        let mut repository_names = HashSet::new();
        let mut owner_names = HashSet::new();
        for repository in &self.repositories {
            let locator = validate_repository_locator(repository, true)?;
            match &locator {
                RepositoryLocator::Ids {
                    owner_id,
                    repository_id,
                } => {
                    let ambiguous = if *repository_id == "*" {
                        !owner_scopes.insert(*owner_id)
                            || repository_ids
                                .iter()
                                .any(|(configured_owner, _)| *configured_owner == *owner_id)
                    } else {
                        owner_scopes.contains(owner_id)
                            || !repository_ids.insert((*owner_id, *repository_id))
                    };
                    if ambiguous {
                        return Err(invalid("duplicate or ambiguous repository rule"));
                    }
                }
                RepositoryLocator::Repository(_) | RepositoryLocator::Owner(_) => {
                    reject_ambiguous_name_locator(
                        &locator,
                        &mut repository_names,
                        &mut owner_names,
                    )?;
                    required_selector("events", &repository.events)?;
                }
            }
            if let Some(subjects) = repository.subjects.as_deref() {
                require_values("subjects", subjects)?;
                validate_subjects(subjects)?;
            }
            if let Some(events) = repository.events.as_deref() {
                require_values("events", events)?;
            }
            if let Some(refs) = repository.refs.as_deref() {
                require_values("refs", refs)?;
            }
            if let Some(workflow_refs) = repository.job_workflow_refs.as_deref() {
                require_values("job_workflow_refs", workflow_refs)?;
                validate_workflow_refs(workflow_refs)?;
            }
            if let Some(workflow_shas) = repository.job_workflow_shas.as_deref() {
                require_values("job_workflow_shas", workflow_shas)?;
                validate_workflow_shas(workflow_shas)?;
            }
        }
        Ok(())
    }

    fn authorize_v5(&self, claims: &crate::github::GitHubClaims) -> Result<Identity, PolicyError> {
        let actor = self
            .actors
            .as_ref()
            .and_then(|actors| actors.get(&claims.actor_id))
            .filter(|actor| actor.verified)
            .ok_or(PolicyError::Unauthorized)?;
        let mut matching_rules = self.repositories.iter().filter(|repository| {
            repository_matches(repository, claims, false)
                && selector_matches(&repository.subjects, &claims.sub)
                && selector_matches(&repository.events, &claims.event_name)
                && selector_matches(&repository.refs, &claims.git_ref)
        });
        let _repository = matching_rules.next().ok_or(PolicyError::Unauthorized)?;
        if matching_rules.next().is_some() {
            return Err(PolicyError::Unauthorized);
        }
        let mut groups = vec![
            self.service_group.clone(),
            format!(
                "{}{}",
                self.acting_group_prefix
                    .as_deref()
                    .ok_or(PolicyError::Unauthorized)?,
                actor.email
            ),
            format!("{CANONICAL_USER_PREFIX}{}", actor.canonical_user_id),
        ];
        groups.sort();
        Ok(Identity {
            actor_id: claims.actor_id.clone(),
            actor_login: None,
            email: Some(actor.email.clone()),
            email_verified: Some(actor.verified),
            subject: format!("github-actions:actor:{}", claims.actor_id),
            groups: Some(groups),
            identity_contract: IDENTITY_CONTRACT,
            repository: format!("{}/{}", claims.repository_owner_id, claims.repository_id),
            workflow_ref: claims.workflow_ref.clone(),
            job_workflow_ref: claims.job_workflow_ref.clone(),
        })
    }

    fn authorize_v6(&self, claims: &crate::github::GitHubClaims) -> Result<Identity, PolicyError> {
        if !numeric_identifier(&claims.actor_id) {
            return Err(PolicyError::Unauthorized);
        }
        let mut matching_rules = self.repositories.iter().filter(|repository| {
            repository_matches(repository, claims, true)
                && optional_selector_matches(&repository.subjects, &claims.sub)
                && optional_selector_matches(&repository.events, &claims.event_name)
                && optional_selector_matches(&repository.refs, &claims.git_ref)
                && optional_selector_matches(
                    &repository.job_workflow_refs,
                    &claims.job_workflow_ref,
                )
                && optional_selector_matches(
                    &repository.job_workflow_shas,
                    &claims.job_workflow_sha,
                )
        });
        let _repository = matching_rules.next().ok_or(PolicyError::Unauthorized)?;
        if matching_rules.next().is_some() {
            return Err(PolicyError::Unauthorized);
        }

        let actor = match &self.actors {
            Some(actors) => Some(
                actors
                    .get(&claims.actor_id)
                    .filter(|actor| actor.verified)
                    .ok_or(PolicyError::Unauthorized)?,
            ),
            None => None,
        };
        let (email, email_verified, groups) = if let Some(actor) = actor {
            let acting_group_prefix = self
                .acting_group_prefix
                .as_deref()
                .ok_or(PolicyError::Unauthorized)?;
            let mut groups = vec![
                self.service_group.clone(),
                format!("{acting_group_prefix}{}", actor.email),
            ];
            groups.push(format!(
                "{CANONICAL_USER_PREFIX}{}",
                actor.canonical_user_id
            ));
            groups.sort();
            (Some(actor.email.clone()), Some(true), Some(groups))
        } else {
            (None, None, None)
        };
        Ok(Identity {
            actor_id: claims.actor_id.clone(),
            actor_login: Some(claims.actor.clone()),
            email,
            email_verified,
            subject: format!("github-actions:actor:{}", claims.actor_id),
            groups,
            identity_contract: SOURCE_AUTH_IDENTITY_CONTRACT,
            repository: format!("{}/{}", claims.repository_owner_id, claims.repository_id),
            workflow_ref: claims.workflow_ref.clone(),
            job_workflow_ref: claims.job_workflow_ref.clone(),
        })
    }
}

fn required_selector<'a>(
    name: &str,
    selector: &'a Option<Vec<String>>,
) -> Result<&'a Vec<String>, PolicyError> {
    let values = selector
        .as_ref()
        .ok_or_else(|| invalid(&format!("{name} is required by policy v5")))?;
    require_values(name, values)?;
    Ok(values)
}

#[derive(Debug)]
enum RepositoryLocator<'a> {
    Ids {
        owner_id: &'a str,
        repository_id: &'a str,
    },
    Repository(&'a str),
    Owner(&'a str),
}

impl RepositoryLocator<'_> {
    fn key(&self) -> String {
        match self {
            Self::Ids {
                owner_id,
                repository_id,
            } => format!("ids:{owner_id}/{repository_id}"),
            Self::Repository(repository) => {
                format!("repository:{}", repository.to_ascii_lowercase())
            }
            Self::Owner(owner) => format!("owner:{}", owner.to_ascii_lowercase()),
        }
    }
}

fn validate_repository_locator(
    repository: &RepositoryPolicy,
    bounded: bool,
) -> Result<RepositoryLocator<'_>, PolicyError> {
    let has_ids = !repository.owner_id.is_empty() || !repository.repository_id.is_empty();
    let locator_count = usize::from(has_ids)
        + usize::from(repository.repository.is_some())
        + usize::from(repository.owner.is_some());
    if locator_count != 1 {
        return Err(invalid(
            "each repository rule requires exactly one ID, repository name, or owner name locator",
        ));
    }
    if let Some(name) = repository.repository.as_deref() {
        if !github_repository(name) {
            return Err(invalid(
                "repository names must be bounded owner/repository names",
            ));
        }
        return Ok(RepositoryLocator::Repository(name));
    }
    if let Some(owner) = repository.owner.as_deref() {
        if !github_slug(owner) {
            return Err(invalid(
                "repository owner names must be bounded GitHub names",
            ));
        }
        return Ok(RepositoryLocator::Owner(owner));
    }
    let valid_numeric = |value: &str| {
        if bounded {
            numeric_identifier(value)
        } else {
            decimal_identifier(value)
        }
    };
    let repository_valid =
        valid_numeric(&repository.repository_id) || bounded && repository.repository_id == "*";
    if !valid_numeric(&repository.owner_id) || !repository_valid {
        return Err(invalid("repository numeric IDs are required"));
    }
    Ok(RepositoryLocator::Ids {
        owner_id: &repository.owner_id,
        repository_id: &repository.repository_id,
    })
}

fn reject_ambiguous_name_locator(
    locator: &RepositoryLocator<'_>,
    repository_names: &mut HashSet<String>,
    owner_names: &mut HashSet<String>,
) -> Result<(), PolicyError> {
    let ambiguous = match locator {
        RepositoryLocator::Ids { .. } => false,
        RepositoryLocator::Repository(repository) => {
            let canonical = repository.to_ascii_lowercase();
            let owner = canonical
                .split_once('/')
                .map(|(owner, _)| owner)
                .unwrap_or_default();
            owner_names.contains(owner) || !repository_names.insert(canonical)
        }
        RepositoryLocator::Owner(owner) => {
            let canonical = owner.to_ascii_lowercase();
            !owner_names.insert(canonical.clone())
                || repository_names
                    .iter()
                    .any(|repository| repository.starts_with(&format!("{canonical}/")))
        }
    };
    if ambiguous {
        Err(invalid("duplicate or ambiguous repository rule"))
    } else {
        Ok(())
    }
}

fn repository_matches(
    repository: &RepositoryPolicy,
    claims: &crate::github::GitHubClaims,
    allow_id_owner_scope: bool,
) -> bool {
    match validate_repository_locator(repository, allow_id_owner_scope) {
        Ok(RepositoryLocator::Ids {
            owner_id,
            repository_id,
        }) => {
            owner_id == claims.repository_owner_id
                && (repository_id == claims.repository_id
                    || allow_id_owner_scope && repository_id == "*")
        }
        Ok(RepositoryLocator::Repository(name)) => name.eq_ignore_ascii_case(&claims.repository),
        Ok(RepositoryLocator::Owner(owner)) => owner.eq_ignore_ascii_case(&claims.repository_owner),
        Err(_) => false,
    }
}

fn validate_workflow_refs(workflow_refs: &[String]) -> Result<(), PolicyError> {
    if workflow_refs.iter().any(|workflow_ref| {
        workflow_ref.len() > 2_048
            || !workflow_ref.bytes().all(|byte| byte.is_ascii_graphic())
            || !workflow_ref.contains("/.github/workflows/")
            || !workflow_ref.contains('@')
    }) {
        return Err(invalid(
            "job_workflow_refs must contain exact GitHub workflow references",
        ));
    }
    Ok(())
}

fn validate_workflow_shas(workflow_shas: &[String]) -> Result<(), PolicyError> {
    if workflow_shas.iter().any(|sha| {
        sha.len() != 40
            || !sha
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }) {
        return Err(invalid(
            "job_workflow_shas must contain exact lowercase Git SHA-1 values",
        ));
    }
    Ok(())
}

fn validate_domains(domains: &[String]) -> Result<(), PolicyError> {
    require_values("allowed_email_domains", domains)?;
    if domains.iter().any(|domain| {
        domain.starts_with('.')
            || domain.ends_with('.')
            || !domain.contains('.')
            || domain != &domain.to_ascii_lowercase()
    }) {
        return Err(invalid(
            "allowed_email_domains must contain canonical DNS domain names",
        ));
    }
    Ok(())
}

fn validate_subjects(subjects: &[String]) -> Result<(), PolicyError> {
    if subjects.iter().any(|subject| {
        !subject.starts_with("repo:")
            || subject.len() > 2_048
            || !subject.bytes().all(|byte| byte.is_ascii_graphic())
    }) {
        return Err(invalid("subjects must be exact GitHub repo subjects"));
    }
    Ok(())
}

fn validate_actors(
    actors: &HashMap<String, Actor>,
    allowed_email_domains: Option<&[String]>,
    bounded_ids: bool,
) -> Result<(), PolicyError> {
    let mut canonical_user_ids = HashSet::new();
    for (actor_id, actor) in actors {
        let domain_allowed = allowed_email_domains.is_none_or(|domains| {
            domains
                .iter()
                .any(|domain| actor.email.ends_with(&format!("@{domain}")))
        });
        let actor_id_valid = if bounded_ids {
            numeric_identifier(actor_id)
        } else {
            decimal_identifier(actor_id)
        };
        if !actor_id_valid
            || !actor.verified
            || !canonical_email(&actor.email)
            || !canonical_user_id(&actor.canonical_user_id)
            || !domain_allowed
        {
            return Err(invalid(
                "actor mappings require a numeric ID, verified canonical email, and opaque canonical user ID",
            ));
        }
        if !canonical_user_ids.insert(actor.canonical_user_id.as_str()) {
            return Err(invalid(
                "canonical user IDs must be unique across actor mappings",
            ));
        }
    }
    Ok(())
}

fn require_values(name: &str, values: &[String]) -> Result<(), PolicyError> {
    let unique: HashSet<&str> = values.iter().map(String::as_str).collect();
    if values.is_empty()
        || unique.len() != values.len()
        || values.iter().any(|value| value.is_empty())
    {
        return Err(invalid(&format!(
            "{name} must contain unique non-empty values"
        )));
    }
    Ok(())
}

fn selector_matches(selector: &Option<Vec<String>>, wanted: &str) -> bool {
    selector
        .as_ref()
        .is_some_and(|values| values.iter().any(|value| value == wanted))
}

fn optional_selector_matches(selector: &Option<Vec<String>>, wanted: &str) -> bool {
    selector
        .as_ref()
        .is_none_or(|values| values.iter().any(|value| value == wanted))
}

fn numeric_identifier(value: &str) -> bool {
    value.len() <= 20 && decimal_identifier(value) && value != "0" && !value.starts_with('0')
}

fn decimal_identifier(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn canonical_email(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !value.contains(char::is_whitespace)
        && value == value.to_ascii_lowercase()
}

fn canonical_user_id(value: &str) -> bool {
    value.strip_prefix("usr_").is_some_and(|suffix| {
        suffix.len() == 32
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn invalid(message: &str) -> PolicyError {
    PolicyError::Invalid(message.to_owned())
}
