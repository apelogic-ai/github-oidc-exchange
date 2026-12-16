//! Docker Hub refuses hosted runners, so CI pulls Docker Hub images through Google's public mirror: the daemon for
//! the buildx builder image, `docker run` and the Kind node image, and buildkit for Dockerfile base images.
//! References and digests stay as they are.

use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

const CI: &str = include_str!("../.github/workflows/ci.yml");
const MIRROR_STEP: &str = "Pull Docker Hub images through mirror.gcr.io";

/// Each job's name and lines under `jobs:`.
fn jobs(workflow: &str) -> Vec<(String, Vec<String>)> {
    let mut jobs: Vec<(String, Vec<String>)> = Vec::new();
    for line in workflow.lines().skip_while(|line| *line != "jobs:").skip(1) {
        let header = line
            .strip_prefix("  ")
            .filter(|rest| !rest.starts_with(' ') && rest.ends_with(':'));
        match (header, jobs.last_mut()) {
            (Some(name), _) => jobs.push((name.trim_end_matches(':').to_owned(), Vec::new())),
            (None, Some((_, lines))) => lines.push(line.to_owned()),
            (None, None) => {}
        }
    }
    jobs
}

/// The lines of each step in a job.
fn steps(job: &[String]) -> Vec<Vec<String>> {
    let mut steps: Vec<Vec<String>> = Vec::new();
    for line in job {
        if line.starts_with("      - ") {
            steps.push(vec![line.clone()]);
        } else if let Some(step) = steps.last_mut() {
            step.push(line.clone());
        }
    }
    steps
}

fn is_mirror(step: &[String]) -> bool {
    step.first()
        .is_some_and(|line| line.trim() == format!("- name: {MIRROR_STEP}"))
}

fn uses_docker(step: &[String]) -> bool {
    !is_mirror(step)
        && step
            .iter()
            .filter(|line| !line.trim_start().starts_with('#'))
            .any(|line| {
                let line = line.to_lowercase();
                line.contains("docker") || line.contains("kind")
            })
}

fn is_buildx(step: &[String]) -> bool {
    step.iter()
        .any(|line| line.contains("uses: docker/setup-buildx-action@"))
}

fn buildx_uses_mirror(step: &[String]) -> bool {
    let text = step.join("\n");
    text.contains("buildkitd-config-inline: |")
        && text.contains("[registry.\"docker.io\"]")
        && text.contains("mirrors = [\"mirror.gcr.io\"]")
}

fn mirror_missing(workflow: &str) -> Vec<String> {
    jobs(workflow)
        .into_iter()
        .filter_map(|(name, lines)| {
            let steps = steps(&lines);
            let first_docker = steps.iter().position(|step| uses_docker(step))?;
            let mirrored = steps
                .iter()
                .position(|step| is_mirror(step))
                .is_some_and(|mirror| mirror < first_docker)
                && steps
                    .iter()
                    .filter(|step| is_buildx(step))
                    .all(|step| buildx_uses_mirror(step));
            (!mirrored).then_some(name)
        })
        .collect()
}

#[test]
fn every_docker_job_sets_the_mirror_first_and_every_builder_uses_it() {
    let names: Vec<String> = jobs(CI).into_iter().map(|(name, _)| name).collect();
    assert!(names.iter().any(|name| name == "kubernetes-lease-replay"));
    assert!(names.iter().any(|name| name == "arm64-release-image"));
    assert_eq!(mirror_missing(CI), Vec::<String>::new());
}

#[test]
fn a_docker_job_without_the_mirror_first_or_with_an_unmirrored_builder_is_refused() {
    let mirror = format!("      - name: {MIRROR_STEP}\n        run: true\n");
    let buildx = "      - uses: docker/setup-buildx-action@pinned\n";
    let mirrored_buildx = format!(
        "{buildx}        with:\n          buildkitd-config-inline: |\n            [registry.\"docker.io\"]\n              mirrors = [\"mirror.gcr.io\"]\n"
    );
    let run = "      - run: docker buildx build .\n";
    let job = |steps: &str| format!("jobs:\n  one:\n    steps:\n{steps}");

    assert_eq!(mirror_missing(&job(run)), ["one"]);
    assert_eq!(mirror_missing(&job(&format!("{run}{mirror}"))), ["one"]);
    assert_eq!(mirror_missing(&job(&format!("{mirror}{buildx}"))), ["one"]);
    assert_eq!(
        mirror_missing(&job(&format!("{mirror}{mirrored_buildx}{run}"))),
        Vec::<String>::new()
    );
}

/// The mirror step's script, from the first job that has it.
fn mirror_script() -> Option<String> {
    jobs(CI).into_iter().find_map(|(_, lines)| {
        let step = steps(&lines).into_iter().find(|step| is_mirror(step))?;
        let script: Vec<String> = step
            .iter()
            .skip_while(|line| line.trim() != "run: |")
            .skip(1)
            .filter_map(|line| line.strip_prefix("          ").map(str::to_owned))
            .collect();
        Some(script.join("\n"))
    })
}

fn stub(bin: &Path, name: &str, body: &str) -> Result<(), Box<dyn Error>> {
    let path = bin.join(name);
    fs::write(&path, format!("#!/usr/bin/env bash\n{body}\n"))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

struct StepRun {
    success: bool,
    config: Option<serde_json::Value>,
    calls: String,
}

fn run_mirror_step(existing: Option<&str>, reported: &str) -> Result<StepRun, Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let bin = directory.path().join("bin");
    fs::create_dir(&bin)?;
    let config = directory.path().join("daemon.json");
    if let Some(existing) = existing {
        fs::write(&config, existing)?;
    }
    let calls = directory.path().join("calls");
    stub(&bin, "sudo", "exec \"$@\"")?;
    stub(
        &bin,
        "systemctl",
        &format!("printf '%s\\n' \"$*\" >> '{}'", calls.display()),
    )?;
    stub(&bin, "docker", &format!("printf '%s\\n' '{reported}'"))?;
    let script = mirror_script().ok_or("missing mirror step")?;
    assert!(script.contains("/etc/docker/daemon.json"));
    let script = script.replace("/etc/docker/daemon.json", &config.display().to_string());
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let status = Command::new("bash")
        .args(["-c", &script])
        .env("PATH", path)
        .status()?;
    Ok(StepRun {
        success: status.success(),
        config: match fs::read_to_string(&config) {
            Ok(text) => Some(serde_json::from_str(&text)?),
            Err(_) => None,
        },
        calls: fs::read_to_string(&calls).unwrap_or_default(),
    })
}

#[test]
fn mirror_step_keeps_daemon_settings_adds_the_mirror_and_restarts_once()
-> Result<(), Box<dyn Error>> {
    let run = run_mirror_step(
        Some(r#"{"exec-opts":["native.cgroupdriver=cgroupfs"]}"#),
        r#"["https://mirror.gcr.io/"]"#,
    )?;
    assert!(run.success);
    assert_eq!(
        run.config,
        Some(serde_json::json!({
            "exec-opts": ["native.cgroupdriver=cgroupfs"],
            "registry-mirrors": ["https://mirror.gcr.io"],
        }))
    );
    assert_eq!(run.calls, "restart docker\n");

    let fresh = run_mirror_step(None, r#"["https://mirror.gcr.io/"]"#)?;
    assert_eq!(
        fresh.config,
        Some(serde_json::json!({ "registry-mirrors": ["https://mirror.gcr.io"] }))
    );
    Ok(())
}

#[test]
fn mirror_step_fails_when_docker_does_not_report_the_mirror() -> Result<(), Box<dyn Error>> {
    assert!(!run_mirror_step(Some("{}"), "[]")?.success);
    assert!(!run_mirror_step(Some("{}"), "null")?.success);
    Ok(())
}
