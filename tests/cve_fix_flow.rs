//! Pins how the scheduled security advisory flow decides whether an advisory still needs a fix.

const FLOW: &str = include_str!("../.hypershell/flows/cve-fix.yaml");

/// The lines of one state under `states:`, up to the next state.
fn state(flow: &str, name: &str) -> Vec<String> {
    let header = format!("  {name}:");
    flow.lines()
        .skip_while(|line| *line != "states:")
        .skip_while(|line| *line != header)
        .skip(1)
        .take_while(|line| line.is_empty() || line.starts_with("   "))
        .map(str::to_owned)
        .collect()
}

/// The items of a list or map that follows `key` at `indent`, one level deeper.
fn block(state: &[String], indent: usize, key: &str) -> Vec<String> {
    let header = format!("{}{key}:", " ".repeat(indent));
    let child = " ".repeat(indent + 2);
    state
        .iter()
        .skip_while(|line| **line != header)
        .skip(1)
        .take_while(|line| line.starts_with(&child))
        .filter(|line| !line[child.len()..].starts_with(' '))
        .map(|line| line[child.len()..].to_owned())
        .collect()
}

fn tools(state: &[String]) -> Vec<String> {
    block(state, 6, "tools")
        .into_iter()
        .filter_map(|line| line.strip_prefix("- ").map(str::to_owned))
        .collect()
}

fn route(state: &[String], outcome: &str) -> Option<String> {
    block(state, 4, "on").into_iter().find_map(|line| {
        line.strip_prefix(&format!("{outcome}: "))
            .map(str::to_owned)
    })
}

fn field(state: &[String], indent: usize, key: &str) -> Option<String> {
    let prefix = format!("{}{key}: ", " ".repeat(indent));
    state
        .iter()
        .find_map(|line| line.strip_prefix(&prefix).map(str::to_owned))
}

fn prompt(state: &[String]) -> String {
    state
        .iter()
        .skip_while(|line| line.as_str() != "      prompt: |")
        .skip(1)
        .take_while(|line| line.starts_with("        "))
        .map(|line| line.trim())
        .collect::<Vec<_>>()
        .join(" ")
}

fn repository_tool(name: &str) -> String {
    format!("{}.{name}", ["git", "hub"].concat())
}

fn has_coverage_boundary(flow: &str) -> bool {
    let triage = state(flow, "triage");
    let coverage = state(flow, "coverage");
    tools(&triage) == [repository_tool("list_issues")]
        && route(&triage, "found").as_deref() == Some("coverage")
        && route(&triage, "none").as_deref() == Some("done")
        && field(&coverage, 6, "output").as_deref() == Some("subject")
        && tools(&coverage)
            == [
                repository_tool("issue_read"),
                repository_tool("search_pull_requests"),
            ]
        && route(&coverage, "found").as_deref() == Some("fix")
        && route(&coverage, "none").as_deref() == Some("done")
        && field(&coverage, 4, "next").is_none()
}

#[test]
fn coverage_state_pins_the_tools_and_routes_that_decide_whether_a_fix_is_needed() {
    assert!(has_coverage_boundary(FLOW));

    let without_pull_request_search = FLOW.replace(
        &format!("        - {}\n", repository_tool("search_pull_requests")),
        "",
    );
    assert!(!has_coverage_boundary(&without_pull_request_search));
}

#[test]
fn flow_ends_when_an_open_pull_request_covers_every_affected_lockfile() {
    let coverage = state(FLOW, "coverage");
    assert_eq!(
        route(&state(FLOW, "triage"), "found").as_deref(),
        Some("coverage")
    );
    assert!(prompt(&coverage).contains("every affected lockfile"));
    assert_eq!(route(&coverage, "none").as_deref(), Some("done"));
}

#[test]
fn partial_coverage_goes_to_the_fix_step_with_the_unchanged_subject() {
    let coverage = state(FLOW, "coverage");
    let text = prompt(&coverage);
    assert!(text.contains("If any affected lockfile"));
    assert!(text.contains("repeat the current subject object unchanged"));
    assert_eq!(route(&coverage, "found").as_deref(), Some("fix"));
}

#[test]
fn flow_ends_when_the_default_branch_is_already_fixed() {
    let coverage = state(FLOW, "coverage");
    let text = prompt(&coverage);
    assert!(text.contains("default branch already"));
    assert!(text.contains("subject field is null when there is nothing to fix"));
    assert_eq!(route(&coverage, "none").as_deref(), Some("done"));
}
