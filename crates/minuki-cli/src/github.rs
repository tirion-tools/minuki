use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use libminuki::{Report, RuleId, Severity, defang_host, inspect_document};
use serde::Serialize;
use serde_json::{Value, json};

const RAPID_REPLY_THRESHOLD_SECS: i64 = 90;
const USER_AGENT: &str = "minuki-github/0.1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CriticalAction {
    Delete,
    Minimize,
}

#[derive(Debug, Clone)]
pub struct GithubCheckOptions {
    pub event_name: String,
    pub event_path: PathBuf,
    pub token: Option<String>,
    pub block_token: Option<String>,
    pub api_base: String,
    pub graphql_url: String,
    pub critical_action: CriticalAction,
    pub block_user: bool,
    pub block_contributors: bool,
    pub dry_run: bool,
    pub deep_deobfuscate: bool,
    pub step_summary_path: Option<PathBuf>,
    pub github_output_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    IssueComment,
    PullRequest,
    PullRequestReview,
    PullRequestReviewComment,
    Discussion,
    DiscussionComment,
    Issue,
}

#[derive(Debug, Clone, Serialize)]
pub struct ParsedGithubEvent {
    pub event_kind: EventKind,
    pub event_action: String,
    pub repo_owner: String,
    pub repo_name: String,
    pub owner_is_org: bool,
    pub author_login: String,
    pub author_association: String,
    pub body: String,
    pub html_url: String,
    pub comment_id: Option<u64>,
    pub issue_number: Option<u64>,
    pub node_id: Option<String>,
    pub created_at: Option<String>,
    pub parent_created_at: Option<String>,
    pub reply_latency_secs: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentAction {
    None,
    SkipMaintainer,
    MinimizeSpam,
    DeleteComment,
    CloseAndLockIssue,
    CloseAndLockPullRequest,
    CloseAndLockDiscussion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockAction {
    None,
    SkipMaintainer,
    SkipContributor,
    SkipDisabled,
    BlockUser,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModerationPlan {
    pub effective_severity: Severity,
    pub behavioral_notes: Vec<String>,
    pub content_action: ContentAction,
    pub block_action: BlockAction,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExecutionLog {
    pub dry_run: bool,
    pub content_status: String,
    pub block_status: String,
    pub warnings: Vec<String>,
}

impl ExecutionLog {
    /// Returns true when a planned content moderation action (delete, minimize, close/lock)
    /// could not be executed, so the job fails loudly instead of reporting green.
    pub fn content_moderation_failed(&self) -> bool {
        !self.dry_run
            && (self.content_status.starts_with("failed:")
                || self.content_status == "missing_token")
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GithubCheckOutcome {
    pub skipped: bool,
    pub skip_reason: Option<String>,
    pub event: Option<ParsedGithubEvent>,
    pub report: Option<Report>,
    pub plan: Option<ModerationPlan>,
    pub execution: Option<ExecutionLog>,
}

pub fn run_github_check(opts: &GithubCheckOptions) -> Result<GithubCheckOutcome, String> {
    let raw = fs::read_to_string(&opts.event_path)
        .map_err(|e| format!("failed to read event file {:?}: {e}", opts.event_path))?;
    let payload: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse GitHub event JSON: {e}"))?;

    let Some(event) = parse_github_event(&opts.event_name, &payload)? else {
        let action = payload["action"].as_str().unwrap_or("unknown");
        return Ok(GithubCheckOutcome {
            skipped: true,
            skip_reason: Some(format!(
                "ignored event `{}` with action `{action}`",
                opts.event_name
            )),
            event: None,
            report: None,
            plan: None,
            execution: None,
        });
    };

    let base_report = inspect_document(&event.body);
    let report = if opts.deep_deobfuscate {
        crate::minusone_pass::enhance_report(&event.body, base_report, true)
    } else {
        base_report
    };
    let plan = evaluate_moderation_plan(&event, &report, opts);
    let execution = execute_moderation_plan(&event, &plan, opts);

    let outcome = GithubCheckOutcome {
        skipped: false,
        skip_reason: None,
        event: Some(event),
        report: Some(report),
        plan: Some(plan),
        execution: Some(execution),
    };

    if let Some(summary_path) = &opts.step_summary_path {
        let _ = append_step_summary(summary_path, &outcome);
    }
    if let Some(output_path) = &opts.github_output_path {
        let _ = write_github_outputs(output_path, &outcome);
    }

    Ok(outcome)
}

fn parse_github_event(event_name: &str, v: &Value) -> Result<Option<ParsedGithubEvent>, String> {
    let action = v["action"].as_str().unwrap_or("").to_string();
    let repo_owner = v["repository"]["owner"]["login"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let repo_name = v["repository"]["name"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let owner_is_org = v["repository"]["owner"]["type"]
        .as_str()
        .is_some_and(|t| t.eq_ignore_ascii_case("Organization"));

    if repo_owner.is_empty() || repo_name.is_empty() {
        return Err("GitHub event payload is missing repository.owner.login or repository.name".to_string());
    }

    match event_name {
        "issue_comment" => {
            if !matches!(action.as_str(), "created" | "edited") {
                return Ok(None);
            }
            let comment = &v["comment"];
            let created_at = comment["created_at"].as_str().map(str::to_string);
            let parent_created_at = v["issue"]["created_at"].as_str().map(str::to_string);
            let latency = compute_latency(&parent_created_at, &created_at);

            Ok(Some(ParsedGithubEvent {
                event_kind: EventKind::IssueComment,
                event_action: action,
                repo_owner,
                repo_name,
                owner_is_org,
                author_login: comment["user"]["login"].as_str().unwrap_or("").to_string(),
                author_association: comment["author_association"]
                    .as_str()
                    .unwrap_or("NONE")
                    .to_ascii_uppercase(),
                body: comment["body"].as_str().unwrap_or("").to_string(),
                html_url: comment["html_url"].as_str().unwrap_or("").to_string(),
                comment_id: comment["id"].as_u64(),
                issue_number: v["issue"]["number"].as_u64(),
                node_id: comment["node_id"].as_str().map(str::to_string),
                created_at,
                parent_created_at,
                reply_latency_secs: latency,
            }))
        }
        "pull_request" | "pull_request_target" => {
            if !matches!(action.as_str(), "opened" | "edited") {
                return Ok(None);
            }
            let pr = &v["pull_request"];
            let title = pr["title"].as_str().unwrap_or("");
            let body = pr["body"].as_str().unwrap_or("");
            let combined = if title.is_empty() {
                body.to_string()
            } else {
                format!("{title}\n\n{body}")
            };

            Ok(Some(ParsedGithubEvent {
                event_kind: EventKind::PullRequest,
                event_action: action,
                repo_owner,
                repo_name,
                owner_is_org,
                author_login: pr["user"]["login"].as_str().unwrap_or("").to_string(),
                author_association: pr["author_association"]
                    .as_str()
                    .unwrap_or("NONE")
                    .to_ascii_uppercase(),
                body: combined,
                html_url: pr["html_url"].as_str().unwrap_or("").to_string(),
                comment_id: None,
                issue_number: pr["number"].as_u64(),
                node_id: pr["node_id"].as_str().map(str::to_string),
                created_at: pr["created_at"].as_str().map(str::to_string),
                parent_created_at: None,
                reply_latency_secs: None,
            }))
        }
        "pull_request_review" => {
            if !matches!(action.as_str(), "submitted" | "edited") {
                return Ok(None);
            }
            let review = &v["review"];
            let body = review["body"].as_str().unwrap_or("");
            if body.trim().is_empty() {
                return Ok(None);
            }
            let created_at = review["submitted_at"].as_str().map(str::to_string);
            let parent_created_at = v["pull_request"]["created_at"].as_str().map(str::to_string);
            let latency = compute_latency(&parent_created_at, &created_at);

            Ok(Some(ParsedGithubEvent {
                event_kind: EventKind::PullRequestReview,
                event_action: action,
                repo_owner,
                repo_name,
                owner_is_org,
                author_login: review["user"]["login"].as_str().unwrap_or("").to_string(),
                author_association: review["author_association"]
                    .as_str()
                    .unwrap_or("NONE")
                    .to_ascii_uppercase(),
                body: body.to_string(),
                html_url: review["html_url"].as_str().unwrap_or("").to_string(),
                comment_id: review["id"].as_u64(),
                issue_number: v["pull_request"]["number"].as_u64(),
                node_id: review["node_id"].as_str().map(str::to_string),
                created_at,
                parent_created_at,
                reply_latency_secs: latency,
            }))
        }
        "pull_request_review_comment" => {
            if !matches!(action.as_str(), "created" | "edited") {
                return Ok(None);
            }
            let comment = &v["comment"];
            let created_at = comment["created_at"].as_str().map(str::to_string);
            let parent_created_at = v["pull_request"]["created_at"].as_str().map(str::to_string);
            let latency = compute_latency(&parent_created_at, &created_at);

            Ok(Some(ParsedGithubEvent {
                event_kind: EventKind::PullRequestReviewComment,
                event_action: action,
                repo_owner,
                repo_name,
                owner_is_org,
                author_login: comment["user"]["login"].as_str().unwrap_or("").to_string(),
                author_association: comment["author_association"]
                    .as_str()
                    .unwrap_or("NONE")
                    .to_ascii_uppercase(),
                body: comment["body"].as_str().unwrap_or("").to_string(),
                html_url: comment["html_url"].as_str().unwrap_or("").to_string(),
                comment_id: comment["id"].as_u64(),
                issue_number: v["pull_request"]["number"].as_u64(),
                node_id: comment["node_id"].as_str().map(str::to_string),
                created_at,
                parent_created_at,
                reply_latency_secs: latency,
            }))
        }
        "discussion" => {
            if !matches!(action.as_str(), "created" | "edited") {
                return Ok(None);
            }
            let disc = &v["discussion"];
            let title = disc["title"].as_str().unwrap_or("");
            let body = disc["body"].as_str().unwrap_or("");
            let combined = if title.is_empty() {
                body.to_string()
            } else {
                format!("{title}\n\n{body}")
            };

            Ok(Some(ParsedGithubEvent {
                event_kind: EventKind::Discussion,
                event_action: action,
                repo_owner,
                repo_name,
                owner_is_org,
                author_login: disc["user"]["login"].as_str().unwrap_or("").to_string(),
                author_association: disc["author_association"]
                    .as_str()
                    .unwrap_or("NONE")
                    .to_ascii_uppercase(),
                body: combined,
                html_url: disc["html_url"].as_str().unwrap_or("").to_string(),
                comment_id: None,
                issue_number: disc["number"].as_u64(),
                node_id: disc["node_id"].as_str().map(str::to_string),
                created_at: disc["created_at"].as_str().map(str::to_string),
                parent_created_at: None,
                reply_latency_secs: None,
            }))
        }
        "discussion_comment" => {
            if !matches!(action.as_str(), "created" | "edited") {
                return Ok(None);
            }
            let comment = &v["comment"];
            let created_at = comment["created_at"].as_str().map(str::to_string);
            let parent_created_at = v["discussion"]["created_at"].as_str().map(str::to_string);
            let latency = compute_latency(&parent_created_at, &created_at);

            Ok(Some(ParsedGithubEvent {
                event_kind: EventKind::DiscussionComment,
                event_action: action,
                repo_owner,
                repo_name,
                owner_is_org,
                author_login: comment["user"]["login"].as_str().unwrap_or("").to_string(),
                author_association: comment["author_association"]
                    .as_str()
                    .unwrap_or("NONE")
                    .to_ascii_uppercase(),
                body: comment["body"].as_str().unwrap_or("").to_string(),
                html_url: comment["html_url"].as_str().unwrap_or("").to_string(),
                comment_id: comment["id"].as_u64(),
                issue_number: v["discussion"]["number"].as_u64(),
                node_id: comment["node_id"].as_str().map(str::to_string),
                created_at,
                parent_created_at,
                reply_latency_secs: latency,
            }))
        }
        "issues" => {
            if !matches!(action.as_str(), "opened" | "edited") {
                return Ok(None);
            }
            let issue = &v["issue"];
            let title = issue["title"].as_str().unwrap_or("");
            let body = issue["body"].as_str().unwrap_or("");
            let combined = if title.is_empty() {
                body.to_string()
            } else {
                format!("{title}\n\n{body}")
            };

            Ok(Some(ParsedGithubEvent {
                event_kind: EventKind::Issue,
                event_action: action,
                repo_owner,
                repo_name,
                owner_is_org,
                author_login: issue["user"]["login"].as_str().unwrap_or("").to_string(),
                author_association: issue["author_association"]
                    .as_str()
                    .unwrap_or("NONE")
                    .to_ascii_uppercase(),
                body: combined,
                html_url: issue["html_url"].as_str().unwrap_or("").to_string(),
                comment_id: None,
                issue_number: issue["number"].as_u64(),
                node_id: issue["node_id"].as_str().map(str::to_string),
                created_at: issue["created_at"].as_str().map(str::to_string),
                parent_created_at: None,
                reply_latency_secs: None,
            }))
        }
        _ => Ok(None),
    }
}

fn is_maintainer_association(assoc: &str) -> bool {
    matches!(assoc, "OWNER" | "MEMBER" | "COLLABORATOR")
}

fn is_untrusted_association(assoc: &str) -> bool {
    matches!(
        assoc,
        "NONE" | "FIRST_TIMER" | "FIRST_TIME_CONTRIBUTOR" | "MANNEQUIN" | ""
    )
}

fn evaluate_moderation_plan(
    event: &ParsedGithubEvent,
    report: &Report,
    opts: &GithubCheckOptions,
) -> ModerationPlan {
    let mut effective_severity = report.severity;
    let mut behavioral_notes = Vec::new();

    let untrusted = is_untrusted_association(&event.author_association);
    let rapid_reply = event
        .reply_latency_secs
        .is_some_and(|s| (0..=RAPID_REPLY_THRESHOLD_SECS).contains(&s));

    if rapid_reply && untrusted {
        let secs = event.reply_latency_secs.unwrap_or(0);
        behavioral_notes.push(format!(
            "Rapid bot-like reply latency ({secs}s after parent opened) from {} author.",
            event.author_association
        ));
        if effective_severity == Severity::High {
            effective_severity = Severity::Critical;
            behavioral_notes.push(
                "Escalated High -> Critical due to rapid reply from untrusted account.".to_string(),
            );
        }
    }

    if is_maintainer_association(&event.author_association) {
        behavioral_notes.push(format!(
            "Maintainer bypass active for author_association={}.",
            event.author_association
        ));
        return ModerationPlan {
            effective_severity,
            behavioral_notes,
            content_action: if effective_severity >= Severity::High {
                ContentAction::SkipMaintainer
            } else {
                ContentAction::None
            },
            block_action: if effective_severity >= Severity::Critical {
                BlockAction::SkipMaintainer
            } else {
                BlockAction::None
            },
        };
    }

    // Never auto-block GitHub's own bots (e.g. dependabot[bot], github-actions[bot])
    let is_github_bot = event.author_login.ends_with("[bot]");

    let (content_action, block_action) = match effective_severity {
        Severity::Critical => {
            let content = match event.event_kind {
                EventKind::Issue => ContentAction::CloseAndLockIssue,
                EventKind::PullRequest => ContentAction::CloseAndLockPullRequest,
                EventKind::Discussion => ContentAction::CloseAndLockDiscussion,
                // GitHub has no REST delete endpoint for submitted PR review bodies, so minimize via GraphQL.
                EventKind::PullRequestReview => ContentAction::MinimizeSpam,
                EventKind::IssueComment
                | EventKind::PullRequestReviewComment
                | EventKind::DiscussionComment => match opts.critical_action {
                    CriticalAction::Delete => ContentAction::DeleteComment,
                    CriticalAction::Minimize => ContentAction::MinimizeSpam,
                },
            };

            let block = if !opts.block_user || is_github_bot || event.author_login.is_empty() {
                BlockAction::SkipDisabled
            } else if event.author_association == "CONTRIBUTOR" && !opts.block_contributors {
                BlockAction::SkipContributor
            } else {
                BlockAction::BlockUser
            };

            (content, block)
        }
        Severity::High => {
            let content = match event.event_kind {
                EventKind::Issue => {
                    if untrusted {
                        ContentAction::CloseAndLockIssue
                    } else {
                        ContentAction::None
                    }
                }
                EventKind::PullRequest => {
                    if untrusted {
                        ContentAction::CloseAndLockPullRequest
                    } else {
                        ContentAction::None
                    }
                }
                EventKind::Discussion => {
                    if untrusted {
                        ContentAction::CloseAndLockDiscussion
                    } else {
                        ContentAction::None
                    }
                }
                EventKind::IssueComment
                | EventKind::PullRequestReview
                | EventKind::PullRequestReviewComment
                | EventKind::DiscussionComment => ContentAction::MinimizeSpam,
            };
            (content, BlockAction::None)
        }
        Severity::Medium | Severity::Low | Severity::Info => {
            (ContentAction::None, BlockAction::None)
        }
    };

    // Note ClickFix + R1 combo explicitly for audit clarity
    if report.has_rule(RuleId::R1) && report.has_rule(RuleId::R4) {
        behavioral_notes.push(
            "Confirmed ClickFix malware bot pattern (obfuscated download-and-exec + Run/PowerShell lure)."
                .to_string(),
        );
    }

    ModerationPlan {
        effective_severity,
        behavioral_notes,
        content_action,
        block_action,
    }
}

// ============================================================================
// GitHub REST & GraphQL Executor (ONLY talks to api_base / graphql_url)
// ============================================================================

fn execute_moderation_plan(
    event: &ParsedGithubEvent,
    plan: &ModerationPlan,
    opts: &GithubCheckOptions,
) -> ExecutionLog {
    let mut warnings = Vec::new();

    if opts.dry_run {
        return ExecutionLog {
            dry_run: true,
            content_status: format!("dry_run: {:?}", plan.content_action),
            block_status: format!("dry_run: {:?}", plan.block_action),
            warnings,
        };
    }

    // Explicitly install rustls's `ring` crypto provider so ureq 3.6+ uses ring without pulling
    // aws-lc-sys / cmake into the CLI build.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .http_status_as_error(false)
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .provider(ureq::tls::TlsProvider::Rustls)
                .build(),
        )
        .build()
        .new_agent();

    let content_status = match plan.content_action {
        ContentAction::None => "no_action".to_string(),
        ContentAction::SkipMaintainer => "skipped_maintainer".to_string(),
        ContentAction::DeleteComment => match &opts.token {
            None => {
                warnings.push("GITHUB_TOKEN missing; cannot delete comment".to_string());
                "missing_token".to_string()
            }
            Some(tok) => match api_delete_comment(&agent, opts, event, tok) {
                Ok(msg) => msg,
                Err(err) => {
                    warnings.push(format!("delete failed ({err}); falling back to minimizeComment"));
                    match api_minimize_comment(&agent, opts, event, tok) {
                        Ok(msg) => format!("fallback_{msg}"),
                        Err(merr) => {
                            warnings.push(format!("fallback minimize also failed: {merr}"));
                            format!("failed: {err}")
                        }
                    }
                }
            },
        },
        ContentAction::MinimizeSpam => match &opts.token {
            None => {
                warnings.push("GITHUB_TOKEN missing; cannot minimize comment".to_string());
                "missing_token".to_string()
            }
            Some(tok) => match api_minimize_comment(&agent, opts, event, tok) {
                Ok(msg) => msg,
                Err(err) => {
                    warnings.push(format!("minimize failed: {err}"));
                    format!("failed: {err}")
                }
            },
        },
        ContentAction::CloseAndLockIssue => match &opts.token {
            None => {
                warnings.push("GITHUB_TOKEN missing; cannot close/lock issue".to_string());
                "missing_token".to_string()
            }
            Some(tok) => match api_close_and_lock_issue(&agent, opts, event, tok) {
                Ok(msg) => msg,
                Err(err) => {
                    warnings.push(format!("close/lock issue failed: {err}"));
                    format!("failed: {err}")
                }
            },
        },
        ContentAction::CloseAndLockPullRequest => match &opts.token {
            None => {
                warnings.push("GITHUB_TOKEN missing; cannot close/lock pull request".to_string());
                "missing_token".to_string()
            }
            Some(tok) => match api_close_and_lock_pull_request(&agent, opts, event, tok) {
                Ok(msg) => msg,
                Err(err) => {
                    warnings.push(format!("close/lock pull request failed: {err}"));
                    format!("failed: {err}")
                }
            },
        },
        ContentAction::CloseAndLockDiscussion => match &opts.token {
            None => {
                warnings.push("GITHUB_TOKEN missing; cannot close/lock discussion".to_string());
                "missing_token".to_string()
            }
            Some(tok) => match api_close_and_lock_discussion(&agent, opts, event, tok) {
                Ok(msg) => msg,
                Err(err) => {
                    warnings.push(format!("close/lock discussion failed: {err}"));
                    format!("failed: {err}")
                }
            },
        },
    };

    let block_status = match plan.block_action {
        BlockAction::None => "no_action".to_string(),
        BlockAction::SkipMaintainer => "skipped_maintainer".to_string(),
        BlockAction::SkipContributor => "skipped_contributor".to_string(),
        BlockAction::SkipDisabled => "skipped_disabled".to_string(),
        BlockAction::BlockUser => {
            let block_tok = opts.block_token.as_ref().or(opts.token.as_ref());
            match block_tok {
                None => {
                    warnings.push("No token available to block user".to_string());
                    "missing_token".to_string()
                }
                Some(tok) => match api_block_user(&agent, opts, event, tok) {
                    Ok(msg) => msg,
                    Err(err) => {
                        warnings.push(err.clone());
                        format!("failed: {err}")
                    }
                },
            }
        }
    };

    ExecutionLog {
        dry_run: false,
        content_status,
        block_status,
        warnings,
    }
}

fn api_delete_comment(
    agent: &ureq::Agent,
    opts: &GithubCheckOptions,
    event: &ParsedGithubEvent,
    token: &str,
) -> Result<String, String> {
    let base = opts.api_base.trim_end_matches('/');
    match event.event_kind {
        EventKind::IssueComment => {
            let id = event
                .comment_id
                .ok_or_else(|| "missing comment.id".to_string())?;
            let url = format!(
                "{base}/repos/{}/{}/issues/comments/{id}",
                event.repo_owner, event.repo_name
            );
            let resp = agent
                .delete(&url)
                .header("Authorization", &format!("Bearer {token}"))
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .header("User-Agent", USER_AGENT)
                .call()
                .map_err(|e| e.to_string())?;
            let status = resp.status().as_u16();
            if status == 204 || status == 200 {
                Ok("deleted_issue_comment".to_string())
            } else {
                Err(format!("HTTP {status} deleting issue comment {id}"))
            }
        }
        EventKind::PullRequestReviewComment => {
            let id = event
                .comment_id
                .ok_or_else(|| "missing comment.id".to_string())?;
            let url = format!(
                "{base}/repos/{}/{}/pulls/comments/{id}",
                event.repo_owner, event.repo_name
            );
            let resp = agent
                .delete(&url)
                .header("Authorization", &format!("Bearer {token}"))
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .header("User-Agent", USER_AGENT)
                .call()
                .map_err(|e| e.to_string())?;
            let status = resp.status().as_u16();
            if status == 204 || status == 200 {
                Ok("deleted_pr_review_comment".to_string())
            } else {
                Err(format!("HTTP {status} deleting PR review comment {id}"))
            }
        }
        EventKind::DiscussionComment => {
            let node_id = event
                .node_id
                .as_deref()
                .ok_or_else(|| "missing comment.node_id".to_string())?;
            let payload = json!({
                "query": "mutation($id: ID!) { deleteDiscussionComment(input: {id: $id}) { clientMutationId } }",
                "variables": { "id": node_id }
            });
            graphql_call(agent, &opts.graphql_url, token, &payload)?;
            Ok("deleted_discussion_comment".to_string())
        }
        EventKind::Issue
        | EventKind::PullRequest
        | EventKind::PullRequestReview
        | EventKind::Discussion => {
            Err("cannot delete an issue, pull request, review, or discussion via comment endpoint".to_string())
        }
    }
}

fn api_minimize_comment(
    agent: &ureq::Agent,
    opts: &GithubCheckOptions,
    event: &ParsedGithubEvent,
    token: &str,
) -> Result<String, String> {
    let node_id = event
        .node_id
        .as_deref()
        .ok_or_else(|| "missing comment.node_id".to_string())?;
    let payload = json!({
        "query": "mutation($id: ID!) { minimizeComment(input: {subjectId: $id, classifier: SPAM}) { minimizedComment { isMinimized } } }",
        "variables": { "id": node_id }
    });
    graphql_call(agent, &opts.graphql_url, token, &payload)?;
    Ok("minimized_as_spam".to_string())
}

fn api_close_and_lock_issue(
    agent: &ureq::Agent,
    opts: &GithubCheckOptions,
    event: &ParsedGithubEvent,
    token: &str,
) -> Result<String, String> {
    let num = event
        .issue_number
        .ok_or_else(|| "missing issue.number".to_string())?;
    let base = opts.api_base.trim_end_matches('/');

    let patch_url = format!(
        "{base}/repos/{}/{}/issues/{num}",
        event.repo_owner, event.repo_name
    );
    let close_body = serde_json::to_string(&json!({ "state": "closed", "state_reason": "not_planned" }))
        .map_err(|e| e.to_string())?;
    let resp = agent
        .patch(&patch_url)
        .header("Authorization", &format!("Bearer {token}"))
        .header("Accept", "application/vnd.github+json")
        .header("Content-Type", "application/json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .header("User-Agent", USER_AGENT)
        .send(close_body)
        .map_err(|e| e.to_string())?;
    let pstatus = resp.status().as_u16();
    if !(200..300).contains(&pstatus) {
        return Err(format!("HTTP {pstatus} closing issue #{num}"));
    }

    let lock_url = format!("{patch_url}/lock");
    let lock_body = serde_json::to_string(&json!({ "lock_reason": "spam" }))
        .map_err(|e| e.to_string())?;
    let lresp = agent
        .put(&lock_url)
        .header("Authorization", &format!("Bearer {token}"))
        .header("Accept", "application/vnd.github+json")
        .header("Content-Type", "application/json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .header("User-Agent", USER_AGENT)
        .send(lock_body)
        .map_err(|e| e.to_string())?;
    let lstatus = lresp.status().as_u16();
    if !(200..300).contains(&lstatus) {
        return Err(format!("closed issue #{num}, but lock returned HTTP {lstatus}"));
    }

    Ok("closed_and_locked_issue".to_string())
}

fn api_close_and_lock_pull_request(
    agent: &ureq::Agent,
    opts: &GithubCheckOptions,
    event: &ParsedGithubEvent,
    token: &str,
) -> Result<String, String> {
    let num = event
        .issue_number
        .ok_or_else(|| "missing pull_request.number".to_string())?;
    let base = opts.api_base.trim_end_matches('/');

    let patch_url = format!(
        "{base}/repos/{}/{}/pulls/{num}",
        event.repo_owner, event.repo_name
    );
    let close_body = serde_json::to_string(&json!({ "state": "closed" })).map_err(|e| e.to_string())?;
    let resp = agent
        .patch(&patch_url)
        .header("Authorization", &format!("Bearer {token}"))
        .header("Accept", "application/vnd.github+json")
        .header("Content-Type", "application/json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .header("User-Agent", USER_AGENT)
        .send(close_body)
        .map_err(|e| e.to_string())?;
    let pstatus = resp.status().as_u16();
    if !(200..300).contains(&pstatus) {
        return Err(format!("HTTP {pstatus} closing pull request #{num}"));
    }

    let lock_url = format!(
        "{base}/repos/{}/{}/issues/{num}/lock",
        event.repo_owner, event.repo_name
    );
    let lock_body =
        serde_json::to_string(&json!({ "lock_reason": "spam" })).map_err(|e| e.to_string())?;
    let lresp = agent
        .put(&lock_url)
        .header("Authorization", &format!("Bearer {token}"))
        .header("Accept", "application/vnd.github+json")
        .header("Content-Type", "application/json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .header("User-Agent", USER_AGENT)
        .send(lock_body)
        .map_err(|e| e.to_string())?;
    let lstatus = lresp.status().as_u16();
    if !(200..300).contains(&lstatus) {
        return Err(format!(
            "closed pull request #{num}, but lock returned HTTP {lstatus}"
        ));
    }

    Ok("closed_and_locked_pull_request".to_string())
}

fn api_close_and_lock_discussion(
    agent: &ureq::Agent,
    opts: &GithubCheckOptions,
    event: &ParsedGithubEvent,
    token: &str,
) -> Result<String, String> {
    let node_id = event
        .node_id
        .as_deref()
        .ok_or_else(|| "missing discussion.node_id".to_string())?;
    let close_payload = json!({
        "query": "mutation($id: ID!) { closeDiscussion(input: {discussionId: $id, reason: OUTDATED}) { discussion { closed } } }",
        "variables": { "id": node_id }
    });
    graphql_call(agent, &opts.graphql_url, token, &close_payload)?;

    let lock_payload = json!({
        "query": "mutation($id: ID!) { lockLockable(input: {lockableId: $id, lockReason: SPAM}) { lockedRecord { locked } } }",
        "variables": { "id": node_id }
    });
    graphql_call(agent, &opts.graphql_url, token, &lock_payload)?;

    Ok("closed_and_locked_discussion".to_string())
}

fn api_block_user(
    agent: &ureq::Agent,
    opts: &GithubCheckOptions,
    event: &ParsedGithubEvent,
    token: &str,
) -> Result<String, String> {
    let base = opts.api_base.trim_end_matches('/');
    let url = if event.owner_is_org {
        format!("{base}/orgs/{}/blocks/{}", event.repo_owner, event.author_login)
    } else {
        format!("{base}/user/blocks/{}", event.author_login)
    };

    let resp = agent
        .put(&url)
        .header("Authorization", &format!("Bearer {token}"))
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .header("User-Agent", USER_AGENT)
        .header("Content-Length", "0")
        .send_empty()
        .map_err(|e| e.to_string())?;

    let status = resp.status().as_u16();
    match status {
        204 | 200 => Ok(if event.owner_is_org {
            format!("blocked_from_org:{}", event.repo_owner)
        } else {
            "blocked_from_user_account".to_string()
        }),
        422 => Ok("already_blocked".to_string()),
        403 | 401 => Err(
            "permission_denied blocking user (HTTP 403/401) — set org secret MINUKI_BLOCK_TOKEN with org user-blocking permission"
                .to_string(),
        ),
        other => Err(format!("HTTP {other} blocking user {}", event.author_login)),
    }
}

fn graphql_call(
    agent: &ureq::Agent,
    graphql_url: &str,
    token: &str,
    payload: &Value,
) -> Result<(), String> {
    let body = serde_json::to_string(payload).map_err(|e| e.to_string())?;
    let mut resp = agent
        .post(graphql_url)
        .header("Authorization", &format!("Bearer {token}"))
        .header("Accept", "application/vnd.github+json")
        .header("Content-Type", "application/json")
        .header("User-Agent", USER_AGENT)
        .send(body)
        .map_err(|e| e.to_string())?;

    let status = resp.status().as_u16();
    let body_text = resp.body_mut().read_to_string().unwrap_or_default();
    if !(200..300).contains(&status) {
        return Err(format!("GraphQL HTTP {status}: {body_text}"));
    }
    if let Ok(json_val) = serde_json::from_str::<Value>(&body_text) {
        if let Some(errs) = json_val.get("errors").and_then(|e| e.as_array()) {
            if !errs.is_empty() {
                return Err(format!("GraphQL errors: {errs:?}"));
            }
        }
    }
    Ok(())
}

// ============================================================================
// Pure-Rust RFC 3339 Timestamp Parser (Zero Dependencies)
// ============================================================================

fn compute_latency(parent: &Option<String>, child: &Option<String>) -> Option<i64> {
    let p = parse_rfc3339_epoch_secs(parent.as_deref()?)?;
    let c = parse_rfc3339_epoch_secs(child.as_deref()?)?;
    Some(c - p)
}

/// Parse `YYYY-MM-DDTHH:MM:SS[.<frac>](Z|+HH:MM|-HH:MM)` into Unix epoch seconds.
pub fn parse_rfc3339_epoch_secs(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !(b[10] == b'T' || b[10] == b't' || b[10] == b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let minute: i64 = s[14..16].parse().ok()?;
    let second: i64 = s[17..19].parse().ok()?;

    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    // Parse optional fractional seconds then timezone
    let mut tz = &s[19..];
    if let Some(rest) = tz.strip_prefix('.') {
        let frac_len = rest.bytes().take_while(|c| c.is_ascii_digit()).count();
        tz = &rest[frac_len..];
    }

    let offset_secs: i64 = if tz.eq_ignore_ascii_case("Z") {
        0
    } else if tz.len() >= 6 && (tz.starts_with('+') || tz.starts_with('-')) && tz.as_bytes()[3] == b':' {
        let sign = if tz.starts_with('+') { 1 } else { -1 };
        let oh: i64 = tz[1..3].parse().ok()?;
        let om: i64 = tz[4..6].parse().ok()?;
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - offset_secs)
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

// ============================================================================
// Step Summary, GitHub Outputs & Human Reporting
// ============================================================================

pub fn print_github_outcome(outcome: &GithubCheckOutcome) {
    if outcome.skipped {
        println!(
            "[SKIP] {}",
            outcome.skip_reason.as_deref().unwrap_or("skipped")
        );
        return;
    }

    let (Some(ev), Some(report), Some(plan), Some(exec)) = (
        &outcome.event,
        &outcome.report,
        &outcome.plan,
        &outcome.execution,
    ) else {
        return;
    };

    println!(
        "[{}] {}/{} by @{} ({}) — {}",
        plan.effective_severity.as_str().to_ascii_uppercase(),
        ev.repo_owner,
        ev.repo_name,
        ev.author_login,
        ev.author_association,
        report.summary
    );

    if let Some(secs) = ev.reply_latency_secs {
        println!("  Reply latency: {secs}s");
    }
    for note in &plan.behavioral_notes {
        println!("  Signal: {note}");
    }
    if !report.extracted_urls.is_empty() {
        println!("  Defanged IOC targets:");
        for u in &report.extracted_urls {
            println!("    - {} ({:?})", u.defanged, u.classification);
        }
    }
    if !report.obfuscations.is_empty() {
        let labels: Vec<&str> = report.obfuscations.iter().map(|o| o.label()).collect();
        println!("  Obfuscation: {}", labels.join(", "));
    }
    println!(
        "  Actions: content={} | block={}",
        exec.content_status, exec.block_status
    );
    for w in &exec.warnings {
        println!("  WARNING: {w}");
    }
}

fn append_step_summary(path: &PathBuf, outcome: &GithubCheckOutcome) -> Result<(), String> {
    let (Some(ev), Some(report), Some(plan), Some(exec)) = (
        &outcome.event,
        &outcome.report,
        &outcome.plan,
        &outcome.execution,
    ) else {
        return Ok(());
    };

    if plan.effective_severity < Severity::Medium {
        return Ok(());
    }

    let mut md = String::new();
    md.push_str(&format!(
        "## minuki Alert — `{}`\n\n",
        plan.effective_severity.as_str().to_ascii_uppercase()
    ));
    md.push_str(&format!("**Summary:** {}\n\n", report.summary));
    md.push_str("| Field | Value |\n| --- | --- |\n");
    md.push_str(&format!("| Repository | `{}/{}` |\n", ev.repo_owner, ev.repo_name));
    md.push_str(&format!("| Author | `@{}` (`{}`) |\n", ev.author_login, ev.author_association));
    if let Some(secs) = ev.reply_latency_secs {
        md.push_str(&format!("| Reply latency | `{secs}s` |\n"));
    }
    if !ev.html_url.is_empty() {
        md.push_str(&format!("| Source URL | {} |\n", ev.html_url));
    }
    md.push_str(&format!("| Content action | `{}` |\n", exec.content_status));
    md.push_str(&format!("| Block action | `{}` |\n\n", exec.block_status));

    if !report.extracted_urls.is_empty() {
        md.push_str("### Defanged IOCs\n");
        for u in &report.extracted_urls {
            md.push_str(&format!(
                "- `{}` (host `{}`, classification `{:?}`)\n",
                u.defanged,
                defang_host(&u.host),
                u.classification
            ));
        }
        md.push('\n');
    }

    if !report.deobfuscated.is_empty() {
        let fence = safe_markdown_fence(&report.deobfuscated);
        md.push_str(&format!("### Statically Deobfuscated Snippet\n{fence}text\n"));
        md.push_str(&report.deobfuscated);
        md.push_str(&format!("\n{fence}\n\n"));
    }

    if !exec.warnings.is_empty() {
        md.push_str("### Warnings\n");
        for w in &exec.warnings {
            md.push_str(&format!("- {w}\n"));
        }
        md.push('\n');
    }

    if plan.effective_severity >= Severity::High {
        let hosts: Vec<String> = report
            .extracted_urls
            .iter()
            .map(|u| defang_host(&u.host))
            .collect();
        let ts_report = format!(
            "Account: @{}\nRepository: {}/{}\nEvent URL: {}\nTimestamp: {}\nReply latency: {}s\nFinding: {}\nDefanged payload host(s): {}",
            ev.author_login,
            ev.repo_owner,
            ev.repo_name,
            ev.html_url,
            ev.created_at.as_deref().unwrap_or("unknown"),
            ev.reply_latency_secs.map(|s| s.to_string()).unwrap_or_else(|| "n/a".to_string()),
            report.summary,
            if hosts.is_empty() { "none".to_string() } else { hosts.join(", ") }
        );
        let fence = safe_markdown_fence(&ts_report);
        md.push_str(&format!("### Ready-to-File GitHub Trust & Safety Report\n{fence}text\n"));
        md.push_str(&ts_report);
        md.push_str(&format!("\n{fence}\n"));
    }

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    file.write_all(md.as_bytes()).map_err(|e| e.to_string())
}

fn safe_markdown_fence(content: &str) -> String {
    let mut longest = 0usize;
    let mut current = 0usize;
    for b in content.bytes() {
        if b == b'`' {
            current += 1;
            longest = longest.max(current);
        } else {
            current = 0;
        }
    }
    "`".repeat(longest.max(2) + 1)
}

fn write_github_outputs(path: &PathBuf, outcome: &GithubCheckOutcome) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| e.to_string())?;

    let severity = outcome
        .plan
        .as_ref()
        .map(|p| p.effective_severity.as_str())
        .unwrap_or("info");
    let content_status = outcome
        .execution
        .as_ref()
        .map(|e| e.content_status.as_str())
        .unwrap_or("skipped");
    let block_status = outcome
        .execution
        .as_ref()
        .map(|e| e.block_status.as_str())
        .unwrap_or("skipped");
    let author = outcome
        .event
        .as_ref()
        .map(|e| e.author_login.as_str())
        .unwrap_or("");

    writeln!(file, "severity={severity}").map_err(|e| e.to_string())?;
    writeln!(file, "content_action={content_status}").map_err(|e| e.to_string())?;
    writeln!(file, "block_action={block_status}").map_err(|e| e.to_string())?;
    writeln!(file, "author={author}").map_err(|e| e.to_string())?;
    Ok(())
}
