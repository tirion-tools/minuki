//! GitHub actor-substance reputation assessment (`minuki-cli` only; never inside `libminuki`).
//!
//! Hard rules:
//! 1. Zero lookups on `Clean` comments or repository maintainers (`OWNER`/`MEMBER`/`COLLABORATOR`).
//! 2. Reputation never acts alone (`Clean` is always `NoAction`).
//! 3. Uses `GITHUB_TOKEN`-safe REST endpoints (5 s timeout each), never fails closed on API error.
//! 4. Persists zero user profiles; explains every observed signal in plain English.

use std::collections::HashSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libminuki::{Report, Verdict};
use serde::Serialize;
use serde_json::Value;

use crate::github::{
    GithubCheckOptions, ParsedGithubEvent, RAPID_REPLY_THRESHOLD_SECS, is_maintainer_association,
    is_untrusted_association, parse_rfc3339_epoch_secs,
};

const REPUTATION_TIMEOUT_SECS: u64 = 5;
const BURST_WINDOW_SECS: i64 = 15 * 60;
const DORMANT_AGE_DAYS: i64 = 90;
const ESTABLISHED_AGE_DAYS: i64 = 180;
const NEW_ACCOUNT_AGE_DAYS: i64 = 14;
const USER_AGENT: &str = "minuki-github/0.1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorProfile {
    Maintainer,
    Established,
    LowHistory,
    BotLike,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActorAssessment {
    pub profile: ActorProfile,
    pub signals: Vec<String>,
    pub lookup_performed: bool,
    pub lookup_error: Option<String>,
}

/// Assess the GitHub actor's substance strictly for flagged (`Alarm`/`Suspicious`/`Uncertain`)
/// non-maintainer events. Makes ZERO HTTP calls for `Clean` comments or maintainers.
pub fn assess_actor(
    event: &ParsedGithubEvent,
    report: &Report,
    opts: &GithubCheckOptions,
) -> ActorAssessment {
    if is_maintainer_association(&event.author_association) {
        return ActorAssessment {
            profile: ActorProfile::Maintainer,
            signals: vec![format!(
                "Repository maintainer (author_association={}).",
                event.author_association
            )],
            lookup_performed: false,
            lookup_error: None,
        };
    }

    // Rule 1: Zero profiling on clean comments.
    if report.verdict == Verdict::Clean {
        return ActorAssessment {
            profile: ActorProfile::Unknown,
            signals: Vec::new(),
            lookup_performed: false,
            lookup_error: None,
        };
    }

    let mut signals = Vec::new();
    let untrusted = is_untrusted_association(&event.author_association);
    let is_contributor = event.author_association == "CONTRIBUTOR";
    let rapid_reply = event
        .reply_latency_secs
        .is_some_and(|s| (0..=RAPID_REPLY_THRESHOLD_SECS).contains(&s));

    if rapid_reply && untrusted {
        let secs = event.reply_latency_secs.unwrap_or(0);
        signals.push(format!(
            "Rapid reply latency ({secs}s after parent opened) from {} account.",
            event.author_association
        ));
    }

    // Never profile GitHub's own `[bot]` accounts via REST; treat as unknown non-user.
    if event.author_login.is_empty() || event.author_login.ends_with("[bot]") {
        return ActorAssessment {
            profile: ActorProfile::Unknown,
            signals,
            lookup_performed: false,
            lookup_error: None,
        };
    }

    // Skip network calls when `--no-reputation` is set or no token is provided.
    // MR-08: `--dry-run` DOES perform read-only reputation lookups so dry-run reports reflect the
    // real moderation plan (only mutating delete/minimize/block calls are suppressed by dry-run).
    let Some(token) = opts
        .token
        .as_deref()
        .filter(|_| !opts.no_reputation)
    else {
        let profile = if rapid_reply && untrusted {
            ActorProfile::BotLike
        } else if is_contributor {
            signals.push("Prior contributor to this repository (author_association=CONTRIBUTOR).".into());
            ActorProfile::Established
        } else {
            ActorProfile::Unknown
        };
        return ActorAssessment {
            profile,
            signals,
            lookup_performed: false,
            lookup_error: None,
        };
    };

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(REPUTATION_TIMEOUT_SECS)))
        .http_status_as_error(false)
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .provider(ureq::tls::TlsProvider::Rustls)
                .build(),
        )
        .build()
        .new_agent();

    let base = opts.api_base.trim_end_matches('/');
    let login = &event.author_login;

    // 1. `GET /users/{login}`
    let user_url = format!("{base}/users/{login}");
    let user_json = match fetch_github_json(&agent, &user_url, token) {
        Ok(v) => v,
        Err(err) => {
            // Rule 4: API errors degrade gracefully to Unknown (or BotLike if webhook timing alone proves it).
            let profile = if rapid_reply && untrusted {
                ActorProfile::BotLike
            } else if is_contributor {
                ActorProfile::Established
            } else {
                ActorProfile::Unknown
            };
            return ActorAssessment {
                profile,
                signals,
                lookup_performed: true,
                lookup_error: Some(err),
            };
        }
    };

    let now_secs = event
        .created_at
        .as_deref()
        .and_then(parse_rfc3339_epoch_secs)
        .unwrap_or_else(current_unix_secs);

    let created_unix = user_json["created_at"]
        .as_str()
        .and_then(parse_rfc3339_epoch_secs);
    let account_age_days = created_unix.map(|c| ((now_secs - c).max(0)) / 86_400);
    let public_repos = user_json["public_repos"].as_u64().unwrap_or(0);
    let followers = user_json["followers"].as_u64().unwrap_or(0);

    // 2. `GET /users/{login}/events/public?per_page=30`
    let events_url = format!("{base}/users/{login}/events/public?per_page=30");
    let events_val = fetch_github_json(&agent, &events_url, token).ok();

    let mut cross_repo_burst = false;
    let mut foreign_cold_reply = false;
    let mut dormant_then_spike = false;

    if let Some(arr) = events_val.as_ref().and_then(Value::as_array) {
        let current_repo = format!("{}/{}", event.repo_owner, event.repo_name).to_ascii_lowercase();
        let mut recent_comment_repos: HashSet<String> = HashSet::new();
        let mut recent_comment_count = 0usize;
        let mut prior_events_in_current_repo = 0usize;
        let mut events_older_than_24h = 0usize;

        for ev in arr {
            let ev_type = ev["type"].as_str().unwrap_or("");
            let ev_repo = ev["repo"]["name"].as_str().unwrap_or("").to_ascii_lowercase();
            let ev_ts = ev["created_at"].as_str().and_then(parse_rfc3339_epoch_secs);

            if ev_repo == current_repo {
                // Exclude the single event that just triggered this check when timestamps are within 60s
                let is_current_event = ev_ts.is_some_and(|t| (now_secs - t).abs() <= 60);
                if !is_current_event {
                    prior_events_in_current_repo += 1;
                }
            }
            if let Some(ts) = ev_ts {
                if now_secs - ts > 86_400 {
                    events_older_than_24h += 1;
                }
                if matches!(
                    ev_type,
                    "IssueCommentEvent"
                        | "IssuesEvent"
                        | "PullRequestReviewCommentEvent"
                        | "PullRequestReviewEvent"
                ) && (now_secs - ts).abs() <= BURST_WINDOW_SECS
                {
                    recent_comment_count += 1;
                    if !ev_repo.is_empty() {
                        recent_comment_repos.insert(ev_repo);
                    }
                }
            }
        }

        // MR-12: Require >= 5 distinct repos within 15 minutes (an active maintainer/contributor
        // can easily comment across 2 repos in 15 minutes). Also skipped below when external merged PRs exist.
        if recent_comment_count >= 5 && recent_comment_repos.len() >= 5 {
            cross_repo_burst = true;
            signals.push(format!(
                "Cross-repo comment burst: {recent_comment_count} events across {} repos within 15 minutes.",
                recent_comment_repos.len()
            ));
        }
        if untrusted && prior_events_in_current_repo == 0 {
            foreign_cold_reply = true;
            signals.push(format!(
                "No prior public activity in {}/{}.",
                event.repo_owner, event.repo_name
            ));
        }
        if account_age_days.is_some_and(|d| d >= DORMANT_AGE_DAYS)
            && events_older_than_24h == 0
            && !arr.is_empty()
            && arr.len() <= 5
        {
            dormant_then_spike = true;
            signals.push(format!(
                "Aged account ({} days) with zero public activity prior to the last 24h.",
                account_age_days.unwrap_or(0)
            ));
        }
    }

    // 3. `GET /users/{login}/repos?sort=updated&per_page=10`
    let repos_url = format!("{base}/users/{login}/repos?sort=updated&per_page=10");
    let repos_val = fetch_github_json(&agent, &repos_url, token).ok();
    let mut all_dummy_repos = false;

    if let Some(arr) = repos_val.as_ref().and_then(Value::as_array) {
        if !arr.is_empty() {
            let mut dummy_count = 0usize;
            for repo in arr {
                let is_fork = repo["fork"].as_bool().unwrap_or(false);
                let stars = repo["stargazers_count"].as_u64().unwrap_or(0);
                let size = repo["size"].as_u64().unwrap_or(0);
                if stars == 0 && (is_fork || size <= 50) {
                    dummy_count += 1;
                }
            }
            if dummy_count == arr.len() {
                all_dummy_repos = true;
                signals.push(format!(
                    "Owned repositories ({}) are all zero-star forks or tiny repos.",
                    arr.len()
                ));
            }
        }
    }

    // 4. `GET /search/issues?q=author:{login}+-user:{login}+type:pr+is:merged&per_page=1`
    // MR-07: Exclude `-user:{login}` so self-merged PRs on the author's own dummy repos never
    // count toward `Established` standing!
    let search_url = format!(
        "{base}/search/issues?q=author:{login}+-user:{login}+type:pr+is:merged&per_page=1"
    );
    let merged_prs_count = fetch_github_json(&agent, &search_url, token)
        .ok()
        .and_then(|v| v["total_count"].as_u64());

    if let Some(count) = merged_prs_count {
        if count == 0 {
            signals.push("Zero merged pull requests in other users' public repositories.".into());
        } else {
            signals.push(format!("{count} merged pull request(s) in external public repositories."));
        }
    }

    let zero_merged = merged_prs_count == Some(0);
    let new_account = account_age_days.is_some_and(|d| d <= NEW_ACCOUNT_AGE_DAYS);
    if new_account {
        signals.push(format!(
            "New account ({} days old, {public_repos} public repos, {followers} followers).",
            account_age_days.unwrap_or(0)
        ));
    }

    // MR-11: Use `zero_merged` (`== Some(0)`), never `unwrap_or(0)`, so a failed search request
    // does not count against the account.
    // MR-12: Skip cross-repo burst classification for accounts with merged external PRs.
    // MR-07: Remove the 1-star-on-own-repo shortcut to `Established`.
    let has_external_merged_prs = merged_prs_count.is_some_and(|c| c >= 1);
    let profile = if (cross_repo_burst && !has_external_merged_prs)
        || (rapid_reply && untrusted && zero_merged)
        || (dormant_then_spike && zero_merged && untrusted)
        || (new_account && zero_merged && followers == 0 && untrusted)
    {
        ActorProfile::BotLike
    } else if is_contributor
        || merged_prs_count.is_some_and(|c| c >= 3)
        || (account_age_days.is_some_and(|d| d >= ESTABLISHED_AGE_DAYS)
            && (has_external_merged_prs || followers >= 10)
            && !dormant_then_spike)
    {
        ActorProfile::Established
    } else if zero_merged || all_dummy_repos || foreign_cold_reply || new_account {
        ActorProfile::LowHistory
    } else {
        ActorProfile::Unknown
    };

    ActorAssessment {
        profile,
        signals,
        lookup_performed: true,
        lookup_error: None,
    }
}

fn fetch_github_json(agent: &ureq::Agent, url: &str, token: &str) -> Result<Value, String> {
    let resp = agent
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .header("User-Agent", USER_AGENT)
        .header("Authorization", &format!("Bearer {token}"))
        .call()
        .map_err(|e| format!("GET {url} failed: {e}"))?;

    let status = resp.status().as_u16();
    let body = resp
        .into_body()
        .read_to_string()
        .unwrap_or_default();

    if status != 200 {
        return Err(format!("GET {url} returned HTTP {status}"));
    }

    serde_json::from_str(&body).map_err(|e| format!("invalid JSON from {url}: {e}"))
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
