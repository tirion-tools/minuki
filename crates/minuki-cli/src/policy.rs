//! Unified GitHub Repo Shield policy table: `Verdict × ActorProfile → ModerationPlan`.
//!
//! Hard invariants:
//! - `Clean` is ALWAYS `NoAction` regardless of actor profile (reputation never acts alone).
//! - Maintainers (`OWNER` / `MEMBER` / `COLLABORATOR`) are NEVER auto-moderated or blocked.
//! - `Established` accounts NEVER get auto-deleted or auto-blocked without human review;
//!   an `Alarm` comment is hidden (`MinimizeSpam`) while `Suspicious` reports in the Job Summary.
//! - `Uncertain` ("Couldn't tell") NEVER deletes or blocks, only minimizes for `BotLike`, and
//!   safety-net `PossibleMissedLink` is strictly report-only for every account (including `BotLike`).
//! - `ArchivePasswordLure` (`Suspicious`, `R4`) is report-only (never auto-moderates or blocks).

use libminuki::{Report, RuleId, Severity, Uncertainty, Verdict};

use crate::github::{
    BlockAction, ContentAction, CriticalAction, EventKind, GithubCheckOptions, ModerationPlan,
    ParsedGithubEvent, RAPID_REPLY_THRESHOLD_SECS, is_untrusted_association,
};
use crate::reputation::{ActorAssessment, ActorProfile};

pub fn decide_moderation_plan(
    event: &ParsedGithubEvent,
    report: &Report,
    actor: &ActorAssessment,
    opts: &GithubCheckOptions,
) -> ModerationPlan {
    let mut effective_severity = report.severity;
    let mut behavioral_notes: Vec<String> = actor.signals.clone();

    if let Some(ref err) = actor.lookup_error {
        behavioral_notes.push(format!(
            "Actor reputation lookup degraded to {:?} ({err}).",
            actor.profile
        ));
    }

    let untrusted = is_untrusted_association(&event.author_association);
    let rapid_reply = event
        .reply_latency_secs
        .is_some_and(|s| (0..=RAPID_REPLY_THRESHOLD_SECS).contains(&s));
    let is_archive_lure_only = report.findings.iter().all(|f| f.rule == RuleId::R4)
        && !report.findings.is_empty()
        && report
            .findings
            .iter()
            .any(|f| f.summary.contains("archive password"));

    // Rapid (<90s) untrusted reply carrying an actual remote download-and-execute command (`R3`)
    // escalates `High -> Critical` (archive-password lures stay `High` / `Suspicious` -> minimize only).
    if report.verdict == Verdict::Suspicious
        && rapid_reply
        && untrusted
        && !is_archive_lure_only
        && report.has_rule(RuleId::R3)
    {
        effective_severity = Severity::Critical;
        behavioral_notes.push(
            "Escalated High -> Critical due to rapid reply from untrusted account.".to_string(),
        );
    }

    // 1. Clean: NEVER act regardless of actor reputation.
    if report.verdict == Verdict::Clean {
        return ModerationPlan {
            effective_severity: report.severity,
            actor_profile: actor.profile,
            behavioral_notes,
            content_action: ContentAction::None,
            block_action: BlockAction::None,
        };
    }

    // 2. Maintainer bypass: NEVER auto-moderate or block OWNER / MEMBER / COLLABORATOR.
    if actor.profile == ActorProfile::Maintainer {
        behavioral_notes.push(format!(
            "Maintainer bypass active for author_association={}.",
            event.author_association
        ));
        return ModerationPlan {
            effective_severity,
            actor_profile: actor.profile,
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

    // Never auto-block GitHub's own bots (e.g. dependabot[bot], github-actions[bot]).
    let is_github_bot = event.author_login.ends_with("[bot]");

    // Note ClickFix + R1 combo explicitly for audit clarity.
    if report.has_rule(RuleId::R1) && report.has_rule(RuleId::R4) {
        behavioral_notes.push(
            "Confirmed ClickFix malware bot pattern (obfuscated download-and-exec + Run/PowerShell lure)."
                .to_string(),
        );
    }

    let effective_verdict = if effective_severity == Severity::Critical {
        Verdict::Alarm
    } else {
        report.verdict
    };

    let (content_action, block_action) = match (effective_verdict, actor.profile) {
        // --------------------------------------------------------------------
        // Verdict::Alarm (obfuscated/hidden/ClickFix attack or secret exfil)
        // --------------------------------------------------------------------
        (Verdict::Alarm, ActorProfile::Established) => {
            // MR-07: Good history never leaves an Alarm comment visible — minimize (hide)
            // comments for review, while NEVER auto-deleting or auto-blocking Established accounts.
            let content = match event.event_kind {
                EventKind::IssueComment
                | EventKind::PullRequestReview
                | EventKind::PullRequestReviewComment
                | EventKind::DiscussionComment => ContentAction::MinimizeSpam,
                EventKind::Issue | EventKind::PullRequest | EventKind::Discussion => {
                    ContentAction::None
                }
            };
            behavioral_notes.push(
                "Established account flagged with Alarm — hiding comment for maintainer review without auto-deletion or blocking."
                    .to_string(),
            );
            (content, BlockAction::None)
        }
        (Verdict::Alarm, ActorProfile::BotLike) => {
            let content = alarm_content_action(event.event_kind, opts.critical_action);
            let block = resolve_block_action(event, is_github_bot, opts);
            (content, block)
        }
        (Verdict::Alarm, ActorProfile::LowHistory | ActorProfile::Unknown) => {
            let content = alarm_content_action(event.event_kind, opts.critical_action);
            // If `--block-user` is opted in AND lookup was NOT in an API-error state AND account is
            // LowHistory or untrusted with no lookup error, respect the configured block policy;
            // on API error (`lookup_error.is_some()`), NEVER fail closed into blocking!
            let block = if actor.lookup_error.is_some() {
                behavioral_notes.push(
                    "Skipped user blocking because reputation API lookup failed (fail-open rule)."
                        .to_string(),
                );
                BlockAction::SkipDisabled
            } else {
                resolve_block_action(event, is_github_bot, opts)
            };
            (content, block)
        }

        // --------------------------------------------------------------------
        // Verdict::Suspicious (unobfuscated cradle or archive-password lure)
        // --------------------------------------------------------------------
        (Verdict::Suspicious, _) if is_archive_lure_only => {
            behavioral_notes.push(
                "Archive password lure detected — reporting in Job Summary only (report-only policy)."
                    .to_string(),
            );
            (ContentAction::None, BlockAction::None)
        }
        (Verdict::Suspicious, ActorProfile::Established) => {
            behavioral_notes.push(
                "Established account flagged with Suspicious — reporting for maintainer review only."
                    .to_string(),
            );
            (ContentAction::None, BlockAction::None)
        }
        (Verdict::Suspicious, ActorProfile::BotLike | ActorProfile::LowHistory | ActorProfile::Unknown) => {
            let content = suspicious_content_action(event.event_kind);
            if content == ContentAction::None {
                behavioral_notes.push(
                    "Unobfuscated Suspicious content in issue/PR/discussion — reporting in Job Summary only (never auto-closes or locks without Alarm evidence)."
                        .to_string(),
                );
            } else if actor.profile == ActorProfile::BotLike {
                behavioral_notes.push(
                    "Bot-like account posted Suspicious content — minimized for review (consider blocking in org settings)."
                        .to_string(),
                );
            }
            (content, BlockAction::None)
        }

        // --------------------------------------------------------------------
        // Verdict::Uncertain ("Couldn't tell" — parse/eval limit or unreadable blob)
        // --------------------------------------------------------------------
        (Verdict::Uncertain, _)
            if !report.uncertainties.is_empty()
                && report
                    .uncertainties
                    .iter()
                    .all(|u| matches!(u, Uncertainty::PossibleMissedLink)) =>
        {
            behavioral_notes.push(
                "Safety-net possible missed link — report-only for all accounts (never auto-moderates)."
                    .to_string(),
            );
            (ContentAction::None, BlockAction::None)
        }
        (Verdict::Uncertain, ActorProfile::BotLike) => {
            let content = match event.event_kind {
                EventKind::IssueComment
                | EventKind::PullRequestReview
                | EventKind::PullRequestReviewComment
                | EventKind::DiscussionComment => ContentAction::MinimizeSpam,
                EventKind::Issue | EventKind::PullRequest | EventKind::Discussion => {
                    ContentAction::None
                }
            };
            behavioral_notes.push(
                "Uncertain inspection on BotLike account — minimized for review only (never auto-deleted or blocked)."
                    .to_string(),
            );
            (content, BlockAction::None)
        }
        (Verdict::Uncertain, _) => {
            behavioral_notes.push(
                "Uncertain inspection — reporting in Job Summary only (never auto-moderates alone)."
                    .to_string(),
            );
            (ContentAction::None, BlockAction::None)
        }

        // Unreachable (`Clean` and `Maintainer` handled above)
        (Verdict::Clean, _) | (_, ActorProfile::Maintainer) => {
            (ContentAction::None, BlockAction::None)
        }
    };

    ModerationPlan {
        effective_severity,
        actor_profile: actor.profile,
        behavioral_notes,
        content_action,
        block_action,
    }
}

fn alarm_content_action(kind: EventKind, critical_action: CriticalAction) -> ContentAction {
    match kind {
        EventKind::Issue => ContentAction::CloseAndLockIssue,
        EventKind::PullRequest => ContentAction::CloseAndLockPullRequest,
        EventKind::Discussion => ContentAction::CloseAndLockDiscussion,
        // GitHub has no REST delete endpoint for submitted PR review bodies, so minimize via GraphQL.
        EventKind::PullRequestReview => ContentAction::MinimizeSpam,
        EventKind::IssueComment
        | EventKind::PullRequestReviewComment
        | EventKind::DiscussionComment => match critical_action {
            CriticalAction::Delete => ContentAction::DeleteComment,
            CriticalAction::Minimize => ContentAction::MinimizeSpam,
        },
    }
}

fn suspicious_content_action(kind: EventKind) -> ContentAction {
    match kind {
        // MR-38: Never auto-close & lock a user's newly opened issue/PR/discussion on unobfuscated
        // Suspicious content (e.g. a bug report quoting a project's own installer). Only `Alarm`
        // (obfuscated/hidden/ClickFix/exfil) issues auto-close & lock.
        EventKind::Issue | EventKind::PullRequest | EventKind::Discussion => ContentAction::None,
        EventKind::IssueComment
        | EventKind::PullRequestReview
        | EventKind::PullRequestReviewComment
        | EventKind::DiscussionComment => ContentAction::MinimizeSpam,
    }
}

fn resolve_block_action(
    event: &ParsedGithubEvent,
    is_github_bot: bool,
    opts: &GithubCheckOptions,
) -> BlockAction {
    if !opts.block_user || is_github_bot || event.author_login.is_empty() {
        BlockAction::SkipDisabled
    } else if event.author_association == "CONTRIBUTOR" && !opts.block_contributors {
        BlockAction::SkipContributor
    } else {
        BlockAction::BlockUser
    }
}
