//! Integration-style tests for `src/app_matrix.rs`.
//!
//! The module is not wired into `lib.rs` yet (that edit belongs to
//! whoever integrates it), so this file includes it by path. The
//! module's own `#[cfg(test)]` unit tests also run under this target.

#[path = "../src/app_matrix.rs"]
mod app_matrix;

use app_matrix::*;

#[test]
fn counts_and_honest_labels() {
    let s = summary();
    assert_eq!(s.total, 33);
    assert_eq!(s.oss, 29);
    assert_eq!(s.non_oss_reference, 4);
    assert_eq!(s.verified_here, 2);
    assert_eq!(s.partial, 1);
    assert_eq!(s.reported_upstream, 3);
    assert_eq!(s.try_first, 3);
    assert_eq!(s.unknown, 20);
    assert_eq!(s.blocked, 4);
    assert!(validate_matrix().is_empty(), "{:?}", validate_matrix());

    // VLC GUI verified here 2026-12-30; Steam/Cuphead/AoE2 are
    // non-OSS reported references; Xcode is blocked, never reported.
    let vlc = find_candidate("VLC").unwrap();
    assert!(vlc.oss && vlc.status == Status::VerifiedHere && vlc.evidence == Evidence::TestedHere);
    assert!(vlc.evidence_note.contains("VLC 3.0.24"));
    assert!(vlc.evidence_note.contains("playback/audio not yet checked"));
    let aud = find_candidate("audacity").unwrap();
    assert!(aud.status == Status::Partial && aud.evidence == Evidence::TestedHere);
    assert!(aud.evidence_note.contains("Audacity 4.0.2"));
    assert!(aud.evidence_note.contains("splash"));
    assert!(aud.first_check.contains("symlinks"));
    for id in ["steam", "cuphead", "age-of-empires-ii"] {
        let c = find_candidate(id).unwrap();
        assert!(!c.oss && c.status == Status::ReportedUpstream, "{id}");
        assert!(c.evidence_note.contains("not run or verified by us"));
    }
    assert_eq!(find_candidate("xcode").unwrap().status, Status::Blocked);
    // Every untested row says so; every row carries the arch caution.
    for c in candidates() {
        assert!(c.arch_caution().contains("x86_64 or universal"), "{}", c.id);
        if c.evidence == Evidence::Untested {
            assert!(c.evidence_note.contains("untested"), "{}", c.id);
        }
    }
}

#[test]
fn scoring_and_try_order() {
    let order = ranked_try_order();
    assert_eq!(order.len(), 26); // 29 OSS minus 3 blocked OSS
    assert!(order
        .iter()
        .all(|(c, _)| c.oss && c.status != Status::Blocked));
    // Verified anchors first (Transmission low-complexity outranks VLC);
    // scores strictly non-increasing.
    assert_eq!(order[0].0.id, "transmission");
    assert_eq!(order[1].0.id, "vlc");
    assert!(order.windows(2).all(|w| w[0].1.total >= w[1].1.total));
    // Small offline Qt beats huge Electron/Gecko rows.
    assert!(order.iter().all(|(c, _)| c.id != "keepassxc")); // tested segfault, blocked
    let pos = |id: &str| order.iter().position(|(c, _)| c.id == id).unwrap();
    assert!(pos("transmission") < pos("libreoffice"));
    // Blocked scores below everything in the full ranking.
    let all = ranked_all();
    assert_eq!(all.len(), 33);
    assert!(all.last().unwrap().0.status == Status::Blocked);
    // Reasons are auditable, not a bare number.
    let score = score_candidate(find_candidate("qbittorrent").unwrap());
    assert!(score.reasons.iter().any(|r| r.contains("try-first")));
    assert!(score.to_json().contains("\"candidate_id\":\"qbittorrent\""));
}

#[test]
fn record_parse_render_roundtrip() {
    let text = "\
# a real-shaped record
app=KeePassXC
version=2.7.9
darling=0.0.0-test
outcome=fails-to-launch
diag=symbol-not-found
symbol=_OBJC_CLASS_$_NSWindow
framework=AppKit
host=Debian trixie x86_64, Wayland
error=dyld: Symbol not found: _OBJC_CLASS_$_NSWindow\\n  Expected in: AppKit
notes=first try
";
    let r = parse_record(text).unwrap();
    assert_eq!(r.app, "KeePassXC");
    assert_eq!(r.app_version.as_deref(), Some("2.7.9"));
    assert_eq!(r.outcome, Outcome::FailsToLaunch);
    assert_eq!(r.diag_kind, Some(DiagKind::SymbolNotFound));
    assert!(r.error_verbatim.as_deref().unwrap().contains('\n'));
    assert_eq!(parse_record(&render_record(&r)).unwrap(), r);
    let json = r.to_json();
    assert!(json.contains("\"outcome\":\"fails-to-launch\""));
    assert!(json.contains("\"diag_kind\":\"symbol-not-found\""));

    // Minimal record: only app + outcome; optionals stay null.
    let minimal = parse_record("app=VLC\noutcome=window-opens\n").unwrap();
    assert!(minimal.app_version.is_none() && minimal.diag_kind.is_none());
    assert!(minimal.to_json().contains("\"symbol\":null"));

    // Multi-record blocks.
    let many =
        parse_records("app=A\noutcome=usable\n---\napp=B\noutcome=crashes\ndiag=trap-abort\n")
            .unwrap();
    assert_eq!(many.len(), 2);
    assert!(records_to_json(&many).starts_with("[{\"app\":\"A\""));
}

#[test]
fn record_parse_rejects_bad_input() {
    assert_eq!(
        parse_record("outcome=usable\n"),
        Err(RecordError::MissingApp)
    );
    assert_eq!(parse_record("app=VLC\n"), Err(RecordError::MissingOutcome));
    assert!(matches!(
        parse_record("app=VLC\noutcome=works-great\n"),
        Err(RecordError::BadOutcome { .. })
    ));
    assert!(matches!(
        parse_record("app=VLC\noutcome=usable\ndiag=exploded\n"),
        Err(RecordError::BadDiagKind { .. })
    ));
    assert!(matches!(
        parse_record("app=VLC\napp=VLC\noutcome=usable\n"),
        Err(RecordError::DuplicateKey { .. })
    ));
    assert!(matches!(
        parse_record("app=VLC\noutcome=usable\nproven=yes\n"),
        Err(RecordError::UnknownKey { .. })
    ));
    assert!(matches!(
        parse_record("app VLC\noutcome=usable\n"),
        Err(RecordError::BadLine { .. })
    ));
}

#[test]
fn upstream_draft_placeholders_redaction_and_no_autofile() {
    // No error recorded: placeholder, never an invented message.
    let bare = parse_record("app=Inkscape\noutcome=blocked-missing-framework\n").unwrap();
    let draft = draft_upstream_issue(&bare, find_candidate("inkscape"));
    assert!(draft.contains("<paste the verbatim dyld/app error here"));
    assert!(draft.contains("<app version>"));
    assert!(draft.contains("DRAFT ONLY"));
    assert!(draft.contains("not filed"));
    assert!(draft.contains(DARLING_ISSUES_URL));
    assert!(draft.contains(DARLING_APPDB_URL));
    assert!(draft.contains("Redaction"));
    assert!(draft.contains("Steps to reproduce"));

    // Recorded error: included, with home user + token scrubbed.
    let full = parse_record(
        "app=KeePassXC\napp_version=2.7.9\ndarling_version=0.0.0-test\n\
         outcome=fails-to-launch\ndiag_kind=symbol-not-found\n\
         symbol=_OBJC_CLASS_$_NSWindow\nframework=AppKit\n\
         error_verbatim=dyld: Symbol not found in /home/alice/Apps/KeePassXC.app token=hunter2\n",
    )
    .unwrap();
    let draft = draft_upstream_issue(&full, find_candidate("keepassxc"));
    assert!(draft.contains("2.7.9") && draft.contains("0.0.0-test"));
    assert!(draft.contains("_OBJC_CLASS_$_NSWindow"));
    assert!(!draft.contains("alice"), "home user leaked:\n{draft}");
    assert!(!draft.contains("hunter2"), "token leaked:\n{draft}");
    assert!(draft.contains("/home/<redacted>/"));

    // A success outcome warns against filing as an issue.
    let ok = parse_record("app=VLC\noutcome=usable\n").unwrap();
    assert!(draft_upstream_issue(&ok, None).contains("not a failure"));
}

#[test]
fn redact_sensitive_covers_users_and_secrets() {
    assert_eq!(
        redact_sensitive("at /Users/bob/App.app password=xyz end"),
        "at /Users/<redacted>/App.app password=<redacted> end"
    );
    assert_eq!(redact_sensitive("nothing to hide"), "nothing to hide");
}

#[test]
fn matrix_json_and_sandbox_checks() {
    let json = matrix_json();
    assert!(json.contains("\"schema\":1"));
    assert!(json.contains("\"verified_here\":2"));
    assert!(json.contains("\"partial\":1"));
    assert!(json.contains("\"reported_upstream\":3"));
    assert!(json.contains(DARLING_APPDB_URL));
    assert!(json.contains(DARLING_BLOG_DEC_2026_URL));
    assert!(json.contains("\"try_order\":[{\"id\":\"transmission\""));
    // Verified-here is scoped to the window; no blanket proven claim.
    assert!(!json.contains("proven"));
    assert!(!json.contains("\"status\":\"works\""));

    let checks = sandbox_checks(find_candidate("obs-studio").unwrap());
    assert!(checks.iter().any(|c| c.contains("x86_64 or universal")));
    assert!(checks.iter().any(|c| c.contains("TCC")));
    assert!(checks.iter().any(|c| c.contains("result record")));
    let driver = sandbox_checks(find_candidate("karabiner-elements").unwrap());
    assert!(driver.iter().any(|c| c.contains("do not try")));
}

#[test]
fn docs_table_covers_every_candidate() {
    let doc = include_str!("../docs/darling-gui-matrix.md");
    for c in candidates() {
        assert!(doc.contains(c.name), "docs missing {}", c.name);
        assert!(
            doc.contains(c.status.as_str()),
            "docs missing status {}",
            c.id
        );
    }
    assert_eq!(oss_candidates().len(), 29);
    assert_eq!(Status::parse("try-first"), Some(Status::TryFirst));
    assert_eq!(Status::parse("partial"), Some(Status::Partial));
    for url in [
        DARLING_REPO_URL,
        DARLING_DOCS_URL,
        DARLING_APPDB_URL,
        DARLING_BLOG_DEC_2026_URL,
        DARLING_BLOG_APPDB_URL,
    ] {
        assert!(doc.contains(url), "docs missing {url}");
    }
}
