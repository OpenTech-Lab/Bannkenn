use super::{
    apply_containment_setup, invalid_containment_paths, is_cloudflare_response,
    is_https_plain_http_mismatch_error, normalize_behavior_reason_category,
    parse_containment_path_list, should_suppress_behavior_event, BehaviorEventDeduper, Cli,
    Commands, ContainmentConfig, HttpProbeResult,
};
use super::{enqueue_outbox, init_containment_base, server_client, validate_run_config};
use crate::config::AgentConfig;
use crate::config::TrustPolicyVisibility;
use crate::ebpf::events::{BehaviorEvent, BehaviorLevel, FileOperationCounts, ProcessTrustClass};
use crate::outbox::{Outbox, OutboxPayload};
use chrono::Utc;
use clap::Parser;
use reqwest::StatusCode;
use std::sync::Arc;
use std::{thread, time::Duration};
use tokio::sync::{Mutex, Notify};

#[test]
fn plain_http_on_https_error_is_detected() {
    let err = anyhow::anyhow!(
        "error trying to connect: received corrupt message of type InvalidContentType"
    );
    assert!(is_https_plain_http_mismatch_error(&err));
}

#[test]
fn unrelated_tls_error_is_not_classified_as_plain_http_mismatch() {
    let err = anyhow::anyhow!("certificate verify failed: UnknownIssuer");
    assert!(!is_https_plain_http_mismatch_error(&err));
}

#[test]
fn connecttest_command_parses() {
    let cli = Cli::parse_from(["bannkenn-agent", "connecttest"]);
    assert!(matches!(cli.command, Some(Commands::ConnectTest)));
}

#[test]
fn update_command_parses_configure_containment_flag() {
    let cli = Cli::parse_from(["bannkenn-agent", "update", "--configure-containment"]);
    assert!(matches!(
        cli.command,
        Some(Commands::Update {
            configure_containment: true,
            ..
        })
    ));
}

#[test]
fn cloudflare_probe_is_detected() {
    let probe = HttpProbeResult {
        status: StatusCode::FORBIDDEN,
        server_header: Some("cloudflare".to_string()),
        cf_ray: Some("88e4ec9ec8c8e123-NRT".to_string()),
        content_type: Some("text/html".to_string()),
        body_preview: Some("Access denied".to_string()),
    };

    assert!(is_cloudflare_response(&probe));
}

#[test]
fn containment_path_parser_trims_and_deduplicates() {
    assert_eq!(
        parse_containment_path_list(" /srv/data , /var/www , /srv/data "),
        vec!["/srv/data".to_string(), "/var/www".to_string()]
    );
}

#[test]
fn relative_containment_paths_are_rejected() {
    assert_eq!(
        invalid_containment_paths(&[
            "/srv/data".to_string(),
            "relative/path".to_string(),
            "../tmp".to_string()
        ]),
        vec!["relative/path".to_string(), "../tmp".to_string()]
    );
}

#[test]
fn containment_setup_enables_dry_run_with_prompted_paths() {
    let mut containment = ContainmentConfig::default();
    apply_containment_setup(
        &mut containment,
        vec!["/srv/data".to_string()],
        vec!["/srv/data".to_string(), "/srv/backups".to_string()],
    );

    assert!(containment.enabled);
    assert!(containment.dry_run);
    assert_eq!(containment.watch_paths, vec!["/srv/data".to_string()]);
    assert_eq!(
        containment.protected_paths,
        vec!["/srv/data".to_string(), "/srv/backups".to_string()]
    );
}

fn behavior_event(score: u32, reasons: &[&str]) -> BehaviorEvent {
    BehaviorEvent {
        timestamp: Utc::now(),
        source: "userspace_polling".to_string(),
        watched_root: "/srv/data".to_string(),
        pid: Some(42),
        parent_pid: Some(1),
        uid: Some(1000),
        gid: Some(1000),
        service_unit: Some("backup.service".to_string()),
        first_seen_at: Some(Utc::now()),
        trust_class: Some(ProcessTrustClass::AllowedLocal),
        trust_policy_name: None,
        maintenance_activity: None,
        trust_policy_visibility: Default::default(),
        package_name: None,
        package_manager: None,
        process_name: Some("python3".to_string()),
        exe_path: Some("/usr/bin/python3".to_string()),
        command_line: Some("python3 encrypt.py".to_string()),
        parent_process_name: Some("systemd".to_string()),
        parent_command_line: Some("systemd".to_string()),
        parent_chain: Vec::new(),
        container_runtime: None,
        container_id: None,
        container_image: None,
        orchestrator: Default::default(),
        container_mounts: Vec::new(),
        correlation_hits: 3,
        file_ops: FileOperationCounts {
            renamed: 4,
            ..Default::default()
        },
        touched_paths: vec!["/srv/data/a.txt".to_string()],
        protected_paths_touched: Vec::new(),
        bytes_written: 0,
        io_rate_bytes_per_sec: 0,
        score,
        reasons: reasons.iter().map(|reason| (*reason).to_string()).collect(),
        level: BehaviorLevel::Suspicious,
    }
}

#[test]
fn behavior_reason_normalization_collapses_variable_suffixes() {
    assert_eq!(
        normalize_behavior_reason_category("rename burst x11"),
        "rename burst"
    );
    assert_eq!(
        normalize_behavior_reason_category("write throughput 8192B/s"),
        "write throughput"
    );
}

#[test]
fn behavior_event_deduper_suppresses_duplicate_reason_categories_within_window() {
    let mut deduper = BehaviorEventDeduper::new(Duration::from_millis(50));
    let first = behavior_event(61, &["rename burst x4", "write throughput 4096B/s"]);
    let second = behavior_event(64, &["rename burst x7", "write throughput 8192B/s"]);

    assert!(deduper.should_report(&first));
    assert!(!deduper.should_report(&second));
}

#[test]
fn behavior_event_deduper_reopens_after_window_expires() {
    let mut deduper = BehaviorEventDeduper::new(Duration::from_millis(5));
    let event = behavior_event(61, &["rename burst x4"]);

    assert!(deduper.should_report(&event));
    thread::sleep(Duration::from_millis(10));
    assert!(deduper.should_report(&event));
}

#[test]
fn hidden_trust_policy_suppresses_behavior_event_reporting() {
    let mut event = behavior_event(61, &["rename burst x4"]);
    event.trust_policy_name = Some("backup-window".to_string());
    event.trust_policy_visibility = TrustPolicyVisibility::Hidden;
    assert!(should_suppress_behavior_event(&event));

    event.trust_policy_visibility = TrustPolicyVisibility::Visible;
    assert!(!should_suppress_behavior_event(&event));
}

fn server_config(server_url: &str, jwt_token: &str) -> AgentConfig {
    AgentConfig {
        server_url: server_url.to_string(),
        jwt_token: jwt_token.to_string(),
        ..AgentConfig::default()
    }
}

fn sample_telemetry() -> OutboxPayload {
    OutboxPayload::Telemetry {
        ip: "203.0.113.10".to_string(),
        reason: "Invalid SSH user".to_string(),
        level: "alert".to_string(),
        log_path: Some("/var/log/auth.log".to_string()),
        timestamp: None,
    }
}

#[test]
fn local_only_config_runs_without_registration_or_server_clients() {
    let config = server_config("", "");
    assert!(validate_run_config(&config).is_ok());
    assert!(server_client(&config).unwrap().is_none());

    let blank = server_config("  ", "");
    assert!(validate_run_config(&blank).is_ok());
    assert!(server_client(&blank).unwrap().is_none());
}

#[test]
fn server_config_still_requires_a_registration_token() {
    let unregistered = server_config("https://dashboard.example:3022", "");
    assert!(validate_run_config(&unregistered).is_err());

    let registered = server_config("https://dashboard.example:3022", "token");
    assert!(validate_run_config(&registered).is_ok());
    assert!(server_client(&registered).unwrap().is_some());
}

#[tokio::test]
async fn enqueue_outbox_is_a_no_op_without_an_outbox() {
    let notify = Arc::new(Notify::new());
    // Local-only mode: no outbox exists, so nothing is queued and nothing is notified.
    enqueue_outbox(&None, sample_telemetry(), &notify).await;
    let notified = tokio::time::timeout(Duration::from_millis(20), notify.notified()).await;
    assert!(notified.is_err());

    // With a dashboard the same call persists the report.
    let dir = std::env::temp_dir().join(format!("bannkenn-outbox-{}", uuid::Uuid::new_v4()));
    let path = dir.join("outbox.toml");
    let outbox = Some(Arc::new(Mutex::new(Outbox::load(path.clone()))));
    enqueue_outbox(&outbox, sample_telemetry(), &notify).await;
    assert!(path.exists());
    assert_eq!(outbox.as_ref().unwrap().lock().await.len(), 1);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn init_keeps_an_existing_ebpf_false_and_otherwise_uses_defaults() {
    assert!(init_containment_base(None).ebpf);
    assert!(init_containment_base(Some(&AgentConfig::default())).ebpf);

    let mut existing = server_config("", "");
    existing.containment = Some(ContainmentConfig {
        enabled: true,
        ebpf: false,
        watch_paths: vec!["/srv/data".to_string()],
        ..ContainmentConfig::default()
    });
    let base = init_containment_base(Some(&existing));
    assert!(!base.ebpf);
    // Only `ebpf` is carried over; init still starts the rest from defaults.
    assert_eq!(
        base,
        ContainmentConfig {
            ebpf: false,
            ..ContainmentConfig::default()
        }
    );

    // The interactive containment prompt keeps it too.
    let mut prompted = base;
    apply_containment_setup(
        &mut prompted,
        vec!["/srv/data".to_string()],
        vec!["/srv/data".to_string()],
    );
    assert!(prompted.enabled);
    assert!(!prompted.ebpf);
}
