use std::collections::HashSet;
use std::time::{Duration, Instant};

use super::{
    DialLogClassification, PLANNED_CLOSE_WINDOW, RELAY_DUPLICATE_WINDOW, SessionStormTracker,
    classify_mihomo_dial_log, extract_dial_failure_endpoint,
};

const RELAY: &str = "198.51.100.27:443";
const RELAY_READ_CLOSE: &str =
    "read tcp 192.0.2.26:51017->198.51.100.27:443: use of closed network connection";
const RELAY_WRITE_CLOSE: &str =
    "write tcp 192.0.2.26:51017->198.51.100.27:443: use of closed network connection";

#[test]
fn extracts_innermost_transport_peer() {
    for (line, expected) in [
        (
            "dial TCP4 Relay.Example.Test:443: connect: i/o timeout",
            "relay.example.test:443",
        ),
        (
            "dial udp6 192.0.2.26:51208->[2001:0DB8:0:0:0:0:0:27]:443: i/o timeout",
            "[2001:db8::27]:443",
        ),
        (
            "read tcp6 [2001:db8::11]:53731->[2001:db8::28]:443: read: connection reset by peer",
            "[2001:db8::28]:443",
        ),
        (
            "dial tcp 203.0.113.23:9443: handshake: write tcp4 (192.0.2.26:51017 -> 198.51.100.27:443): use of closed network connection",
            RELAY,
        ),
        (
            "dial udp4 203.0.113.26:8443: read udp4 192.0.2.26:56413->198.51.100.54:8443: i/o timeout",
            "198.51.100.54:8443",
        ),
        (
            "write udp [2001:db8::11]:54847->[2001:db8::53]:8443: write: no route to host",
            "[2001:db8::53]:8443",
        ),
        (RELAY_READ_CLOSE, RELAY),
        (RELAY_WRITE_CLOSE, RELAY),
    ] {
        assert_eq!(
            extract_dial_failure_endpoint(" WARN ", line).as_deref(),
            Some(expected),
            "{line}"
        );
    }
}

#[test]
fn rejects_unproven_peers_and_nonfailure_noise() {
    for line in [
        "predial tcp 198.51.100.27:443: i/o timeout",
        "read udp 198.51.100.27:443: i/o timeout",
        "write tcp 198.51.100.27:443->: i/o timeout",
        "read tcp 192.0.2.26:51017->198.51.100.27:70000: i/o timeout",
        "dial tcp relay.example.test:0: i/o timeout",
        "dial tcp [relay.example.test]:443: i/o timeout",
        "dial tcp 198.51.100.27:443: context canceled",
        "dial tcp 198.51.100.27:443: operation was cancelled",
        "dial tcp 198.19.2.4:443: connection refused",
        "dial tcp 127.0.2.3:443: connection refused",
        "dial tcp 198.51.100.27:443: read tcp 192.0.2.26:51017->[::ffff:10.8.0.2]:443: i/o timeout",
        "dial tcp 198.51.100.27:443: read tcp [fe80::1%12]:53731->[fe80::2%12]:443: i/o timeout",
        "dial tcp 198.51.100.27:443: read udp4 missing-peer: i/o timeout",
        "dial tcp: lookup relay.example.test on 198.51.100.27:443: read udp 192.0.2.26:56143->198.51.100.27:443: i/o timeout",
        "outer i/o timeout: read tcp 192.0.2.26:51017->198.51.100.27:443: invalid argument",
    ] {
        assert_eq!(
            extract_dial_failure_endpoint("warning", line),
            None,
            "{line}"
        );
    }
    let app_line = format!("{} {RELAY_READ_CLOSE}", crate::app_log::APP_EVENT_PREFIX);
    assert_eq!(extract_dial_failure_endpoint("error", &app_line), None);
    assert_eq!(
        extract_dial_failure_endpoint("info", RELAY_READ_CLOSE),
        None
    );
}

#[test]
fn only_a_second_independent_io_error_authorizes_stale_session_review() {
    let mut tracker = SessionStormTracker::new();
    let now = Instant::now();
    tracker.set_known_relay_endpoints(HashSet::from([RELAY.to_string()]));
    let first = tracker
        .observe_log_with_relay("error", RELAY_READ_CLOSE, now)
        .1
        .unwrap();
    let later = tracker
        .observe_log_with_relay("warning", RELAY_WRITE_CLOSE, now + Duration::from_secs(1))
        .1
        .unwrap();
    assert!(!first.repeated_io);
    assert!(later.repeated_io);
}

#[test]
fn plain_transport_dial_is_not_a_proxy_group() {
    assert_eq!(
        classify_mihomo_dial_log("error", "dial tcp 198.51.100.27:443: i/o timeout"),
        DialLogClassification::Ignore
    );
    assert_eq!(
        classify_mihomo_dial_log(
            "error",
            "[TCP] dial tcp (match Match/) 198.18.0.1:52906 --> app.example.test:443 error: i/o timeout"
        ),
        DialLogClassification::ProxyGroupSessionError {
            group_name: "tcp".to_string(),
        }
    );
}

#[test]
fn tracks_only_known_remote_peers_and_coalesces_read_write_repeats() {
    let mut tracker = SessionStormTracker::new();
    let now = Instant::now();
    tracker.set_known_relay_endpoints(HashSet::from([
        RELAY.to_string(),
        "203.0.113.27:443".to_string(),
    ]));

    let (_, alert) = tracker.observe_log_with_relay("warning", RELAY_READ_CLOSE, now);
    let alert = alert.expect("first transport error must wake the relay guard");
    assert_eq!(alert.endpoint, RELAY);
    assert_eq!(alert.error_count, 1);
    assert!(!alert.repeated_io);
    let repeat_at = now + Duration::from_millis(20);
    assert!(
        tracker
            .observe_log_with_relay("error", RELAY_WRITE_CLOSE, repeat_at)
            .1
            .is_none()
    );
    assert!(
        tracker
            .observe_log_with_relay(
                "warning",
                "write tcp 198.51.100.27:443->203.0.113.98:443: connection reset by peer",
                repeat_at,
            )
            .1
            .is_none()
    );

    let other = tracker
        .observe_log_with_relay(
            "warning",
            "write tcp 192.0.2.26:51018->203.0.113.27:443: connection reset by peer",
            repeat_at,
        )
        .1
        .expect("a distinct relay is not deduplicated");
    assert_eq!(other.endpoint, "203.0.113.27:443");
    assert_eq!(other.error_count, 1);

    let dial = "dial tcp 198.51.100.27:443: connect: i/o timeout";
    let (_, dial_alert) = tracker.observe_log_with_relay("warn", dial, repeat_at);
    assert_eq!(
        dial_alert
            .expect("IO repeats must not mask a dial")
            .error_count,
        2
    );
    assert!(
        tracker
            .observe_log_with_relay("warn", dial, repeat_at)
            .1
            .is_none()
    );

    let (_, after_window) =
        tracker.observe_log_with_relay("warning", RELAY_WRITE_CLOSE, now + RELAY_DUPLICATE_WINDOW);
    assert_eq!(after_window.expect("short window elapsed").error_count, 3);
}

#[test]
fn planned_close_skips_group_direct_and_relay_windows_without_clearing_existing_alerts() {
    let mut tracker = SessionStormTracker::new();
    let now = Instant::now();
    tracker.set_known_relay_endpoints(HashSet::from([RELAY.to_string()]));
    let prior = "dial tcp 198.51.100.27:443: connection refused";
    assert!(
        tracker
            .observe_log_with_relay("warning", prior, now)
            .1
            .is_some()
    );
    tracker.suppress_planned_closes(now);

    let group_close = format!(
        "[TCP] dial Relay Pool (match Match/) 198.18.0.1:51703 --> app.example.test:443 error: {RELAY_WRITE_CLOSE}"
    );
    let direct_close = format!(
        "[TCP] dial DIRECT 198.18.0.1:51704 --> app.example.test:443 error: {RELAY_READ_CLOSE}"
    );
    let pipe_close = "[TCP] dial Relay Pool (match Match/) 198.18.0.1:51703 --> app.example.test:443 error: io: read/write on closed pipe";
    for line in [
        group_close.as_str(),
        direct_close.as_str(),
        pipe_close,
        RELAY_READ_CLOSE,
    ] {
        let (storm, relay) = tracker.observe_log_with_relay("warning", line, now);
        assert!(storm.is_none() && relay.is_none(), "{line}");
    }
    assert!(tracker.direct_errors.is_empty());
    assert!(tracker.group_errors.is_empty());
    assert_eq!(
        tracker.drain_pending_relay_dial_alerts(now)[RELAY].error_count,
        1
    );

    let (_, resumed) =
        tracker.observe_log_with_relay("warning", &group_close, now + PLANNED_CLOSE_WINDOW);
    assert_eq!(
        resumed
            .expect("closure after grace is still a hint")
            .error_count,
        2
    );
    assert_eq!(tracker.group_errors["Relay Pool"].len(), 1);
}

#[test]
fn planned_close_does_not_hide_genuine_dial_or_nonclose_io_errors() {
    let mut tracker = SessionStormTracker::new();
    let now = Instant::now();
    tracker.set_known_relay_endpoints(HashSet::from([RELAY.to_string()]));
    tracker.suppress_planned_closes(now);

    let dial = "dial tcp 198.51.100.27:443: use of closed network connection";
    assert!(
        tracker
            .observe_log_with_relay("warning", dial, now)
            .1
            .is_some()
    );
    let reset = "read tcp 192.0.2.26:51017->198.51.100.27:443: read: connection reset by peer";
    assert!(
        tracker
            .observe_log_with_relay("warning", reset, now)
            .1
            .is_some()
    );
}

#[test]
fn v0326_early_preaccel_suspect_dedups_client_sources_without_emitting_storm_alert() {
    let mut tracker = SessionStormTracker::new();
    let t0 = Instant::now();
    let line = |port: u16| {
        format!(
            "[TCP] dial Group-A (match Match/) 127.0.0.1:{port} --> api.example.test:443 error: dial tcp 198.51.100.99:443: i/o timeout"
        )
    };

    // 1. 4 errors from the SAME client source port within 60s must NOT trigger early suspect.
    for i in 0..4 {
        let (storm, relay, early) = tracker.observe_log_with_signals(
            "warning",
            &line(52001),
            t0 + Duration::from_secs(i * 5),
        );
        assert!(storm.is_none() && relay.is_none() && early.is_none());
    }

    // 2. 3 additional distinct client ports (total 4 distinct sources within 60s) trigger
    //    `early_suspect_group` WITHOUT emitting any `SessionStormAlert`.
    for (idx, port) in [52002u16, 52003, 52004].into_iter().enumerate() {
        let (storm, relay, early) = tracker.observe_log_with_signals(
            "warning",
            &line(port),
            t0 + Duration::from_secs(20 + idx as u64 * 4),
        );
        assert!(storm.is_none() && relay.is_none());
        if idx < 2 {
            assert!(early.is_none());
        } else {
            assert_eq!(early.as_deref(), Some("Group-A"));
        }
    }
    assert!(
        tracker.drain_pending_alerts(t0 + Duration::from_secs(30)).is_empty(),
        "early preaccel suspect must NEVER enqueue a SessionStormAlert"
    );

    // 3. Independent 90s per-group cooldown suppresses immediate re-trigger.
    for (idx, port) in [52010u16, 52011, 52012, 52013].into_iter().enumerate() {
        let (_, _, early) = tracker.observe_log_with_signals(
            "warning",
            &line(port),
            t0 + Duration::from_secs(50 + idx as u64 * 2),
        );
        assert!(early.is_none(), "must respect 90s early-suspect cooldown");
    }

    // 4. After 90s cooldown elapses (and outside sustained 180s storm window), distinct sources
    //    can wake early suspect again; planned close suppression blocks close lines cleanly.
    let t_later = t0 + Duration::from_secs(260);
    tracker.suppress_planned_closes(t_later);
    let close_line = "[TCP] dial Group-A (match Match/) 127.0.0.1:53001 --> api.example.test:443 error: io: read/write on closed pipe";
    let (s_closed, r_closed, e_closed) =
        tracker.observe_log_with_signals("warning", close_line, t_later);
    assert!(s_closed.is_none() && r_closed.is_none() && e_closed.is_none());
}
