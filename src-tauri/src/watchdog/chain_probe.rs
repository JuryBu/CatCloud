use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

use catcloud_core::core_adapter::binary_resolver::resolve_mihomo_binary;
use catcloud_core::models::{PreAccelRelay, ProxyNode};
use catcloud_core::probe::isolated_runner::{
    ISOLATED_BIND_HOST, IsolatedProbeCore, IsolatedProbePath, IsolatedRouteBinding,
    build_direct_no_proxy_client,
};
use reqwest::{Client, StatusCode};
use serde_json::Value;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};

use crate::commands::AppState;

use super::{WATCHDOG_PROBE_PRIMARY_URL, WATCHDOG_PROBE_SECONDARY_URL};

const FULL_SOURCE_TIMEOUT: Duration = Duration::from_millis(1800);
const MIN_SOURCE_TIMEOUT: Duration = Duration::from_millis(750);
const CONTROLLER_REPLY_RESERVE: Duration = Duration::from_millis(300);
const CLEANUP_RESERVE: Duration = Duration::from_millis(150);

#[cfg(test)]
pub(super) const FULL_WINDOW_MIN_REMAINING: Duration = Duration::from_millis(
    FULL_SOURCE_TIMEOUT.as_millis() as u64 + CONTROLLER_REPLY_RESERVE.as_millis() as u64,
);

#[cfg(test)]
pub(super) const PROBE_CLEANUP_RESERVE: Duration = CLEANUP_RESERVE;

#[cfg(test)]
pub(super) fn has_full_sample_window(remaining: Duration) -> bool {
    sample_window(remaining).is_some_and(|window| window.full)
}

#[derive(Clone)]
pub(super) struct ProbePath {
    pub key: String,
    pub cloud: Option<PreAccelRelay>,
    pub front: Option<ProxyNode>,
    pub landing: ProxyNode,
}

#[derive(Debug, Clone)]
pub(super) struct PathObservation {
    pub key: String,
    pub verified_route: bool,
    pub both_ok: Option<bool>,
    pub delay_ms: Option<u64>,
}

/// Samples explicit paths in input order without changing the running core.
/// The caller must not hold the configuration transition lock.
pub(super) async fn compare_paths(
    st: &AppState,
    paths: Vec<ProbePath>,
    deadline: Instant,
) -> Vec<PathObservation> {
    compare_paths_detailed_with_preempt(st, paths, deadline, true)
        .await
        .0
}

/// Same as [`compare_paths`], additionally reporting `true` when the isolated probe lock was busy
/// so callers avoid burning retry cooldowns or mistaking lock contention for a routing verdict.
/// Routine periodic checks pass `preempt_pool_maintenance = false` so they yield politely to an
/// in-flight domestic relay speed recovery check instead of repeatedly cancelling it.
pub(super) async fn compare_paths_detailed_with_preempt(
    st: &AppState,
    paths: Vec<ProbePath>,
    deadline: Instant,
    preempt_pool_maintenance: bool,
) -> (Vec<PathObservation>, bool) {
    let (mut observations, paths): (Vec<_>, Vec<_>) = paths
        .into_iter()
        .map(|path| {
            (
                PathObservation {
                    key: path.key,
                    verified_route: false,
                    both_ok: None,
                    delay_ms: None,
                },
                IsolatedProbePath {
                    cloud: path.cloud,
                    front: path.front,
                    landing: path.landing,
                },
            )
        })
        .unzip();
    let Some(sample_by) = deadline.checked_sub(CLEANUP_RESERVE) else {
        return (observations, false);
    };
    if paths.is_empty() || sample_window(time_left(sample_by)).is_none() {
        return (observations, false);
    }
    // Only preempt low-priority background pool maintenance for urgent/forced checks; routine
    // periodic E2E checks yield to an in-flight relay speed benchmark to avoid killing recovery.
    let signaled_pool_maintenance = if preempt_pool_maintenance {
        st.cancel_in_flight_pool_maintenance()
    } else {
        false
    };
    let iso_guard = match st.isolated_probe_lock.try_lock() {
        Ok(guard) => guard,
        Err(_) if signaled_pool_maintenance => {
            // ONLY wait (<= 800ms, strictly inside `sample_by`) when we actually signaled an
            // in-flight `pool_maintenance` task to shut down and release the lock; if the lock is
            // held by a manual speed test, `account_guard`, or non-preemptible caller, return
            // `Busy` immediately without stalling.
            let wait_cap = time_left(sample_by).min(Duration::from_millis(800));
            if wait_cap.is_zero() {
                return (observations, true);
            }
            match tokio::time::timeout(wait_cap, st.isolated_probe_lock.lock()).await {
                Ok(guard) => guard,
                Err(_) => return (observations, true),
            }
        }
        Err(_) => return (observations, true),
    };
    if st.shutting_down.load(Ordering::SeqCst) || st.probe_running.load(Ordering::SeqCst) {
        return (observations, true);
    }
    let Some(mihomo_bin) = probe_binary(st, sample_by).await else {
        return (observations, false);
    };
    let Ok(ipv6) = st.config.try_read().map(|cfg| cfg.core_ipv6) else {
        return (observations, true);
    };
    if sample_window(time_left(sample_by)).is_none() {
        return (observations, false);
    }

    let Ok((core, binding, names)) = IsolatedProbeCore::spawn_for_chain_tri_attribution(
        &mihomo_bin,
        &std::env::temp_dir(),
        &st.job_guard,
        paths,
        ipv6,
        sample_by,
    )
    .await
    else {
        return (observations, false);
    };
    let verified_route = matches!(binding, IsolatedRouteBinding::PhysicalInterface(_));
    if let Some(window) = sample_window(time_left(sample_by)) {
        if let Ok(client) =
            build_direct_no_proxy_client(window.timeout + CONTROLLER_REPLY_RESERVE, false, None)
        {
            let controller_port = core.controller_port();
            let mut probes = JoinSet::new();
            for (index, name) in names.into_iter().enumerate() {
                let Some(name) = name else {
                    continue;
                };
                observations[index].verified_route = verified_route;
                let client = client.clone();
                let secret = core.secret().to_owned();
                probes.spawn(async move {
                    let url =
                        format!("http://{ISOLATED_BIND_HOST}:{controller_port}/proxies/{name}");
                    (index, compare_sources(&client, &url, &secret, window).await)
                });
            }
            while let Ok(Some(result)) = timeout_at(sample_by, probes.join_next()).await {
                if Instant::now() >= sample_by {
                    break;
                }
                if let Ok((index, (both_ok, delay_ms))) = result {
                    observations[index].both_ok = both_ok;
                    observations[index].delay_ms = delay_ms;
                }
            }
        }
    }
    let _ = timeout_at(deadline, core.shutdown()).await;
    drop(iso_guard);
    (observations, false)
}

async fn probe_binary(st: &AppState, deadline: Instant) -> Option<PathBuf> {
    let cached = st
        .cached_runtime
        .try_read()
        .ok()
        .and_then(|runtime| runtime.binary_path.clone());
    if cached.is_some() {
        return cached;
    }

    let cfg = st
        .config
        .try_read()
        .ok()
        .map(|cfg| std::sync::Arc::clone(&cfg))?;
    let paths = st.paths.clone();
    let candidates: Vec<_> = st
        .resource_dir
        .try_read()
        .ok()
        .and_then(|resource_dir| resource_dir.clone())
        .into_iter()
        .collect();
    let result = timeout_at(
        deadline,
        tokio::task::spawn_blocking(move || {
            resolve_mihomo_binary(&cfg, &paths, &candidates, false)
        }),
    )
    .await
    .ok()?
    .ok()?
    .ok()?;
    result.path
}

#[derive(Clone, Copy)]
struct SampleWindow {
    timeout: Duration,
    full: bool,
}

fn time_left(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

fn sample_window(remaining: Duration) -> Option<SampleWindow> {
    let available = remaining.checked_sub(CONTROLLER_REPLY_RESERVE)?;
    (available >= MIN_SOURCE_TIMEOUT).then_some(SampleWindow {
        timeout: available.min(FULL_SOURCE_TIMEOUT),
        full: available >= FULL_SOURCE_TIMEOUT,
    })
}

#[derive(Clone, Copy)]
enum SourceReply {
    Delay(u64),
    Failed,
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LiveControlProbeOutcome {
    HealthyOrNotDualFailed,
    DualFailed,
    Missing,
}

pub(super) async fn live_control_status(
    client: &Client,
    proxy_url: &str,
    secret: &str,
    deadline: Instant,
) -> LiveControlProbeOutcome {
    let Some(window) = sample_window(time_left(deadline)) else {
        return LiveControlProbeOutcome::Missing;
    };
    match timeout_at(deadline, compare_sources(client, proxy_url, secret, window)).await {
        Ok((Some(false), _)) => LiveControlProbeOutcome::DualFailed,
        Ok((Some(true), _)) => LiveControlProbeOutcome::HealthyOrNotDualFailed,
        Ok((None, _)) | Err(_) => LiveControlProbeOutcome::Missing,
    }
}

async fn compare_sources(
    client: &Client,
    proxy_url: &str,
    secret: &str,
    window: SampleWindow,
) -> (Option<bool>, Option<u64>) {
    let delay_url = format!("{proxy_url}/delay");
    let (primary, secondary) = tokio::join!(
        probe_source(
            client,
            &delay_url,
            secret,
            WATCHDOG_PROBE_PRIMARY_URL,
            window
        ),
        probe_source(
            client,
            &delay_url,
            secret,
            WATCHDOG_PROBE_SECONDARY_URL,
            window
        ),
    );
    let extra =
        if matches!(primary, SourceReply::Delay(_)) || matches!(secondary, SourceReply::Delay(_)) {
            probe_status_history(client, proxy_url, secret).await
        } else {
            None
        };
    combine_sources(
        confirm_expected_status(primary, extra.as_ref(), WATCHDOG_PROBE_PRIMARY_URL),
        confirm_expected_status(secondary, extra.as_ref(), WATCHDOG_PROBE_SECONDARY_URL),
    )
}

async fn probe_source(
    client: &Client,
    delay_url: &str,
    secret: &str,
    target: &str,
    window: SampleWindow,
) -> SourceReply {
    let timeout = window.timeout.as_millis().to_string();
    let Ok(response) = client
        .get(delay_url)
        .bearer_auth(secret)
        .query(&[("url", target), ("timeout", &timeout), ("expected", "204")])
        .send()
        .await
    else {
        return SourceReply::Missing;
    };
    match response.status() {
        StatusCode::OK => response
            .json::<Value>()
            .await
            .ok()
            .and_then(|body| body.get("delay")?.as_u64())
            .filter(|delay| *delay > 0)
            .map_or(SourceReply::Missing, SourceReply::Delay),
        status => controller_failure(status, window),
    }
}

fn controller_failure(status: StatusCode, window: SampleWindow) -> SourceReply {
    match status {
        StatusCode::SERVICE_UNAVAILABLE => SourceReply::Failed,
        StatusCode::GATEWAY_TIMEOUT if window.full => SourceReply::Failed,
        _ => SourceReply::Missing,
    }
}

async fn probe_status_history(client: &Client, proxy_url: &str, secret: &str) -> Option<Value> {
    let mut proxy: Value = client
        .get(proxy_url)
        .bearer_auth(secret)
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .json()
        .await
        .ok()?;
    proxy.as_object_mut()?.remove("extra")
}

fn confirm_expected_status(reply: SourceReply, extra: Option<&Value>, target: &str) -> SourceReply {
    let SourceReply::Delay(_) = reply else {
        return reply;
    };
    match extra
        .and_then(|extra| extra.get(target))
        .and_then(|test| test.get("alive"))
        .and_then(Value::as_bool)
    {
        Some(true) => reply,
        Some(false) => SourceReply::Failed,
        None => SourceReply::Missing,
    }
}

fn combine_sources(primary: SourceReply, secondary: SourceReply) -> (Option<bool>, Option<u64>) {
    match (primary, secondary) {
        (SourceReply::Delay(primary_ms), SourceReply::Delay(secondary_ms)) => (
            Some(true),
            Some(primary_ms.saturating_add(secondary_ms) / 2),
        ),
        (SourceReply::Failed, SourceReply::Failed) => (Some(false), None),
        _ => (None, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_two_complete_equal_verdicts_are_decisive() {
        use SourceReply::{Delay, Failed, Missing};
        assert_eq!(
            combine_sources(Delay(20), Delay(60)),
            (Some(true), Some(40))
        );
        assert_eq!(combine_sources(Failed, Failed), (Some(false), None));
        assert_eq!(combine_sources(Delay(20), Failed), (None, None));
        assert_eq!(combine_sources(Failed, Missing), (None, None));
        assert_eq!(combine_sources(Missing, Missing), (None, None));
    }

    #[test]
    fn controller_delay_alone_does_not_prove_a_204() {
        let extra = serde_json::json!({
            (WATCHDOG_PROBE_PRIMARY_URL): {"alive": false},
            (WATCHDOG_PROBE_SECONDARY_URL): {"alive": true}
        });
        let reply = SourceReply::Delay(50);
        assert!(matches!(
            confirm_expected_status(reply, Some(&extra), WATCHDOG_PROBE_PRIMARY_URL),
            SourceReply::Failed
        ));
        assert!(matches!(
            confirm_expected_status(reply, Some(&extra), WATCHDOG_PROBE_SECONDARY_URL),
            SourceReply::Delay(50)
        ));
        assert!(matches!(
            confirm_expected_status(reply, None, WATCHDOG_PROBE_PRIMARY_URL),
            SourceReply::Missing
        ));
    }

    #[test]
    fn exhausted_budget_does_not_start_a_sample() {
        assert!(sample_window(Duration::ZERO).is_none());
        let shortened = sample_window(FULL_SOURCE_TIMEOUT).unwrap();
        assert!(!shortened.full);
        assert!(shortened.timeout < FULL_SOURCE_TIMEOUT);
    }

    #[test]
    fn controller_timeouts_with_a_shortened_window_are_missing() {
        let shortened = sample_window(FULL_SOURCE_TIMEOUT).unwrap();
        let full = sample_window(FULL_SOURCE_TIMEOUT + CONTROLLER_REPLY_RESERVE).unwrap();
        assert!(matches!(
            controller_failure(StatusCode::GATEWAY_TIMEOUT, shortened),
            SourceReply::Missing
        ));
        assert!(matches!(
            controller_failure(StatusCode::GATEWAY_TIMEOUT, full),
            SourceReply::Failed
        ));
        assert!(matches!(
            controller_failure(StatusCode::NOT_FOUND, full),
            SourceReply::Missing
        ));
    }
}
