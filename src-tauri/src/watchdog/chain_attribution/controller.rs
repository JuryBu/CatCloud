use std::collections::{HashMap, HashSet};
use std::time::Duration;

use serde::Deserialize;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};

use crate::commands::{AppState, percent_encode_path_segment};

use super::{ProbeSample, SegmentStatus};

#[derive(Clone)]
pub(super) struct Controller {
    client: reqwest::Client,
    base_url: String,
    secret: String,
}

#[derive(Default, Debug, Deserialize, PartialEq, Eq)]
pub(super) struct ProxyView {
    #[serde(default, rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub now: Option<String>,
    #[serde(default)]
    pub all: Vec<String>,
}

impl ProxyView {
    pub(super) fn selected(&self) -> Option<&str> {
        self.now
            .as_deref()
            .filter(|name| self.all.iter().any(|member| member == name))
    }
}

#[derive(Deserialize)]
pub(super) struct ControllerSnapshot {
    pub proxies: HashMap<String, ProxyView>,
}

impl ControllerSnapshot {
    pub(super) fn matches_groups(&self, after: &Self, names: &HashSet<String>) -> bool {
        names.iter().all(|name| {
            self.proxies.get(name).is_some_and(|before| {
                after
                    .proxies
                    .get(name)
                    .is_some_and(|current| before == current)
            })
        })
    }
}

#[derive(Deserialize)]
struct DelayResponse {
    #[serde(default)]
    delay: Option<u64>,
    #[serde(default)]
    message: String,
}

#[derive(Clone, Copy)]
enum DelayResult {
    Healthy(u64),
    Failed { network_unreachable: bool },
    Unknown,
}

pub(super) struct Check {
    pub key: String,
    pub proxy: String,
    pub urls: [&'static str; 2],
}

impl Controller {
    pub(super) async fn from_state(st: &AppState) -> Option<Self> {
        let (host, port) = {
            let runtime = st.cached_runtime.try_read().ok()?;
            if !runtime.running || runtime.controller_port == 0 {
                return None;
            }
            let host = match runtime.controller_host.trim() {
                "" | "0.0.0.0" | "::" => "127.0.0.1".to_owned(),
                host if host.contains(':') && !host.starts_with('[') => format!("[{host}]"),
                host => host.to_owned(),
            };
            (host, runtime.controller_port)
        };
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .ok()?;
        Some(Self {
            client,
            base_url: format!("http://{host}:{port}"),
            secret: st.adapter.controller_secret().await,
        })
    }

    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        let req = self.client.get(format!("{}{path}", self.base_url));
        if self.secret.is_empty() {
            req
        } else {
            req.bearer_auth(&self.secret)
        }
    }

    pub(super) async fn snapshot(&self, deadline: Instant) -> Option<ControllerSnapshot> {
        timeout_at(deadline, async {
            self.get("/proxies")
                .send()
                .await
                .ok()?
                .error_for_status()
                .ok()?
                .json()
                .await
                .ok()
        })
        .await
        .ok()
        .flatten()
    }

    pub(super) async fn fast_checks(
        &self,
        checks: Vec<Check>,
        deadline: Instant,
    ) -> HashMap<String, ProbeSample> {
        let mut running = JoinSet::new();
        for check in checks {
            let controller = self.clone();
            running.spawn(async move {
                let [primary, secondary] = check.urls;
                let (primary, secondary) = tokio::join!(
                    controller.delay(&check.proxy, primary, deadline),
                    controller.delay(&check.proxy, secondary, deadline),
                );
                (check.key, combine_delays(primary, secondary))
            });
        }
        let mut samples = HashMap::new();
        let collect_deadline = deadline + Duration::from_millis(50);
        while let Ok(Some(result)) = timeout_at(collect_deadline, running.join_next()).await {
            if let Ok((key, sample)) = result {
                samples.insert(key, sample);
            }
        }
        samples
    }

    async fn delay(&self, proxy: &str, url: &str, deadline: Instant) -> DelayResult {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let timeout_ms = remaining
            .saturating_sub(Duration::from_millis(200))
            .as_millis();
        if timeout_ms < 150 {
            return DelayResult::Unknown;
        }
        let proxy = percent_encode_path_segment(proxy);
        let url = percent_encode_path_segment(url);
        let path = format!("/proxies/{proxy}/delay?url={url}&timeout={timeout_ms}&expected=204");
        timeout_at(deadline, async {
            let Ok(response) = self.get(&path).send().await else {
                return DelayResult::Unknown;
            };
            let status = response.status();
            let Ok(body) = response.json::<DelayResponse>().await else {
                return DelayResult::Unknown;
            };
            if status.is_success() {
                return body
                    .delay
                    .filter(|delay| *delay > 0)
                    .map_or(DelayResult::Unknown, DelayResult::Healthy);
            }
            if body.message.is_empty()
                || !matches!(
                    status,
                    reqwest::StatusCode::GATEWAY_TIMEOUT | reqwest::StatusCode::SERVICE_UNAVAILABLE
                )
            {
                return DelayResult::Unknown;
            }
            let message = body.message.to_ascii_lowercase();
            DelayResult::Failed {
                network_unreachable: message.contains("network is unreachable")
                    || message.contains("an unreachable network"),
            }
        })
        .await
        .unwrap_or(DelayResult::Unknown)
    }
}

fn combine_delays(primary: DelayResult, secondary: DelayResult) -> ProbeSample {
    match (primary, secondary) {
        (DelayResult::Healthy(primary), DelayResult::Healthy(secondary)) => {
            ProbeSample::healthy(Some(primary.saturating_add(secondary) / 2))
        }
        (
            DelayResult::Failed {
                network_unreachable: primary,
            },
            DelayResult::Failed {
                network_unreachable: secondary,
            },
        ) => ProbeSample {
            network_unreachable: primary && secondary,
            ..ProbeSample::failed()
        },
        (DelayResult::Healthy(delay), DelayResult::Failed { .. })
        | (DelayResult::Failed { .. }, DelayResult::Healthy(delay))
        | (DelayResult::Healthy(delay), DelayResult::Unknown)
        | (DelayResult::Unknown, DelayResult::Healthy(delay)) => ProbeSample {
            status: SegmentStatus::Incomplete,
            delay_ms: Some(delay),
            network_unreachable: false,
        },
        (DelayResult::Failed { .. }, DelayResult::Unknown)
        | (DelayResult::Unknown, DelayResult::Failed { .. }) => ProbeSample {
            status: SegmentStatus::Incomplete,
            delay_ms: None,
            network_unreachable: false,
        },
        _ => ProbeSample::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_unknown_domestic_delay_is_incomplete_not_not_probed() {
        let one_ok = combine_delays(DelayResult::Healthy(35), DelayResult::Unknown);
        assert_eq!(one_ok.status, SegmentStatus::Incomplete);
        assert_eq!(one_ok.delay_ms, Some(35));

        let one_fail = combine_delays(
            DelayResult::Failed {
                network_unreachable: false,
            },
            DelayResult::Unknown,
        );
        assert_eq!(one_fail.status, SegmentStatus::Incomplete);
        assert_eq!(one_fail.delay_ms, None);

        let both_unknown = combine_delays(DelayResult::Unknown, DelayResult::Unknown);
        assert_eq!(both_unknown.status, SegmentStatus::NotProbed);
    }
}
