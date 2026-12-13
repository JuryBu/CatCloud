mod config;

use super::{
    ISOLATED_BIND_HOST, ISOLATED_CORE_GOGC, ISOLATED_CORE_GOMEMLIMIT, IsolatedProbeCore, JobGuard,
    SpawnCleanupGuard, YamlValue, build_direct_no_proxy_client,
    detect_isolated_probe_physical_interface, generate_controller_secret,
    inject_isolated_physical_interface, prepare_probe_core_binary, wait_for_controller_ready,
};
use crate::error::{CatError, CatResult};
use crate::models::{PreAccelRelay, ProxyNode};
use reqwest::Client;
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;
use tokio::time::{Instant, timeout_at};
use uuid::Uuid;

pub struct IsolatedProbePath {
    pub cloud: Option<PreAccelRelay>,
    pub front: Option<ProxyNode>,
    pub landing: ProxyNode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsolatedRouteBinding {
    PhysicalInterface(String),
    UnboundFallback,
}

pub const CHAIN_PROBE_INTERFACE_LOOKUP_BUDGET: Duration = Duration::from_millis(350);
pub const CHAIN_PROBE_PINNED_START_BUDGET: Duration = Duration::from_millis(2000);
pub const CHAIN_PROBE_CONTROLLER_QUERY_TIMEOUT: Duration = Duration::from_millis(500);

const INTERFACE_LOOKUP_BUDGET: Duration = CHAIN_PROBE_INTERFACE_LOOKUP_BUDGET;
const PINNED_START_BUDGET: Duration = CHAIN_PROBE_PINNED_START_BUDGET;
const CONTROLLER_QUERY_TIMEOUT: Duration = CHAIN_PROBE_CONTROLLER_QUERY_TIMEOUT;

struct PreparedCore {
    guard: SpawnCleanupGuard,
    probe_bin: PathBuf,
    pinned: Option<(String, PathBuf)>,
    controller_port: u16,
    secret: String,
    path_hops: Vec<Option<config::PathHops>>,
}

impl IsolatedProbeCore {
    /// Starts one isolated comparison core and returns controller names in input order.
    /// A missing name means the requested path could not be reproduced in that core.
    pub async fn spawn_for_chain_tri_attribution(
        mihomo_bin: &Path,
        temp_dir: &Path,
        job_guard: &JobGuard,
        paths: Vec<IsolatedProbePath>,
        ipv6: bool,
        deadline: Instant,
    ) -> CatResult<(Self, IsolatedRouteBinding, Vec<Option<String>>)> {
        require_budget(deadline)?;
        if paths.is_empty() || !temp_dir.is_absolute() {
            return Err(CatError::Validation(
                "invalid chain probe input or temp directory".into(),
            ));
        }
        let mihomo_bin = mihomo_bin.to_owned();
        let temp_dir = temp_dir.to_owned();
        timeout_at(deadline, async move {
            let interface = timeout_at(
                deadline.min(Instant::now() + INTERFACE_LOOKUP_BUDGET),
                detect_isolated_probe_physical_interface(),
            )
            .await
            .ok()
            .flatten();
            let mut prepared = tokio::task::spawn_blocking(move || {
                prepare(mihomo_bin, temp_dir, paths, ipv6, interface, deadline)
            })
            .await
            .map_err(|_| CatError::Process("chain probe setup worker failed".into()))??;
            let client = build_direct_no_proxy_client(CONTROLLER_QUERY_TIMEOUT, false, None)?;
            let mut binding = IsolatedRouteBinding::UnboundFallback;
            if let Some((iface, pinned_path)) = prepared.pinned.take() {
                let pinned_deadline = deadline.min(Instant::now() + PINNED_START_BUDGET);
                let pinned = timeout_at(pinned_deadline, async {
                    prepared
                        .launch(&pinned_path, job_guard, pinned_deadline)
                        .await?;
                    let status = prepared.controller_json(&client, "/configs").await?;
                    if interface_matches(&iface, &status) {
                        Ok(())
                    } else {
                        Err(CatError::Process(
                            "chain probe interface not confirmed".into(),
                        ))
                    }
                })
                .await;
                if matches!(pinned, Ok(Ok(()))) {
                    prepared.guard.config_path = pinned_path;
                    binding = IsolatedRouteBinding::PhysicalInterface(iface);
                } else {
                    prepared.stop_attempt().await?;
                }
            }
            if binding == IsolatedRouteBinding::UnboundFallback {
                let config_path = prepared.guard.config_path.clone();
                prepared.launch(&config_path, job_guard, deadline).await?;
            }

            let readback = prepared.controller_json(&client, "/proxies").await?;
            let proxies = readback
                .get("proxies")
                .ok_or_else(|| CatError::Process("missing isolated proxy readback".into()))?;
            let names = prepared
                .path_hops
                .iter()
                .map(|path| {
                    path.as_ref()
                        .and_then(|hops| hops.confirmed_landing(proxies))
                })
                .collect();
            require_budget(deadline)?;
            Ok((prepared.into_core(), binding, names))
        })
        .await
        .map_err(|_| deadline_elapsed())?
    }
}

fn prepare(
    mihomo_bin: PathBuf,
    temp_dir: PathBuf,
    paths: Vec<IsolatedProbePath>,
    ipv6: bool,
    interface: Option<String>,
    deadline: Instant,
) -> CatResult<PreparedCore> {
    require_budget(deadline)?;
    let batch = format!("catcloud-chain-{}", Uuid::new_v4().simple());
    let work_dir = temp_dir.join(&batch);
    std::fs::create_dir(&work_dir)?;
    let guard = SpawnCleanupGuard {
        config_path: work_dir.join("probe.yaml"),
        work_dir,
        child: None,
        armed: true,
    };
    let controller_port = super::allocate_ephemeral_ports(1)?[0];
    let secret = generate_controller_secret();
    let (yaml, path_hops) = config::build_config(&paths, controller_port, &secret, &batch, ipv6)?;
    require_budget(deadline)?;
    let probe_bin = prepare_probe_core_binary(&mihomo_bin, &guard.work_dir)?;
    require_budget(deadline)?;
    std::fs::write(&guard.config_path, &yaml)?;

    let pinned = interface
        .as_deref()
        .map(str::trim)
        .filter(|iface| !iface.is_empty())
        .and_then(|iface| write_pinned_config(&yaml, iface, &guard.work_dir));

    Ok(PreparedCore {
        guard,
        probe_bin,
        pinned,
        controller_port,
        secret,
        path_hops,
    })
}

fn write_pinned_config(yaml: &str, iface: &str, work_dir: &Path) -> Option<(String, PathBuf)> {
    let pinned_yaml = inject_isolated_physical_interface(yaml, Some(iface));
    let patched: YamlValue = serde_yaml_ng::from_str(&pinned_yaml).ok()?;
    if patched.get("interface-name").and_then(YamlValue::as_str) != Some(iface) {
        return None;
    }
    let pinned_path = work_dir.join("probe-pinned.yaml");
    std::fs::write(&pinned_path, pinned_yaml).ok()?;
    Some((iface.to_owned(), pinned_path))
}

impl PreparedCore {
    async fn launch(
        &mut self,
        config_path: &Path,
        job_guard: &JobGuard,
        ready_by: Instant,
    ) -> CatResult<()> {
        require_budget(ready_by)?;
        let norm_bin = crate::paths::normalize_os_path(&self.probe_bin);
        let work_dir = crate::paths::normalize_os_path(&self.guard.work_dir);
        let config_path = crate::paths::normalize_os_path(config_path);
        let mut cmd = Command::new(norm_bin);
        cmd.current_dir(&work_dir)
            .arg("-d")
            .arg(&work_dir)
            .arg("-f")
            .arg(&config_path)
            .env("GOMEMLIMIT", ISOLATED_CORE_GOMEMLIMIT)
            .env("GOGC", ISOLATED_CORE_GOGC)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        JobGuard::configure_tokio_command(&mut cmd);
        let child = self.guard.child.insert(cmd.spawn()?);
        job_guard.assign_tokio_child(child)?;
        wait_for_controller_ready(
            self.controller_port,
            &self.secret,
            child,
            &work_dir.join("probe-core.log"),
            ready_by.saturating_duration_since(Instant::now()),
        )
        .await?;
        require_budget(ready_by)
    }

    async fn stop_attempt(&mut self) -> CatResult<()> {
        if let Some(child) = self.guard.child.as_mut() {
            child.kill().await?;
        }
        self.guard.child = None;
        Ok(())
    }

    async fn controller_json(&self, client: &Client, endpoint: &str) -> CatResult<Value> {
        Ok(client
            .get(format!(
                "http://{ISOLATED_BIND_HOST}:{}{endpoint}",
                self.controller_port
            ))
            .bearer_auth(&self.secret)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    fn into_core(mut self) -> IsolatedProbeCore {
        let child = self.guard.child.take();
        let child_pid = child.as_ref().and_then(tokio::process::Child::id);
        self.guard.armed = false;
        IsolatedProbeCore {
            child,
            child_pid,
            controller_port: self.controller_port,
            secret: self.secret,
            config_path: self.guard.config_path.clone(),
            work_dir: self.guard.work_dir.clone(),
            bindings_by_node: HashMap::new(),
            ordered_bindings: Vec::new(),
            cleaned_up: false,
        }
    }
}

fn interface_matches(name: &str, status: &Value) -> bool {
    !name.is_empty() && status.get("interface-name").and_then(Value::as_str) == Some(name)
}

fn deadline_elapsed() -> CatError {
    CatError::Process("chain probe deadline elapsed".into())
}

fn require_budget(deadline: Instant) -> CatResult<()> {
    if Instant::now() < deadline {
        Ok(())
    } else {
        Err(deadline_elapsed())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn physical_binding_requires_exact_controller_readback() {
        assert!(interface_matches(
            "WLAN",
            &json!({"interface-name": "WLAN"})
        ));
        assert!(!interface_matches("WLAN", &json!({"interface-name": ""})));
        assert!(!interface_matches(
            "WLAN",
            &json!({"interface-name": "other"})
        ));
        assert!(!interface_matches("WLAN", &json!({})));
    }
}
