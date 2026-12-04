// @ts-expect-error Node 24 built-in strict assert
import assert from "node:assert/strict";
// @ts-expect-error Node 24 built-in test runner (no @types/node in frontend tsconfig)
import test from "node:test";
import {
  isSuspendedForTunSummaryValid,
  resolvePreAccelCoreState,
  type GlobalPreAccelFields,
  type RuntimePreAccelFields,
} from "./preaccelCoreState.ts";

function baseStoppedRuntime(overrides: Partial<RuntimePreAccelFields> = {}): RuntimePreAccelFields {
  return {
    running: false,
    system_proxy_enabled: false,
    tun_enabled: false,
    preaccel_active: false,
    preaccel_enabled: true,
    preaccel_relay_name: "Domestic-Relay-443",
    preaccel_effective_carrier: "off",
    standalone_tunnel_suspended_for_tun: false,
    global_preaccel_active: false,
    global_preaccel_mode: "off",
    global_preaccel_socks_port: null,
    global_windivert_active: false,
    preaccel_install_state: "ready",
    global_preaccel_verify_state: "idle",
    global_preaccel_verify_ms: null,
    ...overrides,
  };
}

function baseIdleGlobal(overrides: Partial<GlobalPreAccelFields> = {}): GlobalPreAccelFields {
  return {
    running: false,
    mode: "off",
    socks_port: null,
    windivert_available: true,
    is_elevated: false,
    last_error: null,
    is_windivert_active: false,
    install_state: "ready",
    verify_state: "idle",
    verify_latency_ms: null,
    verify_message: null,
    ...overrides,
  };
}

test("stale suspended_for_tun on a stopped core NEVER falsely reports proxyActive or active TUN carrier", () => {
  const runtime = baseStoppedRuntime({
    running: false,
    system_proxy_enabled: false,
    tun_enabled: false,
    preaccel_effective_carrier: "main_core_tun_suspended_standalone",
    standalone_tunnel_suspended_for_tun: true,
    global_preaccel_mode: "suspended_for_tun",
  });
  const globalPreAccel = baseIdleGlobal({
    running: false,
    mode: "suspended_for_tun",
  });

  const coreState = resolvePreAccelCoreState(runtime, globalPreAccel, true, true, true);
  assert.equal(coreState.proxyActive, false);
  assert.equal(coreState.suspendedForTun, false);
  assert.notEqual(coreState.effectiveCarrier, "main_core_tun_suspended_standalone");
  assert.equal(isSuspendedForTunSummaryValid(coreState, runtime.preaccel_active), false);
});

test("live running TUN with domestic preaccel enabled still resolves suspendedForTun + valid TUN summary", () => {
  const runtime = baseStoppedRuntime({
    running: true,
    system_proxy_enabled: false,
    tun_enabled: true,
    preaccel_active: true,
    preaccel_effective_carrier: "main_core_tun_suspended_standalone",
    standalone_tunnel_suspended_for_tun: true,
    global_preaccel_mode: "suspended_for_tun",
  });
  const globalPreAccel = baseIdleGlobal({
    running: false,
    mode: "suspended_for_tun",
  });

  const coreState = resolvePreAccelCoreState(runtime, globalPreAccel, true, true, true);
  assert.equal(coreState.proxyActive, true);
  assert.equal(coreState.suspendedForTun, true);
  assert.equal(coreState.effectiveCarrier, "main_core_tun_suspended_standalone");
  assert.equal(isSuspendedForTunSummaryValid(coreState, runtime.preaccel_active), true);
});

test("helper-service hosted WinDivert support suppresses false need_elevation on unprivileged GUI", () => {
  const runtime = baseStoppedRuntime({
    service_supports_global_preaccel: true,
  });
  const globalPreAccel = baseIdleGlobal({
    is_elevated: false,
    windivert_available: true,
    install_state: "need_elevation",
    service_supports_global_preaccel: true,
  });

  const coreState = resolvePreAccelCoreState(runtime, globalPreAccel, true, true, true);
  assert.equal(coreState.windivertPrivilegeReady, true);
  assert.equal(coreState.installState, "ready");
});
