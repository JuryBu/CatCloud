// @ts-expect-error Node 22/24 built-in test runner (no @types/node in frontend tsconfig)
import { describe, it } from "node:test";
// @ts-expect-error Node 22/24 built-in strict assert
import assert from "node:assert/strict";

import type { AppConfig, FullAppConfig } from "../../api/types.ts";
import {
  DEFAULT_EXTENDED,
  buildExtendedPatch,
  buildMergedSettingsPatch,
  clampSubTrafficRefreshIntervalMin,
  hydrateExtendedFromFullConfig,
  mergeTunPatch,
  parseExtendedSettings,
  parseTunRouteExcludeAddresses,
} from "./settingsPatch.ts";

function makeDraftConfig(partial: Partial<AppConfig> = {}): AppConfig {
  return {
    mixed_port: 17890,
    controller_port: 19090,
    dns_listen_port: 11053,
    proxy_mode: "rule",
    system_proxy_enabled: true,
    proxy_guard_enabled: true,
    proxy_guard_interval_sec: 30,
    tun_enabled: false,
    tun_stack_mode: "mixed",
    tun_service_mode: true,
    unified_delay: true,
    ipv6_core_enabled: false,
    ipv6_dns_enabled: false,
    autostart_enabled: false,
    silent_start: false,
    gomemlimit_mb: 48,
    preaccel: {
      enabled: false,
      skip_443_native: true,
      probe_url: "https://cp.cloudflare.com/generate_204",
      fallback_probe_url: "https://www.gstatic.com/generate_204",
    },
    personalization: {
      ui_language: "zh-CN",
      theme_mode: "warm_dark",
      theme_schedule: {
        light_start: "07:00",
        warm_dark_start: "18:30",
        midnight_start: "23:00",
      },
      wallpaper_path: null,
      wallpaper_opacity: 0.25,
      glass_blur_px: 12,
      animations_enabled: true,
      mascot_enabled: true,
      sparkline_enabled: true,
      tray_icon_mode: "auto_ac",
    },
    update: {
      repo: "JuryBu/CatCloud",
      mode: "next_launch",
      check_interval_min: 360,
      include_prerelease: false,
      auto_download: true,
    },
    ...partial,
  };
}

describe("settingsPatch: TUN route_exclude_addresses & subscription traffic auto-refresh", () => {
  it("parses comma, semicolon, and newline separated CIDR entries with trim, empty removal, and dedup", () => {
    const raw =
      "  203.0.113.0/24, 10.20.0.0/16;\n192.168.50.0/24\r\n203.0.113.0/24 ; ,  \n2001:db8::/32，10.20.0.0/16；";
    assert.deepEqual(parseTunRouteExcludeAddresses(raw), [
      "203.0.113.0/24",
      "10.20.0.0/16",
      "192.168.50.0/24",
      "2001:db8::/32",
    ]);
    assert.deepEqual(parseTunRouteExcludeAddresses("   \n , ; "), []);
  });

  it("clamps subscription traffic_refresh_interval_min strictly into 5..=1440 with default 30", () => {
    assert.equal(clampSubTrafficRefreshIntervalMin(undefined), 30);
    assert.equal(clampSubTrafficRefreshIntervalMin(Number.NaN), 30);
    assert.equal(clampSubTrafficRefreshIntervalMin(1), 5);
    assert.equal(clampSubTrafficRefreshIntervalMin(0), 5);
    assert.equal(clampSubTrafficRefreshIntervalMin(-10), 5);
    assert.equal(clampSubTrafficRefreshIntervalMin(5), 5);
    assert.equal(clampSubTrafficRefreshIntervalMin(45.6), 46);
    assert.equal(clampSubTrafficRefreshIntervalMin(1440), 1440);
    assert.equal(clampSubTrafficRefreshIntervalMin(9999), 1440);
  });

  it("preserves tun.route_exclude_addresses and subscription settings across parse <-> buildMergedSettingsPatch roundtrip", () => {
    const incomingFull: FullAppConfig = {
      tun: {
        enabled: true,
        stack_mode: "system",
        service_mode: true,
        route_exclude_addresses: ["203.0.113.0/24", " 10.10.0.0/16 ", "203.0.113.0/24"],
        bypass_domestic_im_tun: false,
      },
      subscription: {
        auto_refresh_traffic: false,
        traffic_refresh_interval_min: 180,
      },
    };

    const parsed = parseExtendedSettings(incomingFull);
    assert.equal(parsed.subTrafficAutoRefresh, false);
    assert.equal(parsed.subTrafficRefreshIntervalMin, 180);
    assert.equal(parsed.tunRouteExcludeAddresses, "203.0.113.0/24\n10.10.0.0/16");
    assert.equal(parsed.bypassDomesticImTun, false);

    const draft = makeDraftConfig({ tun_stack_mode: "gvisor", tun_service_mode: false });
    const merged = buildMergedSettingsPatch(draft, {
      ...parsed,
      tunRouteExcludeAddresses: "203.0.113.0/24, 10.10.0.0/16; 172.20.0.0/16\n10.10.0.0/16",
    });

    const tunPatch = merged.tun as Record<string, unknown>;
    assert.equal(tunPatch.stack_mode, "gvisor");
    assert.equal(tunPatch.service_mode, false);
    assert.equal(tunPatch.bypass_domestic_im_tun, false);
    assert.deepEqual(tunPatch.route_exclude_addresses, [
      "203.0.113.0/24",
      "10.10.0.0/16",
      "172.20.0.0/16",
    ]);

    const subPatch = merged.subscription as Record<string, unknown>;
    assert.equal(subPatch.auto_refresh_traffic, false);
    assert.equal(subPatch.traffic_refresh_interval_min, 180);

    // Roundtrip merged patch back into ExtendedSettings
    const rehydrated = hydrateExtendedFromFullConfig(merged as FullAppConfig);
    assert.equal(rehydrated.subTrafficAutoRefresh, false);
    assert.equal(rehydrated.subTrafficRefreshIntervalMin, 180);
    assert.equal(rehydrated.bypassDomesticImTun, false);
    assert.equal(
      rehydrated.tunRouteExcludeAddresses,
      "203.0.113.0/24\n10.10.0.0/16\n172.20.0.0/16"
    );
  });

  it("clamps out-of-range subscription interval during both hydration and patch serialization", () => {
    const lowHydrated = hydrateExtendedFromFullConfig({
      subscription: {
        auto_refresh_traffic: true,
        traffic_refresh_interval_min: 2,
      },
    });
    assert.equal(lowHydrated.subTrafficRefreshIntervalMin, 5);

    const highPatch = buildExtendedPatch({
      ...DEFAULT_EXTENDED,
      subTrafficAutoRefresh: true,
      subTrafficRefreshIntervalMin: 5000,
    });
    const subPatch = highPatch.subscription as Record<string, unknown>;
    assert.equal(subPatch.auto_refresh_traffic, true);
    assert.equal(subPatch.traffic_refresh_interval_min, 1440);
  });

  it("defaults subscription auto-refresh to enabled (30 min), IM TUN bypass enabled, and empty TUN exclude list when omitted", () => {
    const hydrated = hydrateExtendedFromFullConfig({});
    assert.equal(hydrated.subTrafficAutoRefresh, true);
    assert.equal(hydrated.subTrafficRefreshIntervalMin, 30);
    assert.equal(hydrated.tunRouteExcludeAddresses, "");
    assert.equal(hydrated.bypassDomesticImTun, true);
  });

  it("mergeTunPatch spreads extTun to preserve route_exclude_addresses and unknown future tun fields", () => {
    const extTun: Record<string, unknown> = {
      route_exclude_addresses: ["203.0.113.0/24"],
      custom_future_flag: true,
      mtu_override: 1400,
    };
    const mergedTun = mergeTunPatch(extTun, {
      tun_stack_mode: "system",
      tun_service_mode: true,
    });
    assert.deepEqual(mergedTun, {
      route_exclude_addresses: ["203.0.113.0/24"],
      custom_future_flag: true,
      mtu_override: 1400,
      stack_mode: "system",
      service_mode: true,
    });
  });
});
