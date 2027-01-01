// @ts-expect-error Node 24 built-in test runner (no @types/node in frontend tsconfig)
import { describe, it } from "node:test";
// @ts-expect-error Node 24 built-in strict assert
import assert from "node:assert/strict";
// @ts-expect-error Node 24 built-in fs (no @types/node in frontend tsconfig)
import fs from "node:fs";
// @ts-expect-error Node 24 built-in module hooks (no @types/node in frontend tsconfig)
import module from "node:module";
// @ts-expect-error Node 24 built-in path (no @types/node in frontend tsconfig)
import path from "node:path";
// @ts-expect-error Node 24 built-in url (no @types/node in frontend tsconfig)
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";

import type { MultiGroup, ProxyNode } from "../api/tauri";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const POPOVER_PATH = path.resolve(__dirname, "GroupMembershipPopover.tsx");
const MULTIGROUP_PAGE_PATH = path.resolve(__dirname, "../pages/MultiGroupPage.tsx");

interface MockRpcCall {
  groupId: string;
  memberNodeIds: string[];
}

interface MockHarness {
  groups: MultiGroup[];
  rpcCalls: MockRpcCall[];
  toasts: Array<{ msg: string; kind: string }>;
  beforeUnloadListeners: Array<() => void>;
  rpcImpl: (groupId: string, memberNodeIds: string[]) => Promise<MultiGroup>;
}

function makeGroup(id: string, memberNodeIds: string[], activeNodeId: string | null = null): MultiGroup {
  return {
    id,
    name: `测试组-${id}`,
    mode: "sticky_best",
    formula_expr: "up_mbps",
    hard_gates: [],
    trigger_expr: null,
    trigger_rules: [],
    dynamic_filter: null,
    primary_probe_id: null,
    match_rules: [],
    independent_routing: false,
    fallback_policy: "degrade_best_warn",
    fallback_pool_id: null,
    escalated_since: null,
    recover_probe_interval_sec: 120,
    switch_mode: "graceful_new_only",
    cooldown_sec: 180,
    hysteresis_pct: 15,
    member_node_ids: [...memberNodeIds],
    active_node_id: activeNodeId,
    state: "healthy",
  };
}

function makeNode(id: string, name: string): ProxyNode {
  return {
    id,
    sub_id: "sub-1",
    name,
    protocol: "vless",
    server: "example.invalid",
    port: 443,
    region_code: "TW",
    multiplier: 1,
    is_443_native: true,
    preaccel_eligible: true,
    preaccel_override: null,
    tags: [],
    enabled: true,
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

const mockHarness: MockHarness = {
  groups: [],
  rpcCalls: [],
  toasts: [],
  beforeUnloadListeners: [],
  rpcImpl: async (groupId, memberNodeIds) => {
    const existing = mockHarness.groups.find((g) => g.id === groupId) ?? makeGroup(groupId, []);
    return { ...existing, member_node_ids: [...memberNodeIds] };
  },
};

(globalThis as Record<string, unknown>).__CATCLOUD_POPOVER_TEST_HARNESS__ = mockHarness;

// Provide minimal browser `window` before importing GroupMembershipPopover.tsx so its
// top-level `window.addEventListener("beforeunload", ...)` hook registers cleanly.
(globalThis as Record<string, unknown>).window = {
  addEventListener: (event: string, listener: () => void) => {
    if (event === "beforeunload") {
      mockHarness.beforeUnloadListeners.push(listener);
    }
  },
  removeEventListener: () => undefined,
};

const POPOVER_URL = pathToFileURL(POPOVER_PATH).href;

module.registerHooks({
  resolve(
    specifier: string,
    context: { parentURL?: string },
    nextResolve: (spec: string, ctx: { parentURL?: string }) => { url: string; shortCircuit?: boolean }
  ) {
    if (context.parentURL === POPOVER_URL) {
      if (
        specifier === "lucide-react" ||
        specifier === "react" ||
        specifier === "react-dom" ||
        specifier === "react/jsx-runtime" ||
        specifier === "../api/tauri" ||
        specifier === "../i18n" ||
        specifier === "../store/appStore" ||
        specifier === "../utils/groupRole" ||
        specifier === "../utils/regions" ||
        specifier === "../utils/releaseUrl" ||
        specifier === "../utils/viewportVisibility"
      ) {
        return { url: `catcloud-mock:${specifier}`, shortCircuit: true };
      }
    }
    if (specifier === "react/jsx-runtime") {
      return { url: "catcloud-mock:react/jsx-runtime", shortCircuit: true };
    }
    return nextResolve(specifier, context);
  },
  load(
    url: string,
    context: Record<string, unknown>,
    nextLoad: (u: string, ctx: Record<string, unknown>) => { format: string; source: string; shortCircuit?: boolean }
  ) {
    if (url === POPOVER_URL) {
      const tsxSource = fs.readFileSync(POPOVER_PATH, "utf8");
      const transpiled = ts.transpileModule(tsxSource, {
        fileName: POPOVER_PATH,
        compilerOptions: {
          module: ts.ModuleKind.ESNext,
          target: ts.ScriptTarget.ES2022,
          jsx: ts.JsxEmit.ReactJSX,
        },
      });
      return {
        format: "module",
        source: transpiled.outputText,
        shortCircuit: true,
      };
    }
    if (url === "catcloud-mock:lucide-react") {
      return {
        format: "module",
        source: "export const Check = () => null; export const Layers = () => null; export const Plus = () => null; export const RefreshCw = () => null;",
        shortCircuit: true,
      };
    }
    if (url === "catcloud-mock:react") {
      return {
        format: "module",
        source:
          "export const useCallback = (fn) => fn; export const useEffect = () => {}; export const useId = () => 'id'; export const useLayoutEffect = () => {}; export const useMemo = (fn) => fn(); export const useRef = (v) => ({ current: v }); export const useState = (v) => [typeof v === 'function' ? v() : v, () => {}];",
        shortCircuit: true,
      };
    }
    if (url === "catcloud-mock:react/jsx-runtime") {
      return {
        format: "module",
        source: "export const jsx = () => null; export const jsxs = () => null; export const Fragment = Symbol('Fragment');",
        shortCircuit: true,
      };
    }
    if (url === "catcloud-mock:react-dom") {
      return {
        format: "module",
        source: "export const createPortal = (el) => el;",
        shortCircuit: true,
      };
    }
    if (url === "catcloud-mock:../i18n") {
      return {
        format: "module",
        source: "export const normalizeUiLanguage = (v) => v || 'zh-CN'; export const useUiDict = () => ({ groups: {}, common: {} });",
        shortCircuit: true,
      };
    }
    if (url === "catcloud-mock:../utils/viewportVisibility") {
      return {
        format: "module",
        source: "export const TITLE_BAR_SAFE_TOP_PX = 44; export const isAnchorVisibleInScrollHierarchy = () => true;",
        shortCircuit: true,
      };
    }
    if (url === "catcloud-mock:../utils/groupRole") {
      return {
        format: "module",
        source: "export const collectReferencedFrontGroupIds = () => new Set();",
        shortCircuit: true,
      };
    }
    if (url === "catcloud-mock:../utils/regions") {
      return {
        format: "module",
        source: `
          export const formatNodeDisplayName = (raw) => {
            if (!raw) return "";
            return String(raw).replace(/^🇧🇴\\s*/, "[BO] ");
          };
        `,
        shortCircuit: true,
      };
    }
    if (url === "catcloud-mock:../utils/releaseUrl") {
      return {
        format: "module",
        source: "export const formatGroupDisplayName = (name) => name;",
        shortCircuit: true,
      };
    }
    if (url === "catcloud-mock:../api/tauri") {
      return {
        format: "module",
        source: `
          const h = globalThis.__CATCLOUD_POPOVER_TEST_HARNESS__;
          export const formatErrorMessage = (err) => (err instanceof Error ? err.message : String(err));
          export const catcloudApi = {
            updateMultiGroupMembers: async (groupId, memberNodeIds) => {
              h.rpcCalls.push({ groupId, memberNodeIds: [...memberNodeIds] });
              return h.rpcImpl(groupId, [...memberNodeIds]);
            },
          };
        `,
        shortCircuit: true,
      };
    }
    if (url === "catcloud-mock:../store/appStore") {
      return {
        format: "module",
        source: `
          const h = globalThis.__CATCLOUD_POPOVER_TEST_HARNESS__;
          export const appStore = {
            getState: () => ({
              groups: h.groups,
              runtime: { route_mode: "group", active_group_id: null, active_node_id: null },
              activeNav: "groups",
              sessionDrafts: { nodesWorkspace: { tab: "list" } },
              config: { personalization: { ui_language: "zh-CN" } },
            }),
          };
          export const appActions = {
            syncGroups: (nextGroups) => { h.groups = nextGroups; },
            showToast: (msg, kind = "info") => { h.toasts.push({ msg, kind }); },
          };
          export const useAppSelector = (sel) => sel(appStore.getState());
        `,
        shortCircuit: true,
      };
    }
    return nextLoad(url, context);
  },
});

interface LoadedPopoverModule {
  GROUP_MEMBERS_DEBOUNCE_MS: number;
  areMemberSetsEqual: (a: readonly string[], b: readonly string[]) => boolean;
  createGroupMembersBatcher: (deps: {
    debounceMs?: number;
    getStoreGroupMembers: (groupId: string) => string[] | null;
    applyOptimisticMembers: (groupId: string, nextIds: string[]) => void;
    applyAuthoritativeGroup: (saved: MultiGroup, preserveOptimisticMembers: boolean) => void;
    updateMultiGroupMembers: (groupId: string, memberNodeIds: string[]) => Promise<MultiGroup>;
  }) => {
    schedule: (groupId: string, nextMemberIds: string[], options?: Record<string, unknown>) => Promise<boolean>;
    flush: (groupId?: string) => Promise<void>;
    cancel: (groupId: string) => void;
    getPendingIds: (groupId: string) => string[] | null;
    hasPending: (groupId?: string) => boolean;
  };
  scheduleGroupMembersUpdate: (
    groupId: string,
    nextMemberIds: string[],
    options?: Record<string, unknown>
  ) => Promise<boolean>;
  flushPendingGroupMemberUpdates: (groupId?: string) => Promise<void>;
  cancelPendingGroupMemberUpdates: (groupId: string) => void;
  getPendingGroupMemberIds: (groupId: string) => string[] | null;
  enqueueGroupMembershipToggle: (
    groupId: string,
    node: ProxyNode,
    desiredInGroup: boolean,
    formatGroupName: (name: string) => string,
    onSettled?: () => void
  ) => Promise<boolean>;
}

const popoverMod = (await import(POPOVER_URL)) as unknown as LoadedPopoverModule;

function resetHarness(initialGroups: MultiGroup[]): void {
  for (const g of mockHarness.groups) {
    popoverMod.cancelPendingGroupMemberUpdates(g.id);
  }
  mockHarness.groups = initialGroups.map((g) => ({ ...g, member_node_ids: [...g.member_node_ids] }));
  mockHarness.rpcCalls = [];
  mockHarness.toasts = [];
  mockHarness.rpcImpl = async (groupId, memberNodeIds) => {
    const existing = mockHarness.groups.find((g) => g.id === groupId) ?? makeGroup(groupId, []);
    return { ...existing, member_node_ids: [...memberNodeIds] };
  };
}

describe("GroupMembershipPopover & MultiGroupPage shared 650ms coalesced debouncer", () => {
  it("coalesces 8 rapid member mutations within 20ms into exactly 1 RPC with final deduplicated set while updating UI at 0ms", async () => {
    assert.equal(popoverMod.GROUP_MEMBERS_DEBOUNCE_MS, 650);
    resetHarness([makeGroup("g-1", ["n-1", "n-2", "n-3", "n-4"], "n-1")]);

    const promises: Array<Promise<boolean>> = [];
    // 8 rapid mutations across BOTH Popover (`enqueueGroupMembershipToggle`) and MultiGroupPage
    // (`scheduleGroupMembersUpdate`) within ~16ms:
    promises.push(popoverMod.enqueueGroupMembershipToggle("g-1", makeNode("n-2", "N2"), false, (n) => n));
    assert.deepEqual(mockHarness.groups[0].member_node_ids, ["n-1", "n-3", "n-4"]);

    await sleep(2);
    promises.push(popoverMod.enqueueGroupMembershipToggle("g-1", makeNode("n-3", "N3"), false, (n) => n));
    await sleep(2);
    promises.push(popoverMod.scheduleGroupMembersUpdate("g-1", ["n-1", "n-4", "n-5"]));
    await sleep(2);
    promises.push(popoverMod.scheduleGroupMembersUpdate("g-1", ["n-1", "n-4", "n-5", "n-6"]));
    await sleep(2);
    promises.push(popoverMod.enqueueGroupMembershipToggle("g-1", makeNode("n-4", "N4"), false, (n) => n));
    await sleep(2);
    promises.push(popoverMod.enqueueGroupMembershipToggle("g-1", makeNode("n-7", "N7"), true, (n) => n));
    await sleep(2);
    promises.push(popoverMod.scheduleGroupMembersUpdate("g-1", ["n-1", "n-5", "n-6", "n-7", "n-8", "n-5"]));
    await sleep(2);
    promises.push(popoverMod.enqueueGroupMembershipToggle("g-1", makeNode("n-6", "N6"), false, (n) => n));

    const expectedFinal = ["n-1", "n-5", "n-7", "n-8"];
    // 0ms optimistic state is already up to date, and 0 RPCs have fired yet
    assert.deepEqual(mockHarness.groups[0].member_node_ids, expectedFinal);
    assert.deepEqual(popoverMod.getPendingGroupMemberIds("g-1"), expectedFinal);
    assert.equal(mockHarness.rpcCalls.length, 0);

    const results = await Promise.all(promises);
    assert.deepEqual(results, Array(8).fill(true));
    assert.equal(mockHarness.rpcCalls.length, 1, "8 rapid edits must collapse into exactly 1 RPC");
    assert.deepEqual(mockHarness.rpcCalls[0], {
      groupId: "g-1",
      memberNodeIds: expectedFinal,
    });
    assert.equal(popoverMod.getPendingGroupMemberIds("g-1"), null);
  });

  it("skips RPC completely (0 calls) when coalesced edits return to the last server-confirmed member set", async () => {
    const rpcCalls: MockRpcCall[] = [];
    let currentMembers = ["n-a", "n-b", "n-c"];
    const batcher = popoverMod.createGroupMembersBatcher({
      debounceMs: 30,
      getStoreGroupMembers: () => currentMembers,
      applyOptimisticMembers: (_gid, nextIds) => {
        currentMembers = nextIds;
      },
      applyAuthoritativeGroup: () => {},
      updateMultiGroupMembers: async (groupId, memberNodeIds) => {
        rpcCalls.push({ groupId, memberNodeIds });
        return makeGroup(groupId, memberNodeIds);
      },
    });

    let settledCount = 0;
    const p1 = batcher.schedule("g-noop", ["n-b", "n-c"], {
      onSettled: () => {
        settledCount += 1;
      },
    });
    assert.deepEqual(currentMembers, ["n-b", "n-c"]);

    // User clicks back to re-add `n-a` (order differs, set identical)
    const p2 = batcher.schedule("g-noop", ["n-b", "n-c", "n-a"], {
      onSettled: () => {
        settledCount += 1;
      },
    });

    const [ok1, ok2] = await Promise.all([p1, p2]);
    assert.equal(ok1, true);
    assert.equal(ok2, true);
    assert.equal(settledCount, 2);
    assert.equal(rpcCalls.length, 0, "No-op roundtrip must emit 0 RPC calls");
    assert.equal(batcher.hasPending("g-noop"), false);
  });

  it("queues edits arriving during an in-flight RPC without overwriting optimistic state and coalesces them into 1 follow-up RPC", async () => {
    const rpcCalls: MockRpcCall[] = [];
    let currentMembers = ["n-1", "n-2"];
    let releaseFirstRpc!: (saved: MultiGroup) => void;
    const firstRpcStarted = new Promise<void>((resolve) => {
      void resolve;
    });
    let notifyFirstStarted!: () => void;
    const waitFirstStarted = new Promise<void>((resolve) => {
      notifyFirstStarted = resolve;
    });
    void firstRpcStarted;

    let callIndex = 0;
    const batcher = popoverMod.createGroupMembersBatcher({
      debounceMs: 25,
      getStoreGroupMembers: () => currentMembers,
      applyOptimisticMembers: (_gid, nextIds) => {
        currentMembers = nextIds;
      },
      applyAuthoritativeGroup: (saved, preserveOptimisticMembers) => {
        if (!preserveOptimisticMembers) {
          currentMembers = saved.member_node_ids;
        }
      },
      updateMultiGroupMembers: async (groupId, memberNodeIds) => {
        callIndex += 1;
        rpcCalls.push({ groupId, memberNodeIds: [...memberNodeIds] });
        if (callIndex === 1) {
          notifyFirstStarted();
          return new Promise<MultiGroup>((resolve) => {
            releaseFirstRpc = resolve;
          });
        }
        return makeGroup(groupId, memberNodeIds);
      },
    });

    const p1 = batcher.schedule("g-flight", ["n-1", "n-2", "n-3"]);
    await waitFirstStarted;
    assert.equal(rpcCalls.length, 1);
    assert.deepEqual(rpcCalls[0].memberNodeIds, ["n-1", "n-2", "n-3"]);

    // While RPC #1 is still in-flight, user makes 3 more edits:
    const p2 = batcher.schedule("g-flight", ["n-1", "n-3"]);
    const p3 = batcher.schedule("g-flight", ["n-1", "n-3", "n-4"]);
    const p4 = batcher.schedule("g-flight", ["n-1", "n-3", "n-4", "n-5"]);

    assert.deepEqual(currentMembers, ["n-1", "n-3", "n-4", "n-5"]);

    // Wait past debounce window while RPC #1 is still in-flight: must NOT dispatch RPC #2 concurrently!
    await sleep(45);
    assert.equal(rpcCalls.length, 1, "Must never overlap concurrent RPCs for the same group");

    // Now resolve RPC #1 with stale `["n-1", "n-2", "n-3"]`:
    // optimistic UI must NOT revert to stale RPC #1 response, and RPC #2 must fire automatically.
    releaseFirstRpc(makeGroup("g-flight", ["n-1", "n-2", "n-3"]));
    assert.deepEqual(currentMembers, ["n-1", "n-3", "n-4", "n-5"]);

    const results = await Promise.all([p1, p2, p3, p4]);
    assert.deepEqual(results, [true, true, true, true]);
    assert.equal(rpcCalls.length, 2, "In-flight edits must coalesce into exactly 1 follow-up RPC");
    assert.deepEqual(rpcCalls[1].memberNodeIds, ["n-1", "n-3", "n-4", "n-5"]);
    assert.deepEqual(currentMembers, ["n-1", "n-3", "n-4", "n-5"]);
  });

  it("flushes immediately on flushPendingGroupMemberUpdates and window beforeunload without waiting 650ms", async () => {
    resetHarness([makeGroup("g-unload", ["n-1"])]);

    assert.ok(
      mockHarness.beforeUnloadListeners.length >= 1,
      "GroupMembershipPopover module must register window beforeunload flush handler"
    );

    const p = popoverMod.scheduleGroupMembersUpdate("g-unload", ["n-1", "n-2", "n-3"]);
    assert.equal(mockHarness.rpcCalls.length, 0);

    // Simulate closing the window right after clicking (before 650ms timer expires)
    for (const listener of mockHarness.beforeUnloadListeners) {
      listener();
    }
    const ok = await p;
    assert.equal(ok, true);
    assert.equal(mockHarness.rpcCalls.length, 1);
    assert.deepEqual(mockHarness.rpcCalls[0].memberNodeIds, ["n-1", "n-2", "n-3"]);

    // Also verify explicit `flushPendingGroupMemberUpdates(groupId)` flushes immediately
    const p2 = popoverMod.scheduleGroupMembersUpdate("g-unload", ["n-1", "n-3"]);
    await popoverMod.flushPendingGroupMemberUpdates("g-unload");
    assert.equal(await p2, true);
    assert.equal(mockHarness.rpcCalls.length, 2);
    assert.deepEqual(mockHarness.rpcCalls[1].memberNodeIds, ["n-1", "n-3"]);
  });

  it("rolls back optimistic members on RPC failure when no newer edits are pending", async () => {
    resetHarness([makeGroup("g-err", ["n-1", "n-2"])]);
    mockHarness.rpcImpl = async () => {
      throw new Error("simulated backend rejection");
    };

    const p = popoverMod.scheduleGroupMembersUpdate("g-err", ["n-1"], { immediate: true });
    assert.deepEqual(mockHarness.groups[0].member_node_ids, ["n-1"]);
    const ok = await p;
    assert.equal(ok, false);
    assert.deepEqual(mockHarness.groups[0].member_node_ids, ["n-1", "n-2"]);
  });

  it("shows empty-group warning toast instead of auto-switch claim when removing the sole active node", async () => {
    resetHarness([makeGroup("g-sole", ["n-sole"], "n-sole")]);
    const ok = await popoverMod.enqueueGroupMembershipToggle(
      "g-sole",
      makeNode("n-sole", "🇧🇴玻利维亚 01"),
      false,
      (name) => name
    );
    assert.equal(ok, true);
    assert.equal(mockHarness.toasts.length, 1);
    assert.ok(
      mockHarness.toasts[0].msg.includes("该组现已无可用节点，请及时补充节点"),
      `Expected empty-group warning toast, got: ${mockHarness.toasts[0].msg}`
    );
    assert.ok(
      mockHarness.toasts[0].msg.includes("[BO] 玻利维亚 01"),
      `Expected formatted node name in toast, got: ${mockHarness.toasts[0].msg}`
    );
    assert.equal(
      mockHarness.toasts[0].msg.includes("自动切换至其它可用节点"),
      false,
      "Must not claim auto-switch when group has 0 members left"
    );

    resetHarness([makeGroup("g-two", ["n-1", "n-2"], "n-1")]);
    const ok2 = await popoverMod.enqueueGroupMembershipToggle(
      "g-two",
      makeNode("n-1", "节点1"),
      false,
      (name) => name
    );
    assert.equal(ok2, true);
    assert.equal(mockHarness.toasts.length, 1);
    assert.ok(
      mockHarness.toasts[0].msg.includes("多选组将自动切换至其它可用节点"),
      `Expected auto-switch toast when backups remain, got: ${mockHarness.toasts[0].msg}`
    );
  });

  it("clips optimistic fallback_member_node_ids immediately on member removal and restores confirmedFallbackIds on RPC rollback", async () => {
    const grp = {
      ...makeGroup("g-fb-rb", ["n-tw", "n-jp"], "n-tw"),
      fallback_member_node_ids: ["n-jp"],
    };
    resetHarness([grp]);
    mockHarness.rpcImpl = async () => {
      throw new Error("simulated backend failure");
    };

    // Removing fallback node `n-jp` optimistically clips `fallback_member_node_ids` to `[]` at 0ms.
    const pending = popoverMod.scheduleGroupMembersUpdate("g-fb-rb", ["n-tw"]);
    assert.deepEqual(mockHarness.groups[0].member_node_ids, ["n-tw"]);
    assert.deepEqual(mockHarness.groups[0].fallback_member_node_ids, []);

    // Flushing triggers the failing RPC and MUST restore both member_node_ids and fallback_member_node_ids.
    await popoverMod.flushPendingGroupMemberUpdates("g-fb-rb");
    const ok = await pending;
    assert.equal(ok, false);
    assert.deepEqual(mockHarness.groups[0].member_node_ids, ["n-tw", "n-jp"]);
    assert.deepEqual(mockHarness.groups[0].fallback_member_node_ids, ["n-jp"]);
  });

  it("restores fallback role at 0ms when a fallback member is removed and re-added within the 650ms debounce window", async () => {
    const grp = {
      ...makeGroup("g-fb-undo", ["n-tw", "n-jp"], "n-tw"),
      fallback_member_node_ids: ["n-jp"],
    };
    resetHarness([grp]);

    const observedOptimisticFallbacks: string[][] = [];
    const p1 = popoverMod.scheduleGroupMembersUpdate("g-fb-undo", ["n-tw"], {
      onOptimisticSync: (_gid: string, _ids: string[], fbIds?: string[]) => {
        observedOptimisticFallbacks.push([...(fbIds ?? [])]);
      },
    });
    assert.deepEqual(mockHarness.groups[0].fallback_member_node_ids, []);

    // Re-add `n-jp` before 650ms elapses: fallback seat must be restored immediately at 0ms (no flicker) and skip RPC.
    const p2 = popoverMod.scheduleGroupMembersUpdate("g-fb-undo", ["n-tw", "n-jp"], {
      onOptimisticSync: (_gid: string, _ids: string[], fbIds?: string[]) => {
        observedOptimisticFallbacks.push([...(fbIds ?? [])]);
      },
    });
    assert.deepEqual(mockHarness.groups[0].fallback_member_node_ids, ["n-jp"]);
    assert.deepEqual(observedOptimisticFallbacks, [[], ["n-jp"]]);

    await popoverMod.flushPendingGroupMemberUpdates("g-fb-undo");
    assert.deepEqual(await Promise.all([p1, p2]), [true, true]);
    assert.equal(mockHarness.rpcCalls.length, 0);
    assert.deepEqual(mockHarness.groups[0].fallback_member_node_ids, ["n-jp"]);
  });

  it("wires MultiGroupPage.tsx to the shared debouncer instead of calling updateMultiGroupMembers directly", () => {
    const multiGroupSrc = fs.readFileSync(MULTIGROUP_PAGE_PATH, "utf8");
    assert.ok(
      multiGroupSrc.includes("scheduleGroupMembersUpdate"),
      "MultiGroupPage.tsx must delegate member edits to shared scheduleGroupMembersUpdate"
    );
    assert.ok(
      multiGroupSrc.includes("flushPendingGroupMemberUpdates"),
      "MultiGroupPage.tsx must flush pending member updates before dependent group RPCs"
    );
    assert.ok(
      multiGroupSrc.includes("updateGroupFallbackMembers"),
      "MultiGroupPage.tsx must use updateGroupFallbackMembers for in-group fallback seat toggles"
    );
    assert.ok(
      !multiGroupSrc.includes("catcloudApi.updateMultiGroupMembers"),
      "MultiGroupPage.tsx must not bypass the shared debouncer with raw updateMultiGroupMembers calls"
    );
  });
});
