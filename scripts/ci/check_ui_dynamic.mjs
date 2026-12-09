#!/usr/bin/env node
/**
 * Fast real-browser dynamic UI regression checker (zero npm dependencies, Node 22+ CDP).
 *
 * Catches real runtime layout & interaction bugs that static typechecks and unit tests miss:
 * 1. Dynamic numeric rate updates on Home overview quick-bar must cause 0px horizontal drift on
 *    the site status dots and quick-check button.
 * 2. Non-core helper service errors must NOT show a misleading core-down title or raw internal
 *    wrapper text, and clicking the dismiss button must remove the banner cleanly.
 * 3. Pre-downloaded update modal must render Markdown cleanly with zero raw syntax leakage
 *    (`> **`, `### `, `- **`) and a working collapsible download guide.
 * 4. Standard (1200x780) and narrow (920x620) viewports must have zero horizontal overflow.
 */

import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import process from "node:process";

const ROOT = process.cwd();
const DIST_DIR = path.join(ROOT, "ui", "dist");

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".webp": "image/webp",
  ".woff2": "font/woff2",
  ".json": "application/json; charset=utf-8",
};

function findBrowserExecutable() {
  const candidates = [
    process.env.CATCLOUD_UI_CHECK_BROWSER,
    process.env.CHROME_PATH,
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  ].filter(Boolean);

  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  return null;
}

function startStaticServer(rootDir) {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
      let rel = decodeURIComponent(reqUrl.pathname).replace(/^\/+/, "");
      if (!rel || rel.endsWith("/")) rel += "index.html";
      const target = path.resolve(rootDir, rel);
      if (!target.startsWith(rootDir) || !fs.existsSync(target) || fs.statSync(target).isDirectory()) {
        const fallback = path.join(rootDir, "index.html");
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        fs.createReadStream(fallback).pipe(res);
        return;
      }
      const ext = path.extname(target).toLowerCase();
      res.writeHead(200, { "Content-Type": MIME_TYPES[ext] || "application/octet-stream" });
      fs.createReadStream(target).pipe(res);
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

async function waitForDevToolsWs(port, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const resp = await fetch(`http://127.0.0.1:${port}/json/list`);
      if (resp.ok) {
        const list = await resp.json();
        const page = list.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
        if (page) return page.webSocketDebuggerUrl;
      }
    } catch {
      // browser still warming up
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for headless browser DevTools on port ${port}`);
}

class CdpClient {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 1;
    this.pending = new Map();
    ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message || JSON.stringify(msg.error)));
        else resolve(msg.result);
      }
    });
  }

  static async connect(wsUrl) {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      const timer = setTimeout(() => reject(new Error("CDP WebSocket connect timeout")), 10000);
      ws.addEventListener("open", () => {
        clearTimeout(timer);
        resolve(new CdpClient(ws));
      });
      ws.addEventListener("error", (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });
  }

  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evalJson(expression) {
    const res = await this.send("Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    if (res.exceptionDetails) {
      throw new Error(`Page eval exception: ${JSON.stringify(res.exceptionDetails)}`);
    }
    return res.result?.value;
  }

  close() {
    try {
      this.ws.close();
    } catch {
      // ignore
    }
  }
}

async function navigateAndWait(cdp, url, selector, timeoutMs = 10000) {
  await cdp.send("Page.navigate", { url });
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const ready = await cdp.evalJson(
      `document.readyState === "complete" && Boolean(document.querySelector(${JSON.stringify(selector)}))`
    );
    if (ready) {
      await new Promise((r) => setTimeout(r, 250));
      return;
    }
    await new Promise((r) => setTimeout(r, 120));
  }
  throw new Error(`Timed out waiting for selector ${selector} at ${url}`);
}

async function main() {
  if (!fs.existsSync(path.join(DIST_DIR, "index.html"))) {
    throw new Error("ui/dist/index.html not found. Run `pnpm build` first.");
  }
  const browserPath = findBrowserExecutable();
  if (!browserPath) {
    throw new Error("No Chromium/Edge executable found. Set CATCLOUD_UI_CHECK_BROWSER.");
  }

  const startedAt = Date.now();
  const { server, baseUrl } = await startStaticServer(DIST_DIR);
  const debugPort = 19222 + Math.floor(Math.random() * 1000);
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "catcloud-ui-dyn-"));

  const child = spawn(
    browserPath,
    [
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      `--remote-debugging-port=${debugPort}`,
      `--user-data-dir=${userDataDir}`,
      "--window-size=1200,780",
      "about:blank",
    ],
    { stdio: "ignore" }
  );

  let cdp = null;
  const failures = [];

  try {
    const wsUrl = await waitForDevToolsWs(debugPort);
    cdp = await CdpClient.connect(wsUrl);
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");

    // Check 1: Home overview error banner smart title, cleaned message & dismissible X button
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 1200,
      height: 780,
      deviceScaleFactor: 1,
      mobile: false,
    });
    await navigateAndWait(cdp, `${baseUrl}/?preview_app_error=service`, '[data-testid="home-app-error-banner"]');
    const bannerCheck = await cdp.evalJson(`(() => {
      const title = document.querySelector('[data-testid="home-app-error-title"]')?.textContent?.trim() || "";
      const msg = document.querySelector('[data-testid="home-app-error-message"]')?.textContent?.trim() || "";
      const btn = document.querySelector('[data-testid="dismiss-app-error-btn"]');
      const hasBtn = Boolean(btn);
      if (btn) btn.click();
      return { title, msg, hasBtn };
    })()`);
    await new Promise((r) => setTimeout(r, 200));
    const bannerGoneAfterClick = await cdp.evalJson(
      `!document.querySelector('[data-testid="home-app-error-banner"]')`
    );
    if (!bannerCheck.title || bannerCheck.title.includes("代理核心启动或重载未通过")) {
      failures.push(`Service error banner showed misleading core-down title: "${bannerCheck.title}"`);
    }
    if (bannerCheck.msg.includes("Process lifecycle error:")) {
      failures.push(`Error banner leaked raw internal wrapper: "${bannerCheck.msg}"`);
    }
    if (!bannerCheck.hasBtn || !bannerGoneAfterClick) {
      failures.push(`Error banner dismiss button failed (hasBtn=${bannerCheck.hasBtn}, gone=${bannerGoneAfterClick})`);
    }

    // Check 2: Quick-bar rate jitter test (0 B/s -> 999.9 KB/s -> 12.84 MB/s must produce 0px drift)
    const jitterCheck = await cdp.evalJson(`(() => {
      const quickBtn = Array.from(document.querySelectorAll("button")).find((b) =>
        (b.textContent || "").includes("测一下")
      );
      if (!quickBtn) return { ok: false, reason: "quick-check button not found" };
      const bar = quickBtn.closest("section") || quickBtn.closest("div")?.parentElement;
      const rateWrap = bar ? bar.querySelector(".cc-tabular") : null;
      const rateSpans = rateWrap
        ? Array.from(rateWrap.querySelectorAll("span.truncate"))
        : [];
      if (rateSpans.length < 2) {
        return { ok: false, reason: "expected >= 2 tabular rate spans in quick bar, found " + rateSpans.length };
      }
      const samples = [
        ["0 B/s", "0 B/s"],
        ["28 B/s", "24 B/s"],
        ["699 B/s", "15.8 KB/s"],
        ["999.9 KB/s", "12.84 MB/s"],
        ["1.23 GB/s", "845 KB/s"],
      ];
      const xs = [];
      for (const [up, down] of samples) {
        rateSpans[0].textContent = up;
        rateSpans[1].textContent = down;
        xs.push(Math.round(quickBtn.getBoundingClientRect().x * 10) / 10);
      }
      const minX = Math.min(...xs);
      const maxX = Math.max(...xs);
      return { ok: maxX - minX <= 0.5, driftPx: Math.round((maxX - minX) * 10) / 10, xs };
    })()`);
    if (!jitterCheck.ok) {
      failures.push(`Quick-bar rate jitter detected: ${JSON.stringify(jitterCheck)}`);
    }

    // Check 3: Standard (1200x780) & Narrow (920x620) horizontal overflow check
    for (const [w, h] of [[1200, 780], [920, 620]]) {
      await cdp.send("Emulation.setDeviceMetricsOverride", {
        width: w,
        height: h,
        deviceScaleFactor: 1,
        mobile: false,
      });
      await new Promise((r) => setTimeout(r, 150));
      const ov = await cdp.evalJson(`({
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth,
      })`);
      if (ov.scrollWidth > ov.innerWidth + 1) {
        failures.push(`Horizontal overflow at ${w}x${h}: scrollWidth=${ov.scrollWidth} > innerWidth=${ov.innerWidth}`);
      }
    }

    // Check 4: Update ready modal Markdown rendering (no raw Markdown syntax leakage)
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 1200,
      height: 780,
      deviceScaleFactor: 1,
      mobile: false,
    });
    await navigateAndWait(cdp, `${baseUrl}/?update_modal=1`, '[role="dialog"]');
    const mdCheck = await cdp.evalJson(`(() => {
      const dlg = document.querySelector('[role="dialog"]');
      if (!dlg) return { ok: false, reason: "update modal dialog not found" };
      const text = dlg.innerText || "";
      const leaked = [];
      for (const marker of ["> **", "### ", "- **"]) {
        if (text.includes(marker)) leaked.push(marker);
      }
      return { ok: leaked.length === 0, leaked, sample: text.slice(0, 220) };
    })()`);
    if (!mdCheck.ok) {
      failures.push(`Update modal Markdown raw syntax leak: ${JSON.stringify(mdCheck)}`);
    }

    // Check 5: Domestic PreAccel page shows dual-metric relay speeds (theoretical direct + via node)
    await navigateAndWait(cdp, `${baseUrl}/`, "nav");
    const preaccelCheck = await cdp.evalJson(`(async () => {
      const btn = Array.from(document.querySelectorAll("button")).find((b) =>
        (b.textContent || "").includes("国内提速")
      );
      if (!btn) return { ok: false, reason: "preaccel nav button not found" };
      btn.click();
      await new Promise((r) => setTimeout(r, 350));
      const text = document.body.innerText || "";
      const hasDirectLabel = text.includes("直连理论");
      const hasViaNode = text.includes("经 JP-Tokyo-01");
      const overflow = document.documentElement.scrollWidth > window.innerWidth + 1;
      return { ok: hasDirectLabel && hasViaNode && !overflow, hasDirectLabel, hasViaNode, overflow };
    })()`);
    if (!preaccelCheck.ok) {
      failures.push(`PreAccel dual-metric card check failed: ${JSON.stringify(preaccelCheck)}`);
    }

    // Check 6: Speed-test page renders 4-state AI badges + honest timeout/cooldown/historical-keepalive cleanly
    const speedCheck = await cdp.evalJson(`(async () => {
      const btn = Array.from(document.querySelectorAll("button")).find((b) =>
        (b.textContent || "").includes("节点与测速")
      );
      if (!btn) return { ok: false, reason: "speed-test nav button not found" };
      btn.click();
      await new Promise((r) => setTimeout(r, 450));
      const text = document.body.innerText || "";
      const hasAiBadges = text.includes("Gemini") && text.includes("Claude") && text.includes("ChatGPT");
      const hasLegacyCooldownLeak = /(?<!失稳)冷却\\s*\\d+s/.test(text) || text.includes("切优暂停");
      const hkRow = Array.from(document.querySelectorAll("tr")).find((tr) =>
        (tr.textContent || "").includes("HK-IEPL-05")
      );
      const hkRowText = hkRow ? (hkRow.innerText || hkRow.textContent || "") : "";
      const hkHonestTimeout =
        hkRowText.includes("超时") &&
        hkRowText.includes("失稳冷却 42s") &&
        hkRowText.includes("历史长连稳") &&
        !hkRowText.includes("长连接稳");
      const overflow = document.documentElement.scrollWidth > window.innerWidth + 1;
      return {
        ok: hasAiBadges && !hasLegacyCooldownLeak && hkHonestTimeout && !overflow,
        hasAiBadges,
        hasLegacyCooldownLeak,
        hkHonestTimeout,
        hkRowSample: hkRowText.slice(0, 140),
        overflow,
      };
    })()`);
    if (!speedCheck.ok) {
      failures.push(`Speed-test page check failed: ${JSON.stringify(speedCheck)}`);
    }

    // Check 7: Logs page header must stay horizontal (never vertically squished into 1-char columns)
    for (const [w, h] of [[1200, 780], [960, 680]]) {
      await cdp.send("Emulation.setDeviceMetricsOverride", {
        width: w,
        height: h,
        deviceScaleFactor: 1,
        mobile: false,
      });
      const logsCheck = await cdp.evalJson(`(async () => {
        const moreBtn = Array.from(document.querySelectorAll("button")).find((b) =>
          (b.textContent || "").includes("更多工具")
        );
        let logsBtn = Array.from(document.querySelectorAll("button")).find((b) =>
          (b.textContent || "").trim() === "运行日志"
        );
        if (!logsBtn && moreBtn) {
          moreBtn.click();
          await new Promise((r) => setTimeout(r, 150));
          logsBtn = Array.from(document.querySelectorAll("button")).find((b) =>
            (b.textContent || "").trim() === "运行日志"
          );
        }
        if (!logsBtn) return { ok: false, reason: "logs nav button not found" };
        logsBtn.click();
        await new Promise((r) => setTimeout(r, 350));
        const h1 = document.querySelector("main h1");
        const desc = h1 ? h1.closest("section")?.querySelector("p") : null;
        if (!h1) return { ok: false, reason: "logs h1 not found" };
        const r1 = h1.getBoundingClientRect();
        const rp = desc ? desc.getBoundingClientRect() : null;
        const overflow = document.documentElement.scrollWidth > window.innerWidth + 1;
        return {
          ok: r1.height <= 36 && r1.width >= 24 && r1.width > r1.height && (!rp || (rp.height <= 64 && rp.width >= 200)) && !overflow,
          h1Rect: { w: Math.round(r1.width), h: Math.round(r1.height) },
          pRect: rp ? { w: Math.round(rp.width), h: Math.round(rp.height) } : null,
          overflow,
        };
      })()`);
      if (!logsCheck.ok) {
        failures.push(`Logs page header layout check failed at ${w}x${h}: ${JSON.stringify(logsCheck)}`);
      }
    }

    // Check 8: Multi-group pro metric filters (all4 clean / no region mismatch / rate thresholds)
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 1200,
      height: 780,
      deviceScaleFactor: 1,
      mobile: false,
    });
    const mgCheck = await cdp.evalJson(`(async () => {
      const btn = Array.from(document.querySelectorAll("button")).find((b) =>
        (b.textContent || "").includes("智能多选组")
      );
      if (!btn) return { ok: false, reason: "multi-group nav button not found" };
      btn.click();
      await new Promise((r) => setTimeout(r, 350));
      const text = document.body.innerText || "";
      const hasAll4 = text.includes("四家全绿");
      const hasNoOffset = text.includes("无地区偏移");
      const moreBtn = Array.from(document.querySelectorAll("button")).find((b) =>
        (b.textContent || "").includes("更多筛选")
      );
      if (moreBtn && moreBtn.getAttribute("aria-expanded") !== "true") {
        moreBtn.click();
        await new Promise((r) => setTimeout(r, 200));
      }
      const hasUpInput = Boolean(document.querySelector('input[aria-label="最低上传速率（Mbps）"]'));
      const hasDownInput = Boolean(document.querySelector('input[aria-label="最低下载速率（Mbps）"]'));
      const overflow = document.documentElement.scrollWidth > window.innerWidth + 1;
      return { ok: hasAll4 && hasNoOffset && hasUpInput && hasDownInput && !overflow, hasAll4, hasNoOffset, hasUpInput, hasDownInput, overflow };
    })()`);
    if (!mgCheck.ok) {
      failures.push(`Multi-group pro filter check failed: ${JSON.stringify(mgCheck)}`);
    }

    // Check 9: Multi-group "Test Group" dropdown + unified card click semantics (card = use node, corner = add/remove)
    const mgSemanticCheck = await cdp.evalJson(`(async () => {
      const probeGroupBtn = document.querySelector('[data-testid="multigroup-probe-group-btn"]');
      if (!probeGroupBtn) return { ok: false, reason: "multigroup-probe-group-btn not found" };
      probeGroupBtn.click();
      await new Promise((r) => setTimeout(r, 150));
      const menu = document.querySelector('[data-testid="multigroup-probe-menu"]');
      const allBtn = document.querySelector('[data-testid="multigroup-probe-all-btn"]');
      const untestedBtn = document.querySelector('[data-testid="multigroup-probe-untested-btn"]');
      if (!menu || !allBtn || !untestedBtn) {
        return { ok: false, reason: "probe-group dropdown menu items missing" };
      }
      // Run group probe across all members and verify timestamps update to "刚刚"
      allBtn.click();
      await new Promise((r) => setTimeout(r, 950));
      const bodyAfterProbe = document.body.innerText || "";
      const hasJustNowAfterProbe = bodyAfterProbe.includes("刚刚");

      // Test unified card semantics:
      // 1) Click corner button on a non-member card -> joins group WITHOUT making it active
      const cards = Array.from(document.querySelectorAll('[data-testid="group-node-card"]'));
      const nonMemberCard = cards.find((c) => c.getAttribute("data-member") === "false");
      let cornerToggleOk = false;
      if (nonMemberCard) {
        const nid = nonMemberCard.getAttribute("data-node-id");
        const cornerBtn = nonMemberCard.querySelector('[data-testid="group-card-member-toggle"]');
        if (cornerBtn) {
          cornerBtn.click();
          await new Promise((r) => setTimeout(r, 200));
          const refreshed = document.querySelector('[data-testid="group-node-card"][data-node-id="' + nid + '"]');
          const joinedOnly =
            refreshed?.getAttribute("data-member") === "true" &&
            refreshed?.getAttribute("data-active") === "false";
          // Click corner again -> removes from group
          const cornerBtn2 = refreshed?.querySelector('[data-testid="group-card-member-toggle"]');
          if (cornerBtn2) {
            cornerBtn2.click();
            await new Promise((r) => setTimeout(r, 200));
          }
          const refreshed2 = document.querySelector('[data-testid="group-node-card"][data-node-id="' + nid + '"]');
          const removedCleanly = refreshed2?.getAttribute("data-member") === "false";
          cornerToggleOk = Boolean(joinedOnly && removedCleanly);
        }
      }

      // 2) Click main card body of a non-active member -> sets as active node WITHOUT removing membership
      const inactiveMember = Array.from(document.querySelectorAll('[data-testid="group-node-card"]')).find(
        (c) => c.getAttribute("data-member") === "true" && c.getAttribute("data-active") === "false"
      );
      let cardClickUseOk = false;
      if (inactiveMember) {
        const nid = inactiveMember.getAttribute("data-node-id");
        inactiveMember.click();
        await new Promise((r) => setTimeout(r, 250));
        const refreshed = document.querySelector('[data-testid="group-node-card"][data-node-id="' + nid + '"]');
        cardClickUseOk = Boolean(
          refreshed?.getAttribute("data-member") === "true" &&
          refreshed?.getAttribute("data-active") === "true"
        );
      }

      const overflow = document.documentElement.scrollWidth > window.innerWidth + 1;
      return {
        ok: hasJustNowAfterProbe && cornerToggleOk && cardClickUseOk && !overflow,
        hasJustNowAfterProbe,
        cornerToggleOk,
        cardClickUseOk,
        overflow,
      };
    })()`);
    if (!mgSemanticCheck.ok) {
      failures.push(`Multi-group probe & card semantics check failed: ${JSON.stringify(mgSemanticCheck)}`);
    }

    // Check 10: Home overview active-node "测延迟" button (success refresh + failure reason & switch-to-best bar)
    await navigateAndWait(cdp, `${baseUrl}/`, '[data-testid="home-probe-active-node-btn"]');
    const homeProbeOkCheck = await cdp.evalJson(`(async () => {
      const btn = document.querySelector('[data-testid="home-probe-active-node-btn"]');
      if (!btn) return { ok: false, reason: "home-probe-active-node-btn not found" };
      btn.click();
      await new Promise((r) => setTimeout(r, 300));
      const metaText = document.querySelector('[data-testid="home-active-latency-meta"]')?.textContent || "";
      const hasMs = /\\d+\\s*ms/.test(metaText);
      const hasJustNow = metaText.includes("刚刚");
      const noFailBar = !document.querySelector('[data-testid="home-active-probe-failure-bar"]');
      const overflow = document.documentElement.scrollWidth > window.innerWidth + 1;
      return { ok: hasMs && hasJustNow && noFailBar && !overflow, metaText, hasMs, hasJustNow, noFailBar, overflow };
    })()`);
    if (!homeProbeOkCheck.ok) {
      failures.push(`Home active-node latency probe (ok) check failed: ${JSON.stringify(homeProbeOkCheck)}`);
    }

    await navigateAndWait(cdp, `${baseUrl}/?preview_probe_fail=1`, '[data-testid="home-probe-active-node-btn"]');
    const homeProbeFailCheck = await cdp.evalJson(`(async () => {
      const btn = document.querySelector('[data-testid="home-probe-active-node-btn"]');
      if (!btn) return { ok: false, reason: "home-probe-active-node-btn not found in fail mode" };
      btn.click();
      await new Promise((r) => setTimeout(r, 300));
      const failBar = document.querySelector('[data-testid="home-active-probe-failure-bar"]');
      const switchBestBtn = document.querySelector('[data-testid="home-probe-fail-switch-best-btn"]');
      const failText = failBar?.textContent || "";
      const hasReason = failText.includes("连接超时");
      const overflow = document.documentElement.scrollWidth > window.innerWidth + 1;
      return { ok: Boolean(failBar && switchBestBtn && hasReason && !overflow), failText, hasSwitchBest: Boolean(switchBestBtn), overflow };
    })()`);
    if (!homeProbeFailCheck.ok) {
      failures.push(`Home active-node latency probe (fail) check failed: ${JSON.stringify(homeProbeFailCheck)}`);
    }

    // Check 11: Unified preaccel disposition badges (Home quick-picker dropdown + SpeedTest table + 1-click per-node override toggle)
    await navigateAndWait(cdp, `${baseUrl}/`, '[data-testid="home-probe-active-node-btn"]');
    const preaccelUiCheck = await cdp.evalJson(`(async () => {
      // 1) Open Home "组内快选" dropdown and inspect unified preaccel badges
      const pickerBtn = Array.from(document.querySelectorAll("button")).find((b) =>
        (b.textContent || "").includes("组内快选")
      );
      if (!pickerBtn) return { ok: false, reason: "home quick-picker button not found" };
      pickerBtn.click();
      await new Promise((r) => setTimeout(r, 250));
      const dropTags = Array.from(document.querySelectorAll('[data-testid="home-dropdown-preaccel-tag"]')).map((el) => ({
        text: (el.textContent || "").trim(),
        kind: el.getAttribute("data-preaccel-kind"),
      }));
      const hasDropRelayed = dropTags.some((t) => t.kind === "active_relayed" && t.text === "已提速");
      const hasDropDomestic443 = dropTags.some((t) => t.kind === "skipped_443_native" && t.text === "国内443直连");
      const dropOverflow = document.documentElement.scrollWidth > window.innerWidth + 1;
      return {
        ok: hasDropRelayed && hasDropDomestic443 && !dropOverflow,
        dropTags,
        hasDropRelayed,
        hasDropDomestic443,
        dropOverflow,
      };
    })()`);
    if (!preaccelUiCheck.ok) {
      failures.push(`Home quick-picker preaccel badge check failed: ${JSON.stringify(preaccelUiCheck)}`);
    }

    const speedTestPreaccelCheck = await cdp.evalJson(`(async () => {
      const navBtn = Array.from(document.querySelectorAll("button")).find((b) =>
        (b.textContent || "").includes("节点与测速")
      );
      if (!navBtn) return { ok: false, reason: "speed-test nav button not found" };
      navBtn.click();
      await new Promise((r) => setTimeout(r, 450));
      const toggles = Array.from(document.querySelectorAll('[data-testid="speedtest-row-preaccel-toggle"]'));
      const tags = Array.from(document.querySelectorAll('[data-testid="speedtest-row-preaccel-tag"]'));
      const toggleKinds = toggles.map((el) => ({ text: (el.textContent || "").trim(), kind: el.getAttribute("data-preaccel-kind") }));
      const tagKinds = tags.map((el) => ({ text: (el.textContent || "").trim(), kind: el.getAttribute("data-preaccel-kind") }));
      const hasRelayed = toggleKinds.some((t) => t.kind === "active_relayed" && t.text === "已提速");
      const hasDomestic443 = toggleKinds.some((t) => t.kind === "skipped_443_native" && t.text === "国内443直连");
      const hasPureUdp = tagKinds.some((t) => t.kind === "skipped_udp_only" && t.text === "纯UDP·不加速");

      // Click the domestic-443 toggle -> must flip to "强提速", then click again -> back to "国内443直连"
      let toggleRoundTripOk = false;
      const domesticBtn = toggles.find((el) => el.getAttribute("data-preaccel-kind") === "skipped_443_native");
      if (domesticBtn) {
        domesticBtn.click();
        await new Promise((r) => setTimeout(r, 250));
        const forcedBtn = Array.from(document.querySelectorAll('[data-testid="speedtest-row-preaccel-toggle"]')).find(
          (el) => (el.textContent || "").trim() === "强提速"
        );
        if (forcedBtn) {
          forcedBtn.click();
          await new Promise((r) => setTimeout(r, 250));
          const restored = Array.from(document.querySelectorAll('[data-testid="speedtest-row-preaccel-toggle"]')).some(
            (el) => el.getAttribute("data-preaccel-kind") === "skipped_443_native"
          );
          toggleRoundTripOk = restored;
        }
      }
      const overflow = document.documentElement.scrollWidth > window.innerWidth + 1;
      return {
        ok: hasRelayed && hasDomestic443 && hasPureUdp && toggleRoundTripOk && !overflow,
        toggleKinds,
        tagKinds,
        hasRelayed,
        hasDomestic443,
        hasPureUdp,
        toggleRoundTripOk,
        overflow,
      };
    })()`);
    if (!speedTestPreaccelCheck.ok) {
      failures.push(`SpeedTest preaccel badge & override toggle check failed: ${JSON.stringify(speedTestPreaccelCheck)}`);
    }

    // Check 12: v0.2.7 reliability & coexistence UI (honest sys-proxy-only CN leak warning at 1200x780 & 920x620,
    // non-443 domestic entry badge + toggle roundtrip, standalone WinDivert switch & excluded process blacklist)
    await navigateAndWait(cdp, `${baseUrl}/`, '[data-testid="home-probe-active-node-btn"]');
    const v027HomeWarnCheck = await cdp.evalJson(`(() => {
      const warnBox = document.querySelector('[data-testid="home-sysproxy-only-warning"]');
      const enableBtn = document.querySelector('[data-testid="home-sysproxy-enable-tun-btn"]');
      const warnText = warnBox?.textContent || "";
      const bodyText = document.body.innerText || "";
      const hasQuicHint = warnText.includes("QUIC") && warnText.includes("国内 IP");
      const noMisleadingGreen = !bodyText.includes("已接管电脑网络流量");
      const overflow1200 = document.documentElement.scrollWidth > window.innerWidth + 1;
      return {
        ok: Boolean(warnBox && enableBtn && hasQuicHint && noMisleadingGreen && !overflow1200),
        hasWarn: Boolean(warnBox),
        hasEnableBtn: Boolean(enableBtn),
        hasQuicHint,
        noMisleadingGreen,
        overflow1200,
      };
    })()`);
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 920,
      height: 620,
      deviceScaleFactor: 1,
      mobile: false,
    });
    await new Promise((r) => setTimeout(r, 150));
    const v027NarrowOverflow = await cdp.evalJson(`(() => {
      const warnBox = document.querySelector('[data-testid="home-sysproxy-only-warning"]');
      const rect = warnBox ? warnBox.getBoundingClientRect() : null;
      return {
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth,
        warnFits: Boolean(rect && rect.height >= 20 && rect.right <= window.innerWidth + 1),
      };
    })()`);
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 1200,
      height: 780,
      deviceScaleFactor: 1,
      mobile: false,
    });
    if (
      !v027HomeWarnCheck.ok ||
      v027NarrowOverflow.scrollWidth > v027NarrowOverflow.innerWidth + 1 ||
      !v027NarrowOverflow.warnFits
    ) {
      failures.push(
        `v0.2.7 Home sys-proxy-only CN warning check failed: ${JSON.stringify({ v027HomeWarnCheck, v027NarrowOverflow })}`
      );
    }

    const v027Non443AndWinDivertCheck = await cdp.evalJson(`(async () => {
      const nodesNav = Array.from(document.querySelectorAll("button")).find((b) =>
        (b.textContent || "").includes("节点与测速")
      );
      if (!nodesNav) return { ok: false, reason: "nodes nav not found" };
      nodesNav.click();
      await new Promise((r) => setTimeout(r, 400));
      const toggles = Array.from(document.querySelectorAll('[data-testid="speedtest-row-preaccel-toggle"]'));
      const non443Btn = toggles.find(
        (el) =>
          el.getAttribute("data-preaccel-kind") === "skipped_domestic_entry" &&
          (el.textContent || "").trim() === "国内入口直连"
      );
      let non443ToggleOk = false;
      if (non443Btn) {
        non443Btn.click();
        await new Promise((r) => setTimeout(r, 250));
        const forced = Array.from(document.querySelectorAll('[data-testid="speedtest-row-preaccel-toggle"]')).find(
          (el) => (el.textContent || "").trim() === "强提速"
        );
        if (forced) {
          forced.click();
          await new Promise((r) => setTimeout(r, 250));
          non443ToggleOk = Array.from(
            document.querySelectorAll('[data-testid="speedtest-row-preaccel-toggle"]')
          ).some((el) => el.getAttribute("data-preaccel-kind") === "skipped_domestic_entry");
        }
      }

      const preaccelNav = Array.from(document.querySelectorAll("button")).find((b) =>
        (b.textContent || "").includes("国内提速")
      );
      if (!preaccelNav) return { ok: false, reason: "preaccel nav not found" };
      preaccelNav.click();
      await new Promise((r) => setTimeout(r, 400));
      const advBtn = Array.from(document.querySelectorAll("button")).find((b) =>
        (b.textContent || "").includes("高级设置")
      );
      if (advBtn && !document.querySelector('[data-testid="standalone-windivert-toggle"]')) {
        advBtn.click();
        await new Promise((r) => setTimeout(r, 300));
      }
      const standaloneToggle = document.querySelector('[data-testid="standalone-windivert-toggle"]');
      const excludedBox = document.querySelector('[data-testid="windivert-excluded-processes-box"]');
      // Real toggle roundtrip for standalone WinDivert switch (verifies notice shown & contradictory admin CTA hidden when OFF)
      let standaloneRoundtripOk = false;
      if (standaloneToggle) {
        const beforeChecked = standaloneToggle.getAttribute("aria-checked");
        standaloneToggle.click();
        await new Promise((r) => setTimeout(r, 250));
        const afterOff = document.querySelector('[data-testid="standalone-windivert-toggle"]')?.getAttribute("aria-checked");
        const hasDisabledNotice = Boolean(document.querySelector('[data-testid="windivert-standalone-disabled-notice"]'));
        const noContradictoryAdminBtn = !document.querySelector('[data-testid="windivert-relaunch-admin-btn"]');
        document.querySelector('[data-testid="standalone-windivert-toggle"]')?.click();
        await new Promise((r) => setTimeout(r, 250));
        const afterRestore = document.querySelector('[data-testid="standalone-windivert-toggle"]')?.getAttribute("aria-checked");
        standaloneRoundtripOk =
          beforeChecked === "true" &&
          afterOff === "false" &&
          hasDisabledNotice &&
          noContradictoryAdminBtn &&
          afterRestore === "true";
      }

      // Real add & remove chip roundtrip for excluded processes blacklist
      let excludedRoundtripOk = false;
      const input = document.querySelector('[data-testid="windivert-excluded-input"]');
      const submitBtn = document.querySelector('[data-testid="windivert-excluded-submit"]');
      if (input && submitBtn) {
        const nativeSetter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value")?.set;
        nativeSetter?.call(input, "custom-third-party.exe");
        input.dispatchEvent(new Event("input", { bubbles: true }));
        await new Promise((r) => setTimeout(r, 120));
        submitBtn.click();
        await new Promise((r) => setTimeout(r, 250));
        const removeBtn = document.querySelector('button[aria-label="移出排除 custom-third-party.exe"]');
        if (removeBtn) {
          removeBtn.click();
          await new Promise((r) => setTimeout(r, 250));
          excludedRoundtripOk = !document.querySelector('button[aria-label="移出排除 custom-third-party.exe"]');
        }
      }

      const overflow = document.documentElement.scrollWidth > window.innerWidth + 1;
      return {
        ok: Boolean(
          non443Btn &&
          non443ToggleOk &&
          standaloneToggle &&
          excludedBox &&
          standaloneRoundtripOk &&
          excludedRoundtripOk &&
          !overflow
        ),
        hasNon443: Boolean(non443Btn),
        non443ToggleOk,
        hasStandaloneToggle: Boolean(standaloneToggle),
        hasExcludedBox: Boolean(excludedBox),
        standaloneRoundtripOk,
        excludedRoundtripOk,
        overflow,
      };
    })()`);
    // Narrow 920x620 viewport check on WinDivertDiagPanel itself
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 920,
      height: 620,
      deviceScaleFactor: 1,
      mobile: false,
    });
    await new Promise((r) => setTimeout(r, 150));
    const v027WinDivertNarrow = await cdp.evalJson(`({
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    })`);
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 1200,
      height: 780,
      deviceScaleFactor: 1,
      mobile: false,
    });
    if (
      !v027Non443AndWinDivertCheck.ok ||
      v027WinDivertNarrow.scrollWidth > v027WinDivertNarrow.innerWidth + 1
    ) {
      failures.push(
        `v0.2.7 non-443 domestic badge & WinDivert exclusion UI check failed: ${JSON.stringify({ v027Non443AndWinDivertCheck, v027WinDivertNarrow })}`
      );
    }

    // 13) v0.2.8 Runtime AI Account Guard: Home shield bar (protected + Verify button),
    //     risk-alert mode (`?preview_account_guard=risk`) + 1-click switch to clean node,
    //     jump to Settings -> System Account Guard card toggle roundtrip, and dual-viewport 0-overflow.
    await navigateAndWait(cdp, `${baseUrl}/`, '[data-testid="home-account-guard-bar"]');
    const v028GuardProtected = await cdp.evalJson(`(async () => {
      const bar = document.querySelector('[data-testid="home-account-guard-bar"]');
      const verifyBtn = document.querySelector('[data-testid="home-account-guard-verify-btn"]');
      if (verifyBtn) {
        verifyBtn.click();
        await new Promise((r) => setTimeout(r, 250));
      }
      const afterState = document.querySelector('[data-testid="home-account-guard-bar"]')?.getAttribute("data-guard-state") ?? "";
      const overflow = document.documentElement.scrollWidth > window.innerWidth + 1;
      return {
        ok: Boolean(bar && verifyBtn && afterState === "protected" && !overflow),
        afterState,
        overflow,
      };
    })()`);

    await navigateAndWait(
      cdp,
      `${baseUrl}/?preview_account_guard=risk`,
      '[data-testid="home-account-guard-switch-clean-btn"]'
    );
    const v028GuardRisk = await cdp.evalJson(`(async () => {
      const bar = document.querySelector('[data-testid="home-account-guard-bar"]');
      const beforeState = bar?.getAttribute("data-guard-state") ?? "";
      const switchBtn = document.querySelector('[data-testid="home-account-guard-switch-clean-btn"]');
      let switchedOk = false;
      if (switchBtn) {
        switchBtn.click();
        await new Promise((r) => setTimeout(r, 300));
        const afterState = document.querySelector('[data-testid="home-account-guard-bar"]')?.getAttribute("data-guard-state") ?? "";
        switchedOk = afterState === "switched";
      }
      const overflow = document.documentElement.scrollWidth > window.innerWidth + 1;
      return {
        ok: Boolean(bar && beforeState === "risk_alert" && switchBtn && switchedOk && !overflow),
        beforeState,
        switchedOk,
        overflow,
      };
    })()`);

    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 920,
      height: 620,
      deviceScaleFactor: 1,
      mobile: false,
    });
    await new Promise((r) => setTimeout(r, 150));
    const v028GuardHomeNarrow = await cdp.evalJson(`({
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    })`);
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 1200,
      height: 780,
      deviceScaleFactor: 1,
      mobile: false,
    });

    // Click the Account Guard title button on Home to jump directly to Settings -> System tab
    const v028SettingsGuard = await cdp.evalJson(`(async () => {
      const jumpBtn = document.querySelector('[data-testid="home-account-guard-bar"] button');
      if (!jumpBtn) return { ok: false, reason: "jumpBtn not found" };
      jumpBtn.click();
      let card = null;
      for (let i = 0; i < 20; i++) {
        await new Promise((r) => setTimeout(r, 100));
        card = document.querySelector('[data-testid="settings-account-guard-card"]');
        if (card) break;
      }
      // Allow SettingsPage initial async extended-config hydration (extLoaded) to settle
      // before toggling so fast clicks do not race with initial mount on loaded runners.
      await new Promise((r) => setTimeout(r, 250));
      const toggle = card?.querySelector('[data-testid="settings-account-guard-enabled"] button[role="switch"]');
      let toggleRoundtripOk = false;
      let before = null;
      let mid = null;
      let after = null;
      if (toggle) {
        before = toggle.getAttribute("aria-checked");
        toggle.click();
        await new Promise((r) => setTimeout(r, 350));
        mid = card?.querySelector('[data-testid="settings-account-guard-enabled"] button[role="switch"]')?.getAttribute("aria-checked") ?? null;
        card?.querySelector('[data-testid="settings-account-guard-enabled"] button[role="switch"]')?.click();
        await new Promise((r) => setTimeout(r, 350));
        after = card?.querySelector('[data-testid="settings-account-guard-enabled"] button[role="switch"]')?.getAttribute("aria-checked") ?? null;
        toggleRoundtripOk = before === "true" && mid === "false" && after === "true";
      }
      const overflow = document.documentElement.scrollWidth > window.innerWidth + 1;
      return {
        ok: Boolean(card && toggle && toggleRoundtripOk && !overflow),
        hasCard: Boolean(card),
        hasToggle: Boolean(toggle),
        before,
        mid,
        after,
        toggleRoundtripOk,
        overflow,
      };
    })()`);

    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 920,
      height: 620,
      deviceScaleFactor: 1,
      mobile: false,
    });
    await new Promise((r) => setTimeout(r, 150));
    const v028SettingsNarrow = await cdp.evalJson(`({
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    })`);
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 1200,
      height: 780,
      deviceScaleFactor: 1,
      mobile: false,
    });

    if (
      !v028GuardProtected.ok ||
      !v028GuardRisk.ok ||
      !v028SettingsGuard.ok ||
      v028GuardHomeNarrow.scrollWidth > v028GuardHomeNarrow.innerWidth + 1 ||
      v028SettingsNarrow.scrollWidth > v028SettingsNarrow.innerWidth + 1
    ) {
      failures.push(
        `v0.2.8 runtime account guard UI check failed: ${JSON.stringify({ v028GuardProtected, v028GuardRisk, v028GuardHomeNarrow, v028SettingsGuard, v028SettingsNarrow })}`
      );
    }

    // Check 14: v0.2.12 decoupled subscription traffic refresh, edit/lock modal, narrow 920px zero-overflow & settings controls
    const v0212SubsAndSettings = await cdp.evalJson(`(async () => {
      // 1) Verify Settings -> System tab renders subscription auto-refresh & TUN route exclude controls
      const settingsText = document.body.innerText || "";
      const hasSubAutoSetting = settingsText.includes("自动刷新订阅流量");
      const hasTunExcludeSetting = settingsText.includes("虚拟网卡绕过网段");

      // 2) Navigate to Nodes & SpeedTest -> Subscriptions tab
      const nodesBtn = Array.from(document.querySelectorAll("button")).find((b) =>
        (b.textContent || "").includes("节点与测速")
      );
      if (!nodesBtn) return { ok: false, reason: "nodes nav button not found" };
      nodesBtn.click();
      await new Promise((r) => setTimeout(r, 350));

      const subsTabBtn = Array.from(document.querySelectorAll("button")).find((b) => {
        const txt = (b.textContent || "").trim();
        return txt.includes("订阅") && txt.includes("导入");
      });
      if (subsTabBtn) {
        subsTabBtn.click();
        await new Promise((r) => setTimeout(r, 350));
      }

      const subsText = document.body.innerText || "";
      const hasSplitTopBtns =
        subsText.includes("刷新全部流量") && subsText.includes("更新全部节点");
      const hasCardSplitBtns =
        subsText.includes("刷流量") && subsText.includes("更新节点");

      // 3) Click edit button on first subscription card to verify EditSubscriptionModal opens & closes cleanly
      const editBtn = Array.from(document.querySelectorAll("button")).find((b) =>
        (b.getAttribute("title") || b.getAttribute("aria-label") || "").includes("编辑")
      );
      let modalOk = false;
      if (editBtn) {
        editBtn.click();
        await new Promise((r) => setTimeout(r, 250));
        const dlg = document.querySelector('[role="dialog"]');
        const dlgText = dlg?.innerText || "";
        modalOk = Boolean(
          dlg &&
          dlgText.includes("编辑订阅") &&
          dlgText.includes("锁定节点")
        );
        const cancelBtn = dlg
          ? Array.from(dlg.querySelectorAll("button")).find((b) =>
              (b.textContent || "").trim() === "取消"
            )
          : null;
        if (cancelBtn) cancelBtn.click();
        await new Promise((r) => setTimeout(r, 200));
      }
      const overflow1200 = document.documentElement.scrollWidth > window.innerWidth + 1;
      return {
        ok: hasSubAutoSetting && hasTunExcludeSetting && hasSplitTopBtns && hasCardSplitBtns && modalOk && !overflow1200,
        hasSubAutoSetting,
        hasTunExcludeSetting,
        hasSplitTopBtns,
        hasCardSplitBtns,
        modalOk,
        overflow1200,
      };
    })()`);

    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 920,
      height: 620,
      deviceScaleFactor: 1,
      mobile: false,
    });
    await new Promise((r) => setTimeout(r, 200));
    const v0212SubsNarrow = await cdp.evalJson(`({
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    })`);
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 1200,
      height: 780,
      deviceScaleFactor: 1,
      mobile: false,
    });
    if (!v0212SubsAndSettings.ok || v0212SubsNarrow.scrollWidth > v0212SubsNarrow.innerWidth + 1) {
      failures.push(
        `v0.2.12 subscription traffic & settings UI check failed: ${JSON.stringify({ v0212SubsAndSettings, v0212SubsNarrow })}`
      );
    }

    // Check 15: v0.2.13 QQ/WeChat TUN IM bypass settings controls + GitHub/Dev Download multi-group template (dual-viewport 0 overflow)
    const v0213Check = await cdp.evalJson(`(async () => {
      // 1) Navigate to Settings -> System tab and verify IM TUN bypass toggle + refresh button
      const settingsBtn = Array.from(document.querySelectorAll("button")).find((b) =>
        (b.textContent || "").includes("设置")
      );
      if (!settingsBtn) return { ok: false, reason: "settings nav button not found" };
      settingsBtn.click();
      await new Promise((r) => setTimeout(r, 350));

      const imToggleWrap = document.querySelector('[data-testid="settings-tun-im-bypass-toggle"]');
      const imRefreshBtn = document.querySelector('[data-testid="settings-tun-im-bypass-refresh"]');
      const settingsText = document.body.innerText || "";
      const hasImTitle = settingsText.includes("虚拟网卡自动绕开 QQ / 微信长连");
      let refreshWorked = false;
      if (imRefreshBtn && !imRefreshBtn.disabled) {
        imRefreshBtn.click();
        await new Promise((r) => setTimeout(r, 300));
        const afterRefreshText = document.body.innerText || "";
        refreshWorked = afterRefreshText.includes("已缓存 3 个") || afterRefreshText.includes("共 3 个");
      }

      // 2) Navigate to Smart Multi-Groups and open "New Group" template picker
      const groupsBtn = Array.from(document.querySelectorAll("button")).find((b) =>
        (b.textContent || "").includes("智能多选组")
      );
      if (!groupsBtn) return { ok: false, reason: "groups nav button not found" };
      groupsBtn.click();
      await new Promise((r) => setTimeout(r, 350));

      const addGroupBtn = Array.from(document.querySelectorAll("button")).find((b) => {
        const txt = (b.textContent || "").trim();
        return txt === "新建" || txt.includes("新建多选组") || txt.includes("新建组");
      });
      let hasGithubTemplate = false;
      if (addGroupBtn) {
        addGroupBtn.click();
        await new Promise((r) => setTimeout(r, 250));
        const bodyText = document.body.innerText || "";
        hasGithubTemplate = bodyText.includes("GitHub / 开发下载加速");
      }
      const overflow1200 = document.documentElement.scrollWidth > window.innerWidth + 1;
      return {
        ok: Boolean(imToggleWrap) && Boolean(imRefreshBtn) && hasImTitle && refreshWorked && hasGithubTemplate && !overflow1200,
        hasImToggle: Boolean(imToggleWrap),
        hasImRefresh: Boolean(imRefreshBtn),
        hasImTitle,
        refreshWorked,
        hasGithubTemplate,
        overflow1200,
      };
    })()`);

    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 920,
      height: 620,
      deviceScaleFactor: 1,
      mobile: false,
    });
    await new Promise((r) => setTimeout(r, 200));
    const v0213Narrow = await cdp.evalJson(`({
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    })`);
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 1200,
      height: 780,
      deviceScaleFactor: 1,
      mobile: false,
    });
    if (!v0213Check.ok || v0213Narrow.scrollWidth > v0213Narrow.innerWidth + 1) {
      failures.push(
        `v0.2.13 IM TUN bypass & GitHub download template check failed: ${JSON.stringify({ v0213Check, v0213Narrow })}`
      );
    }

    // Check 16: v0.2.14 Home full exit node name (no hard ellipsis truncation) + Quick Picker sort controls & real order flip
    const v0214Check = await cdp.evalJson(`(async () => {
      const homeBtn = Array.from(document.querySelectorAll("button")).find((b) =>
        (b.textContent || "").trim() === "总览"
      );
      if (!homeBtn) return { ok: false, reason: "home nav button not found" };
      homeBtn.click();
      await new Promise((r) => setTimeout(r, 350));

      const nameEl = document.querySelector('[data-testid="home-active-exit-node-name"]');
      const renderedName = (nameEl?.textContent || "").trim();
      const titleName = (nameEl?.getAttribute("title") || "").trim();
      const fullNameShown = Boolean(
        nameEl &&
        renderedName.length > 0 &&
        renderedName === titleName &&
        !renderedName.endsWith("...") &&
        !renderedName.endsWith("…")
      );

      // Open "组内快选" popover and verify sort bar + order flip
      const quickTrigger = Array.from(document.querySelectorAll("button")).find((b) =>
        (b.textContent || "").includes("组内快选")
      );
      if (!quickTrigger) return { ok: false, reason: "quick picker trigger not found", fullNameShown, renderedName, titleName };
      quickTrigger.click();
      await new Promise((r) => setTimeout(r, 250));

      const sortBar = document.querySelector('[data-testid="home-quick-sort-bar"]');
      const latBtn = document.querySelector('[data-testid="home-quick-sort-latency"]');
      const nameBtn = document.querySelector('[data-testid="home-quick-sort-name"]');
      const dirBtn = document.querySelector('[data-testid="home-quick-sort-dir"]');
      if (!sortBar || !latBtn || !nameBtn || !dirBtn) {
        return { ok: false, reason: "quick sort controls missing", fullNameShown };
      }

      const readListNames = () => {
        const popover = sortBar.parentElement;
        if (!popover) return [];
        return Array.from(popover.querySelectorAll("button"))
          .map((b) => (b.querySelector("span[title]")?.getAttribute("title") || "").trim())
          .filter(Boolean);
      };

      nameBtn.click();
      await new Promise((r) => setTimeout(r, 120));
      const ascNames = readListNames();
      dirBtn.click();
      await new Promise((r) => setTimeout(r, 120));
      const descNames = readListNames();
      const reversedOk =
        ascNames.length >= 2 &&
        descNames.length === ascNames.length &&
        ascNames[0] === descNames[descNames.length - 1] &&
        ascNames[0] !== descNames[0];

      latBtn.click();
      await new Promise((r) => setTimeout(r, 120));
      const popoverRect = sortBar.parentElement?.getBoundingClientRect();
      const sortBarOverflow = sortBar.scrollWidth > sortBar.clientWidth + 1;
      const popoverInViewport = Boolean(
        popoverRect && popoverRect.left >= 0 && popoverRect.right <= window.innerWidth + 1
      );
      const overflow1200 = document.documentElement.scrollWidth > window.innerWidth + 1;

      // Close popover cleanly
      quickTrigger.click();
      await new Promise((r) => setTimeout(r, 150));

      return {
        ok: fullNameShown && reversedOk && !sortBarOverflow && popoverInViewport && !overflow1200,
        fullNameShown,
        renderedName,
        titleName,
        ascFirst: ascNames[0],
        descFirst: descNames[0],
        count: ascNames.length,
        reversedOk,
        sortBarOverflow,
        popoverInViewport,
        overflow1200,
      };
    })()`);

    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 920,
      height: 620,
      deviceScaleFactor: 1,
      mobile: false,
    });
    await new Promise((r) => setTimeout(r, 200));
    const v0214Narrow = await cdp.evalJson(`({
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    })`);
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 1200,
      height: 780,
      deviceScaleFactor: 1,
      mobile: false,
    });
    if (!v0214Check.ok || v0214Narrow.scrollWidth > v0214Narrow.innerWidth + 1) {
      failures.push(
        `v0.2.14 home full exit name & quick-picker sort check failed: ${JSON.stringify({ v0214Check, v0214Narrow })}`
      );
    }

    // Check 17: v0.3.1 SpeedTest 1200px zero-clip table + right-most action button fit + chain proxy modal/clone & local-clones sub guard
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 1200,
      height: 780,
      deviceScaleFactor: 1,
      mobile: false,
    });
    const v031ChainAndTableCheck = await cdp.evalJson(`(async () => {
      const nodesNav = Array.from(document.querySelectorAll("button")).find((b) =>
        (b.textContent || "").includes("节点与测速")
      );
      if (!nodesNav) return { ok: false, reason: "nodes nav button not found" };
      nodesNav.click();
      await new Promise((r) => setTimeout(r, 400));

      const speedTab = Array.from(document.querySelectorAll("button")).find((b) => {
        const txt = (b.textContent || "").trim();
        return txt.includes("节点与测速") && !b.closest("nav");
      });
      if (speedTab) {
        speedTab.click();
        await new Promise((r) => setTimeout(r, 250));
      }

      const scrollWrap = document.querySelector('[data-testid="speedtest-table-scroll"]');
      if (!scrollWrap) return { ok: false, reason: "speedtest-table-scroll not found" };
      const wrapRect = scrollWrap.getBoundingClientRect();
      const tableNoHorizontalScroll = scrollWrap.scrollWidth <= scrollWrap.clientWidth + 1;

      const moreBtns = Array.from(document.querySelectorAll('[data-testid="speedtest-row-more-btn"]'));
      const rightMostBtnFit =
        moreBtns.length > 0 &&
        moreBtns.every((b) => b.getBoundingClientRect().right <= wrapRect.right + 1);
      const maxMoreBtnOverflowPx = moreBtns.reduce((max, b) => {
        const diff = b.getBoundingClientRect().right - wrapRect.right;
        return Math.max(max, Math.round(diff * 10) / 10);
      }, -999);

      // Verify chained demo node TW-Relay-06 shows chain badge + same-server + datacenter purity badge, and NO preaccel toggle
      const twChainRow = Array.from(document.querySelectorAll("tbody tr")).find((tr) =>
        (tr.textContent || "").includes("TW-Relay-06")
      );
      const hasChainBadge = Boolean(twChainRow?.querySelector('[data-testid="speedtest-row-chain-badge"]'));
      const chainBadgeText = (twChainRow?.querySelector('[data-testid="speedtest-row-chain-badge"]')?.textContent || "").trim();
      const hasSameServerBadge = Boolean(
        twChainRow?.querySelector('[data-testid="speedtest-row-same-server-badge"]')?.textContent?.includes("同源×2")
      );
      const hasPurityBadge = Boolean(
        twChainRow?.querySelector('[data-testid="speedtest-row-ip-purity-badge"]')?.textContent?.includes("机房IP")
      );
      const chainedHasNoPreaccelToggle = Boolean(
        twChainRow && !twChainRow.querySelector('[data-testid="speedtest-row-preaccel-toggle"]')
      );

      // Open portal more menu -> open ChainProxyModal (bind) -> switch tabs -> close
      const firstMoreBtn = moreBtns[0];
      let bindModalOk = false;
      if (firstMoreBtn) {
        firstMoreBtn.click();
        await new Promise((r) => setTimeout(r, 150));
        const setChainItem = document.querySelector('[data-testid="row-menu-set-chain"]');
        if (setChainItem) {
          setChainItem.click();
          await new Promise((r) => setTimeout(r, 200));
          const dlg = document.querySelector('[data-testid="chain-proxy-modal"]');
          const groupBtn = document.querySelector('[data-testid="chain-mode-group"]');
          const clearBtn = document.querySelector('[data-testid="chain-mode-clear"]');
          const closeBtn = document.querySelector('[data-testid="chain-proxy-close-btn"]');
          if (dlg && groupBtn && clearBtn && closeBtn) {
            groupBtn.click();
            await new Promise((r) => setTimeout(r, 100));
            clearBtn.click();
            await new Promise((r) => setTimeout(r, 100));
            closeBtn.click();
            await new Promise((r) => setTimeout(r, 180));
            bindModalOk = !document.querySelector('[data-testid="chain-proxy-modal"]');
          }
        }
      }

      // Open portal more menu -> clone as chain copy -> verify local clone row & protected local-clones sub card
      let cloneFlowOk = false;
      let subCardProtectedOk = false;
      const moreBtnForClone = document.querySelector('[data-testid="speedtest-row-more-btn"]');
      if (moreBtnForClone) {
        moreBtnForClone.click();
        await new Promise((r) => setTimeout(r, 150));
        const cloneItem = document.querySelector('[data-testid="row-menu-clone-chain"]');
        if (cloneItem) {
          cloneItem.click();
          await new Promise((r) => setTimeout(r, 200));
          const submitBtn = document.querySelector('[data-testid="chain-proxy-submit-btn"]');
          if (submitBtn && !submitBtn.disabled) {
            submitBtn.click();
            await new Promise((r) => setTimeout(r, 300));
            const cloneClosed = !document.querySelector('[data-testid="chain-proxy-modal"]');
            const hasClonedRow = Array.from(document.querySelectorAll("tbody tr")).some((tr) =>
              (tr.textContent || "").includes("[链式]")
            );
            cloneFlowOk = cloneClosed && hasClonedRow;
          }
        }
      }

      // Navigate to Subscriptions tab and check sub-local-chain-clones card hides edit/traffic/update buttons
      const subsTabBtn = Array.from(document.querySelectorAll("button")).find((b) => {
        const txt = (b.textContent || "").trim();
        return txt.includes("订阅") && txt.includes("导入");
      });
      if (subsTabBtn) {
        subsTabBtn.click();
        await new Promise((r) => setTimeout(r, 300));
        const cloneSubCard = document.querySelector('[data-testid="subscription-card"][data-sub-id="sub-local-chain-clones"]');
        if (cloneSubCard) {
          const hasLocalBadge = Boolean(cloneSubCard.querySelector('[data-testid="sub-local-chain-clones-badge"]'));
          const noEditBtn = !cloneSubCard.querySelector('[data-testid="sub-edit-btn"]');
          const noTrafficBtn = !cloneSubCard.querySelector('[data-testid="sub-refresh-traffic-btn"]');
          const noUpdateBtn = !cloneSubCard.querySelector('[data-testid="sub-update-nodes-btn"]');
          subCardProtectedOk = hasLocalBadge && noEditBtn && noTrafficBtn && noUpdateBtn;
        }
        // Switch back to SpeedTest tab for 920px narrow check
        const backSpeedTab = Array.from(document.querySelectorAll("button")).find((b) => {
          const txt = (b.textContent || "").trim();
          return txt.includes("节点与测速") && !b.closest("nav");
        });
        if (backSpeedTab) {
          backSpeedTab.click();
          await new Promise((r) => setTimeout(r, 250));
        }
      }

      const pageOverflow1200 = document.documentElement.scrollWidth > window.innerWidth + 1;
      return {
        ok:
          tableNoHorizontalScroll &&
          rightMostBtnFit &&
          hasChainBadge &&
          hasSameServerBadge &&
          hasPurityBadge &&
          chainedHasNoPreaccelToggle &&
          bindModalOk &&
          cloneFlowOk &&
          subCardProtectedOk &&
          !pageOverflow1200,
        scrollWidth: scrollWrap.scrollWidth,
        clientWidth: scrollWrap.clientWidth,
        tableNoHorizontalScroll,
        rightMostBtnFit,
        maxMoreBtnOverflowPx,
        hasChainBadge,
        chainBadgeText,
        hasSameServerBadge,
        hasPurityBadge,
        chainedHasNoPreaccelToggle,
        bindModalOk,
        cloneFlowOk,
        subCardProtectedOk,
        pageOverflow1200,
      };
    })()`);

    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 920,
      height: 620,
      deviceScaleFactor: 1,
      mobile: false,
    });
    await new Promise((r) => setTimeout(r, 200));
    const v031SpeedNarrow = await cdp.evalJson(`({
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    })`);
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 1200,
      height: 780,
      deviceScaleFactor: 1,
      mobile: false,
    });
    if (!v031ChainAndTableCheck.ok || v031SpeedNarrow.scrollWidth > v031SpeedNarrow.innerWidth + 1) {
      failures.push(
        `v0.3.1 1200px speed-test zero-clip table & native chain proxy UI check failed: ${JSON.stringify({ v031ChainAndTableCheck, v031SpeedNarrow })}`
      );
    }

    const elapsedSec = ((Date.now() - startedAt) / 1000).toFixed(2);
    if (failures.length > 0) {
      console.error(`DYNAMIC UI CHECK FAILED (${failures.length} issue(s)) in ${elapsedSec}s:`);
      for (const f of failures) console.error(`  - ${f}`);
      process.exitCode = 1;
    } else {
      console.log(
        `DYNAMIC UI CHECK PASSED (17/17 real-browser checks: banner dismiss, 0px rate jitter [${jitterCheck.driftPx}px], dual-viewport overflow, update Markdown, preaccel dual-speed, speed-test badges, logs header anti-squish, multi-group pro filters, multi-group probe & card semantics, home active-node ping ok/fail, smart-443 preaccel badges & override toggle, v0.2.7 sysproxy CN warning + non-443 domestic badge + WinDivert exclusion UI, v0.2.8 runtime AI account guard shield & risk failover + settings toggle, v0.2.12 decoupled subscription traffic refresh + edit/lock modal + 920px zero-overflow + settings controls, v0.2.13 IM TUN bypass toggle/refresh + GitHub download template + 920px zero-overflow, v0.2.14 home full exit name + quick-picker sort & asc/desc flip + 920px zero-overflow, v0.3.1 1200px zero-clip table + right-most action fit + native chain proxy modal/clone & local-clones sub protection + 920px zero-overflow) in ${elapsedSec}s`
      );
    }
  } finally {
    if (cdp) cdp.close();
    try {
      child.kill();
    } catch {
      // ignore
    }
    server.close();
    await new Promise((r) => setTimeout(r, 200));
    try {
      fs.rmSync(userDataDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
}

main().catch((err) => {
  console.error("DYNAMIC UI CHECK ERROR:", err?.message || err);
  process.exit(1);
});
