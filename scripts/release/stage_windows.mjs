#!/usr/bin/env node
/**
 * Stage Windows release artifacts into unified `release-assets/`:
 *   - MSI installer (+ optional `.sig`)
 *   - NSIS setup installer (+ optional `.sig`)
 *   - Portable ZIP bundle (with `portable.flag`, `cli/catcloud.exe`, `resources/bin/mihomo.exe`, `resources/service/catcloud-service.exe`, `README-QuickStart.txt`, `version.json`)
 *   - Headless `catcloud` CLI ZIP archive
 *
 * Zero external npm dependencies (Node.js 20+ ESM, includes built-in RFC 1951 Deflate ZIP writer).
 */

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..", "..");

const ARCH_MAP = {
  "x86_64-pc-windows-msvc": { shortArch: "x64", cliArch: "x86_64", peMachine: 0x8664 },
  "aarch64-pc-windows-msvc": { shortArch: "arm64", cliArch: "aarch64", peMachine: 0xaa64 },
};

// Standard IEEE 802.3 CRC-32 lookup table for deterministic ZIP creation.
const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function dosDateTime(date) {
  const year = Math.max(1980, date.getUTCFullYear());
  const dosTime =
    ((date.getUTCHours() & 0x1f) << 11) |
    ((date.getUTCMinutes() & 0x3f) << 5) |
    ((date.getUTCSeconds() >> 1) & 0x1f);
  const dosDate =
    (((year - 1980) & 0x7f) << 9) |
    (((date.getUTCMonth() + 1) & 0x0f) << 5) |
    (date.getUTCDate() & 0x1f);
  return { dosTime, dosDate };
}

/**
 * Create a compliant, POSIX-path ZIP archive using Node `zlib.deflateRawSync`.
 * Guarantees zero backslashes, zero symlinks, and compatibility with CatCloud's Rust updater.
 * @param {Array<{ name: string, data: Buffer }>} entries
 */
export function buildZipBuffer(entries) {
  const now = new Date();
  const { dosTime, dosDate } = dosDateTime(now);
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of entries) {
    const posixName = entry.name.replace(/\\/g, "/").replace(/^\/+/, "");
    if (!posixName || posixName.split("/").includes("..")) {
      throw new Error(`Unsafe ZIP entry name: ${entry.name}`);
    }
    const nameBuf = Buffer.from(posixName, "utf8");
    const raw = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data);
    const deflated = zlib.deflateRawSync(raw, { level: 9 });
    const useDeflate = deflated.length < raw.length;
    const payload = useDeflate ? deflated : raw;
    const method = useDeflate ? 8 : 0;
    const checksum = crc32(raw);

    // Local file header (30 bytes + filename)
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4); // version needed: 2.0
    lfh.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(dosTime, 10);
    lfh.writeUInt16LE(dosDate, 12);
    lfh.writeUInt32LE(checksum, 14);
    lfh.writeUInt32LE(payload.length, 18);
    lfh.writeUInt32LE(raw.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);

    localParts.push(lfh, nameBuf, payload);

    // Central directory file header (46 bytes + filename)
    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(0x0314, 4); // version made by: Unix / 2.0
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(0x0800, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt16LE(dosTime, 12);
    cdh.writeUInt16LE(dosDate, 14);
    cdh.writeUInt32LE(checksum, 16);
    cdh.writeUInt32LE(payload.length, 20);
    cdh.writeUInt32LE(raw.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30);
    cdh.writeUInt16LE(0, 32);
    cdh.writeUInt16LE(0, 34);
    cdh.writeUInt16LE(0, 36);
    cdh.writeUInt32LE((0o100644 << 16) >>> 0, 38); // regular file permissions
    cdh.writeUInt32LE(offset, 42);

    centralParts.push(cdh, nameBuf);
    offset += lfh.length + nameBuf.length + payload.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

function readDefaultVersion() {
  const conf = JSON.parse(fs.readFileSync(path.join(ROOT, "src-tauri", "tauri.conf.json"), "utf8"));
  return String(conf.version).replace(/^[vV]/, "");
}

function findSingleFile(dir, predicate) {
  if (!fs.existsSync(dir)) return null;
  const files = fs
    .readdirSync(dir)
    .filter((name) => predicate(name))
    .sort();
  return files.length > 0 ? path.join(dir, files[0]) : null;
}

function copyWithOptionalSig(srcFile, destFile, staged) {
  fs.copyFileSync(srcFile, destFile);
  staged.push(path.basename(destFile));
  const sigSrc = `${srcFile}.sig`;
  if (fs.existsSync(sigSrc)) {
    const sigDest = `${destFile}.sig`;
    fs.copyFileSync(sigSrc, sigDest);
    staged.push(path.basename(sigDest));
  }
}

function assertValidPeExecutable(buf, label, { expectedMachine = null, expectedSubsystems = null } = {}) {
  if (buf.length < 0x40 || buf[0] !== 0x4d || buf[1] !== 0x5a) {
    throw new Error(`Refusing to package ${label}: invalid DOS/MZ PE header`);
  }
  const peOff = buf.readUInt32LE(0x3c);
  if (
    peOff + 24 + 70 > buf.length ||
    buf[peOff] !== 0x50 ||
    buf[peOff + 1] !== 0x45 ||
    buf[peOff + 2] !== 0x00 ||
    buf[peOff + 3] !== 0x00
  ) {
    throw new Error(`Refusing to package ${label}: truncated or invalid PE signature`);
  }
  const machine = buf.readUInt16LE(peOff + 4);
  if (expectedMachine !== null && machine !== expectedMachine) {
    throw new Error(
      `Refusing to package ${label}: PE Machine=0x${machine.toString(16)} (expected 0x${expectedMachine.toString(16)})`
    );
  }
  const subsys = buf.readUInt16LE(peOff + 24 + 68);
  if (expectedSubsystems && !expectedSubsystems.includes(subsys)) {
    throw new Error(
      `Refusing to package ${label}: PE Subsystem=${subsys} (expected ${expectedSubsystems.join(" or ")})`
    );
  }
}

function parseArgs(argv) {
  const opts = {
    target: "x86_64-pc-windows-msvc",
    version: readDefaultVersion(),
    targetDir: path.join(ROOT, "target"),
    outDir: path.join(ROOT, "release-assets"),
    mihomoBin: path.join(ROOT, "src-tauri", "resources", "bin", "mihomo.exe"),
    serviceBin: path.join(ROOT, "src-tauri", "resources", "service", "catcloud-service.exe"),
    serviceBinExplicit: false,
    dryRun: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--target") {
      if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) {
        const val = argv[++i].trim();
        if (val) opts.target = val;
      }
    } else if (arg === "--version") {
      if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) {
        const val = argv[++i].trim().replace(/^[vV]/, "");
        if (val) opts.version = val;
      }
    } else if (arg === "--target-dir") {
      if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) {
        const val = argv[++i].trim();
        if (val) opts.targetDir = path.resolve(val);
      }
    } else if (arg === "--out-dir") {
      if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) {
        const val = argv[++i].trim();
        if (val) opts.outDir = path.resolve(val);
      }
    } else if (arg === "--mihomo-bin") {
      if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) {
        const val = argv[++i].trim();
        if (val) opts.mihomoBin = path.resolve(val);
      }
    } else if (arg === "--service-bin") {
      if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) {
        const val = argv[++i].trim();
        if (val) {
          opts.serviceBin = path.resolve(val);
          opts.serviceBinExplicit = true;
        }
      }
    } else if (arg === "--dry-run") {
      opts.dryRun = true;
    } else if (arg === "--help" || arg === "-h") {
      console.log(`Usage: node scripts/release/stage_windows.mjs [options]

Options:
  --target <triple>    x86_64-pc-windows-msvc | aarch64-pc-windows-msvc
  --version <X.Y.Z>    Release SemVer without leading 'v'
  --target-dir <path>  Cargo target root (default: ./target)
  --out-dir <path>     Staging directory (default: ./release-assets)
  --mihomo-bin <path>  Bundled Mihomo executable path
  --service-bin <path> Bundled Windows TUN helper service executable path
  --dry-run            Print planned outputs without requiring compiled artifacts
`);
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  if (!ARCH_MAP[opts.target]) {
    throw new Error(`Unsupported Windows target: ${opts.target}`);
  }
  return opts;
}

function resolveReleaseDir(targetDir, target) {
  const targetRelease = path.join(targetDir, target, "release");
  if (fs.existsSync(targetRelease)) return targetRelease;
  return path.join(targetDir, "release");
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const { shortArch, cliArch, peMachine } = ARCH_MAP[opts.target];
  const releaseDir = resolveReleaseDir(opts.targetDir, opts.target);
  const bundleDir = path.join(releaseDir, "bundle");

  const planned = {
    msi: `CatCloud-${opts.version}-windows-${shortArch}.msi`,
    nsis: `CatCloud-${opts.version}-windows-${shortArch}-setup.exe`,
    portableZip: `CatCloud-${opts.version}-windows-${shortArch}-portable.zip`,
    cliZip: `catcloud-windows-${cliArch}.zip`,
  };

  if (opts.dryRun) {
    console.log(
      JSON.stringify(
        {
          dry_run: true,
          target: opts.target,
          release_dir: releaseDir,
          service_bin: opts.serviceBin,
          planned,
        },
        null,
        2
      )
    );
    return;
  }

  fs.mkdirSync(opts.outDir, { recursive: true });
  const staged = [];

  // 1. MSI installer
  const msiSrc = findSingleFile(path.join(bundleDir, "msi"), (n) => n.toLowerCase().endsWith(".msi"));
  if (!msiSrc) {
    throw new Error(`MSI installer not found under ${path.join(bundleDir, "msi")}`);
  }
  copyWithOptionalSig(msiSrc, path.join(opts.outDir, planned.msi), staged);

  // 2. NSIS setup installer
  const nsisSrc = findSingleFile(path.join(bundleDir, "nsis"), (n) =>
    n.toLowerCase().endsWith(".exe")
  );
  if (!nsisSrc) {
    throw new Error(`NSIS installer not found under ${path.join(bundleDir, "nsis")}`);
  }
  copyWithOptionalSig(nsisSrc, path.join(opts.outDir, planned.nsis), staged);

  // 3. Portable ZIP archive (with top-level folder, portable.flag, cli/catcloud.exe, mihomo.exe, catcloud-service.exe, quickstart, and version.json)
  // NOTE: On case-insensitive Windows NTFS, `fs.existsSync("CatCloud.exe")` matches `catcloud.exe` (headless CLI)!
  // Always prefer `catcloud-desktop.exe`, verify exact directory entry casing, and enforce PE Subsystem=2 (GUI).
  const releaseEntries = fs.existsSync(releaseDir) ? fs.readdirSync(releaseDir) : [];
  let desktopExe = null;
  if (releaseEntries.includes("catcloud-desktop.exe")) {
    desktopExe = path.join(releaseDir, "catcloud-desktop.exe");
  } else if (releaseEntries.includes("CatCloud.exe")) {
    desktopExe = path.join(releaseDir, "CatCloud.exe");
  }
  if (!desktopExe || !fs.existsSync(desktopExe)) {
    throw new Error(`Desktop binary not found in ${releaseDir} (expected catcloud-desktop.exe or exact-case CatCloud.exe)`);
  }
  const cliBin = path.join(releaseDir, "catcloud.exe");
  if (!fs.existsSync(cliBin)) {
    throw new Error(`Headless CLI binary not found: ${cliBin}`);
  }
  if (path.resolve(desktopExe).toLowerCase() === path.resolve(cliBin).toLowerCase()) {
    throw new Error(`Desktop binary resolved to headless CLI (${desktopExe}); refusing to package CLI as CatCloud.exe`);
  }
  const desktopBuf = fs.readFileSync(desktopExe);
  assertValidPeExecutable(desktopBuf, `${path.basename(desktopExe)} as CatCloud.exe`, {
    expectedMachine: peMachine,
    expectedSubsystems: [2],
  });
  if (!desktopBuf.includes(Buffer.from("assets/index-", "ascii"))) {
    throw new Error(`Refusing to package ${path.basename(desktopExe)}: missing embedded custom-protocol frontend assets`);
  }
  const cliBuf = fs.readFileSync(cliBin);
  assertValidPeExecutable(cliBuf, "cli/catcloud.exe", {
    expectedMachine: peMachine,
    expectedSubsystems: [2, 3],
  });
  if (!fs.existsSync(opts.mihomoBin)) {
    throw new Error(`Bundled Mihomo binary missing: ${opts.mihomoBin}`);
  }
  const mihomoBuf = fs.readFileSync(opts.mihomoBin);
  assertValidPeExecutable(mihomoBuf, "resources/bin/mihomo.exe", {
    expectedMachine: peMachine,
    expectedSubsystems: [2, 3],
  });

  let serviceBin = opts.serviceBin;
  if (!fs.existsSync(serviceBin) && !opts.serviceBinExplicit) {
    const fallbackServiceBin = path.join(releaseDir, "catcloud-service.exe");
    if (fs.existsSync(fallbackServiceBin)) {
      serviceBin = fallbackServiceBin;
    }
  }
  if (!fs.existsSync(serviceBin)) {
    throw new Error(`Bundled Windows TUN helper service binary missing: ${opts.serviceBin}`);
  }
  const serviceBuf = fs.readFileSync(serviceBin);
  assertValidPeExecutable(serviceBuf, "resources/service/catcloud-service.exe", {
    expectedMachine: peMachine,
    expectedSubsystems: [2, 3],
  });

  let mihomoVersion = null;
  const mihomoMetaPath = path.join(path.dirname(opts.mihomoBin), "mihomo.meta.json");
  if (fs.existsSync(mihomoMetaPath)) {
    try {
      mihomoVersion = JSON.parse(fs.readFileSync(mihomoMetaPath, "utf8")).version || null;
    } catch {
      mihomoVersion = null;
    }
  }

  const quickStartText = [
    `猫猫云梯（CatCloud）v${opts.version} Windows 绿色便携版快速上手`,
    "================================================================",
    "",
    "1. 开箱即用：",
    "   - 完整解压本压缩包到任意可写目录（勿直接在压缩包内双击）。",
    "   - 双击 CatCloud.exe 启动；全部配置与数据库保存在同级 ./data/ 目录，不污染系统目录。",
    "   - 首次运行若 Windows SmartScreen 弹出未签名提醒，点击「更多信息」->「仍要运行」即可。",
    "",
    "2. 两种最快的上手方式：",
    "   - 朋友分享包导入：打开「节点与测速 -> 订阅与导入」点击「导入分享包 (.zip)」，或在「国内提速」页点击「分享包」一键导入。",
    "   - 订阅链接 / 本地迁移：打开「节点与测速 -> 订阅与导入」，粘贴订阅链接或只读导入其它开源客户端配置。",
    "",
    "3. 管理员权限与后台服务说明（按需）：",
    "   - 仅使用系统代理（浏览器等）无需管理员权限。",
    "   - 首次开启「虚拟网卡（接管全部桌面软件 / IDE）」时，按提示一次性授权后台服务，后续开关与重启免 UAC，主界面保持普通权限运行；也可随时在「设置 -> 常规与代理」中卸载服务或改用临时管理员重启。",
    "   - 点击「开启国内提速」（含底层全局透明提速 / WinDivert）时，按界面提示确认管理员权限即可。",
    "",
    "4. AI 助手与问题反馈：",
    "   - 左侧点击「AI 助手」：发给网页 AI 点左卡「复制新手上手指南 / 复制排障诊断包」；发给本机 AI Agent 点右卡「复制本机 Agent 引导 / 复制完整排障包」（会自动附带本目录内置的 cli\\catcloud.exe 精确路径）。",
    "   - 遇到任何问题或建议，可在「AI 助手」页顶栏点击「反馈问题到 GitHub」或底部「复制脱敏摘要并打开 GitHub Issue」。",
    "",
  ].join("\r\n");

  const portableRoot = `CatCloud-${opts.version}-windows-${shortArch}-portable`;
  const portableEntries = [
    { name: `${portableRoot}/CatCloud.exe`, data: desktopBuf },
    { name: `${portableRoot}/cli/catcloud.exe`, data: cliBuf },
    {
      name: `${portableRoot}/portable.flag`,
      data: Buffer.from("CatCloud portable mode marker. User data is stored in ./data/\n", "utf8"),
    },
    {
      name: `${portableRoot}/resources/bin/mihomo.exe`,
      data: mihomoBuf,
    },
    {
      name: `${portableRoot}/resources/service/catcloud-service.exe`,
      data: serviceBuf,
    },
    {
      name: `${portableRoot}/README-QuickStart.txt`,
      data: Buffer.from(quickStartText, "utf8"),
    },
    {
      name: `${portableRoot}/version.json`,
      data: Buffer.from(
        `${JSON.stringify(
          {
            version: opts.version,
            target: opts.target,
            arch: shortArch,
            edition: "portable",
            cli_bundled: true,
            service_bundled: true,
            mihomo_version: mihomoVersion,
            built_at: new Date().toISOString(),
          },
          null,
          2
        )}\n`,
        "utf8"
      ),
    },
  ];

  const webview2Dll = path.join(releaseDir, "WebView2Loader.dll");
  if (fs.existsSync(webview2Dll)) {
    portableEntries.push({
      name: `${portableRoot}/WebView2Loader.dll`,
      data: fs.readFileSync(webview2Dll),
    });
  }

  const licensePath = path.join(ROOT, "LICENSE");
  if (fs.existsSync(licensePath)) {
    portableEntries.push({
      name: `${portableRoot}/LICENSE`,
      data: fs.readFileSync(licensePath),
    });
  }

  const portableZipBuf = buildZipBuffer(portableEntries);
  fs.writeFileSync(path.join(opts.outDir, planned.portableZip), portableZipBuf);
  staged.push(planned.portableZip);

  // 4. Headless CLI ZIP archive
  const cliEntries = [{ name: "catcloud.exe", data: cliBuf }];
  if (fs.existsSync(licensePath)) {
    cliEntries.push({ name: "LICENSE", data: fs.readFileSync(licensePath) });
  }
  fs.writeFileSync(path.join(opts.outDir, planned.cliZip), buildZipBuffer(cliEntries));
  staged.push(planned.cliZip);

  console.log(`[stage_windows] Staged ${staged.length} files into ${opts.outDir}:`);
  for (const name of staged) {
    console.log(`  - ${name}`);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main();
  } catch (err) {
    console.error(`[stage_windows] ERROR: ${err.message}`);
    process.exit(1);
  }
}
