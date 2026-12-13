// magpie-portal-hub — 本地 web 面板
//
// 整合所有控件（对应五个需求）：
//   ① 隧道区：永久域名/临时域名双模、地址+二维码、复制、永久域名配置
//   ② 请求区：最近调用表、按 key 分类（重命名/换图标）
//   ③ 模型区：扫描模型带徽标（免费/倍率/上下文）、勾选白名单
//   ④ 密钥区：固定 key 列表、签发/重新生成/复制
//   ⑤ LAN 区：内嵌 LAN 共享控件（开关/密钥/加入链接/CIDR 展示）
//
// 面板本身只在 127.0.0.1 监听（不暴露到隧道），无需鉴权。
// 运行态全在 .cache/magpie，面板不往插件目录写任何东西。

import { createServer } from "node:http";
import { execFile } from "node:child_process";
import { createWriteStream, existsSync, readFileSync, mkdirSync, renameSync, rmSync, chmodSync } from "node:fs";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import os from "node:os";

import { tunnelState, saveTunnelState, rawProbe, PROXY_PORT, stopTunnel, startTunnel, cfStatus, CF_INSTALL_PATH, CF_PROXY } from "./tunnel.mjs";
import { startGradioTunnel, startGradioProbe, stopGradioTunnel, gradioStatus } from "./gradio.mjs";
import { getProxyStatus } from "./proxy.mjs";
import { loadConfig, saveConfig, scanModels, ctxLabel } from "./models.mjs";
import { listKeys, createKey, regenerateKey, renameKey, deleteKey, setKeyIcon } from "./keys.mjs";
import { recentCalls, clearRequests, installIcon, setAgentIcon, renameAgent } from "./requests.mjs";
import { getLanStatus, setLanEnabled, setLanKey, getLanKeySecret, detectLanIp } from "./lan.mjs";

const ROOT = dirname(fileURLToPath(import.meta.url));
const ICON_SRC = join(ROOT, "assets", "portal-hub.png");

const HOME = process.env.USERPROFILE || os.homedir();
const MAGPIE_CACHE = join(HOME, ".cache", "magpie");

// 面板端口：默认 3455/3456（红线 6 允许）；隔离测试可用 PORTAL_HUB_PANEL_PORT 覆盖
const PANEL_PORTS = process.env.PORTAL_HUB_PANEL_PORT
  ? [Number(process.env.PORTAL_HUB_PANEL_PORT)]
  : [3455, 3456];

export const panelState = { port: null, error: null, opened: false };

export function log(msg) {
  try { console.log(`[portal-hub] ${new Date().toISOString()} ${msg}`); } catch {}
}

// ---------- 打开控制面板（仅显式入口） ----------
// 只有一条路径：Magpie 卡片按钮「打开控制面板」→ openPanelNow()。
// 不做任何「启动/定时自动拉起」：Magpie 会频繁重载插件宿主，自动打开会反复弹窗。
// PORTAL_HUB_NO_OPEN=1 仅供隔离测试使用（不真的开浏览器）。
function openBrowser(url) {
  if (process.env.PORTAL_HUB_NO_OPEN === "1") return { ok: false, reason: "disabled" };
  try {
    // 红线 4：execFile 带回调，回调内 try/catch
    execFile("cmd", ["/c", "start", "", url], { windowsHide: true, timeout: 10000 }, (err) => {
      try { if (err) log(`打开浏览器失败: ${err.message}`); } catch {}
    });
    log(`已打开控制面板: ${url}`);
    return { ok: true, url };
  } catch (e) {
    try { log(`打开浏览器异常: ${e?.message}`); } catch {}
    return { ok: false, reason: String(e?.message || e) };
  }
}

// 供 Magpie 卡片动作调用：显式打开
export function openPanelNow() {
  if (!panelState.port) return { ok: false, reason: "面板尚未启动" };
  return openBrowser(`http://127.0.0.1:${panelState.port}`);
}

// ⚠ 已按用户要求**彻底移除所有「启动/定时自动拉起面板」逻辑**（2026-12-02）：
//   自动弹窗在频繁热重载的 Magpie 宿主里会反复扰民，且曾因「删函数漏删调用点」
//   引发宿主崩溃循环（事故三）。现在打开面板只有一条显式入口：
//   Magpie 卡片按钮「打开控制面板」→ openPanelNow()。此处不再保留任何自动打开代码。

export function panelUrl() {
  return panelState.port ? `http://127.0.0.1:${panelState.port}` : null;
}

// ---------- cloudflared 一键安装 ----------
// 只下载 cloudflare/cloudflared 官方 release 资产，并用 GitHub API 返回的
// sha256 digest 校验后才落盘到 ~/.cache/magpie。国内默认经 gh-proxy 加速，
// 直连成功时优先直连；两种都失败才报错。
const CF_RELEASE_API = process.env.PORTAL_HUB_CF_API ||
  "https://api.github.com/repos/cloudflare/cloudflared/releases/latest";
const CF_PROXY_PREFIX = CF_PROXY && !CF_PROXY.endsWith("/") ? CF_PROXY + "/" : CF_PROXY;

const cfInstall = {
  state: "idle", // idle | running | done | error
  phase: "",
  received: 0,
  total: 0,
  version: "",
  error: "",
  at: 0,
};

function cfSnapshot() {
  let percent = 0;
  if (cfInstall.total > 0) {
    percent = Math.min(100, Math.round((cfInstall.received / cfInstall.total) * 100));
  } else if (cfInstall.state === "done") {
    percent = 100;
  }
  return {
    state: cfInstall.state,
    phase: cfInstall.phase,
    received: cfInstall.received,
    total: cfInstall.total,
    percent: percent,
    version: cfInstall.version,
    error: cfInstall.error,
    at: cfInstall.at,
  };
}

function cfAssetName() {
  const p = process.platform;
  const a = process.arch;
  if (p === "win32" && a === "x64") return "cloudflared-windows-amd64.exe";
  if (p === "linux" && a === "x64") return "cloudflared-linux-amd64";
  if (p === "linux" && a === "arm64") return "cloudflared-linux-arm64";
  return null;
}

async function fetchJson(url, ms) {
  const ctrl = new AbortController();
  const timer = setTimeout(function () { ctrl.abort(); }, ms || 20000);
  try {
    const res = await fetch(url, {
      signal: ctrl.signal,
      headers: { "user-agent": "magpie-portal-hub", accept: "application/vnd.github+json" },
    });
    if (!res.ok) throw new Error("HTTP " + res.status);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

async function fetchRelease() {
  try {
    return await fetchJson(CF_RELEASE_API, 15000);
  } catch (e) {
    if (!CF_PROXY_PREFIX) throw e;
    return await fetchJson(CF_PROXY_PREFIX + CF_RELEASE_API, 25000);
  }
}

async function downloadAsset(url, tmp) {
  const ctrl = new AbortController();
  let timer = setTimeout(function () { ctrl.abort(); }, 20000);
  let ws = null;
  try {
    const res = await fetch(url, { signal: ctrl.signal, redirect: "follow" });
    if (!res.ok) throw new Error("HTTP " + res.status);
    if (!res.body) throw new Error("下载流为空");
    cfInstall.total = Number(res.headers.get("content-length") || 0) || cfInstall.total || 0;
    cfInstall.received = 0;
    clearTimeout(timer);
    timer = setTimeout(function () { ctrl.abort(); }, 10 * 60 * 1000);

    const hash = createHash("sha256");
    ws = createWriteStream(tmp);
    for await (const chunk of res.body) {
      const buf = Buffer.from(chunk);
      hash.update(buf);
      cfInstall.received += buf.length;
      if (!ws.write(buf)) await once(ws, "drain");
    }
    await new Promise(function (resolve, reject) {
      ws.end(function (err) { if (err) reject(err); else resolve(); });
    });
    ws = null;
    return hash.digest("hex");
  } finally {
    clearTimeout(timer);
    if (ws) { try { ws.destroy(); } catch (e) {} }
  }
}

async function runCfInstall() {
  const assetName = cfAssetName();
  if (!assetName) throw new Error("当前平台暂不支持一键安装，请手动安装 cloudflared");

  cfInstall.state = "running";
  cfInstall.phase = "获取版本信息";
  cfInstall.received = 0;
  cfInstall.total = 0;
  cfInstall.version = "";
  cfInstall.error = "";

  const release = await fetchRelease();
  const assets = Array.isArray(release.assets) ? release.assets : [];
  const asset = assets.find(function (a) { return a && a.name === assetName; });
  if (!asset || !asset.browser_download_url) throw new Error("官方发布中未找到 " + assetName);

  const want = String(asset.digest || "").replace(/^sha256:/i, "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(want)) throw new Error("官方发布未提供 SHA256 校验值，已停止安装");

  cfInstall.version = release.tag_name || "";
  cfInstall.total = Number(asset.size) || 0;
  mkdirSync(MAGPIE_CACHE, { recursive: true });
  const tmp = CF_INSTALL_PATH + ".download";
  try { rmSync(tmp, { force: true }); } catch (e) {}

  cfInstall.phase = "下载 cloudflared";
  let got;
  try {
    got = await downloadAsset(asset.browser_download_url, tmp);
  } catch (e) {
    if (!CF_PROXY_PREFIX) throw e;
    cfInstall.phase = "直连失败，改用加速站";
    cfInstall.received = 0;
    cfInstall.total = 0;
    try { rmSync(tmp, { force: true }); } catch (e2) {}
    got = await downloadAsset(CF_PROXY_PREFIX + asset.browser_download_url, tmp);
  }

  cfInstall.phase = "校验文件";
  if (got !== want) {
    try { rmSync(tmp, { force: true }); } catch (e) {}
    throw new Error("SHA256 校验失败，已删除下载文件");
  }

  cfInstall.phase = "部署";
  try { rmSync(CF_INSTALL_PATH, { force: true }); } catch (e) {}
  renameSync(tmp, CF_INSTALL_PATH);
  try { if (process.platform !== "win32") chmodSync(CF_INSTALL_PATH, 0o755); } catch (e) {}

  cfInstall.state = "done";
  cfInstall.phase = "安装完成";
  cfInstall.at = Date.now();
}

function startCfInstall() {
  if (cfInstall.state === "running") return { ok: false, error: "正在安装" };
  cfInstall.state = "running";
  cfInstall.phase = "准备中";
  cfInstall.received = 0;
  cfInstall.total = 0;
  cfInstall.version = "";
  cfInstall.error = "";
  cfInstall.at = Date.now();

  runCfInstall().catch(function (e) {
    cfInstall.state = "error";
    cfInstall.phase = "安装失败";
    cfInstall.error = String((e && e.message) || e).slice(0, 300);
    cfInstall.at = Date.now();
    try { log("[portal-hub][cf-install] " + cfInstall.error); } catch (e2) {}
    try { rmSync(CF_INSTALL_PATH + ".download", { force: true }); } catch (e3) {}
  });

  return { ok: true };
}

// ---------- API 路由 ----------

async function handleApi(req, res, url) {
  const method = req.method;
  const p = url.pathname;

  // 状态总览
  if (method === "GET" && p === "/api/state") {
    const cfg = loadConfig();
    return json(res, {
      tunnel: {
        url: tunnelState.url, alive: tunnelState.alive, permanent: tunnelState.permanent || cfg.permanentDomain,
        restarts: tunnelState.restarts, lastProbeOk: tunnelState.lastProbeOk, lastChange: tunnelState.lastChange,
        mode: cfg.tunnelMode,
      },
      proxy: getProxyStatus(),
      cf: cfStatus(),
      install: cfSnapshot(),
      gradio: gradioStatus(),
      lan: getLanStatus(),
      config: { permanentDomain: cfg.permanentDomain, enforceWhitelist: cfg.enforceWhitelist, tunnelMode: cfg.tunnelMode },
      keys: listKeys(),
    });
  }

  // cloudflared 一键安装
  if (method === "GET" && p === "/api/cloudflared") {
    return json(res, Object.assign({}, cfStatus(), { install: cfSnapshot() }));
  }
  if (method === "POST" && p === "/api/cloudflared/install") {
    return json(res, startCfInstall());
  }
  if (method === "GET" && p === "/api/cloudflared/install/status") {
    return json(res, cfSnapshot());
  }

  // 模型扫描
  if (method === "GET" && p === "/api/models") {
    const cfg = loadConfig();
    const models = await scanModels();
    return json(res, { models, allowed: cfg.allowedModels, enforceWhitelist: cfg.enforceWhitelist });
  }

  // 保存白名单
  if (method === "POST" && p === "/api/whitelist") {
    const body = await readJsonBody(req);
    const cfg = loadConfig();
    cfg.allowedModels = Array.isArray(body.allowed) ? body.allowed : [];
    if (typeof body.enforceWhitelist === "boolean") cfg.enforceWhitelist = body.enforceWhitelist;
    saveConfig(cfg);
    return json(res, { ok: true, allowed: cfg.allowedModels, enforceWhitelist: cfg.enforceWhitelist });
  }

  // 永久域名配置
  if (method === "POST" && p === "/api/permanent-domain") {
    const body = await readJsonBody(req);
    const domain = (body.domain || "").trim().replace(/\/+$/, "");
    const cfg = loadConfig();
    cfg.permanentDomain = domain;
    cfg.tunnelMode = "auto";
    saveConfig(cfg);
    tunnelState.permanent = domain || null;
    saveTunnelState();
    // 切换模式：填了永久域名 → 停临时隧道、直接激活；清空 → 重拉临时隧道
    if (domain) {
      stopGradioTunnel();
      await stopTunnel();
      tunnelState.url = domain;
      tunnelState.alive = true;
      saveTunnelState();
    } else {
      stopGradioTunnel();
      tunnelState.url = null;
      tunnelState.alive = false;
      saveTunnelState();
      // 触发临时隧道重启（通过重新 startTunnel，由 index 持有的 client 不可得，这里用 stop+下轮探测）
    }
    return json(res, { ok: true, permanentDomain: domain, note: domain ? "永久域名已激活" : "已切回临时域名模式，隧道将自动重启" });
  }

  // 实验性 Gradio 临时隧道（可选）
  if (method === "POST" && p === "/api/tunnel/gradio") {
    const cfg = loadConfig();
    cfg.tunnelMode = "gradio";
    saveConfig(cfg);
    try { await stopTunnel(); } catch (e) {}
    stopGradioTunnel();
    startGradioTunnel(null);
    startGradioProbe();
    return json(res, { ok: true, mode: "gradio", gradio: gradioStatus() });
  }
  if (method === "POST" && p === "/api/tunnel/auto") {
    const cfg = loadConfig();
    cfg.tunnelMode = "auto";
    saveConfig(cfg);
    stopGradioTunnel();
    tunnelState.permanent = cfg.permanentDomain || null;
    startTunnel(null);
    return json(res, { ok: true, mode: "auto" });
  }

  // 最近请求
  if (method === "GET" && p === "/api/requests") {
    return json(res, { recent: recentCalls(100) });
  }
  if (method === "POST" && p === "/api/requests/clear") {
    return json(res, clearRequests());
  }

  // Key 管理
  if (method === "POST" && p === "/api/keys/create") {
    const body = await readJsonBody(req);
    return json(res, createKey(body.name));
  }
  if (method === "POST" && p === "/api/keys/regenerate") {
    const body = await readJsonBody(req);
    return json(res, regenerateKey(body.id));
  }
  if (method === "POST" && p === "/api/keys/rename") {
    const body = await readJsonBody(req);
    return json(res, renameKey(body.id, body.name));
  }
  if (method === "POST" && p === "/api/keys/icon") {
    const body = await readJsonBody(req);
    return json(res, setKeyIcon(body.id, body.iconData));
  }
  if (method === "POST" && p === "/api/keys/delete") {
    const body = await readJsonBody(req);
    return json(res, deleteKey(body.id));
  }

  // 分类/图标
  if (method === "POST" && p === "/api/agent/icon") {
    const body = await readJsonBody(req);
    const r = installIcon(body.iconData);
    if (!r.ok) return json(res, r);
    const s = setAgentIcon(body.agentId, r.ref);
    return json(res, { ok: s.ok, changed: s.changed, hash: r.hash, error: s.error });
  }
  if (method === "POST" && p === "/api/agent/rename") {
    const body = await readJsonBody(req);
    return json(res, renameAgent(body.agentId, body.name));
  }

  // LAN
  if (method === "POST" && p === "/api/lan/enable") {
    const body = await readJsonBody(req);
    return json(res, setLanEnabled(!!body.on));
  }
  if (method === "POST" && p === "/api/lan/key") {
    const body = await readJsonBody(req);
    return json(res, setLanKey(body.key));
  }
  if (method === "GET" && p === "/api/lan/key-secret") {
    return json(res, { secret: getLanKeySecret() });
  }

  // 立即探测隧道
  if (method === "POST" && p === "/api/probe") {
    const cfg = loadConfig();
    const url = cfg.tunnelMode === "gradio" ? gradioStatus().url : tunnelState.url;
    const target = url ? `${url}/v1/models` : null;
    const r = target ? await rawProbe(target) : { alive: false, reason: "无地址" };
    if (cfg.tunnelMode !== "gradio") {
      tunnelState.lastProbe = Date.now();
      tunnelState.lastProbeOk = r.alive;
      saveTunnelState();
    }
    return json(res, r);
  }

  res.writeHead(404, { "content-type": "application/json" });
  res.end(JSON.stringify({ error: "not found" }));
}

function json(res, obj) {
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify(obj));
}

function readJsonBody(req) {
  return new Promise((resolve) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => { try { resolve(JSON.parse(body || "{}")); } catch { resolve({}); } });
    req.on("error", () => resolve({}));
  });
}

// ---------- 页面 ----------

function pageHtml() {
  return `<!doctype html>
<html lang="zh-CN" data-theme="light"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<link rel="icon" type="image/png" href="/icon.png">
<title>Portal Hub · 鹊枢</title>
<script>
(function(){try{var s=localStorage.getItem("ph-theme");var d=s?s==="dark":window.matchMedia("(prefers-color-scheme: dark)").matches;document.documentElement.setAttribute("data-theme",d?"dark":"light");}catch(e){}})();
</script>
<style>

/* ---------- 设计令牌：参考 Magpie 的语义命名与派生规则 ---------- */
:root {
  --accent: #4f46e5;
  --accent-ink: #ffffff;

  --bg-raw: #f4f4f6;
  --card-raw: #ffffff;
  --pill-raw: #ededf2;

  --bg: var(--bg-raw);
  --card: var(--card-raw);
  --pill: var(--pill-raw);
  --pill-hover: #e5e5ec;

  --fg: #1b1b21;
  --fg-2: #3c3c46;
  --muted: #6c6c78;

  --line: #e4e4ea;
  --line-2: #d2d2db;

  --pop-bg: #ffffff;
  --shadow: 0 16px 48px rgba(20, 20, 32, 0.18);

  --ok: #15803d;
  --ok-soft: #e8f6ed;
  --warn: #b45309;
  --warn-soft: #fbf0e1;
  --danger: #b91c1c;
  --danger-soft: #fdecec;

  --code-font: ui-monospace, "Cascadia Mono", Consolas, "Courier New", monospace;
  --ui-font: -apple-system, "Segoe UI Variable Text", "Segoe UI", "Microsoft YaHei", system-ui, sans-serif;
  --ease: cubic-bezier(0.2, 0.7, 0.2, 1);
}

@supports (color: color-mix(in srgb, red 50%, transparent)) {
  :root {
    --bg: color-mix(in srgb, var(--accent) 5%, var(--bg-raw));
    --card: color-mix(in srgb, var(--accent) 5%, var(--card-raw));
    --pill: color-mix(in srgb, var(--accent) 5%, var(--pill-raw));
    --sel: color-mix(in srgb, var(--accent) 11%, transparent);
    --mark: color-mix(in srgb, var(--accent) 12%, transparent);
  }
}

:root[data-theme="dark"] {
  --accent: #8b84ff;
  --accent-ink: #14141a;

  --bg-raw: #1a1a1e;
  --card-raw: #232327;
  --pill-raw: #2e2e34;

  --bg: var(--bg-raw);
  --card: var(--card-raw);
  --pill: var(--pill-raw);
  --pill-hover: #383840;

  --fg: #f2f2f5;
  --fg-2: #c7c7d0;
  --muted: #9a9aa6;

  --line: #34343c;
  --line-2: #42424c;

  --pop-bg: #2a2a31;
  --shadow: 0 20px 56px rgba(0, 0, 0, 0.55);

  --ok: #4ade80;
  --ok-soft: rgba(74, 222, 128, 0.12);
  --warn: #fbbf24;
  --warn-soft: rgba(251, 191, 36, 0.12);
  --danger: #f87171;
  --danger-soft: rgba(248, 113, 113, 0.12);
}

@supports (color: color-mix(in srgb, red 50%, transparent)) {
  :root[data-theme="dark"] {
    --bg: color-mix(in srgb, var(--accent) 8%, var(--bg-raw));
    --card: color-mix(in srgb, var(--accent) 8%, var(--card-raw));
    --pill: color-mix(in srgb, var(--accent) 8%, var(--pill-raw));
    --sel: color-mix(in srgb, var(--accent) 20%, transparent);
    --mark: color-mix(in srgb, var(--accent) 26%, transparent);
  }
}

/* ---------- 基础 ---------- */
* { box-sizing: border-box; }

html, body { min-height: 100%; }

body {
  margin: 0;
  background: var(--bg);
  color: var(--fg);
  font: 13px/1.55 var(--ui-font);
  -webkit-font-smoothing: antialiased;
  text-rendering: optimizeLegibility;
}

h1, h2, h3, p { margin: 0; }

a { color: var(--accent); text-decoration: none; }

:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
  border-radius: 6px;
}

::selection { background: var(--mark); }

/* ---------- 布局 ---------- */
.wrap {
  max-width: 960px;
  margin: 0 auto;
  padding: 20px 16px 36px;
}

.top {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 16px;
}

.logo {
  width: 44px;
  height: 44px;
  border-radius: 11px;
  object-fit: contain;
  background: var(--card);
  border: 1px solid var(--line);
  padding: 4px;
  flex: none;
}

.titles { min-width: 0; }

.titles h1 {
  font-size: 18px;
  font-weight: 600;
  letter-spacing: -0.01em;
  line-height: 1.25;
}

.titles .sub {
  font-size: 11.5px;
  color: var(--muted);
  margin-top: 2px;
}

.top-actions {
  margin-left: auto;
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

/* cloudflared 缺失提示 */
.notice {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 14px;
  padding: 12px 14px;
  border: 1px solid var(--line);
  border: 1px solid color-mix(in srgb, var(--accent) 38%, var(--line));
  border-radius: 14px;
  background: var(--card);
  background: color-mix(in srgb, var(--accent) 7%, var(--card));
}

.notice[hidden] { display: none; }

.notice-main { min-width: 0; }
.notice-main strong { display: block; font-size: 13px; font-weight: 600; margin-bottom: 3px; }
.notice-main p { color: var(--fg-2); font-size: 11.5px; line-height: 1.6; }

.notice-actions { display: flex; gap: 8px; flex-wrap: wrap; }

/* 安装进度 */
.cf-progress {
  height: 6px;
  margin: 14px 0 8px;
  border-radius: 3px;
  background: var(--pill);
  overflow: hidden;
}

.cf-progress span {
  display: block;
  width: 0;
  height: 100%;
  border-radius: 3px;
  background: var(--accent);
  transition: width 200ms var(--ease);
}

.cf-meta {
  color: var(--muted);
  font-size: 11.5px;
  font-variant-numeric: tabular-nums;
  word-break: break-all;
}

/* ---------- 卡片 ---------- */
.card {
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: 14px;
  padding: 14px 16px 12px;
  margin-bottom: 14px;
}

/* 卡片头：指示灯 / 标题 / 铭牌共用同一条中线 */
.card-head {
  display: flex;
  align-items: center;
  gap: 8px;
  min-height: 20px;
  margin-bottom: 10px;
  flex-wrap: wrap;
}

.card-head h2 {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  height: 20px;
  line-height: 20px;
  font-size: 13px;
  font-weight: 600;
  margin: 0;
}

.card-head .spacer { margin-left: auto; }

/* ---------- 基础组件 ---------- */
.dot {
  display: inline-block;
  width: 8px;
  height: 8px;
  border-radius: 2.5px;
  background: var(--muted);
  flex: none;
}

.dot.ok { background: var(--ok); }
.dot.warn { background: var(--warn); }
.dot.bad { background: var(--danger); }

.badge .dot { background: currentColor; }

.badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 20px;
  padding: 0 8px;
  border-radius: 10px;
  background: var(--pill);
  color: var(--fg-2);
  font-size: 11px;
  white-space: nowrap;
}

.badge.ok { color: var(--ok); background: var(--ok-soft); }
.badge.warn { color: var(--warn); background: var(--warn-soft); }
.badge.bad { color: var(--danger); background: var(--danger-soft); }

.tag {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  height: 20px;
  line-height: 1;
  padding: 0 7px;
  border-radius: 4px;
  background: var(--pill);
  color: var(--muted);
  font-family: var(--code-font);
  font-size: 10px;
  letter-spacing: 0.02em;
  white-space: nowrap;
}

.tag.accent { background: var(--mark); color: var(--accent); }

/* v2：铭牌文字在数学居中基础上再下移 1px（padding 2px + 内容区半高，净位移 1px） */
#tunnelModeTag { padding-top: 2px; padding-bottom: 0; }

.mono {
  font-family: var(--code-font);
  font-size: 12px;
  font-variant-numeric: tabular-nums;
}

.muted { color: var(--muted); }

.hint {
  color: var(--muted);
  font-size: 11.5px;
  line-height: 1.6;
}

.label {
  display: block;
  color: var(--muted);
  font-size: 10.5px;
  font-weight: 600;
  letter-spacing: 0.06em;
  margin-bottom: 5px;
}

.row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.stack { display: flex; flex-direction: column; gap: 12px; }

.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  height: 28px;
  padding: 0 10px;
  border: 1px solid var(--line-2);
  border-radius: 8px;
  background: var(--card);
  color: var(--fg);
  font: inherit;
  font-size: 12px;
  white-space: nowrap;
  cursor: pointer;
  transition: background 140ms var(--ease), border-color 140ms var(--ease), opacity 140ms var(--ease);
}

.btn:hover { background: var(--pill-hover); }
.btn:active { transform: translateY(0.5px); }
.btn:disabled { opacity: 0.55; cursor: default; }

.btn.primary {
  background: var(--accent);
  border-color: var(--accent);
  color: var(--accent-ink);
}

.btn.primary:hover { filter: brightness(1.06); }

.btn.ghost {
  background: transparent;
  border-color: transparent;
  color: var(--fg-2);
}

.btn.ghost:hover { background: var(--pill); }

.btn.icon {
  width: 28px;
  padding: 0;
  color: var(--muted);
}

.btn.icon:hover { color: var(--fg); }

/* 隧道区六个操作按钮：统一 90×28，与「立即探测」同规格 */
.btn.act {
  width: 90px;
  padding: 0 6px;
}

.i {
  width: 14px;
  height: 14px;
  flex: none;
  fill: none;
  stroke: currentColor;
  stroke-width: 1.6;
  stroke-linecap: round;
  stroke-linejoin: round;
}

input[type="text"] {
  height: 28px;
  padding: 0 10px;
  border: 1px solid var(--line-2);
  border-radius: 8px;
  background: var(--card);
  color: var(--fg);
  font: inherit;
  font-size: 12.5px;
  min-width: 0;
  flex: 1 1 180px;
  transition: border-color 140ms var(--ease);
}

input[type="text"]::placeholder { color: var(--muted); }
input[type="text"]:hover { border-color: var(--fg-2); }

input[type="checkbox"] {
  width: 14px;
  height: 14px;
  accent-color: var(--accent);
  flex: none;
  margin: 0;
}

.url-box {
  display: flex;
  align-items: center;
  min-height: 28px;
  max-width: 100%;
  padding: 0 8px;
  border-radius: 6px;
  background: var(--pill);
  font-family: var(--code-font);
  font-size: 12px;
  line-height: 28px;
  word-break: break-all;
}

/* 开关：28×16 轨道、12×12 拇指、内缩 2px */
.switch {
  position: relative;
  display: inline-flex;
  align-items: center;
  cursor: pointer;
}

.switch input {
  position: absolute;
  opacity: 0;
  width: 1px;
  height: 1px;
}

.switch .track {
  position: relative;
  width: 28px;
  height: 16px;
  border-radius: 8px;
  background: var(--line-2);
  transition: background 160ms var(--ease);
}

.switch .thumb {
  position: absolute;
  top: 2px;
  left: 2px;
  width: 12px;
  height: 12px;
  border-radius: 50%;
  background: #ffffff;
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.2);
  transition: transform 160ms var(--ease);
}

.switch input:checked + .track { background: var(--accent); }
.switch input:checked + .track .thumb { transform: translateX(12px); }
.switch input:focus-visible + .track { outline: 2px solid var(--accent); outline-offset: 2px; }

/* 分段控件 */
.seg {
  display: inline-flex;
  border: 1px solid var(--line-2);
  border-radius: 8px;
  overflow: hidden;
}

.seg button {
  height: 28px;
  padding: 0 12px;
  border: 0;
  background: transparent;
  color: var(--fg-2);
  font: inherit;
  font-size: 12px;
  cursor: pointer;
  transition: background 140ms var(--ease), color 140ms var(--ease);
}

.seg button + button { border-left: 1px solid var(--line-2); }
.seg button.on { background: var(--mark); color: var(--accent); font-weight: 600; }

/* 快捷筛选 pill */
.chip {
  height: 26px;
  padding: 0 10px;
  border: 1px solid var(--line-2);
  border-radius: 13px;
  background: transparent;
  color: var(--fg-2);
  font: inherit;
  font-size: 11.5px;
  cursor: pointer;
  transition: background 140ms var(--ease);
}

.chip:hover { background: var(--pill); }

.chip.on {
  background: var(--mark);
  border-color: var(--accent);
  color: var(--accent);
}

/* ---------- 隧道 ---------- */
.tunnel-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  gap: 14px;
  align-items: stretch;
}

.tunnel-main {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}

.meta {
  color: var(--muted);
  font-size: 11.5px;
  font-variant-numeric: tabular-nums;
}

.field-block { display: flex; flex-direction: column; gap: 6px; }

/* 值 + 操作：两列栅格，值列统一拉伸、操作列固定宽度右对齐 */
.line {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 212px;
  gap: 8px;
  align-items: center;
}

.line > .url-box {
  display: block;
  width: 100%;
  min-width: 0;
}

.line input[type="text"] {
  width: 100%;
  flex: none;
}

.line input[readonly] {
  background: var(--pill);
  border-color: transparent;
  color: var(--fg-2);
  cursor: default;
}

.line input[readonly]:hover { border-color: transparent; }

.line .acts {
  display: flex;
  gap: 8px;
  justify-content: flex-end;
  flex-wrap: nowrap;
}

/* QR 落在右侧中段：与操作列留出间距，不压按钮 */
.qr-wrap {
  align-self: center;
  position: relative;
  z-index: 2;
}

.qr {
  padding: 6px;
  border: 1px solid var(--line);
  border-radius: 10px;
  background: #ffffff;
  display: inline-block;
}

.qr svg { width: 116px; height: 116px; display: block; }

/* ---------- 表格 ---------- */
.tbl {
  width: 100%;
  border-collapse: collapse;
  font-size: 12.5px;
}

#keys-table { table-layout: fixed; }

.tbl th {
  text-align: left;
  padding: 5px 8px;
  border-bottom: 1px solid var(--line);
  color: var(--muted);
  font-size: 11px;
  font-weight: 500;
  white-space: nowrap;
}

.tbl td {
  padding: 9px 8px;
  border-bottom: 1px solid var(--line);
  vertical-align: middle;
}

.tbl tr:last-child td { border-bottom: 0; }
.tbl td.num, .tbl th.num { text-align: right; font-variant-numeric: tabular-nums; }
.tbl td.actions { text-align: right; white-space: nowrap; }
.tbl td.actions .btn { height: 26px; padding: 0 8px; font-size: 11.5px; }

.table-wrap { overflow-x: auto; }

.kname {
  font-weight: 500;
  cursor: pointer;
  border-bottom: 1px dotted var(--line-2);
}

.kname:hover { color: var(--accent); }

.kicon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  border-radius: 7px;
  background: var(--pill);
  color: var(--fg-2);
  font-size: 12px;
  font-weight: 600;
  flex: none;
}

.kicon.a { background: var(--mark); color: var(--accent); }

/* ---------- 供应商列表 ---------- */
.filters { display: flex; gap: 8px; flex-wrap: wrap; margin: 10px 0; }

.mgrid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
  gap: 8px;
}

.mitem {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  padding: 8px 10px;
  border: 1px solid var(--line);
  border-radius: 10px;
  background: var(--card);
  cursor: pointer;
  transition: background 140ms var(--ease), border-color 140ms var(--ease);
}

.mitem:hover { background: var(--pill); }
.mitem.sel { border-color: var(--accent); background: var(--sel); }

.mname {
  flex: 1;
  min-width: 0;
  font-size: 12px;
  line-height: 1.35;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.mname .prov { color: var(--muted); }

.badges { display: inline-flex; gap: 4px; flex: none; }

.btag {
  padding: 1px 5px;
  border-radius: 4px;
  background: var(--pill);
  color: var(--fg-2);
  font-family: var(--code-font);
  font-size: 10px;
  white-space: nowrap;
}

.btag.free { background: var(--ok-soft); color: var(--ok); }
.btag.ctx { background: var(--pill); }

/* ---------- 日志 ---------- */
.log-toolbar {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 10px;
}

.log-toolbar .spacer { margin-left: auto; }

.stats { display: flex; gap: 22px; margin: 2px 0 12px; flex-wrap: wrap; }

.stat b {
  display: block;
  font-size: 28px;
  line-height: 1.1;
  font-weight: 600;
  letter-spacing: -0.02em;
  font-variant-numeric: tabular-nums;
}

.stat span { font-size: 11px; color: var(--muted); }

.log {
  max-height: 420px;
  overflow-y: auto;
  padding-right: 6px;
  scrollbar-width: thin;
  scrollbar-color: var(--line-2) transparent;
}

.log::-webkit-scrollbar { width: 8px; }
.log::-webkit-scrollbar-thumb { background: var(--line-2); border-radius: 4px; }
.log::-webkit-scrollbar-track { background: transparent; }

.logrow { padding: 8px 0; border-bottom: 1px solid var(--line); }
.logrow:last-child { border-bottom: 0; }

.logline {
  display: flex;
  align-items: baseline;
  gap: 10px;
  flex-wrap: wrap;
  font-size: 12.5px;
}

.lt { color: var(--muted); font-variant-numeric: tabular-nums; }
.lk { font-weight: 600; }
.lm { font-family: var(--code-font); font-size: 11.5px; }
.ld { color: var(--muted); font-variant-numeric: tabular-nums; font-size: 11.5px; }

.st { font-weight: 600; font-variant-numeric: tabular-nums; }
.st.s2 { color: var(--ok); }
.st.s3 { color: var(--fg-2); }
.st.s4 { color: var(--warn); }
.st.s5 { color: var(--danger); }

.logmeta {
  color: var(--muted);
  font-size: 11px;
  margin-top: 3px;
  word-break: break-all;
}

/* ---------- 弹窗 / Toast ---------- */
.modal-backdrop {
  position: fixed;
  inset: 0;
  z-index: 40;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 20px;
  background: rgba(0, 0, 0, 0.38);
}

.modal-backdrop[hidden] { display: none; }

.modal {
  width: min(560px, 100%);
  padding: 18px 20px;
  border: 1px solid var(--line);
  border-radius: 14px;
  background: var(--pop-bg);
  box-shadow: var(--shadow);
}

.modal h3 { font-size: 15px; font-weight: 600; margin-bottom: 6px; }

.secret-box {
  margin: 12px 0;
  padding: 10px 12px;
  border: 1px dashed var(--line-2);
  border-radius: 8px;
  background: var(--pill);
  font-family: var(--code-font);
  font-size: 12.5px;
  line-height: 1.7;
  word-break: break-all;
}

.modal-actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
  margin-top: 12px;
}

/* hidden 属性是 UA 样式，会被上面的 display:flex / .btn 的 display 覆盖 */
.modal-actions[hidden], .btn[hidden] { display: none; }

.limit-list {
  margin: 10px 0 0;
  padding-left: 20px;
  color: var(--fg-2);
  font-size: 12px;
  line-height: 1.8;
}

.toast {
  position: fixed;
  left: 50%;
  bottom: 24px;
  z-index: 50;
  max-width: 80%;
  padding: 8px 14px;
  border-radius: 10px;
  background: rgba(24, 24, 32, 0.92);
  color: #ffffff;
  font-size: 12.5px;
  word-break: break-all;
  opacity: 0;
  pointer-events: none;
  transform: translate(-50%, 8px);
  transition: opacity 160ms var(--ease), transform 160ms var(--ease);
}

.toast.show { opacity: 1; transform: translate(-50%, 0); }

.foot {
  margin-top: 18px;
  text-align: center;
  color: var(--muted);
  font-size: 11px;
}

/* ---------- 响应式 ---------- */
@media (max-width: 720px) {
  .tunnel-grid { grid-template-columns: 1fr; }
  .tunnel-main { padding-right: 0; }
  .qr-wrap { position: static; justify-self: center; }
  .line { grid-template-columns: 1fr; }
  .line .acts { justify-content: flex-end; }
  .card > .row { justify-content: flex-end; }
  .top-actions { margin-left: 0; width: 100%; }
  .stats { gap: 16px; }
  .stat b { font-size: 24px; }
}

@media (max-width: 480px) {
  .wrap { padding: 14px 10px 28px; }
  .card { padding: 12px 12px 10px; }
  .tbl th:nth-child(1), .tbl td:nth-child(1) { display: none; }
  .tbl td.actions .btn { padding: 0 6px; }
  .logline { gap: 6px; }
}

@media (prefers-reduced-motion: reduce) {
  * { transition: none !important; animation: none !important; }
}
</style>
</head>
<body>
<div class="wrap">

  <header class="top">
    <img class="logo" src="/icon.png" alt="Portal Hub 图标">
    <div class="titles">
      <h1>Portal Hub · 鹊枢</h1>
      <div class="sub">magpie-portal-hub · 本地服务隧道枢纽</div>
    </div>
    <div class="top-actions">
      <span class="badge" id="runBadge"><i class="dot" id="runDot"></i><span id="runText">运行中</span></span>
      <button class="btn ghost icon" id="themeBtn" type="button" aria-label="切换主题" title="切换主题">
        <svg class="i" aria-hidden="true"><use href="#i-theme"></use></svg>
      </button>
    </div>
  </header>

  <div class="notice" id="cfNotice" hidden>
    <div class="notice-main">
      <strong>未检测到 cloudflared</strong>
      <p>临时隧道需要 cloudflared。可以改用永久域名，或在这里一键安装（自动下载并部署，约 56 MB）。</p>
    </div>
    <div class="notice-actions">
      <button class="btn" type="button" id="cfUseDomain">使用永久域名</button>
      <button class="btn primary" type="button" id="cfInstall">一键安装 cloudflared</button>
    </div>
  </div>

  <main>

    <!-- ① 隧道 -->
    <section class="card" aria-labelledby="h-tunnel">
      <div class="card-head">
        <h2 id="h-tunnel"><i class="dot" id="t-dot"></i>隧道</h2>
        <span class="tag" id="tunnelModeTag">临时隧道</span>
      </div>

      <div class="tunnel-grid">
        <div class="tunnel-main">
          <div class="meta" id="t-meta">…</div>

          <div class="line">
            <span class="url-box" id="t-url">…</span>
            <div class="acts">
              <button class="btn act" type="button" data-copy>
                <svg class="i" aria-hidden="true"><use href="#i-copy"></use></svg>复制地址
              </button>
              <button class="btn act" type="button" id="t-probe">
                <svg class="i" aria-hidden="true"><use href="#i-probe"></use></svg>立即探测
              </button>
            </div>
          </div>

          <div class="field-block">
            <span class="label">调用地址（OpenAI 兼容）</span>
            <div class="line">
              <span class="url-box" id="t-base">…</span>
              <div class="acts">
                <button class="btn act" type="button" data-copy>
                  <svg class="i" aria-hidden="true"><use href="#i-copy"></use></svg>复制地址
                </button>
                <button class="btn act" type="button" data-refresh="probe">
                  <svg class="i" aria-hidden="true"><use href="#i-reload"></use></svg>刷新地址
                </button>
              </div>
            </div>
          </div>

          <div class="field-block">
            <span class="label">永久域名（留空则用临时隧道）</span>
            <div class="line">
              <input type="text" id="pd-input" placeholder="https://your-domain.com" aria-label="永久域名">
              <div class="acts">
                <button class="btn act" type="button" id="pd-save">启用永久隧道</button>
                <button class="btn act" type="button" id="pd-clear">改用临时隧道</button>
              </div>
            </div>
          </div>

          <div class="field-block">
            <span class="label">实验隧道</span>
            <div class="line">
              <span class="hint">经 Gradio 公共中继（gradio.live），地址随机、约1周失效、可能被限流，仅作临时备用。</span>
              <div class="acts">
                <button class="btn" type="button" id="gradioToggle">启用 Gradio 隧道</button>
              </div>
            </div>
          </div>
        </div>

        <div class="qr-wrap" id="t-qr-wrap">
          <div class="qr" id="t-qr" aria-label="隧道地址二维码"></div>
        </div>
      </div>
    </section>

    <!-- ② 固定密钥 -->
    <section class="card" aria-labelledby="h-keys">
      <div class="card-head">
        <h2 id="h-keys">固定密钥</h2>
        <span class="muted" style="font-size:11px">每个密钥=一个客户端身份</span>
      </div>

      <div class="row" style="margin-bottom:10px">
        <input type="text" id="k-name" placeholder="新客户端名称（如 手机 / DSH）" aria-label="新客户端名称">
        <button class="btn primary" type="button" id="k-create">
          <svg class="i" aria-hidden="true"><use href="#i-key"></use></svg>签发新密钥
        </button>
      </div>

      <p class="hint" style="margin-bottom:8px">密钥仅在创建/重新生成时显示一次；列表只显示头尾掩码，重新生成会使旧密钥立即失效。</p>

      <div class="table-wrap">
        <table class="tbl" id="keys-table">
          <thead>
            <tr>
              <th style="width:38px"></th>
              <th style="width:22%">名称</th>
              <th style="width:40%">密钥</th>
              <th class="num" style="width:64px">调用</th>
              <th class="actions" style="width:180px"></th>
            </tr>
          </thead>
          <tbody id="keys"></tbody>
        </table>
      </div>
    </section>

    <!-- ③ 供应商列表 -->
    <section class="card" aria-labelledby="h-models">
      <div class="card-head">
        <h2 id="h-models">供应商列表</h2>
        <span class="spacer"></span>
        <label class="row" style="gap:6px;cursor:pointer">
          <span class="muted" style="font-size:11px">强制白名单</span>
          <span class="switch">
            <input type="checkbox" id="enforce" aria-label="强制白名单">
            <span class="track"><span class="thumb"></span></span>
          </span>
        </label>
        <button class="btn primary" type="button" id="m-save">保存</button>
        <span class="muted" id="m-msg" style="font-size:11px"></span>
      </div>

      <p class="hint" style="margin-bottom:6px">
        勾选允许外部调用的模型，未勾选的请求会被反代直接拒绝（403）。
        Magpie 供应商卡片中的「只允许免费模型 / 只允许路由组」会在此基础上进一步收窄。
        列表显示完整 provider/model ID，客户端配置时直接照抄。
      </p>

      <div class="filters">
        <button class="chip" type="button" data-mf="all">全选</button>
        <button class="chip" type="button" data-mf="none">全不选</button>
        <button class="chip" type="button" data-mf="free">只选免费</button>
        <button class="chip" type="button" id="m-only">仅所选</button>
        <span class="spacer" style="margin-left:auto"></span>
        <span class="tag" id="m-count">已选 0/0</span>
      </div>

      <div class="mgrid" id="models">加载中…</div>
    </section>

    <!-- ④ 局域网共享 -->
    <section class="card" aria-labelledby="h-lan">
      <div class="card-head">
        <h2 id="h-lan">局域网共享</h2>
        <span class="spacer"></span>
        <div class="seg" role="group" aria-label="局域网共享开关">
          <button type="button" id="lan-off">关闭</button>
          <button type="button" id="lan-on">开启</button>
        </div>
      </div>

      <p class="hint" id="lan-note" style="margin-bottom:10px">开关/密钥写入 Magpie 配置；若局域网仍连不上，请重启 Magpie 使监听地址生效。</p>

      <div class="stack">
        <div class="field-block">
          <span class="label">LAN 地址（OpenAI 兼容）</span>
          <div class="line">
            <span class="url-box" id="lan-url">…</span>
            <div class="acts">
              <button class="btn act" type="button" data-copy>
                <svg class="i" aria-hidden="true"><use href="#i-copy"></use></svg>复制地址
              </button>
              <button class="btn act" type="button" data-refresh="state">
                <svg class="i" aria-hidden="true"><use href="#i-reload"></use></svg>刷新地址
              </button>
            </div>
          </div>
        </div>

        <div class="field-block">
          <span class="label">网关密钥</span>
          <div class="line">
            <input type="text" id="lan-key-input" readonly aria-label="当前网关密钥（只读）">
            <div class="acts">
              <button class="btn act" type="button" data-copy>
                <svg class="i" aria-hidden="true"><use href="#i-copy"></use></svg>复制密钥
              </button>
              <button class="btn act" type="button" id="lan-key-reset">
                <svg class="i" aria-hidden="true"><use href="#i-reload"></use></svg>重置密钥
              </button>
            </div>
          </div>
        </div>

        <div class="field-block">
          <span class="label">加入链接</span>
          <div class="line">
            <span class="url-box" id="lan-join">…</span>
            <div class="acts">
              <button class="btn act" type="button" data-copy>
                <svg class="i" aria-hidden="true"><use href="#i-copy"></use></svg>复制地址
              </button>
              <button class="btn act" type="button" data-refresh="state">
                <svg class="i" aria-hidden="true"><use href="#i-reload"></use></svg>刷新地址
              </button>
            </div>
          </div>
          <span class="hint" id="lan-join-note"></span>
        </div>

        <p class="hint" id="lan-allow"></p>
      </div>
    </section>

    <!-- ⑤ 日志 -->
    <section class="card" aria-labelledby="h-logs">
      <div class="log-toolbar">
        <h2 id="h-logs">日志</h2>
        <span class="spacer"></span>
        <button class="btn" type="button" id="log-clear">
          <svg class="i" aria-hidden="true"><use href="#i-trash"></use></svg>清空日志
        </button>
      </div>

      <p class="hint" style="margin-bottom:8px">最近请求与详细信息（最多 100 条，窗口内可滚动）：来源 IP、请求路径、Token 用量与 User-Agent。</p>

      <div class="stats">
        <div class="stat"><b id="log-total">0</b><span>最近请求</span></div>
        <div class="stat"><b id="log-rejected">0</b><span>被拒绝</span></div>
        <div class="stat"><b id="log-avg">—</b><span>平均耗时</span></div>
      </div>

      <div class="log" id="recent"></div>
    </section>

  </main>

  <footer class="foot">Portal Hub · 鹊枢 — 本地控制面板</footer>
</div>

<!-- 密钥一次性展示弹窗 -->
<div class="modal-backdrop" id="secret-modal" hidden>
  <div class="modal" role="dialog" aria-modal="true" aria-labelledby="secret-title">
    <h3 id="secret-title">新密钥</h3>
    <p class="hint">该密钥仅能被复制一次，关闭后将无法再次查看。请立即复制并妥善保存。</p>
    <div class="secret-box" id="secret-value"></div>
    <div class="modal-actions">
      <button class="btn" type="button" id="secret-close">关闭</button>
      <button class="btn primary" type="button" id="secret-copy">复制密钥</button>
    </div>
    <p class="hint" id="secret-note" style="margin-top:8px"></p>
  </div>
</div>

<div class="modal-backdrop" id="cfModal" hidden>
  <div class="modal" role="dialog" aria-modal="true" aria-labelledby="cfTitle">
    <h3 id="cfTitle">安装 cloudflared</h3>
    <p class="hint" id="cfPhase">准备中…</p>
    <div class="cf-progress" aria-hidden="true"><span id="cfBar"></span></div>
    <div class="cf-meta" id="cfMeta"></div>
    <p class="hint" id="cfHint" hidden>安装完成，请重启 Magpie 生效。</p>
    <div class="modal-actions" id="cfActions" hidden>
      <button class="btn" type="button" id="cfClose">关闭</button>
      <button class="btn primary" type="button" id="cfRetry" hidden>重试</button>
    </div>
  </div>
</div>

<div class="modal-backdrop" id="gradio-modal" hidden>
  <div class="modal" role="dialog" aria-modal="true" aria-labelledby="gradio-title">
    <h3 id="gradio-title">启用 Gradio 实验隧道？</h3>
    <p class="hint">该隧道仅用于临时测试，启用前请确认以下限制：</p>
    <ul class="limit-list">
      <li>地址随机，每次重连都会变化；</li>
      <li>约1周后失效；</li>
      <li>请求经 Gradio/Hugging Face 第三方中继；</li>
      <li>多次创建隧道会触发限流（HTTP 503）。</li>
    </ul>
    <div class="modal-actions">
      <button class="btn" type="button" id="gradio-cancel">取消</button>
      <button class="btn primary" type="button" id="gradio-confirm">仍要启用</button>
    </div>
  </div>
</div>

<div class="toast" id="toast" role="status" aria-live="polite"></div>

<!-- 内联图标 -->
<svg width="0" height="0" style="position:absolute" aria-hidden="true">
  <symbol id="i-copy" viewBox="0 0 16 16">
    <rect x="5.5" y="5.5" width="8" height="8" rx="1.6"></rect>
    <path d="M10.5 5.5V3.2A1.2 1.2 0 0 0 9.3 2H3.2A1.2 1.2 0 0 0 2 3.2v6.1A1.2 1.2 0 0 0 3.2 10.5h2.3"></path>
  </symbol>
  <symbol id="i-probe" viewBox="0 0 16 16">
    <path d="M13 8a5 5 0 1 1-1.6-3.7"></path>
    <path d="M13 2.8V5.6h-2.8"></path>
  </symbol>
  <symbol id="i-reload" viewBox="0 0 16 16">
    <path d="M2.8 8a5.2 5.2 0 0 1 8.9-3.7"></path>
    <path d="M13.2 8a5.2 5.2 0 0 1-8.9 3.7"></path>
    <path d="M11.9 1.9v2.5H9.4"></path>
    <path d="M4.1 14.1v-2.5h2.5"></path>
  </symbol>
  <symbol id="i-key" viewBox="0 0 16 16">
    <circle cx="5.6" cy="10.4" r="2.6"></circle>
    <path d="M7.5 8.5 13 3m-2 0h2v2"></path>
  </symbol>
  <symbol id="i-trash" viewBox="0 0 16 16">
    <path d="M3 4.5h10M6 2.8h4M5 4.5l.5 8.2h5L11 4.5"></path>
  </symbol>
  <symbol id="i-theme" viewBox="0 0 16 16">
    <circle cx="8" cy="8" r="3.2"></circle>
    <path d="M8 1.6v1.4M8 13v1.4M1.6 8H3m10 0h1.4M3.5 3.5l1 1M11.5 11.5l1 1M12.5 3.5l-1 1M4.5 11.5l-1 1"></path>
  </symbol>
</svg>
<script src="/assets/qrcode.js"></script>
<script>
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);

  let toastTimer = null;
  function toast(msg) {
    const el = $("toast");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { el.classList.remove("show"); }, 2200);
  }

  function esc(s) {
    return String(s).replace(/[&<>"]/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c];
    });
  }

  function copyText(text) {
    if (!text) { toast("没有可复制的内容"); return; }
    navigator.clipboard.writeText(text).then(function () {
      toast("已复制到剪贴板");
    }).catch(function () {
      toast("复制失败，请手动选中复制");
    });
  }

  /* ---------- 主题 ---------- */
  const root = document.documentElement;
  const themeBtn = $("themeBtn");
  if (themeBtn) {
    themeBtn.onclick = function () {
      const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("ph-theme", next); } catch (e) {}
      toast(next === "dark" ? "已切换到深色主题" : "已切换到浅色主题");
    };
  }

  /* ---------- cloudflared 一键安装 ---------- */
  const cfModal = $("cfModal");
  let cfPollTimer = null;

  function cfRender(s) {
    if (!cfModal) return;
    const done = s.state === "done";
    const failed = s.state === "error";
    $("cfPhase").textContent = done ? "安装完成" : failed ? "安装失败" : (s.phase || "安装中…");
    $("cfBar").style.width = (done ? 100 : (s.percent || 0)) + "%";

    let meta = "";
    if (done) {
      meta = "cloudflared " + (s.version || "") + " 已部署";
    } else if (failed) {
      meta = s.error || "未知错误";
    } else {
      const mb = (s.received || 0) / 1048576;
      const totalMb = (s.total || 0) / 1048576;
      meta = totalMb > 0
        ? mb.toFixed(1) + " / " + totalMb.toFixed(1) + " MB · " + (s.percent || 0) + "%"
        : mb.toFixed(1) + " MB";
    }
    $("cfMeta").textContent = meta;
    $("cfActions").hidden = !(done || failed);
    $("cfRetry").hidden = !failed;
    $("cfHint").hidden = !done;
  }

  function cfClose() { if (cfModal) cfModal.hidden = true; }

  function cfPoll() {
    clearInterval(cfPollTimer);
    cfPollTimer = setInterval(async function () {
      try {
        const s = await (await fetch("/api/cloudflared/install/status")).json();
        cfRender(s);
        if (s.state === "done" || s.state === "error") {
          clearInterval(cfPollTimer);
          cfPollTimer = null;
          if (s.state === "done") refresh().catch(function () {});
        }
      } catch (e) {}
    }, 500);
  }

  async function cfStart() {
    if (!cfModal) return;
    cfModal.hidden = false;
    cfRender({ state: "running", phase: "准备中", percent: 0 });
    try {
      const r = await post("/api/cloudflared/install", {});
      if (!r.ok) {
        cfRender({ state: "error", error: r.error || "启动失败" });
        return;
      }
      cfPoll();
    } catch (e) {
      cfRender({ state: "error", error: String((e && e.message) || e) });
    }
  }

  const cfInstallBtn = $("cfInstall");
  if (cfInstallBtn) cfInstallBtn.onclick = cfStart;

  const cfUseDomain = $("cfUseDomain");
  if (cfUseDomain) {
    cfUseDomain.onclick = function () {
      const el = $("pd-input");
      if (!el) return;
      el.scrollIntoView({ behavior: "smooth", block: "center" });
      el.focus();
      toast("填入永久域名后点「启用永久隧道」");
    };
  }

  const cfCloseBtn = $("cfClose");
  if (cfCloseBtn) cfCloseBtn.onclick = cfClose;
  const cfRetryBtn = $("cfRetry");
  if (cfRetryBtn) cfRetryBtn.onclick = cfStart;
  if (cfModal) {
    cfModal.onclick = function (e) {
      if (e.target === cfModal && !$("cfActions").hidden) cfClose();
    };
  }
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && cfModal && !cfModal.hidden && !$("cfActions").hidden) cfClose();
  });

  /* ---------- 密钥弹窗 ---------- */
  let SECRET_TMP = null;

  function showSecret(secret, title) {
    SECRET_TMP = secret;
    $("secret-value").textContent = secret;
    $("secret-note").textContent = "";
    $("secret-copy").disabled = false;
    $("secret-copy").textContent = "复制密钥";
    $("secret-title").textContent = title || "新密钥";
    $("secret-modal").hidden = false;
  }

  $("secret-copy").onclick = async function () {
    if (!SECRET_TMP) return;
    try {
      await navigator.clipboard.writeText(SECRET_TMP);
      $("secret-copy").disabled = true;
      $("secret-copy").textContent = "已复制";
      $("secret-note").textContent = "已复制。关闭后将无法再次查看。";
      $("secret-value").textContent = "已复制，密钥已隐藏";
      SECRET_TMP = null;
    } catch (e) {
      $("secret-note").textContent = "复制失败，请手动选中上面的密钥复制。";
    }
  };

  $("secret-close").onclick = function () {
    $("secret-modal").hidden = true;
    $("secret-value").textContent = "";
    SECRET_TMP = null;
  };

  $("secret-modal").onclick = function (e) {
    if (e.target === $("secret-modal")) $("secret-close").onclick();
  };

  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && !$("secret-modal").hidden) $("secret-close").onclick();
  });

  /* ---------- 工具 ---------- */
  function qr(el, text) {
    try {
      const q = qrcode(0, "M");
      q.addData(text);
      q.make();
      el.innerHTML = q.createSvgTag({ cellSize: 3, margin: 0 });
    } catch (e) {
      el.textContent = "二维码生成失败";
    }
  }

  async function post(path, body) {
    const r = await fetch(path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body || {}),
    });
    return r.json();
  }

  /* ---------- 状态刷新 ---------- */
  let currentTunnelMode = "auto";

  async function refresh() {
    const s = await (await fetch("/api/state")).json();
    const mode = s.tunnel.mode || "auto";
    const g = s.gradio || {};
    const isGradio = mode === "gradio";
    const activeUrl = isGradio ? g.url : s.tunnel.url;
    const alive = isGradio ? !!g.alive : !!s.tunnel.alive;
    const restarts = isGradio ? (g.restarts || 0) : s.tunnel.restarts;
    const probeOk = isGradio ? g.lastProbeOk : s.tunnel.lastProbeOk;
    currentTunnelMode = mode;

    $("t-dot").className = "dot" + (alive ? " ok" : "");
    const badge = $("runBadge");
    if (badge) badge.className = "badge" + (alive ? " ok" : " warn");
    const runText = $("runText");
    if (runText) runText.textContent = alive ? "运行中" : "未在线";

    $("t-url").textContent = activeUrl || (isGradio ? "Gradio 隧道连接中…" : "尚未获得地址（等待 cloudflared 输出 / 或配置永久域名）");
    $("t-base").textContent = activeUrl ? activeUrl + "/v1" : "…";

    const permanent = !!(s.tunnel.permanent || s.config.permanentDomain);
    const modeTag = $("tunnelModeTag");
    modeTag.textContent = isGradio ? "Gradio 隧道" : permanent ? "永久隧道" : "临时隧道";
    modeTag.classList.toggle("accent", permanent || isGradio);
    const saveBtn = $("pd-save");
    if (saveBtn) saveBtn.classList.toggle("primary", permanent && !isGradio);

    const gradioBtn = $("gradioToggle");
    if (gradioBtn) gradioBtn.textContent = isGradio ? "切回自动隧道" : "启用 Gradio 隧道";

    const cf = s.cf || {};
    const cfNotice = $("cfNotice");
    if (cfNotice) cfNotice.hidden = !(cf.available === false && !permanent && !isGradio);

    // 刷新页面/重开面板时安装仍在进行：把进度弹窗接回来
    const inst = s.install || {};
    if (inst.state === "running" && cfModal && cfModal.hidden) {
      cfModal.hidden = false;
      cfRender(inst);
      cfPoll();
    }

    const probeTxt = probeOk == null ? "—" : (probeOk ? "通过" : "失败");
    let meta = (alive ? "在线" : (activeUrl ? "失联 · 自动重启中" : "启动中")) +
      " · 重启 " + restarts + " 次 · 探测 " + probeTxt +
      " · 反代 " + s.proxy.port + (s.proxy.running ? " 运行中" : " 停止");
    if (isGradio) meta = "Gradio · " + meta.slice(meta.indexOf("· 重启") + 2);
    if (isGradio && g.error && !alive) meta += " · " + g.error;
    $("t-meta").textContent = meta;

    $("pd-input").value = s.config.permanentDomain || "";
    if (activeUrl) qr($("t-qr"), activeUrl + "/v1");
    else $("t-qr").innerHTML = "";
    const qrWrap = $("t-qr-wrap");
    if (qrWrap) qrWrap.style.display = activeUrl ? "" : "none";

    const L = s.lan;
    $("lan-url").textContent = L.lanUrl;
    $("lan-join").textContent = L.joinUrl;
    $("lan-on").className = L.lanOn ? "on" : "";
    $("lan-off").className = L.lanOn ? "" : "on";
    $("lan-note").textContent = "开关/密钥写入 Magpie 配置；若局域网仍连不上，请重启 Magpie 使监听地址生效。";
    $("lan-join-note").textContent = L.joinPasswordSet
      ? "加入密码：已设置"
      : "加入密码：未设置（建议在主设置里配置后再公开加入链接）";
    $("lan-allow").textContent = L.allowedAddressesNote;

    $("keys").innerHTML = s.keys.map(function (k) {
      const initial = (k.name || "?").slice(0, 1);
      const ic = k.icon
        ? '<img class="kicon" src="' + k.icon + '" alt="">'
        : '<span class="kicon">' + esc(initial) + '</span>';
      return '<tr><td>' + ic + '</td>' +
        '<td><span class="kname" data-kid="' + k.id + '" title="点击重命名">' + esc(k.name) + '</span></td>' +
        '<td><span class="mono">' + k.masked + '</span></td><td class="num">' + (k.callCount || 0) + '</td>' +
        '<td class="actions">' +
        '<button class="btn" type="button" data-kicon="' + k.id + '">换图标</button> ' +
        '<button class="btn" type="button" data-kregen="' + k.id + '">重新生成</button> ' +
        '<button class="btn" type="button" data-kdel="' + k.id + '">删除</button></td></tr>';
    }).join("") || '<tr><td colspan="5" class="muted">暂无</td></tr>';
  }

  async function refreshRequests() {
    const d = await (await fetch("/api/requests")).json();
    const rows = d.recent || [];

    const rejected = rows.filter(function (r) { return (r.status || 0) >= 400; }).length;
    const totalMs = rows.reduce(function (a, r) { return a + (r.ms || 0); }, 0);
    $("log-total").textContent = String(rows.length);
    $("log-rejected").textContent = String(rejected);
    $("log-avg").textContent = rows.length ? (totalMs / rows.length / 1000).toFixed(1) + "s" : "—";

    $("recent").innerHTML = rows.map(function (r) {
      const cls = r.status >= 500 ? "s5" : r.status >= 400 ? "s4" : r.status >= 300 ? "s3" : r.status >= 200 ? "s2" : "";
      const t = (r.t || "").replace("T", " ").slice(5, 19);
      const detail = [
        r.ip ? "IP " + r.ip : "",
        r.path || "",
        (r.in || r.out) ? "tokens " + (r.in || 0) + "→" + (r.out || 0) : "",
        r.ua || "",
      ].filter(Boolean).join(" · ");
      return '<div class="logrow"><div class="logline">' +
        '<span class="lt">' + esc(t) + '</span>' +
        '<span class="lk">' + esc(r.keyName || "(无效)") + '</span>' +
        '<span class="lm">' + esc(r.model || "") + '</span>' +
        '<span class="st ' + cls + '">' + (r.status || "—") + '</span>' +
        '<span class="ld">' + ((r.ms || 0) / 1000).toFixed(1) + 's</span>' +
        '</div><div class="logmeta">' + esc(detail) + '</div></div>';
    }).join("") || '<div class="hint" style="padding:12px 0">暂无请求</div>';
  }

  /* ---------- 模型白名单 ---------- */
  let MODELS = [];
  let ALLOWED = [];
  let ENFORCE = true;
  let ONLY_SELECTED = false;

  async function refreshModels() {
    const d = await (await fetch("/api/models")).json();
    MODELS = d.models || [];
    ALLOWED = d.allowed || [];
    ENFORCE = d.enforceWhitelist;
    $("enforce").checked = ENFORCE;
    renderModels();
  }

  function renderModels() {
    const list = ONLY_SELECTED ? MODELS.filter(function (m) { return ALLOWED.indexOf(m.id) >= 0; }) : MODELS;
    $("models").innerHTML = list.map(function (m) {
      const sel = ALLOWED.indexOf(m.id) >= 0;
      const badges = (m.badges || []).map(function (b) {
        return '<span class="btag' + (b === "免费" ? " free" : "") + '">' + esc(b) + '</span>';
      }).join("");
      const slash = m.id.indexOf("/");
      const prov = slash > 0 ? m.id.slice(0, slash + 1) : "";
      const bare = slash > 0 ? m.id.slice(slash + 1) : m.id;
      return '<div class="mitem' + (sel ? " sel" : "") + '" data-mid="' + esc(m.id) + '">' +
        '<input type="checkbox" ' + (sel ? "checked" : "") + '>' +
        '<span class="mname" title="' + esc(m.id) + '"><span class="prov">' + esc(prov) + '</span>' + esc(bare) + '</span>' +
        '<span class="badges">' + badges + '</span></div>';
    }).join("") || '<div class="hint">' + (ONLY_SELECTED ? "尚未选择任何模型" : "未扫描到模型") + '</div>';

    $("m-count").textContent = (ONLY_SELECTED ? "仅所选 " : "已选 ") + ALLOWED.length + "/" + MODELS.length;
    const onlyBtn = $("m-only");
    if (onlyBtn) onlyBtn.classList.toggle("on", ONLY_SELECTED);

    Array.prototype.forEach.call(document.querySelectorAll("[data-mid]"), function (el) {
      el.onclick = function (e) {
        if (e.target.tagName === "INPUT") return;
        toggleModel(el.getAttribute("data-mid"));
      };
      el.oncontextmenu = function (e) {
        e.preventDefault();
        copyText(el.getAttribute("data-mid"));
      };
    });
    Array.prototype.forEach.call(document.querySelectorAll("[data-mid] input[type=checkbox]"), function (el) {
      el.onchange = function () {
        toggleModel(el.closest("[data-mid]").getAttribute("data-mid"));
      };
    });
  }

  function toggleModel(id) {
    const i = ALLOWED.indexOf(id);
    if (i >= 0) ALLOWED.splice(i, 1);
    else ALLOWED.push(id);
    renderModels();
  }

  Array.prototype.forEach.call(document.querySelectorAll("[data-mf]"), function (b) {
    b.onclick = function () {
      const f = b.getAttribute("data-mf");
      if (f === "all") ALLOWED = MODELS.map(function (m) { return m.id; });
      if (f === "none") ALLOWED = [];
      if (f === "free") ALLOWED = MODELS.filter(function (m) { return m.free; }).map(function (m) { return m.id; });
      renderModels();
    };
  });

  const onlySelectedBtn = $("m-only");
  if (onlySelectedBtn) {
    onlySelectedBtn.onclick = function () {
      ONLY_SELECTED = !ONLY_SELECTED;
      renderModels();
    };
  }

  $("m-save").onclick = async function () {
    const r = await post("/api/whitelist", { allowed: ALLOWED, enforceWhitelist: $("enforce").checked });
    $("m-msg").textContent = r.ok ? "已保存（" + r.allowed.length + " 个）" : "保存失败";
    setTimeout(function () { $("m-msg").textContent = ""; }, 2000);
  };

  /* ---------- 隧道 ---------- */
  $("pd-save").onclick = async function () {
    const r = await post("/api/permanent-domain", { domain: $("pd-input").value });
    await refresh();
    toast(r.note || "已更新");
  };

  $("pd-clear").onclick = async function () {
    $("pd-input").value = "";
    await post("/api/permanent-domain", { domain: "" });
    await refresh();
    toast("已切回临时隧道");
  };

  $("t-probe").onclick = async function () {
    await post("/api/probe");
    await refresh();
  };

  Array.prototype.forEach.call(document.querySelectorAll("[data-refresh]"), function (b) {
    b.onclick = async function () {
      try {
        if (b.getAttribute("data-refresh") === "probe") await post("/api/probe");
      } catch (e) {}
      await refresh();
      toast("已刷新");
    };
  });

  /* ---------- 复制地址 / 复制密钥 ---------- */
  Array.prototype.forEach.call(document.querySelectorAll("[data-copy]"), function (b) {
    b.onclick = function () {
      const line = b.closest(".line");
      const src = line ? line.firstElementChild : null;
      let text = "";
      if (src) text = src.tagName === "INPUT" ? src.value : src.textContent;
      copyText(text);
    };
  });

  /* ---------- 固定密钥 ---------- */
  $("k-create").onclick = async function () {
    const name = $("k-name").value;
    const r = await post("/api/keys/create", { name: name });
    $("k-name").value = "";
    await refresh();
    if (r.secret) showSecret(r.secret, "新密钥 · " + (r.name || name || ""));
  };

  document.addEventListener("click", async function (e) {
    const t = e.target;

    if (t.classList && t.classList.contains("kname")) {
      const id = t.getAttribute("data-kid");
      const cur = t.textContent;
      const name = prompt("重命名客户端", cur);
      if (name && name !== cur) {
        await post("/api/keys/rename", { id: id, name: name });
        await refresh();
      }
      return;
    }

    if (t.getAttribute("data-kicon")) {
      const id = t.getAttribute("data-kicon");
      const input = document.createElement("input");
      input.type = "file";
      input.accept = "image/*";
      input.onchange = function () {
        const f = input.files[0];
        if (!f) return;
        const fr = new FileReader();
        fr.onload = async function () {
          await post("/api/keys/icon", { id: id, iconData: fr.result });
          await refresh();
        };
        fr.readAsDataURL(f);
      };
      input.click();
      return;
    }

    if (t.getAttribute("data-kregen")) {
      if (confirm("重新生成？旧密钥立即失效。")) {
        const r = await post("/api/keys/regenerate", { id: t.getAttribute("data-kregen") });
        await refresh();
        if (r.secret) showSecret(r.secret, "重新生成的密钥");
      }
    }

    if (t.getAttribute("data-kdel")) {
      if (confirm("删除此密钥？")) {
        await post("/api/keys/delete", { id: t.getAttribute("data-kdel") });
        await refresh();
      }
    }
  });

  /* ---------- 局域网 ---------- */
  $("lan-on").onclick = async function () {
    await post("/api/lan/enable", { on: true });
    await refresh();
  };

  $("lan-off").onclick = async function () {
    await post("/api/lan/enable", { on: false });
    await refresh();
  };

  async function loadLanSecret() {
    try {
      const d = await (await fetch("/api/lan/key-secret")).json();
      $("lan-key-input").value = d.secret || "";
    } catch (e) {}
  }

  $("lan-key-reset").onclick = async function () {
    await post("/api/lan/key", { key: "" });
    await loadLanSecret();
    await refresh();
    toast("网关密钥已重置");
  };

  /* ---------- 日志 ---------- */
  $("log-clear").onclick = async function () {
    if (!confirm("清空 Portal Hub 请求日志？此操作不可撤销。")) return;
    const r = await post("/api/requests/clear", {});
    if (r.ok) {
      toast("日志已清空");
      await refreshRequests();
    } else {
      toast("清空失败：" + (r.error || "未知错误"));
    }
  };

  /* ---------- Gradio 实验隧道（可选） ---------- */
  const gradioToggleBtn = $("gradioToggle");
  const gradioModal = $("gradio-modal");

  function closeGradioModal() {
    if (gradioModal) gradioModal.hidden = true;
  }

  async function enableGradioTunnel() {
    try {
      toast("正在启动 Gradio 隧道…");
      await post("/api/tunnel/gradio", {});
      await refresh();
    } catch (e) {
      toast("切换失败：" + String((e && e.message) || e));
    }
  }

  if (gradioToggleBtn) {
    gradioToggleBtn.onclick = async function () {
      try {
        if (currentTunnelMode === "gradio") {
          await post("/api/tunnel/auto", {});
          toast("已切回自动隧道");
          await refresh();
          return;
        }
        if (gradioModal) {
          gradioModal.hidden = false;
          return;
        }
        await enableGradioTunnel();
      } catch (e) {
        toast("切换失败：" + String((e && e.message) || e));
      }
    };
  }

  const gradioCancelBtn = $("gradio-cancel");
  if (gradioCancelBtn) gradioCancelBtn.onclick = closeGradioModal;

  const gradioConfirmBtn = $("gradio-confirm");
  if (gradioConfirmBtn) {
    gradioConfirmBtn.onclick = async function () {
      closeGradioModal();
      await enableGradioTunnel();
    };
  }

  if (gradioModal) {
    gradioModal.onclick = function (e) {
      if (e.target === gradioModal) closeGradioModal();
    };
  }
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && gradioModal && !gradioModal.hidden) closeGradioModal();
  });

  /* ---------- 启动 ---------- */
  refresh().catch(function () {});
  refreshRequests().catch(function () {});
  refreshModels().catch(function () {});
  loadLanSecret();

  setInterval(function () { refresh().catch(function () {}); }, 5000);
  setInterval(function () { refreshRequests().catch(function () {}); }, 8000);
})();
</script>
</body>
</html>`;
}

// ---------- 启动 ----------

let panelServer = null;

export function startPanel(client, attempt = 0) {
  const tryListen = (port) => new Promise((resolve) => {
    const srv = createServer(async (req, res) => {
      try {
        const url = new URL(req.url, "http://127.0.0.1");
        if (url.pathname.startsWith("/api/")) {
          return await handleApi(req, res, url);
        }
        if (url.pathname === "/icon.png") {
          res.writeHead(200, { "content-type": "image/png" });
          return res.end(existsSync(ICON_SRC) ? readFileSync(ICON_SRC) : Buffer.alloc(0));
        }
        if (url.pathname === "/assets/qrcode.js") {
          const f = join(ROOT, "assets", "qrcode.js");
          res.writeHead(200, { "content-type": "application/javascript" });
          return res.end(existsSync(f) ? readFileSync(f) : "/* qrcode.js 缺失 */");
        }
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        res.end(pageHtml());
      } catch (e) {
        res.writeHead(500, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: String(e?.message || e) }));
      }
    });
    srv.on("error", () => resolve(false));
    srv.listen(port, "127.0.0.1", () => resolve(true));
  });
  (async () => {
    for (const port of PANEL_PORTS) {
      if (await tryListen(port)) {
        panelState.port = port;
        panelState.error = null;
        log(`面板已启动: http://127.0.0.1:${port}`);
        client?.tui?.showToast?.({ title: "Portal Hub", message: `面板: http://127.0.0.1:${port}` });
        // 不自动打开浏览器（用户要求移除全部自动拉起）；打开面板走卡片按钮 openPanelNow()
        return;
      }
    }
    panelState.error = "面板端口都被占用";
    log(`面板端口 3455/3456 都不可用${attempt < 5 ? "，1.5s 后重试" : ""}`);
    // 热重载时旧宿主可能暂占端口：重试而不是放弃
    if (attempt < 5) setTimeout(() => startPanel(client, attempt + 1), 1500);
  })().catch((e) => { try { log(`startPanel 启动流程异常（已忽略）: ${e?.message}`); } catch {} });
}
