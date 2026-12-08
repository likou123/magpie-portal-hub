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
import { existsSync, readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import os from "node:os";

import { tunnelState, saveTunnelState, rawProbe, PROXY_PORT, stopTunnel } from "./tunnel.mjs";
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
      },
      proxy: getProxyStatus(),
      lan: getLanStatus(),
      config: { permanentDomain: cfg.permanentDomain, enforceWhitelist: cfg.enforceWhitelist },
      keys: listKeys(),
    });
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
    saveConfig(cfg);
    tunnelState.permanent = domain || null;
    saveTunnelState();
    // 切换模式：填了永久域名 → 停临时隧道、直接激活；清空 → 重拉临时隧道
    if (domain) {
      await stopTunnel();
      tunnelState.url = domain;
      tunnelState.alive = true;
      saveTunnelState();
    } else {
      tunnelState.url = null;
      tunnelState.alive = false;
      saveTunnelState();
      // 触发临时隧道重启（通过重新 startTunnel，由 index 持有的 client 不可得，这里用 stop+下轮探测）
    }
    return json(res, { ok: true, permanentDomain: domain, note: domain ? "永久域名已激活" : "已切回临时域名模式，隧道将自动重启" });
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
    const target = tunnelState.url ? `${tunnelState.url}/v1/models` : null;
    const r = target ? await rawProbe(target) : { alive: false, reason: "无地址" };
    tunnelState.lastProbe = Date.now();
    tunnelState.lastProbeOk = r.alive;
    saveTunnelState();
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
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" type="image/png" href="/icon.png">
<title>Portal Hub · 鹊枢</title>
<style>
  :root { --bg:#f5f5f7; --card:#fff; --text:#1d1d1f; --sub:#6e6e73; --line:#e5e5ea;
          --ok:#34c759; --bad:#ff3b30; --accent:#0a6cff; --chip:#f0f0f2; }
  * { box-sizing:border-box; }
  body { margin:0; background:var(--bg); color:var(--text);
         font:14px/1.6 -apple-system,"Segoe UI","Microsoft YaHei",sans-serif; }
  .wrap { max-width:960px; margin:0 auto; padding:20px 16px 36px; }
  header { display:flex; align-items:center; gap:12px; margin-bottom:16px; }
  header img { width:52px; height:52px; border-radius:12px; object-fit:contain; }
  h1 { font-size:20px; margin:0; }
  .sub { color:var(--sub); font-size:12px; }
  h2 { font-size:15px; margin:0 0 8px; }
  .card { background:var(--card); border-radius:14px; padding:14px 16px; margin-bottom:12px;
          box-shadow:0 1px 3px rgba(0,0,0,.06); }
  .row { display:flex; align-items:center; gap:10px; flex-wrap:wrap; }
  .dot { width:9px; height:9px; border-radius:50%; background:var(--bad); flex:none; }
  .dot.ok { background:var(--ok); }
  .mono { font-family:ui-monospace,Consolas,monospace; font-size:12.5px;
          background:var(--chip); border-radius:6px; padding:3px 8px; word-break:break-all; }
  .muted { color:var(--sub); font-size:12px; }
  button { border:1px solid var(--line); background:#fff; border-radius:8px;
           padding:5px 12px; font-size:12.5px; cursor:pointer; }
  button:hover { background:var(--chip); }
  button:disabled { opacity:.55; cursor:default; }
  button.primary { background:var(--accent); color:#fff; border-color:var(--accent); }
  button.primary:disabled { background:var(--chip); color:var(--sub); border-color:var(--line); }
  input[type=text] { border:1px solid var(--line); border-radius:8px; padding:6px 10px;
           font-size:13px; flex:1; min-width:160px; }
  .qr { background:#fff; padding:6px; border-radius:10px; border:1px solid var(--line);
        display:inline-block; }
  .qr svg { width:116px; height:116px; display:block; }
  table { width:100%; border-collapse:collapse; font-size:12.5px; }
  th,td { text-align:left; padding:5px 6px; border-bottom:1px solid var(--line); }
  th { color:var(--sub); font-weight:500; }
  #keys-table { table-layout:fixed; }
  #keys-table th:nth-child(1), #keys-table td:nth-child(1) { width:38px; }
  #keys-table th:nth-child(2) { width:22%; }
  #keys-table th:nth-child(3) { width:40%; }
  #keys-table th:nth-child(4) { width:64px; }
  #keys-table th:last-child, #keys-table td:last-child { text-align:right; white-space:nowrap; }
  .st { font-weight:600; }
  .st.s2,.st.s3 { color:var(--ok); } .st.s4,.st.s5 { color:#b25000; }
  .toggle { display:inline-flex; border:1px solid var(--line); border-radius:8px; overflow:hidden; }
  .toggle button { border:0; border-radius:0; padding:5px 14px; }
  .toggle button.on { background:var(--accent); color:#fff; }
  .badges { display:inline-flex; gap:4px; }
  .badge { font-size:10.5px; padding:1px 6px; border-radius:8px; background:var(--chip); color:var(--sub); }
  .badge.free { color:var(--ok); }
  .mgrid { display:grid; grid-template-columns:repeat(auto-fill,minmax(260px,1fr)); gap:8px; }
  .mitem { display:flex; align-items:center; gap:8px; padding:6px 10px; border:1px solid var(--line);
           border-radius:10px; cursor:pointer; }
  .mitem.sel { border-color:var(--accent); background:#f0f6ff; }
  .mitem .nm { flex:1; min-width:0; font-size:12px; line-height:1.35; white-space:nowrap;
               overflow:hidden; text-overflow:ellipsis; }
  .mitem .nm .prov { color:var(--sub); }
  .mfilters { display:flex; gap:8px; flex-wrap:wrap; margin-bottom:10px; }
  #t-meta { margin-top:6px; }
  #t-base-wrap { margin-top:10px; }
  .tunnel-grid { display:grid; grid-template-columns:minmax(0,1fr) auto; gap:14px;
                 align-items:stretch; margin-top:0; }
  .tunnel-grid > .qr { align-self:start; position:relative; left:-50px; top:-25px; z-index:2; }
  .tunnel-grid .row { margin-top:6px; }
  .kicon { display:inline-block; width:32px; height:32px; border-radius:7px;
           object-fit:contain; background:var(--chip); border:1px solid var(--line);
           vertical-align:middle; }
  .log { display:flex; flex-direction:column; gap:8px; max-height:420px;
         overflow-y:auto; padding-right:6px; }
  .log::-webkit-scrollbar { width:8px; }
  .log::-webkit-scrollbar-thumb { background:var(--line); border-radius:4px; }
  .log-head { justify-content:space-between; align-items:center; margin-bottom:8px; }
  .logrow { border-bottom:1px solid var(--line); padding-bottom:8px; }
  .logrow:last-child { border-bottom:0; padding-bottom:0; }
  .logline { display:flex; align-items:baseline; gap:10px; flex-wrap:wrap; font-size:12.5px; }
  .logline .lt { color:var(--sub); font-variant-numeric:tabular-nums; }
  .logline .lk { font-weight:600; }
  .logline .lm { background:none; padding:0; }
  .logmeta { color:var(--sub); font-size:11.5px; margin-top:2px; word-break:break-all; }
  .modal-backdrop { position:fixed; inset:0; background:rgba(0,0,0,.38); display:flex;
                    align-items:center; justify-content:center; padding:20px; z-index:20; }
  .modal-backdrop[hidden] { display:none; }
  .modal { background:#fff; border-radius:14px; padding:18px 20px; width:min(540px,100%);
           box-shadow:0 12px 40px rgba(0,0,0,.22); }
  .modal h3 { margin:0 0 8px; font-size:16px; }
  .secret-box { margin:12px 0; padding:10px 12px; font-size:12.5px; line-height:1.7;
                border:1px dashed var(--line); background:var(--chip); border-radius:8px;
                word-break:break-all; }
  .toast { position:fixed; left:50%; bottom:24px; transform:translate(-50%,10px);
           background:rgba(29,29,31,.92); color:#fff; padding:9px 14px; border-radius:10px;
           font-size:12.5px; opacity:0; pointer-events:none; transition:.18s; z-index:40;
           max-width:80%; word-break:break-all; }
  .toast.show { opacity:1; transform:translate(-50%,0); }
</style></head>
<body><div class="wrap">
<header>
  <img src="/icon.png" alt="Portal Hub">
  <div>
    <h1>Portal Hub · 鹊枢</h1>
    <div class="sub">magpie-portal-hub · 本地服务隧道枢纽</div>
  </div>
</header>

<!-- ① 隧道 -->
<div class="card">
  <h2><span class="dot" id="t-dot"></span> 隧道</h2>
  <div class="tunnel-grid">
    <div>
      <div class="row">
        <span class="mono" id="t-url">…</span>
        <button data-copy-target="t-url">复制</button>
        <button id="t-probe">立即探测</button>
        <span class="muted" id="t-mode"></span>
      </div>
      <div class="muted" id="t-meta">…</div>
      <div class="row" id="t-base-wrap">
        <span class="muted">调用地址（OpenAI 兼容）</span>
        <span class="mono" id="t-base">…</span>
        <button data-copy-target="t-base">复制</button>
      </div>
      <div class="muted" style="margin-top:12px">永久域名（留空则用临时隧道）</div>
      <div class="row" style="margin-top:6px">
        <input type="text" id="pd-input" placeholder="https://your-domain.com">
        <button class="primary" id="pd-save">保存并激活</button>
        <button id="pd-clear">改用临时隧道</button>
      </div>
    </div>
    <div class="qr" id="t-qr"></div>
  </div>
</div>

<!-- ② 固定密钥 -->
<div class="card">
  <h2>固定密钥</h2>
  <div class="row" style="margin-bottom:10px">
    <input type="text" id="k-name" placeholder="新客户端名称（如 手机/DSH）">
    <button class="primary" id="k-create">签发新密钥</button>
  </div>
  <div class="muted" style="margin-bottom:8px">客户端带此密钥访问隧道；密钥仅在创建/重新生成时显示一次，请立即复制保存。列表只显示掩码，重新生成会使旧密钥立即失效。</div>
  <table id="keys-table"><thead><tr><th style="width:38px"></th><th>名称</th><th>密钥</th><th>调用</th><th></th></tr></thead>
  <tbody id="keys"></tbody></table>
</div>

<!-- ③ 供应商列表 -->
<div class="card">
  <h2>供应商列表</h2>
  <div class="muted" style="margin:-2px 0 10px;line-height:1.7">
    勾选允许外部调用的模型，未勾选的请求会被反代直接拒绝（403）。
    Magpie 供应商卡片中的「只允许免费模型 / 只允许路由组」开关会在此基础上进一步收窄。
    列表已显示完整 provider/model ID，客户端配置时直接照抄。
  </div>
  <div class="row" style="margin-bottom:10px">
    <span class="muted">勾选允许走本隧道的模型；</span>
    <label class="muted"><input type="checkbox" id="enforce"> 强制白名单（关=放行全部）</label>
    <button id="m-save" class="primary">保存</button>
    <span class="muted" id="m-msg"></span>
  </div>
  <div class="mfilters">
    <button data-mf="all">全选</button>
    <button data-mf="none">全不选</button>
    <button data-mf="free">只选免费</button>
  </div>
  <div class="mgrid" id="models">加载中…</div>
</div>

<!-- ④ 局域网共享 -->
<div class="card">
  <h2>局域网共享</h2>
  <div class="row">
    <span class="muted">总开关</span>
    <div class="toggle">
      <button id="lan-off">关闭</button><button id="lan-on">开启</button>
    </div>
    <span class="muted" id="lan-state"></span>
  </div>
  <div class="muted" id="lan-note" style="margin-top:6px"></div>
  <div style="margin-top:12px">
    <div class="muted">LAN 地址（OpenAI 兼容）</div>
    <div class="row" style="margin-top:4px"><span class="mono" id="lan-url">…</span>
      <button data-copy-target="lan-url">复制</button></div>
  </div>
  <div style="margin-top:12px">
    <div class="muted">网关密钥</div>
    <div class="row" style="margin-top:4px">
      <input type="text" id="lan-key-input" placeholder="留空生成随机密钥">
      <button id="lan-key-set">设置</button>
      <button data-copy-secret="lan">复制当前</button>
    </div>
    <div class="muted" id="lan-key-masked"></div>
  </div>
  <div style="margin-top:12px">
    <div class="muted">加入链接</div>
    <div class="row" style="margin-top:4px"><span class="mono" id="lan-join">…</span>
      <button data-copy-target="lan-join">复制</button></div>
    <div class="muted" id="lan-join-note"></div>
  </div>
  <div class="muted" id="lan-allow" style="margin-top:10px"></div>
</div>

<!-- ⑤ 日志 -->
<div class="card">
  <div class="row log-head">
    <h2>日志</h2>
    <button id="log-clear">清空日志</button>
  </div>
  <div class="muted" style="margin:-2px 0 10px">最近请求与详细信息（最多 100 条，窗口内可滚动）：来源 IP、请求路径、Token 用量与 User-Agent。</div>
  <div id="recent" class="log"></div>
</div>

<div class="modal-backdrop" id="secret-modal" hidden>
  <div class="modal">
    <h3>新密钥</h3>
    <div class="muted">该密钥仅能被复制一次，关闭后将无法再次查看。请立即复制并妥善保存。</div>
    <div class="secret-box mono" id="secret-value"></div>
    <div class="row" style="justify-content:flex-end;margin-top:10px">
      <button class="primary" id="secret-copy">复制密钥</button>
      <button id="secret-close">关闭</button>
    </div>
    <div class="muted" id="secret-note" style="margin-top:8px"></div>
  </div>
</div>

<div class="toast" id="toast"></div>

</div>
<script src="/assets/qrcode.js"></script>
<script>
const $ = (id) => document.getElementById(id);
function copy(text, btn) {
  navigator.clipboard.writeText(text).then(() => {
    if (!btn) return;
    const old = btn.textContent; btn.textContent = "已复制";
    setTimeout(() => btn.textContent = old, 1200);
  });
}
let toastTimer = null;
function toast(msg) {
  const el = $("toast");
  if (!el) return;
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), 2500);
}
async function copyModelId(id) {
  try {
    await navigator.clipboard.writeText(id);
    toast("已复制模型 ID：" + id);
  } catch {
    toast("复制失败，请手动选择：" + id);
  }
}
let SECRET_TMP = null;
function showSecret(secret, title) {
  SECRET_TMP = secret;
  $("secret-value").textContent = secret;
  $("secret-note").textContent = "";
  $("secret-copy").disabled = false;
  $("secret-copy").textContent = "复制密钥";
  document.querySelector("#secret-modal h3").textContent = title || "新密钥";
  $("secret-modal").hidden = false;
}
$("secret-copy").onclick = async () => {
  if (!SECRET_TMP) return;
  try {
    await navigator.clipboard.writeText(SECRET_TMP);
    $("secret-copy").disabled = true;
    $("secret-copy").textContent = "已复制";
    $("secret-note").textContent = "已复制。关闭后将无法再次查看。";
    $("secret-value").textContent = "已复制，密钥已隐藏";
    SECRET_TMP = null;
  } catch {
    $("secret-note").textContent = "复制失败，请手动选中上面的密钥复制。";
  }
};
$("secret-close").onclick = () => {
  $("secret-modal").hidden = true;
  $("secret-value").textContent = "";
  SECRET_TMP = null;
};
function qr(el, text) {
  try {
    const q = qrcode(0, "M"); q.addData(text); q.make();
    el.innerHTML = q.createSvgTag({ cellSize: 3, margin: 0 });
  } catch (e) { el.textContent = "二维码生成失败"; }
}
async function post(path, body) {
  const r = await fetch(path, { method:"POST", headers:{"content-type":"application/json"}, body: JSON.stringify(body||{}) });
  return r.json();
}
let MODELS = [], ALLOWED = [], ENFORCE = true;

async function refresh() {
  const s = await (await fetch("/api/state")).json();
  const alive = s.tunnel.alive;
  $("t-dot").className = "dot" + (alive ? " ok" : "");
  $("t-url").textContent = s.tunnel.url || "尚未获得地址（等待 cloudflared 输出 / 或配置永久域名）";
  $("t-base").textContent = s.tunnel.url ? s.tunnel.url + "/v1" : "…";
  $("t-mode").textContent = s.tunnel.permanent ? "永久域名" : "临时隧道";
  const probeTxt = s.tunnel.lastProbeOk == null ? "—" : (s.tunnel.lastProbeOk ? "通过" : "失败");
  $("t-meta").textContent = (alive ? "在线" : (s.tunnel.url ? "失联 · 自动重启中" : "启动中")) +
    " · 重启 " + s.tunnel.restarts + " 次 · 探测 " + probeTxt +
    " · 反代 " + s.proxy.port + (s.proxy.running ? " 运行中" : " 停止");
  $("pd-input").value = s.config.permanentDomain || "";
  if (s.tunnel.url) qr($("t-qr"), s.tunnel.url + "/v1"); else $("t-qr").innerHTML = "";

  // LAN
  const L = s.lan;
  $("lan-url").textContent = L.lanUrl;
  $("lan-join").textContent = L.joinUrl;
  $("lan-key-masked").textContent = L.lanKeyMasked ? "当前：" + L.lanKeyMasked : "未设置";
  $("lan-state").textContent = L.lanOn ? "已开启" : "已关闭";
  $("lan-on").className = L.lanOn ? "on" : ""; $("lan-off").className = L.lanOn ? "" : "on";
  $("lan-note").textContent = "开关/密钥写入 Magpie 配置；若局域网仍连不上，请重启 Magpie 使监听地址生效。";
  $("lan-join-note").textContent = L.joinPasswordSet ? "加入密码：已设置" : "加入密码：未设置（建议在主设置里配置后再公开加入链接）";
  $("lan-allow").textContent = L.allowedAddressesNote;

  // keys（客户端分类：图标 + 重命名 + 密钥管理）
  $("keys").innerHTML = s.keys.map(k => {
    const ic = k.icon
      ? '<img class="kicon" src="' + k.icon + '" alt="">'
      : '<span class="kicon"></span>';
    return '<tr><td>' + ic + '</td>' +
      '<td><span class="kname" data-kid="' + k.id + '" style="cursor:pointer" title="点击重命名">' + esc(k.name) + '</span></td>' +
      '<td class="mono">' + k.masked + '</td><td>' + (k.callCount || 0) + '</td>' +
      '<td><button data-kicon="' + k.id + '">换图标</button> ' +
      '<button data-kregen="' + k.id + '">重新生成</button> ' +
      '<button data-kdel="' + k.id + '">删除</button></td></tr>';
  }).join("") || '<tr><td colspan="5" class="muted">暂无</td></tr>';
}
function esc(s){ return String(s).replace(/[&<>"]/g, c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c])); }

async function refreshRequests() {
  const d = await (await fetch("/api/requests")).json();
  const rows = d.recent || [];
  $("recent").innerHTML = rows.map(r => {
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
      '<span class="lm mono">' + esc(r.model || "") + '</span>' +
      '<span class="ls st ' + cls + '">' + (r.status || "—") + '</span>' +
      '<span class="ld">' + ((r.ms || 0) / 1000).toFixed(1) + 's</span>' +
      '</div><div class="logmeta">' + esc(detail) + '</div></div>';
  }).join("") || '<div class="muted">暂无请求</div>';
}
$("log-clear").onclick = async () => {
  if (!confirm("清空 Portal Hub 请求日志？此操作不可撤销。")) return;
  const r = await post("/api/requests/clear", {});
  if (r.ok) { toast("日志已清空"); refreshRequests(); }
  else toast("清空失败：" + (r.error || "未知错误"));
};

async function refreshModels() {
  const d = await (await fetch("/api/models")).json();
  MODELS = d.models; ALLOWED = d.allowed; ENFORCE = d.enforceWhitelist;
  $("enforce").checked = ENFORCE;
  renderModels();
}
function renderModels() {
  $("models").innerHTML = MODELS.map(m => {
    const sel = ALLOWED.includes(m.id);
    const badges = m.badges.map(b => '<span class="badge ' + (b==="免费"?"free":"") + '">' + esc(b) + '</span>').join("");
    const slash = m.id.indexOf("/");
    const prov = slash > 0 ? m.id.slice(0, slash + 1) : "";
    const bare = slash > 0 ? m.id.slice(slash + 1) : m.id;
    return '<div class="mitem' + (sel?" sel":"") + '" data-mid="' + esc(m.id) + '">' +
      '<input type="checkbox" ' + (sel?"checked":"") + '>' +
      '<span class="nm" title="' + esc(m.id) + '"><span class="prov">' + esc(prov) + '</span>' + esc(bare) + '</span>' +
      '<span class="badges">' + badges + '</span></div>';
  }).join("") || '<div class="muted">未扫描到模型</div>';
  for (const el of document.querySelectorAll("[data-mid]")) {
    el.onclick = (e) => {
      if (e.target.tagName === "INPUT") return; // 让 checkbox 自己处理
      toggleModel(el.dataset.mid);
    };
    el.oncontextmenu = (e) => {
      e.preventDefault();
      copyModelId(el.dataset.mid);
    };
  }
  for (const el of document.querySelectorAll('[data-mid] input[type=checkbox]')) {
    el.onchange = () => toggleModel(el.closest("[data-mid]").dataset.mid);
  }
}
function toggleModel(id) {
  const i = ALLOWED.indexOf(id);
  if (i >= 0) ALLOWED.splice(i,1); else ALLOWED.push(id);
  renderModels();
}
for (const b of document.querySelectorAll("[data-mf]")) {
  b.onclick = () => {
    const f = b.dataset.mf;
    if (f === "all") ALLOWED = MODELS.map(m=>m.id);
    if (f === "none") ALLOWED = [];
    if (f === "free") ALLOWED = MODELS.filter(m=>m.free).map(m=>m.id);
    renderModels();
  };
}
$("m-save").onclick = async () => {
  const r = await post("/api/whitelist", { allowed: ALLOWED, enforceWhitelist: $("enforce").checked });
  $("m-msg").textContent = r.ok ? "已保存（" + r.allowed.length + " 个）" : "保存失败";
  setTimeout(()=> $("m-msg").textContent = "", 2000);
};

// 隧道
$("pd-save").onclick = async () => {
  const r = await post("/api/permanent-domain", { domain: $("pd-input").value });
  refresh();
};
$("pd-clear").onclick = async () => {
  $("pd-input").value = "";
  await post("/api/permanent-domain", { domain: "" });
  refresh();
};
$("t-probe").onclick = async () => { await post("/api/probe"); refresh(); };

// keys
$("k-create").onclick = async () => {
  const name = $("k-name").value;
  const r = await post("/api/keys/create", { name });
  $("k-name").value = "";
  refresh();
  if (r.secret) showSecret(r.secret, "新密钥 · " + (r.name || name || ""));
};
document.addEventListener("click", async (e) => {
  const t = e.target;
  // 客户端重命名（点名字）
  if (t.classList && t.classList.contains("kname")) {
    const id = t.dataset.kid, cur = t.textContent;
    const name = prompt("重命名客户端", cur);
    if (name && name !== cur) { await post("/api/keys/rename", { id, name }); refresh(); }
    return;
  }
  // 客户端换图标
  if (t.dataset.kicon) {
    const id = t.dataset.kicon;
    const input = document.createElement("input");
    input.type = "file"; input.accept = "image/*";
    input.onchange = () => {
      const f = input.files[0]; if (!f) return;
      const fr = new FileReader();
      fr.onload = async () => { await post("/api/keys/icon", { id, iconData: fr.result }); refresh(); };
      fr.readAsDataURL(f);
    };
    input.click();
    return;
  }
  if (t.dataset.kregen) {
    if (confirm("重新生成？旧密钥立即失效。")) {
      const r = await post("/api/keys/regenerate", { id: t.dataset.kregen });
      refresh();
      if (r.secret) showSecret(r.secret, "重新生成的密钥");
    }
  }
  if (t.dataset.kdel) { if (confirm("删除此密钥？")) { await post("/api/keys/delete", { id: t.dataset.kdel }); refresh(); } }
  const ct = t.dataset.copyTarget;
  if (ct) copy($(ct).textContent, t);
  if (t.dataset.copySecret === "lan") {
    const d = await (await fetch("/api/lan/key-secret")).json();
    if (d.secret) copy(d.secret, t); else alert("未设置网关密钥");
  }
});

// LAN
$("lan-on").onclick = async () => { await post("/api/lan/enable", { on: true }); refresh(); };
$("lan-off").onclick = async () => { await post("/api/lan/enable", { on: false }); refresh(); };
$("lan-key-set").onclick = async () => { await post("/api/lan/key", { key: $("lan-key-input").value }); $("lan-key-input").value = ""; refresh(); };

refresh(); refreshRequests(); refreshModels();
setInterval(refresh, 5000);
setInterval(refreshRequests, 8000);
</script></body></html>`;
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
