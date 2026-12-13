// magpie-portal-hub — Gradio 临时隧道（实验性次选）
//
// 原理与 Gradio 的 launch(share=True) 相同：
//   ① 从 api.gradio.app 领取 frp 服务端地址与 CA；
//   ② 用 Gradio 的 frpc 把本地反代端口注册到 gradio-live.com；
//   ③ 得到 https://<随机子域>.gradio.live。
//
// 限制（必须让用户知道）：地址随机、约 1 周失效、经第三方公共中继；
// 因此只作为「次次选项」，绝不作为默认隧道。

import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { createWriteStream, chmodSync, existsSync, mkdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join, delimiter } from "node:path";
import os from "node:os";
import { rawProbe, PROXY_PORT } from "./tunnel.mjs";

const HOME = process.env.USERPROFILE || os.homedir();
const MAGPIE_CACHE = join(HOME, ".cache", "magpie");

const GRADIO_API = process.env.PORTAL_HUB_GRADIO_API || "https://api.gradio.app/v3/tunnel-request";
const FRPC_VERSION = "0.3";
const FRPC_CDN = "https://cdn-media.huggingface.co/frpc-gradio-" + FRPC_VERSION + "/";

// 与 Gradio 源码 gradio/tunneling.py 中固定的 SHA256 一致（frpc-gradio-0.3）
const FRPC_CHECKSUMS = {
  "frpc_windows_amd64.exe": "14bc0ea470be5d67d79a07412bd21de8a0a179c6ac1116d7764f68e942dc9ceb",
  "frpc_linux_amd64": "c791d1f047b41ff5885772fc4bf20b797c6059bbd82abb9e31de15e55d6a57c4",
  "frpc_linux_arm64": "823ced25104de6dc3c9f4798dbb43f20e681207279e6ab89c40e2176ccbf70cd",
  "frpc_darwin_amd64": "930f8face3365810ce16689da81b7d1941fda4466225a7bbcbced9a2916a6e15",
  "frpc_darwin_arm64": "dfac50c690aca459ed5158fad8bfbe99f9282baf4166cf7c410a6673fbc1f327",
};

export const FRPC_BIN = join(MAGPIE_CACHE, process.platform === "win32" ? "frpc.exe" : "frpc");

export const gradioState = {
  url: null,
  alive: false,
  pid: null,
  restarts: 0,
  startedAt: null,
  lastChange: null,
  lastProbe: null,
  lastProbeOk: null,
  error: null,
};

function log(msg) {
  try { console.log("[portal-hub] " + new Date().toISOString() + " [gradio] " + msg); } catch (e) {}
}

function frpcName() {
  const arch = process.arch === "x64" ? "amd64" : process.arch === "arm64" ? "arm64" : null;
  const platform = process.platform;
  if (!arch) return null;
  if (platform === "win32" && arch === "amd64") return "frpc_windows_amd64.exe";
  if (platform === "linux") return "frpc_linux_" + arch;
  if (platform === "darwin") return "frpc_darwin_" + arch;
  return null;
}

function gradioCachePath() {
  const name = frpcName();
  if (!name) return null;
  return join(HOME, ".cache", "huggingface", "gradio", "frpc", name.replace(/\.exe$/, "") + "_v" + FRPC_VERSION);
}

function findOnPath(names) {
  const dirs = String(process.env.PATH || "").split(delimiter);
  for (const dir of dirs) {
    if (!dir) continue;
    for (const name of names) {
      const p = join(dir, name);
      if (existsSync(p)) return p;
    }
  }
  return null;
}

export function findFrpc() {
  const env = process.env.PORTAL_HUB_FRPC_BIN;
  if (env && existsSync(env)) return env;
  if (existsSync(FRPC_BIN)) return FRPC_BIN;
  const cached = gradioCachePath();
  if (cached && existsSync(cached)) return cached;
  return findOnPath(process.platform === "win32" ? ["frpc.exe", "frpc"] : ["frpc"]);
}

export function frpcStatus() {
  const bin = findFrpc();
  return {
    available: !!bin,
    path: bin || null,
    installPath: FRPC_BIN,
    source: bin ? (bin === FRPC_BIN ? "cache" : "external") : null,
  };
}

async function download(url, dest, expected) {
  const ctrl = new AbortController();
  const timer = setTimeout(function () { ctrl.abort(); }, 30000);
  let ws = null;
  try {
    const res = await fetch(url, { signal: ctrl.signal, redirect: "follow" });
    if (!res.ok) throw new Error("HTTP " + res.status);
    if (!res.body) throw new Error("下载流为空");
    const hash = createHash("sha256");
    let size = 0;
    ws = createWriteStream(dest);
    for await (const chunk of res.body) {
      const buf = Buffer.from(chunk);
      size += buf.length;
      if (size > 40 * 1024 * 1024) throw new Error("文件超过 40MB，已中止");
      hash.update(buf);
      if (!ws.write(buf)) await once(ws, "drain");
    }
    await new Promise(function (resolve, reject) {
      ws.end(function (err) { if (err) reject(err); else resolve(); });
    });
    ws = null;
    const got = hash.digest("hex");
    if (expected && got !== expected) throw new Error("SHA256 校验失败");
    return got;
  } finally {
    clearTimeout(timer);
    if (ws) { try { ws.destroy(); } catch (e) {} }
  }
}

export async function ensureFrpc() {
  const found = findFrpc();
  if (found) return found;

  const name = frpcName();
  if (!name) throw new Error("当前平台暂不支持 Gradio 隧道，请设置 PORTAL_HUB_FRPC_BIN");

  mkdirSync(MAGPIE_CACHE, { recursive: true });
  const tmp = FRPC_BIN + ".download";
  try { rmSync(tmp, { force: true }); } catch (e) {}

  const url = process.env.PORTAL_HUB_FRPC_URL || (FRPC_CDN + name);
  try {
    await download(url, tmp, FRPC_CHECKSUMS[name]);
  } catch (e) {
    try { rmSync(tmp, { force: true }); } catch (e2) {}
    throw new Error("下载 frpc 失败（" + String(e.message || e) + "）。可设置 PORTAL_HUB_FRPC_BIN 指向已有的 frpc");
  }

  try { rmSync(FRPC_BIN, { force: true }); } catch (e) {}
  renameSync(tmp, FRPC_BIN);
  try { if (process.platform !== "win32") chmodSync(FRPC_BIN, 0o755); } catch (e) {}
  log("frpc 已安装: " + FRPC_BIN);
  return FRPC_BIN;
}

async function fetchTunnelServer() {
  const ctrl = new AbortController();
  const timer = setTimeout(function () { ctrl.abort(); }, 15000);
  try {
    const res = await fetch(GRADIO_API, {
      signal: ctrl.signal,
      headers: { "user-agent": "magpie-portal-hub", accept: "application/json" },
    });
    if (!res.ok) throw new Error("HTTP " + res.status);
    const j = await res.json();
    const first = Array.isArray(j) ? j[0] : j;
    if (!first || !first.host || !first.port) throw new Error("tunnel-request 返回格式异常");
    return first;
  } finally {
    clearTimeout(timer);
  }
}

let proc = null;
let stopped = true;
let generation = 0;
let restartTimer = null;
let urlTimer = null;
let probeTimer = null;
let backoffIdx = 0;
const BACKOFFS = [5000, 15000, 60000, 300000];

function clearTimers() {
  if (restartTimer) { clearTimeout(restartTimer); restartTimer = null; }
  if (urlTimer) { clearTimeout(urlTimer); urlTimer = null; }
}

function scheduleRestart(client, reason) {
  if (stopped) return;
  const delay = BACKOFFS[Math.min(backoffIdx, BACKOFFS.length - 1)];
  backoffIdx += 1;
  gradioState.restarts += 1;
  gradioState.alive = false;
  log((reason || "连接中断") + "，" + Math.round(delay / 1000) + "s 后重试（第 " + gradioState.restarts + " 次）");
  clearTimeout(restartTimer);
  restartTimer = setTimeout(function () {
    restartTimer = null;
    startGradioTunnel(client);
  }, delay);
}

function setUrl(url, client) {
  if (gradioState.url === url) return;
  const first = !gradioState.url;
  gradioState.url = url;
  gradioState.alive = true;
  gradioState.lastChange = Date.now();
  gradioState.error = null;
  gradioState.restarts = 0;
  backoffIdx = 0;
  log("隧道地址: " + url);
  if (!first) client?.tui?.showToast?.({ title: "Portal Hub", message: "Gradio 隧道地址已更新：" + url });
}

export function startGradioTunnel(client) {
  if (proc) return;
  stopped = false;
  const myGen = ++generation;
  clearTimers();

  (async function () {
    try {
      const bin = await ensureFrpc();
      if (myGen !== generation || stopped) return;
      const server = await fetchTunnelServer();
      if (myGen !== generation || stopped) return;

      const caFile = join(MAGPIE_CACHE, "gradio-ca.pem");
      mkdirSync(MAGPIE_CACHE, { recursive: true });
      try {
        writeFileSync(caFile, server.root_ca || "");
      } catch (e) {
        throw new Error("写入 Gradio CA 失败: " + String(e.message || e));
      }

      const token = randomBytes(24).toString("base64url");
      if (myGen !== generation || stopped) return;
      const args = [
        "http", "-n", token, "-l", String(PROXY_PORT), "-i", "127.0.0.1",
        "--sd", "random", "--uc", "--ue",
        "--server_addr", server.host + ":" + server.port,
        "--disable_log_color",
        "--tls_enable", "--tls_trusted_ca_file", caFile,
      ];

      let child;
      try {
        child = spawn(bin, args, { windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
      } catch (e) {
        throw new Error("启动 frpc 失败: " + String(e.message || e));
      }

      proc = child;
      gradioState.pid = child.pid || null;
      gradioState.startedAt = Date.now();
      gradioState.error = null;

      let buf = "";
      const onData = function (chunk) {
        try {
          buf += chunk.toString();
          if (buf.length > 20000) buf = buf.slice(-20000);
          const m = buf.match(/https:\/\/[a-z0-9-]+\.gradio\.live/);
          if (m) setUrl(m[0], client);
        } catch (e) {}
      };
      child.stdout.on("data", onData);
      child.stderr.on("data", onData);

      child.on("error", function (e) {
        try { log("frpc 进程错误: " + String(e?.message || e)); } catch (e2) {}
      });

      child.on("exit", function (code) {
        try {
          proc = null;
          gradioState.pid = null;
          gradioState.alive = false;
          if (stopped) return;
          scheduleRestart(client, "frpc 退出（code=" + code + "）");
        } catch (e) {}
      });

      if (urlTimer) clearTimeout(urlTimer);
      urlTimer = setTimeout(function () {
        try {
          if (!gradioState.url && proc === child) {
            log("等待 Gradio 地址超时，重启 frpc");
            try { child.kill(); } catch (e) {}
          }
        } catch (e) {}
      }, 60000);
    } catch (e) {
      const msg = String((e && e.message) || e);
      gradioState.error = msg.slice(0, 300);
      gradioState.alive = false;
      log("启动失败: " + gradioState.error);
      // frpc 缺失/平台不支持属于需要用户处理的问题，不自动重试
      if (msg.indexOf("下载 frpc 失败") === 0 || msg.indexOf("当前平台暂不支持") === 0) return;
      if (!stopped) scheduleRestart(client, "启动失败");
    }
  })();
}

export function stopGradioTunnel() {
  const had = !!proc || !!gradioState.url;
  stopped = true;
  generation += 1;
  clearTimers();
  if (proc) {
    try { proc.kill(); } catch (e) {}
    proc = null;
  }
  gradioState.url = null;
  gradioState.alive = false;
  gradioState.pid = null;
  gradioState.lastProbe = null;
  gradioState.lastProbeOk = null;
  gradioState.error = null;
  if (had) log("Gradio 隧道已停止");
}

export function startGradioProbe() {
  if (probeTimer) return;
  probeTimer = setInterval(async function () {
    try {
      if (!gradioState.url) return;
      const r = await rawProbe(gradioState.url + "/portal-hub/health");
      gradioState.lastProbe = Date.now();
      gradioState.lastProbeOk = r.alive;
    } catch (e) {}
  }, 60000);
}

export function disposeGradio() {
  try { stopGradioTunnel(); } catch (e) {}
  if (probeTimer) { clearInterval(probeTimer); probeTimer = null; }
}

export function gradioStatus() {
  return {
    url: gradioState.url,
    alive: gradioState.alive,
    pid: gradioState.pid,
    restarts: gradioState.restarts,
    lastChange: gradioState.lastChange,
    lastProbe: gradioState.lastProbe,
    lastProbeOk: gradioState.lastProbeOk,
    error: gradioState.error,
    frpc: frpcStatus(),
  };
}
