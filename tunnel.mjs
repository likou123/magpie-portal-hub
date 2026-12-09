// magpie-portal-hub — 隧道看护模块
// 抄 magpie-novel-sound 的 cloudflared 管理方案（已被什锦铺验证），
// 改两处：① 隧道指向本地反代（3486）而非直连网关（3425）；
//         ② 支持永久域名/临时域名双模。
//
// 关键约定（novel-sound 踩过的坑，务必遵守）：
//   · cloudflared 必须 detached + unref + stdio:ignore —— Bun 宿主退出不杀它，
//     下一任宿主按命令行收养，临时地址保持稳定（热重载/重启不掉地址）
//   · URL 从 --logfile 轮询拿，不读 stdout
//   · 进程查询用 wmic（绝对路径），不用 PowerShell（Bun 传 PS 命令引号会坏）
//   · 运行态绝不放插件目录（Magpie 监听插件目录热重载，写文件=重载风暴）

import { spawn, execFile } from "node:child_process";
import { existsSync, mkdirSync, writeFileSync, readFileSync, renameSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { join, delimiter } from "node:path";
import os from "node:os";

// ---------- 常量 ----------

const HOME = process.env.USERPROFILE || os.homedir();
const MAGPIE_CACHE = join(HOME, ".cache", "magpie");
const STATE_FILE = join(MAGPIE_CACHE, "portal-hub-state.json");
const CF_LOG = process.env.PORTAL_HUB_CF_LOG || join(MAGPIE_CACHE, "portal-hub-tunnel.log");
// 进程匹配标记：隔离测试用独立标记，避免误匹配/误杀线上 cloudflared
const CF_TAG = process.env.PORTAL_HUB_CF_TAG || "portal-hub-tunnel.log";

// ⚠ 隧道指向本地反代端口（不是网关 3425）。反代做 Key 校验 + 模型白名单 + 请求记录。
// 端口决策（2026-12-01 用户批准 A 方案）：默认 3486。
//   · 红线 6 原列 3426，但 3426 实测被 Pagekin tap.mjs 占用（且红线禁止抢占他人端口）；
//   · 用户明确允许本插件使用 3486 这一例外。
// 仍可用环境变量 PORTAL_HUB_PROXY_PORT 覆盖（隔离测试用）。
export const PROXY_PORT = Number(process.env.PORTAL_HUB_PROXY_PORT || 3486);
export const PROXY_HOST = `http://127.0.0.1:${PROXY_PORT}`;

// cloudflared 查找顺序：PORTAL_HUB_CF_BIN → 一键安装目录 → PATH。
// 不写死任何本机绝对路径，避免把维护者机器目录带进公开包。
const CF_EXE = process.platform === "win32" ? "cloudflared.exe" : "cloudflared";
export const CF_INSTALL_PATH = join(MAGPIE_CACHE, CF_EXE);
// 国内访问 GitHub Releases 的加速前缀；可用 PORTAL_HUB_CF_PROXY 覆盖（留空=直连）
export const CF_PROXY = process.env.PORTAL_HUB_CF_PROXY !== undefined
  ? process.env.PORTAL_HUB_CF_PROXY
  : "https://gh-proxy.org/";

// 宿主 PATH 可能缺 System32\wbem，wmic 用绝对路径
const WMIC = existsSync("C:\\Windows\\System32\\wbem\\WMIC.exe")
  ? "C:\\Windows\\System32\\wbem\\WMIC.exe"
  : "wmic";

const BACKOFFS = [2000, 5000, 15000, 30000, 60000];

// ---------- 运行态 ----------

export const tunnelState = {
  url: null,            // 当前隧道地址（临时域名或永久域名）
  permanent: null,      // 用户配置的永久域名（非空则完全激活，不拉临时隧道）
  alive: false,
  startedAt: null,
  restarts: 0,
  lastChange: null,
  lastProbe: null,
  lastProbeOk: null,
  cfPid: null,
};

export function loadTunnelState() {
  try {
    mkdirSync(MAGPIE_CACHE, { recursive: true });
    const raw = JSON.parse(readFileSync(STATE_FILE, "utf8"));
    // 永久域名从配置读，state 里只存运行事实
    Object.assign(tunnelState, raw, { permanent: tunnelState.permanent });
  } catch {}
}

export function saveTunnelState() {
  saveStateSync();
}

// 内部统一走这个（同步 rename，避免顶层 await；插件宿主可能不支持 ESM top-level await）
function saveStateSync() {
  try {
    mkdirSync(MAGPIE_CACHE, { recursive: true });
    const { permanent, ...rest } = tunnelState; // permanent 不落运行态盘（属配置）
    const tmp = STATE_FILE + ".tmp";
    writeFileSync(tmp, JSON.stringify(rest, null, 2));
    renameSync(tmp, STATE_FILE);
  } catch {}
}

export function log(msg) {
  try { console.log(`[portal-hub] ${new Date().toISOString()} ${msg}`); } catch {}
}

// ---------- 定时器登记（红线 S4：卸载时可清理） ----------
const timers = new Set();
function setTimer(fn, ms) {
  const t = setTimeout(() => { timers.delete(t); try { fn(); } catch (e) { try { log(`timer 异常: ${e?.message}`); } catch {} } }, ms);
  timers.add(t);
  return t;
}
function setIntervalSafe(fn, ms) {
  const t = setInterval(() => { try { fn(); } catch (e) { try { log(`interval 异常: ${e?.message}`); } catch {} } }, ms);
  timers.add(t);
  return t;
}
export function clearAllTimers() {
  for (const t of timers) { try { clearTimeout(t); clearInterval(t); } catch {} }
  timers.clear();
}

// ---------- 小工具 ----------

// 在 PATH 里找可执行文件；找不到返回 null（裸命令名直接交给 spawn 会得到
// "Executable not found in $PATH"，既拿不到提示也无法事先判断）。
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

export function cfBin() {
  const env = process.env.PORTAL_HUB_CF_BIN;
  if (env) {
    if (existsSync(env)) return env;
    return null; // 显式指定却不存在：不要再猜，交给调用方报错
  }
  if (existsSync(CF_INSTALL_PATH)) return CF_INSTALL_PATH;
  const names = process.platform === "win32"
    ? ["cloudflared.exe", "cf.exe"]
    : ["cloudflared"];
  return findOnPath(names);
}

export function cfStatus() {
  const bin = cfBin();
  return {
    available: !!bin,
    path: bin || null,
    installPath: CF_INSTALL_PATH,
    platform: process.platform,
    arch: process.arch,
  };
}

function execCmd(bin, args) {
  return new Promise((resolve) => {
    execFile(bin, args, { timeout: 15000, windowsHide: true },
      (err, stdout) => {
        if (err) log(`execCmd ${bin} 失败: ${err.message}`);
        resolve(err ? "" : String(stdout || ""));
      });
  });
}

// 找到指向本反代的 cloudflared 进程（避免孤儿堆积；不影响其它 cloudflared 用途）
async function findStaleTunnels() {
  const out = await execCmd(WMIC, ["process", "where", "name='cf.exe' or name='cloudflared.exe'",
    "get", "ProcessId,CommandLine", "/format:csv"]);
  const pids = [];
  for (const line of out.split(/\r?\n/)) {
    if (!line || /Node,/.test(line)) continue;
    if (!line.includes(PROXY_PORT.toString()) && !line.includes(CF_TAG)) continue;
    const m = line.match(/(\d+)\s*$/);
    if (m) pids.push(Number(m[1]));
  }
  return pids;
}

async function killStaleTunnels(exceptPid = null) {
  const ids = (await findStaleTunnels()).filter((pid) => pid !== exceptPid);
  for (const pid of ids) {
    await execCmd("taskkill", ["/PID", String(pid), "/F"]);
  }
  if (ids.length) log(`已清理残留隧道进程: ${ids.join(",")}`);
  return ids;
}

// 直接用 node:http(s) 探测：不走环境变量里的代理（Magpie 宿主常带死代理）。
// 网关要求鉴权：收到 401 即代表「隧道 + 反代 + 网关」整条链路是活的。
export function rawProbe(url) {
  return new Promise((resolve) => {
    const mod = url.startsWith("https") ? httpsRequest : httpRequest;
    let settled = false;
    const done = (r) => { if (!settled) { settled = true; resolve(r); } };
    const req = mod(url, { method: "GET", timeout: 8000 }, (res) => {
      res.resume();
      done({ alive: res.statusCode === 200 || res.statusCode === 401, reason: `HTTP ${res.statusCode}` });
    });
    req.on("timeout", () => req.destroy(new Error("探测超时")));
    req.on("error", (e) => done({ alive: false, reason: String(e?.message || e) }));
    req.end();
  });
}

// ---------- ① 隧道看护 ----------

let probeOnce = null;
let cfProc = null;
let adoptedPid = null;
let failStreak = 0;
let backoffIdx = 0;
let throttleIdx = 0; // 429 限流退避档位

// 双模启动：
//   永久域名（tunnelState.permanent 非空）→ 完全激活，不拉临时隧道，地址=永久域名
//   无永久域名 → 拉临时隧道（trycloudflare.com），地址由 cloudflared 输出
export function startTunnel(client) {
  (async () => {
    // 隔离测试/纯反代模式：不拉任何隧道（避免误建公网隧道）
    if (process.env.PORTAL_HUB_NO_TUNNEL === "1") {
      log("PORTAL_HUB_NO_TUNNEL=1：跳过隧道（隔离测试模式）");
      saveStateSync();
      return;
    }
    // 永久域名模式：完全激活，不启动临时隧道
    if (tunnelState.permanent) {
      tunnelState.url = tunnelState.permanent;
      tunnelState.alive = true;
      tunnelState.startedAt = tunnelState.startedAt || Date.now();
      saveStateSync();
      log(`永久域名模式：地址=${tunnelState.permanent}（完全激活，不拉临时隧道）`);
      if (probeOnce) Promise.resolve(probeOnce()).catch(() => {});
      return;
    }

    // 临时隧道模式：已有指向本反代的隧道进程 → 直接收养，地址保持稳定。
    // ⚠ 本机可能解析不了 trycloudflare.com（CN 网络常见），所以**不能靠公网探测判活**——
    //   只要进程存活且日志里有「Registered tunnel connection」就收养，避免误杀好隧道。
    const pids = await findStaleTunnels();
    log(`startTunnel: 候选隧道进程=[${pids.join(",") || "无"}], state.url=${tunnelState.url || "无"}`);
    if (pids.length && tunnelState.url) {
      const registered = logHasRegistration();
      log(`收养判断: 进程存活=${pids.length > 0}, 已注册=${registered}`);
      if (registered) {
        adoptedPid = pids[0];
        tunnelState.cfPid = pids[0];
        await killStaleTunnels(adoptedPid);
        tunnelState.alive = true;
        tunnelState.restarts = 0; // 收养成功=稳定，重置重启计数
        backoffIdx = 0;
        saveStateSync();
        log(`收养已有隧道进程 pid=${adoptedPid}，地址保持 ${tunnelState.url}`);
        if (probeOnce) Promise.resolve(probeOnce()).catch(() => {});
        return;
      }
    }
    await killStaleTunnels();
    spawnCf(client);
  })().catch((e) => log(`startTunnel 异常: ${e?.message}`));
}

function spawnCf(client) {
  if (cfProc) return;
  const bin = cfBin();
  if (!bin) {
    log("未找到 cloudflared（候选路径都不存在）");
    client?.tui?.showToast?.({ title: "Portal Hub", message: "未找到 cloudflared，临时隧道无法启动" });
    return;
  }
  const baseline = tunnelState.url;
  tunnelState.startedAt = Date.now();
  saveStateSync();
  log(`启动 cloudflared (detached): ${bin}`);
  let proc;
  try {
    mkdirSync(MAGPIE_CACHE, { recursive: true });
    try { writeFileSync(CF_LOG, ""); } catch {}
    // detached：宿主（热重载/重启）死亡时 cloudflared 存活，下一任宿主会收养它，地址保持稳定
    proc = spawn(bin, ["tunnel", "--url", PROXY_HOST, "--protocol", "http2", "--logfile", CF_LOG], {
      stdio: "ignore", detached: true, windowsHide: true,
    });
    proc.unref();
  } catch (e) {
    log(`spawn 失败: ${e?.message}`);
    scheduleRestart(client);
    return;
  }
  cfProc = proc;
  tunnelState.cfPid = proc.pid;
  saveStateSync();
  proc.on("error", (e) => {
    try { log(`cloudflared 进程错误: ${e?.message}`); } catch {}
  });
  proc.on("exit", (code) => {
    // ⚠ 二次兜底：此回调在宿主进程内由 node 事件循环直接调用，任何未捕获异常
    //   都会以 exit status 1 杀掉整个 magpie-bun 宿主（全部插件中断、3425 返回 502）。
    //   因此回调体整体 try/catch，catch 内只做安全日志 + 长退避重排，绝不二次抛出。
    try {
      cfProc = null;
      tunnelState.cfPid = null;
      tunnelState.alive = false;
      saveStateSync();
      const throttled = (code !== 0) || logHas429();
      log(`cloudflared 退出（code=${code}）${throttled ? " · 失败/限流" : ""}，稍后自动重启`);
      scheduleRestart(client, throttled);
    } catch (e) {
      try { log(`cloudflared exit 回调异常（已忽略，走长退避重排）: ${e?.message}`); } catch {}
      try { scheduleRestart(client, true); } catch {}
    }
  });
  // stdio 已 ignore，URL 从日志文件轮询获取
  let tries = 0;
  const pull = () => {
    tries += 1;
    if (tries > 45 || cfProc !== proc) return;
    try {
      const txt = readFileSync(CF_LOG, "utf8");
      const m = txt.match(/https:\/\/[a-z0-9-]+\.trycloudflare\.com/i);
      if (m && m[0] !== baseline) { setTunnelUrl(m[0], client); return; }
    } catch {}
    setTimer(pull, 1000);
  };
  setTimer(pull, 1500);
}

function scheduleRestart(client, throttle = false) {
  // 正常退避：2s→5s→15s→30s→60s；失败(含 429 限流，退出码≠0)用更长退避：1/3/10 分钟。
  // 成功注册后才在 setTunnelUrl/收养里重置两个档位。
  let delay;
  if (throttle) {
    delay = BACKOFFS_THROTTLE[Math.min(throttleIdx, BACKOFFS_THROTTLE.length - 1)];
    throttleIdx += 1;
  } else {
    delay = BACKOFFS[Math.min(backoffIdx, BACKOFFS.length - 1)];
    backoffIdx += 1;
  }
  tunnelState.restarts += 1;
  nextRetryAt = Date.now() + delay;
  saveStateSync();
  log(`cloudflared ${Math.round(delay / 1000)}s 后重启${throttle ? "（失败/限流，长退避）" : ""}（第 ${tunnelState.restarts} 次）`);
  setTimer(() => startTunnel(client), delay);
}
// 失败/限流退避（1/3/10 分钟），避免疯狂打云flare API 触发 429
const BACKOFFS_THROTTLE = [60_000, 180_000, 600_000];
let nextRetryAt = 0;

function setTunnelUrl(url, client) {
  if (tunnelState.url === url) return;
  const first = !tunnelState.url;
  tunnelState.url = url;
  tunnelState.lastChange = Date.now();
  tunnelState.restarts = 0; // 新地址拿到=隧道已建立，重置重启计数
  backoffIdx = 0;           // 成功注册，重置退避
  saveStateSync();
  log(`隧道地址: ${url}`);
  if (!first) client?.tui?.showToast?.({ title: "Portal Hub", message: `隧道地址已更新：${url}` });
  if (probeOnce) {
    Promise.resolve(probeOnce()).catch(() => {});
    setTimer(() => { Promise.resolve(probeOnce()).catch(() => {}); }, 6000);
  }
}

// 判断 cloudflared 进程是否存活
async function cfPidAlive() {
  const pids = await findStaleTunnels();
  return pids.length > 0;
}

// 日志里是否出现「Registered tunnel connection」（隧道已注册到 Cloudflare 边缘）
function logHasRegistration() {
  try {
    const txt = readFileSync(CF_LOG, "utf8");
    return /Registered tunnel connection/i.test(txt);
  } catch { return false; }
}

// 统计 cloudflared 日志中近期 429 限流的行数，用于决定是否切到长退避档位。
// ⚠ 本函数会在 proc.on("exit") 回调里被调用：那里任何未捕获异常都会杀掉整个
//   magpie-bun 宿主（全机插件同时中断），所以内部全部 try/catch，失败一律返回 0。
// CF_LOG 在每次 spawn cloudflared 前会被清空，故文件内命中的 429 即本进程生命周期内的限流。
function recent429Count(maxLines = 400) {
  try {
    const txt = readFileSync(CF_LOG, "utf8");
    if (!txt) return 0;
    const lines = txt.split(/\r?\n/).slice(-maxLines);
    let count = 0;
    for (const line of lines) {
      if (/\b429\b/.test(line)) count += 1;
    }
    return count;
  } catch { return 0; }
}

// 是否存在 429 限流（exit 回调按此选择退避档位；绝不抛错）
function logHas429() {
  try { return recent429Count() > 0; } catch { return false; }
}

export function startHealthProbe(client) {
  const probe = async () => {
    // 红线 4：此函数由定时器直接调用，整体 try/catch，任何异常只记日志不外抛
    try {
      if (!tunnelState.url) { tunnelState.alive = false; saveStateSync(); return; }

      // 永久域名模式：探公网（自家域名 DNS 通常可用）
      if (tunnelState.permanent) {
        const r = await rawProbe(`${tunnelState.url}/v1/models`);
        tunnelState.lastProbe = Date.now();
        tunnelState.lastProbeOk = r.alive;
        if (r.alive !== tunnelState.alive) { tunnelState.alive = r.alive; saveStateSync(); }
        return;
      }

      // 临时隧道模式：本机可能解析不了 trycloudflare.com（CN 网络常见），
      // 不能靠 DNS 判活。改用「cloudflared 进程存活 + 日志已注册连接」判活。
      const aliveProc = await cfPidAlive();
      const ok = aliveProc && logHasRegistration();
      tunnelState.lastProbe = Date.now();
      tunnelState.lastProbeOk = ok;
      if (ok !== tunnelState.alive) { tunnelState.alive = ok; saveStateSync(); }

      if (!aliveProc) {
        // 进程真没了：连续 3 次就重拉（且尊重限流长退避，避免绕过 429 冷却）
        failStreak += 1;
        if (failStreak >= 3) {
          failStreak = 0;
          if (Date.now() < nextRetryAt) {
            log("隧道进程缺失，但仍在限流退避期内，暂不重拉");
            return;
          }
          log("隧道进程消失，重新拉起 cloudflared");
          tunnelState.alive = false;
          saveStateSync();
          try { await killStaleTunnels(); } catch (e) { log(`清理残留失败: ${e?.message}`); }
          spawnCf(client);
        }
      } else {
        failStreak = 0;
      }
    } catch (e) {
      try { log(`健康探测异常（已忽略）: ${e?.message}`); } catch {}
    }
  };
  probe().catch(() => {});
  probeOnce = probe;
  setIntervalSafe(probe, 60_000);
}

// 卸载钩子（红线 S4）：清定时器、停健康探测；不杀宿主、不 exit
export function disposeTunnel() {
  try { clearAllTimers(); } catch {}
  probeOnce = null;
  failStreak = 0;
}

// 停止临时隧道（切换到永久域名时调用）
export async function stopTunnel() {
  cfProc = null;
  adoptedPid = null;
  failStreak = 0;
  await killStaleTunnels();
  tunnelState.alive = false;
  tunnelState.cfPid = null;
  if (!tunnelState.permanent) tunnelState.url = null;
  saveStateSync();
  log("临时隧道已停止");
}
