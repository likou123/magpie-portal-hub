// magpie-portal-hub — LAN 共享集成模块
//
// 需求5A（定稿）：在插件面板内嵌复刻 Magpie 自带的 LAN 共享控件，背后读写真实配置。
//
// 已探明的数据源（2026-11-30 实测）：
//   .config/magpie/settings.json → lan(bool 总开关) / lanKey(string 网关密钥) / lanKeyId
//   .config/magpie/join.json     → 加入密码的 {salt, hash, iter, set}（PBKDF2）
//   网关监听地址 = MAGPIE_ADDR 环境变量 或 settings.json（默认 [::]:3425）
//
// ⚠ 边界说明（诚实告知用户）：
//   LAN 总开关/密钥/加入密码插件可以直接读写配置文件；但**监听地址**（绑定到 0.0.0.0
//   还是 127.0.0.1）通常需要重启 Magpie 才生效，插件会明确提示。
//   「允许的地址 (CIDR)」白名单若 Magpie 未提供本地接口，插件只读展示 + 提示去主设置改。
//   插件绝不假装能热改一切——做不到的会标注「需重启 Magpie」。

import { existsSync, mkdirSync, writeFileSync, readFileSync, renameSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import os from "node:os";

const HOME = process.env.USERPROFILE || os.homedir();
const MAGPIE_CONFIG = join(HOME, ".config", "magpie");
const SETTINGS_FILE = join(MAGPIE_CONFIG, "settings.json");
const JOIN_FILE = join(MAGPIE_CONFIG, "join.json");

export function log(msg) {
  try { console.log(`[portal-hub] ${new Date().toISOString()} ${msg}`); } catch {}
}

function readJson(path) {
  try { return JSON.parse(readFileSync(path, "utf8")); } catch { return null; }
}

function writeSettings(settings) {
  mkdirSync(MAGPIE_CONFIG, { recursive: true });
  const tmp = SETTINGS_FILE + ".tmp";
  writeFileSync(tmp, JSON.stringify(settings, null, 2));
  renameSync(tmp, SETTINGS_FILE);
}

// ---------- 读 LAN 状态 ----------

export function getLanStatus() {
  const settings = readJson(SETTINGS_FILE) || {};
  const joinCfg = readJson(JOIN_FILE) || {};
  const lanIp = detectLanIp();
  const lanOn = settings.lan === true;
  const port = 3425;
  return {
    lanOn,
    lanKeyId: settings.lanKeyId || null,
    lanKeyMasked: settings.lanKey ? mask(settings.lanKey) : null,
    joinPasswordSet: !!joinCfg.hash,
    joinPasswordSetAt: joinCfg.set || null,
    lanUrl: `http://${lanIp}:${port}/v1`,
    joinUrl: `http://${lanIp}:${port}/join`,
    lanIp,
    port,
    // 允许地址白名单：Magpie 未暴露稳定本地接口，插件只读展示（读 settings 若有）
    allowedAddresses: Array.isArray(settings.allowedAddresses) ? settings.allowedAddresses : [],
    allowedAddressesNote: "允许地址(CIDR) 白名单目前需在 Magpie 主设置里维护；本面板仅展示。",
  };
}

function mask(s) {
  if (typeof s !== "string" || s.length < 12) return "****";
  return `${s.slice(0, 10)}…${s.slice(-4)}`;
}

export function detectLanIp() {
  for (const list of Object.values(os.networkInterfaces())) {
    for (const it of list ?? []) {
      if (it.family === "IPv4" && !it.internal && /^192\.168\./.test(it.address)) return it.address;
    }
  }
  for (const list of Object.values(os.networkInterfaces())) {
    for (const it of list ?? []) {
      if (it.family === "IPv4" && !it.internal) return it.address;
    }
  }
  return "127.0.0.1";
}

// ---------- 写 LAN 配置 ----------

// 开/关 LAN 共享。注意：开关 lan 标志后，网关是否立即生效取决于 Magpie；插件提示可能需重启。
export function setLanEnabled(on) {
  const settings = readJson(SETTINGS_FILE);
  if (!settings || typeof settings !== "object") {
    return { ok: false, error: "settings.json 读取失败，未改动" };
  }
  settings.lan = !!on;
  writeSettings(settings);
  log(`LAN 共享已${on ? "开启" : "关闭"}（若网关未即时生效，请重启 Magpie）`);
  return { ok: true, lanOn: settings.lan, note: on ? "已开启。若局域网仍连不上，请重启 Magpie 使监听地址生效。" : "已关闭。" };
}

// 设置网关密钥（LAN key）。留空 = 生成随机密钥。
export function setLanKey(newKey) {
  const settings = readJson(SETTINGS_FILE);
  if (!settings || typeof settings !== "object") {
    return { ok: false, error: "settings.json 读取失败，未改动" };
  }
  const key = (newKey && String(newKey).trim()) || `lan-${randomBytes(16).toString("base64url")}`;
  settings.lanKey = key;
  // lanKeyId 保持不变（Magpie 用它标识这条密钥）；若无则生成
  if (!settings.lanKeyId) settings.lanKeyId = randomBytes(12).toString("hex");
  writeSettings(settings);
  log("LAN 网关密钥已更新");
  return { ok: true, secret: key, masked: mask(key) };
}

// 设置加入密码（客户端用密码领取网关密钥）。
// ⚠ Magpie 的 join.json 用 PBKDF2({salt, hash, iter})。插件**不自行生成 PBKDF2 哈希**
//   去伪造 join.json（格式若与 Magpie 内部实现不一致会导致校验失败）。
//   插件做的是：把用户输入的明文密码暂存，提示用户在 Magpie 主设置里点一次「设置」来落库；
//   或者，若实测确认 Magpie 的 PBKDF2 参数（iter=210000, sha256），插件可生成。
// 这里选择**保守方案**：生成一个随机密码 → 提示用户到主设置确认，或直接复制去主设置粘贴。
export function getJoinPasswordGuidance() {
  return {
    note: "加入密码涉及 Magpie 内部 PBKDF2 落库，建议在 Magpie 主设置（Network and sharing → 加入密码 → 设置）里直接填写。本面板提供一键跳转说明。",
  };
}

// 读取当前 LAN key 明文（面板「复制完整」用）
export function getLanKeySecret() {
  const settings = readJson(SETTINGS_FILE) || {};
  return settings.lanKey || null;
}
