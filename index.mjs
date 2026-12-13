// magpie-portal-hub — 插件实例（鹊枢）
//
// 单一导出 PortalHubPlugin（magpie 插件契约：每个导出函数 = 一个插件实例）。
// 启动序列：
//   ① 加载配置（白名单 + 永久域名）
//   ② 启动本地反代（3486，鉴权 + 白名单 + 记录）
//   ③ 双模启动隧道（永久域名 → 完全激活；留空 → 临时隧道）
//   ④ 启动健康探测
//   ⑤ 启动本地 web 面板（整合所有控件）
//   ⑥ 确保至少有一个固定 key
//
// 插件卡片 = auth.usage() 渲染隧道/反代状态；不实现 checkin（卡片不显示签到）。

import { existsSync, readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { startTunnel, startHealthProbe, loadTunnelState, tunnelState, saveTunnelState, stopTunnel, log, disposeTunnel } from "./tunnel.mjs";
import { startGradioTunnel, startGradioProbe, disposeGradio } from "./gradio.mjs";
import { startProxy, stopProxy } from "./proxy.mjs";
import { startPanel, panelState, openPanelNow, panelUrl } from "./panel.mjs";
import { loadConfig, saveConfig, scanModels, setOptionsSource } from "./models.mjs";
import { ensureDefaultKey, createKey, listKeys } from "./keys.mjs";
import { getLanStatus } from "./lan.mjs";

const ROOT = dirname(fileURLToPath(import.meta.url));
const ICON_SRC = join(ROOT, "assets", "portal-hub.png");

const PROVIDER_ID = "portal-hub";

// ---------- Logo ----------

let iconDataUrlCache = null;
function iconDataUrl() {
  try {
    if (!iconDataUrlCache && existsSync(ICON_SRC)) {
      iconDataUrlCache = `data:image/png;base64,${readFileSync(ICON_SRC).toString("base64")}`;
    }
    return iconDataUrlCache;
  } catch { return undefined; }
}

// ---------- 插件卡片状态行 ----------

function ago(iso) {
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return "";
  const s = Math.max(0, (Date.now() - t) / 1000);
  if (s < 90) return `${Math.round(s)} 秒前`;
  if (s < 5400) return `${Math.round(s / 60)} 分钟前`;
  if (s < 172800) return `${Math.round(s / 3600)} 小时前`;
  return `${Math.round(s / 86400)} 天前`;
}

function buildUsage() {
  const cfg = loadConfig();
  const isPermanent = !!tunnelState.permanent || !!cfg.permanentDomain;
  const urlShort = tunnelState.url ? tunnelState.url.replace(/^https?:\/\//, "") : null;
  const panelUrl = panelState.port ? `http://127.0.0.1:${panelState.port}` : "面板启动中…";

  // 契约要点（magpie docs/subsystems/provider-plugins.md「A usage window that says no share」）：
  // 省略 used → 只显示 display 文本，不画进度条、不显示「剩余 X%」。
  const windows = [
    {
      name: isPermanent ? "隧道（永久域名）" : "隧道",
      display: tunnelState.alive
        ? `在线 · ${urlShort}`
        : (tunnelState.url ? "失联 · 自动重启中" : "等待地址"),
    },
    {
      name: "控制面板",
      display: panelUrl,
    },
    {
      name: "对外模型",
      display: relaySummary(),
    },
  ];
  return {
    plan: "Portal Hub",
    user: "Portal Hub",
    windows,
    // 卡片动作（契约：最多 4 个；id 匹配 [a-z0-9_-]，label ≤ 40 字）
    // 「打开控制面板」——用量页账号卡上的显式入口（card action）。
    actions: [
      { id: "panel", label: "打开控制面板" },
    ],
  };
}

// 对外模型摘要：让用户在 Magpie 卡片上直接看到「现在开放了哪些」
function relaySummary() {
  try {
    const cfg = loadConfig();
    if (!cfg.enforceWhitelist) return "不限制（全部模型可对外）";
    if (cfg.allowedModels.length === 0) return "不限制（全部模型可对外）";
    const n = cfg.allowedModels.length;
    const names = cfg.allowedModels.slice(0, 3).map((s) => String(s).replace(/^[^/]+\//, ""));
    return `${n} 个：${names.join("、")}${n > 3 ? " 等" : ""}`;
  } catch { return "—"; }
}

// ---------- 插件实例 ----------

// 红线 1/4：每一步单独 try/catch，失败只记日志、继续或降级，绝不外抛。
function safe(label, fn) {
  try { fn(); return true; }
  catch (e) { try { log(`[portal-hub][${label}] ${String(e?.stack || e).slice(0, 400)}`); } catch {} return false; }
}

export async function PortalHubPlugin(input = {}, _options = {}) {
  let degraded = false;
  let tunnelMode = "auto";
  try {
    const client = input?.client;

    degraded = !safe("loadTunnelState", () => loadTunnelState());

    // 永久域名从配置注入隧道状态（配置读失败也不影响主流程）
    safe("loadConfig", () => {
      const cfg = loadConfig();
      tunnelMode = cfg.tunnelMode === "gradio" ? "gradio" : "auto";
      if (cfg.permanentDomain && !tunnelState.permanent) tunnelState.permanent = cfg.permanentDomain;
      log(`插件加载（隧道模式=${tunnelMode}, 永久域名=${tunnelState.permanent || "无"}, 白名单=${cfg.allowedModels.length} 模型, 强制=${cfg.enforceWhitelist}）`);
    });

    // Magpie 原生开关的来源（供应商卡片 → Plugin options）；运行时每次读，改了立即生效
    safe("setOptionsSource", () => setOptionsSource(input?.magpie));

    // 启动序列：每个子系统独立降级（红线 S6）
    if (!safe("startProxy", () => startProxy())) degraded = true;
    if (!safe("ensureDefaultKey", () => ensureDefaultKey())) degraded = true;
    if (tunnelMode === "gradio") {
      if (!safe("startGradioTunnel", () => startGradioTunnel(client))) degraded = true;
      if (!safe("startGradioProbe", () => startGradioProbe())) degraded = true;
    } else {
      if (!safe("startTunnel", () => startTunnel(client))) degraded = true;
      if (!safe("startHealthProbe", () => startHealthProbe(client))) degraded = true;
    }
    if (!safe("startPanel", () => startPanel(client))) degraded = true;

    return {
      degraded,
      config(cfg) {
        try {
          if (!cfg) return;
          cfg.provider ??= {};
          cfg.provider[PROVIDER_ID] ??= {};
          cfg.provider[PROVIDER_ID].name = "Portal Hub · 鹊枢";
        } catch {}
      },
      dispose() {
        // 卸载钩子（红线 S4/12）：只清自己的定时器，不碰宿主
        try { disposeTunnel(); } catch {}
        try { disposeGradio(); } catch {}
        try { stopProxy(); } catch {}
      },
      auth: {
        provider: PROVIDER_ID,
        icon: iconDataUrl(),
        single: true,
        maxConcurrency: 1,
        // Magpie 原生开关（供应商卡片 → Plugin options）：
        // 契约只支持布尔开关，不支持自定义多选 UI；细粒度模型勾选在本地控制面板。
        options: [
          {
            key: "only_free",
            label: "只允许免费模型",
            description: "在面板白名单基础上再收窄：只放行标记为免费的模型（免费徽标的那些）",
          },
          {
            key: "only_groups",
            label: "只允许路由组",
            description: "只放行 auto/ 与 group/ 开头的路由组模型，不直接暴露单品模型",
          },
        ],
        methods: [
          {
            // oauth 形态 + opened:true = 一键启用，不弹浏览器、不输任何东西
            type: "oauth",
            label: "启用 Portal Hub（一键）",
            prompts: [],
            async authorize() {
              try {
                return {
                  url: "",
                  instructions: "确认后立即生效：本地服务隧道枢纽。临时域名模式会拉起 cloudflared 隧道。",
                  method: "auto",
                  opened: true,
                  async callback() {
                    return { type: "success", access: "portal-hub",
                             accountId: "portal-hub", uid: "portal-hub" };
                  },
                };
              } catch (e) {
                try { log(`[portal-hub][authorize] ${e?.message}`); } catch {}
                return { url: "", instructions: "Portal Hub 暂不可用", method: "auto", opened: true,
                         async callback() { return { type: "failed", message: "该功能暂不可用，其余功能不受影响。" }; } };
              }
            },
          },
        ],
        // 卡片动作的执行端：点「打开控制面板」→ 本机默认浏览器打开面板。
        // 返回 message；url 字段只接受 https，故本地 http 面板由我们自己打开。
        async action(_getAuth, _provider, opts) {
          try {
            if (opts?.id === "panel") {
              const r = openPanelNow();
              if (r.ok) return { message: r.url };
              if (r.reason === "disabled") return { message: `控制面板：${panelUrl() || "启动中"}` };
              return { message: `打开失败：${r.reason}` };
            }
            return { message: "未知操作" };
          } catch (e) {
            try { log(`[portal-hub][action] ${e?.message}`); } catch {}
            return { message: "操作失败（已记录日志）" };
          }
        },
        async usage() {
          try { return buildUsage(); }
          catch (e) { try { log(`[portal-hub][usage] ${e?.message}`); } catch {}
                      return { plan: "Portal Hub", user: "Portal Hub", windows: [] }; }
        },
      },
    };
  } catch (e) {
    // 最后的兜底：init 任何未预料的异常都不许逃出去（红线 1）
    try { log(`[portal-hub][init-fail] ${String(e?.stack || e).slice(0, 400)}`); } catch {}
    return { degraded: true, auth: null };
  }
}
