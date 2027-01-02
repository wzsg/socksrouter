<script setup lang="ts">
import McpAdmin from "./McpAdmin.vue";
import UserGroups from "./UserGroups.vue";
import BulkActions from "./BulkActions.vue";
import Providers from "./Providers.vue";
import BatchNodes from "./BatchNodes.vue";
import { watch, ref, computed, onMounted, nextTick } from "vue";
import {
  Building2,
  ListPlus,
  Boxes,
  Shuffle,
  Copy,
  Users,
  Activity,
  Server,
  ChartNoAxesCombined,
  Logs,
  Settings,
  LayoutDashboard,
  ArrowRight,
  LogOut,
  Plus,
  Search,
  PanelLeft,
  Eye,
  EyeOff,
  ArrowUpRight,
  ArrowDownLeft,
  Waypoints,
  ShieldCheck,
  X,
  KeyRound,
} from "lucide-vue-next";
import * as ec from "echarts/core";
import { LineChart } from "echarts/charts";
import { GridComponent, TooltipComponent } from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";
ec.use([LineChart, GridComponent, TooltipComponent, CanvasRenderer]);
const tabs = [
  "仪表盘",
  "用户管理",
  "在线连接",
  "上游代理",
  "流量统计",
  "系统日志",
  "系统设置",
  "代理供应商",
  "API 与 MCP",
];
const icons = [
  LayoutDashboard,
  Users,
  Activity,
  Server,
  ChartNoAxesCombined,
  Logs,
  Settings,
  Building2,
  KeyRound,
];
const paths = [
  "/",
  "/users",
  "/connections",
  "/upstreams",
  "/traffic",
  "/logs",
  "/settings",
  "/providers",
  "/mcp-admin",
];
function currentPage() {
  const path =
    location.pathname === "/login"
      ? new URLSearchParams(location.search).get("next") || "/"
      : location.pathname;
  return Math.max(0, paths.indexOf(path));
}
const page = ref(currentPage()),
  mode = ref(""),
  name = ref(""),
  pass = ref(""),
  repeat = ref(""),
  old = ref(""),
  show = ref(false),
  busy = ref(false),
  notice = ref(""),
  panel = ref(""),
  menu = ref(false),
  query = ref(""),
  filter = ref(""),
  originalNode = ref(0),
  disconnect = ref(false);
const state = ref<any>({ users: {}, nodes: {}, live: [], events: [] }),
  form = ref<any>({}),
  cfg = ref<any>({}),
  history = ref<any[]>([]),
  udpResults = ref<Record<string, string>>({}),
  batch = ref(false),
  testing = ref(0),
  limit = ref(0);
const groups = computed<{ ID: number; Name: string }[]>(() =>
  Object.values(state.value.groups || {}),
);
const groupFilter = ref<number | "">("");
const groupName = (id: number) => state.value.groups?.[id]?.Name || "未分组";
watch(groups, () => {
  if (groupFilter.value && !state.value.groups?.[groupFilter.value])
    groupFilter.value = "";
});
function filterMembers(id: number) {
  query.value = filter.value = providerFilter.value = statusFilter.value = "";
  groupFilter.value = id;
}
const providers = computed<any[]>(() =>
  Object.values(state.value.providers || {}),
);
const providerFilter = ref("");
watch(providers, () => {
  const id = Number(providerFilter.value);
  if (id && !state.value.providers?.[id]) providerFilter.value = "";
});
function matchesProvider(row: any) {
  if (!providerFilter.value) return true;
  if (page.value === 1 && !row.Node) return providerFilter.value === "direct";
  const node = page.value === 1 ? state.value.nodes[row.Node] : row;
  return String(node?.ProviderID || 0) === providerFilter.value;
}
const providerName = (id: number) =>
  state.value.providers?.[id]?.Name || "未关联";
function showProviderNodes(id: number) {
  go(3);
  providerFilter.value = String(id);
}
const users = computed<any[]>(() => Object.values(state.value.users)),
  nodes = computed<any[]>(() => Object.values(state.value.nodes)),
  live = computed<any[]>(() => state.value.live);
const udpCount = computed(
  () => live.value.filter((c) => c.Protocol === "UDP").length,
);
const udpStatus = (u: any) =>
  !state.value.settings?.UDP
    ? "全局已关闭"
    : !u.UDP
      ? "未开启"
      : u.Node &&
          (!state.value.nodes[u.Node]?.UDP ||
            !state.value.nodes[u.Node]?.Enabled)
        ? "节点不可用"
        : "已开启";
async function probeUDP(id: number) {
  udpResults.value[id] = "检测中";
  try {
    udpResults.value[id] = await api("testUDP", { ID: id });
  } catch (e: any) {
    udpResults.value[id] = "异常";
    throw e;
  }
}
const online = computed(() => new Set(live.value.map((c) => c.UID)).size);
const count = (id: number) => live.value.filter((c) => c.UID === id).length;
const nodeLabel = (node: { Name: string; ProviderID?: number }) =>
  node.Name + " · " + providerName(node.ProviderID || 0);
const route = (u: any) =>
  u.Node ? state.value.nodes[u.Node]?.Name : "本机直连";
const date = (t = Date.now()) =>
  new Date(t + 28800000).toISOString().slice(0, 10);
const expiryFilter = ref("");
const expiryLabels: Record<string, string> = {
  expired: "已过期",
  today: "今天到期",
  soon: "1–7 天内到期",
  active: "剩余超过 7 天",
  unset: "未设置日期",
};
const expiryCounts = computed(() => {
  const counts: Record<string, number> = {};
  for (const n of nodes.value)
    counts[n.ExpiryStatus] = (counts[n.ExpiryStatus] || 0) + 1;
  return counts;
});
function expiryLabel(n: any) {
  if (n.ExpiryStatus === "expired") return `已过期 ${-n.DaysRemaining} 天`;
  if (n.ExpiryStatus === "today") return "今天到期";
  return `剩余 ${n.DaysRemaining} 天`;
}
const start = ref(date(Date.now() - 6 * 86400000)),
  end = ref(date());
const hour = (d: string) => Date.parse(d + "T00:00:00+08:00") / 3600000;
const fmt = (v: number) => {
  if (!v) return "0 B";
  const i = Math.max(0, Math.min(4, Math.floor(Math.log2(v) / 10)));
  return +(v / 1024 ** i).toFixed(2) + " " + ["B", "KB", "MB", "GB", "TB"][i];
};
const duration = (t: string) => {
  const s = Math.floor((Date.now() - Date.parse(t)) / 1000);
  return (
    Math.floor(s / 3600) +
    "h " +
    Math.floor((s % 3600) / 60) +
    "m " +
    (s % 60) +
    "s"
  );
};
let timer: number,
  refreshing = false,
  last = 0,
  prev = [0, 0],
  chart: ec.ECharts;
const chartEl = ref(),
  rates = ref([0, 0]),
  samples: any[] = [];
function toast(s: string) {
  notice.value = s;
  clearTimeout(timer);
  timer = setTimeout(() => (notice.value = ""), 4000);
}
function screen(s: string) {
  batch.value = false;
  credentials.value = null;
  generated.value = null;
  mode.value = s;
  const path = paths[page.value];
  const authPath =
    s === "login" && page.value
      ? "/login?next=" + encodeURIComponent(path)
      : "/" + s;
  window.history.replaceState(null, "", s === "app" ? path : authPath);
  panel.value = "";
  pass.value = repeat.value = old.value = "";
  show.value = false;
}
async function api(action: string, data = {}) {
  const r = await fetch("/api/" + action, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });
  if (!r.ok) {
    if (r.status === 401) screen("login");
    throw Error(await r.text());
  }
  return r.json();
}
async function load() {
  const r = await api("status");
  page.value = currentPage();
  screen(!r.ready ? "setup" : r.logged ? "app" : "login");
  if (r.logged) {
    await refresh();
    cfg.value = { ...state.value.settings };
    if (page.value === 4) await stats();
  }
}
async function run(fn: () => Promise<any>) {
  if (busy.value) return;
  busy.value = true;
  try {
    await fn();
  } catch (e: any) {
    toast(e.message);
  } finally {
    busy.value = false;
  }
}
async function login() {
  if (mode.value === "setup" && pass.value !== repeat.value)
    return toast("两次输入的密码不一致");
  const setup = mode.value === "setup";
  try {
    await api(mode.value, { Name: name.value, Password: pass.value });
  } catch (e: any) {
    if (setup && e.message.includes("已经")) screen("login");
    throw e;
  }
  if (setup) {
    screen("login");
    toast("初始化成功，请使用刚设置的账号登录");
  } else {
    await load();
  }
}
async function stats() {
  if (!start.value || !end.value || start.value > end.value)
    return toast("请选择有效日期");
  history.value = await api("history", {
    From: hour(start.value),
    To: hour(end.value) + 24,
  });
  draw();
}
async function refresh() {
  if (refreshing || mode.value !== "app") return;
  refreshing = true;
  try {
    const data = await api("state");
    state.value = data;
    const now = Date.now(),
      v = [data.total.Up, data.total.Down];
    if (last && now - last < 900) return;
    rates.value = v.map((x, i) =>
      last && now > last
        ? Math.max(0, ((x - prev[i]) * 1000) / (now - last))
        : 0,
    );
    prev = v;
    last = now;
    samples.push([new Date().toLocaleTimeString(), ...rates.value]);
    if (samples.length > 60) samples.shift();
    if (!page.value) draw();
  } finally {
    refreshing = false;
  }
}
const summary = computed(() =>
  page.value === 4
    ? history.value.reduce(
        (acc, x) => ({ Up: acc.Up + x.Up, Down: acc.Down + x.Down }),
        { Up: 0, Down: 0 },
      )
    : state.value.today || { Up: 0, Down: 0 },
);
function group(key: string) {
  const map = new Map();
  for (const row of history.value) {
    const k = key === "date" ? date(row.Hour * 3600000) : row[key];
    const x = map.get(k) || {
      name: k,
      Up: 0,
      Down: 0,
      TCP: { Up: 0, Down: 0 },
      UDP: { Up: 0, Down: 0 },
    };
    x[row.Protocol].Up += row.Up;
    x[row.Protocol].Down += row.Down;
    x.Up += row.Up;
    x.Down += row.Down;
    map.set(k, x);
  }
  return Array.from(map.values());
}
async function draw() {
  await nextTick();
  if (!chartEl.value) return;
  if (!chart || chart.getDom() !== chartEl.value) {
    chart?.dispose();
    chart = ec.init(chartEl.value);
  }
  const a =
    page.value === 4
      ? group("date").map((x) => [x.name, x.Up, x.Down])
      : samples;
  chart.setOption({
    animation: false,
    color: ["#5163ec", "#0eb5a2"],
    tooltip: { trigger: "axis", valueFormatter: fmt },
    grid: { left: 78, right: 18, top: 16, bottom: 30 },
    xAxis: {
      type: "category",
      data: a.map((v) => v[0]),
      axisTick: { show: false },
      axisLine: { show: false },
      axisLabel: { color: "#8995aa" },
    },
    yAxis: {
      type: "value",
      axisLabel: { formatter: fmt, color: "#8995aa" },
      splitLine: { lineStyle: { color: "#eef1f6" } },
    },
    series: ["上传", "下载"].map((name, i) => ({
      name,
      type: "line",
      smooth: true,
      showSymbol: a.length === 1,
      areaStyle: { opacity: 0.08 },
      data: a.map((v) => v[i + 1]),
    })),
  });
}
function go(i: number, push = true) {
  if (push && paths[i] !== location.pathname)
    window.history.pushState(null, "", paths[i]);
  panel.value = "";
  batch.value = false;
  credentials.value = null;
  generated.value = null;
  pass.value = repeat.value = old.value = "";

  selected.value.clear();
  statusFilter.value = "";
  expiryFilter.value = "";
  groupFilter.value = "";
  page.value = i;
  query.value = filter.value = providerFilter.value = "";
  menu.value = false;
  if (i === 4) stats().catch((e) => toast(e.message));
  if (i === 0) draw();
  if (i === 6) cfg.value = { ...state.value.settings };
}
const revealPassword = ref(false);
function randomText(length: number) {
  const alphabet =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
  return Array.from(
    crypto.getRandomValues(new Uint8Array(length)),
    (v) => alphabet[v & 63],
  ).join("");
}
function generateUser() {
  do {
    form.value.Name = "u_" + randomText(10);
  } while (users.value.some((u) => u.Name === form.value.Name));
  pass.value = randomText(24);
}
const credentials = ref<{
  name: string;
  password: string;
  address: string;
  id: number;
} | null>(null);
async function copyConnection(id: number, view = false) {
  const { name, password, endpoint } = await api("credentials", { ID: id });
  const address = endpoint || location.hostname + ":1080";
  if (view) {
    credentials.value = { name, password, address, id };
    return;
  }
  const uri =
    "socks5://" +
    encodeURIComponent(name) +
    ":" +
    encodeURIComponent(password) +
    "@" +
    address;
  try {
    await navigator.clipboard.writeText(uri);
    toast("已复制 SOCKS5 连接信息（含密码）");
  } catch {
    window.prompt("浏览器未允许自动复制，请手动复制以下连接（含密码）", uri);
  }
}
const multiple = ref(false),
  quantity = ref(10),
  resultFormat = ref("uri");
type BatchResult = {
  users: { Name: string; Password: string }[];
  endpoint: string;
};
const copying = ref(false);
const generated = ref<BatchResult | null>(null);
const batchText = computed(() => {
  const data = generated.value;
  if (!data) return "";
  const address = data.endpoint || location.hostname + ":1080";
  return data.users
    .map((u) => {
      const pair = u.Name + ":" + u.Password;
      if (resultFormat.value === "pair") return pair;
      if (resultFormat.value === "host") return address + ":" + pair;
      return (
        "socks5://" +
        encodeURIComponent(u.Name) +
        ":" +
        encodeURIComponent(u.Password) +
        "@" +
        address
      );
    })
    .join("\n");
});
const output = ref<HTMLTextAreaElement>();
async function copyBatch() {
  try {
    await navigator.clipboard.writeText(batchText.value);
    toast("已复制全部 " + generated.value?.users.length + " 条记录");
  } catch {
    output.value?.select();
    toast("请手动复制已选中的内容");
  }
}
function open(type: string, row: any = {}, bulk = false) {
  multiple.value = bulk;
  quantity.value = 10;
  panel.value = type;
  revealPassword.value = false;
  form.value = {
    Enabled: true,
    Max: 100,
    GroupID: type === "用户" ? groupFilter.value || 0 : 0,
    ProviderID: 0,
    Expires: "",
    UDP: type === "用户" && state.value.settings.DefaultUDP,
    MaxUDP: 0,
    RelayMode: "",
    RelayHost: "",
    Node: 0,
    Cycle: "",
    Protocol: "SOCKS5",
    Port: 1080,
    ...row,
  };
  limit.value = (row.Limit || 0) / 1073741824;
  originalNode.value = form.value.Node;
  disconnect.value = false;
  pass.value = repeat.value = old.value = "";
}
async function change(action: string, data = {}, ask = "") {
  if (ask && !confirm(ask)) return;
  const saved = await api(action, data);
  if (action === "node") {
    delete udpResults.value[form.value.ID];
  }
  panel.value = "";
  pass.value = "";
  toast(
    saved.CheckError
      ? "已保存 · " + saved.CheckError + (saved.Enabled ? "" : "，节点已禁用")
      : saved.ExitIP
        ? "已保存 · " + saved.ExitIP + " · " + (saved.Country || "国家未知")
        : "已保存",
  );
  await refresh();
}
async function retest(id: number) {
  testing.value = id;
  try {
    const n = await api("test", { ID: id });
    toast(
      n.CheckError ||
        [n.ExitIP, n.Country, n.Enabled ? "" : "检测通过，请编辑启用"]
          .filter(Boolean)
          .join(" · "),
    );
    await refresh();
  } finally {
    testing.value = 0;
  }
}
const flags = import.meta.glob<string>(
  "/node_modules/flag-icons/flags/4x3/*.svg",
  {
    eager: true,
    import: "default",
    query: "?url&no-inline",
  },
);
function flagURL(code?: string) {
  return code && /^[a-z]{2}$/i.test(code)
    ? flags["/node_modules/flag-icons/flags/4x3/" + code.toLowerCase() + ".svg"]
    : undefined;
}
const regions = new Intl.DisplayNames(["zh-CN"], { type: "region" });
function country(n: any) {
  return /^[A-Z]{2}$/.test(n.CountryCode)
    ? regions.of(n.CountryCode) + " · " + n.CountryCode
    : n.Country || "未知";
}
async function save() {
  if (panel.value === "修改密码") {
    if (pass.value !== repeat.value) return toast("两次输入的密码不一致");
    await api("password", { Password: pass.value, Old: old.value });
    screen("login");
    toast("密码已修改，请重新登录");
    return;
  }
  const user = panel.value === "用户";
  form.value.Limit = Math.round(limit.value * 1073741824);
  if (user && multiple.value && !form.value.ID) {
    const data = await api("batchUsers", {
      Count: quantity.value,
      User: form.value,
    });
    panel.value = "";
    pass.value = "";
    if (mode.value === "app" && page.value === 1) {
      resultFormat.value = "uri";
      copying.value = false;
      generated.value = data;
    }
    await refresh();
    return;
  }
  await change(user ? "user" : "node", {
    [user ? "User" : "Node"]: form.value,
    Password: pass.value,
    Disconnect: disconnect.value,
  });
}
const selectable = computed(() => page.value === 1 || page.value === 3);
const selected = ref(new Set<number>()),
  statusFilter = ref("");
const statuses = computed(() =>
  page.value === 1
    ? ["在线", "离线", "禁用", "已到期", "额度耗尽"]
    : ["正常", "异常", "未检测", "禁用"],
);
function rowStatus(x: any) {
  if (!x.Enabled) return "禁用";
  if (page.value === 3)
    return x.CheckError ? "异常" : x.ExitIP ? "正常" : "未检测";
  if (x.Expires && x.Expires < date()) return "已到期";
  if (x.Limit && x.Used >= x.Limit) return "额度耗尽";
  return count(x.ID) ? "在线" : "离线";
}
const rows = computed<any[]>(() =>
  [[], users.value, live.value, nodes.value, [], state.value.events, []][
    page.value
  ].filter(
    (x: any) =>
      (page.value !== 1 ||
        groupFilter.value === "" ||
        x.GroupID === groupFilter.value) &&
      (!statusFilter.value || rowStatus(x) === statusFilter.value) &&
      (page.value !== 3 || !expiryFilter.value || x.ExpiryStatus === expiryFilter.value) &&
      matchesProvider(x) &&
      (!filter.value ||
        (page.value === 1 ? String(x.Node || 0) : x.Kind) === filter.value) &&
      Object.values(x)
        .concat(
          page.value === 3
            ? providerName(x.ProviderID)
            : page.value === 1
              ? [groupName(x.GroupID), route(x), x.Node ? providerName(state.value.nodes[x.Node]?.ProviderID) : ""]
              : "",
        )
        .join(" ")
        .toLowerCase()
        .includes(query.value.toLowerCase()),
  ),
);
const picked = computed(() =>
  selectable.value ? rows.value.filter((x) => selected.value.has(x.ID)) : [],
);
watch([query, filter, providerFilter, groupFilter, statusFilter, expiryFilter, page, mode], () =>
  selected.value.clear(),
);
watch(picked, (items) => {
  if (items.length !== selected.value.size)
    selected.value = new Set(items.map((x) => x.ID));
});
function toggleAll() {
  selected.value =
    picked.value.length === rows.value.length
      ? new Set()
      : new Set(rows.value.map((x) => x.ID));
}
function showConnections(data: BatchResult) {
  copying.value = true;
  resultFormat.value = "uri";
  generated.value = data;
}
const cards = computed(() => [
  ["用户总数", users.value.length, Users],
  ["在线用户", online.value, Activity],
  [
    "TCP 连接 / UDP 会话",
    live.value.length - udpCount.value + " / " + udpCount.value,
    Waypoints,
  ],
  ["启用节点", nodes.value.filter((n) => n.Enabled).length, Server],
]);
onMounted(() => {
  run(load);
  window.addEventListener("popstate", () => {
    if (mode.value === "app" && paths.includes(location.pathname))
      go(currentPage(), false);
    else load().catch((e) => toast(e.message));
  });
  setInterval(() => refresh().catch((e) => toast(e.message)), 2000);
  window.addEventListener("resize", () => chart?.resize());
});
</script>
<template>
  <div v-if="notice" class="toast">{{ notice }}</div>
  <div v-if="mode !== 'app'" class="auth">
    <section class="brand">
      <div class="logo"><Boxes /> SocksRouter</div>
      <div>
        <small>SOCKS5 &nbsp; / &nbsp; ROUTING</small>
        <h1>SOCKS 路由管理中心</h1>
        <p>集中管理用户、代理出口与网络流量</p>
      </div>
      <svg class="net" viewBox="0 0 540 280" fill="none">
        <defs>
          <pattern
            id="dots"
            width="18"
            height="18"
            patternUnits="userSpaceOnUse"
          >
            <circle cx="1" cy="1" r="1" fill="#859fff" opacity=".42" />
          </pattern>
        </defs>
        <rect width="540" height="280" fill="url(#dots)" />
        <g v-for="i in [-1, 0, 1]" :key="i">
          <path
            :d="
              'M58 ' +
              (140 + i * 84) +
              ' H120 Q145 ' +
              (140 + i * 84) +
              ' 170 ' +
              (140 + i * 42) +
              ' T220 140 H320 Q345 140 370 ' +
              (140 + i * 42) +
              ' T420 ' +
              (140 + i * 84) +
              ' H482'
            "
            stroke="#869fff"
            stroke-width="2"
          />
          <circle
            v-for="x in [58, 482]"
            :cx="x"
            :cy="140 + i * 84"
            r="10"
            stroke="#97afff"
            stroke-width="5"
            fill="#fff"
          />
        </g>
        <circle
          cx="270"
          cy="140"
          r="67"
          fill="#536cf8"
          fill-opacity=".2"
          stroke="#829bff"
          stroke-dasharray="4 6"
        />
        <rect x="225" y="95" width="90" height="90" rx="23" fill="#576df1" />
        <Boxes x="241" y="111" :size="58" color="white" /></svg
      ><small>SOCKSROUTER &nbsp; / &nbsp; V1.2</small>
    </section>
    <main>
      <form v-if="mode" @submit.prevent="run(login)">
        <ShieldCheck :size="36" color="#5363ed" />
        <h2>{{ mode === "setup" ? "初始化管理员" : "欢迎回来" }}</h2>
        <p>
          {{
            mode === "setup"
              ? "首次使用，请设置唯一的管理员账号和密码。"
              : "登录 SocksRouter 管理后台"
          }}
        </p>
        <label
          >管理员账号<input
            required
            autocomplete="username"
            v-model.trim="name"
            placeholder="请输入管理员账号"
        /></label>
        <label
          >管理员密码
          <div class="field">
            <input
              required
              :autocomplete="
                mode === 'setup' ? 'new-password' : 'current-password'
              "
              minlength="8"
              :type="show ? 'text' : 'password'"
              v-model="pass"
              placeholder="至少 8 位密码"
            /><button type="button" class="link" @click="show = !show">
              <component :is="show ? EyeOff : Eye" />
            </button></div
        ></label>
        <label v-if="mode === 'setup'"
          >确认密码<input
            required
            type="password"
            autocomplete="new-password"
            v-model="repeat"
            placeholder="再次输入密码"
        /></label>
        <button class="primary" :disabled="busy">
          {{ mode === "setup" ? "完成初始化" : "登录" }} <ArrowRight />
        </button>
      </form>
      <button v-else @click="run(load)">重新连接</button>
    </main>
  </div>
  <div v-else class="shell">
    <aside :class="{ expanded: menu }">
      <div class="logo"><Boxes /> SocksRouter</div>
      <button
        v-for="i in [0, 1, 2, 3, 7, 4, 5, 8, 6]"
        :key="i"
        :class="{ active: i === page }"
        @click="go(i)"
      >
        <component :is="icons[i]" />{{ tabs[i] }}
      </button>
      <footer>SOCKSROUTER &nbsp; V1.2</footer>
    </aside>
    <main>
      <header>
        <button class="mobile" @click="menu = !menu"><PanelLeft /></button
        ><b>{{ tabs[page] }}</b
        ><span class="grow" /><span class="tag">● 运行中</span>{{ state.admin
        }}<button
          title="退出登录"
          @click="
            run(async () => {
              await api('logout');
              screen('login');
            })
          "
        >
          <LogOut />
        </button>
      </header>
      <article>
        <div class="row">
          <h2>{{ tabs[page] }}</h2>
          <span class="grow" />
          <UserGroups
            v-if="page === 1"
            :groups="groups"
            :users="users"
            :request="api"
            @refresh="refresh().catch((e) => toast(e.message))"
            @filter="filterMembers"
          />
          <button
            v-if="page === 1"
            :disabled="busy"
            @click="open('用户', {}, true)"
          >
            <ListPlus />批量新增
          </button>
          <button v-if="page === 3" @click="batch = true" :disabled="busy">
            <ListPlus />批量新增
          </button>
          <button
            class="primary"
            v-if="page === 1 || page === 3"
            @click="open(page === 1 ? '用户' : '节点')"
          >
            <Plus />新增{{ page === 1 ? "用户" : "节点" }}
          </button>
          <template v-if="page === 4"
            ><input type="date" v-model="start" />至<input
              type="date"
              v-model="end"
            /><button class="primary" @click="run(stats)">
              查询
            </button></template
          >
        </div>
        <div v-if="page === 0" class="cards">
          <section v-for="(card, i) in cards">
            <div class="row">
              {{ card[0] }}<span class="grow" /><component :is="card[2]" />
            </div>
            <strong>{{ card[1] }}</strong>
          </section>
        </div>
        <section v-if="page === 0 || page === 4">
          <div class="row">
            <h3>{{ page ? "每日流量 · 上海时间" : "实时带宽" }}</h3>
            <span class="grow" /><b v-if="!page"
              ><ArrowUpRight /> {{ fmt(rates[0]) }}/s</b
            ><b v-if="!page" style="color: #049d8d"
              ><ArrowDownLeft /> {{ fmt(rates[1]) }}/s</b
            >
          </div>
          <div class="row">
            <small
              >{{ page ? "所选时段" : "今日" }}上传 {{ fmt(summary.Up) }}　下载
              {{ fmt(summary.Down) }}　合计
              {{ fmt(summary.Up + summary.Down) }}</small
            >
          </div>
          <div class="row" v-if="!page && state.todayUDP">
            <small
              >今日 TCP　{{
                fmt(state.todayTCP.Up + state.todayTCP.Down)
              }}</small
            ><small
              >今日 UDP　{{
                fmt(state.todayUDP.Up + state.todayUDP.Down)
              }}</small
            >
          </div>
          <div ref="chartEl" style="height: 260px"></div>
        </section>
        <div v-if="page === 0 || page === 4" class="two">
          <section
            v-for="(title, i) in page
              ? ['用户流量', '出口流量']
              : ['上游节点', '近期事件']"
          >
            <h3>{{ title }}</h3>
            <template v-if="!page"
              ><div
                class="line"
                v-for="x in (i ? state.events : nodes).slice(0, 6)"
              >
                {{ i ? x.Message : x.Name }}<span class="grow" /><small>{{
                  i ? x.Time : x.Enabled ? "已启用" : "已禁用"
                }}</small>
              </div>
              <p v-if="!(i ? state.events : nodes).length">
                暂无数据
              </p></template
            >
            <table v-else>
              <thead>
                <tr>
                  <th>名称</th>
                  <th>TCP 上传 / 下载</th>
                  <th>UDP 上传 / 下载</th>
                  <th>合计</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="x in group(i ? 'Node' : 'User')">
                  <td>{{ x.name }}</td>
                  <td v-for="p in [x.TCP, x.UDP]">
                    {{ fmt(p.Up) }} / {{ fmt(p.Down) }}
                  </td>
                  <td>{{ fmt(x.Up + x.Down) }}</td>
                </tr>
              </tbody>
            </table>
          </section>
        </div>
        <McpAdmin v-if="page === 8" :request="api" @notice="toast" />
        <Providers
          v-if="page === 7"
          :items="providers"
          :nodes="nodes"
          :request="api"
          @refresh="refresh().catch((e) => toast(e.message))"
          @notice="toast"
          @nodes="showProviderNodes"
        />
        <section v-if="[1, 2, 3, 5].includes(page)">
          <div class="row">
            <Search /><input placeholder="搜索" v-model="query" />
            <select
              v-if="page === 1"
              v-model="groupFilter"
              aria-label="按分组筛选"
            >
              <option value="">全部分组</option>
              <option :value="0">未分组</option>
              <option v-for="g in groups" :key="g.ID" :value="g.ID">
                {{ g.Name }}
              </option>
            </select>
            <select
              v-if="page === 1 || page === 3"
              v-model="providerFilter"
              aria-label="按供应商筛选"
            >
              <option value="">全部供应商</option>
              <option v-if="page === 1" value="direct">本机直连</option>
              <option value="0">未关联</option>
              <option v-for="p in providers" :key="p.ID" :value="String(p.ID)">
                {{ p.Name }}
              </option>
            </select>
            <select v-if="page === 1 || page === 5" v-model="filter">
              <option value="">全部{{ page === 1 ? "出口" : "类型" }}</option>
              <template v-if="page === 1">
                <option value="0">本机直连</option>
                <option v-for="n in nodes" :key="n.ID" :value="String(n.ID)">
                  {{ nodeLabel(n) }}
                </option>
              </template>
              <template v-else>
                <option v-for="v in ['操作', '认证', '代理', '连接']" :key="v">{{ v }}</option>
              </template>
            </select>
            <select v-if="page === 3" v-model="expiryFilter" aria-label="按到期日期筛选">
              <option value="">全部到期状态</option>
              <option v-for="(label, status) in expiryLabels" :key="status" :value="status">
                {{ label }}（{{ expiryCounts[status] || 0 }}）
              </option>
            </select>
            <select
              v-if="selectable"
              v-model="statusFilter"
              aria-label="按状态筛选"
            >
              <option value="">
                {{ page === 1 ? "全部状态" : "全部检测状态" }}
              </option>
              <option v-for="v in statuses">{{ v }}</option>
            </select>
            <span class="grow" /><small
              >{{ page === 2 ? online + " 位用户 · " : "" }}共
              {{ rows.length }} 条</small
            >
          </div>
          <BulkActions
            v-if="selectable"
            :key="page"
            :nodes-mode="page === 3"
            :node-label="nodeLabel"
            :groups="groups"
            :selected="picked"
            :users="users"
            :nodes="nodes"
            :providers="providers"
            :request="api"
            :busy="busy"
            @clear="selected.clear()"
            @refresh="refresh().catch((e) => toast(e.message))"
            @toast="toast"
            @credentials="showConnections"
            @udp="(id, value) => (udpResults[id] = value)"
          />
          <div class="table-scroll">
            <table>
              <thead>
                <tr>
                  <th v-if="selectable">
                    <input
                      type="checkbox"
                      aria-label="全选筛选结果"
                      :disabled="!rows.length"
                      :checked="!!rows.length && picked.length === rows.length"
                      :indeterminate="
                        !!picked.length && picked.length < rows.length
                      "
                      @change="toggleAll"
                    />
                  </th>
                  <th
                    v-for="h in {
                      1: [
                        '用户名',
                        '名称',
                        '分组',
                        '状态',
                        '出口',
                        '连接',
                        '已用 / 额度',
                        '有效期',
                        '操作',
                      ],
                      2: [
                        '用户',
                        '来源',
                        '出口',
                        '目标',
                        '上传 / 下载',
                        '时长',
                        '操作',
                      ],
                      3: [
                        '节点',
                        '代理供应商',
                        '到期日期',
                        '协议',
                        '地址',
                        '出口 IP / 国家',
                        '关联用户',
                        '连接',
                        '检测结果',
                        '操作',
                      ],
                      5: ['时间', '类型', '事件'],
                    }[page]"
                  >
                    {{ h }}
                  </th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="(x, i) in rows"
                  :key="x.ID ?? i"
                  :class="{ picked: selectable && selected.has(x.ID) }"
                >
                  <td v-if="selectable">
                    <input
                      type="checkbox"
                      v-model="selected"
                      :value="x.ID"
                      :aria-label="'选择 ' + x.Name"
                    />
                  </td>
                  <template v-if="page === 1"
                    ><td>
                      <b>{{ x.Name }}</b><small>{{ x.Note }}</small>
                    </td>
                    <td class="display-name" :title="x.DisplayName">
                      {{ x.DisplayName || "—" }}
                    </td>
                    <td class="display-name" :title="groupName(x.GroupID)">
                      {{ groupName(x.GroupID) }}
                    </td>
                    <td>
                      <span class="tag" :class="{ off: !count(x.ID) }">{{
                        rowStatus(x)
                      }}</span>
                    </td>
                    <td>
                      <img
                        v-if="flagURL(state.nodes[x.Node]?.CountryCode)"
                        :src="flagURL(state.nodes[x.Node]?.CountryCode)"
                        width="17"
                        height="12"
                        alt=""
                        loading="lazy"
                      />
                      {{ route(x) }}
                      <small>
                        <template v-if="x.Node">{{ providerName(state.nodes[x.Node]?.ProviderID) }} · </template>UDP · {{ udpStatus(x) }}
                      </small>
                    </td>
                    <td>{{ count(x.ID) }}</td>
                    <td>
                      {{ fmt(x.Used) }} / {{ x.Limit ? fmt(x.Limit) : "不限" }}
                      <div v-if="x.Limit" class="usage">
                        <div
                          :style="{
                            width:
                              Math.min(100, (x.Used * 100) / x.Limit) + '%',
                            background:
                              x.Used >= x.Limit * 0.8 ? '#ed991d' : '#5466ef',
                          }"
                        ></div>
                      </div>
                    </td>
                    <td>{{ x.Expires || "永久" }}</td>
                    <td>
                      <button
                        class="link"
                        @click="run(() => copyConnection(x.ID, true))"
                      >
                        查看鉴权
                      </button>
                      <button
                        class="link"
                        title="复制 SOCKS5 链接，包含用户名和密码"
                        :disabled="busy"
                        @click="run(() => copyConnection(x.ID))"
                      >
                        <Copy />复制连接
                      </button>
                      <button class="link" @click="open('用户', x)">编辑</button
                      ><button
                        class="link"
                        @click="
                          run(() =>
                            change(
                              'reset',
                              { ID: x.ID },
                              '重置该用户的已用额度？',
                            ),
                          )
                        "
                      >
                        重置额度</button
                      ><button
                        v-if="count(x.ID)"
                        class="link"
                        @click="
                          run(() =>
                            change(
                              'kick',
                              { User: { ID: x.ID } },
                              '断开该用户全部连接？',
                            ),
                          )
                        "
                      >
                        下线</button
                      ><button
                        class="link red"
                        @click="
                          run(() =>
                            change(
                              'deleteUser',
                              { ID: x.ID },
                              '删除用户 ' + x.Name + ' 并断开连接？',
                            ),
                          )
                        "
                      >
                        删除
                      </button>
                    </td></template
                  >
                  <template v-if="page === 2"
                    ><td>
                      {{ x.User }}<small>{{ x.Protocol }}</small>
                    </td>
                    <td>
                      {{ x.Source
                      }}<small v-if="x.ClientPort"
                        >源端口 {{ x.ClientPort }}</small
                      >
                    </td>
                    <td>
                      {{ x.Exit
                      }}<small class="red" v-if="x.Fallback"
                        >上游故障回退</small
                      >
                    </td>
                    <td>
                      <template v-if="x.Protocol === 'UDP'"
                        ><details>
                          <summary>UDP · 中继端口 {{ x.RelayPort }}</summary>
                          <small
                            >上传 {{ x.PacketsUp }} 包 · 下载
                            {{ x.PacketsDown }} 包 · 丢弃
                            {{ x.Dropped }} 包</small
                          >
                          <small
                            >最近活动
                            {{
                              new Date(x.LastActive).toLocaleTimeString()
                            }}</small
                          >
                          <small v-for="dest in x.Recent">{{ dest }}</small>
                        </details></template
                      >
                      <template v-else>{{ x.Target }}</template>
                    </td>
                    <td>{{ fmt(x.Up) }} / {{ fmt(x.Down) }}</td>
                    <td>{{ duration(x.Start) }}</td>
                    <td>
                      <button
                        class="link"
                        @click="
                          run(() =>
                            change('kick', { ID: x.ID }, '断开此连接？'),
                          )
                        "
                      >
                        断开
                      </button>
                    </td></template
                  >
                  <template v-if="page === 3"
                    ><td>{{ x.Name }} {{ x.Enabled ? "" : "（禁用）" }}</td>
                    <td>{{ providerName(x.ProviderID) }}</td>
                    <td class="node-expiry">
                      <template v-if="x.Expires">
                        <time :datetime="x.Expires">{{ x.Expires }}</time>
                        <small :class="x.ExpiryStatus">{{ expiryLabel(x) }}</small>
                      </template>
                      <span v-else>未设置</span>
                    </td>
                    <td>
                      {{ x.Protocol }}
                      <small>{{ x.UDP ? "支持 UDP" : "仅 TCP" }}</small>
                    </td>
                    <td>{{ x.Host }}:{{ x.Port }}</td>
                    <td>
                      <template v-if="x.ExitIP"
                        ><b>{{ x.ExitIP }}</b
                        ><small class="exit-country"
                          ><img
                            v-if="flagURL(x.CountryCode)"
                            :src="flagURL(x.CountryCode)"
                            width="20"
                            height="15"
                            alt=""
                            loading="lazy"
                          />{{ country(x) }}
                          {{ x.CheckError ? "（上次成功）" : "" }}</small
                        ></template
                      ><span v-else>—</span>
                    </td>
                    <td>{{ users.filter((u) => u.Node === x.ID).length }}</td>
                    <td>{{ live.filter((c) => c.NodeID === x.ID).length }}</td>
                    <td>
                      <span v-if="testing === x.ID">检测中…</span>
                      <span
                        class="red"
                        v-else-if="x.CheckError"
                        :title="x.CheckError"
                        style="
                          display: block;
                          white-space: normal;
                          max-width: 210px;
                        "
                        >{{ x.CheckError }}</span
                      >
                      <span v-else-if="x.ExitIP" class="tag"
                        >TCP · {{ x.LatencyMS }} ms</span
                      ><span v-else>未检测</span>
                      <small v-if="x.CheckError || x.ExitIP">{{
                        new Date(x.CheckedAt).toLocaleString()
                      }}</small>
                      <small v-if="x.UDP"
                        >UDP · {{ udpResults[x.ID] || "未检测" }}</small
                      >
                    </td>
                    <td>
                      <button class="link" @click="open('节点', x)">
                        编辑
                      </button>
                      <button
                        class="link"
                        :disabled="busy"
                        @click="run(() => retest(x.ID))"
                      >
                        测试 TCP
                      </button>
                      <button
                        v-if="x.UDP"
                        class="link"
                        :disabled="busy"
                        title="经上游向 1.1.1.1 查询 example.com"
                        @click="run(() => probeUDP(x.ID))"
                      >
                        测试 UDP</button
                      ><button
                        class="link red"
                        @click="
                          run(() =>
                            change(
                              'deleteNode',
                              { ID: x.ID },
                              '删除节点 ' + x.Name + '？',
                            ),
                          )
                        "
                      >
                        删除
                      </button>
                    </td></template
                  >
                  <template v-if="page === 5"
                    ><td>{{ x.Time }}</td>
                    <td>{{ x.Kind }}</td>
                    <td>{{ x.Message }}</td></template
                  >
                </tr>
              </tbody>
            </table>
          </div>
          <p class="empty" v-if="!rows.length">暂无记录</p>
        </section>
        <div v-if="page === 6" class="two">
          <section>
            <h3>代理设置</h3>
            <form
              @submit.prevent="run(() => change('settings', { Settings: cfg }))"
            >
              <label
                >连接超时（秒）<input
                  type="number"
                  min="1"
                  max="120"
                  required
                  v-model="cfg.Timeout"
              /></label>
              <label
                >空闲超时（秒）<input
                  type="number"
                  min="5"
                  max="86400"
                  required
                  v-model="cfg.Idle"
              /></label>
              <label
                >全局连接上限<input
                  type="number"
                  min="1"
                  max="10000"
                  required
                  v-model="cfg.Max"
              /></label>
              <label
                ><input type="checkbox" v-model="cfg.LogTargets" />
                记录目标地址（仅新连接）</label
              >
              <hr />
              <h3>UDP 代理</h3>
              <small
                >{{ state.udpInfo }} · {{ state.capacity }} 个中继端口</small
              >
              <label
                ><input type="checkbox" v-model="cfg.UDP" /> 启用 UDP
                代理</label
              >
              <label
                ><input type="checkbox" v-model="cfg.DefaultUDP" />
                新用户默认允许 UDP</label
              >
              <label
                ><input type="checkbox" v-model="cfg.AllowUDPFallback" />
                允许为用户单独开启 UDP 直连回退</label
              >
              <small>关闭会清除所有用户的回退授权，默认关闭。</small>
              <label
                >全局 UDP 会话上限<input
                  type="number"
                  min="1"
                  :max="state.capacity"
                  required
                  v-model="cfg.MaxUDP"
              /></label>
              <label
                >单用户默认 UDP 会话上限<input
                  type="number"
                  min="1"
                  max="10000"
                  required
                  v-model="cfg.UserUDP"
              /></label>
              <label
                >UDP 空闲超时（秒）<input
                  type="number"
                  min="5"
                  max="86400"
                  required
                  v-model="cfg.UDPIdle"
              /></label>
              <label
                >UDP 检测超时（秒）<input
                  type="number"
                  min="1"
                  max="60"
                  required
                  v-model="cfg.UDPTest"
              /></label>
              <label
                >每用户每秒收发包数上限<input
                  type="number"
                  min="1"
                  max="1000000"
                  required
                  v-model="cfg.PPS"
              /></label>
              <small
                >端口池与公告地址由部署配置指定。上游握手使用连接超时。</small
              ><button class="primary">保存设置</button>
            </form>
          </section>
          <section>
            <h3>管理员账号</h3>
            <p>{{ state.admin }} · 唯一管理员</p>
            <button @click="open('修改密码')"><KeyRound />修改密码</button>
            <p>服务已运行 {{ duration(state.started) }}</p>
          </section>
        </div>
      </article>
    </main>
    <div
      v-if="credentials"
      class="overlay"
      @click.self="credentials = null"
      @keydown.esc="credentials = null"
    >
      <section class="drawer" role="dialog" aria-label="连接鉴权信息">
        <div class="row">
          <h3>连接鉴权信息</h3>
          <span class="grow" /><button
            aria-label="关闭"
            @click="credentials = null"
          >
            <X />
          </button>
        </div>
        <label
          >SOCKS5 服务器<input readonly :value="credentials.address"
        /></label>
        <label>用户名<input readonly :value="credentials.name" /></label>
        <label>密码<input readonly :value="credentials.password" /></label>
        <button
          class="primary"
          @click="run(() => copyConnection(credentials!.id))"
        >
          <Copy />复制连接
        </button>
      </section>
    </div>
    <div v-if="generated" class="overlay" @keydown.esc="generated = null">
      <section
        class="drawer batch-result"
        role="dialog"
        :aria-label="copying ? '批量复制连接' : '批量新增结果'"
      >
        <div class="row">
          <h3>
            {{ copying ? "已选" : "已新增" }}
            {{ generated.users.length }} 个用户
          </h3>
          <span class="grow" /><button
            aria-label="关闭"
            @click="generated = null"
          >
            <X />
          </button>
        </div>
        <label
          >复制格式<select v-model="resultFormat">
            <option value="uri">SOCKS5 连接</option>
            <option value="host">主机:端口:用户名:密码</option>
            <option value="pair">用户名:密码</option>
          </select></label
        >
        <textarea
          aria-label="批量账号信息"
          ref="output"
          readonly
          spellcheck="false"
          :value="batchText"
        ></textarea>
        <small
          >内容包含明文密码，请妥善保管。关闭后可以在用户列表逐个查看。</small
        >
        <div class="row">
          <button class="primary" @click="copyBatch"><Copy />复制全部</button
          ><button @click="generated = null">完成</button>
        </div>
      </section>
    </div>
    <BatchNodes
      v-if="batch"
      :request="api"
      :providers="providers"
      @close="batch = false"
      @refresh="run(refresh)"
    />
    <div v-if="panel" class="overlay" @click.self="!busy && (panel = '')">
      <form class="drawer" @submit.prevent="run(save)">
        <div class="row">
          <h3>
            {{
              panel === "修改密码"
                ? panel
                : (form.ID ? "编辑" : multiple ? "批量新增" : "新增") + panel
            }}
          </h3>
          <span class="grow" /><button
            type="button"
            :disabled="busy"
            @click="panel = ''"
          >
            <X />
          </button>
        </div>
        <template v-if="panel === '修改密码'"
          ><label
            >当前密码<input type="password" required v-model="old" /></label
          ><label
            >新密码<input
              type="password"
              required
              minlength="8"
              v-model="pass" /></label
          ><label
            >确认新密码<input
              type="password"
              required
              v-model="repeat" /></label
        ></template>
        <template v-else>
          <template v-if="panel === '用户' && !form.ID">
            <div class="user-mode">
              <button
                type="button"
                :aria-pressed="!multiple"
                @click="multiple = false"
              >
                单个新增
              </button>
              <button
                type="button"
                :aria-pressed="multiple"
                @click="multiple = true"
              >
                批量新增
              </button>
            </div>
            <template v-if="multiple">
              <label
                >新增数量<input
                  type="number"
                  v-model="quantity"
                  required
                  min="1"
                  max="500"
                  step="1"
              /></label>
              <small
                >每次 1–500 个。自动生成不同的用户名和 24
                位随机密码。以下设置分别应用到每个用户，额度独立计算。</small
              >
            </template>
          </template>
          <button
            v-if="panel === '用户' && !form.ID && !multiple"
            class="generate"
            type="button"
            @click="generateUser"
          >
            <Shuffle />随机生成用户名和密码
          </button>
          <label v-if="!multiple"
            >{{ panel === "用户" ? "用户名" : "节点名称"
            }}<input required v-model.trim="form.Name"
          /></label>
          <label v-if="panel === '用户'">
            名称（可选）
            <input
              v-model.trim="form.DisplayName"
              :placeholder="
                multiple ? '本批用户共用的名称' : '便于识别，不用于登录'
              "
            />
          </label>
          <label v-if="panel === '用户'"
            >用户分组<select v-model="form.GroupID">
              <option :value="0">未分组</option>
              <option v-for="g in groups" :key="g.ID" :value="g.ID">
                {{ g.Name }}
              </option>
            </select></label
          >
          <template v-if="panel === '节点'">
            <label
              >代理供应商<select v-model="form.ProviderID">
                <option :value="0">未关联</option>
                <option v-for="p in providers" :value="p.ID">
                  {{ p.Name }}
                </option>
              </select></label
            >
            <label for="node-expires">到期日期（可选）</label>
            <div class="row date-edit">
              <input id="node-expires" type="date" min="0001-01-01" max="9999-12-31" v-model="form.Expires" />
              <button type="button" class="link" :disabled="!form.Expires" @click="form.Expires = ''">清除日期</button>
            </div>
            <small>按北京时间提前 7 天提醒，过期不会停用节点或断开连接。</small>
            <label
              >协议<select v-model="form.Protocol">
                <option>SOCKS5</option>
                <option value="HTTP">HTTP CONNECT</option>
              </select></label
            >
            <label v-if="form.Protocol === 'SOCKS5'"
              ><input type="checkbox" v-model="form.UDP" /> 支持 UDP</label
            >
            <small v-else>HTTP CONNECT 仅支持 TCP。</small>
            <template v-if="form.Protocol === 'SOCKS5' && form.UDP">
              <label
                >UDP 中继地址<select v-model="form.RelayMode">
                  <option value="">自动识别</option>
                  <option value="peer">使用上游服务器 IP</option>
                  <option value="manual">手动指定地址</option>
                </select></label
              >
              <label v-if="form.RelayMode === 'manual'"
                >中继主机<input
                  v-model.trim="form.RelayHost"
                  required
                  placeholder="域名或 IP，端口由上游返回"
              /></label> </template
            ><label
              >服务器地址<input
                required
                v-model.trim="form.Host"
                placeholder="域名或 IP" /></label
            ><label
              >端口<input
                type="number"
                required
                min="1"
                max="65535"
                v-model="form.Port" /></label
            ><label
              >认证用户名（留空关闭认证）<input v-model="form.Login"
            /></label>
          </template>
          <label v-if="!multiple"
            >密码{{ form.ID ? "（留空保持原密码）" : "" }}
            <div class="field">
              <input
                autocomplete="new-password"
                :type="revealPassword ? 'text' : 'password'"
                :required="panel === '用户' && !form.ID"
                v-model="pass"
              /><button
                type="button"
                class="link"
                :aria-label="revealPassword ? '隐藏密码' : '显示密码'"
                @click="revealPassword = !revealPassword"
              >
                <component :is="revealPassword ? EyeOff : Eye" />
              </button></div
          ></label>
          <button
            v-if="panel === '用户' && form.ID"
            type="button"
            class="link"
            @click="pass = randomText(24)"
          >
            <Shuffle />随机生成新密码
          </button>
          <template v-if="panel === '用户'"
            ><label
              >代理出口<select
                v-model="form.Node"
                @change="disconnect = !!form.ID && form.Node !== originalNode"
              >
                <option :value="0">本机直连</option>
                <option v-for="n in nodes" :value="n.ID">
                  {{ nodeLabel(n) }}{{ n.Enabled ? "" : "（禁用）" }}
                </option>
              </select></label
            >
            <label v-if="form.ID"
              ><input type="checkbox" v-model="disconnect" />
              保存时立即断开现有连接</label
            >
            <small v-if="form.ID && form.Node !== originalNode">{{
              disconnect
                ? "保存后客户端需要重新连接。"
                : "现有连接继续使用旧出口，新连接使用新出口。"
            }}</small>
            <small>上游故障默认拒绝转发。</small>
            <label><input type="checkbox" v-model="form.UDP" /> 允许 UDP</label>
            <small v-if="form.UDP && udpStatus(form) !== '已开启'" class="red"
              >UDP {{ udpStatus(form) }}，当前只允许 TCP。</small
            >
            <label
              v-if="
                form.UDP &&
                form.Node &&
                state.settings.AllowUDPFallback &&
                state.nodes[form.Node]?.UDP
              "
              ><input type="checkbox" v-model="form.UDPFallback" /> UDP
              上游握手失败时允许本机直连
              <small class="red" v-if="form.UDPFallback"
                >此用户的 UDP 流量可能暴露本机出口 IP。</small
              ></label
            >
            <label v-if="form.UDP"
              >UDP 会话上限（0 继承系统设置）<input
                type="number"
                min="0"
                max="10000"
                required
                v-model="form.MaxUDP"
            /></label>
            <label
              >额度（GB，0 不限）<input
                type="number"
                min="0"
                step="any"
                required
                v-model="limit"
            /></label>
            <label
              >额度重置<select v-model="form.Cycle">
                <option value="">手动</option>
                <option value="day">每天</option>
                <option value="month">每月</option>
              </select></label
            >
            <label
              >最大 TCP 连接数（0 不限）<input
                required
                type="number"
                min="0"
                v-model="form.Max"
            /></label>
            <label
              >有效期至（留空永久）<input
                type="date"
                v-model="form.Expires" /></label
            ><label>备注<input v-model="form.Note" /></label
          ></template>
          <label
            ><input type="checkbox" v-model="form.Enabled" /> 启用{{
              panel
            }}</label
          ></template
        >
        <small v-if="panel === '节点'"
          >新增或修改连接信息会通过此节点访问
          IP2Location。检测失败时保存为禁用。</small
        >
        <button class="primary" :disabled="busy">
          {{
            multiple
              ? busy
                ? "正在创建…"
                : "批量创建用户"
              : panel === "节点" && !form.ID
                ? busy
                  ? "正在检测出口…"
                  : "检测并保存"
                : "保存"
          }}
        </button>
      </form>
    </div>
  </div>
</template>
