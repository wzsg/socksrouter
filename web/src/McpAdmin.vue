<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from "vue";
import {
  KeyRound,
  Copy,
  Plus,
  X,
  RefreshCw,
  ShieldCheck,
  History,
  Cable,
} from "lucide-vue-next";

type Key = {
  ID: string;
  Name: string;
  Version: number;
  RPM: number;
  IPs: string[];
  Scopes: string[];
  RequireApproval: boolean;
  Enabled: boolean;
  LastUsed: number;
  LastIP: string;
  Expires: number;
  Revoked: number;
};
const props = defineProps<{
  request: (action: string, data: any) => Promise<any>;
}>();
const emit = defineEmits(["notice"]);
const keys = ref<Key[]>([]),
  audit = ref<any[]>([]),
  plans = ref<any[]>([]);
const labels = ref<Record<string, string>>({});
const tab = ref(0),
  busy = ref(false),
  error = ref(""),
  secret = ref(""),
  selected = ref("");
const endpoint = location.origin + "/mcp";
const config =
  '[mcp_servers.socksrouter]\nurl = "' +
  endpoint +
  '"\nbearer_token_env_var = "SOCKSROUTER_API_KEY"\n\n[mcp_servers.socksrouter.tools.apply_change]\napproval_mode = "prompt"';
const edit = ref<Key | null>(null),
  ips = ref(""),
  until = ref("");
const read = computed(() =>
  Object.keys(labels.value).filter((x) => x.endsWith(":read")),
);
const pending = computed(() => plans.value.filter((p) => !p.Approved).length);
const now = ref(Date.now());
const stamp = (n: number) =>
  n ? new Date(n * 1000).toLocaleString("zh-CN", { hour12: false }) : "—";
function status(k: Key) {
  return k.Revoked
    ? "已撤销"
    : !k.Enabled
      ? "已停用"
      : k.Expires && k.Expires * 1000 <= now.value
        ? "已过期"
        : "有效";
}
function label(id: string) {
  return keys.value.find((k) => k.ID === id)?.Name || id || "未认证";
}
function send(Action: string, payload: any = {}) {
  return props.request("mcp", { MCP: { Action, ...payload } });
}
async function run(fn: () => Promise<void>) {
  if (busy.value) return;
  busy.value = true;
  error.value = "";
  try {
    await fn();
  } catch (e: any) {
    error.value = e.message || "请求失败";
  } finally {
    busy.value = false;
  }
}
async function loadAudit(more = false) {
  const values = await send("audit", {
    ID: selected.value,
    Before: more ? audit.value.at(-1)?.Seq : 0,
  });
  audit.value = more ? [...audit.value, ...values] : values;
}
async function reload() {
  const data = await send("list");
  keys.value = data.keys;
  labels.value = data.scopes;
  plans.value = await send("plans");
  if (tab.value === 2) await loadAudit();
}
let timer: number;
onMounted(() => {
  run(reload);
  timer = window.setInterval(() => {
    now.value = Date.now();
    if (!busy.value && !edit.value && !secret.value && !document.hidden)
      send("plans")
        .then((v) => {
          if (!busy.value) plans.value = v;
        })
        .catch(() => {});
  }, 15000);
});
onUnmounted(() => {
  clearInterval(timer);
  secret.value = "";
});
function open(k?: Key) {
  error.value = "";
  edit.value = k
    ? { ...k, Scopes: [...k.Scopes] }
    : {
        Name: "",
        ID: "",
        Version: 0,
        Scopes: [...read.value],
        RPM: 60,
        IPs: [],
        Enabled: true,
        RequireApproval: true,
        Expires: Math.floor(Date.now() / 1000) + 90 * 86400,
        LastUsed: 0,
        LastIP: "",
        Revoked: 0,
      };
  const d = new Date(edit.value.Expires * 1000);
  until.value = edit.value.Expires
    ? new Date(+d - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16)
    : "";
  ips.value = (k?.IPs || []).join("\n");
}
async function save() {
  const k = edit.value!;
  if (!until.value && !confirm("此密钥将长期有效，确认不设过期时间？")) return;
  if (
    !k.RequireApproval &&
    k.Scopes.some((v) => !v.endsWith(":read") && v !== "nodes:test") &&
    !confirm("此密钥可以自行提交预览过的变更，无需网页审批。确认继续？")
  )
    return;
  await run(async () => {
    const result = await send(k.ID ? "edit" : "create", {
      ID: k.ID,
      Version: k.Version,
      Policy: {
        Name: k.Name.trim(),
        RPM: k.RPM,
        IPs: ips.value.split(/[\s,，]+/).filter(Boolean),
        Scopes: k.Scopes,
        RequireApproval: k.RequireApproval,
        Expires: until.value ? Math.floor(+new Date(until.value) / 1000) : 0,
      },
    });
    secret.value = result.token;
    edit.value = null;
    await reload();
  });
}
const operations: Record<string, string> = {
  enable: "启用",
  disable: "停用",
  rotate: "轮换",
  revoke: "永久撤销",
};
function change(k: Key, action: string) {
  const hint =
    action === "rotate"
      ? "旧密钥将立即失效。"
      : action === "revoke"
        ? "此操作不可恢复。"
        : "";
  if (!confirm("确认" + operations[action] + "「" + k.Name + "」？" + hint))
    return;
  run(async () => {
    const d = await send(action, { ID: k.ID, Version: k.Version });
    secret.value = d.token;
    await reload();
  });
}
function review(p: any, approve: boolean, form?: HTMLFormElement) {
  if (
    !confirm(
      "确认" +
        (approve ? "批准" : "拒绝") +
        " " +
        p.Operation +
        "？" +
        (approve ? "客户端仍需提交该计划。" : ""),
    )
  )
    return;
  run(async () => {
    const credentials = approve && form ? Object.fromEntries(new FormData(form)) : {};
    await send(approve ? "approve" : "reject", { ID: p.ID, ...credentials });
    form?.reset();
    await reload();
  });
}
async function copy(value: string) {
  try {
    await navigator.clipboard.writeText(value);
    emit("notice", "已复制");
  } catch {
    emit("notice", "复制失败，请手动选择文本");
  }
}
</script>
<template>
  <div class="mcp">
    <section>
      <div class="row">
        <Cable />
        <h3>远程 MCP</h3>
        <span class="tag">Streamable HTTP</span><span class="grow" />
        <button @click="copy(config)"><Copy />复制 Codex 配置</button>
      </div>
      <div class="endpoint">{{ endpoint }}</div>
      <small
        >将密钥保存在客户端环境变量
        SOCKSROUTER_API_KEY。配置片段不包含密钥。</small
      >
    </section>
    <section>
      <div class="row">
        <button
          v-for="(icon, i) in [KeyRound, ShieldCheck, History]"
          :key="i"
          :class="{ active: tab === i }"
          :disabled="busy"
          @click="
            tab = i;
            run(reload);
          "
        >
          <component :is="icon" />{{ ["访问密钥", "审批", "审计日志"][i]
          }}{{ i === 1 && pending ? " · " + pending : "" }}
        </button>
        <span class="grow" /><button
          title="刷新"
          :disabled="busy"
          @click="run(reload)"
        >
          <RefreshCw />
        </button>
        <button
          v-if="tab === 0"
          class="primary"
          :disabled="busy || !read.length"
          @click="open()"
        >
          <Plus />创建密钥
        </button>
      </div>
      <p v-if="error && !edit" class="red" role="alert">{{ error }}</p>
      <template v-if="tab === 0">
        <table v-if="keys.length">
          <thead>
            <tr>
              <th>名称 / ID</th>
              <th>权限</th>
              <th>状态</th>
              <th>到期时间</th>
              <th>最近使用 / 来源</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="k in keys" :key="k.ID">
              <td>
                {{ k.Name }}<small>{{ k.ID }}</small>
              </td>
              <td>
                <details>
                  <summary>
                    {{ k.Scopes.length }} 项 · {{ k.RPM }} 次/分钟
                  </summary>
                  <small v-for="s in k.Scopes" :key="s">{{ labels[s] }}</small>
                  <small>来源 {{ k.IPs?.join(", ") || "不限" }}</small>
                </details>
                <small>{{
                  k.RequireApproval ? "写入需审批" : "客户端提交"
                }}</small>
              </td>
              <td>
                <span :class="['tag', { off: status(k) !== '有效' }]">{{
                  status(k)
                }}</span>
              </td>
              <td>{{ k.Expires ? stamp(k.Expires) : "长期有效" }}</td>
              <td>
                {{ stamp(k.LastUsed) }}<small>{{ k.LastIP }}</small>
              </td>
              <td>
                <div v-if="!k.Revoked" class="actions">
                  <button class="link" :disabled="busy" @click="open(k)">
                    编辑
                  </button>
                  <button
                    v-for="op in [
                      k.Enabled ? 'disable' : 'enable',
                      'rotate',
                      'revoke',
                    ]"
                    :key="op"
                    :disabled="busy"
                    :class="['link', { red: op === 'revoke' }]"
                    @click="change(k, op)"
                  >
                    {{ operations[op] }}
                  </button>
                </div>
                <small v-else>{{ stamp(k.Revoked) }}</small>
              </td>
            </tr>
          </tbody>
        </table>
        <div v-else-if="!busy && !error" class="empty">
          <h3>尚未创建访问密钥</h3>
          <p>为每台设备单独创建密钥，先从只读权限开始。</p>
        </div>
      </template>
      <template v-else-if="tab === 1">
        <small
          >计划 5
          分钟后失效。批准后由原客户端提交，目标变化时须重新预览。</small
        >
        <div v-for="p in plans" :key="p.ID" class="plan">
          <div class="row">
            <b>{{ p.Operation }}</b
            >{{ label(p.KeyID) }} · {{ stamp(p.Expires) }} 到期
            <small>请求 {{ p.RequestID }}</small>
          </div>
          <pre>{{
            JSON.stringify({ 参数: p.Arguments, 影响: p.Impact }, null, 2)
          }}</pre>
          <form v-if="!p.Approved && p.Arguments.web_auth" autocomplete="off"
            @submit.prevent="review(p, true, $event.target as HTMLFormElement)">
            <p>核对上游地址和协议后再授权。凭据仅用于本节点，提交后节点保持停用。</p>
            <div class="row">
              <input name="NodeLogin" placeholder="上游账号" aria-label="上游账号" required maxlength="255" />
              <input type="password" name="NodePassword" placeholder="上游密码" aria-label="上游密码" autocomplete="new-password" required maxlength="255" />
              <button type="submit" class="primary" :disabled="busy">填写凭据并批准</button>
              <button type="button" :disabled="busy" @click="review(p, false)">拒绝</button>
            </div>
          </form>
          <div class="row" v-else-if="!p.Approved">
            <button class="primary" :disabled="busy" @click="review(p, true)">
              批准此计划</button
            ><button :disabled="busy" @click="review(p, false)">拒绝</button>
          </div>
          <span v-else class="tag">已批准，等待提交</span>
        </div>
        <div v-if="!plans.length" class="empty">没有待处理的计划</div>
      </template>
      <template v-else>
        <select
          v-model="selected"
          :disabled="busy"
          @change="run(() => loadAudit())"
          aria-label="筛选密钥"
        >
          <option value="">全部密钥</option>
          <option v-for="k in keys" :value="k.ID" :key="k.ID">
            {{ k.Name }} · {{ k.ID }}
          </option>
        </select>
        <table>
          <thead>
            <tr>
              <th>时间</th>
              <th>密钥 / 来源</th>
              <th>操作 / 请求编号</th>
              <th>目标</th>
              <th>结果</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="e in audit" :key="e.Seq">
              <td>{{ stamp(e.At) }}</td>
              <td>
                {{ label(e.KeyID) }}<small>{{ e.IP }}</small>
              </td>
              <td>
                {{ e.Action }}<small>{{ e.RequestID }}</small>
              </td>
              <td class="target">{{ e.Target || "—" }}</td>
              <td>{{ e.Outcome }}</td>
            </tr>
          </tbody>
        </table>
        <div v-if="!audit.length" class="empty">暂无记录</div>
        <button
          v-if="audit.length && audit.length % 50 === 0"
          :disabled="busy"
          @click="run(() => loadAudit(true))"
        >
          加载更早记录
        </button>
      </template>
    </section>
    <div v-if="edit" class="overlay">
      <form class="drawer" @submit.prevent="save">
        <div class="row">
          <h3>{{ edit.ID ? "编辑密钥" : "创建密钥" }}</h3>
          <span class="grow" /><button
            type="button"
            :disabled="busy"
            aria-label="取消"
            @click="
              edit = null;
              error = '';
            "
          >
            <X />
          </button>
        </div>
        <label
          >名称<input
            required
            maxlength="80"
            v-model="edit.Name"
            placeholder="例如 办公室 Codex"
        /></label>
        <label
          >到期时间（本地时间，留空长期有效）<input
            type="datetime-local"
            v-model="until"
        /></label>
        <label
          >每分钟请求上限<input
            type="number"
            min="1"
            max="600"
            required
            v-model.number="edit.RPM"
        /></label>
        <label
          >允许来源（可选）<textarea
            v-model="ips"
            placeholder="每行一个 IP 或 CIDR，留空不限来源"
          />
        </label>
        <label>工具权限</label>
        <div class="actions">
          <button type="button" class="link" @click="edit.Scopes = [...read]">
            只读
          </button>
          <button
            type="button"
            class="link"
            @click="
              edit.Scopes = [
                ...read,
                'users:create',
                'users:write',
                'nodes:test',
                'routes:write',
              ]
            "
          >
            日常管理
          </button>
          <button type="button" class="link" @click="edit.Scopes = []">
            清空
          </button>
        </div>
        <div class="perms">
          <label v-for="(text, scope) in labels" :key="scope" :title="scope"
            ><input type="checkbox" v-model="edit.Scopes" :value="scope" />
            {{ text }}</label
          >
        </div>
        <label
          ><input type="checkbox" v-model="edit.RequireApproval" />
          提交变更前需网页管理员审批</label
        >
        <small v-if="edit.Scopes.includes('providers:write') && !edit.Scopes.includes('nodes:write')">
          关联或解绑节点还需勾选「新增及修改节点」。
        </small>
        <small v-if="edit.Scopes.includes('providers:delete')" class="red">
          可永久删除未关联节点的供应商及其已保存的账号、密码和备注。
        </small>
        <small>密钥无法管理其他密钥或导出密码。节点检测会访问外部检测服务。</small>
        <p class="red" v-if="error" role="alert">{{ error }}</p>
        <button class="primary" :disabled="busy || !edit.Scopes.length">
          {{ edit.ID ? "保存修改" : "创建并显示密钥" }}
        </button>
      </form>
    </div>
    <div v-if="secret" class="overlay">
      <div class="drawer" role="dialog" aria-label="新密钥">
        <h3>密钥只显示这一次</h3>
        <p>
          请保存到安全位置。关闭后只能轮换，无法再次查看。不要粘贴到聊天或代码中。
        </p>
        <code class="endpoint">{{ secret }}</code>
        <div class="row">
          <button @click="copy(secret)"><Copy />复制密钥</button
          ><button class="primary" @click="secret = ''">已保存，关闭</button>
        </div>
      </div>
    </div>
  </div>
</template>
<style scoped>
.endpoint,
pre {
  display: block;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  background: #f5f7fb;
  padding: 13px 16px;
  border-radius: 9px;
  margin: 10px 0;
  font:
    13px/1.6 Consolas,
    monospace;
}
.active {
  background: #eef0ff;
  color: #4052dd;
  border-color: #c5ccff;
}
.actions {
  display: flex;
  gap: 4px;
  flex-wrap: wrap;
}
details,
summary {
  cursor: pointer;
}
.target {
  max-width: 300px;
  white-space: normal;
  overflow-wrap: anywhere;
}
.perms {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 10px 6px;
  margin-top: 12px;
}
.perms label {
  margin: 0;
  font-size: 13px;
  font-weight: 400;
}
textarea {
  display: block;
  border: 1px solid #dae1ed;
  width: 100%;
  border-radius: 9px;
  padding: 10px;
  margin-top: 8px;
  font: inherit;
  font-weight: 400;
}
.plan {
  border-top: 1px solid #e7ebf4;
  padding-top: 14px;
  margin-top: 18px;
}
</style>
