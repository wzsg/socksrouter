<script setup lang="ts">
import { computed, ref, onBeforeUnmount } from "vue";
import {
  Activity,
  FolderKanban,
  ArrowRightLeft,
  Building2,
  ChevronDown,
  CircleOff,
  Copy,
  Power,
  Trash2,
  TriangleAlert,
  X,
  Wifi,
  Unplug,
  ListRestart,
  CalendarDays,
  FileDown,
} from "lucide-vue-next";
type Item = {
  ID: number;
  Name: string;
  DisplayName?: string;
  Node?: number;
  ProviderID?: number;
  Protocol?: string;
  Enabled?: boolean;
  UDP?: boolean;
};
const props = defineProps<{
  nodesMode: boolean;
  nodeLabel: (node: Item) => string;
  selected: Item[];
  users: Item[];
  nodes: Item[];
  providers: Item[];
  groups: Item[];
  request: (action: string, data: any) => Promise<any>;
  busy: boolean;
}>();
const emit = defineEmits(["clear", "refresh", "toast", "credentials", "udp"]);
const names: Record<string, string> = {
  group: "设置分组",
  route: "切换出口",
  copy: "复制连接",
  enable: "启用",
  disable: "禁用",
  kick: "强制下线",
  reset: "重置额度",
  expiry: "调整有效期",
  udp: "设置 UDP",
  delete: "删除",
  test: "批量检测",
  provider: "设置供应商",
  migrate: "迁移用户",
  export: "导出",
};
const icons: Record<string, typeof Activity> = {
  group: FolderKanban,
  route: ArrowRightLeft,
  copy: Copy,
  enable: Power,
  disable: CircleOff,
  kick: Unplug,
  reset: ListRestart,
  expiry: CalendarDays,
  udp: Wifi,
  test: Activity,
  provider: Building2,
  migrate: ArrowRightLeft,
  export: FileDown,
};
const primary = computed(() =>
  props.nodesMode
    ? ["test", "provider", "migrate"]
    : ["route", "group", "copy", "enable", "disable"],
);
const extra = computed(() =>
  props.nodesMode
    ? ["expiry", "enable", "disable", "udp", "export"]
    : ["kick", "reset", "expiry", "udp"],
);
const kind = computed(() => (props.nodesMode ? "节点" : "用户"));
const op = ref(""),
  more = ref(false),
  target = ref<number | null>(null),
  disconnect = ref(true),
  expiry = ref(""),
  permanent = ref(false),
  udp = ref(""),
  error = ref(""),
  running = ref(false),
  chosen = ref<Item[]>([]);
const ids = computed(() => new Set(chosen.value.map((x) => x.ID)));
const counts = computed(() => {
  const result = new Map<number, number>();
  for (const u of props.users)
    if (u.Node && ids.value.has(u.Node))
      result.set(u.Node, (result.get(u.Node) || 0) + 1);
  return result;
});
const affected = computed(() =>
  Array.from(counts.value.values()).reduce((a, b) => a + b, 0),
);
const blocked = computed(
  () => op.value === "delete" && props.nodesMode && affected.value > 0,
);
const routes = computed(() =>
  props.nodes.filter(
    (n) => n.Enabled && (!props.nodesMode || !ids.value.has(n.ID)),
  ),
);
const dialog = ref<HTMLDialogElement>(),
  stop = ref(false),
  done = ref(0),
  failures = ref<string[]>([]),
  finished = ref(false);
let disposed = false;
onBeforeUnmount(() => {
  disposed = true;
  stop.value = true;
});
function begin(action: string) {
  more.value = false;
  if (!op.value) chosen.value = props.selected.slice();
  op.value = action;
  target.value = null;
  disconnect.value = true;
  expiry.value = "";
  udp.value = "";
  permanent.value = false;
  error.value = "";
  done.value = 0;
  failures.value = [];
  finished.value = false;
  stop.value = false;
  dialog.value?.showModal();
}
function close() {
  if (running.value) return;
  dialog.value?.close();
  op.value = "";
  chosen.value = [];
}
async function detect() {
  let cursor = 0;
  async function worker() {
    while (!stop.value && cursor < chosen.value.length) {
      const n = chosen.value[cursor++];
      try {
        const info = await props.request("test", { ID: n.ID });
        if (info.CheckError) throw Error(info.CheckError);
        if (info.UDP && !disposed) {
          try {
            emit("udp", n.ID, await props.request("testUDP", { ID: n.ID }));
          } catch (e) {
            emit("udp", n.ID, "异常");
            throw e;
          }
        }
      } catch (e: any) {
        failures.value.push(n.Name + " · " + e.message);
      }
      done.value++;
    }
  }
  await Promise.all(Array.from({ length: 4 }, worker));
  finished.value = true;
  emit("refresh");
}
async function submit() {
  if (running.value) return;
  if (finished.value) {
    close();
    return;
  }
  if (blocked.value) {
    begin("migrate");
    return;
  }
  running.value = true;
  error.value = "";
  try {
    if (op.value === "test") {
      await detect();
      return;
    }
    const result = await props.request(
      props.nodesMode ? "bulkNodes" : "bulkUsers",
      {
        Bulk: {
          IDs: [...ids.value],
          Operation: op.value === "udp" ? udp.value : op.value,
          Target: target.value,
          Disconnect: disconnect.value,
          Expires: permanent.value ? "" : expiry.value,
        },
      },
    );
    if (disposed) return;
    if (op.value === "export") {
      const link = document.createElement("a");
      link.href = URL.createObjectURL(
        new Blob([result.join("\n")], { type: "text/plain" }),
      );
      link.download = "socksrouter-nodes.txt";
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 30000);
    } else if (op.value === "copy") emit("credentials", result);
    else {
      emit("toast", result);
      emit("clear");
      emit("refresh");
    }
    running.value = false;
    close();
  } catch (e: any) {
    error.value = e.message;
  } finally {
    running.value = false;
  }
}
</script>
<template>
  <div v-if="selected.length" class="row bulk">
    <b>已选 {{ selected.length }} 个{{ kind }}</b>
    <button class="link" @click="emit('clear')">取消选择</button
    ><span class="grow" />
    <template v-if="selected.length <= 1000">
      <button
        v-for="(a, i) in primary"
        :key="a"
        :class="{ primary: !i }"
        :disabled="busy"
        @click="begin(a)"
      >
        <component :is="icons[a]" />{{ names[a] }}
      </button>
      <div
        class="more"
        @focusout="
          !($event.currentTarget as HTMLElement).contains(
            $event.relatedTarget as Node | null,
          ) && (more = false)
        "
        @keydown.esc="more = false"
      >
        <button :aria-expanded="more" :disabled="busy" @click="more = !more">
          更多<ChevronDown />
        </button>
        <div v-if="more" class="dropdown">
          <button v-for="a in extra" :key="a" @click="begin(a)">
            <component :is="icons[a]" />{{ names[a] }}
          </button>
        </div>
      </div>
      <button class="red" :disabled="busy" @click="begin('delete')">
        <Trash2 />删除
      </button> </template
    ><span v-else class="red">每次最多操作 1000 条，请缩小筛选范围</span>
  </div>
  <dialog ref="dialog" @cancel.prevent="close" aria-labelledby="bulkTitle">
    <div class="row">
      <TriangleAlert v-if="op === 'delete'" class="red" />
      <h3 id="bulkTitle">{{ blocked ? "部分节点暂时无法删除" : names[op] }}</h3>
      <span class="grow" /><button
        class="link"
        aria-label="关闭"
        :disabled="running"
        @click="close"
      >
        <X />
      </button>
    </div>
    <p>
      已选 {{ chosen.length }} 个{{ kind
      }}<template v-if="nodesMode">，关联 {{ affected }} 个用户</template>。
    </p>
    <div class="summary">
      <div v-for="item in chosen" :key="item.ID">
        {{
          item.DisplayName
            ? item.DisplayName + "（" + item.Name + "）"
            : item.Name
        }}<span
          v-if="nodesMode"
          class="tag"
          :class="{ warn: counts.has(item.ID) }"
          >{{
            counts.has(item.ID)
              ? "关联 " + counts.get(item.ID) + " 个用户"
              : op === "delete"
                ? "可删除"
                : "无关联用户"
          }}</span
        >
      </div>
    </div>
    <form @submit.prevent="submit">
      <fieldset :disabled="running">
        <div v-if="blocked" class="hint warn">
          请先迁移关联用户，迁移后重新确认删除。系统不会自动切换到本机直连。
        </div>
        <template v-else-if="op === 'route' || op === 'migrate'">
          <label
            >目标出口<select required v-model="target">
              <option disabled :value="null">请选择出口</option>
              <option :value="0">本机直连</option>
              <option v-for="n in routes" :value="n.ID">
                {{ nodeLabel(n) }}{{ n.UDP ? " · TCP + UDP" : " · 仅 TCP" }}
              </option>
            </select></label
          >
          <label
            ><input type="checkbox" v-model="disconnect" />
            立即断开现有连接</label
          >
          <div class="hint warn">
            {{
              disconnect
                ? "出口变更的用户需要重新连接。"
                : "现有连接继续使用旧出口，新连接使用新出口。"
            }}
            切换后将关闭受影响用户的 UDP 故障回退。{{
              target === 0 ? "新连接将通过本机公网 IP 出口。" : ""
            }}
          </div>
        </template>
        <label v-else-if="op === 'group'"
          >用户分组<select v-model="target" required>
            <option disabled :value="null">请选择分组</option>
            <option :value="0">未分组</option>
            <option v-for="g in groups" :key="g.ID" :value="g.ID">
              {{ g.Name }}
            </option>
          </select></label
        >
        <label v-else-if="op === 'provider'"
          >代理供应商<select v-model="target" required>
            <option disabled :value="null">请选择供应商</option>
            <option :value="0">解除关联</option>
            <option v-for="p in providers" :value="p.ID">{{ p.Name }}</option>
          </select></label
        >
        <template v-else-if="op === 'expiry'"
          ><label
            >{{ nodesMode ? "到期日期" : "有效期至" }}<input
              v-model="expiry"
              type="date"
              :disabled="permanent"
              required /></label
          ><label
            ><input type="checkbox" v-model="permanent" /> {{ nodesMode ? "清除到期日期" : "永久有效" }}</label
          >
          <small v-if="nodesMode">仅用于提醒，不会更改启停状态或断开连接。</small>
        </template>
        <template v-else-if="op === 'udp'"
          ><label
            >UDP 状态<select required v-model="udp">
              <option value="" disabled>请选择状态</option>
              <option value="udpOn">开启</option>
              <option value="udpOff">关闭</option>
            </select></label
          >
          <small
            >{{
              nodesMode
                ? "只有 SOCKS5 支持 UDP。关闭将清除中继设置。"
                : "全局设置和出口节点也必须支持 UDP。"
            }}关闭将断开相关 UDP 会话并取消回退。</small
          ></template
        >
        <div v-else-if="op === 'test'" class="hint">
          检测出口 IP、国家和延迟，并对支持 UDP 的可达节点进行 DNS 测试。
          <template v-if="running || finished"
            ><progress :value="done" :max="chosen.length" />{{ done }} /
            {{ chosen.length }} 已检测 · {{ failures.length }} 异常 ·
            {{ chosen.length - done }} 未完成
            <div class="summary red" v-if="failures.length">
              <div v-for="msg in failures">{{ msg }}</div>
            </div></template
          >
        </div>
        <div v-else class="hint" :class="{ warn: op !== 'enable' }">
          <template v-if="op === 'delete'"
            >将永久删除所选{{
              kind
            }}及其鉴权信息，并断开相关连接。此操作无法撤销。</template
          >
          <template v-if="op === 'copy'"
            >将读取所选用户的明文密码，可选择连接格式后复制。</template
          >
          <template v-if="op === 'export'"
            >将下载含明文密码的文本文件，每行一个主机:端口:用户名:密码。协议和
            UDP 设置需在导入时另选。</template
          >
          <template v-if="op === 'disable'"
            >禁用后将断开相关连接，无法建立新连接。</template
          >
          <template v-if="op === 'enable'">确认启用所选{{ kind }}？</template>
          <template v-if="op === 'kick'"
            >断开所选用户的全部连接，用户仍可重新连接。</template
          >
          <template v-if="op === 'reset'"
            >清零所选用户的已用额度，历史流量统计保留。</template
          >
        </div>
      </fieldset>
      <div class="red" role="alert">{{ error }}</div>
      <footer>
        <button
          v-if="running && op === 'test'"
          type="button"
          :disabled="stop"
          @click="stop = true"
        >
          {{ stop ? "正在停止…" : "停止检测" }}
        </button>
        <button
          v-else-if="!finished"
          type="button"
          :disabled="running"
          @click="close"
        >
          取消
        </button>
        <button
          :disabled="running || (op === 'migrate' && !affected)"
          :class="op === 'delete' && !blocked ? 'danger' : 'primary'"
        >
          {{
            running
              ? "处理中…"
              : finished
                ? "完成"
                : blocked
                  ? "迁移关联用户"
                  : op === "test"
                    ? "开始检测"
                    : "确认" + names[op]
          }}
        </button>
      </footer>
    </form>
  </dialog>
</template>
<style scoped>
.bulk {
  background: #f0f3ff;
  border: 1px solid #dae0ff;
  border-radius: 10px;
  padding: 12px;
  gap: 8px;
  flex-wrap: wrap;
}
.bulk button {
  padding: 7px 11px;
  gap: 6px;
  font-size: 13px;
}
.bulk .link {
  color: #617196;
}
.more {
  position: relative;
}
.dropdown {
  position: absolute;
  z-index: 3;
  right: 0;
  top: calc(100% + 5px);
  background: white;
  padding: 5px;
  border: 1px solid #e3e8f3;
  border-radius: 10px;
  box-shadow: 0 6px 24px #12214620;
  width: 148px;
}
.dropdown button {
  width: 100%;
  border: 0;
  justify-content: flex-start;
}
dialog {
  width: min(94vw, 520px);
  max-height: 90dvh;
  border: none;
  border-radius: 16px;
  padding: 24px;
  color: inherit;
  box-shadow: 0 20px 70px #101f4126;
}
dialog::backdrop {
  background: #111c3755;
}
dialog p {
  margin: 8px 0 14px;
}
.summary {
  background: #f6f8fc;
  padding: 8px 14px;
  border-radius: 10px;
  max-height: 24vh;
  overflow: auto;
}
.summary div {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 5px 0;
  overflow-wrap: anywhere;
}
.tag {
  flex-shrink: 0;
}
.hint {
  margin: 16px 0;
  padding: 12px;
  background: #f5f7ff;
  border-radius: 8px;
  line-height: 1.7;
}
.warn {
  color: #9a500b;
  background: #fff5e5;
}
fieldset {
  border: none;
  margin: 0;
  padding: 0;
  min-width: 0;
}
dialog footer {
  display: flex;
  position: static;
  justify-content: flex-end;
  gap: 10px;
  margin-top: 18px;
  padding: 0;
}
dialog footer button {
  margin: 0;
  width: auto;
  height: auto;
}
.danger {
  color: white;
  background: #d73949;
}
progress {
  width: 100%;
  accent-color: #5061e9;
}
</style>
