<script setup lang="ts">
import { computed, ref } from "vue";
import { X, ListPlus } from "lucide-vue-next";

const props = defineProps<{
  providers: { ID: number; Name: string }[];
  request: (action: string, data: any) => Promise<any>;
}>();
const emit = defineEmits(["close", "refresh"]);
const text = ref(""),
  providerID = ref(0),
  expires = ref(""),
  protocol = ref("SOCKS5"),
  udp = ref(false),
  running = ref(false),
  stop = ref(false);
type Row = { number: number; status: string; detail: string; name?: string };
const rows = ref<Row[]>([]);
const lines = computed(() =>
  text.value
    .split(/\r?\n/)
    .map((line, i) => ({ line: line.trim(), number: i + 1 }))
    .filter((x) => x.line),
);
const completed = computed(
  () => rows.value.filter((x) => !["等待", "检测中"].includes(x.status)).length,
);
function count(s: string) {
  return rows.value.filter((r) => r.status === s).length;
}
function close() {
  if (!running.value) emit("close");
}
async function submit() {
  if (running.value || !lines.value.length) return;
  const queue = lines.value;
  rows.value = queue.map((x) => ({
    number: x.number,
    status: "等待",
    detail: "",
  }));
  running.value = true;
  stop.value = false;
  const node = {
    ProviderID: providerID.value,
    Expires: expires.value,
    Protocol: protocol.value,
    UDP: protocol.value === "SOCKS5" && udp.value,
  };
  text.value = "";
  const seen = new Map<string, number>();
  let cursor = 0;
  async function worker() {
    while (!stop.value && cursor < queue.length) {
      const i = cursor++,
        row = rows.value[i];
      const fields = queue[i].line.match(
        /^(\[[^\]]+\]|[^:]+):(\d+):([^:]+):.+$/,
      );
      if (fields) {
        const key = JSON.stringify([
          fields[1].toLowerCase(),
          Number(fields[2]),
          fields[3],
        ]);
        const first = seen.get(key);
        if (first) {
          row.status = "未导入";
          row.detail = "与第 " + first + " 行重复，已跳过";
          queue[i].line = "";
          continue;
        }
        seen.set(key, row.number);
      }
      row.status = "检测中";
      try {
        const n = await props.request("importNode", {
          Line: queue[i].line,
          Node: node,
        });
        row.name = n.Name;
        row.status = n.CheckError ? "已禁用" : "已新增";
        row.detail =
          n.CheckError || [n.ExitIP, n.Country || "国家未知"].join(" · ");
      } catch (e: any) {
        row.status = "未导入";
        row.detail = e.message;
      } finally {
        queue[i].line = "";
      }
    }
  }
  await Promise.all(Array.from({ length: 4 }, worker));
  for (const row of rows.value)
    if (row.status === "等待") row.status = "已取消";
  running.value = false;
  emit("refresh");
}
</script>
<template>
  <div class="overlay" @click.self="close">
    <section class="drawer batch" role="dialog" aria-label="批量新增上游代理">
      <div class="row">
        <h3>批量新增上游代理</h3>
        <span class="grow" /><button
          :disabled="running"
          aria-label="关闭"
          @click="close"
        >
          <X />
        </button>
      </div>
      <form v-if="!rows.length" @submit.prevent="submit">
        <label
          >代理供应商<select v-model="providerID">
            <option :value="0">未关联</option>
            <option v-for="p in providers" :value="p.ID">{{ p.Name }}</option>
          </select></label
        >
        <label>到期日期（可选）<input v-model="expires" type="date" min="0001-01-01" max="9999-12-31" /></label>
        <small>本批节点共用，仅作提醒，不影响启用状态。</small>
        <label
          >代理协议<select v-model="protocol">
            <option>SOCKS5</option>
            <option value="HTTP">HTTP CONNECT</option>
          </select></label
        >
        <label v-if="protocol === 'SOCKS5'"
          ><input type="checkbox" v-model="udp" /> 支持 UDP</label
        >
        <label for="entries">主机:端口:用户名:密码</label>
        <small
          >每行一个，空行自动忽略，无认证请用
          主机:端口::。节点名称按主机和端口生成。</small
        >
        <textarea
          id="entries"
          v-model="text"
          autocomplete="off"
          spellcheck="false"
          placeholder="proxy1.example.com:1080:alice:password&#10;proxy2.example.com:1080:bob:password"
          required
        ></textarea>
        <small
          >共 {{ lines.length }} 条 ·
          同协议、主机、端口及用户名的节点将跳过。</small
        >
        <p>
          通过各节点访问 IP2Location，记录出口 IP
          和国家。检测失败的节点将保存为禁用，格式错误的行不会保存。
        </p>
        <button class="primary" :disabled="!lines.length">
          <ListPlus />检测并新增{{
            lines.length ? " " + lines.length + " 个节点" : ""
          }}
        </button>
      </form>
      <template v-else>
        <h4>
          {{ running ? "正在检测出口" : "导入结束" }} · {{ completed }} /
          {{ rows.length }}
        </h4>
        <progress :value="completed" :max="rows.length" />
        <p>
          已新增 {{ count("已新增") }}　已禁用 {{ count("已禁用") }}　未导入
          {{ count("未导入") }}　已取消 {{ count("已取消") }}
        </p>
        <div class="row">
          <button v-if="running" @click="stop = true" :disabled="stop">
            {{ stop ? "等待当前检测完成" : "停止后续任务" }}</button><template
            v-else
            ><button @click="rows = []">继续导入</button
            ><button class="primary" @click="close">完成</button></template
          >
        </div>
        <div v-for="r in rows" :key="r.number" class="line">
          <span>第 {{ r.number }} 行</span>
          <div class="grow">
            {{ r.name }}<small>{{ r.detail }}</small>
          </div>
          <span class="tag" :class="{ off: r.status !== '已新增' }">{{
            r.status
          }}</span>
        </div>
      </template>
    </section>
  </div>
</template>
<style scoped>
.batch {
  width: min(100%, 560px);
}
textarea {
  display: block;
  width: 100%;
  box-sizing: border-box;
  padding: 14px;
  margin: 12px 0;
  min-height: 240px;
  resize: vertical;
  border: 1px solid #d9e0ee;
  border-radius: 10px;
  outline-color: #5263ee;
  font: 14px/1.9 monospace;
  white-space: pre;
  overflow: auto;
}
progress {
  width: 100%;
  accent-color: #5263ee;
}
.line div {
  min-width: 0;
  overflow-wrap: anywhere;
}
.line span {
  flex-shrink: 0;
}
</style>
