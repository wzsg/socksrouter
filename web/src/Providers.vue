<script setup lang="ts">
import { computed, ref } from "vue";
import { Plus, Eye, EyeOff, Search, X, ExternalLink } from "lucide-vue-next";
type Provider = {
  ID: number;
  Name: string;
  Website: string;
  Account: string;
  Note: string;
  HasPassword: boolean;
};
const props = defineProps<{
  items: Provider[];
  nodes: any[];
  request: (action: string, data: any) => Promise<any>;
}>();
const emit = defineEmits(["refresh", "notice", "nodes"]);
const query = ref(""),
  editing = ref<Provider | null>(null),
  busy = ref(false),
  password = ref(""),
  clear = ref(false),
  show = ref(false);
const revealed = ref<{ id: number; value: string } | null>(null);
const rows = computed(() =>
  props.items.filter((p) =>
    [p.Name, p.Website, p.Account, p.Note]
      .join(" ")
      .toLowerCase()
      .includes(query.value.trim().toLowerCase()),
  ),
);
function linked(id: number) {
  return props.nodes.filter((n) => n.ProviderID === id).length;
}
function close() {
  editing.value = null;
  password.value = "";
  clear.value = false;
  show.value = false;
  revealed.value = null;
}
function open(row?: Provider) {
  close();
  editing.value = row
    ? { ...row }
    : {
        ID: 0,
        Name: "",
        Website: "",
        Account: "",
        Note: "",
        HasPassword: false,
      };
}
async function perform(fn: () => Promise<void>) {
  if (busy.value) return;
  busy.value = true;
  try {
    await fn();
  } catch (e: any) {
    emit("notice", e.message);
  } finally {
    busy.value = false;
  }
}
function toggle(p: Provider) {
  if (revealed.value?.id === p.ID) {
    revealed.value = null;
    return;
  }
  perform(async () => {
    revealed.value = {
      id: p.ID,
      value: await props.request("providerPassword", { ID: p.ID }),
    };
  });
}
function save() {
  perform(async () => {
    await props.request("provider", {
      Provider: editing.value,
      Password: clear.value ? "" : password.value,
      Clear: clear.value,
    });
    close();
    emit("refresh");
    emit("notice", "供应商已保存");
  });
}
function remove(p: Provider) {
  if (linked(p.ID)) return emit("notice", "请先解除或更改关联节点的供应商");
  if (!confirm("确定删除供应商 " + p.Name + "？")) return;
  perform(async () => {
    await props.request("deleteProvider", { ID: p.ID });
    close();
    emit("refresh");
    emit("notice", "供应商已删除");
  });
}
</script>
<template>
  <section>
    <div class="row">
      <Search /><input
        placeholder="搜索供应商、网址、账号或备注"
        v-model="query"
      /><small>共 {{ rows.length }} 条</small><span class="grow" /><button
        class="primary"
        :disabled="busy"
        @click="open()"
      >
        <Plus />新增供应商
      </button>
    </div>
    <table>
      <thead>
        <tr>
          <th
            v-for="h in [
              '名称',
              '网址',
              '账号',
              '密码',
              '备注',
              '关联节点',
              '操作',
            ]"
          >
            {{ h }}
          </th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="p in rows" :key="p.ID">
          <td>
            <b>{{ p.Name }}</b>
          </td>
          <td>
            <a :href="p.Website" target="_blank" rel="noopener noreferrer"
              >{{ p.Website }} <ExternalLink :size="13"
            /></a>
          </td>
          <td>{{ p.Account || "—" }}</td>
          <td>
            <template v-if="p.HasPassword"
              ><span class="secret">{{
                revealed?.id === p.ID ? revealed.value : "••••••••"
              }}</span
              ><button
                class="link"
                :aria-label="revealed?.id === p.ID ? '隐藏密码' : '查看密码'"
                :disabled="busy"
                @click="toggle(p)"
              >
                <component
                  :is="revealed?.id === p.ID ? EyeOff : Eye"
                /></button></template
            ><template v-else>—</template>
          </td>
          <td class="note">{{ p.Note || "—" }}</td>
          <td>
            <button class="link" @click="emit('nodes', p.ID)">
              {{ linked(p.ID) }} 个节点
            </button>
          </td>
          <td>
            <button class="link" @click="open(p)" :disabled="busy">编辑</button
            ><button class="link red" :disabled="busy" @click="remove(p)">
              删除
            </button>
          </td>
        </tr>
      </tbody>
    </table>
    <p class="empty" v-if="!rows.length">
      {{ query ? "没有匹配的供应商" : "暂无供应商，点击“新增供应商”添加" }}
    </p>
    <Teleport to="body">
      <div
        v-if="editing"
        class="overlay"
        @click.self="!busy && close()"
        @keydown.esc="!busy && close()"
      >
        <form class="drawer" @submit.prevent="save">
          <div class="row">
            <h3>{{ editing.ID ? "编辑" : "新增" }}供应商</h3>
            <span class="grow" /><button
              type="button"
              :disabled="busy"
              aria-label="关闭"
              @click="close"
            >
              <X />
            </button>
          </div>
          <label
            >名称 <span class="red">*</span
            ><input
              required
              v-model.trim="editing.Name"
              placeholder="供应商名称"
          /></label>
          <label
            >网址 <span class="red">*</span
            ><input
              required
              v-model.trim="editing.Website"
              placeholder="https://example.com"
              inputmode="url"
          /></label>
          <label
            >账号<input
              v-model.trim="editing.Account"
              autocomplete="off"
              placeholder="选填"
          /></label>
          <label
            >密码
            <div class="field">
              <input
                :type="show ? 'text' : 'password'"
                autocomplete="new-password"
                v-model="password"
                :disabled="clear"
                :placeholder="editing.HasPassword ? '留空保持原密码' : '选填'"
              /><button
                type="button"
                class="link"
                :aria-label="show ? '隐藏密码' : '显示密码'"
                @click="show = !show"
              >
                <component :is="show ? EyeOff : Eye" />
              </button></div
          ></label>
          <label v-if="editing.HasPassword"
            ><input type="checkbox" v-model="clear" /> 清除已保存的密码</label
          >
          <label
            >备注<textarea v-model="editing.Note" rows="4" placeholder="选填" />
          </label>
          <small>供应商账号和密码仅用于记录，不参与代理节点认证。</small>
          <button class="primary" :disabled="busy">保存</button>
        </form>
      </div>
    </Teleport>
  </section>
</template>
<style scoped>
a {
  color: #485be4;
  text-decoration: none;
  overflow-wrap: anywhere;
  white-space: normal;
}
a:hover {
  text-decoration: underline;
}
.note,
.secret {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  max-width: 240px;
}
.secret {
  display: inline-block;
  vertical-align: middle;
}
textarea {
  display: block;
  box-sizing: border-box;
  margin-top: 8px;
  resize: vertical;
  width: 100%;
  border: 1px solid #dae1ed;
  border-radius: 9px;
  padding: 10px 13px;
  outline-color: #5363ed;
  font: inherit;
  font-weight: 400;
}
.row input {
  width: 260px;
}
</style>
