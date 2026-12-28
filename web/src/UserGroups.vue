<script setup lang="ts">
import { computed, ref } from "vue";
import { FolderKanban, Plus, X } from "lucide-vue-next";
type Group = { ID: number; Name: string };
const props = defineProps<{
  groups: Group[];
  users: { GroupID: number }[];
  request: (action: string, data: any) => Promise<any>;
}>();
const emit = defineEmits(["refresh", "filter"]);
const dialog = ref<HTMLDialogElement>(),
  name = ref(""),
  editing = ref(0),
  busy = ref(false),
  error = ref("");
const counts = computed(() => {
  const result = new Map<number, number>();
  for (const u of props.users)
    result.set(u.GroupID, (result.get(u.GroupID) || 0) + 1);
  return result;
});
function edit(group?: Group) {
  editing.value = group?.ID || 0;
  name.value = group?.Name || "";
  error.value = "";
}
function filter(id: number) {
  emit("filter", id);
  dialog.value?.close();
}
async function save(remove?: Group) {
  if (busy.value) return;
  if (
    remove &&
    !confirm(
      "删除分组「" +
        remove.Name +
        "」？其中 " +
        (counts.value.get(remove.ID) || 0) +
        " 个用户将移至未分组，用户账号将保留。",
    )
  )
    return;
  busy.value = true;
  error.value = "";
  try {
    await props.request(
      remove ? "deleteGroup" : "group",
      remove ? { ID: remove.ID } : { ID: editing.value, Name: name.value },
    );
    if (!remove || editing.value === remove.ID) edit();
    emit("refresh");
  } catch (e: any) {
    error.value = e.message;
  } finally {
    busy.value = false;
  }
}
</script>
<template>
  <button
    @click="
      edit();
      dialog?.showModal();
    "
  >
    <FolderKanban />管理分组
  </button>
  <dialog ref="dialog" aria-label="用户分组">
    <div class="row">
      <h3>用户分组</h3>
      <span class="grow" /><button
        class="link"
        aria-label="关闭"
        @click="dialog?.close()"
      >
        <X />
      </button>
    </div>
    <form class="row" @submit.prevent="save()">
      <input
        v-model.trim="name"
        required
        aria-label="分组名称"
        placeholder="输入分组名称"
        :disabled="busy"
      />
      <button class="primary" :disabled="busy || !name">
        <Plus v-if="!editing" />{{ editing ? "保存名称" : "新增分组" }}
      </button>
      <button type="button" v-if="editing" @click="edit()">取消</button>
    </form>
    <div class="red" role="alert">{{ error }}</div>
    <small>点击分组名称查看成员。删除分组会保留用户。</small>
    <div
      v-for="g in [{ ID: 0, Name: '未分组' }, ...groups]"
      :key="g.ID"
      class="line"
    >
      <button class="link group" @click="filter(g.ID)">{{ g.Name }}</button>
      <small>{{ counts.get(g.ID) || 0 }} 人</small><span class="grow" />
      <template v-if="g.ID">
        <button class="link" :disabled="busy" @click="edit(g)">重命名</button>
        <button class="link red" :disabled="busy" @click="save(g)">删除</button>
      </template>
    </div>
  </dialog>
</template>
<style scoped>
dialog {
  width: min(94vw, 540px);
  max-height: 85dvh;
  border: 0;
  border-radius: 15px;
  padding: 24px;
  color: inherit;
  box-shadow: 0 20px 70px #101f4126;
}
dialog::backdrop {
  background: #111c3755;
}
form.row {
  margin: 16px 0;
}
input {
  min-width: 120px;
  flex: 1;
}
form .primary {
  margin: 0;
  width: auto;
  height: auto;
}
.group {
  min-width: 0;
  text-align: left;
  overflow-wrap: anywhere;
}
.line > :not(.group) {
  flex-shrink: 0;
}
</style>
