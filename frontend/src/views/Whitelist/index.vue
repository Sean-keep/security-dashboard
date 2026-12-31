<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h2>封堵白名单</h2>
        <div class="page-sub">白名单内 IP/CIDR 永远不被封堵（自动与手动都拦截）。请把平台出口 IP 与办公网段加进来。</div>
      </div>
      <div class="header-actions">
        <el-button v-if="canWrite" :loading="syncing" @click="syncLegacy">迁移旧白名单</el-button>
        <el-button v-if="canWrite" type="primary" :icon="Plus" @click="dialogVisible = true">添加白名单</el-button>
      </div>
    </div>

    <el-card shadow="never">
      <el-table :data="rows" v-loading="loading" stripe>
        <el-table-column prop="value" label="IP / CIDR" min-width="180" />
        <el-table-column prop="reason" label="原因" min-width="200" show-overflow-tooltip />
        <el-table-column label="状态" width="120">
          <template #default="{ row }">
            <el-tag v-if="row.expired" type="info" effect="light">已过期</el-tag>
            <el-tag v-else-if="row.enabled" type="success" effect="light">生效中</el-tag>
            <el-tag v-else type="warning" effect="light">已停用</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="到期时间" width="180">
          <template #default="{ row }">{{ row.expires_at || '永久' }}</template>
        </el-table-column>
        <el-table-column prop="created_by" label="添加人" width="120" />
        <el-table-column prop="created_at" label="添加时间" width="180" />
        <el-table-column label="操作" width="180" fixed="right">
          <template #default="{ row }">
            <el-button v-if="canWrite" link type="primary" @click="toggle(row)">{{ row.enabled ? '停用' : '启用' }}</el-button>
            <el-button v-if="canWrite" link type="danger" @click="remove(row)">删除</el-button>
          </template>
        </el-table-column>
        <template #empty>暂无白名单条目。旧设置页文本白名单仍兼容生效，可点「迁移旧白名单」同步进来。</template>
      </el-table>
    </el-card>

    <el-dialog v-model="dialogVisible" title="添加白名单" width="480px">
      <el-form label-width="90px">
        <el-form-item label="IP / CIDR">
          <el-input v-model="form.value" placeholder="如 1.2.3.4 或 10.0.0.0/8" />
        </el-form-item>
        <el-form-item label="原因">
          <el-input v-model="form.reason" placeholder="如 办公网段 / 平台出口 IP" />
        </el-form-item>
        <el-form-item label="到期时间">
          <el-date-picker v-model="form.expires_at" type="datetime"
            value-format="YYYY-MM-DD HH:mm:ss" placeholder="不填 = 永久" style="width:100%" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="create">添加</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { useUserStore } from '@/store/user'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus } from '@element-plus/icons-vue'
import { whitelist } from '@/api'

const canWrite = computed(() => useUserStore().hasPerm('block_ip'))
const rows = ref([])
const loading = ref(false)
const saving = ref(false)
const syncing = ref(false)
const dialogVisible = ref(false)
const form = reactive({ value: '', reason: '', expires_at: '' })

async function reload() {
  loading.value = true
  try {
    const res = await whitelist.list()
    rows.value = res.data.list || []
  } catch (e) {
    if (!e?._shown) ElMessage.error(e.message || '加载失败')
  } finally {
    loading.value = false
  }
}

async function create() {
  if (!form.value.trim()) return ElMessage.warning('请填写 IP/CIDR')
  saving.value = true
  try {
    const res = await whitelist.create({
      value: form.value.trim(), reason: form.reason,
      expires_at: form.expires_at || null,
    })
    ElMessage.success(res.msg || '已添加')
    dialogVisible.value = false
    form.value = ''; form.reason = ''; form.expires_at = ''
    await reload()
  } catch (e) {
    if (!e?._shown) ElMessage.error(e.message || '添加失败')
  } finally {
    saving.value = false
  }
}

async function toggle(row) {
  if (row.enabled) {
    // 停用 = 该 IP/CIDR 立刻可被封堵，必须确认（启用不拦）
    try {
      await ElMessageBox.confirm(
        `停用后 ${row.value} 将可被封堵（自动与手动都不再拦截），确认停用？`,
        '停用白名单', { type: 'warning', confirmButtonText: '停用', cancelButtonText: '取消' })
    } catch { return }
  }
  try {
    await whitelist.update(row.id, { enabled: !row.enabled })
    row.enabled = !row.enabled
    ElMessage.success(row.enabled ? '已启用' : '已停用')
  } catch (e) {
    if (!e?._shown) ElMessage.error(e.message || '操作失败')
  }
}

async function remove(row) {
  try {
    await ElMessageBox.confirm(
      `删除后 ${row.value} 将可被封堵，确认删除？`, '删除白名单',
      { type: 'warning', confirmButtonText: '删除', cancelButtonText: '取消' })
  } catch { return }
  try {
    const res = await whitelist.remove(row.id)
    ElMessage.success(res.msg || '已删除')
    await reload()
  } catch (e) {
    if (!e?._shown) ElMessage.error(e.message || '删除失败')
  }
}

async function syncLegacy() {
  syncing.value = true
  try {
    const res = await whitelist.syncLegacy()
    ElMessage.success(res.msg || '迁移完成')
    await reload()
  } catch (e) {
    if (!e?._shown) ElMessage.error(e.message || '迁移失败')
  } finally {
    syncing.value = false
  }
}

onMounted(reload)
</script>

<style lang="scss" scoped>
.page { width: 100%; }
.page-header { display: flex; align-items: flex-start; gap: 16px; margin-bottom: 16px; }
.page-header h2 { margin: 0 0 4px; font-size: 20px; }
.page-sub { color: var(--el-text-color-secondary); font-size: 13px; line-height: 1.6; }
.header-actions { margin-left: auto; display: flex; gap: 10px; flex-shrink: 0; }
</style>
