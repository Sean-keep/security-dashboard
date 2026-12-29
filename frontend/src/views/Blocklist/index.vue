<template>
  <div class="blocklist-page">
    <div class="page-header">
      <h2>封堵台账</h2>
      <el-button type="primary" :icon="Plus" @click="manualVisible = true">手动封禁</el-button>
    </div>

    <el-alert
      v-if="loaded && !autoEnabled"
      type="info"
      :closable="false"
      show-icon
      class="mb-16"
      title="自动封堵当前关闭：规则 auto 模式不执行，manual 模式只生成待确认记录且确认会被拒（先开开关）。手动封禁不受影响，已封 IP 到期仍会自动解封。开关在系统设置 → 安全设置。"
    />

    <div class="stats-row">
      <el-card shadow="never" class="stat-card">
        <div class="stat-num">{{ activeCount }}</div>
        <div class="stat-label">生效中</div>
      </el-card>
      <el-card shadow="never" class="stat-card">
        <div class="stat-num warn">{{ pendingCount }}</div>
        <div class="stat-label">待确认封堵</div>
      </el-card>
      <el-card shadow="never" class="stat-card">
        <div class="stat-num danger">{{ failedCount }}</div>
        <div class="stat-label">封堵失败（可重试）</div>
      </el-card>
    </div>

    <el-card shadow="never">
      <div class="filter-row">
        <el-select v-model="filters.channel" placeholder="全部途径" clearable style="width:160px" @change="reload">
          <el-option label="Cloudflare" value="cloudflare" />
          <el-option label="GCP" value="gcp" />
        </el-select>
        <el-select v-model="filters.status" placeholder="全部状态" clearable style="width:160px" @change="reload">
          <el-option label="待确认" value="pending" />
          <el-option label="生效中" value="active" />
          <el-option label="已驳回" value="rejected" />
          <el-option label="已到期解封" value="expired" />
          <el-option label="已手动解封" value="removed" />
          <el-option label="失败" value="failed" />
        </el-select>
        <el-input
          v-model="filters.keyword"
          placeholder="搜索 IP"
          clearable
          style="width:200px"
          @keyup.enter="reload"
          @clear="reload"
        />
        <el-button @click="reload">查询</el-button>
        <el-button :loading="loading" @click="reload">刷新</el-button>
      </div>

      <el-table :data="rows" v-loading="loading" stripe>
        <el-table-column prop="ip" label="IP" width="160" />
        <el-table-column label="途径" width="170">
          <template #default="{ row }">
            <el-tag size="small" :type="row.channel === 'cloudflare' ? 'warning' : 'primary'">
              {{ row.channel === 'cloudflare' ? 'Cloudflare' : 'GCP' }}
            </el-tag>
            <div v-if="row.channel === 'cloudflare' && row.cf_zones && row.cf_zones.length"
              class="zone-names" :title="row.cf_zones.join('、')">
              {{ row.cf_zones.length }} 个域名：{{ row.cf_zones.join('、') }}
            </div>
          </template>
        </el-table-column>
        <el-table-column label="状态" width="120">
          <template #default="{ row }">
            <el-tag size="small" :type="statusType(row.status)">{{ statusLabel(row.status) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="source" label="来源" min-width="160" show-overflow-tooltip />
        <el-table-column prop="reason" label="原因" min-width="180" show-overflow-tooltip />
        <el-table-column prop="blocked_at" label="封堵时间" width="170" />
        <el-table-column label="到期时间" width="170">
          <template #default="{ row }">{{ row.expires_at || '永久' }}</template>
        </el-table-column>
        <el-table-column prop="operator" label="操作者" width="110" />
        <el-table-column label="错误" min-width="160" show-overflow-tooltip>
          <template #default="{ row }">
            <span v-if="row.error" class="danger">{{ row.error }}</span>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="200" fixed="right">
          <template #default="{ row }">
            <el-button
              v-if="row.status === 'active'"
              link type="primary" size="small"
              :loading="actingId === row.id"
              @click="unblock(row)"
            >解封</el-button>
            <el-button
              v-if="row.status === 'active'"
              link type="primary" size="small"
              :loading="actingId === row.id"
              @click="renew(row)"
            >续期24h</el-button>
            <el-button
              v-if="row.status === 'pending'"
              link type="danger" size="small"
              :loading="actingId === row.id"
              @click="confirm(row)"
            >确认封堵</el-button>
            <el-button
              v-if="row.status === 'pending'"
              link type="info" size="small"
              :loading="actingId === row.id"
              @click="reject(row)"
            >驳回</el-button>
            <el-button
              v-if="row.status === 'failed'"
              link type="danger" size="small"
              :loading="actingId === row.id"
              @click="retry(row)"
            >重试</el-button>
          </template>
        </el-table-column>
      </el-table>

      <el-pagination
        class="pager"
        layout="total, prev, pager, next"
        :total="total"
        :page-size="pageSize"
        :current-page="page"
        @current-change="onPage"
      />
    </el-card>

    <el-dialog v-model="manualVisible" title="手动封禁 IP" width="480px">
      <el-form label-width="100px">
        <el-form-item label="IP">
          <el-input v-model="manual.ip" placeholder="公网 IP，如 1.2.3.4" />
        </el-form-item>
        <el-form-item label="途径">
          <el-checkbox-group v-model="manual.channels">
            <el-checkbox value="cloudflare">Cloudflare</el-checkbox>
            <el-checkbox value="gcp">GCP</el-checkbox>
          </el-checkbox-group>
        </el-form-item>
        <el-form-item label="封禁时长">
          <el-input-number v-model="manual.duration_hours" :min="0" :max="8760" />
          <span class="form-hint">小时，0 = 永久</span>
        </el-form-item>
        <el-form-item label="原因">
          <el-input v-model="manual.reason" placeholder="可选" />
        </el-form-item>
      </el-form>
      <el-alert
        type="warning" :closable="false" show-icon
        title="内网/保留地址与白名单内 IP 会被拒绝。封禁立即在所选途径生效；Cloudflare 只封系统设置里配置的特定域名（可多个）。"
      />
      <template #footer>
        <el-button @click="manualVisible = false">取消</el-button>
        <el-button type="danger" :loading="manualSaving" @click="submitManual">确认封禁</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { onMounted, reactive, ref } from 'vue'
import { Plus } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus/es/components/message/index'
import { ElMessageBox } from 'element-plus/es/components/message-box/index'
import { blocklist } from '@/api'

const loading = ref(false)
const loaded = ref(false)
const rows = ref([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(50)
const activeCount = ref(0)
const failedCount = ref(0)
const pendingCount = ref(0)
const autoEnabled = ref(false)
const actingId = ref(null)
const filters = reactive({ channel: '', status: '', keyword: '' })

const manualVisible = ref(false)
const manualSaving = ref(false)
const manual = reactive({ ip: '', channels: ['cloudflare', 'gcp'], duration_hours: 24, reason: '' })

const statusLabel = (s) => ({ pending: '待确认', active: '生效中', expired: '已到期解封', removed: '已手动解封', rejected: '已驳回', failed: '失败' }[s] || s)
const statusType = (s) => ({ pending: 'warning', active: 'danger', expired: 'info', removed: 'info', rejected: 'info', failed: 'warning' }[s] || 'info')

const reload = async () => {
  loading.value = true
  try {
    const res = await blocklist.list({
      channel: filters.channel, status: filters.status,
      keyword: filters.keyword, page: page.value, page_size: pageSize.value
    })
    const data = res.data || {}
    rows.value = data.list || []
    total.value = data.total || 0
    activeCount.value = data.active_count || 0
    failedCount.value = data.failed_count || 0
    pendingCount.value = data.pending_count || 0
    autoEnabled.value = !!data.auto_block_enabled
    loaded.value = true
  } catch (e) {
    ElMessage.error(e.message || '加载封堵台账失败')
  } finally {
    loading.value = false
  }
}

const onPage = (p) => { page.value = p; reload() }

const act = async (row, fn, okMsg) => {
  actingId.value = row.id
  try {
    const res = await fn(row.id)
    ElMessage.success(res.msg || okMsg)
    await reload()
  } catch (e) {
    ElMessage.error(e.message || '操作失败')
    await reload()
  } finally {
    actingId.value = null
  }
}

const unblock = async (row) => {
  try {
    await ElMessageBox.confirm(`解封 ${row.ip}（${row.channel === 'cloudflare' ? 'Cloudflare' : 'GCP'}）？`,
      '解封确认', { type: 'warning' })
  } catch { return }
  act(row, (id) => blocklist.unblock(id), '已解封')
}
const renew = (row) => act(row, (id) => blocklist.renew(id, 24), '已续期')
const retry = (row) => act(row, (id) => blocklist.retry(id), '封堵成功')
const confirm = async (row) => {
  try {
    await ElMessageBox.confirm(
      `确认封堵 ${row.ip}（${row.channel === 'cloudflare' ? 'Cloudflare' : 'GCP'}）？将立即在该途径生效。`,
      '确认封堵', { type: 'warning' })
  } catch { return }
  act(row, (id) => blocklist.confirm(id), '已封堵')
}
const reject = (row) => act(row, (id) => blocklist.reject(id), '已驳回')

const submitManual = async () => {
  if (!manual.ip.trim()) { ElMessage.warning('请填写 IP'); return }
  if (!manual.channels.length) { ElMessage.warning('至少选择一个途径'); return }
  manualSaving.value = true
  try {
    const res = await blocklist.block({
      ip: manual.ip.trim(),
      channels: manual.channels,
      duration_hours: manual.duration_hours || null,
      reason: manual.reason
    })
    ElMessage.success(res.msg || '封堵完成')
    manualVisible.value = false
    manual.ip = ''
    manual.reason = ''
    await reload()
  } catch (e) {
    ElMessage.error(e.message || '封禁失败')
    await reload()
  } finally {
    manualSaving.value = false
  }
}

onMounted(reload)
</script>

<style lang="scss" scoped>
.page-header {
  display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px;
  h2 { margin: 0; font-size: 20px; }
}
.mb-16 { margin-bottom: 16px; }
.stats-row { display: flex; gap: 16px; margin-bottom: 16px; }
.stat-card { min-width: 180px; }
.stat-num { font-size: 28px; font-weight: 700; }
.stat-label { color: var(--el-text-color-secondary); font-size: 13px; margin-top: 4px; }
.danger { color: var(--el-color-danger); }
.zone-names { font-size: 12px; color: var(--el-text-color-secondary); margin-top: 4px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.warn { color: var(--el-color-warning); }
.filter-row { display: flex; gap: 12px; margin-bottom: 16px; flex-wrap: wrap; }
.pager { margin-top: 16px; justify-content: flex-end; }
.form-hint { margin-left: 12px; font-size: 12px; color: var(--el-text-color-secondary); }
</style>
