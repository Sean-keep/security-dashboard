<template>
  <div class="blocklist-page">
    <div class="page-header">
      <div>
        <h2>封堵列表</h2>
        <div class="page-sub">Cloudflare 按攻击域名 / GCP / 脚本三渠道统一列表；窗口按封堵/记录时间（今天/昨天/近7天/全部），已解封按解封时间、到期按到期时间，逾期未解单独明示</div>
      </div>
      <div class="header-actions">
        <el-button v-if="canBlock" @click="openJobs">
          批量封堵记录<span v-if="runningJobs" class="jobs-badge">{{ runningJobs }} 执行中</span>
        </el-button>
        <el-button v-if="canBlock" type="primary" :icon="Plus" @click="manualVisible = true">手动封堵</el-button>
      </div>
    </div>

    <el-alert
      v-if="loaded && !autoEnabled"
      type="info"
      :closable="false"
      show-icon
      class="mb-16"
      title="Cloudflare/GCP 自动封堵当前关闭：规则 auto 模式不执行 CF/GCP，manual 待确认记录确认 CF/GCP 会被拒（先开开关）；脚本渠道受脚本执行开关控制。手动封堵不受影响，已封 IP 到期仍会自动解封。开关在系统设置 → 安全设置。"
    />

    <div class="stats-row">
      <el-card shadow="never" class="stat-card clickable" @click="filterByStatus('pending')">
        <div class="stat-num warn">{{ pendingCount }}</div>
        <div class="stat-label">待确认（{{ windowLabel }}）</div>
      </el-card>
      <el-card shadow="never" class="stat-card clickable" @click="filterByStatus('active')">
        <div class="stat-num">{{ activeCount }}</div>
        <div class="stat-label">封堵中（{{ windowLabel }}）</div>
      </el-card>
      <el-card shadow="never" class="stat-card clickable" @click="filterByStatus('failed')">
        <div class="stat-num danger">{{ failedCount }}</div>
        <div class="stat-label">失败（{{ windowLabel }}，可重试）</div>
      </el-card>
      <el-card shadow="never" class="stat-card">
        <div class="stat-num">{{ expiringTodayCount }}</div>
        <div class="stat-label">{{ window === 'all' ? '今日到期' : windowLabel + '到期' }}<span v-if="overdueCount" class="danger"> · 逾期未解 {{ overdueCount }}</span></div>
      </el-card>
      <el-card shadow="never" class="stat-card clickable" @click="filterByStatus('expired')">
        <div class="stat-num muted">{{ releasedCount }}</div>
        <div class="stat-label">已解封（{{ window === 'all' ? '全部' : windowLabel + '解封' }}）</div>
      </el-card>
    </div>

    <el-dialog v-if="canBlock" v-model="jobsVisible" title="批量封堵记录" width="min(1180px, 96vw)">
      <div class="jobs-header">
        <span class="page-sub">IP 列是本批全部目标 IP；点行首展开看逐条结果（每页 10 个）；排队中可取消，运行中在 IP 之间停下</span>
        <el-button link type="primary" :loading="jobsLoading" @click="loadJobs">刷新记录</el-button>
      </div>
      <el-table :data="batchJobs" v-loading="jobsLoading" stripe size="small" class="jobs-table" @expand-change="onJobExpand">
        <template #empty>
          <el-empty description="暂无批量封堵记录" :image-size="60" />
        </template>
        <el-table-column type="expand">
          <template #default="{ row }">
            <div class="expand-box">
              <div v-if="row.error">{{ row.error }}</div>
              <template v-if="jobResults[row.job_id]">
                <el-table :data="pagedJobResults(row.job_id)" stripe size="small" class="job-results-table">
                  <el-table-column label="IP" width="175">
                    <template #default="{ row: r }"><span class="ip-text" :class="{ ipv6: r.ip && r.ip.includes(':') }">{{ r.ip }}</span></template>
                  </el-table-column>
                  <el-table-column label="攻击域名" min-width="185">
                    <template #default="{ row: r }"><span class="wrap-text">{{ r.domain || '-' }}</span></template>
                  </el-table-column>
                  <el-table-column label="渠道" width="108">
                    <template #default="{ row: r }">{{ channelLabel(r.channel) }}</template>
                  </el-table-column>
                  <el-table-column label="状态" width="112">
                    <template #default="{ row: r }">
                      <el-tag size="small" :type="jobResultStatusType(r.status)">{{ jobResultStatusLabel(r.status) }}</el-tag>
                    </template>
                  </el-table-column>
                  <el-table-column label="结果" min-width="245">
                    <template #default="{ row: r }"><span class="wrap-text">{{ r.message }}</span></template>
                  </el-table-column>
                </el-table>
                <el-pagination class="pager" layout="total, prev, pager, next"
                  :total="(jobResults[row.job_id] || []).length" :page-size="10"
                  :current-page="jobResultPages[row.job_id] || 1"
                  @current-change="(pg) => { jobResultPages[row.job_id] = pg }" />
              </template>
              <el-button v-else link type="primary"
                size="small" @click="loadJobResults(row)">逐条结果加载中，点此重试</el-button>
            </div>
          </template>
        </el-table-column>
        <el-table-column label="记录" width="86">
          <template #default="{ row }"><span class="ip-text">{{ row.job_id.slice(0, 8) }}</span></template>
        </el-table-column>
        <el-table-column label="IP" min-width="185">
          <template #default="{ row }">
            <template v-if="row.ips && row.ips.length">
              <div v-for="ip in row.ips" :key="ip" class="job-ip ip-text" :class="{ ipv6: ip.includes(':') }">{{ ip }}</div>
            </template>
            <span v-else class="sub-text">-</span>
          </template>
        </el-table-column>
        <el-table-column label="状态" width="112">
          <template #default="{ row }">
            <el-tag size="small" :type="jobStatusType(row.status)" class="nowrap-tag">{{ jobStatusLabel(row.status) }}</el-tag>
            <span v-if="row.cancel_requested && row.status === 'running'" class="sub-text">已请求取消</span>
          </template>
        </el-table-column>
        <el-table-column label="进度" min-width="185">
          <template #default="{ row }">
            <el-progress :percentage="row.progress_percent || 0" />
            <span class="sub-text">{{ row.completed_targets }}/{{ row.total_targets }} 个 IP ·
              成功 {{ row.summary?.active || 0 }} / 失败 {{ row.summary?.failed || 0 }} /
              待确认 {{ row.summary?.pending || 0 }} / 跳过 {{ row.summary?.skipped || 0 }}</span>
          </template>
        </el-table-column>
        <el-table-column label="操作者" width="82">
          <template #default="{ row }"><span class="wrap-text">{{ row.operator || '-' }}</span></template>
        </el-table-column>
        <el-table-column label="提交时间" width="155">
          <template #default="{ row }"><span class="time-text">{{ row.created_at || '-' }}</span></template>
        </el-table-column>
        <el-table-column label="完成时间" width="155">
          <template #default="{ row }"><span class="time-text">{{ row.finished_at || '-' }}</span></template>
        </el-table-column>
        <el-table-column label="操作" width="64" fixed="right">
          <template #default="{ row }">
            <el-button v-if="['queued', 'running'].includes(row.status)"
              link type="warning" size="small"
              :loading="cancellingJobId === row.job_id"
              @click="cancelJob(row)">取消</el-button>
          </template>
        </el-table-column>
      </el-table>
    </el-dialog>

    <el-card shadow="never">
      <div class="filter-row">
        <el-radio-group v-model="window" @change="onWindowChange">
          <el-radio-button value="today">今天</el-radio-button>
          <el-radio-button value="yesterday">昨天</el-radio-button>
          <el-radio-button value="7d">近7天</el-radio-button>
          <el-radio-button value="all">全部</el-radio-button>
        </el-radio-group>
        <el-select v-model="filters.status" placeholder="全部状态" clearable style="width:160px" @change="reload">
          <el-option label="待确认" value="pending" />
          <el-option label="封堵中" value="active" />
          <el-option label="失败" value="failed" />
          <el-option label="已驳回" value="rejected" />
          <el-option label="已到期解封" value="expired" />
          <el-option label="已手动解封" value="removed" />
        </el-select>
        <el-select v-model="filters.channel" placeholder="全部渠道" clearable style="width:170px" @change="reload">
          <el-option label="Cloudflare" value="cloudflare" />
          <el-option label="GCP" value="gcp" />
          <el-option label="脚本" value="script" />
        </el-select>
        <el-select v-model="filters.domain" placeholder="攻击域名" clearable filterable
          allow-create default-first-option style="width:210px" @change="reload">
          <el-option v-for="d in cfDomains" :key="d" :label="d" :value="d" />
        </el-select>
        <el-input
          v-model="filters.keyword"
          placeholder="搜索 IP"
          clearable
          style="width:190px"
          @keyup.enter="reload"
          @clear="reload"
        />
        <el-button type="primary" @click="reload">查询</el-button>
        <el-button :loading="exporting" @click="exportCsv">导出</el-button>
        <el-button :loading="loading" @click="reload">刷新</el-button>
        <el-button v-if="hasFilter" @click="resetFilters">重置</el-button>
      </div>

      <el-table :data="rows" v-loading="loading" stripe class="ledger-table">
        <template #empty>
          <el-empty description="暂无封堵记录。规则命中封堵、地址列表点「封堵」或上方「手动封堵」后，记录会出现在这里。" />
        </template>
        <el-table-column type="expand">
          <template #default="{ row }">
            <div class="expand-box">
              <div v-if="row.error"><strong>失败/提示原因：</strong>{{ row.error }}</div>
              <div v-if="row.verify_status">
                <strong>回查：</strong>{{ verifyLabel(row.verify_status) }}
                <span v-if="row.last_checked_at">（{{ row.last_checked_at }}）</span>
                <span v-if="row.verify_error">— {{ row.verify_error }}</span>
              </div>
              <div v-if="row.cf_landing"><strong>封堵落点：</strong>{{ row.cf_landing }}（CF 后台该域名 Security → WAF → Custom rules 核对）</div>
              <div v-if="row.reason"><strong>原因：</strong>{{ row.reason }}</div>
              <div v-if="row.script && row.script.output">
                <strong>脚本输出：</strong>{{ row.script.output }}
              </div>
              <div v-if="!row.error && !row.reason && !row.cf_landing">无更多详情</div>
            </div>
          </template>
        </el-table-column>
        <el-table-column prop="ip" label="IP" width="150">
          <template #default="{ row }"><span class="ip-text" :class="{ ipv6: row.ip && row.ip.includes(':') }">{{ row.ip }}</span></template>
        </el-table-column>
        <el-table-column label="攻击域名" min-width="135">
          <template #default="{ row }"><span class="wrap-text">{{ row.domain || '-' }}</span></template>
        </el-table-column>
        <el-table-column label="渠道" width="112">
          <template #default="{ row }">
            <el-tag size="small" :type="channelType(row.channel)">
              {{ channelLabel(row.channel) }}
            </el-tag>
            <div v-if="row.channel === 'script' && row.script && row.script.script_name"
              class="sub-text" :title="row.script.output || ''">
              {{ row.script.script_name }}<span v-if="row.script.exit_code !== undefined && row.script.exit_code !== null">（exit {{ row.script.exit_code }}）</span>
            </div>
          </template>
        </el-table-column>
        <el-table-column label="状态" :width="statusWidth">
          <template #default="{ row }">
            <el-tag size="small" :type="statusType(row.status)"
              :effect="row.status === 'pending' ? 'dark' : 'light'">
              {{ statusLabel(row.status) }}
            </el-tag>
            <el-tag v-if="row.verify_status === 'abnormal'" size="small" type="danger"
              effect="dark" class="verify-tag">回查异常</el-tag>
            <div v-if="row.status === 'failed' && row.error" class="error-text" :title="row.error">
              {{ row.error }}
            </div>
            <div v-if="row.verify_status === 'abnormal'" class="verify-error"
              :title="row.verify_error || row.error">
              {{ row.verify_error || row.error }}
            </div>
            <div v-else-if="row.last_checked_at" class="sub-text verify-line">
              回查{{ verifyLabel(row.verify_status) }} {{ row.last_checked_at }}
            </div>
          </template>
        </el-table-column>
        <el-table-column label="来源" width="68">
          <template #default="{ row }"><span class="wrap-text">{{ sourceLabel(row.source) }}</span></template>
        </el-table-column>
        <el-table-column prop="blocked_at" label="封堵时间" width="162">
          <template #default="{ row }"><span class="time-text">{{ row.blocked_at || '-' }}</span></template>
        </el-table-column>
        <el-table-column label="到期时间" width="162">
          <template #default="{ row }">
            <div class="time-text">{{ row.expires_at || '永久' }}</div>
            <div v-if="row.expires_at && row.status === 'active'" class="sub-text">
              剩余 {{ remaining(row.expires_at) }}
            </div>
          </template>
        </el-table-column>
        <el-table-column label="操作者" width="76"><template #default="{ row }"><span class="wrap-text">{{ row.operator || '-' }}</span></template></el-table-column>
        <el-table-column label="操作" width="160" fixed="right">
          <template #default="{ row }">
            <template v-if="canBlock && row.status === 'pending'">
              <el-button link type="danger" size="small" @click="openEntry(row)">确认封堵</el-button>
              <el-button link type="info" size="small" :loading="actingId === row.id"
                @click="reject(row)">驳回</el-button>
            </template>
            <template v-else-if="canBlock && row.status === 'active'">
              <el-button link type="primary" size="small" :loading="actingId === row.id"
                @click="unblock(row)">解封</el-button>
              <el-button link type="primary" size="small" :loading="actingId === row.id"
                @click="renew(row)">续期24h</el-button>
              <el-button v-if="row.channel !== 'script'" link type="primary" size="small"
                :loading="actingId === row.id" @click="verify(row)">回查</el-button>
            </template>
            <el-button v-else-if="canBlock && row.status === 'failed'" link type="danger" size="small"
              @click="openEntry(row)">重试</el-button>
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

    <BlockDialog v-model="manualVisible" :targets="[]"
      default-reason="封堵列表手动封堵" @done="reload" />
    <BlockDialog v-model="entryVisible" :entry="entryRow" @done="reload" />
  </div>
</template>

<script setup>
import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import { Plus } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus/es/components/message/index'
import { ElMessageBox } from 'element-plus/es/components/message-box/index'
import { blocklist } from '@/api'
import BlockDialog from '@/components/BlockDialog.vue'
import { useUserStore } from '@/store/user'
const canBlock = computed(() => useUserStore().hasPerm('block_ip'))

const loading = ref(false)
const loaded = ref(false)
const rows = ref([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(10)  // 封堵 IP 信息每页 10 条
const activeCount = ref(0)
const failedCount = ref(0)
const pendingCount = ref(0)
const expiringTodayCount = ref(0)
const overdueCount = ref(0)
const releasedCount = ref(0)
const autoEnabled = ref(false)
const actingId = ref(null)
const filters = reactive({ channel: '', status: '', keyword: '', domain: '' })
const window = ref('today')  // 默认今天；可切昨天/近7天/全部
const windowLabel = computed(() =>
  ({ all: '全部', today: '今天', yesterday: '昨天', '7d': '近7天' }[window.value]))
const manualVisible = ref(false)
const entryVisible = ref(false)
const entryRow = ref(null)
const cfDomains = ref([])
const batchJobs = ref([])
const jobsLoading = ref(false)
const jobResults = reactive({})
const cancellingJobId = ref('')
const jobsVisible = ref(false)
const jobResultPages = reactive({})
const runningJobs = computed(() =>
  batchJobs.value.filter(j => ['queued', 'running'].includes(j.status)).length)
const openJobs = () => { jobsVisible.value = true; loadJobs() }
const pagedJobResults = (jobId) => {
  const all = jobResults[jobId] || []
  const pg = jobResultPages[jobId] || 1
  return all.slice((pg - 1) * 10, pg * 10)
}
let jobsTimer = null
const jobStatusLabel = (s) => ({ queued: '排队中', running: '执行中', succeeded: '已完成', failed: '任务失败', cancelled: '已取消' }[s] || s)
const jobResultStatusLabel = (s) => ({ active: '封堵中', pending: '待确认', failed: '失败', skipped: '已跳过', expired: '已到期解封', removed: '已手动解封', rejected: '已驳回' }[s] || s)
const jobResultStatusType = (s) => ({ active: 'danger', pending: 'warning', failed: 'danger', skipped: 'info', expired: 'info', removed: 'info', rejected: 'info' }[s] || 'info')
const jobStatusType = (s) => ({ queued: 'info', running: 'warning', succeeded: 'success', failed: 'danger', cancelled: 'info' }[s] || 'info')
const loadJobs = async () => {
  if (!canBlock.value) return
  jobsLoading.value = true
  try {
    const res = await blocklist.blockBatchJobs({ limit: 20 })
    batchJobs.value = res.data?.list || []
  } catch (e) {
    if (!e?._shown) ElMessage.error(e.message || '加载批量封堵记录失败')
  } finally {
    jobsLoading.value = false
  }
}
const loadJobResults = async (row) => {
  try {
    const res = await blocklist.blockBatchJob(row.job_id)
    jobResults[row.job_id] = res.data?.results || []
    jobResultPages[row.job_id] = 1
    const idx = batchJobs.value.findIndex(j => j.job_id === row.job_id)
    if (idx >= 0) batchJobs.value[idx] = { ...batchJobs.value[idx], ...res.data, results: undefined }
  } catch (e) {
    if (!e?._shown) ElMessage.error(e.message || '加载记录结果失败')
  }
}
const onJobExpand = (row, expandedRows) => {
  // 展开即自动加载逐条结果，不再让用户二次点击找 IP 明细
  if (expandedRows.some(r => r.job_id === row.job_id) && !jobResults[row.job_id]) {
    loadJobResults(row)
  }
}
const cancelJob = async (row) => {
  cancellingJobId.value = row.job_id
  try {
    const res = await blocklist.cancelBlockBatch(row.job_id)
    ElMessage.info(res.msg || '已请求取消')
    await loadJobs()
    await reload()
  } catch (e) {
    if (!e?._shown) ElMessage.error(e.message || '取消失败')
  } finally {
    cancellingJobId.value = ''
  }
}

// 状态列容纳「回查一致 YYYY-MM-DD HH:mm:ss」整行不换行（约 205px）；
// 有回查异常/失败需并排标签+原因时再加宽。宽度由攻击域名等列收窄补回
const statusWidth = computed(() =>
  rows.value.some((r) => r.verify_status === 'abnormal' || r.status === 'failed') ? 220 : 205)
const hasFilter = computed(() =>
  !!(filters.channel || filters.status || filters.keyword || filters.domain || window.value !== 'today'))
const statusLabel = (s) => ({ pending: '待确认', active: '封堵中', expired: '已到期解封', removed: '已手动解封', rejected: '已驳回', failed: '失败' }[s] || s)
const statusType = (s) => ({ pending: 'warning', active: 'danger', expired: 'info', removed: 'info', rejected: 'info', failed: 'danger' }[s] || 'info')
const channelLabel = (c) => ({ cloudflare: 'Cloudflare', gcp: 'GCP', script: '脚本' }[c] || c)
const channelType = (c) => ({ cloudflare: 'warning', gcp: 'primary', script: 'success' }[c] || 'info')
const sourceLabel = (s) => {
  if (!s) return '-'
  if (s === 'manual') return '手动'
  return s
}
const remaining = (expiresAt) => {
  const ms = new Date(String(expiresAt).replace(' ', 'T')).getTime() - Date.now()
  if (ms <= 0) return '已到期，待解封扫描'
  const hours = Math.floor(ms / 3600000)
  if (hours >= 24) return `${Math.floor(hours / 24)} 天 ${hours % 24} 小时`
  if (hours >= 1) return `${hours} 小时`
  return `${Math.max(1, Math.floor(ms / 60000))} 分钟`
}

const reload = async () => {
  loading.value = true
  try {
    const res = await blocklist.list({
      window: window.value,
      channel: filters.channel, status: filters.status,
      keyword: filters.keyword, domain: filters.domain || '',
      page: page.value, page_size: pageSize.value
    })
    const data = res.data || {}
    rows.value = data.list || []
    total.value = data.total || 0
    activeCount.value = data.active_count || 0
    failedCount.value = data.failed_count || 0
    pendingCount.value = data.pending_count || 0
    expiringTodayCount.value = data.expiring_today_count || 0
    overdueCount.value = data.overdue_count || 0
    releasedCount.value = data.released_count || 0
    autoEnabled.value = !!data.auto_block_enabled
    cfDomains.value = data.cf_domains || []
    loaded.value = true
  } catch (e) {
    if (!e?._shown) ElMessage.error(e.message || '加载封堵列表失败')
  } finally {
    loading.value = false
  }
}

const exporting = ref(false)
const exportCsv = async () => {
  exporting.value = true
  try {
    const res = await blocklist.exportCsv({
      window: window.value,
      channel: filters.channel, status: filters.status,
      keyword: filters.keyword, domain: filters.domain || ''
    })
    const blob = new Blob([res], { type: 'text/csv;charset=utf-8;' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `blocklist_${window.value}_${new Date().toISOString().slice(0, 10)}.csv`
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(url)
    ElMessage.success('导出成功')
  } catch (e) {
    if (!e?._shown) ElMessage.error('导出失败：' + (e.message || '未知错误'))
  } finally {
    exporting.value = false
  }
}
const onPage = (p) => { page.value = p; reload() }
const onWindowChange = () => { page.value = 1; reload() }
const filterByStatus = (status) => {
  filters.status = filters.status === status ? '' : status
  page.value = 1
  reload()
}
const resetFilters = () => {
  Object.assign(filters, { channel: '', status: '', keyword: '', domain: '' })
  window.value = 'today'
  page.value = 1
  reload()
}
const openEntry = (row) => {
  entryRow.value = row
  entryVisible.value = true
}

const act = async (row, fn, okMsg) => {
  actingId.value = row.id
  try {
    const res = await fn(row.id)
    ElMessage.success(res.msg || okMsg)
    await reload()
  } catch (e) {
    if (!e?._shown) ElMessage.error(e.message || '操作失败')
    await reload()
  } finally {
    actingId.value = null
  }
}

const unblock = async (row) => {
  const note = row.channel === 'script'
    ? '脚本渠道无自动解封语义，只标记已解封，需人工/脚本解封。'
    : ''
  try {
    await ElMessageBox.confirm(
      `解封 ${row.ip}（${channelLabel(row.channel)}）？${note}`,
      '解封确认', { type: 'warning' })
  } catch { return }
  act(row, (id) => blocklist.unblock(id), '已解封')
}
const verifyLabel = (s) => ({ ok: '一致', abnormal: '异常', error: '回查失败', unsupported: '不支持回查' }[s] || s)
const verify = async (row) => {
  actingId.value = row.id
  try {
    const res = await blocklist.verify(row.id)
    const status = res.data && res.data.verify_status
    if (status === 'abnormal') ElMessage.warning(res.msg || '回查异常')
    else ElMessage.success(res.msg || '回查一致')
    await reload()
  } catch (e) {
    if (!e?._shown) ElMessage.error(e.message || '回查失败')
    await reload()
  } finally {
    actingId.value = null
  }
}
const renew = (row) => act(row, (id) => blocklist.renew(id, 24), '已续期')
const reject = (row) => act(row, (id) => blocklist.reject(id), '已驳回')

onMounted(() => {
  reload()
  loadJobs()
  jobsTimer = setInterval(() => {
    if (batchJobs.value.some(j => ['queued', 'running'].includes(j.status))) {
      loadJobs()
    }
  }, 5000)
})
onBeforeUnmount(() => { if (jobsTimer) clearInterval(jobsTimer) })
</script>

<style lang="scss" scoped>
.page-header {
  display: flex; justify-content: space-between; align-items: flex-start;
  margin-bottom: 16px;
  h2 { margin: 0; font-size: 20px; }
}
.page-sub { margin-top: 4px; font-size: 13px; color: var(--el-text-color-secondary); }
.mb-16 { margin-bottom: 16px; }
.stats-row { display: flex; gap: 16px; margin-bottom: 16px; flex-wrap: wrap; }
.stat-card { min-width: 170px; flex: 1; }
.stat-card.clickable { cursor: pointer; }
.stat-card.clickable:hover { border-color: var(--el-color-primary); }
.stat-num { font-size: 30px; font-weight: 700; line-height: 1.2; }
.stat-label { color: var(--el-text-color-secondary); font-size: 13px; margin-top: 6px; }
.warn { color: var(--el-color-warning); }
.danger { color: var(--el-color-danger); }
.muted { color: var(--el-text-color-secondary); }
.filter-row { display: flex; gap: 12px; margin-bottom: 16px; flex-wrap: wrap; }
.header-actions { display: flex; gap: 12px; flex-wrap: wrap; }
.jobs-badge { margin-left: 6px; color: var(--el-color-warning); font-size: 12px; }
.jobs-table, .job-results-table { width: 100%; font-size: 13.5px; }
.jobs-table :deep(.cell), .job-results-table :deep(.cell) { padding: 0 7px; line-height: 1.5; }
.nowrap-tag { white-space: nowrap; }
.job-ip { font-weight: 600; line-height: 1.6; }
.jobs-header { display: flex; gap: 12px; align-items: center; margin-bottom: 12px; flex-wrap: wrap; }
.ledger-table { font-size: 14px; }
.ledger-table { width: 100%; }
.ledger-table :deep(.el-table__cell) { padding: 10px 0; }
.ledger-table :deep(.cell) { padding: 0 7px; line-height: 1.5; }
.ledger-table :deep(th .cell) { white-space: normal; word-break: break-word; }
.wrap-text { white-space: normal; word-break: break-all; line-height: 1.5; }
.ip-text { font-family: 'Courier New', monospace; white-space: nowrap; font-size: 13.5px; }
.ip-text.ipv6 { white-space: normal; word-break: break-all; line-height: 1.4; }
.sub-text {
  font-size: 12px; color: var(--el-text-color-secondary); margin-top: 4px;
  white-space: normal; word-break: break-all; line-height: 1.5;
}
.sub-text.verify-line { white-space: nowrap; overflow: visible; line-height: 1.5; }
.time-text { white-space: nowrap; font-size: 13px; }
.verify-tag { margin-left: 6px; white-space: nowrap; }
.verify-error {
  font-size: 12px; color: var(--el-color-danger); margin-top: 4px;
  line-height: 1.5; white-space: normal; word-break: break-word;
}
.error-text {
  font-size: 12px; color: var(--el-color-danger); margin-top: 4px; line-height: 1.5;
  white-space: normal; word-break: break-word;
}
.expand-box { padding: 8px 16px; line-height: 1.8; font-size: 13px; word-break: break-all; }
.pager { margin-top: 16px; justify-content: flex-end; }
</style>
