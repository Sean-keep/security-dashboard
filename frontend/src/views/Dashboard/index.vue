<template>
  <div class="dashboard" v-loading="loading">
    <div class="page-header">
      <h2>安全巡检概览</h2>
      <div class="header-actions">
        <el-radio-group v-model="dashWindow" @change="loadData">
          <el-radio-button value="today">今天</el-radio-button>
          <el-radio-button value="yesterday">昨天</el-radio-button>
          <el-radio-button value="7d">近7天</el-radio-button>
        </el-radio-group>
        <span class="header-hint">新增/封堵/攻击逐卡同窗口 · 待处理/生效中为当前状态</span>
        <el-button :icon="Refresh" text @click="loadData" size="small">刷新</el-button>
      </div>
    </div>

    <el-alert v-if="loadError" type="error" :closable="false" show-icon style="margin-bottom:16px"
      :title="`概览加载失败：${loadError}。下方数字为未知（—），不是 0。`">
      <el-button size="small" @click="loadData">重试</el-button>
    </el-alert>
    <el-alert v-else-if="partialNote" type="warning" :closable="false" show-icon style="margin-bottom:16px"
      :title="`部分数据加载失败（${partialNote}），对应数字显示为 —，不是 0。`" />

    <!-- 第一行：核心指标 -->
    <el-row :gutter="16" class="stat-cards">
      <el-col :xs="12" :sm="12" :lg="6">
        <div class="stat-card stat-primary clickable" @click="go('/addresses')">
          <div class="stat-icon"><el-icon><Location /></el-icon></div>
          <div class="stat-info">
            <div class="stat-value">{{ stats.addressCount ?? '—' }}</div>
            <div class="stat-label">{{ windowLabel }}攻击地址</div>
            <div class="stat-sub">地址总数 {{ stats.addressTotal ?? '—' }} · 检测规则 {{ stats.ruleCount ?? '—' }} 条</div>
          </div>
        </div>
      </el-col>
      <el-col :xs="12" :sm="12" :lg="6">
        <div class="stat-card stat-danger clickable" @click="go('/alerts')">
          <div class="stat-icon"><el-icon><Bell /></el-icon></div>
          <div class="stat-info">
            <div class="stat-value">{{ stats.alertStats?.window_count ?? stats.alertStats?.today ?? '—' }}</div>
            <div class="stat-label">{{ windowLabel }}新增告警</div>
            <div class="stat-sub">
              当前待处理 {{ stats.alertStats?.pending ?? '—' }} · 严重
              <span class="danger-text">{{ stats.alertStats?.critical ?? '—' }}</span>
              · 高危 {{ stats.alertStats?.high ?? '—' }}
            </div>
          </div>
        </div>
      </el-col>
      <el-col :xs="12" :sm="12" :lg="6">
        <div class="stat-card stat-success clickable" @click="go('/blocklist')">
          <div class="stat-icon"><el-icon><CircleClose /></el-icon></div>
          <div class="stat-info">
            <div class="stat-value">{{ blocklist.window_blocked ?? blocklist.today_blocked ?? '—' }}</div>
            <div class="stat-label">{{ windowLabel }}封堵</div>
            <div class="stat-sub">
              当前生效中 {{ blocklist.active ?? '—' }} · 待确认
              <span :class="{ 'warning-text': blocklist.pending }">{{ blocklist.pending ?? '—' }}</span>
              <template v-if="blocklist.verify_abnormal">
                · <span class="danger-text">回查异常 {{ blocklist.verify_abnormal }}</span>
              </template>
            </div>
          </div>
        </div>
      </el-col>
      <el-col :xs="12" :sm="12" :lg="6">
        <div class="stat-card stat-warning clickable" @click="go('/assets')">
          <div class="stat-icon"><el-icon><OfficeBuilding /></el-icon></div>
          <div class="stat-info">
            <div class="stat-value">{{ assets.window_attacked ?? '—' }}</div>
            <div class="stat-label">{{ windowLabel }}被攻击资产</div>
            <div class="stat-sub">
              <template v-if="assets.pending">
                <span class="warning-text">待确认 {{ assets.pending }}</span> ·
              </template>
              资产总数 {{ assets.total ?? '—' }} · 未开自动封堵 {{ assets.auto_block_off ?? '—' }}
            </div>
          </div>
        </div>
      </el-col>
    </el-row>

    <!-- 第二行：趋势 / 资产威胁 / 防护状态 -->
    <el-row :gutter="16" class="overview-row">
      <el-col :xs="24" :lg="9">
        <el-card shadow="hover" class="panel-card">
          <template #header>
            <div class="card-head">
              <span class="card-title">告警趋势（{{ trendLabel }}）</span>
              <el-button text size="small" @click="go('/alerts')">告警列表</el-button>
            </div>
          </template>
          <el-empty v-if="!loading && !trend.length" description="暂无趋势数据" :image-size="64" />
          <div v-show="trend.length" ref="trendChartRef" class="chart-container"></div>
        </el-card>
      </el-col>

      <el-col :xs="24" :sm="12" :lg="7">
        <el-card shadow="hover" class="panel-card">
          <template #header>
            <div class="card-head">
              <span class="card-title">{{ windowLabel }}被攻击资产 Top 5（风险参考分）</span>
              <el-button text size="small" @click="go('/assets')">全部资产</el-button>
            </div>
          </template>
          <el-empty v-if="!loading && !topThreat.length" :description="`${windowLabel}暂无被攻击资产`" :image-size="64" />
          <div v-else class="threat-list">
            <div v-for="a in topThreat" :key="a.domain" class="threat-row clickable" @click="go('/assets')">
              <span class="threat-domain" :title="a.domain">{{ a.domain }}</span>
              <el-tag v-if="a.pending" type="warning" size="small">待确认</el-tag>
              <el-tag v-else-if="!a.allow_auto_block" type="info" size="small">未开自动封</el-tag>
              <span class="threat-count">{{ a.window_attack_count ?? 0 }} 次</span>
              <span class="threat-score" :class="scoreClass(a.sort_score ?? a.score)"
                :title="`综合风险分 ${a.score} · 威胁评分 ${a.threat_score ?? a.score}`">{{ a.score }}<small v-if="(a.threat_score ?? a.score) !== a.score">威胁{{ a.threat_score }}</small></span>
              <el-tag :type="levelType(a.effective_level || a.level)" size="small">{{ a.effective_level || a.level }}</el-tag>
            </div>
          </div>
        </el-card>
      </el-col>

      <el-col :xs="24" :sm="12" :lg="8">
        <el-card shadow="hover" class="panel-card">
          <template #header>
            <div class="card-head">
              <span class="card-title">封堵与防护状态（当前）</span>
              <el-button text size="small" @click="go('/blocklist')">封堵列表</el-button>
            </div>
          </template>
          <div class="status-list">
            <div class="status-row clickable" @click="go('/settings/security')">
              <span class="label">自动封堵</span>
              <el-tag :type="switches.auto_block_enabled ? 'success' : 'info'" size="small">
                {{ switches.unknown ? '未知' : switches.auto_block_enabled ? '已开启' : '已关闭' }}
              </el-tag>
            </div>
            <div class="status-row clickable" @click="go('/blocklist')">
              <span class="label">当前待确认 / 失败 / 回查异常</span>
              <span class="value">
                <span :class="{ 'warning-text': blocklist.pending }">{{ blocklist.pending ?? '—' }}</span> /
                <span :class="{ 'danger-text': blocklist.failed }">{{ blocklist.failed ?? '—' }}</span> /
                <span :class="{ 'danger-text': blocklist.verify_abnormal }">{{ blocklist.verify_abnormal ?? '—' }}</span>
              </span>
            </div>
            <div class="status-row clickable" @click="go('/whitelist')">
              <span class="label">封堵白名单（生效 / 总数）</span>
              <span class="value">{{ whitelist.active ?? '—' }} / {{ whitelist.total ?? '—' }}</span>
            </div>
            <div class="status-row clickable" @click="go('/settings/security')">
              <span class="label">脚本执行</span>
              <el-tag :type="switches.script_execution_enabled ? 'warning' : 'info'" size="small">
                {{ switches.unknown ? '未知' : switches.script_execution_enabled ? '已开启' : '已关闭' }}
              </el-tag>
            </div>
            <div class="status-row clickable" @click="go('/inspection/report')">
              <span class="label">巡检报告定时</span>
              <span class="value small">
                <template v-if="reportSchedule.enabled">
                  {{ reportSchedule.frequency === 'weekly' ? `每周${weekdayText}` : '每天' }}
                  {{ reportSchedule.run_time }}
                  <el-tag v-if="reportSchedule.last_status" size="small" :type="reportLastType">
                    {{ reportLastLabel }}
                  </el-tag>
                </template>
                <el-tag v-else type="info" size="small">{{ switches.unknown ? '未知' : '未启用' }}</el-tag>
              </span>
            </div>
          </div>
        </el-card>
      </el-col>
    </el-row>

    <!-- 第三行：最近告警 -->
    <el-card shadow="hover" class="recent-alerts">
      <template #header>
        <div class="card-head">
          <span class="card-title">{{ windowLabel }}告警</span>
          <el-button text size="small" @click="go('/alerts')">全部告警</el-button>
        </div>
      </template>
      <el-empty v-if="!loading && !recentAlerts.length" :description="`${windowLabel}暂无告警`" :image-size="64" />
      <el-table v-else :data="recentAlerts" stripe size="small" @row-click="go('/alerts')" class="clickable-table">
        <el-table-column prop="title" label="告警标题" min-width="160" show-overflow-tooltip />
        <el-table-column prop="content" label="告警内容" min-width="220" show-overflow-tooltip />
        <el-table-column prop="severity" label="级别" width="80" align="center">
          <template #default="{ row }">
            <el-tag :type="severityType(row.severity)" size="small">{{ severityLabel(row.severity) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="status" label="状态" width="90" align="center">
          <template #default="{ row }">
            <el-tag :type="statusType(row.status)" size="small">{{ statusLabel(row.status) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="created_at" label="时间" width="180" show-overflow-tooltip />
      </el-table>
    </el-card>
  </div>
</template>

<script setup>
import { ref, computed, onMounted, onUnmounted, nextTick } from 'vue'
import { useRouter } from 'vue-router'
import { Refresh, Location, Bell, CircleClose, OfficeBuilding } from '@element-plus/icons-vue'
import { getDashboardStats, alerts } from '@/api'
import echarts from '@/utils/echarts'

const router = useRouter()
const go = (path) => router.push(path)

const loading = ref(false)
const dashWindow = ref('today')
const windowLabel = computed(() => ({ today: '今天', yesterday: '昨天', '7d': '近7天' }[dashWindow.value]))
const trendLabel = computed(() => stats.value.alertStats?.trend_label || (dashWindow.value === '7d' ? '近7天·每天' : `${windowLabel.value}·每2小时`))
const stats = ref({ addressCount: null, ruleCount: null, alertStats: null })
const loadError = ref('')
const partialNote = ref('')
const blocklist = ref({})
const assets = ref({})
const whitelist = ref({})
const switches = ref({})
const recentAlerts = ref([])
const trend = ref([])
const trendChartRef = ref()
let trendChart = null
let resizeHandler = null

const topThreat = computed(() => (assets.value.top_threat || []).filter(a => (a.window_attack_count ?? 0) > 0))
const reportSchedule = computed(() => switches.value.report_schedule || {})
const weekdayText = computed(() => '一二三四五六日'[(reportSchedule.value.weekday || 1) - 1] || '')
// 后端 last_status 取值：sent/archived/queued/partial/failed/running，
// 没有 'success'。旧写法非 success 一律「上次失败」，已发送/已存档也误报失败。
const reportLastLabel = computed(() => ({
  sent: '上次成功', archived: '上次成功', queued: '上次已入队',
  partial: '上次部分失败', failed: '上次失败', running: '执行中'
}[reportSchedule.value.last_status] || reportSchedule.value.last_status))
const reportLastType = computed(() => ({
  sent: 'success', archived: 'success', queued: 'warning',
  partial: 'warning', failed: 'danger', running: 'info'
}[reportSchedule.value.last_status] || 'info'))

const severityType = (s) => ({ critical: 'danger', high: 'warning', medium: 'info', low: 'success' }[s] || '')
const statusType = (s) => ({ pending: 'warning', confirmed: 'primary', resolved: 'success', auto_resolved: 'success', false_positive: 'info' }[s] || '')
const severityLabel = (s) => ({ critical: '严重', high: '高危', medium: '中危', low: '低危' }[s] || s)
const statusLabel = (s) => ({ pending: '待处理', confirmed: '已确认', resolved: '已解决', auto_resolved: '自动恢复', false_positive: '误报' }[s] || s)
const levelType = (l) => ({ '严重': 'danger', '高': 'warning', '中': '', '低': 'success' }[l] || 'info')
const scoreClass = (score) => (score >= 75 ? 'danger-text' : score >= 50 ? 'warning-text' : '')

const resolvePrimaryColor = () => {
  const raw = window.getComputedStyle(document.documentElement).getPropertyValue('--el-color-primary').trim()
  return raw || '#409EFF'
}
const hexToRgba = (hex, alpha) => {
  let h = String(hex || '').replace('#', '')
  if (h.length === 3) h = h.split('').map(c => c + c).join('')
  if (h.length !== 6) return `rgba(64,158,255,${alpha})`
  const r = parseInt(h.slice(0, 2), 16)
  const g = parseInt(h.slice(2, 4), 16)
  const b = parseInt(h.slice(4, 6), 16)
  return `rgba(${r},${g},${b},${alpha})`
}

const loadData = async () => {
  loading.value = true
  try {
    const data = await getDashboardStats(dashWindow.value)
    loadError.value = ''
    const errs = data.errors || {}
    const labels = { addressCount: '攻击地址', ruleCount: '规则', alertStats: '告警',
      blocklist: '封堵', assets: '资产', whitelist: '白名单', switches: '开关状态' }
    partialNote.value = Object.keys(errs).map(k => labels[k] || k).join('、')
    stats.value = data
    // 未知段置 null 字段显示「—」，不拿空对象 || 0 冒充真零
    blocklist.value = errs.blocklist ? { window_blocked: null, today_blocked: null, active: null, pending: null, failed: null, verify_abnormal: null } : (data.blocklist || {})
    assets.value = errs.assets ? { total: null, window_attacked: null, pending: null, auto_block_off: null, top_threat: [] } : (data.assets || {})
    whitelist.value = errs.whitelist ? { active: null, total: null } : (data.whitelist || {})
    switches.value = errs.switches ? { unknown: true } : (data.switches || {})
    trend.value = data.trend || []
    await nextTick()
    renderTrendChart(trend.value)
  } catch (e) {
    trend.value = []
    disposeTrendChart()
    loadError.value = e?.message || '未知错误'
    partialNote.value = ''
    stats.value = { addressCount: null, ruleCount: null, alertStats: null }
    blocklist.value = { window_blocked: null, today_blocked: null, active: null, pending: null, failed: null, verify_abnormal: null }
    assets.value = { total: null, window_attacked: null, pending: null, auto_block_off: null, top_threat: [] }
    whitelist.value = { active: null, total: null }
    switches.value = { unknown: true }
  }
  try {
    const day = (offset) => { const d = new Date(); d.setDate(d.getDate() + offset); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}` }
    const range = dashWindow.value === 'yesterday' ? { date_from: day(-1), date_to: day(-1) }
      : dashWindow.value === '7d' ? { date_from: day(-6), date_to: day(0) }
        : { date_from: day(0), date_to: day(0) }
    const res = await alerts.list({ page_size: 6, sort_field: 'created_at', sort_order: 'desc', ...range })
    recentAlerts.value = res.data.list || []
  } catch (e) {
    /* 最近告警失败不影响统计卡片 */
  } finally {
    loading.value = false
  }
}

const disposeTrendChart = () => {
  if (trendChart) {
    trendChart.dispose()
    trendChart = null
  }
}

const renderTrendChart = (trendData) => {
  if (!trendChartRef.value) return
  if (!trendData || !trendData.length) {
    disposeTrendChart()
    return
  }
  disposeTrendChart()
  trendChart = echarts.init(trendChartRef.value)
  const primary = resolvePrimaryColor()
  trendChart.setOption({
    tooltip: { trigger: 'axis' },
    grid: { left: 40, right: 16, top: 16, bottom: 28 },
    xAxis: {
      type: 'category',
      data: trendData.map(t => String(t.date || '').length > 5 ? String(t.date).slice(5) : t.date),
      axisLine: { lineStyle: { color: '#ddd' } }
    },
    yAxis: {
      type: 'value',
      axisLine: { show: false },
      splitLine: { lineStyle: { color: '#f0f0f0' } }
    },
    series: [{
      data: trendData.map(t => t.count),
      type: 'line',
      smooth: true,
      areaStyle: {
        color: {
          type: 'linear', x: 0, y: 0, x2: 0, y2: 1,
          colorStops: [
            { offset: 0, color: hexToRgba(primary, 0.4) },
            { offset: 1, color: hexToRgba(primary, 0.05) }
          ]
        }
      },
      lineStyle: { color: primary, width: 2 },
      itemStyle: { color: primary }
    }]
  })
}

onMounted(() => {
  resizeHandler = () => { trendChart && trendChart.resize() }
  window.addEventListener('resize', resizeHandler)
  loadData()
})

onUnmounted(() => {
  if (resizeHandler) window.removeEventListener('resize', resizeHandler)
  disposeTrendChart()
})
</script>

<style lang="scss" scoped>
.page-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 16px;
  h2 { margin: 0; font-size: 18px; color: var(--el-text-color-primary); }
}
.header-actions { display: flex; align-items: center; gap: 8px; }
.header-hint { font-size: 12px; color: var(--el-text-color-secondary); }

.stat-cards { margin-bottom: 16px; row-gap: 16px; }
.stat-card {
  background: var(--el-bg-color);
  border-radius: 12px;
  padding: 16px 18px;
  display: flex;
  align-items: center;
  gap: 14px;
  box-shadow: 0 2px 12px rgba(0,0,0,0.06);
  border-left: 4px solid;
  height: 100%;
  box-sizing: border-box;
  &.stat-primary { border-color: var(--el-color-primary); .stat-icon { background: var(--el-color-primary-light-9); color: var(--el-color-primary); } }
  &.stat-success { border-color: var(--el-color-success); .stat-icon { background: var(--el-color-success-light-9); color: var(--el-color-success); } }
  &.stat-danger { border-color: var(--el-color-danger); .stat-icon { background: var(--el-color-danger-light-9); color: var(--el-color-danger); } }
  &.stat-warning { border-color: var(--el-color-warning); .stat-icon { background: var(--el-color-warning-light-9); color: var(--el-color-warning); } }
}
.stat-icon {
  width: 48px; height: 48px; flex: none;
  border-radius: 12px;
  display: flex; align-items: center; justify-content: center;
  :deep(.el-icon) { font-size: 24px; }
}
.stat-value { font-size: 28px; font-weight: 700; color: var(--el-text-color-primary); line-height: 1.1; }
.stat-label { font-size: 13px; color: var(--el-text-color-regular); margin-top: 2px; }
.stat-sub { font-size: 12px; color: var(--el-text-color-secondary); margin-top: 4px; white-space: nowrap; }
.danger-text { color: var(--el-color-danger); font-weight: 600; }
.warning-text { color: var(--el-color-warning-dark-2, #b88230); font-weight: 600; }

.clickable { cursor: pointer; transition: box-shadow .15s, transform .15s; }
.clickable:hover { box-shadow: 0 4px 16px rgba(0,0,0,0.12); }
.clickable-table :deep(.el-table__row) { cursor: pointer; }

.overview-row { margin-bottom: 16px; row-gap: 16px; }
.panel-card { height: 100%; }
.chart-container { height: 220px; }
.card-head { display: flex; justify-content: space-between; align-items: center; }
.card-title { font-size: 15px; font-weight: 600; color: var(--el-text-color-primary); }

.threat-list { display: flex; flex-direction: column; }
.threat-row {
  display: flex; align-items: center; gap: 8px;
  padding: 9px 4px;
  border-bottom: 1px solid var(--el-border-color-lighter);
  &:last-child { border-bottom: none; }
}
.threat-domain {
  flex: 1; min-width: 0;
  font-size: 14px; color: var(--el-text-color-primary);
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.threat-count { font-size: 12px; color: var(--el-text-color-secondary); white-space: nowrap; }
.threat-score { font-size: 18px; font-weight: 700; color: var(--el-text-color-primary); min-width: 44px; text-align: right; }

.status-list { display: flex; flex-direction: column; }
.status-row {
  display: flex; justify-content: space-between; align-items: center; gap: 12px;
  padding: 9px 4px;
  border-bottom: 1px solid var(--el-border-color-lighter);
  &:last-child { border-bottom: none; }
  .label { font-size: 14px; color: var(--el-text-color-regular); }
  .value { font-size: 16px; font-weight: 600; color: var(--el-text-color-primary); display: flex; align-items: center; gap: 6px; }
  .value.small { font-size: 14px; font-weight: 500; }
}
</style>
