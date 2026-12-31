<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h2>资产态势</h2>
        <div class="page-sub">按资产维度看攻击行为：次数、来源、趋势、封堵状态；白名单 IP 不计入。点资产看攻击 IP 与时间线。</div>
      </div>
      <el-radio-group v-model="range" style="margin-left:auto" @change="onRangeChange">
        <el-radio-button value="24h">近24小时</el-radio-button>
        <el-radio-button value="7d">近7天</el-radio-button>
      </el-radio-group>
      <el-button :loading="loading" @click="reload">刷新</el-button>
    </div>

    <div class="summary-row">
      <span class="summary-chip">资产 <b>{{ rows.length }}</b></span>
      <span class="summary-chip warn">待确认 <b>{{ pendingCount }}</b></span>
      <span class="summary-chip danger">高威胁 <b>{{ highThreatCount }}</b></span>
      <span class="summary-chip">{{ range === '24h' ? '24h' : '7d' }}攻击 <b>{{ totalAttacks }}</b> 次</span>
      <span class="summary-chip ok">已封 IP <b>{{ totalBlocked }}</b></span>
      <span class="summary-chip danger">未封 IP <b>{{ totalUnblocked }}</b></span>
    </div>

    <el-alert v-if="loadError" type="error" show-icon :closable="false" class="mb">
      <template #title>加载失败：{{ loadError }}</template>
      <el-button link type="primary" @click="reload">重试</el-button>
    </el-alert>

    <el-card shadow="never">
      <el-table :data="rows" v-loading="loading" stripe class="posture-table"
        @row-click="showDetail">
        <el-table-column label="风险参考分" width="118" align="center">
          <template #default="{ row }">
            <span class="score-badge" :class="levelClass(row.threat.level)">
              {{ row.threat.score }}<small>{{ row.threat.level }}</small>
            </span>
          </template>
        </el-table-column>
        <el-table-column label="资产" min-width="240">
          <template #default="{ row }">
            <div class="domain-cell">
              <span class="domain">{{ row.domain }}</span>
              <el-tag v-if="!row.confirmed" type="warning" effect="dark" size="small">待确认</el-tag>
              <el-tag v-if="!row.enabled" type="info" effect="light" size="small">已停用</el-tag>
            </div>
            <div class="sub">{{ row.business_line || '未填业务线' }} · {{ row.owner || '未填负责人' }} · 重要程度 {{ importanceLabel(row.importance) }}</div>
          </template>
        </el-table-column>
        <el-table-column :label="range === '24h' ? '攻击（24h）' : '攻击（7d）'" min-width="190">
          <template #default="{ row }">
            <div><b>{{ range === '24h' ? row.attack_count_24h : row.attack_count_7d }}</b> 次 · {{ row.attack_ips_7d }} IP</div>
            <div class="sub">最高 {{ severityLabel(row.max_severity) }} · 最近 {{ row.last_attack_at || '—' }}</div>
          </template>
        </el-table-column>
        <el-table-column label="趋势" width="170">
          <template #default="{ row }">
            <div class="spark" :title="trendTitle(row)">
              <span v-for="(v, i) in trendOf(row)" :key="i" class="spark-bar"
                :style="{ height: barHeight(row, v) }" />
            </div>
            <div class="sub">{{ range === '24h' ? '每2小时' : '每天' }}</div>
          </template>
        </el-table-column>
        <el-table-column label="来源国家 Top" min-width="180">
          <template #default="{ row }">
            <span v-if="row.country_top.length">
              {{ row.country_top.slice(0, 3).map(c => `${c.country} ${c.count}`).join(' · ') }}
            </span>
            <span v-else class="sub">无数据</span>
          </template>
        </el-table-column>
        <el-table-column label="封堵状态" min-width="190">
          <template #default="{ row }">
            <div>已封 {{ row.block_status.blocked_ips }} · 未封 {{ row.block_status.unblocked_ips }}</div>
            <div class="sub">
              <span v-if="row.block_status.pending">待确认封堵 {{ row.block_status.pending }} </span>
              <span v-if="row.block_status.failed" class="failed">封堵失败 {{ row.block_status.failed }}</span>
              <span v-if="!row.block_status.pending && !row.block_status.failed">
                {{ row.confirmed ? (row.allow_auto_block ? '自动封堵开' : '只告警') : '待确认只告警' }}
              </span>
            </div>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="90" align="right">
          <template #default="{ row }">
            <el-button link type="primary" @click.stop="showDetail(row)">详情</el-button>
          </template>
        </el-table-column>
        <template #empty>暂无资产。攻击域名出现后会自动识别进域名资产，确认后这里按资产看态势。</template>
      </el-table>
    </el-card>
    <div class="hint mt">{{ scoreNote }}</div>

    <el-dialog v-model="detailVisible" class="posture-detail-dialog"
      :title="detail ? `资产态势 · ${detail.domain}` : '资产态势'"
      width="min(960px, 96vw)" destroy-on-close>
      <div v-loading="detailLoading">
        <el-alert v-if="detailError" type="error" show-icon :closable="false">
          <template #title>详情加载失败：{{ detailError }}</template>
        </el-alert>
        <div v-if="detail" class="detail">
          <div class="detail-head">
            <span class="score-badge big" :class="levelClass(detail.threat.level)">
              {{ detail.threat.score }}<small>{{ detail.threat.level }}</small>
            </span>
            <el-tag v-if="!detail.confirmed" type="warning" effect="dark">自动识别待确认</el-tag>
            <span class="sub">24h {{ detail.attack_count_24h }} 次 · 7d {{ detail.attack_count_7d }} 次 · {{ detail.attack_ips_7d }} IP · 已封 {{ detail.block_status.blocked_ips }} / 未封 {{ detail.block_status.unblocked_ips }} · 最近 {{ detail.last_attack_at || '—' }}</span>
          </div>

          <h4>攻击 IP（近7天，白名单不计次数）</h4>
          <el-table :data="detail.attack_ips" stripe size="small" max-height="300">
            <el-table-column prop="ip" label="IP" min-width="140" />
            <el-table-column prop="country" label="国家" width="110">
              <template #default="{ row }">{{ row.country || '—' }}</template>
            </el-table-column>
            <el-table-column prop="domain" label="攻击域名" min-width="170" />
            <el-table-column prop="attack_count" label="次数" width="80" align="right" />
            <el-table-column label="严重程度" width="100">
              <template #default="{ row }">{{ severityLabel(row.severity) }}</template>
            </el-table-column>
            <el-table-column prop="last_attack_at" label="最近攻击" width="165" />
            <el-table-column label="状态" width="110">
              <template #default="{ row }">
                <el-tag v-if="row.whitelisted" type="success" effect="light" size="small">白名单</el-tag>
                <el-tag v-else-if="row.blocked" type="info" effect="light" size="small">已封</el-tag>
                <el-tag v-else type="danger" effect="light" size="small">未封</el-tag>
              </template>
            </el-table-column>
            <template #empty>近7天无攻击 IP 记录</template>
          </el-table>

          <div class="two-col">
            <div>
              <h4>攻击路径 Top（样本）</h4>
              <el-table :data="detail.path_top" stripe size="small">
                <el-table-column prop="path" label="路径" min-width="180" show-overflow-tooltip />
                <el-table-column prop="count" label="样本数" width="80" align="right" />
                <template #empty>无原始日志样本</template>
              </el-table>
            </div>
            <div>
              <h4>状态码分布（样本）</h4>
              <el-table :data="detail.status_dist" stripe size="small">
                <el-table-column prop="status" label="状态码" width="100" />
                <el-table-column prop="count" label="样本数" width="80" align="right" />
                <template #empty>无原始日志样本</template>
              </el-table>
            </div>
          </div>
          <div class="hint mt">{{ detail.path_note }}（样本 {{ detail.sample_docs }} 条）</div>

          <h4>攻击时间线（近7天）</h4>
          <el-table :data="detail.timeline" stripe size="small" max-height="300">
            <el-table-column prop="time" label="时间" width="165" />
            <el-table-column prop="ip" label="IP" min-width="130" />
            <el-table-column prop="domain" label="域名" min-width="170" />
            <el-table-column prop="country" label="国家" width="100">
              <template #default="{ row }">{{ row.country || '—' }}</template>
            </el-table-column>
            <el-table-column prop="attack_count" label="次数" width="80" align="right" />
            <el-table-column label="状态" width="90">
              <template #default="{ row }">
                <el-tag :type="row.blocked ? 'info' : 'danger'" effect="light" size="small">
                  {{ row.blocked ? '已封' : '未封' }}
                </el-tag>
              </template>
            </el-table-column>
            <template #empty>近7天无攻击记录</template>
          </el-table>
        </div>
      </div>
      <template #footer>
        <el-button @click="detailVisible = false">关闭</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { assets } from '@/api'

const rows = ref([])
const range = ref('7d')
const loading = ref(false)
const loadError = ref('')
const scoreNote = ref('')
const detailVisible = ref(false)
const detailLoading = ref(false)
const detailError = ref('')
const detail = ref(null)

const pendingCount = computed(() => rows.value.filter(r => !r.confirmed).length)
const highThreatCount = computed(() => rows.value.filter(r => ['高', '严重'].includes(r.threat?.level)).length)
const totalAttacks = computed(() => rows.value.reduce(
  (s, r) => s + (range.value === '24h' ? r.attack_count_24h : r.attack_count_7d), 0))
const totalBlocked = computed(() => rows.value.reduce((s, r) => s + r.block_status.blocked_ips, 0))
const totalUnblocked = computed(() => rows.value.reduce((s, r) => s + r.block_status.unblocked_ips, 0))

const importanceLabel = (v) => ({ low: '低', medium: '中', high: '高', critical: '严重' }[v] || v)
const severityLabel = (v) => ({ low: '低', medium: '中', high: '高', critical: '严重' }[v] || v || '无')
const levelClass = (v) => ({ 严重: 'lv-critical', 高: 'lv-high', 中: 'lv-medium', 低: 'lv-low' }[v] || '')
const trendOf = (row) => (range.value === '24h' ? row.trend_24h : row.trend_7d) || []
const trendTitle = (row) => trendOf(row).join(' / ')
function barHeight(row, v) {
  const max = Math.max(...trendOf(row), 1)
  return `${Math.max(8, Math.round((v / max) * 100))}%`
}
function onRangeChange() {
  ElMessage.success(range.value === '24h' ? '已切到近24小时' : '已切到近7天')
}

async function reload() {
  loading.value = true
  loadError.value = ''
  try {
    const res = await assets.posture()
    rows.value = res.data.list || []
    scoreNote.value = res.data.score_note || ''
  } catch (e) {
    loadError.value = e.message || '加载失败'
    if (!e?._shown) ElMessage.error(loadError.value)
  } finally {
    loading.value = false
  }
}

async function showDetail(row) {
  detailVisible.value = true
  detailLoading.value = true
  detailError.value = ''
  detail.value = null
  try {
    const res = await assets.postureDetail(row.id)
    detail.value = res.data
  } catch (e) {
    detailError.value = e.message || '加载失败'
    if (!e?._shown) ElMessage.error(detailError.value)
  } finally {
    detailLoading.value = false
  }
}

onMounted(reload)
</script>

<style lang="scss" scoped>
.page { width: 100%; }
.page-header { display: flex; align-items: center; gap: 12px; margin-bottom: 12px; flex-wrap: wrap; }
.page-header h2 { margin: 0 0 2px; font-size: 20px; color: var(--el-text-color-primary); }
.page-sub { color: var(--el-text-color-secondary); font-size: 13px; line-height: 1.5; }
.summary-row { display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 12px; }
.summary-chip {
  padding: 6px 14px; border-radius: 999px; font-size: 13px;
  background: var(--el-bg-color); color: var(--el-text-color-regular);
  border: 1px solid var(--el-border-color-light);
  b { font-size: 15px; color: var(--el-text-color-primary); margin-left: 2px; }
  &.warn b { color: var(--el-color-warning-dark-2); }
  &.danger b { color: var(--el-color-danger); }
  &.ok b { color: var(--el-color-success-dark-2); }
}
.mb { margin-bottom: 12px; }
.posture-table { width: 100%; }
.posture-table :deep(.el-table__row) { cursor: pointer; }
.posture-table :deep(.el-table__cell) { padding: 10px 0; }
.posture-table :deep(.cell) { line-height: 1.5; }
.domain-cell { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.domain { font-weight: 600; font-size: 15px; color: var(--el-text-color-primary); word-break: break-all; }
.sub { color: var(--el-text-color-secondary); font-size: 12.5px; margin-top: 2px; }
.failed { color: var(--el-color-danger); }
.score-badge {
  display: inline-flex; align-items: baseline; gap: 5px;
  min-width: 72px; justify-content: center;
  padding: 4px 10px; border-radius: 999px; border: 1px solid;
  font-size: 17px; font-weight: 700;
  small { font-size: 12px; font-weight: 600; }
  &.big { font-size: 24px; padding: 6px 16px; }
}
.lv-critical { background: var(--el-color-danger-light-9); color: var(--el-color-danger-dark-2); border-color: var(--el-color-danger-light-5); }
.lv-high { background: var(--el-color-warning-light-9); color: var(--el-color-warning-dark-2); border-color: var(--el-color-warning-light-5); }
.lv-medium { background: #fdf6e3; color: #8a6d00; border-color: #e8d48b; }
.lv-low { background: var(--el-color-success-light-9); color: var(--el-color-success-dark-2); border-color: var(--el-color-success-light-5); }
.spark { display: flex; align-items: flex-end; gap: 3px; height: 34px; }
.spark-bar {
  flex: 1; min-height: 3px; border-radius: 2px 2px 0 0;
  background: var(--el-color-primary-light-3);
}
.hint { color: var(--el-text-color-secondary); font-size: 12.5px; }
.mt { margin-top: 10px; }
.detail-head { display: flex; align-items: center; gap: 10px; margin-bottom: 6px; flex-wrap: wrap; }
.detail h4 { margin: 18px 0 8px; font-size: 14px; color: var(--el-text-color-primary); }
.two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }
@media (max-width: 760px) { .two-col { grid-template-columns: 1fr; } }
</style>
