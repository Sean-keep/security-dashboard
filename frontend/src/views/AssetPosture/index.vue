<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h2>资产态势</h2>
        <div class="page-sub">按资产维度看攻击行为：谁在打、打到什么程度、要不要处理；白名单 IP 不计入。攻击/国家/新IP/复犯/覆盖率随上方窗口（今天/昨天/近7天）同口径，风险参考分是标准评分口径不随窗口变。点资产看攻击 IP 并直接封堵。</div>
      </div>
      <div class="header-actions">
        <el-radio-group v-model="listWindow" @change="onListWindowChange">
          <el-radio-button value="today">今天</el-radio-button>
          <el-radio-button value="yesterday">昨天</el-radio-button>
          <el-radio-button value="7d">近7天</el-radio-button>
        </el-radio-group>
        <el-button :loading="loading" @click="reload">刷新</el-button>
      </div>
    </div>

    <div class="summary-row">
      <span class="summary-chip">资产 <b>{{ rows.length }}</b></span>
      <span class="summary-chip warn">待确认 <b>{{ pendingCount }}</b></span>
      <span class="summary-chip danger">高威胁 <b>{{ highThreatCount }}</b></span>
      <span class="summary-chip">{{ listWindowLabel }}攻击 <b>{{ totalAttacks }}</b> 次</span>
      <span class="summary-chip danger">{{ listWindowLabel }}未封高危资产 <b>{{ lowCoverageCount }}</b></span>
      <span class="summary-chip ok">{{ listWindowLabel }}已封 IP <b>{{ totalBlocked }}</b></span>
      <span class="summary-chip danger">{{ listWindowLabel }}未封 IP <b>{{ totalUnblocked }}</b></span>
    </div>

    <el-alert v-if="loadError" type="error" show-icon :closable="false" class="mb">
      <template #title>加载失败：{{ loadError }}</template>
      <el-button link type="primary" @click="reload">重试</el-button>
    </el-alert>

    <el-card shadow="never">
      <el-table :data="rows" v-loading="loading" stripe class="posture-table"
        @row-click="showDetail">
        <el-table-column label="风险参考分" width="128" align="center">
          <template #default="{ row }">
            <span class="score-badge" :class="levelClass(row.threat.level)"
              :title="`风险参考分 ${row.threat.score}（${row.threat.level}）`">
              {{ row.threat.score }}<small>{{ row.threat.level }}</small>
            </span>
          </template>
        </el-table-column>
        <el-table-column label="资产" min-width="225">
          <template #default="{ row }">
            <div class="domain-cell">
              <span class="domain">{{ row.domain }}</span>
              <el-tag v-if="!row.confirmed" type="warning" effect="dark" size="small">待确认</el-tag>
              <el-tag v-if="!row.enabled" type="info" effect="light" size="small">已停用</el-tag>
            </div>
            <div class="sub">{{ row.business_line || '未填业务线' }} · {{ row.owner || '未填负责人' }} · 重要程度 {{ importanceLabel(row.importance) }}</div>
          </template>
        </el-table-column>
        <el-table-column :label="`攻击（${listWindowLabel}）`" min-width="215">
          <template #default="{ row }">
            <div><b>{{ row.attack_count }}</b> 次 / {{ row.attack_ip_count }} IP
              <span v-if="listWindow === 'today' && row.vs_yesterday_pct !== null" :class="row.vs_yesterday_pct > 0 ? 'failed' : 'ok-text'">
                {{ row.vs_yesterday_pct > 0 ? '↑' : row.vs_yesterday_pct < 0 ? '↓' : '→' }}{{ Math.abs(row.vs_yesterday_pct) }}%
              </span>
            </div>
            <div class="sub">今天 {{ row.attack_count_today }} · 昨天 {{ row.attack_count_yesterday }} · 近7天 {{ row.attack_count_7d }} 次</div>
          </template>
        </el-table-column>
        <el-table-column :label="`趋势（${listWindowLabel}）`" width="142">
          <template #default="{ row }">
            <svg v-if="trendOf(row).some(v => v > 0)" class="spark-line" viewBox="0 0 120 34"
              preserveAspectRatio="none" :title="trendTitle(row)">
              <polyline :points="sparkPoints(row)" fill="none" stroke="#2563eb"
                stroke-width="2" stroke-linejoin="round" />
            </svg>
            <div v-else class="sub">{{ listWindowLabel }}无攻击</div>
            <div class="sub">{{ row.trend_label }}</div>
          </template>
        </el-table-column>
        <el-table-column :label="`来源国家 Top（${listWindowLabel}）`" min-width="185">
          <template #default="{ row }">
            <span v-if="row.country_top.length">
              {{ row.country_top.slice(0, 3).map(c => `${c.country} ${c.count}`).join(' · ') }}
            </span>
            <span v-else class="sub">无数据</span>
          </template>
        </el-table-column>
        <el-table-column :label="`新 IP / 复犯（${listWindowLabel}）`" width="138">
          <template #default="{ row }">
            <div>新 <b>{{ row.new_ips }}</b> · 复犯 <b :class="row.repeat_ips ? 'failed' : ''">{{ row.repeat_ips }}</b></div>
            <div class="sub">复犯=封过又来</div>
          </template>
        </el-table-column>
        <el-table-column :label="`封堵覆盖率（${listWindowLabel}）`" min-width="185">
          <template #default="{ row }">
            <div><b :class="coverageClass(row)">{{ row.coverage_rate === null ? '—' : row.coverage_rate + '%' }}</b> 已封 {{ row.block_status.blocked_ips }} · 未封 {{ row.block_status.unblocked_ips }}</div>
            <div class="sub">
              <span v-if="row.block_status.pending">待确认封堵 {{ row.block_status.pending }} </span>
              <span v-if="row.block_status.failed" class="failed">封堵失败 {{ row.block_status.failed }}</span>
              <span v-if="!row.block_status.pending && !row.block_status.failed">
                {{ row.confirmed ? (row.allow_auto_block ? '自动封堵开' : '只告警') : '待确认只告警' }}
              </span>
            </div>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="78" align="right">
          <template #default="{ row }">
            <el-button link type="primary" @click.stop="showDetail(row)">详情</el-button>
          </template>
        </el-table-column>
        <template #empty>暂无资产。攻击域名出现后会自动识别进资产域名，确认后这里按资产看态势。</template>
      </el-table>
    </el-card>
    <div class="hint mt">{{ scoreNote }}</div>

    <el-dialog v-model="detailVisible" class="posture-detail-dialog"
      :title="detail ? `资产态势 · ${detail.domain}` : '资产态势'"
      width="min(1180px, 96vw)" destroy-on-close>
      <div v-loading="detailLoading">
        <el-alert v-if="detailError" type="error" show-icon :closable="false">
          <template #title>详情加载失败：{{ detailError }}</template>
        </el-alert>
        <div v-if="detail" class="detail">
          <div class="detail-head">
            <span class="score-badge big" :class="levelClass(detail.threat.level)"
              :title="`风险参考分 ${detail.threat.score}（${detail.threat.level}）`">
              {{ detail.threat.score }}<small>{{ detail.threat.level }}</small>
            </span>
            <span>风险参考分</span>
            <el-tag v-if="!detail.confirmed" type="warning" effect="dark">自动识别待确认</el-tag>
            <span class="sub">{{ ipWindowLabel }} {{ detail.attack_count }} 次 / {{ detail.attack_ip_count }} IP（今天 {{ detail.attack_count_today }} · 昨天 {{ detail.attack_count_yesterday }} · 近7天 {{ detail.attack_count_7d }}）· {{ ipWindowLabel }}覆盖率 {{ detail.coverage_rate === null ? '—' : detail.coverage_rate + '%' }} · 新 IP {{ detail.new_ips }} · 复犯 {{ detail.repeat_ips }} · 最近 {{ detail.last_attack_at || '—' }}</span>
          </div>

          <h4>攻击类型（{{ ipRow ? `${ipRow.ip} · ` : '资产整体 · ' }}{{ ipWindowLabel }}分类，点类型看接口 Top10 并筛选下方列表）</h4>
          <div v-if="detail.attack_types_note && !(ipRow && !displayedAttackTypes.length)" class="sub">{{ detail.attack_types_note }}</div>
          <div class="type-row">
            <span v-if="ipRow && !displayedAttackTypes.length" class="sub">{{ detail.attack_types_note || '该 IP 无攻击类型数据' }}</span>
            <button v-for="t in displayedAttackTypes" :key="t.type" type="button"
              class="summary-chip type-chip"
              :class="{ danger: t.type === '200成功' && t.count,
                        active: selectedType === t.type }"
              :disabled="!t.count" @click="toggleType(t)">
              {{ t.type }} <b>{{ t.count }}</b>
            </button>
            <el-button v-if="selectedType" link type="primary"
              @click="selectedType = ''">清除筛选</el-button>
            <el-button v-if="ipRow" link type="primary"
              @click="clearIpRow">看资产整体</el-button>
          </div>
          <div v-if="selectedTypeDetail" class="type-detail">
            <div class="sub">{{ selectedType }}样本 {{ selectedTypeDetail.count }} 条<template v-if="ipRow"> · {{ ipRow.ip }}</template><template v-else> · 涉及 {{ selectedTypeDetail.ips?.length || 0 }} 个 IP</template>（样本口径，非全量）</div>
            <div v-if="selectedTypeDetail.paths?.length" class="type-paths">
              <div class="sub">接口 Top{{ selectedTypeDetail.paths.length }}（归一化路径）</div>
              <div v-for="p in selectedTypeDetail.paths" :key="p.path" class="type-path-row">
                <span class="type-path">{{ p.path }}</span><span>{{ p.count }}</span>
              </div>
            </div>
            <div v-if="!ipRow && selectedTypeDetail.ips?.length" class="type-ips">
              <el-button v-for="e in selectedTypeDetail.ips" :key="e.ip" link
                type="primary" @click="showIp({ ip: e.ip })">
                {{ e.ip }}（{{ e.count }}）</el-button>
            </div>
          </div>

          <div class="ip-list-head">
            <h4>攻击 IP（{{ ipWindowLabel }}，按最近攻击倒序，白名单不计次数；点 IP 在下方看攻击趋势与 IP-域名关系图）</h4>
            <el-radio-group v-model="ipWindow" size="small" @change="onIpWindowChange">
              <el-radio-button value="today">今天</el-radio-button>
              <el-radio-button value="yesterday">昨天</el-radio-button>
              <el-radio-button value="7d">近7天</el-radio-button>
            </el-radio-group>
          </div>
          <div v-if="detail.attack_ips_truncated" class="sub">攻击 IP 共 {{ detail.attack_ips_total }} 个，仅显示前 {{ detail.attack_ips.length }} 个</div>
          <div v-if="detail.attack_ip_domains_note" class="sub">{{ detail.attack_ip_domains_note }}</div>
          <div v-if="canBlock" class="batch-bar">
            <el-button type="danger" size="small" :disabled="!selectedIps.length"
              @click="openBatchBlock">批量封堵{{ selectedIps.length ? `（${selectedIps.length} 个 IP）` : '' }}</el-button>
            <span class="sub">勾选多个未封 IP 统一选渠道/时长；Cloudflare 逐 IP 逐关联域名下发，GCP/脚本逐 IP，白名单跳过明示</span>
          </div>
          <el-table ref="ipTableRef" :data="filteredIps" stripe size="small" max-height="300"
            :default-sort="{ prop: 'last_attack_at', order: 'descending' }"
            :row-class-name="ipRowClass" @row-click="showIp"
            @selection-change="onIpSelectionChange">
            <el-table-column v-if="canBlock" type="selection" width="42"
              :selectable="ipSelectable" />
            <el-table-column label="IP" min-width="150">
              <template #default="{ row }">
                <el-button link type="primary" @click="showIp(row)">{{ row.ip }}</el-button>
              </template>
            </el-table-column>
            <el-table-column prop="country" label="国家" width="92">
              <template #default="{ row }"><span class="wrap-text">{{ row.country || '—' }}</span></template>
            </el-table-column>
            <el-table-column label="攻击域名" min-width="230"><template #default="{ row }"><span class="wrap-text">{{ row.domains?.length ? row.domains.join('、') : (row.domain || '—') }}</span></template></el-table-column>
            <el-table-column prop="attack_count" label="次数" width="82" align="right" sortable />
            <el-table-column label="严重程度" width="88">
              <template #default="{ row }">{{ severityLabel(row.severity) }}</template>
            </el-table-column>
            <el-table-column prop="last_attack_at" label="最近攻击" width="176" sortable />
            <el-table-column label="状态" width="182" class-name="ip-status-cell">
              <template #default="{ row }">
                <el-tag v-if="row.whitelisted" type="success" effect="light" size="small">白名单</el-tag>
                <el-tag v-else-if="row.blocked" type="info" effect="light" size="small">已封</el-tag>
                <el-tag v-else type="danger" effect="light" size="small">未封</el-tag>
                <el-tag v-if="row.is_repeat" type="danger" effect="dark" size="small">复犯</el-tag>
                <el-tag v-if="row.is_new" type="warning" effect="light" size="small">新 IP</el-tag>
              </template>
            </el-table-column>
            <el-table-column label="操作" width="75" align="center" fixed="right">
              <template #default="{ row }">
                <el-button v-if="canBlock && !row.blocked && !row.whitelisted"
                  link type="danger" @click="openBlock(row)">封堵</el-button>
              </template>
            </el-table-column>
            <template #empty>{{ selectedType ? `${ipWindowLabel}「${selectedType}」样本 IP 不在攻击 IP 列表（次数为 0 或已截断），点上方 IP 看图表` : `${ipWindowLabel}无攻击 IP 记录` }}</template>
          </el-table>

          <div ref="ipChartRef" class="ip-chart">
            <h4>{{ ipRow ? `攻击图表 · ${ipRow.ip}（${ipWindowLabel} · 攻击趋势 / IP-域名关系）` : `攻击图表（${ipWindowLabel} · 攻击趋势 / IP-域名关系）` }}</h4>
            <div v-if="!ipRow" class="chart-placeholder">点上方攻击 IP 列表中的任意 IP，这里展开该 IP 的攻击趋势与 IP-域名关系图。</div>
            <div v-else-if="ipLoading" class="sub">正在按 IP 查询{{ ipWindowLabel }}原始日志…</div>
            <el-alert v-else-if="ipError" type="error" :closable="false" show-icon
              :title="ipError" />
            <div v-else-if="ipProfile">
              <div class="sub">原始日志 {{ ipProfile.total_docs }} 条 · 索引 {{ ipProfile.index }}</div>
              <el-alert v-if="ipProfile.reason" type="warning" :closable="false"
                show-icon :title="ipProfile.reason" class="mb" />
              <h5>攻击趋势（{{ ipWindowLabel }}，按域名分线，北京时间年月日时）</h5>
              <div v-if="trendLines.length" class="trend-chart">
                <svg viewBox="0 0 720 220" class="trend-svg" role="img"
                  aria-label="各域名攻击趋势曲线">
                  <line x1="44" y1="10" x2="44" y2="186" class="trend-axis" />
                  <line x1="44" y1="186" x2="700" y2="186" class="trend-axis" />
                  <text v-for="tick in trendTicks" :key="tick.ts"
                    :x="tick.x" y="204" class="trend-tick"
                    :text-anchor="tick.anchor">{{ tick.label }}</text>
                  <polyline v-for="line in trendLines" :key="line.domain"
                    :points="line.points" fill="none" :stroke="line.color"
                    stroke-width="2.5" stroke-linejoin="round" />
                  <circle v-for="pt in trendPoints" :key="pt.key"
                    :cx="pt.x" :cy="pt.y" r="3" :fill="pt.color">
                    <title>{{ pt.domain }} {{ pt.time }} {{ pt.count }} 次</title>
                  </circle>
                </svg>
                <div class="trend-legend">
                  <span v-for="line in trendLines" :key="line.domain">
                    <i :style="{ background: line.color }" />{{ line.domain }}
                  </span>
                </div>
              </div>
              <div v-else class="sub">无攻击趋势数据</div>
              <h5>攻击图（{{ ipWindowLabel }}，IP → 域名）</h5>
              <div v-if="graphNodes.length" class="attack-graph">
                <svg viewBox="0 0 760 480" class="graph-svg" role="img"
                  :aria-label="`${ipRow.ip} 攻击域名关系图`">
                  <line v-for="n in graphNodes" :key="`l-${n.domain}`"
                    x1="380" y1="240" :x2="n.x" :y2="n.y"
                    class="graph-edge" :stroke-width="n.width" />
                  <text v-for="n in graphNodes" :key="`c-${n.domain}`"
                    :x="(380 + n.x) / 2" :y="(240 + n.y) / 2 - 6"
                    class="graph-count">{{ n.count }}</text>
                  <circle cx="380" cy="240" r="46" class="graph-center" />
                  <text x="380" y="246" class="graph-center-sub">攻击IP</text>
                  <text x="438" y="246" class="graph-center-ip">{{ ipRow.ip }}</text>
                  <g v-for="n in graphNodes" :key="n.domain">
                    <circle :cx="n.x" :cy="n.y" :r="n.r" class="graph-domain" />
                    <text :x="n.x" :y="n.y + n.r + 22" class="graph-label" :text-anchor="n.anchor">{{ n.domain }}</text>
                  </g>
                </svg>
                <div class="sub">连线粗细与标签为攻击次数。</div>
              </div>
              <div v-else class="sub">原始日志无域名记录，无法绘制攻击图</div>
            </div>
            <div class="hint mt">{{ detail.asn_note }}</div>
          </div>

        </div>
      </div>
      <template #footer>
        <el-button @click="detailVisible = false">关闭</el-button>
      </template>
    </el-dialog>
    <BlockDialog v-model="blockVisible" :targets="blockTargets"
      default-reason="资产态势攻击IP手动封堵" @done="onBlocked" />
  </div>
</template>

<script setup>
import { computed, nextTick, onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { assets } from '@/api'
import BlockDialog from '@/components/BlockDialog.vue'
import { useUserStore } from '@/store/user'

const rows = ref([])
const loading = ref(false)
const loadError = ref('')
const scoreNote = ref('')
// Threat Score V3.0 单分，score_note 后端已是单分口径原样展示
const singleScoreNote = (note) => note || ''
const detailVisible = ref(false)
const detailLoading = ref(false)
const detailError = ref('')
const detail = ref(null)

const pendingCount = computed(() => rows.value.filter(r => !r.confirmed).length)
// 只认一个风险参考分：等级/计数/排序都跟展示分同口径
const highThreatCount = computed(() => rows.value.filter(r => ['高', '严重'].includes(r.threat?.level)).length)
const listWindow = ref('today')
const WINDOW_LABELS = { today: '今天', yesterday: '昨天', '7d': '近7天' }
const listWindowLabel = computed(() => WINDOW_LABELS[listWindow.value])
const totalAttacks = computed(() => rows.value.reduce((s, r) => s + (r.attack_count || 0), 0))
const lowCoverageCount = computed(() => rows.value.filter(
  r => r.coverage_rate !== null && r.coverage_rate < 80 && r.block_status.unblocked_ips > 0).length)
const userStore = useUserStore()
const canBlock = computed(() => userStore.hasPerm('block_ip'))
const ipRow = ref(null)
const ipWindow = ref('today')  // 详情默认跟随列表窗口，可切今天/昨天/近7天
const ipWindowLabel = computed(() => WINDOW_LABELS[ipWindow.value])
const ipChartRef = ref(null)
const ipProfile = ref(null)
const ipLoading = ref(false)
const ipError = ref('')
const selectedType = ref('')
// 选中 IP 只展示该 IP 的攻击类型/接口 Top10，未选展示资产整体
const displayedAttackTypes = computed(() => ipRow.value
  ? (detail.value?.attack_types_by_ip?.[ipRow.value.ip] || [])
  : (detail.value?.attack_types || []))
const selectedTypeDetail = computed(() =>
  displayedAttackTypes.value.find(t => t.type === selectedType.value) || null)
function clearIpRow() {
  ipRow.value = null
  ipProfile.value = null
  ipError.value = ''
  selectedType.value = ''
}
// 次数为 0 的 IP 不展示；选了攻击类型时只看该类型样本 IP
const filteredIps = computed(() => {
  const list = (detail.value?.attack_ips || []).filter(e => e.attack_count > 0)
  if (!selectedType.value) return list
  const ips = new Set((selectedTypeDetail.value?.ips || []).map(e => e.ip))
  return list.filter(e => ips.has(e.ip))
})
function toggleType(t) {
  selectedType.value = selectedType.value === t.type ? '' : t.type
  clearIpSelection()
}
const TREND_COLORS = ['#d93025', '#1a73e8', '#e8710a', '#188038',
  '#9334e6', '#0097a7', '#c2185b', '#5f6368', '#f9ab00', '#3949ab']
// 只画最近有攻击的域名曲线；无数据域名不画
// 趋势时间含年月日（北京时间 "YYYY-MM-DD HH:00"），横轴按真实时间缩放，
// 近7天不同日期同小时不重叠；旧数据只有 hour 时退回小时刻度
function trendTs(t) {
  return t.time ? Date.parse(`${t.time.replace(' ', 'T')}:00+08:00`) : t.hour
}
function trendLabel(ts) {
  if (ts < 100000) return `${ts}时`
  const d = new Date(ts + 8 * 3600 * 1000)
  const pad = n => String(n).padStart(2, '0')
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:00`
}
const trendRange = computed(() => {
  const all = (ipProfile.value?.domain_dist || [])
    .flatMap(d => (d.trend || []).map(trendTs))
  if (!all.length) return { min: 0, max: 23 }
  let min = Math.min(...all)
  let max = Math.max(...all)
  if (min === max) { min -= 3600000; max += 3600000 }
  return { min, max }
})
function trendX(ts) {
  const { min, max } = trendRange.value
  return Math.round(44 + ((ts - min) / (max - min)) * 656)
}
const trendTicks = computed(() => {
  const { min, max } = trendRange.value
  return [0, 1, 2, 3].map(i => {
    const ts = min + ((max - min) * i) / 3
    return { ts, x: trendX(ts), label: trendLabel(ts),
      anchor: i === 0 ? 'start' : i === 3 ? 'end' : 'middle' }
  })
})
const trendLines = computed(() => {
  const list = (ipProfile.value?.domain_dist || [])
    .filter(d => d.trend?.length).slice(0, 10)
  const max = Math.max(...list.flatMap(d => d.trend.map(t => t.count)), 1)
  return list.map((d, i) => ({
    domain: d.domain, color: TREND_COLORS[i % TREND_COLORS.length],
    points: d.trend.map(t => `${trendX(trendTs(t))},${trendY(t.count, max)}`).join(' '),
    raw: d.trend, max,
  }))
})
const trendPoints = computed(() => trendLines.value.flatMap(line =>
  line.raw.map(t => ({ key: `${line.domain}-${t.time || t.hour}`,
    domain: line.domain, time: t.time || `${t.hour}时`,
    count: t.count, color: line.color,
    x: trendX(trendTs(t)), y: trendY(t.count, line.max) }))))
function trendY(count, max) { return Math.round(186 - (count / max) * 168) }
const graphNodes = computed(() => {
  const list = (ipProfile.value?.domain_dist || []).slice(0, 12)
  const max = Math.max(...list.map(d => d.count), 1)
  return list.map((d, i) => {
    const angle = (i / Math.max(list.length, 1)) * Math.PI * 2 - Math.PI / 2
    const rx = list.length === 1 ? 0 : 272
    const ry = list.length === 1 ? -150 : 172
    const x = Math.round(380 + Math.cos(angle) * rx)
    return { ...d, x,
      y: Math.round(240 + Math.sin(angle) * ry),
      // 完整域名不截断；左右两侧标签向外对齐避免出界/重叠中心
      anchor: x < 300 ? 'end' : x > 460 ? 'start' : 'middle',
      r: Math.round(22 + (d.count / max) * 16),
      width: Math.max(1, Math.round((d.count / max) * 8)) }
  })
})
async function showIp(row) {
  if (ipRow.value?.ip !== row.ip) selectedType.value = ''
  ipRow.value = row
  ipProfile.value = null
  ipError.value = ''
  ipLoading.value = true
  await nextTick()
  ipChartRef.value?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  try {
    const reqWindow = ipWindow.value
    const res = await assets.postureIp(detail.value.id, row.ip, reqWindow)
    if (ipRow.value?.ip !== row.ip || ipWindow.value !== reqWindow) return
    ipProfile.value = res.data
    if (res.data?.error) ipError.value = res.data.error
  } catch (e) {
    if (ipRow.value?.ip === row.ip) {
      ipError.value = `原始日志查询失败：${e.message || '未知错误'}`
    }
  } finally {
    if (ipRow.value?.ip === row.ip) ipLoading.value = false
  }
}
const ipRowClass = ({ row }) => (ipRow.value && row.ip === ipRow.value.ip ? 'ip-selected' : '')
const blockVisible = ref(false)
const blockTargets = ref([])
const selectedIps = ref([])
const ipTableRef = ref(null)
// 已封/白名单不可勾选（封了也只会跳过/续期，避免误选）
const ipSelectable = (row) => !row.blocked && !row.whitelisted
function onIpSelectionChange(rows) { selectedIps.value = rows }
function clearIpSelection() {
  selectedIps.value = []
  ipTableRef.value?.clearSelection()
}
function ipTarget(row) {
  const domains = row.domains?.length
    ? row.domains
    : [row.domain || detail.value?.domain].filter(Boolean)
  return { ip: row.ip, domain: domains[0] || '', domains }
}
function openBlock(row) {
  blockTargets.value = [ipTarget(row)]
  blockVisible.value = true
}
function openBatchBlock() {
  if (!selectedIps.value.length) return
  blockTargets.value = selectedIps.value.map(ipTarget)
  blockVisible.value = true
}
async function onBlocked(results) {
  // 按逐渠道真实结果提示：失败/待确认/空结果不报成功
  const rows = Array.isArray(results) ? results : []
  const active = rows.filter(r => r.status === 'active').length
  const pending = rows.filter(r => r.status === 'pending').length
  const skipped = rows.filter(r => r.status === 'skipped').length
  const failed = rows.filter(r => !['active', 'pending', 'skipped'].includes(r.status)).length
  if (!rows.length) {
    ElMessage.error('封堵未返回结果，请到封堵列表核对')
  } else if (active && !pending && !failed && !skipped) {
    ElMessage.success(`封堵成功（${active} 条），刷新态势`)
  } else if (active) {
    ElMessage.warning(`部分封堵成功：成功 ${active} 条` +
      (pending ? `、待确认 ${pending} 条` : '') +
      (failed ? `、失败 ${failed} 条` : '') +
      (skipped ? `、跳过 ${skipped} 条（白名单/内网）` : '') + '，详见弹窗明细')
  } else if (pending && !failed) {
    ElMessage.warning(`已生成待确认封堵（${pending} 条），尚未生效，请在封堵列表确认` +
      (skipped ? `；跳过 ${skipped} 条（白名单/内网）` : ''))
  } else {
    ElMessage.error(`封堵未生效：失败 ${failed} 条` +
      (skipped ? `、跳过 ${skipped} 条（白名单/内网）` : '') +
      (pending ? `、待确认 ${pending} 条` : '') + '，详见弹窗明细')
  }
  clearIpSelection()
  await reload()
  if (detail.value) showDetail(detail.value)
}
const coverageClass = (row) => (row.coverage_rate !== null && row.coverage_rate < 80
  && row.block_status.unblocked_ips > 0 ? 'failed' : 'ok-text')
const totalBlocked = computed(() => rows.value.reduce((s, r) => s + r.block_status.blocked_ips, 0))
const totalUnblocked = computed(() => rows.value.reduce((s, r) => s + r.block_status.unblocked_ips, 0))

const importanceLabel = (v) => ({ low: '低', medium: '中', high: '高', critical: '严重' }[v] || v)
const severityLabel = (v) => ({ low: '低', medium: '中', high: '高', critical: '严重' }[v] || v || '无')
const levelClass = (v) => ({ 严重: 'lv-critical', 高: 'lv-high', 中: 'lv-medium', 低: 'lv-low' }[v] || '')
const trendOf = (row) => row.trend || row.trend_24h || []
const trendTitle = (row) => trendOf(row).join(' / ')
function sparkPoints(row) {
  const vals = trendOf(row)
  const max = Math.max(...vals, 1)
  return vals.map((v, i) => `${(i / Math.max(vals.length - 1, 1)) * 116 + 2},${32 - (v / max) * 28}`).join(' ')
}

async function reload() {
  loading.value = true
  loadError.value = ''
  try {
    const reqWindow = listWindow.value
    const res = await assets.posture(reqWindow)
    if (listWindow.value !== reqWindow) return
    // 只展示一个风险参考分，按展示分排序
    rows.value = [...(res.data.list || [])]
      .sort((a, b) => (b.threat?.score ?? 0) - (a.threat?.score ?? 0))
    scoreNote.value = singleScoreNote(res.data.score_note)
  } catch (e) {
    loadError.value = e.message || '加载失败'
    if (!e?._shown) ElMessage.error(loadError.value)
  } finally {
    loading.value = false
  }
}

async function showDetail(row, { keepIp = false } = {}) {
  clearIpSelection()
  detailVisible.value = true
  if (!keepIp) ipWindow.value = listWindow.value
  const selectedIp = keepIp ? ipRow.value?.ip : null
  if (!keepIp) {
    selectedType.value = ''
    ipRow.value = null
    ipProfile.value = null
    ipError.value = ''
  }
  detailLoading.value = true
  detailError.value = ''
  const reqWindow = ipWindow.value
  try {
    const res = await assets.postureDetail(row.id, reqWindow)
    if (ipWindow.value !== reqWindow) return
    detail.value = res.data
    if (selectedIp) {
      const next = (detail.value.attack_ips || []).find(e => e.ip === selectedIp)
      if (next) {
        showIp(next)  // 图表范围与列表选择同步重查
      } else {
        ipRow.value = null
        ipProfile.value = null
        ipError.value = ''
      }
    }
  } catch (e) {
    detailError.value = e.message || '加载失败'
    if (!e?._shown) ElMessage.error(detailError.value)
  } finally {
    detailLoading.value = false
  }
}

function onListWindowChange() { reload() }
function onIpWindowChange() {
  if (detail.value) showDetail(detail.value, { keepIp: true })
}

onMounted(reload)
</script>

<style lang="scss" scoped>
.page { width: 100%; }
.page-header { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 12px; flex-wrap: wrap; }
.header-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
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
.posture-table :deep(.cell) { line-height: 1.5; padding: 0 8px; word-break: break-word; }
.posture-table :deep(th .cell) { white-space: normal; }
.detail :deep(.el-table .cell) { padding: 0 8px; word-break: break-word; }
.wrap-text { white-space: normal; word-break: break-all; line-height: 1.5; }
.domain-cell { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.domain { font-weight: 600; font-size: 15px; color: var(--el-text-color-primary); word-break: break-all; }
.sub { color: var(--el-text-color-secondary); font-size: 12.5px; margin-top: 2px; }
.failed { color: var(--el-color-danger); }
.ok-text { color: var(--el-color-success-dark-2); }
.type-row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
.type-chip { cursor: pointer; font: inherit; }
.type-chip:disabled { cursor: not-allowed; opacity: .55; }
.type-chip.active { border-color: var(--el-color-primary);
  background: var(--el-color-primary-light-9); }
.type-detail { margin-top: 8px; padding: 10px 12px; border: 1px solid var(--el-border-color-light);
  border-radius: 8px; background: var(--el-fill-color-lighter); }
.type-path-row { display: flex; justify-content: space-between; gap: 16px; padding: 2px 0; }
.type-path { word-break: break-all; }
.type-ips { display: flex; gap: 4px 12px; flex-wrap: wrap; margin-top: 4px; }
.batch-bar { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin: 6px 0 8px; }
.ip-list-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.ip-list-head h4 { margin: 14px 0 8px; }
.score-badge {
  display: inline-flex; align-items: baseline; gap: 5px;
  min-width: 72px; justify-content: center; white-space: nowrap;
  padding: 4px 10px; border-radius: 999px; border: 1px solid;
  font-size: 17px; font-weight: 700;
  small { font-size: 12px; font-weight: 600; }
  &.big { font-size: 24px; padding: 6px 16px; }
}
.lv-critical { background: var(--el-color-danger-light-9); color: var(--el-color-danger-dark-2); border-color: var(--el-color-danger-light-5); }
.lv-high { background: var(--el-color-warning-light-9); color: var(--el-color-warning-dark-2); border-color: var(--el-color-warning-light-5); }
.lv-medium { background: #fdf6e3; color: #8a6d00; border-color: #e8d48b; }
.lv-low { background: var(--el-color-success-light-9); color: var(--el-color-success-dark-2); border-color: var(--el-color-success-light-5); }
.spark-line { width: 120px; height: 34px; display: block; }
.hint { color: var(--el-text-color-secondary); font-size: 12.5px; }
.mt { margin-top: 10px; }
.detail-head { display: flex; align-items: center; gap: 10px; margin-bottom: 6px; flex-wrap: wrap; }
.ip-chart { margin-top: 6px; padding: 4px 14px 14px; border: 1px solid var(--el-border-color-light); border-radius: 8px; background: var(--el-fill-color-lighter); }
.ip-chart h5 { margin: 14px 0 6px; font-size: 13px; color: var(--el-text-color-primary); }
.chart-placeholder { padding: 22px 0; text-align: center; color: var(--el-text-color-secondary); font-size: 13.5px; }
.detail :deep(.ip-selected td) { background: var(--el-color-primary-light-9) !important; }
.detail h4 { margin: 18px 0 8px; font-size: 14px; color: var(--el-text-color-primary); }
.hour-chart { display: flex; align-items: flex-end; gap: 3px; height: 110px; margin: 8px 0 4px; }
.hour-col { flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: flex-end; height: 100%; }
.hour-bar { width: 100%; min-height: 2px; border-radius: 2px 2px 0 0; background: var(--el-color-danger-light-3); }
.hour-col small { color: var(--el-text-color-secondary); font-size: 10px; margin-top: 3px; }
.bar-row { display: flex; align-items: center; gap: 10px; margin: 6px 0; font-size: 13px; }
.bar-label { width: 240px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.bar-track { flex: 1; height: 14px; background: var(--el-fill-color-light); border-radius: 3px; overflow: hidden; }
.bar-fill { display: block; height: 100%; background: var(--el-color-primary-light-3); }
.bar-fill.alt { background: var(--el-color-warning-light-3); }
.attack-graph { position: relative; background: #ffffff; border: 1px solid #d7dde6;
  border-radius: 8px; padding: 8px; }
.trend-chart { background: #ffffff; border: 1px solid #d7dde6;
  border-radius: 8px; padding: 8px; }
.graph-svg { width: 100%; height: auto; display: block; }
.graph-edge { stroke: #ef4444; stroke-opacity: .55; stroke-linecap: round; }
/* 图表内文字一律深色字配浅底（中心节点浅红底深红字），不用白色字体 */
.graph-count { fill: #b91c1c; font-size: 15px; font-weight: 700; text-anchor: middle; paint-order: stroke; stroke: #e5e7eb; stroke-width: 5px; }
.graph-center { fill: #fee2e2; stroke: #b91c1c; stroke-width: 2; }
.graph-center-ip { fill: #7f1d1d; font-size: 15px; font-weight: 700; text-anchor: start; paint-order: stroke; stroke: #e5e7eb; stroke-width: 4px; }
.graph-center-sub { fill: #991b1b; font-size: 13px; text-anchor: middle; }
.graph-domain { fill: #dbeafe; stroke: #1d4ed8; stroke-width: 2; }
.graph-label { fill: #111827; font-size: 16px; font-weight: 700; paint-order: stroke; stroke: #e5e7eb; stroke-width: 5px; }
.trend-svg { width: 100%; height: auto; display: block; }
.trend-axis { stroke: #9ca3af; }
.trend-tick { fill: #374151; font-size: 12px; font-weight: 600; }
.trend-legend { display: flex; flex-wrap: wrap; gap: 14px; font-size: 14px;
  color: #111827; font-weight: 600;
  i { display: inline-block; width: 14px; height: 3px; border-radius: 2px;
    margin-right: 5px; vertical-align: middle; } }
:deep(.ip-status-cell .cell) { white-space: nowrap; }
:deep(.ip-status-cell .el-tag + .el-tag) { margin-left: 4px; }
</style>
