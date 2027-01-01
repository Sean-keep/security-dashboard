<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h2>资产域名</h2>
        <div class="page-sub">攻击域名自动识别进资产（待确认只告警不自动封）；攻击概览随今天/昨天/近7天窗口同口径，风险参考分是标准评分口径不随窗口变。点评分或详情看构成与明细。</div>
      </div>
      <el-radio-group v-model="overviewWindow" style="margin-left:auto" @change="reload">
        <el-radio-button value="today">今天</el-radio-button>
        <el-radio-button value="yesterday">昨天</el-radio-button>
        <el-radio-button value="7d">近7天</el-radio-button>
      </el-radio-group>
      <el-select v-model="sourceFilter" style="width:170px" placeholder="全部来源">
        <el-option label="全部来源" value="" />
        <el-option label="自动识别待确认" value="pending" />
        <el-option label="人工登记" value="manual" />
        <el-option label="已确认" value="confirmed" />
      </el-select>
      <el-button v-if="canWrite" type="primary" :icon="Plus" @click="openCreate">登记资产</el-button>
    </div>

    <div class="summary-row">
      <span class="summary-chip">资产 <b>{{ rows.length }}</b></span>
      <span class="summary-chip warn">待确认 <b>{{ pendingCount }}</b></span>
      <span class="summary-chip danger">高威胁 <b>{{ highThreatCount }}</b></span>
      <span class="summary-chip ok">已开自动封堵 <b>{{ autoBlockCount }}</b></span>
    </div>

    <el-card shadow="never">
      <el-table :data="filteredRows" v-loading="loading" stripe class="asset-table"
        :default-sort="{ prop: 'threat.sort_score', order: 'descending' }"
        @row-click="showDetail">
        <el-table-column label="风险参考分" width="128" align="center" sortable prop="threat.sort_score">
          <template #default="{ row }">
            <span class="score-badge" :class="levelClass(row.threat.effective_level || row.threat.level)"
              :title="`综合风险分 ${row.threat.score} · 威胁评分 ${row.threat.threat_score ?? row.threat.score}（${row.threat.threat_level || row.threat.level}）`">
              {{ row.threat.score }}<small>{{ row.threat.effective_level || row.threat.level }}</small>
              <small v-if="(row.threat.threat_score ?? row.threat.score) !== row.threat.score">威胁{{ row.threat.threat_score }}</small>
            </span>
          </template>
        </el-table-column>
        <el-table-column label="域名" min-width="205">
          <template #default="{ row }">
            <div class="domain-cell">
              <span class="domain">{{ row.domain }}</span>
              <el-tag v-if="!row.confirmed" type="warning" effect="dark" size="small">待确认</el-tag>
              <el-tag v-else-if="row.source === 'auto_discovered'" type="info" effect="light" size="small">自动识别</el-tag>
            </div>
            <div class="sub">{{ row.business_line || '未填业务线' }} · 资产等级 {{ row.asset_level || 'S3' }} · 重要程度 {{ importanceLabel(row.importance) }}</div>
          </template>
        </el-table-column>
        <el-table-column :label="`攻击概览（${overviewWindowLabel}）`" min-width="295">
          <template #default="{ row }">
            <div class="nowrap-text">{{ overviewWindowLabel }} {{ row.overview?.attack_count ?? 0 }} 次 · 独立IP {{ row.overview?.attack_ip_count ?? 0 }}（已封 {{ row.overview?.blocked_ips ?? 0 }} · 未封 {{ row.overview?.unblocked_ips ?? 0 }}）</div>
            <div class="sub nowrap-text">{{ overviewWindowLabel }}最近 {{ row.overview?.last_attack_at || '—' }}</div>
          </template>
        </el-table-column>
        <el-table-column label="负责人" width="170" class-name="nowrap-cell">
          <template #default="{ row }"><span class="nowrap-text">{{ row.owner || '—' }}</span></template>
        </el-table-column>
        <el-table-column label="自动封堵" width="162" class-name="nowrap-cell">
          <template #default="{ row }">
            <el-switch :model-value="row.allow_auto_block && row.enabled" size="small"
              :disabled="!canWrite || !row.confirmed || !row.enabled"
              @click.stop @change="(v) => toggleAutoBlock(row, v)" />
            <span class="sub inline">{{ !row.confirmed ? '待确认只告警' : !row.enabled ? '已停用' : row.allow_auto_block ? '允许' : '只告警' }}</span>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="202" align="right" class-name="nowrap-cell" fixed="right">
          <template #default="{ row }">
            <el-button v-if="canWrite && !row.confirmed" link type="warning" @click.stop="confirmAsset(row)">确认</el-button>
            <el-button link type="primary" @click.stop="showDetail(row)">详情</el-button>
            <el-button v-if="canWrite" link type="primary" @click.stop="openEdit(row)">编辑</el-button>
            <el-button v-if="canWrite" link type="danger" @click.stop="remove(row)">删除</el-button>
          </template>
        </el-table-column>
        <template #empty>暂无资产。攻击域名出现后会自动识别进来（待确认、只告警不自动封）。</template>
      </el-table>
    </el-card>

    <el-dialog v-model="dialogVisible" :title="editing ? '编辑资产' : '登记资产'" width="520px">
      <el-form label-width="100px">
        <el-form-item label="主域名">
          <el-input v-model="form.domain" :disabled="!!editing" placeholder="如 example.com（子域名自动归属）" />
        </el-form-item>
        <el-form-item label="业务线"><el-input v-model="form.business_line" /></el-form-item>
        <el-form-item label="负责人"><el-input v-model="form.owner" /></el-form-item>
        <el-form-item label="重要程度">
          <el-select v-model="form.importance" style="width:100%">
            <el-option label="低" value="low" /><el-option label="中" value="medium" />
            <el-option label="高" value="high" /><el-option label="严重" value="critical" />
          </el-select>
        </el-form-item>
        <el-form-item label="资产等级">
          <el-select v-model="form.asset_level" style="width:100%">
            <el-option label="S1（最重要，10分）" value="S1" /><el-option label="S2（8分）" value="S2" />
            <el-option label="S3（6分）" value="S3" /><el-option label="S4（3分）" value="S4" />
            <el-option label="S5（1分）" value="S5" />
          </el-select>
        </el-form-item>
        <el-form-item label="自动封堵">
          <el-switch v-model="form.allow_auto_block"
            :disabled="!!editing && !editing.confirmed" />
          <span class="hint">{{ editing && !editing.confirmed
            ? '待确认资产不能预置自动封堵，确认资产后再开启'
            : '关 = 该资产只告警不自动封' }}</span>
        </el-form-item>
        <el-form-item v-if="editing" label="启用">
          <el-switch v-model="form.enabled" />
        </el-form-item>
        <el-form-item label="备注"><el-input v-model="form.remark" type="textarea" :rows="2" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="save">保存</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="detailVisible" class="asset-detail-dialog"
      :title="detailAsset ? `资产详情 · ${detailAsset.domain}` : '资产详情'"
      width="min(780px, 94vw)" destroy-on-close>
      <div v-if="detailAsset" class="detail">
        <div class="detail-head">
          <span class="score-badge big" :class="levelClass(detailAsset.threat.level)"
            :title="`综合风险分 ${detailAsset.threat.score} · 威胁评分 ${detailAsset.threat.threat_score ?? detailAsset.threat.score}`">
            {{ detailAsset.threat.score }}<small>{{ detailAsset.threat.level }}</small>
          </span>
          <span>综合风险分 · 威胁评分 {{ detailAsset.threat.threat_score ?? detailAsset.threat.score }}（{{ detailAsset.threat.threat_level || detailAsset.threat.level }}）</span>
          <el-tag v-if="!detailAsset.confirmed" type="warning" effect="dark">自动识别待确认</el-tag>
          <el-tag v-else type="success" effect="light">已确认</el-tag>
        </div>
        <el-descriptions :column="2" border size="small">
          <el-descriptions-item label="业务线">{{ detailAsset.business_line || '—' }}</el-descriptions-item>
          <el-descriptions-item label="负责人">{{ detailAsset.owner || '—' }}</el-descriptions-item>
          <el-descriptions-item label="资产等级">{{ detailAsset.asset_level || 'S3' }}</el-descriptions-item>
          <el-descriptions-item label="重要程度">{{ importanceLabel(detailAsset.importance) }}</el-descriptions-item>
          <el-descriptions-item label="自动封堵">{{ !detailAsset.confirmed ? '待确认（只告警）' : detailAsset.enabled ? (detailAsset.allow_auto_block ? '允许' : '只告警') : '已停用' }}</el-descriptions-item>
          <el-descriptions-item label="来源">{{ detailAsset.source === 'auto_discovered' ? '自动识别' : '人工登记' }}</el-descriptions-item>
          <el-descriptions-item label="登记人">{{ detailAsset.created_by || '—' }}</el-descriptions-item>
          <el-descriptions-item label="CF Zone" :span="2">{{ detailAsset.cf_zone_name || detailAsset.cf_zone_id || '封堵时自动查找' }}</el-descriptions-item>
          <el-descriptions-item :label="`${overviewWindowLabel}攻击`">{{ detailAsset.overview?.attack_count ?? 0 }} 次</el-descriptions-item>
          <el-descriptions-item :label="`${overviewWindowLabel}攻击IP`">{{ detailAsset.overview?.attack_ip_count ?? 0 }}（已封 {{ detailAsset.overview?.blocked_ips ?? 0 }} · 未封 {{ detailAsset.overview?.unblocked_ips ?? 0 }}）</el-descriptions-item>
          <el-descriptions-item :label="`${overviewWindowLabel}最近攻击`" :span="2">{{ detailAsset.overview?.last_attack_at || '—' }}</el-descriptions-item>
          <el-descriptions-item label="备注" :span="2">{{ detailAsset.remark || '—' }}</el-descriptions-item>
          <el-descriptions-item label="创建时间" :span="2">{{ detailAsset.created_at || '—' }}</el-descriptions-item>
        </el-descriptions>
        <h4>风险参考分构成（台账累计口径，非逐事件精确统计）</h4>
        <el-table :data="detailAsset.threat.factors" stripe size="small">
          <el-table-column prop="name" label="因子" min-width="150" />
          <el-table-column prop="value" label="实际值" min-width="110" />
          <el-table-column label="得分" width="86">
            <template #default="{ row }">
              <span v-if="row.kind === 'multiplier'">{{ row.score > 0 ? '+' : '' }}{{ row.score }}分</span>
              <span v-else>{{ row.score }} / {{ row.max }}</span>
            </template>
          </el-table-column>
        </el-table>
        评分：当日攻击30 + 近7天独立IP10 + 严重程度15（按IP+资产+日归属、今日该等级IP数分段）+ 最近攻击10（≤10分钟满分、1小时一半）+ 未封堵风险15（未开自动封堵最高一半）+ 攻击请求获得200响应5（辅助证据，200不等于确认利用成功）+ 攻击趋势5（今日 vs 过去7天去峰日均）+ 历史告警继承5（今日之前未解决逐条衰减取最高），基础分95归一为威胁评分，再乘资产重要性乘数（S1×1.10/S2×1.05/S3×1.00/S4×0.95/S5×0.90）得综合风险分，封顶100。威胁评分不乘重要性，低等级资产高危威胁不被掩盖。
      </div>
      <template #footer>
        <el-button @click="detailVisible = false">关闭</el-button>
        <el-button v-if="canWrite && detailAsset && !detailAsset.confirmed" type="warning"
          @click="confirmAsset(detailAsset)">确认资产</el-button>
        <el-button v-if="canWrite && detailAsset" type="primary" @click="editFromDetail">编辑</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus } from '@element-plus/icons-vue'
import { assets } from '@/api'
import { useUserStore } from '@/store/user'

const userStore = useUserStore()
const canWrite = computed(() => userStore.hasPerm('block_ip'))
const rows = ref([])
const sourceFilter = ref('')
const overviewWindow = ref('today')
const overviewWindowLabel = computed(() =>
  ({ today: '今天', yesterday: '昨天', '7d': '近7天' }[overviewWindow.value]))
const filteredRows = computed(() => rows.value.filter(r =>
  !sourceFilter.value
  || (sourceFilter.value === 'pending' && !r.confirmed)
  || (sourceFilter.value === 'manual' && r.source === 'manual')
  || (sourceFilter.value === 'confirmed' && r.confirmed)))
const pendingCount = computed(() => rows.value.filter(r => !r.confirmed).length)
// 高威胁认双分较高者等级：S5 威胁高但综合被乘数压低时不漏数
const highThreatCount = computed(() => rows.value.filter(r => ['高', '严重'].includes(r.threat?.effective_level || r.threat?.threat_level || r.threat?.level)).length)
const autoBlockCount = computed(() => rows.value.filter(r => r.confirmed && r.enabled && r.allow_auto_block).length)
const loading = ref(false)
const saving = ref(false)
const dialogVisible = ref(false)
const editing = ref(null)
const detailVisible = ref(false)
const detailAsset = ref(null)
const form = reactive({
  domain: '', business_line: '', owner: '', importance: 'medium', asset_level: 'S3',
  allow_auto_block: true, enabled: true, remark: '',
})

const importanceLabel = (v) => ({ low: '低', medium: '中', high: '高', critical: '严重' }[v] || v)
const levelClass = (v) => ({ 严重: 'lv-critical', 高: 'lv-high', 中: 'lv-medium', 低: 'lv-low' }[v] || '')

async function reload() {
  loading.value = true
  try {
    const res = await assets.list(overviewWindow.value)
    rows.value = res.data.list || []
  } catch (e) {
    if (!e?._shown) ElMessage.error(e.message || '加载失败')
  } finally {
    loading.value = false
  }
}

function openCreate() {
  editing.value = null
  Object.assign(form, {
    domain: '', business_line: '', owner: '', importance: 'medium', asset_level: 'S3',
    allow_auto_block: true, enabled: true, remark: '',
  })
  dialogVisible.value = true
}

function openEdit(row) {
  editing.value = row
  Object.assign(form, {
    domain: row.domain, business_line: row.business_line, owner: row.owner,
    importance: row.importance, asset_level: row.asset_level || 'S3',
    // 待确认资产不预置自动封堵（存量预置值也不带进表单）
    allow_auto_block: row.confirmed ? row.allow_auto_block : false,
    enabled: row.enabled, remark: row.remark,
  })
  dialogVisible.value = true
}

async function save() {
  if (!editing.value && !form.domain.trim()) return ElMessage.warning('请填写主域名')
  saving.value = true
  try {
    const res = editing.value
      // 编辑不静默确认：不带 confirmed 字段，待确认资产改备注仍待确认；
      // 待确认资产保存时强制 allow_auto_block=false，不预置。
      ? await assets.update(editing.value.id, {
          ...form,
          allow_auto_block: editing.value.confirmed
            ? form.allow_auto_block : false,
        })
      : await assets.create({ ...form, domain: form.domain.trim() })
    ElMessage.success(res.msg || '已保存')
    dialogVisible.value = false
    await reload()
  } catch (e) {
    if (!e?._shown) ElMessage.error(e.message || '保存失败')
  } finally {
    saving.value = false
  }
}

async function confirmAsset(row) {
  try {
    // 确认不顺带开启自动封堵：存量预置值一并清掉，确认后
    // 由操作者在列表/编辑里明确开启。
    const res = await assets.update(row.id,
      { confirmed: true, allow_auto_block: false })
    ElMessage.success(res.msg || '已确认，自动封堵未开启，可在编辑里开启')
    await reload()
    if (detailVisible.value && detailAsset.value?.id === row.id) {
      detailAsset.value = rows.value.find(r => r.id === row.id) || detailAsset.value
    }
  } catch (e) {
    if (!e?._shown) ElMessage.error(e.message || '确认失败')
  }
}

async function remove(row) {
  try {
    await ElMessageBox.confirm(
      `删除资产 ${row.domain} 后，该域名攻击将按资产外处理（只告警不自动封），确认删除？`,
      '删除资产', { type: 'warning', confirmButtonText: '删除', cancelButtonText: '取消' })
  } catch { return }
  try {
    const res = await assets.remove(row.id)
    ElMessage.success(res.msg || '已删除')
    await reload()
  } catch (e) {
    if (!e?._shown) ElMessage.error(e.message || '删除失败')
  }
}

function editFromDetail() {
  const row = detailAsset.value
  detailVisible.value = false
  if (row) openEdit(row)
}

function showDetail(row) {
  detailAsset.value = row
  detailVisible.value = true
}

async function toggleAutoBlock(row, value) {
  try {
    const res = await assets.update(row.id, { allow_auto_block: value })
    ElMessage.success(res.msg || (value ? '已允许自动封堵' : '已改为只告警'))
    await reload()
  } catch (e) {
    if (!e?._shown) ElMessage.error(e.message || '保存失败')
    await reload()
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
.asset-table { width: 100%; }
.asset-table :deep(.el-table__row) { cursor: pointer; }
.asset-table :deep(.el-table__cell) { padding: 10px 0; }
.asset-table :deep(.cell) { line-height: 1.5; padding: 0 8px; word-break: break-word; }
.asset-table :deep(th .cell) { white-space: normal; word-break: break-word; }
.wrap-text { white-space: normal; word-break: break-all; line-height: 1.5; }
.nowrap-text { white-space: nowrap; }
.asset-table :deep(.nowrap-cell .cell) { white-space: nowrap; }
.domain-cell { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.domain { font-weight: 600; font-size: 15px; color: var(--el-text-color-primary); word-break: break-all; }
.sub { color: var(--el-text-color-secondary); font-size: 12.5px; margin-top: 2px; }
.sub.inline { margin-left: 8px; }
/* 评分徽标：浅底深字小面积着色，不用整块实色 */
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
.hint { color: var(--el-text-color-secondary); font-size: 12.5px; }
.mt { margin-top: 10px; }
.detail-head { display: flex; align-items: center; gap: 10px; margin-bottom: 14px; flex-wrap: wrap; }
.detail h4 { margin: 18px 0 8px; font-size: 14px; color: var(--el-text-color-primary); }
</style>
