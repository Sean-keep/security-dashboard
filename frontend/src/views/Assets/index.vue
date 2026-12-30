<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h2>域名资产</h2>
        <div class="page-sub">
          登记主域名后，子域名攻击自动归属；自动封堵只封资产内域名，资产外只告警（手动封仍可）。
          威胁评分 0-100：近24h攻击次数30 + 近7d独立IP20 + 最高严重程度20 + 最近攻击15 + 未封比例10 + 趋势5，点分数看构成。
        </div>
      </div>
      <el-button type="primary" :icon="Plus" @click="openCreate">登记资产</el-button>
    </div>

    <el-card shadow="never">
      <el-table :data="rows" v-loading="loading" stripe
        :default-sort="{ prop: 'threat.score', order: 'descending' }">
        <el-table-column label="威胁评分" width="170" sortable prop="threat.score">
          <template #default="{ row }">
            <el-button link @click="showFactors(row)">
              <span class="score" :class="levelClass(row.threat.level)">{{ row.threat.score }}</span>
              <el-tag :type="levelTag(row.threat.level)" effect="light" size="small">{{ row.threat.level }}</el-tag>
            </el-button>
          </template>
        </el-table-column>
        <el-table-column prop="domain" label="主域名" min-width="190" />
        <el-table-column prop="business_line" label="业务线" min-width="120" />
        <el-table-column prop="owner" label="负责人" width="110" />
        <el-table-column label="重要程度" width="110">
          <template #default="{ row }">{{ importanceLabel(row.importance) }}</template>
        </el-table-column>
        <el-table-column label="近24h攻击" width="110">
          <template #default="{ row }">{{ row.threat.attack_count_24h }}</template>
        </el-table-column>
        <el-table-column label="攻击IP(7d)" width="110">
          <template #default="{ row }">{{ row.threat.attack_ips_7d }}（已封 {{ row.threat.blocked_ips }}）</template>
        </el-table-column>
        <el-table-column label="最近攻击" width="170">
          <template #default="{ row }">{{ row.threat.last_attack_at || '—' }}</template>
        </el-table-column>
        <el-table-column label="自动封堵" width="100">
          <template #default="{ row }">
            <el-tag :type="row.allow_auto_block && row.enabled ? 'success' : 'info'" effect="light">
              {{ row.enabled ? (row.allow_auto_block ? '允许' : '只告警') : '已停用' }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="CF Zone" min-width="150">
          <template #default="{ row }">{{ row.cf_zone_name || (row.cf_zone_id ? row.cf_zone_id : '封堵时自动查找') }}</template>
        </el-table-column>
        <el-table-column label="操作" width="150" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" @click="openEdit(row)">编辑</el-button>
            <el-button link type="danger" @click="remove(row)">删除</el-button>
          </template>
        </el-table-column>
        <template #empty>暂无资产。登记域名后自动封堵才会按资产过滤；未登记任何资产时行为与旧版一致。</template>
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
        <el-form-item label="自动封堵">
          <el-switch v-model="form.allow_auto_block" />
          <span class="hint">关 = 该资产只告警不自动封</span>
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

    <el-dialog v-model="factorVisible" :title="`${factorAsset?.domain || ''} 威胁评分构成`" width="560px">
      <div v-if="factorAsset">
        <div class="factor-total">
          总分 <span class="score" :class="levelClass(factorAsset.threat.level)">{{ factorAsset.threat.score }}</span>
          / 100 · {{ factorAsset.threat.level }}
        </div>
        <el-table :data="factorAsset.threat.factors" stripe>
          <el-table-column prop="name" label="因子" min-width="200" />
          <el-table-column prop="value" label="实际值" min-width="150" />
          <el-table-column label="得分" width="110">
            <template #default="{ row }">{{ row.score }} / {{ row.max }}</template>
          </el-table-column>
        </el-table>
        <div class="hint mt">数据来自地址台账与封堵台账；无攻击数据时为 0 分。</div>
      </div>
    </el-dialog>
  </div>
</template>

<script setup>
import { onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus } from '@element-plus/icons-vue'
import { assets } from '@/api'

const rows = ref([])
const loading = ref(false)
const saving = ref(false)
const dialogVisible = ref(false)
const editing = ref(null)
const factorVisible = ref(false)
const factorAsset = ref(null)
const form = reactive({
  domain: '', business_line: '', owner: '', importance: 'medium',
  allow_auto_block: true, enabled: true, remark: '',
})

const importanceLabel = (v) => ({ low: '低', medium: '中', high: '高', critical: '严重' }[v] || v)
const levelTag = (v) => ({ 严重: 'danger', 高: 'warning', 中: '', 低: 'success' }[v] || 'info')
const levelClass = (v) => ({ 严重: 'lv-critical', 高: 'lv-high', 中: 'lv-medium', 低: 'lv-low' }[v] || '')

async function reload() {
  loading.value = true
  try {
    const res = await assets.list()
    rows.value = res.data.list || []
  } catch (e) {
    ElMessage.error(e.message || '加载失败')
  } finally {
    loading.value = false
  }
}

function openCreate() {
  editing.value = null
  Object.assign(form, {
    domain: '', business_line: '', owner: '', importance: 'medium',
    allow_auto_block: true, enabled: true, remark: '',
  })
  dialogVisible.value = true
}

function openEdit(row) {
  editing.value = row
  Object.assign(form, {
    domain: row.domain, business_line: row.business_line, owner: row.owner,
    importance: row.importance, allow_auto_block: row.allow_auto_block,
    enabled: row.enabled, remark: row.remark,
  })
  dialogVisible.value = true
}

async function save() {
  if (!editing.value && !form.domain.trim()) return ElMessage.warning('请填写主域名')
  saving.value = true
  try {
    const res = editing.value
      ? await assets.update(editing.value.id, { ...form })
      : await assets.create({ ...form, domain: form.domain.trim() })
    ElMessage.success(res.msg || '已保存')
    dialogVisible.value = false
    await reload()
  } catch (e) {
    ElMessage.error(e.message || '保存失败')
  } finally {
    saving.value = false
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
    ElMessage.error(e.message || '删除失败')
  }
}

function showFactors(row) {
  factorAsset.value = row
  factorVisible.value = true
}

onMounted(reload)
</script>

<style lang="scss" scoped>
.page { max-width: 1400px; margin: 0 auto; }
.page-header { display: flex; align-items: flex-start; gap: 16px; margin-bottom: 16px; }
.page-header h2 { margin: 0 0 4px; font-size: 20px; }
.page-sub { color: var(--el-text-color-secondary); font-size: 13px; line-height: 1.6; max-width: 900px; }
.page-header .el-button { margin-left: auto; flex-shrink: 0; }
.score { font-size: 18px; font-weight: 700; margin-right: 8px; }
.lv-critical { color: #c0392b; }
.lv-high { color: #d35400; }
.lv-medium { color: #b7950b; }
.lv-low { color: #1e8449; }
.hint { margin-left: 10px; color: var(--el-text-color-secondary); font-size: 12.5px; }
.factor-total { font-size: 15px; margin-bottom: 12px; }
.mt { margin-top: 10px; margin-left: 0; }
</style>
