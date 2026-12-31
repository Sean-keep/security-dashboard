<template>
  <el-card shadow="never">
    <template #header>
      <div class="table-toolbar">
        <span>共 <strong>{{ total }}</strong> 条记录
          <span class="count-note" title="规则窗口总数只累增量，重叠时间窗不重复计；攻击稳态持续时可能低估，历史数字为旧口径不回溯修正">
            攻击次数按窗口增量累计（重叠窗不重复计）
          </span>
        </span>
        <div>
          <span :title="canBlock ? '' : '无封禁权限（block_ip）'">
            <el-button v-if="canBlock" size="small" type="danger" plain :disabled="!multipleSelection.length" @click="openBlock(multipleSelection)">批量封堵</el-button>
          </span>
          <el-button v-if="canOperate" size="small" plain :disabled="!multipleSelection.length" @click="batchLookupCountry">批量查询国家</el-button>

          <el-button size="small" plain @click="exportCsv">导出CSV</el-button>
          <el-button v-if="canOperate" size="small" plain :disabled="!multipleSelection.length" @click="batchDelete">批量删除</el-button>
        </div>
      </div>
    </template>

    <el-table
      ref="tableRef"
      :data="tableData"
      stripe
      v-loading="loading"
      @selection-change="onSelectionChange"
      @sort-change="onSortChange"
    >
      <el-table-column type="selection" width="45" />
      <el-table-column prop="ip_address" label="攻击地址" min-width="150" sortable="custom">
        <template #default="{ row }">
          <span class="ip-text">{{ row.ip_address }}</span>
        </template>
      </el-table-column>
      <el-table-column prop="country" label="国家" width="100">
        <template #default="{ row }">
          <span v-if="row.country" class="country-text">{{ row.country }}</span>
          <span v-else-if="countryLoadingMap[row.ip_address]" class="loading-text">查询中…</span>
          <span v-else class="empty-text">-</span>
        </template>
      </el-table-column>
      <el-table-column prop="domain" label="攻击域名" min-width="190">
        <template #default="{ row }">
          <template v-if="rowDomains(row).length">
            <span>{{ rowDomains(row)[0].domain }}</span>
            <el-popover v-if="rowDomains(row).length > 1" trigger="click" :width="320">
              <template #reference>
                <el-button link type="primary" size="small">
                  等 {{ rowDomains(row).length }} 个域名
                </el-button>
              </template>
              <div v-for="d in rowDomains(row)" :key="d.domain" class="domain-row">
                <span>{{ d.domain }}</span>
                <span class="domain-meta">{{ d.attack_count }} 次 · {{ d.last_attack_at || '-' }}</span>
              </div>
            </el-popover>
          </template>
          <span v-else>-</span>
        </template>
      </el-table-column>
      <el-table-column prop="start_time" label="首次攻击时间" width="180" sortable="custom" show-overflow-tooltip />
      <el-table-column prop="end_time" label="最近攻击时间" width="180" sortable="custom" show-overflow-tooltip />
      <el-table-column prop="duration" label="持续时间" width="110" align="center" sortable="custom">
        <template #default="{ row }">
          <span>{{ formatDuration(row.duration) }}</span>
        </template>
      </el-table-column>
      <el-table-column prop="attack_count" label="攻击次数" width="120" align="center" sortable="custom">
        <template #header>
          <span title="窗口快照增量口径：同一批日志在重叠时间窗里只计一次">攻击次数</span>
        </template>
      </el-table-column>
      <el-table-column prop="severity" label="威胁等级" width="100" align="center">
        <template #default="{ row }">
          <el-tag :type="severityTag(row.severity)" size="small" effect="plain">
            {{ { critical: '严重', high: '高危', medium: '中危', low: '低危' }[row.severity] || row.severity }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column prop="created_at" label="入库时间" width="180" sortable="custom" show-overflow-tooltip />
      <el-table-column label="操作" width="210" fixed="right" align="center">
        <template #default="{ row }">
          <div class="row-actions">
            <span :title="canBlock ? '' : '无封禁权限（block_ip）'">
              <el-button v-if="canBlock" type="danger" link size="small" @click="openBlock([row])">封堵</el-button>
            </span>
            <el-button v-if="canOperate" type="primary" link size="small" @click="openEdit(row)">编辑</el-button>
            <el-button v-if="canOperate" type="danger" link size="small" @click="confirmDelete(row)">删除</el-button>
          </div>
        </template>
      </el-table-column>
    </el-table>
    <BlockDialog v-model="blockVisible" :targets="blockTargets"
      default-reason="攻击地址列表手动封堵" @done="emit('load')" />

    <div class="pagination-wrap">
      <el-pagination
        v-model:current-page="pagination.page"
        v-model:page-size="pagination.page_size"
        :total="total"
        :page-sizes="[10, 20, 50, 100]"
        layout="total, sizes, prev, pager, next"
        @size-change="loadData"
        @current-change="loadData"
      />
    </div>
  </el-card>
</template>

<script setup>
import { ref, computed } from 'vue'
import { useUserStore } from '@/store/user'
import BlockDialog from '@/components/BlockDialog.vue'

// 封禁已从 operate 拆为独立权限点 block_ip；显隐/禁用只是提示，后端 403 兜底
const userStore = useUserStore()
const canBlock = computed(() => userStore.hasPerm('block_ip'))
const canOperate = computed(() => userStore.hasPerm('operate'))

defineProps({
  tableData: { type: Array, default: () => [] },
  total: { type: Number, default: 0 },
  pagination: { type: Object, required: true },
  multipleSelection: { type: Array, default: () => [] },
  countryLoadingMap: { type: Object, default: () => ({}) },
  loading: { type: Boolean, default: false }
})

const emit = defineEmits([
  'selection-change',
  'sort-change',
  'open-edit',
  'confirm-delete',
  'batch-lookup-country',
  'export-csv',
  'batch-delete',
  'load'
])

const tableRef = ref()
// 统一封堵入口：行内单个「封堵」按钮，弹窗勾选 CF/GCP/脚本渠道
const blockVisible = ref(false)
const blockTargets = ref([])
const openBlock = (rows) => {
  blockTargets.value = rows.map(r => ({
    ip: r.ip_address,
    domain: r.domain && r.domain !== '0' ? r.domain : '',
    domains: rowDomains(r).map(d => d.domain)
  }))
  blockVisible.value = true
}

const rowDomains = (row) => (row.domains?.length
  ? row.domains
  : (row.domain && row.domain !== '0'
    ? [{ domain: row.domain, attack_count: row.attack_count || 0, last_attack_at: row.end_time || '' }]
    : []))
const severityTag = (s) => ({ critical: 'danger', high: 'warning', medium: 'info', low: 'success' }[s] || 'info')

// 将秒数格式化为可读时间（xx天xx时xx分xx秒）
const formatDuration = (seconds) => {
  if (!seconds && seconds !== 0) return '-'
  if (seconds < 60) return seconds + '秒'
  if (seconds < 3600) return Math.floor(seconds / 60) + '分' + (seconds % 60 ? (seconds % 60) + '秒' : '')
  const h = Math.floor(seconds / 3600)
  const m = Math.floor((seconds % 3600) / 60)
  const s = seconds % 60
  return h + '时' + (m ? m + '分' : '') + (s ? s + '秒' : '')
}

const onSelectionChange = (rows) => emit('selection-change', rows)
const onSortChange = (payload) => emit('sort-change', payload)
const openEdit = (row) => emit('open-edit', row)
const confirmDelete = (row) => emit('confirm-delete', row)
const batchLookupCountry = () => emit('batch-lookup-country')
const exportCsv = () => emit('export-csv')
const batchDelete = () => emit('batch-delete')
const loadData = () => emit('load')
</script>

<style lang="scss" scoped>
.table-toolbar { display: flex; justify-content: space-between; align-items: center; span { font-size: 14px; color: var(--el-text-color-regular); } }
.ip-text { font-family: 'Courier New', monospace; color: var(--el-color-primary); }
.country-text { font-size: 13px; color: var(--el-text-color-regular); }
.loading-text { font-size: 12px; color: var(--el-text-color-secondary); }
.empty-text { color: var(--el-text-color-placeholder); }
.row-actions {
  display: flex; align-items: center; justify-content: center;
  gap: 4px; flex-wrap: nowrap; white-space: nowrap;
  > span { display: inline-flex; }
  .el-button { flex: 0 0 56px; width: 56px; margin: 0; padding: 0; justify-content: center; }
}
.domain-row { display: flex; justify-content: space-between; gap: 12px; padding: 3px 0; font-size: 13px; }
.domain-meta { color: var(--el-text-color-secondary); font-size: 12px; white-space: nowrap; }
.count-note { margin-left: 10px; font-size: 12px; color: var(--el-text-color-secondary); }
.pagination-wrap { display: flex; justify-content: flex-end; margin-top: 16px; }
</style>
