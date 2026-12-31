<template>
  <el-table :data="tableData" stripe>
    <el-table-column prop="name" label="规则名称" min-width="160">
      <template #default="{ row }">
        <span class="rule-name">{{ row.name }}</span>
        <el-tag v-if="isMetric(row)" size="small" type="warning" effect="plain" class="type-tag">指标</el-tag>
      </template>
    </el-table-column>
    <el-table-column label="ES索引 / PromQL" min-width="180" show-overflow-tooltip>
      <template #default="{ row }">
        <span v-if="isMetric(row)" class="promql-code">{{ row.metric?.promql || '—' }}</span>
        <span v-else>{{ displayIndex(row) }}</span>
      </template>
    </el-table-column>
    <el-table-column prop="schedule_type" label="执行方式" width="100" align="center">
      <template #default="{ row }">
        <el-tag v-if="isMetric(row)" size="small" type="warning">指标·60s</el-tag>
        <el-tag v-else size="small">{{ scheduleLabel(row.schedule_type) }}</el-tag>
      </template>
    </el-table-column>
    <el-table-column prop="schedule_value" label="调度值" width="130" show-overflow-tooltip>
      <template #default="{ row }">
        <span v-if="isMetric(row)">持续 {{ row.metric?.sustain_minutes ?? '—' }} 分钟</span>
        <span v-else>{{ row.schedule_value }}</span>
      </template>
    </el-table-column>
    <el-table-column label="告警趋势" width="150" align="center">
      <template #default="{ row }">
        <el-tooltip placement="top" :show-after="100">
          <template #content>
            <div class="trend-tooltip">
              <div v-for="item in row.alert_trend" :key="item.date" class="trend-item">
                <span>{{ item.date }}</span>
                <span class="count">{{ item.count }} 条</span>
              </div>
            </div>
          </template>
          <svg class="trend-chart" viewBox="0 0 100 40" preserveAspectRatio="none">
            <path
              v-if="row.alert_trend?.length"
              :d="getTrendPath(row.alert_trend)"
              fill="none"
              stroke="var(--el-color-primary)"
              stroke-width="2"
              stroke-linecap="round"
              stroke-linejoin="round"
            />
            <path
              v-if="row.alert_trend?.length"
              :d="getTrendArea(row.alert_trend)"
              fill="var(--el-color-primary)"
              fill-opacity="0.1"
            />
          </svg>
        </el-tooltip>
      </template>
    </el-table-column>
    <el-table-column prop="last_run" label="上次执行" width="180" show-overflow-tooltip>
      <template #default="{ row }">
        <div class="run-cell">
          <span>{{ row.last_run || '—' }}</span>
          <el-tag
            v-if="row.last_status"
            :type="row.last_status === 'success' ? 'success' : row.last_status === 'missed' ? 'warning' : 'danger'"
            size="small"
            effect="plain"
          >{{ statusLabel(row.last_status) }}</el-tag>
        </div>
      </template>
    </el-table-column>
    <el-table-column prop="next_run" label="下次执行" width="180" show-overflow-tooltip>
      <template #default="{ row }">
        <span v-if="row.schedule_type === 'once'" class="muted">手动</span>
        <span v-else>{{ row.next_run || '—' }}</span>
      </template>
    </el-table-column>
    <el-table-column prop="is_enabled" label="状态" width="80" align="center">
      <template #default="{ row }">
        <el-switch v-model="row.is_enabled" size="small" :disabled="!canOperate" @change="emit('toggle', row)" />
      </template>
    </el-table-column>
    <el-table-column label="操作" width="310" fixed="right">
      <template #default="{ row }">
        <el-button v-if="canOperate" type="primary" link size="small" @click="emit('edit', row)">编辑</el-button>
        <el-button v-if="canOperate" type="info" link size="small" @click="emit('preview', row)">预览</el-button>
        <el-button v-if="canOperate" type="success" link size="small" @click="emit('execute', row)">执行</el-button>
        <el-button type="primary" link size="small" @click="emit('log', row)">日志</el-button>
        <el-button v-if="canOperate" type="danger" link size="small" @click="emit('delete', row)">删除</el-button>
      </template>
    </el-table-column>
  </el-table>

  <div class="pagination-wrap">
    <el-pagination
      v-model:current-page="pagination.page"
      v-model:page-size="pagination.page_size"
      :total="total"
      :page-sizes="[10, 20, 50]"
      layout="total, sizes, prev, pager, next"
      @size-change="emit('load')"
      @current-change="emit('load')"
    />
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { useUserStore } from '@/store/user'
const canOperate = computed(() => useUserStore().hasPerm('operate'))
defineProps({
  tableData: { type: Array, default: () => [] },
  total: { type: Number, default: 0 },
  pagination: { type: Object, required: true }
})

const emit = defineEmits(['edit', 'preview', 'execute', 'log', 'delete', 'toggle', 'load'])

const scheduleLabel = (s) => ({ once: '手动', interval: '周期', cron: 'Cron' }[s] || s)
const statusLabel = (s) => ({ success: '成功', error: '失败', missed: '漏跑' }[s] || s)
const isMetric = (row) => row.source_type === 'metric'
// 列表显示用户实际选择的阶段索引（多阶段去重全列），不用可能过期的 es_index 冗余字段
const displayIndex = (row) => {
  const idx = [...new Set((row.stages || []).map(st => st.index).filter(Boolean))]
  if (idx.length) return idx.join('、')
  // 有阶段但索引全空：运行时用系统默认索引，不显示过期顶层值
  if ((row.stages || []).length) return '默认索引'
  return row.es_index || '—'
}

// 计算趋势图路径
const getTrendPath = (trend) => {
  if (!trend?.length) return ''
  const max = Math.max(...trend.map(t => t.count), 1)
  const points = trend.map((t, i) => {
    const x = (i / (trend.length - 1)) * 100
    const y = 40 - (t.count / max) * 35
    return `${x},${y}`
  })
  return `M${points.join(' L')}`
}

// 计算趋势图填充区域
const getTrendArea = (trend) => {
  if (!trend?.length) return ''
  const max = Math.max(...trend.map(t => t.count), 1)
  const points = trend.map((t, i) => {
    const x = (i / (trend.length - 1)) * 100
    const y = 40 - (t.count / max) * 35
    return `${x},${y}`
  })
  return `M0,40 L${points.join(' L')} L100,40 Z`
}
</script>

<style lang="scss" scoped>
.rule-name { font-weight: 600; color: var(--el-color-primary); }
.type-tag { margin-left: 6px; }
.promql-code {
  display: inline-block;
  padding: 0 6px;
  border-radius: 4px;
  font-family: var(--el-font-family-mono, monospace);
  font-size: 12px;
  background: var(--code-inline-bg);
  color: var(--code-inline-fg);
}
.run-cell { display:flex; align-items:center; gap:6px; }
.muted { color: var(--el-text-color-secondary); }
.pagination-wrap { display:flex; justify-content:flex-end; margin-top:16px; }

.trend-chart {
  width: 100px;
  height: 30px;
  cursor: pointer;
}

.trend-tooltip {
  min-width: 120px;
}

.trend-item {
  display: flex;
  justify-content: space-between;
  gap: 16px;
  padding: 2px 0;
  font-size: 12px;
}

.trend-item .count {
  font-weight: 600;
  color: var(--el-color-primary);
}
</style>
