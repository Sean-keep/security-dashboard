<template>
  <div class="page-container">

    <!-- ══ 系统监控 ══ -->
    <el-card shadow="never" class="mb-16">
      <template #header>
        <div class="card-header">
          <span class="card-title">系统监控</span>
          <span class="card-sub" v-if="metrics && metrics.time_range">{{ metrics.time_range }}</span>
          <div class="time-range-btns">
            <el-select v-model="timePreset" size="small" style="width:145px" @change="() => loadMetrics()">
              <el-option label="最近 30 分钟" value="30m" />
              <el-option label="最近 1 小时" value="1h" />
              <el-option label="最近 6 小时" value="6h" />
              <el-option label="今日" value="today" />
              <el-option label="最近 1 天" value="1d" />
              <el-option label="最近 7 天" value="7d" />
            </el-select>
          </div>
          <el-button type="primary" :loading="loading" @click="loadMetrics(true)" size="small">刷新</el-button>
        </div>
      </template>

      <el-alert v-if="!grafanaConnected" type="warning" :closable="false" show-icon style="margin-bottom:16px">
        无法连接到 Grafana，请检查系统设置中的连接配置
      </el-alert>
      <el-alert v-if="grafanaConnected && !serverList.length && !loading" type="info" :closable="false" show-icon style="margin-bottom:16px">
        暂未获取到服务器指标数据，请确认 Prometheus 已采集 node_exporter 数据
      </el-alert>

      <!-- Grafana 面板嵌入区 -->
      <div v-if="grafanaUrl" class="grafana-panel">
        <div class="panel-header">
          <span class="panel-title">Grafana 面板</span>
          <el-button size="small" @click="showPanelInput = !showPanelInput">{{ showPanelInput ? '收起' : '嵌入面板' }}</el-button>
        </div>
        <div v-if="showPanelInput" class="panel-input-row">
          <el-input v-model="panelEmbedUrl" placeholder="粘贴 Grafana 面板分享链接（/d/xxx/...）后回车" @keyup.enter="applyPanelUrl" size="small" style="max-width:500px" />
          <el-button size="small" type="primary" @click="applyPanelUrl">加载</el-button>
        </div>
        <iframe v-if="panelEmbedUrl" :src="panelEmbedUrl + '?kiosk=tv&hide-header=true&hide-controls=true'" class="grafana-iframe" frameborder="0" />
        <el-alert v-else type="info" :closable="false" show-icon>在系统设置中配置 Grafana URL 后可在此嵌入面板</el-alert>
      </div>

      <!-- 服务器节点卡片 -->
      <div v-if="serverList.length" class="server-list">
        <div v-for="s in serverList" :key="s.instance" class="server-card">

          <!-- 卡片标题栏 -->
          <div class="card-head">
            <div class="node-info">
              <el-icon class="node-icon"><Monitor /></el-icon>
              <span class="node-alias" v-if="s.alias && !aliasEditing[s.instance]">{{ s.alias }}</span>
              <span class="node-addr" :class="{'has-alias': s.alias}">{{ s.instance }}</span>
            </div>
            <el-button
              v-if="canEditAlias"
              type="primary"
              link
              size="small"
              @click="startEditAlias(s.instance, s.alias || '')"
            >
              {{ s.alias ? '改别名' : '+ 别名' }}
            </el-button>
          </div>

          <!-- 别名编辑区 -->
          <div v-if="aliasEditing[s.instance] !== undefined" class="alias-edit">
            <el-input
              v-model="aliasEditing[s.instance]"
              size="small"
              :placeholder="'给 ' + s.instance + ' 设别名'"
              @keyup.enter="saveAlias(s.instance)"
              style="max-width: 260px"
            />
            <el-button type="primary" size="small" @click="saveAlias(s.instance)">保存</el-button>
            <el-button size="small" @click="delete aliasEditing[s.instance]">取消</el-button>
          </div>

          <!-- 指标行 -->
          <div class="metric-rows">
            <!-- CPU -->
            <div class="metric-row">
              <div class="mr-header">
                <span class="mr-label">CPU</span>
                <span class="mr-stat">
                  <el-tag type="info" size="small" effect="plain">均值 {{ s.cpu?.avg ?? '-' }}%</el-tag>
                  <el-tag :type="peakType(s.cpu?.peak)" size="small" effect="plain">峰值 {{ s.cpu?.peak ?? '-' }}%</el-tag>
                </span>
              </div>
              <div :ref="el => registerChartRef(el, s.instance + '_cpu', s.cpu_series)" :data-key="s.instance + '_cpu'" class="chart-container"></div>
            </div>

            <!-- 内存 -->
            <div class="metric-row">
              <div class="mr-header">
                <span class="mr-label">内存</span>
                <span class="mr-stat">
                  <el-tag type="info" size="small" effect="plain">均值 {{ s.memory?.avg ?? '-' }}%</el-tag>
                  <el-tag :type="peakType(s.memory?.peak)" size="small" effect="plain">峰值 {{ s.memory?.peak ?? '-' }}%</el-tag>
                </span>
              </div>
              <div :ref="el => registerChartRef(el, s.instance + '_mem', s.memory_series)" :data-key="s.instance + '_mem'" class="chart-container"></div>
            </div>

            <!-- 磁盘（全部真实挂载盘逐盘整行展示，不挤网格小格；后端已按 device 去重并排序） -->
            <template v-for="dk in (s.disks || [])" :key="s.instance + (dk.mountpoint || '/')">
              <div class="metric-row disk-row">
                <div class="mr-header">
                  <span class="mr-label disk-label" :title="dk.mountpoint">磁盘（{{ dk.mountpoint || '?' }}）</span>
                  <span class="mr-stat">
                    <el-tag type="info" size="small" effect="plain">均值 {{ dk.avg ?? '-' }}%</el-tag>
                    <el-tag :type="peakType(dk.peak)" size="small" effect="plain">峰值 {{ dk.peak ?? '-' }}%</el-tag>
                  </span>
                </div>
                <div
                  :ref="el => registerChartRef(el, s.instance + '_disk_' + (dk.mountpoint || '/'), dk.series || s.disk_series)"
                  :data-key="s.instance + '_disk_' + (dk.mountpoint || '/')"
                  class="chart-container"
                ></div>
              </div>
            </template>
          </div>
        </div>
      </div>

      <!-- 骨架屏 -->
      <div v-if="loading" class="server-list">
        <div v-for="i in 2" :key="i" class="server-card skeleton-card">
          <el-skeleton :rows="5" animated />
        </div>
      </div>
    </el-card>

    <!-- ══ 自定义监控（已隐藏，无数据） ══ -->
  </div>
</template>

<script setup>
import { ref, computed, onMounted, onUnmounted, reactive, nextTick } from 'vue'
import { inspectApi } from '@/api'
import { useUserStore } from '@/store/user'
import { ElMessage } from 'element-plus/es/components/message/index'
import { Monitor } from '@element-plus/icons-vue'
import echarts from '@/utils/echarts'

const userStore = useUserStore()
// 别名写在 system_config 里，属 manage_system（系统管理员），不是泛指的「管理员」
const canEditAlias = computed(() => userStore.hasPerm('manage_system'))


const loading = ref(false)
const metrics = ref(null)
const customMetrics = ref([])
const aliasEditing = reactive({})   // { instance: aliasStr }
const timePreset = ref('1h')

// ECharts chart instances
const chartInstances = {}

// Grafana panel embedding
// 后端会补发 grafana_url（此前只有 prom_url）。为空时外层 v-if 直接隐藏整块，不渲染空 iframe
const grafanaUrl = computed(() => metrics.value?.grafana_url || '')
const showPanelInput = ref(false)
const panelEmbedUrl = ref('')
const applyPanelUrl = () => { if (panelEmbedUrl.value) showPanelInput.value = true }

// registerChart: initialize an ECharts instance on a container element
const registerChartRef = (el, key, series) => {
  if (!el || !series?.length) {
    if (chartInstances[key]) {
      chartInstances[key].dispose()
      delete chartInstances[key]
    }
    return
  }
  if (chartInstances[key]) {
    chartInstances[key].dispose()
    delete chartInstances[key]
  }
  const chart = echarts.init(el)
  chart.setOption({
    grid: { top: 4, bottom: 4, left: 4, right: 4, containLabel: false },
    xAxis: { type: 'time', show: false },
    yAxis: { type: 'value', max: 100, show: false },
    series: [{
      data: series.map(p => [p.timestamp * 1000, p.value]),
      type: 'line', smooth: true, symbol: 'none',
      lineStyle: { width: 2 },
      areaStyle: { opacity: 0.2 }
    }],
    tooltip: { trigger: 'axis', formatter: p => `${p[0].value[1].toFixed(1)}%` }
  })
  chartInstances[key] = chart
}

// ── 自定义监控（已移除，保留空变量避免引用报错）

const grafanaConnected = computed(() => metrics.value?.connected !== false)
const serverList = computed(() => metrics.value?.servers || [])

const peakType = (v) => {
  if (v === null || v === undefined) return 'info'
  if (v >= 90) return 'danger'
  if (v >= 70) return 'warning'
  return 'success'
}

// force=1 绕过 30s 响应缓存 —— 「刷新」按钮必须真刷新，否则用户点刷新看到的还是旧数。
// 切时间范围各自是独立的 cache key，不必强制穿透。
const loadMetrics = async (force = false) => {
  loading.value = true
  try {
    const params = { time_range: timePreset.value }
    if (force) params.refresh = 1
    const res = await inspectApi.grafanaMetrics(params)
    metrics.value = res.data || null
    customMetrics.value = []
  } catch (e) {
    metrics.value = { connected: false }
    if (!e?._shown) ElMessage.error('获取指标失败')
  } finally {
    loading.value = false
  }
  // 注册 ECharts 图表（在 DOM 更新后执行）
  nextTick(() => {
    const usedKeys = new Set()
    // reg 必须登记 usedKeys 并真正注册：此前 reg 自递归且
    // CPU/内存/磁盘没登记，刚建的实例随即被下面清理逻辑 dispose
    const reg = (el, key, series) => {
      if (!series?.length) return
      usedKeys.add(key)
      registerChartRef(el, key, series)
    }
    for (const s of serverList.value) {
      reg(document.querySelector(`[data-key="${s.instance}_cpu"]`),
        s.instance + '_cpu', s.cpu_series)
      reg(document.querySelector(`[data-key="${s.instance}_mem"]`),
        s.instance + '_mem', s.memory_series)
      if (!(s.disks || []).length) {
        reg(document.querySelector(`[data-key="${s.instance}_disk"]`),
          s.instance + '_disk', s.disk_series)
      }
      for (const dk of (s.disks || [])) {
        const key = s.instance + '_disk_' + (dk.mountpoint || '/')
        reg(document.querySelector(`[data-key="${key}"]`),
          key, dk.series || s.disk_series)
      }
    }
    // 服务器消失/系列变空的旧实例 dispose 掉，不留孤儿图表
    for (const k of Object.keys(chartInstances)) {
      if (!usedKeys.has(k)) {
        chartInstances[k].dispose()
        delete chartInstances[k]
      }
    }
  })
  // 清理 aliasEditing：移除已不在服务器列表中的过时条目
  const aliveInstances = new Set(serverList.value.map(s => s.instance))
  Object.keys(aliasEditing).forEach(key => {
    if (!aliveInstances.has(key)) {
      delete aliasEditing[key]
    }
  })
}

// ── 别名编辑 ──
const startEditAlias = (instance, currentAlias) => {
  aliasEditing[instance] = currentAlias
}

const saveAlias = async (instance) => {
  const alias = String(aliasEditing[instance] || '').trim()
  // 提前读取当前别名，避免 loadMetrics 后 serverList 变化导致读错
  const selfAlias = alias
  // 立即关闭编辑区
  delete aliasEditing[instance]
  // 收集其他服务器的现有别名
  const current = {}
  for (const s of serverList.value) {
    if (s.alias && s.instance !== instance) {
      current[s.instance] = s.alias
    }
  }
  // 设置新别名（覆盖/新增）
  if (selfAlias) {
    current[instance] = selfAlias
  } else {
    delete current[instance]
  }
  try {
    await inspectApi.setServerAliases(current)
    ElMessage.success('别名已保存')
    // 刷新数据 —— 必须强制穿透缓存，否则刚存的别名还要等 30 秒才显示出来
    await loadMetrics(true)
  } catch (e) {
    if (!e?._shown) ElMessage.error('保存别名失败: ' + (e.message || '未知错误'))
    console.error('[saveAlias failed]', e)
  }
}

const disposeAllCharts = () => {
  for (const k of Object.keys(chartInstances)) {
    chartInstances[k].dispose()
    delete chartInstances[k]
  }
}
const onResize = () => {
  for (const c of Object.values(chartInstances)) c.resize()
}
onMounted(() => {
  window.addEventListener('resize', onResize)
  loadMetrics()
})
onUnmounted(() => {
  window.removeEventListener('resize', onResize)
  disposeAllCharts()
})
</script>

<style scoped>
.mb-16 { margin-bottom: 16px; }
.card-header { display: flex; align-items: center; gap: 10px; }
.card-title { font-weight: 600; font-size: 15px; }
.card-sub { font-size: 12px; color: var(--el-text-color-secondary); font-weight: normal; }

/* 服务器卡片 */
.server-list {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(440px, 1fr));
  gap: 16px;
}
.server-card {
  border: 1px solid var(--el-border-color-light);
  border-radius: 10px;
  padding: 18px 20px 14px;
  background: var(--el-fill-color-light);
  transition: box-shadow 0.2s;
}
.server-card:hover { box-shadow: 0 4px 16px rgba(0,0,0,0.08); }

.card-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 14px;
}
.node-info {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}
.node-icon { color: var(--el-color-primary); flex-shrink: 0; }
.node-alias {
  font-weight: 700;
  font-size: 14px;
  color: var(--el-text-color-primary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 200px;
}
.node-addr {
  font-size: 12px;
  color: var(--el-text-color-secondary);
  font-family: 'Courier New', monospace;
  flex-shrink: 0;
}
.node-addr.has-alias {
  font-size: 11px;
  color: var(--el-text-color-placeholder);
}

.alias-edit {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 12px;
  padding: 8px 12px;
  background: var(--el-color-primary-light-9);
  border-radius: 6px;
}

.metric-rows { display: flex; flex-direction: column; gap: 14px; }
.metric-row { }
.disk-row { width: 100%; }
.disk-row .chart-container { height: 60px; }
.disk-label { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.mr-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 6px;
}
.mr-label { font-size: 13px; color: var(--el-text-color-regular); font-weight: 500; }
.mr-stat { display: flex; gap: 6px; align-items: center; }

/* ECharts 图表容器 */
.chart-container { height: 60px; width: 100%; margin-bottom: 4px; }

/* Grafana 面板嵌入 */
.grafana-panel { margin-bottom: 16px; border: 1px solid var(--el-border-color-light); border-radius: 8px; padding: 12px 16px; background: var(--el-fill-color-light); }
.panel-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }
.panel-title { font-weight: 600; font-size: 14px; }
.panel-input-row { display: flex; gap: 8px; align-items: center; margin-bottom: 8px; }
.grafana-iframe { width: 100%; height: 340px; border-radius: 6px; border: 1px solid var(--el-border-color); }

/* 自定义监控 */
.promql-code {
  font-family: 'Courier New', monospace;
  font-size: 12px;
  color: var(--code-inline-fg);
  background: var(--code-inline-bg);
  padding: 2px 6px;
  border-radius: 4px;
  word-break: break-all;
}
.metric-val { display: flex; flex-direction: column; gap: 1px; margin-right: 8px; }
.val-host { font-size: 10px; color: var(--el-text-color-secondary); }
.val-num { font-size: 13px; font-weight: 600; color: var(--el-text-color-primary); font-family: 'Courier New', monospace; }
.val-more { font-size: 11px; color: var(--el-text-color-secondary); vertical-align: middle; }
.empty-text { color: var(--el-text-color-secondary); }

.skeleton-card { min-height: 200px; }
</style>
