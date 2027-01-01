<template>
  <!-- 统一封堵弹窗：手动封堵 / 待确认确认 / 失败重试共用。
       勾选渠道（Cloudflare 按攻击域名 / GCP / 脚本，可多选），
       选脚本时在弹窗内选脚本；提交后逐渠道显示结果，不假成功。 -->
  <el-dialog v-model="visible" :title="title" width="560px" @open="onOpen">
    <el-form label-width="100px">
      <el-form-item v-if="!targets.length && !entry" label="IP">
        <el-input v-model="manualIp" placeholder="公网 IP，如 1.2.3.4" @input="validateIp" />
        <div v-if="ipError" class="field-error">{{ ipError }}</div>
      </el-form-item>
      <el-form-item v-else label="目标">
        <div v-if="entry">{{ entry.ip }}<span class="hint">来源：{{ entry.source || '-' }}</span></div>
        <div v-else-if="targets.length === 1">
          {{ targets[0].ip }}
          <span class="hint">攻击域名：{{ targetDomains.join('、') || '空' }}</span>
        </div>
        <div v-else>
          <div>{{ targets.length }} 个 IP（Cloudflare 逐 IP 逐关联域名下发，GCP/脚本逐 IP）</div>
          <div class="target-list">
            <div v-for="t in targets" :key="t.ip" class="target-row">
              <span>{{ t.ip }}</span>
              <span class="hint">{{ (t.domains?.length ? t.domains : [t.domain].filter(Boolean)).join('、') || '无攻击域名（CF 不封）' }}</span>
            </div>
          </div>
        </div>
      </el-form-item>
      <el-form-item v-if="!entry && targets.length === 1 && targetDomains.length > 1"
        label="封堵域名">
        <el-checkbox-group v-model="selectedDomains">
          <el-checkbox v-for="d in targetDomains" :key="d" :value="d">{{ d }}</el-checkbox>
        </el-checkbox-group>
        <div class="hint">Cloudflare 逐域名下发（每域名一条记录）；GCP/脚本按 IP 一条。</div>
      </el-form-item>
      <el-form-item v-else-if="targets.length <= 1" label="攻击域名">
        <el-select v-model="domain" filterable allow-create default-first-option
          placeholder="下拉选已配置 CF 域名，或手输攻击域名" style="width:100%"
          @change="validateDomain">
          <el-option v-for="d in cfDomains" :key="d" :label="d" :value="d" />
        </el-select>
        <div v-if="channels.includes('cloudflare') && domainHint" class="field-warn">
          {{ domainHint }}
        </div>
      </el-form-item>
      <el-form-item label="封堵渠道">
        <!-- 重试只重跑原渠道（后端 retry 不接受改渠道）：禁用选择，
             界面选了却被忽略等于假操作。确认 pending 可改选，API 支持。 -->
        <el-checkbox-group v-model="channels" :disabled="isRetry">
          <el-checkbox value="cloudflare">Cloudflare（按攻击域名）</el-checkbox>
          <el-checkbox value="gcp">GCP</el-checkbox>
          <el-checkbox value="script">脚本</el-checkbox>
        </el-checkbox-group>
      </el-form-item>
      <el-form-item v-if="channels.includes('script')" label="封堵脚本">
        <el-select v-model="scriptId" :disabled="isRetry" placeholder="选择封堵脚本" style="width:100%">
          <el-option v-for="s in scriptOptions" :key="s.id" :label="s.name" :value="s.id" />
        </el-select>
        <div class="hint">脚本渠道受脚本执行开关控制；无自动解封语义，到期只标记、需人工解封。</div>
      </el-form-item>
      <el-form-item v-if="!entry" label="封禁时长">
        <el-input-number v-model="durationHours" :min="0" :max="8760" />
        <span class="hint">小时，0 = 永久（清空不会当永久，须明确填 0）</span>
      </el-form-item>
      <el-form-item v-if="!entry" label="原因">
        <el-input v-model="reason" placeholder="可选" maxlength="500" show-word-limit />
      </el-form-item>
    </el-form>

    <div v-if="batchJob" class="batch-progress">
      <div class="result-summary">
        批量任务 {{ batchJob.job_id?.slice(0, 8) }}：{{ batchStatusText }}
        （{{ batchJob.completed_targets }}/{{ batchJob.total_targets }} 个 IP）
      </div>
      <el-progress :percentage="batchJob.progress_percent || 0"
        :status="batchJob.status === 'succeeded' ? 'success'
          : batchJob.status === 'failed' ? 'exception' : undefined" />
      <div v-if="batchJob.error" class="field-warn">{{ batchJob.error }}</div>
    </div>
    <div v-if="results.length" class="results">
      <div class="result-summary">{{ resultSummary }}</div>
      <div v-for="(r, i) in results" :key="i" class="result-row">
        <el-tag size="small" :type="resultType(r.status)">{{ channelLabel(r.channel) }}</el-tag>
        <span :class="r.status === 'active' ? 'ok-text' : 'err-text'">
          {{ r.ip }}{{ r.domain ? ' · ' + r.domain : '' }} {{ statusText(r.status) }}：{{ r.message }}
        </span>
      </div>
    </div>
    <el-alert v-else-if="!batchJob" type="warning" :closable="false" show-icon
      title="内网/保留地址与白名单内 IP 会被拒绝并写明原因。Cloudflare 只封攻击域名对应安全规则，未配置的域名不封；GCP/脚本不受域名影响。结果进封堵列表。" />
    <template #footer>
      <el-button @click="visible = false">{{ results.length || batchJob ? '关闭' : '取消' }}</el-button>
      <el-button v-if="batchRunning" type="warning" :loading="cancelling"
        @click="cancelBatch">取消任务</el-button>
      <el-button v-if="!results.length && !batchJob" type="danger" :loading="saving" @click="submit">
        {{ entry ? (entry.status === 'failed' ? '重试封堵' : '确认封堵') : '确认封堵' }}
      </el-button>
    </template>
  </el-dialog>
</template>

<script setup>
import { computed, onBeforeUnmount, ref } from 'vue'
import { ElMessage } from 'element-plus/es/components/message/index'
import { blocklist, inspectApi } from '@/api'

const props = defineProps({
  modelValue: { type: Boolean, default: false },
  // [{ ip, domain }] 手动封堵目标；空 = 弹窗内填 IP
  targets: { type: Array, default: () => [] },
  // 封堵列表 pending/failed 记录：确认/重试模式，可改渠道/域名/脚本
  entry: { type: Object, default: null },
  defaultReason: { type: String, default: '手动封堵' }
})
const emit = defineEmits(['update:modelValue', 'done'])
const visible = computed({
  get: () => props.modelValue,
  set: (v) => emit('update:modelValue', v)
})
const targetDomains = computed(() => {
  const t = props.targets[0]
  if (!t) return []
  const list = (t.domains?.length ? t.domains : (t.domain ? [t.domain] : []))
    .map(normalizeDomain).filter(Boolean)
  return [...new Set(list)]
})
const isRetry = computed(() => props.entry?.status === 'failed')
const title = computed(() => props.entry
  ? (props.entry.status === 'failed' ? '重试封堵' : '确认封堵')
  : '封堵')

const channels = ref(['cloudflare', 'gcp'])
const scriptId = ref(null)
const scriptOptions = ref([])
const cfDomains = ref([])
const durationHours = ref(24)
const reason = ref('')
const domain = ref('')
const selectedDomains = ref([])
const manualIp = ref('')
const ipError = ref('')
const saving = ref(false)
const results = ref([])
const batchJob = ref(null)
const cancelling = ref(false)
const idempotencyKey = ref('')
let pollGeneration = 0
const batchRunning = computed(() =>
  ['queued', 'running'].includes(batchJob.value?.status))
const batchStatusText = computed(() => ({
  queued: '排队中', running: '执行中', succeeded: '已完成',
  failed: '任务失败', cancelled: '已取消'
}[batchJob.value?.status] || batchJob.value?.status || ''))
const stopPolling = () => {
  // 代际+1 让旧轮询循环醒来后自行退出（不清 timeout，
  // 否则 await 的 Promise 永不 resolve 泄漏循环）
  pollGeneration += 1
}
onBeforeUnmount(stopPolling)

const channelLabel = (c) => ({ cloudflare: 'Cloudflare', gcp: 'GCP', script: '脚本' }[c] || c)
const statusText = (s) => ({ active: '封堵成功', pending: '待确认', failed: '失败', skipped: '已跳过' }[s] || s)
const resultType = (s) => (s === 'active' ? 'success' : s === 'pending' ? 'warning' : s === 'skipped' ? 'info' : 'danger')
const resultSummary = computed(() => {
  const n = (s) => results.value.filter(r => r.status === s).length
  return `共 ${results.value.length} 条：成功 ${n('active')}、待确认 ${n('pending')}、失败 ${n('failed')}、跳过 ${n('skipped')}（白名单/内网）`
})

const normalizeDomain = (raw) => String(raw || '').trim().toLowerCase()
  .replace(/^https?:\/\//, '').split('/')[0].split(':')[0].replace(/\.$/, '')
const domainHint = computed(() => {
  const host = normalizeDomain(domain.value)
  if (!host) return '攻击域名为空：Cloudflare 将不封并在封堵列表写明原因（GCP/脚本不受影响）'
  const matched = cfDomains.value.some(d => host === d || host.endsWith('.' + d))
  return matched ? '' : `域名 ${host} 未配映射：将按主域名自动查找 Zone 并优先写入已有 deny 规则`
})
const validateDomain = () => { domain.value = normalizeDomain(domain.value) }

const validateIp = () => {
  const ip = manualIp.value.trim()
  ipError.value = ''
  if (!ip) return
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/)
  if (!m || m.slice(1).some(x => Number(x) > 255)) {
    ipError.value = 'IP 格式不合法'
    return
  }
  const [a, b] = [Number(m[1]), Number(m[2])]
  if (a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 169 && b === 254) || a === 0) {
    ipError.value = '内网/保留地址会被拒绝封堵'
  }
}

const onOpen = async () => {
  results.value = []
  batchJob.value = null
  stopPolling()
  // 本次打开弹窗的幂等键：提交超时/重复点击返回原任务不重复封
  idempotencyKey.value = window.crypto?.randomUUID
    ? window.crypto.randomUUID()
    : `batch-${Date.now()}-${Math.random().toString(16).slice(2)}`
  ipError.value = ''
  if (props.entry) {
    channels.value = [props.entry.channel]
    domain.value = props.entry.domain || ''
    scriptId.value = props.entry.script?.script_id ?? null
  } else {
    channels.value = ['cloudflare', 'gcp']
    scriptId.value = null
    domain.value = props.targets.length === 1 ? (props.targets[0].domain || '') : ''
    selectedDomains.value = [...targetDomains.value]
    reason.value = props.defaultReason
  }
  try {
    const res = await inspectApi.listScripts()
    scriptOptions.value = (res.data || []).filter(s => s.is_active !== false)
  } catch (e) { scriptOptions.value = [] }
  try {
    const res = await blocklist.list({ page: 1, page_size: 1 })
    cfDomains.value = res.data?.cf_domains || []
  } catch (e) { cfDomains.value = [] }
}

const pollBatchJob = async () => {
  // 轮询任务进度/逐条结果至终态；单次轮询失败重试，连续失败
  // 明示任务号让用户到封堵列表核对，不假报失败/成功
  let failures = 0
  const generation = pollGeneration
  while (generation === pollGeneration && batchJob.value
      && ['queued', 'running'].includes(batchJob.value.status)) {
    await new Promise(resolve => { setTimeout(resolve, 2000) })
    if (generation !== pollGeneration) return
    try {
      const res = await blocklist.blockBatchJob(batchJob.value.job_id)
      batchJob.value = res.data
      results.value = res.data?.results || []
      failures = 0
    } catch (e) {
      failures += 1
      if (failures >= 5) {
        ElMessage.warning(
          `批量任务 ${batchJob.value.job_id.slice(0, 8)} 进度查询失败，` +
          '任务仍在后台执行，请到封堵列表核对结果')
        return
      }
    }
  }
  stopPolling()
  if (batchJob.value) {
    results.value = batchJob.value.results || []
    if (batchJob.value.status === 'failed' && !results.value.length) {
      results.value = [{
        ip: '-', channel: channels.value[0] || 'gcp', status: 'failed',
        message: batchJob.value.error || '批量封堵任务失败'
      }]
    }
    emit('done', results.value)
  }
}

const cancelBatch = async () => {
  if (!batchJob.value?.job_id) return
  cancelling.value = true
  try {
    const res = await blocklist.cancelBlockBatch(batchJob.value.job_id)
    batchJob.value = res.data
    results.value = res.data?.results || results.value
    ElMessage.info(res.msg || '已请求取消')
  } catch (e) {
    ElMessage.warning(e.message || '取消失败')
  } finally {
    cancelling.value = false
  }
}

const submit = async () => {
  if (!channels.value.length) { ElMessage.warning('至少选择一个封堵渠道'); return }
  if (!props.entry && (durationHours.value === null || durationHours.value === undefined)) {
    ElMessage.warning('请填写封禁时长（0 = 永久）；清空不会自动当永久')
    return
  }
  if (channels.value.includes('cloudflare') && targetDomains.value.length > 1
      && !selectedDomains.value.length) {
    ElMessage.warning('至少勾选一个封堵域名'); return
  }
  if (channels.value.includes('script') && !scriptId.value) {
    ElMessage.warning('请选择封堵脚本'); return
  }
  validateIp()
  if (ipError.value) { ElMessage.warning(ipError.value); return }
  saving.value = true
  try {
    if (props.entry) {
      try {
        const fn = props.entry.status === 'failed'
          ? () => blocklist.retry(props.entry.id, domain.value)
          : () => blocklist.confirm(props.entry.id, channels.value, domain.value, scriptId.value)
        const res = await fn()
        // 渲染后端真实明细（逐渠道 results / 单条 status），不写死 active
        const data = res.data || {}
        results.value = data.results?.length ? data.results : [{
          ip: data.ip || props.entry.ip,
          channel: data.channel || props.entry.channel,
          domain: data.domain || '',
          status: data.status || 'failed',
          message: data.message || res.msg || ''
        }]
      } catch (e) {
        const data = e?.response?.data?.data || {}
        results.value = data.results?.length ? data.results : [{
          ip: data.ip || props.entry.ip,
          channel: data.channel || props.entry.channel,
          domain: data.domain || '',
          status: data.status || 'failed',
          message: data.message || e.message || '封堵失败'
        }]
      }
      emit('done', results.value)
      return
    }
    const targets = props.targets.length
      ? props.targets
      : [{ ip: manualIp.value.trim(), domain: domain.value }]
    if (!targets[0].ip) { ElMessage.warning('请填写 IP'); return }
    // 统一批量接口：逐 IP 执行、CF 逐关联域名下发，部分失败
    // 逐条 results 返回（白名单 skipped 明示），不逐 IP 发请求
    const payloadTargets = targets.map(t => ({
      ip: t.ip,
      domain: targets.length === 1 ? domain.value : (t.domain || ''),
      domains: targets.length === 1
        ? (targetDomains.value.length > 1 ? selectedDomains.value : targetDomains.value)
        : (t.domains?.length ? t.domains : [t.domain].filter(Boolean))
    }))
    try {
      const res = await blocklist.blockBatch({
        targets: payloadTargets,
        channels: channels.value,
        duration_hours: durationHours.value === 0 ? null : durationHours.value,
        reason: reason.value,
        script_id: scriptId.value,
        idempotency_key: idempotencyKey.value
      })
      batchJob.value = res.data || null
      if (!batchJob.value?.job_id) {
        results.value = payloadTargets.flatMap(t =>
          channels.value.map(c => ({ ip: t.ip, channel: c, status: 'failed',
            message: '后端未返回封堵结果（无批量任务号），请到封堵列表核对' })))
        emit('done', results.value)
        return
      }
      results.value = batchJob.value.results || []
      await pollBatchJob()
    } catch (e) {
      results.value = payloadTargets.flatMap(t =>
        channels.value.map(c => ({ ip: t.ip, channel: c, status: 'failed',
          message: e.message || '批量封堵提交失败' })))
      emit('done', results.value)
    }
  } finally {
    saving.value = false
  }
}
</script>

<style scoped>
.hint { margin-left: 8px; font-size: 12px; color: var(--el-text-color-secondary); }
.field-error { color: var(--el-color-danger); font-size: 12px; margin-top: 4px; }
.field-warn { color: var(--el-color-warning); font-size: 12px; margin-top: 4px; line-height: 1.5; }
.target-list { max-height: 150px; overflow-y: auto; margin-top: 4px; }
.target-row { display: flex; gap: 8px; flex-wrap: wrap; padding: 2px 0; font-size: 13px; line-height: 1.5; }
.batch-progress { margin-bottom: 10px; }
.results { border: 1px solid var(--el-border-color); border-radius: 6px; padding: 10px 12px; max-height: 300px; overflow-y: auto; }
.result-summary { font-weight: 600; padding-bottom: 6px; }
.result-row { display: flex; gap: 8px; align-items: flex-start; padding: 4px 0; font-size: 13px; line-height: 1.6; }
.ok-text { color: var(--el-color-success); }
.err-text { color: var(--el-color-danger); }
</style>
