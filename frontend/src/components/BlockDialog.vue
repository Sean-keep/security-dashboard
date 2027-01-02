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
      <div v-if="batchRunning" class="hint">
        关闭弹窗任务仍在后台执行，重开封堵弹窗或到封堵列表「批量封堵记录」可恢复查看进度。
      </div>
    </div>
    <el-alert v-if="submitUnknown" type="warning" :closable="false" show-icon
      title="批量封堵提交结果未知（响应丢失/超时）：任务可能已在后台执行。不要换目标重复提交，点「用原幂等键恢复」找回原任务；关弹窗后重开也会恢复。"
      class="mb-10" />
    <div v-if="results.length" class="results">
      <div class="result-summary">{{ resultSummary }}</div>
      <div v-for="(r, i) in results" :key="i" class="result-row">
        <el-tag size="small" :type="resultType(r.status)">{{ channelLabel(r.channel) }}</el-tag>
        <span :class="r.status === 'active' ? 'ok-text' : 'err-text'">
          {{ r.ip }}{{ r.domain ? ' · ' + r.domain : '' }} {{ statusText(r.status) }}：{{ r.message }}
        </span>
      </div>
    </div>
    <el-alert v-else-if="!batchJob && !submitUnknown" type="warning" :closable="false" show-icon
      title="内网/保留地址与白名单内 IP 会被拒绝并写明原因。Cloudflare 只封攻击域名对应安全规则，未配置的域名不封；GCP/脚本不受域名影响。结果进封堵列表。" />
    <template #footer>
      <el-button @click="visible = false">{{ results.length || batchJob || submitUnknown ? '关闭' : '取消' }}</el-button>
      <el-button v-if="batchJob || submitUnknown" link type="info"
        @click="discardRecovery">放弃本地恢复</el-button>
      <el-button v-if="submitUnknown" type="primary" :loading="saving"
        @click="recoverSubmit">用原幂等键恢复</el-button>
      <el-button v-if="batchRunning" type="warning" :loading="cancelling"
        @click="cancelBatch">取消任务</el-button>
      <el-button v-if="!results.length && !batchJob && !submitUnknown" type="danger" :loading="saving" @click="submit">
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
const submitUnknown = ref(false)
const pendingPayload = ref(null)
let pollGeneration = 0
// 幂等键+payload 持久化（晚评审 P1-9）：提交前落 localStorage，
// 响应丢失/关弹窗/刷新后重开用原键恢复原任务，不换键重复执行
// 脚本/续期。终态被看到后清除；放弃恢复只清本地记录，后台
// 任务继续，封堵列表任务入口仍可找回。
const PENDING_KEY = 'security-dashboard:pending-block-batch:v1'
// pending 记录绑提交账号（深夜评审 P1-36）：换号后绝不恢复
// 他人批量任务（幂等键+payload 会以新账号身份重提）。无
// owner 的旧记录无法证明归属，一并丢弃。
const currentUsername = () => {
  try {
    return JSON.parse(window.localStorage.getItem('userInfo') || '{}').username || ''
  } catch { return '' }
}
const loadPending = () => {
  try {
    const raw = window.localStorage.getItem(PENDING_KEY)
    const data = raw ? JSON.parse(raw) : null
    if (!data || !data.idempotency_key || !data.payload) return null
    if (!data.owner || data.owner !== currentUsername()) {
      window.localStorage.removeItem(PENDING_KEY)
      return null
    }
    return data
  } catch { return null }
}
const savePending = (data) => {
  try {
    window.localStorage.setItem(PENDING_KEY, JSON.stringify({
      ...data, owner: currentUsername(), saved_at: Date.now()
    }))
  } catch { /* 存储不可用时退化为本次打开内幂等 */ }
}
const clearPending = () => {
  try { window.localStorage.removeItem(PENDING_KEY) } catch { /* ignore */ }
}
const newIdempotencyKey = () => window.crypto?.randomUUID
  ? window.crypto.randomUUID()
  : `batch-${Date.now()}-${Math.random().toString(16).slice(2)}`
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

const restorePending = async () => {
  // 重开弹窗恢复未终态任务（P1-9）：有 job_id 直接查+续轮询；
  // 只有幂等键+payload（提交响应丢失）则进入未知态，等用户点
  // 恢复用原键重提找回原任务，不自动执行、不换键。
  if (props.entry) return
  const pending = loadPending()
  if (!pending) return
  idempotencyKey.value = pending.idempotency_key
  pendingPayload.value = pending.payload
  if (!pending.job_id) {
    submitUnknown.value = true
    return
  }
  try {
    const res = await blocklist.blockBatchJob(pending.job_id)
    batchJob.value = res.data || null
    results.value = res.data?.results || []
    if (batchJob.value && ['queued', 'running'].includes(batchJob.value.status)) {
      ElMessage.info('已恢复未完成的批量封堵任务，继续查看进度')
      pollBatchJob()
    } else if (batchJob.value) {
      // 终态结果本次打开展示，本地恢复记录清除，下次打开可新建
      clearPending()
      pendingPayload.value = null
      if (batchJob.value.status === 'failed' && !results.value.length) {
        results.value = [{
          ip: '-', channel: channels.value[0] || 'gcp', status: 'failed',
          message: batchJob.value.error || '批量封堵任务失败'
        }]
      }
      emit('done', results.value)
    }
  } catch (e) {
    const code = e?.response?.data?.code
    if (code === 404) {
      clearPending()
      pendingPayload.value = null
      batchJob.value = null
      idempotencyKey.value = newIdempotencyKey()
    } else {
      // 查询失败不丢任务：保留记录，进未知态可原键恢复
      submitUnknown.value = true
    }
  }
}

const onOpen = async () => {
  results.value = []
  batchJob.value = null
  submitUnknown.value = false
  pendingPayload.value = null
  stopPolling()
  idempotencyKey.value = newIdempotencyKey()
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
  await restorePending()
}

const pollBatchJob = async () => {
  // 轮询至终态；失败指数退避继续轮询（上限 30s），不 5 次
  // 放弃丢任务（P1-9）。关弹窗停本地轮询，任务后台继续，
  // 重开恢复。终态被看到后清本地恢复记录。
  let failures = 0
  let delay = 2000
  const generation = pollGeneration
  while (generation === pollGeneration && batchJob.value
      && ['queued', 'running'].includes(batchJob.value.status)) {
    await new Promise(resolve => { setTimeout(resolve, delay) })
    if (generation !== pollGeneration) return
    try {
      const res = await blocklist.blockBatchJob(batchJob.value.job_id)
      batchJob.value = res.data
      results.value = res.data?.results || []
      failures = 0
      delay = 2000
    } catch (e) {
      failures += 1
      delay = Math.min(30000, delay * 2)
      if (failures === 5) {
        ElMessage.warning(
          `批量任务 ${batchJob.value.job_id.slice(0, 8)} 进度查询连续失败，` +
          '任务仍在后台执行，将继续重试查询；也可到封堵列表任务入口核对')
      }
    }
  }
  if (generation !== pollGeneration) return
  stopPolling()
  if (batchJob.value) {
    results.value = batchJob.value.results || []
    if (batchJob.value.status === 'failed' && !results.value.length) {
      results.value = [{
        ip: '-', channel: channels.value[0] || 'gcp', status: 'failed',
        message: batchJob.value.error || '批量封堵任务失败'
      }]
    }
    clearPending()
    pendingPayload.value = null
    emit('done', results.value)
  }
}

const discardRecovery = () => {
  // 只清本地恢复记录：后台任务不取消，封堵列表任务入口仍可
  // 找回。清后可新建任务（同目标重复提交可能重复执行脚本，
  // 故按钮文案与提示明示）。
  stopPolling()
  clearPending()
  pendingPayload.value = null
  submitUnknown.value = false
  batchJob.value = null
  results.value = []
  idempotencyKey.value = newIdempotencyKey()
  ElMessage.info('已放弃本地恢复记录，后台任务如已提交仍继续执行，可在封堵列表「批量封堵记录」查看')
}

const cancelBatch = async () => {
  if (!batchJob.value?.job_id) return
  cancelling.value = true
  try {
    const res = await blocklist.cancelBlockBatch(batchJob.value.job_id)
    batchJob.value = res.data
    results.value = res.data?.results || results.value
    ElMessage.info(res.msg || '已请求取消')
    if (!['queued', 'running'].includes(batchJob.value?.status)) {
      clearPending()
      pendingPayload.value = null
      emit('done', results.value)
    }
  } catch (e) {
    ElMessage.warning(e.message || '取消失败')
  } finally {
    cancelling.value = false
  }
}

const submitBatchPayload = async (payload) => {
  // 提交前持久化幂等键+payload；响应丢失进未知态保留记录，
  // 明确业务拒绝（4xx 信封）才清记录并逐条报失败。
  pendingPayload.value = payload
  savePending({ idempotency_key: payload.idempotency_key, payload })
  try {
    const res = await blocklist.blockBatch(payload)
    batchJob.value = res.data || null
    if (!batchJob.value?.job_id) {
      submitUnknown.value = true
      ElMessage.warning('后端未返回封堵结果（无批量任务号），提交结果未知，可用原幂等键恢复')
      return
    }
    submitUnknown.value = false
    savePending({
      idempotency_key: payload.idempotency_key,
      job_id: batchJob.value.job_id, payload
    })
    results.value = batchJob.value.results || []
    if (['queued', 'running'].includes(batchJob.value.status)) {
      await pollBatchJob()
    } else {
      clearPending()
      pendingPayload.value = null
      emit('done', results.value)
    }
  } catch (e) {
    const code = e?.response?.data?.code
    if (code && code >= 400 && code < 500) {
      clearPending()
      pendingPayload.value = null
      submitUnknown.value = false
      results.value = (payload.targets || []).flatMap(t =>
        (payload.channels || []).map(c => ({
          ip: t.ip, channel: c, status: 'failed',
          message: e.message || '批量封堵提交被拒绝'
        })))
      emit('done', results.value)
    } else {
      submitUnknown.value = true
      ElMessage.warning('批量封堵提交结果未知，任务可能已执行，请用原幂等键恢复，不要重复提交')
    }
  }
}

const recoverSubmit = async () => {
  const pending = loadPending()
  const payload = pendingPayload.value || pending?.payload
  if (!payload) {
    ElMessage.warning('本地无可恢复的批量封堵记录，请到封堵列表「批量封堵记录」查看')
    return
  }
  saving.value = true
  try {
    await submitBatchPayload(payload)
  } finally {
    saving.value = false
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
    await submitBatchPayload({
      targets: payloadTargets,
      channels: channels.value,
      duration_hours: durationHours.value === 0 ? null : durationHours.value,
      reason: reason.value,
      script_id: scriptId.value,
      idempotency_key: idempotencyKey.value
    })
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
.mb-10 { margin-bottom: 10px; }
.results { border: 1px solid var(--el-border-color); border-radius: 6px; padding: 10px 12px; max-height: 300px; overflow-y: auto; }
.result-summary { font-weight: 600; padding-bottom: 6px; }
.result-row { display: flex; gap: 8px; align-items: flex-start; padding: 4px 0; font-size: 13px; line-height: 1.6; }
.ok-text { color: var(--el-color-success); }
.err-text { color: var(--el-color-danger); }
</style>
