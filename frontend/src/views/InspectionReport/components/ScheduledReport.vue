<template>
  <el-card shadow="never" class="mb-16">
    <template #header>
      <div class="toolbar">
        <span class="card-title">定时生成报告</span>
        <el-tag v-if="form.last_status" size="small" :type="lastType">{{ lastLabel }}</el-tag>
        <span v-if="form.last_run_at" class="hint">上次执行 {{ form.last_run_at }}</span>
        <span class="spacer" />
        <el-button v-if="canOperate" size="small" :loading="running" :disabled="!loaded" @click="runNow">立即执行一次</el-button>
        <el-button v-if="canOperate" size="small" type="primary" :loading="saving" :disabled="!loaded" @click="save">保存计划</el-button>
      </div>
    </template>
    <el-alert v-if="loadFailed" type="error" :closable="false" show-icon class="mb-12"
      title="定时报告计划加载失败：已禁用保存与立即执行，避免用默认计划覆盖真实配置">
      <el-button size="small" @click="load">重新加载</el-button>
    </el-alert>
    <el-alert v-if="dirty && loaded" type="warning" :closable="false" show-icon class="mb-12"
      title="计划有未保存改动：「立即执行一次」只执行已保存的计划，不会替你保存；要按新计划执行请先点「保存计划」" />
    <el-alert v-if="form.last_error" type="error" :closable="false" show-icon
      :title="`上次执行异常：${form.last_error}`" class="mb-12" />
    <el-alert v-if="!canManageSending" type="warning" :closable="false" show-icon
      title="发送配置（SMTP/TG Token、收件人、发送渠道）需 manage_system 权限，当前只读；可改启用/周期/时间/范围。模板含脚本时「立即执行一次」另需 execute_scripts 权限"
      class="mb-12" />
    <el-form :model="form" label-width="110px" size="default">
      <el-row :gutter="16">
        <el-col :span="6">
          <el-form-item label="启用定时">
            <el-switch v-model="form.enabled" />
          </el-form-item>
        </el-col>
        <el-col :span="6">
          <el-form-item label="周期">
            <el-select v-model="form.frequency" style="width:100%">
              <el-option label="每天" value="daily" />
              <el-option label="每周" value="weekly" />
            </el-select>
          </el-form-item>
        </el-col>
        <el-col v-if="form.frequency === 'weekly'" :span="6">
          <el-form-item label="执行日">
            <el-select v-model="form.weekday" style="width:100%">
              <el-option v-for="(d, i) in weekdays" :key="i" :label="d" :value="i + 1" />
            </el-select>
          </el-form-item>
        </el-col>
        <el-col :span="6">
          <el-form-item label="执行时间">
            <el-time-picker v-model="form.run_time" format="HH:mm" value-format="HH:mm" style="width:100%" />
          </el-form-item>
        </el-col>
        <el-col :span="6">
          <el-form-item label="报告范围">
            <el-select v-model="form.range_days" style="width:100%">
              <el-option label="昨天一天" :value="1" />
              <el-option label="最近 7 天" :value="7" />
              <el-option label="最近 30 天" :value="30" />
            </el-select>
          </el-form-item>
        </el-col>
      </el-row>
      <el-form-item label="发送方式">
        <el-checkbox-group v-model="form.channels" :disabled="!canManageSending">
          <el-checkbox value="telegram">Telegram</el-checkbox>
          <el-checkbox value="email">邮箱（可选，需配 SMTP）</el-checkbox>
        </el-checkbox-group>
        <span class="hint">都不选 = 不发送，只生成存档到报告列表</span>
      </el-form-item>
      <template v-if="form.channels.includes('telegram')">
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item label="TG Bot Token">
              <el-input v-model="form.tg_bot_token" type="password" show-password
                :disabled="!canManageSending"
                :placeholder="form.tg_bot_token_set ? '已配置，留空保持不变' : '粘贴 Bot Token'" />
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="TG Chat ID">
              <el-input v-model="form.tg_chat_id" :disabled="!canManageSending" placeholder="群或用户 Chat ID" />
            </el-form-item>
          </el-col>
        </el-row>
      </template>
      <el-alert v-if="form.channels.includes('email') && !form.smtp_host" type="warning"
        :closable="false" show-icon class="mb-12"
        title="邮箱发送需先配置 SMTP 服务器、账号和授权码，未配置时保存会被提示拦截，不会发送" />
      <div v-if="form.channels.includes('email')" class="smtp-toggle">
        <el-button text size="small" @click="smtpExpanded = !smtpExpanded">
          {{ smtpExpanded ? '折叠 SMTP 配置' : '展开 SMTP 配置（可选）' }}
        </el-button>
        <span v-if="form.smtp_host" class="hint">{{ form.smtp_host }}:{{ form.smtp_port }} · 密码{{ form.smtp_password_set ? '已配置' : '未配置' }}</span>
      </div>
      <template v-if="form.channels.includes('email') && smtpExpanded">
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item label="收件邮箱">
              <el-input v-model="recipientsText" :disabled="!canManageSending" placeholder="多个用逗号分隔" />
            </el-form-item>
          </el-col>
          <el-col :span="8">
            <el-form-item label="SMTP 服务器">
              <el-input v-model="form.smtp_host" :disabled="!canManageSending" placeholder="smtp.example.com" />
            </el-form-item>
          </el-col>
          <el-col :span="4">
            <el-form-item label="端口">
              <el-input-number v-model="form.smtp_port" :disabled="!canManageSending" :min="1" :max="65535" style="width:100%" />
            </el-form-item>
          </el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :span="8">
            <el-form-item label="SMTP 账号">
              <el-input v-model="form.smtp_user" :disabled="!canManageSending" placeholder="发件邮箱账号" />
            </el-form-item>
          </el-col>
          <el-col :span="8">
            <el-form-item label="SMTP 密码">
              <el-input v-model="form.smtp_password" type="password" show-password
                :disabled="!canManageSending"
                :placeholder="form.smtp_password_set ? '已配置，留空保持不变' : '邮箱授权码/密码'" />
            </el-form-item>
          </el-col>
          <el-col :span="8">
            <el-form-item label="发件地址">
              <el-input v-model="form.smtp_from" :disabled="!canManageSending" placeholder="留空用 SMTP 账号" />
            </el-form-item>
          </el-col>
        </el-row>
        <el-form-item label="SSL">
          <el-switch v-model="form.smtp_use_ssl" :disabled="!canManageSending" />
          <span class="hint">465 端口开 SSL；587 端口关（走 STARTTLS）</span>
        </el-form-item>
      </template>
      <p class="hint">报告内容用上方「默认模板」的速览、勾选（攻击地址/服务器监控/封堵IP清单/脚本/接收接口）与板块顺序；TG 与邮箱均发 Word（.docx）文档附件，附简短说明，不再发全文正文。</p>
    </el-form>
  </el-card>
</template>

<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage } from 'element-plus/es/components/message/index'
import { reports } from '@/api'
import { useUserStore } from '@/store/user'

const userStore = useUserStore()
// 发送配置改动后端要求 manage_system；无权限时只读禁用并提示，
// 避免填完才吃 403。显隐只是体验，越权由后端挡。
const canManageSending = computed(() => userStore.hasPerm('manage_system'))
const canOperate = computed(() => userStore.hasPerm('operate'))

const weekdays = ['周一', '周二', '周三', '周四', '周五', '周六', '周日']
const form = reactive({
  enabled: false, frequency: 'daily', weekday: 1, run_time: '09:00', range_days: 1,
  channels: [], tg_chat_id: '', tg_bot_token: '', tg_bot_token_set: false,
  email_recipients: [], smtp_host: '', smtp_port: 465, smtp_user: '',
  smtp_from: '', smtp_use_ssl: true, smtp_password: '', smtp_password_set: false,
  last_run_at: '', last_status: '', last_error: ''
})
const recipientsText = ref('')
const saving = ref(false)
const running = ref(false)
const smtpExpanded = ref(false)
const loaded = ref(false)
const loadFailed = ref(false)
const baseline = ref('')
const dirty = computed(() => loaded.value && baseline.value !== '' &&
  JSON.stringify(payload()) !== baseline.value)
const lastLabel = computed(() => ({
  archived: '上次：已存档', sent: '上次：已发送', queued: '上次：已入队待送达',
  partial: '上次：部分发送失败', failed: '上次：失败', running: '执行中'
}[form.last_status] || form.last_status))
const lastType = computed(() => ({
  archived: 'success', sent: 'success', queued: 'warning',
  partial: 'warning', failed: 'danger', running: 'info'
}[form.last_status] || 'info'))

const load = async () => {
  try {
    const res = await reports.getSchedule()
    Object.assign(form, res.data || {})
    form.tg_bot_token = ''
    form.smtp_password = ''
    recipientsText.value = (form.email_recipients || []).join(', ')
    loaded.value = true
    loadFailed.value = false
    baseline.value = JSON.stringify(payload())
  } catch (e) {
    loaded.value = false
    loadFailed.value = true
  }
}
const payload = () => ({
  ...form,
  email_recipients: recipientsText.value.split(/[,，\s]+/).filter(Boolean)
})
const save = async () => {
  if (!loaded.value) { ElMessage.warning('计划尚未成功加载，已禁用保存'); return }
  saving.value = true
  try {
    const res = await reports.saveSchedule(payload())
    Object.assign(form, res.data || {})
    form.tg_bot_token = ''
    form.smtp_password = ''
    recipientsText.value = (form.email_recipients || []).join(', ')
    baseline.value = JSON.stringify(payload())
    ElMessage.success('定时报告计划已保存')
  } catch (e) {
    if (!e?._shown) ElMessage.error(e.message || '保存失败')
  } finally { saving.value = false }
}
const runNow = async () => {
  if (!loaded.value) { ElMessage.warning('计划尚未成功加载，已禁用执行'); return }
  if (dirty.value) {
    ElMessage.warning('计划有未保存改动：立即执行只跑已保存计划，未保存改动不会被静默保存；请先保存或撤销改动')
    return
  }
  running.value = true
  try {
    const res = await reports.runScheduleNow()
    ElMessage.success(res.msg || '定时报告已执行')
    await load()
  } catch (e) {
    if (!e?._shown) ElMessage.error(e.message || '执行失败')
    await load()
  } finally { running.value = false }
}
onMounted(load)
</script>

<style scoped>
.mb-16 { margin-bottom: 16px; }
.mb-12 { margin-bottom: 12px; }
.toolbar { display: flex; gap: 12px; align-items: center; flex-wrap: wrap; }
.card-title { font-weight: 600; font-size: 13px; }
.spacer { flex: 1; }
.smtp-toggle { margin: 4px 0 12px; }
.hint { margin-left: 12px; font-size: 12.5px; color: var(--el-text-color-secondary); }
</style>
