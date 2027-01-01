<template>
  <!-- ══ 安全设置 ══ -->
  <div class="security-page">
  <el-card shadow="never" class="sec-card" :class="{ 'is-collapsed': collapsed.script }">
    <template #header>
      <div class="card-header">
        <div class="card-heading">
          <span class="card-title">脚本执行</span>
          <span class="card-subtitle">巡检脚本、封禁、pip 安装等入口的总开关</span>
          <span v-if="scriptExecLoaded && collapsed.script" class="card-summary">脚本执行{{ scriptExec.enabled ? '已开启' : '已关闭' }}</span>
        </div>
        <div class="header-actions">
          <el-tag v-if="scriptExecLoaded" effect="light" round size="small"
            :class="scriptExec.enabled ? 'status-warn' : 'status-off'">
            {{ scriptExec.enabled ? '已开启' : '已关闭' }}
          </el-tag>
          <el-button text size="small" class="collapse-btn" @click="collapsed.script = !collapsed.script">{{ collapsed.script ? '展开' : '折叠' }}</el-button>
        </div>
      </div>
    </template>
    <div v-show="!collapsed.script">
    <el-form label-width="160px" size="default" class="sec-form">
      <el-form-item label="允许执行脚本">
        <el-switch
          v-model="scriptExec.enabled"
          :loading="scriptExecLoading"
          :disabled="!scriptExecLoaded || scriptExecLoading"
          active-text="开"
          inactive-text="关"
          @change="toggleScriptExecution"
        />
        <span class="form-hint">
          巡检脚本、封禁、adhoc、pip 安装等入口的总开关，改完即时生效、不用重启服务。
        </span>
      </el-form-item>
      <el-form-item v-if="scriptExecLoaded" label="当前值来源">
        <span v-if="scriptExec.source === 'db'">页面设置（本页开关）</span>
        <span v-else>
          .env 默认值（ENABLE_SCRIPT_EXECUTION={{ scriptExec.env_enabled ? 'true' : 'false' }}），
          在本页拨动后以页面设置为准
        </span>
      </el-form-item>
      <el-form-item v-else label="当前值来源">
        <span class="form-hint" style="margin-left:0">需要「系统配置」权限才能查看和修改此开关</span>
      </el-form-item>
      <el-form-item v-if="scriptExecLoaded && scriptExec.isolation" label="脚本隔离">
        <span v-if="scriptExec.isolation.mode === 'degraded'" class="isolation-degraded">
          当前隔离不可用：{{ scriptExec.isolation.warning }}。
          <template v-if="scriptExec.isolation.degraded_risk_accepted">
            已确认降级风险（{{ scriptExec.isolation.degraded_risk_source === 'page' ? '本页开关' : '.env 显式 false' }}），
            脚本以平台用户执行（未隔离）并告警；请重跑部署脚本建 secscript 用户与 sudoers 恢复隔离，恢复后关掉下方风险确认。
          </template>
          <template v-else>
            默认拒绝执行（不会以平台用户降级跑）。请重跑部署脚本建 secscript 用户与 sudoers 恢复隔离；
            暂时修不好、确需恢复存量脚本时，开启下方「降级执行风险确认」。
          </template>
        </span>
        <span v-else-if="scriptExec.isolation.mode === 'disabled'">
          隔离已关闭（SCRIPT_ISOLATION_ENABLED=false），脚本以平台用户执行（未隔离）。
        </span>
        <span v-else>
          已隔离：脚本以 {{ scriptExec.isolation.user }} 用户执行（{{ scriptExec.isolation.mode }}）；
          严格模式 SCRIPT_ISOLATION_STRICT={{ scriptExec.isolation.strict_state === 'unset' ? '未设置（存量部署；隔离失效时默认拒绝，重跑部署脚本自动补 true）' : scriptExec.isolation.strict ? 'true（降级默认拒绝）' : 'false（显式确认降级）' }}。
        </span>
      </el-form-item>
      <el-form-item v-if="scriptExecLoaded && scriptExec.isolation" label="降级执行风险确认">
        <el-switch
          v-model="scriptExec.isolation.degraded_risk_accepted"
          :loading="degradedRiskLoading"
          :disabled="degradedRiskLoading"
          active-text="已确认"
          inactive-text="未确认"
          @change="toggleDegradedRisk"
        />
        <span class="form-hint">
          隔离不可用时默认拒绝执行。开启 = 确认风险后以平台用户降级执行（可读 .env、uid 防火墙不作用），
          即时生效并记录审计；隔离修好后请关掉，恢复默认拒绝。
          <template v-if="scriptExec.isolation.degraded_risk_source === 'env'">
            当前放行来自 .env 显式 SCRIPT_ISOLATION_STRICT=false；在本页拨动后以页面设置为准。
          </template>
        </span>
      </el-form-item>
    </el-form>
    <el-alert
      type="warning"
      :closable="false"
      show-icon
      title="脚本不是沙箱：开启后，有脚本执行/管理权限的用户能在服务器上运行代码。开关开不等于人人能执行，execute_scripts / manage_scripts / block_ip 权限仍需单独授权；开关变更会记录审计日志。"
    />
  
    </div>
  </el-card>

  <AutoBlockPanel />

  <el-card shadow="never" class="sec-card" :class="{ 'is-collapsed': collapsed.login }">
    <template #header>
      <div class="card-header">
        <div class="card-heading">
          <span class="card-title">登录安全策略</span>
          <span class="card-subtitle">登录失败锁定、登录 IP 白名单</span>
          <span v-if="configLoaded && collapsed.login" class="card-summary">已配置</span>
        </div>
        <div class="header-actions">
          <el-tag effect="light" round size="small" class="status-on">已配置</el-tag>
          <el-button text size="small" class="collapse-btn" @click="collapsed.login = !collapsed.login">{{ collapsed.login ? '展开' : '折叠' }}</el-button>
        </div>
      </div>
    </template>
    <div v-show="!collapsed.login">
    <el-form :model="securityForm" label-width="160px" size="default" class="sec-form">
      <el-form-item label="登录最大尝试次数">
        <el-input-number v-model="securityForm.login_max_attempts" :min="1" :max="20" />
        <span class="form-hint">连续失败超过此次数后，账户被临时锁定</span>
      </el-form-item>
      <el-form-item label="当前值来源"><span>{{ sourceLabel('login_max_attempts') }}</span></el-form-item>
      <el-form-item label="登录锁定时长">
        <el-input-number v-model="securityForm.login_lockout_minutes" :min="1" :max="1440" />
        <span class="form-hint">锁定后等待多少分钟自动解除（分钟）</span>
      </el-form-item>
      <el-form-item label="登录 IP 白名单">
        <el-input
          v-model="allowlistText" type="textarea" :rows="4" style="width:420px"
          :disabled="!allowlistLoaded"
          placeholder="每行一个 IP 或 CIDR，如 203.0.113.9、192.168.0.0/16；留空 = 不限制"
        />
        <div class="form-hint" style="margin-left:0">
          启用后白名单外拒绝登录并记登录日志。内网/回环不自动放行，走内网访问请把内网段
          （如 192.168.0.0/16）或 127.0.0.1 显式加入。当前 IP：{{ currentIp || '—' }}。
          已登录会话不立即失效，重新登录时按新名单判定。
        </div>
      </el-form-item>
    </el-form>
    <div class="card-footer">
      <el-button type="primary" :loading="securitySaving" @click="onSaveSecurity">保存策略</el-button>
      <el-button :loading="allowlistSaving" :disabled="!allowlistLoaded" @click="saveAllowlist(false)">保存白名单</el-button>
      <span v-if="securitySaved" class="test-msg ok">保存成功</span>
      <span v-if="allowlistSaved" class="test-msg ok">白名单保存成功</span>
    </div>
  
    </div>
  </el-card>
  </div>
</template>

<script setup>
import { onMounted, reactive, ref, watch } from 'vue'
import { ElMessage } from 'element-plus/es/components/message/index'
import { ElMessageBox } from 'element-plus/es/components/message-box/index'
import { settings } from '@/api'
import { useSystemSettings } from '../composables/useSystemSettings'
import AutoBlockPanel from './AutoBlockPanel.vue'

const {
  securityForm,
  configLoaded,
  sourceLabel,
  loadConfig,
  loadScriptExecution,
  securitySaving,
  securitySaved,
  saveSecurity,
  scriptExec,
  scriptExecLoading,
  scriptExecLoaded,
  toggleScriptExecution,
  degradedRiskLoading,
  toggleDegradedRisk
} = useSystemSettings()

// 配置完成默认折叠只留标题+状态标签，点击展开编辑
// 初始全折叠：数据加载回来前不先展开，避免闪一下再自动折叠
const collapsed = reactive({ script: true, login: true })
// 本面板自查加载，避免父页权限未就绪时没触发、展开后是空值
const allowlistText = ref('')
const allowlistLoaded = ref(false)
const allowlistSaving = ref(false)
const allowlistSaved = ref(false)
const currentIp = ref('')
async function loadAllowlist() {
  try {
    const r = await settings.getLoginIpAllowlist()
    allowlistText.value = (r.data.entries || []).join('\n')
    currentIp.value = r.data.current_ip || ''
    allowlistLoaded.value = true
  } catch (e) { /* 无 manage_system 时保持禁用 */ }
}
async function saveAllowlist(confirmLockout) {
  allowlistSaving.value = true
  allowlistSaved.value = false
  try {
    const entries = allowlistText.value.split(/[\s,;，；]+/).filter(Boolean)
    const r = await settings.saveLoginIpAllowlist(entries, confirmLockout)
    allowlistText.value = (r.data.entries || []).join('\n')
    currentIp.value = r.data.current_ip || currentIp.value
    allowlistSaved.value = true
    ElMessage.success(r.msg || '白名单保存成功')
  } catch (e) {
    const detail = e?.response?.data?.detail || e?.detail || ''
    if (e?.response?.status === 409 || String(detail).includes('不在新白名单内')) {
      try {
        await ElMessageBox.confirm(
          `${detail || '当前 IP 不在新白名单内，保存后你将无法再次登录。'}确定保存吗？`,
          '防锁死确认', { type: 'warning', confirmButtonText: '确定保存', cancelButtonText: '取消' })
        await saveAllowlist(true)
      } catch (_) { /* 取消则不保存 */ }
    } else if (!e?._shown) {
      ElMessage.error(detail || '白名单保存失败')
    }
  } finally {
    allowlistSaving.value = false
  }
}
onMounted(() => { if (!configLoaded.value) loadConfig(); loadScriptExecution(); loadAllowlist() })
watch(scriptExecLoaded, (v) => { if (v) collapsed.script = true }, { immediate: true })
const onSaveSecurity = async () => {
  await saveSecurity()
  if (securitySaved.value) collapsed.login = true
}
</script>

<style lang="scss" scoped>
.security-page { width: 100%; }
.sec-card {
  margin-bottom: 20px;
  border-radius: 12px;
  border: 1px solid var(--el-border-color-lighter);
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.04), 0 4px 16px rgba(0, 0, 0, 0.03);
  :deep(.el-card__header) { padding: 16px 24px; }
  :deep(.el-card__body) { padding: 20px 24px 24px; }
  /* 折叠时隐藏 body，避免标题下留一条空白 */
  &.is-collapsed {
    :deep(.el-card__header) { border-bottom: none; }
    :deep(.el-card__body) { display: none; }
  }
}
.card-header { display: flex; align-items: center; gap: 16px; }
.card-heading { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.card-title { font-size: 16px; font-weight: 600; color: var(--el-text-color-primary); line-height: 1.4; }
.card-subtitle { font-size: 12.5px; font-weight: 400; color: var(--el-text-color-secondary); line-height: 1.5; }
.card-summary {
  font-size: 13px; color: var(--el-text-color-regular); line-height: 1.5;
  font-family: 'Courier New', monospace; word-break: break-all;
}
.header-actions { margin-left: auto; display: flex; align-items: center; gap: 10px; flex-shrink: 0; }
.collapse-btn { color: var(--el-text-color-secondary); }
.status-on { --el-tag-bg-color: var(--el-color-success-light-9); --el-tag-border-color: var(--el-color-success-light-7); --el-tag-text-color: var(--el-color-success-dark-2); }
.status-off { --el-tag-bg-color: var(--el-fill-color-light); --el-tag-border-color: var(--el-border-color-lighter); --el-tag-text-color: var(--el-text-color-secondary); }
.status-warn { --el-tag-bg-color: var(--el-color-warning-light-9); --el-tag-border-color: var(--el-color-warning-light-7); --el-tag-text-color: var(--el-color-warning-dark-2); }
.sec-form {
  max-width: 900px;
  :deep(.el-form-item) { margin-bottom: 20px; }
  :deep(.el-form-item__label) { color: var(--el-text-color-regular); font-size: 14px; }
  :deep(.el-input), :deep(.el-textarea) { width: 100%; }
}
.form-hint {
  display: block; width: 100%; margin-top: 6px;
  font-size: 12.5px; line-height: 1.6; color: var(--el-text-color-secondary);
}
.isolation-degraded { color: var(--el-color-warning-dark-2); line-height: 1.6; }
:deep(.el-alert) { border-radius: 8px; line-height: 1.6; }
.card-footer {
  display: flex; align-items: center; gap: 10px;
  margin-top: 4px; padding-top: 16px;
  border-top: 1px solid var(--el-border-color-extra-light);
  .el-button { min-width: 96px; }
}
.test-msg {
  font-size: 13px;
  &.ok { color: var(--el-color-success-dark-2); }
  &.fail { color: var(--el-color-danger); }
}
</style>
