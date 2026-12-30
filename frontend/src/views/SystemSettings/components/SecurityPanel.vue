<template>
  <!-- ══ 安全设置 ══ -->
  <el-card shadow="never" class="mb-16">
    <template #header>
      <div class="card-header">
        <span class="card-title">脚本执行</span>
        <el-button text size="small" class="collapse-btn" @click="collapsed.script = !collapsed.script">{{ collapsed.script ? '展开' : '折叠' }}</el-button>
        <el-tag v-if="scriptExecLoaded" :type="scriptExec.enabled ? 'danger' : 'info'" size="small">
          {{ scriptExec.enabled ? '已开启' : '已关闭' }}
        </el-tag>
      </div>
    </template>
    <div v-show="!collapsed.script">
    <el-form label-width="140px" size="default" style="max-width:640px">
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

  <el-card shadow="never" class="mb-16">
    <template #header>
      <div class="card-header">
        <span class="card-title">登录安全策略</span>
        <el-tag size="small" type="success">已配置</el-tag>
        <el-button text size="small" class="collapse-btn" @click="collapsed.login = !collapsed.login">{{ collapsed.login ? '展开' : '折叠' }}</el-button>
      </div>
    </template>
    <div v-show="!collapsed.login">
    <el-form :model="securityForm" label-width="140px" size="default" style="max-width:560px">
      <el-form-item label="登录最大尝试次数">
        <el-input-number v-model="securityForm.login_max_attempts" :min="1" :max="20" />
        <span class="form-hint">连续失败超过此次数后，账户被临时锁定</span>
      </el-form-item>
      <el-form-item label="登录锁定时长">
        <el-input-number v-model="securityForm.login_lockout_minutes" :min="1" :max="1440" />
        <span class="form-hint">锁定后等待多少分钟自动解除（分钟）</span>
      </el-form-item>
    </el-form>
    <div class="card-footer">
      <el-button type="primary" size="small" :loading="securitySaving" @click="onSaveSecurity">保存策略</el-button>
      <span v-if="securitySaved" class="test-msg ok">保存成功</span>
    </div>
  
    </div>
  </el-card>
</template>

<script setup>
import { reactive, watch } from 'vue'
import { useSystemSettings } from '../composables/useSystemSettings'
import AutoBlockPanel from './AutoBlockPanel.vue'

const {
  securityForm,
  securitySaving,
  securitySaved,
  saveSecurity,
  scriptExec,
  scriptExecLoading,
  scriptExecLoaded,
  toggleScriptExecution
} = useSystemSettings()

// 配置完成默认折叠只留标题+状态标签，点击展开编辑
const collapsed = reactive({ script: false, login: true })
watch(scriptExecLoaded, (v) => { if (v) collapsed.script = true }, { immediate: true })
const onSaveSecurity = async () => {
  await saveSecurity()
  if (securitySaved.value) collapsed.login = true
}
</script>

<style lang="scss" scoped>
.mb-16 { margin-bottom: 16px; }

.card-header {
  display: flex;
  align-items: center;
  gap: 8px;
}

.card-header .el-tag { margin-left: auto; }
.collapse-btn { margin-left: auto; }
.card-header .el-tag + .collapse-btn { margin-left: 0; }
.card-title {
  font-size: 15px;
  font-weight: 600;
  color: var(--el-text-color-primary);
}

.card-footer {
  display: flex;
  align-items: center;
  gap: 8px;
  padding-top: 12px;
  border-top: 1px solid var(--el-border-color-extra-light);
}

.test-msg {
  font-size: 13px;
  margin-left: 4px;
  &.ok { color: var(--el-color-success); }
  &.fail { color: var(--el-color-danger); }
}

.form-hint {
  margin-left: 12px;
  font-size: 12px;
  color: var(--el-text-color-secondary);
}
</style>
