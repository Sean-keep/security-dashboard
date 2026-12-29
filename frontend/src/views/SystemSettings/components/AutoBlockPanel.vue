<template>
  <!-- ══ 自动封堵（Cloudflare / GCP） ══ -->
  <el-card shadow="never" class="mb-16">
    <template #header>
      <div class="card-header">
        <span class="card-title">自动封堵</span>
        <el-tag v-if="loaded" :type="form.enabled ? 'danger' : 'info'" size="small">
          {{ form.enabled ? '已开启' : '已关闭' }}
        </el-tag>
      </div>
    </template>
    <el-form label-width="160px" size="default" style="max-width:680px">
      <el-form-item label="规则命中自动封堵">
        <el-switch
          v-model="form.enabled"
          :loading="toggleLoading"
          :disabled="!loaded || toggleLoading"
          active-text="开"
          inactive-text="关"
          @change="toggleEnabled"
        />
        <span class="form-hint">
          开启后，规则 auto 模式命中即封、manual 模式生成的待确认记录可确认执行；
          关闭时 auto 不执行、manual 只生成待确认（确认会被拒），已封 IP 到期仍会自动解封。
          手动封禁在「封堵台账」页。
        </span>
      </el-form-item>
      <el-form-item label="封堵白名单">
        <el-input
          v-model="form.auto_block_whitelist"
          type="textarea"
          :rows="2"
          placeholder="永不封堵的 IP/CIDR，逗号或换行分隔，如平台自身出口 IP、办公网段"
        />
      </el-form-item>
    </el-form>
    <el-alert
      type="warning"
      :closable="false"
      show-icon
      title="防误封：内网/保留地址、白名单内 IP、地址台账标记为白名单的 IP 永不封堵。请务必把平台自身出口 IP 和办公网段加入白名单。开关变更记录审计日志。"
    />
  </el-card>

  <el-card shadow="never" class="mb-16">
    <template #header>
      <div class="card-header">
        <span class="card-title">Cloudflare 封堵</span>
        <el-tag v-if="loaded" :type="form.cf_api_token_set ? 'success' : 'info'" size="small">
          {{ form.cf_api_token_set ? 'Token 已配置' : '未配置' }}
        </el-tag>
      </div>
    </template>
    <el-form label-width="160px" size="default" style="max-width:680px">
      <el-form-item label="API Token">
        <el-input
          v-model="form.cf_api_token"
          type="password"
          show-password
          :placeholder="form.cf_api_token_set ? '已配置，留空保持不变' : '需该域名 Zone WAF 编辑权限'"
        />
      </el-form-item>
      <el-form-item label="Zone ID">
        <el-input v-model="form.cf_zone_id" placeholder="域名 Zone ID（域名概览页右下角）" />
        <span class="form-hint">封堵规则建在该域名 安全性 → 安全规则里，平台专属规则自动维护 IP 集合</span>
      </el-form-item>
    </el-form>
    <div class="card-footer">
      <el-button type="primary" size="small" :loading="saving" @click="save">保存配置</el-button>
      <el-button size="small" :loading="testing === 'cloudflare'" @click="test('cloudflare')">测试连接</el-button>
    </div>
  </el-card>

  <el-card shadow="never" class="mb-16">
    <template #header>
      <div class="card-header">
        <span class="card-title">GCP 防火墙策略封堵</span>
        <el-tag v-if="loaded" :type="form.gcp_service_account_json_set ? 'success' : 'info'" size="small">
          {{ form.gcp_service_account_json_set ? '服务账号已配置' : '未配置' }}
        </el-tag>
      </div>
    </template>
    <el-form label-width="160px" size="default" style="max-width:680px">
      <el-form-item label="Project ID">
        <el-input v-model="form.gcp_project_id" placeholder="GCP 项目 ID" />
      </el-form-item>
      <el-form-item label="防火墙策略名">
        <el-input v-model="form.gcp_firewall_policy_name" placeholder="控制台 VPC 网络 → 防火墙 里的策略名" />
      </el-form-item>
      <el-form-item label="策略区域">
        <el-input v-model="form.gcp_firewall_region" placeholder="区域策略填区域名，全局策略留空" />
      </el-form-item>
      <el-form-item label="目标网络标签">
        <el-input v-model="form.gcp_target_tags" placeholder="可选，逗号分隔；留空对策略关联的全部实例生效" />
      </el-form-item>
      <el-form-item label="目标服务账号">
        <el-input v-model="form.gcp_target_service_accounts" placeholder="可选，逗号分隔" />
      </el-form-item>
      <el-form-item label="服务账号 JSON">
        <el-input
          v-model="form.gcp_service_account_json"
          type="textarea"
          :rows="3"
          :placeholder="form.gcp_service_account_json_set ? '已配置，留空保持不变' : '粘贴服务账号密钥 JSON（需 Compute Security Admin 或 networkFirewallPolicies get/update 权限）'"
        />
      </el-form-item>
    </el-form>
    <div class="card-footer">
      <el-button type="primary" size="small" :loading="saving" @click="save">保存配置</el-button>
      <el-button size="small" :loading="testing === 'gcp'" @click="test('gcp')">测试连接</el-button>
    </div>
  </el-card>
</template>

<script setup>
import { onMounted, reactive, ref } from 'vue'
import { ElMessage } from 'element-plus/es/components/message/index'
import { ElMessageBox } from 'element-plus/es/components/message-box/index'
import { settings } from '@/api'

const loaded = ref(false)
const saving = ref(false)
const testing = ref('')
const toggleLoading = ref(false)
const form = reactive({
  enabled: false,
  auto_block_whitelist: '',
  cf_api_token: '', cf_api_token_set: false,
  cf_zone_id: '',
  gcp_project_id: '', gcp_firewall_policy_name: '', gcp_firewall_region: '',
  gcp_target_tags: '', gcp_target_service_accounts: '',
  gcp_service_account_json: '', gcp_service_account_json_set: false
})

const applyState = (data) => {
  if (!data) return
  form.enabled = !!data.enabled
  form.auto_block_whitelist = data.auto_block_whitelist || ''
  form.cf_api_token = ''
  form.cf_api_token_set = !!data.cf_api_token_set
  form.cf_zone_id = data.cf_zone_id || ''
  form.gcp_project_id = data.gcp_project_id || ''
  form.gcp_firewall_policy_name = data.gcp_firewall_policy_name || ''
  form.gcp_firewall_region = data.gcp_firewall_region || ''
  form.gcp_target_tags = data.gcp_target_tags || ''
  form.gcp_target_service_accounts = data.gcp_target_service_accounts || ''
  form.gcp_service_account_json = ''
  form.gcp_service_account_json_set = !!data.gcp_service_account_json_set
  loaded.value = true
}

onMounted(async () => {
  try {
    const res = await settings.getAutoBlock()
    applyState(res.data)
  } catch (e) {
    // 无 manage_system 权限时接口 403，面板保持未加载态
  }
})

const toggleEnabled = async (value) => {
  if (value) {
    try {
      await ElMessageBox.confirm(
        '开启后，带「自动封堵」动作的规则一命中就会封源 IP（Cloudflare/GCP）。确认白名单已包含平台出口 IP 与办公网段。',
        '开启自动封堵', { type: 'warning', confirmButtonText: '确认开启', cancelButtonText: '取消' }
      )
    } catch {
      form.enabled = false
      return
    }
  }
  toggleLoading.value = true
  try {
    const res = await settings.saveAutoBlockEnabled(value)
    applyState(res.data)
    ElMessage.success(res.msg || '已保存')
  } catch (e) {
    form.enabled = !value
    ElMessage.error(e.message || '保存失败')
  } finally {
    toggleLoading.value = false
  }
}

const save = async () => {
  saving.value = true
  try {
    const res = await settings.saveAutoBlock({
      auto_block_whitelist: form.auto_block_whitelist,
      cf_api_token: form.cf_api_token,
      cf_zone_id: form.cf_zone_id,
      gcp_project_id: form.gcp_project_id,
      gcp_firewall_policy_name: form.gcp_firewall_policy_name,
      gcp_firewall_region: form.gcp_firewall_region,
      gcp_target_tags: form.gcp_target_tags,
      gcp_target_service_accounts: form.gcp_target_service_accounts,
      gcp_service_account_json: form.gcp_service_account_json
    })
    applyState(res.data)
    ElMessage.success(res.msg || '配置已保存')
  } catch (e) {
    ElMessage.error(e.message || '保存失败')
  } finally {
    saving.value = false
  }
}

const test = async (channel) => {
  testing.value = channel
  try {
    const res = await settings.testAutoBlock(channel)
    ElMessage.success(res.msg || '连接正常')
  } catch (e) {
    ElMessage.error(e.message || '连接失败（请先保存配置）')
  } finally {
    testing.value = ''
  }
}
</script>

<style lang="scss" scoped>
.mb-16 { margin-bottom: 16px; }
.card-header { display: flex; justify-content: space-between; align-items: center; }
.card-title { font-size: 15px; font-weight: 600; color: var(--el-text-color-primary); }
.card-footer {
  display: flex; align-items: center; gap: 8px; padding-top: 12px;
  border-top: 1px solid var(--el-border-color-extra-light);
}
.form-hint { margin-left: 12px; font-size: 12px; color: var(--el-text-color-secondary); }
</style>
