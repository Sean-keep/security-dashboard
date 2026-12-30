<template>
  <!-- ══ 自动封堵（Cloudflare / GCP） ══ -->
  <el-card shadow="never" class="sec-card" :class="{ 'is-collapsed': collapsed.master }">
    <template #header>
      <div class="card-header">
        <div class="card-heading">
          <span class="card-title">自动封堵</span>
          <span class="card-subtitle">规则命中后自动封堵攻击 IP 的总开关与白名单</span>
          <span v-if="loaded && collapsed.master" class="card-summary">{{ masterSummary }}</span>
        </div>
        <div class="header-actions">
          <el-tag v-if="loaded" effect="light" round size="small"
            :class="form.enabled ? 'status-on' : 'status-off'">
            {{ form.enabled ? '已开启' : '已关闭' }}
          </el-tag>
          <el-button text size="small" class="collapse-btn" @click="collapsed.master = !collapsed.master">{{ collapsed.master ? '展开' : '折叠' }}</el-button>
        </div>
      </div>
    </template>
    <div v-show="!collapsed.master">
    <el-form label-width="160px" size="default" class="sec-form">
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
  
    </div>
  </el-card>

  <el-card shadow="never" class="sec-card" :class="{ 'is-collapsed': collapsed.cf }">
    <template #header>
      <div class="card-header">
        <div class="card-heading">
          <span class="card-title">Cloudflare 封堵</span>
          <span class="card-subtitle">按攻击域名写入主域名 Zone 的封堵安全规则（默认 deny）</span>
          <span v-if="loaded && collapsed.cf" class="card-summary">{{ cfSummary }}</span>
        </div>
        <div class="header-actions">
          <el-tag v-if="loaded" effect="light" round size="small"
            :class="form.cf_api_token_set ? 'status-on' : 'status-off'">
            {{ form.cf_api_token_set ? 'Token 已配置' : '未配置' }}
          </el-tag>
          <el-button text size="small" class="collapse-btn" @click="collapsed.cf = !collapsed.cf">{{ collapsed.cf ? '展开' : '折叠' }}</el-button>
        </div>
      </div>
    </template>
    <div v-show="!collapsed.cf">
    <el-form label-width="160px" size="default" class="sec-form">
      <el-form-item label="API Token">
        <el-input
          v-model="form.cf_api_token"
          type="password"
          show-password
          :placeholder="form.cf_api_token_set ? '已配置，留空保持不变' : '需 Zone Read + Zone WAF 编辑权限'"
        />
      </el-form-item>
      <el-form-item label="封堵规则名">
        <el-input
          v-model="form.cf_rule_name"
          placeholder="默认 deny；只认完全同名的规则，近似名（如 deny_gaf）不匹配，没有则按此名新建"
        />
      </el-form-item>
      <el-form-item label="域名→Zone 映射（可选）">
        <div style="width:100%">
          <div v-for="(zone, idx) in form.cf_zones" :key="idx" class="zone-row">
            <el-input v-model="zone.name" placeholder="域名本身（必填），如 example.com" style="flex:1" />
            <el-input v-model="zone.zone_id" placeholder="Zone ID（域名概览页右下角）" style="flex:1" />
            <el-button size="small" type="danger" plain @click="removeZone(idx)">删除</el-button>
          </div>
          <el-button size="small" @click="addZone">添加域名</el-button>
          <div class="form-hint" style="margin-left:0;margin-top:6px">
            映射可选：不填按攻击域名自动查找主域名 Zone，写入该 Zone 里与
            封堵规则名完全同名的安全规则（deny_gaf 等近似名不匹配；
            表达式为 not ip.src in {...} 取反/加白语义的拒绝写入；
            无同名规则时平台按此名新建 block 规则）。Token 权限
            选 Zone 下的 Read + WAF Edit（旧名 Firewall Services Edit），
            不要选 Account WAF / DNS Firewall（账号级规则集与 DNS 防火墙，
            对不上域名安全规则）；Zone Resources 选 All zones
            或包含要封的域名（只选特定 Zone 时新域名会查不到）。
          </div>
          <el-alert v-if="testResult" type="info" :closable="true" show-icon
            style="margin-top:8px" :title="testResult" @close="testResult = ''" />
        </div>
      </el-form-item>
    </el-form>
    <div class="card-footer">
      <el-button type="primary" :loading="saving" :disabled="!!testing" @click="save(false, 'cf')">保存配置</el-button>
      <el-button :loading="testing === 'cloudflare'" :disabled="saving || (!!testing && testing !== 'cloudflare')" @click="test('cloudflare')">测试连接</el-button>
    </div>
  
    </div>
  </el-card>

  <el-card shadow="never" class="sec-card" :class="{ 'is-collapsed': collapsed.gcp }">
    <template #header>
      <div class="card-header">
        <div class="card-heading">
          <span class="card-title">GCP 防火墙封堵</span>
          <span class="card-subtitle">防火墙策略或经典防火墙规则 deny 封堵</span>
          <span v-if="loaded && collapsed.gcp" class="card-summary">{{ gcpSummary }}</span>
        </div>
        <div class="header-actions">
          <el-tag v-if="loaded" effect="light" round size="small"
            :class="form.gcp_service_account_json_set ? 'status-on' : 'status-off'">
            {{ form.gcp_service_account_json_set ? '服务账号已配置' : '未配置' }}
          </el-tag>
          <el-button text size="small" class="collapse-btn" @click="collapsed.gcp = !collapsed.gcp">{{ collapsed.gcp ? '展开' : '折叠' }}</el-button>
        </div>
      </div>
    </template>
    <div v-show="!collapsed.gcp">
    <el-form label-width="160px" size="default" class="sec-form">
      <el-form-item label="Project ID">
        <el-input v-model="form.gcp_project_id" placeholder="项目 ID（不是项目名/项目编号）" />
      </el-form-item>
      <el-form-item label="防火墙类型">
        <el-radio-group v-model="form.gcp_firewall_type">
          <el-radio value="policy">防火墙策略</el-radio>
          <el-radio value="classic">经典防火墙规则</el-radio>
        </el-radio-group>
      </el-form-item>
      <el-form-item :label="form.gcp_firewall_type === 'classic' ? '经典规则名' : '防火墙策略名'">
        <el-input
          v-model="form.gcp_firewall_policy_name"
          :placeholder="form.gcp_firewall_type === 'classic'
            ? '经典 VPC 防火墙规则名（如 deny），封堵往其 sourceRanges 加 IP'
            : '控制台「VPC 网络 → 防火墙 → 防火墙策略」里的策略名称'"
        />
      </el-form-item>
      <el-form-item v-if="form.gcp_firewall_type !== 'classic'" label="策略区域">
        <el-input v-model="form.gcp_firewall_region" placeholder="区域策略必须填区域（如 asia-east1），全局策略留空" />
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
          :placeholder="form.gcp_service_account_json_set ? '已配置（保存后不可查看），留空保持不变，换账号重新粘贴覆盖' : '粘贴服务账号密钥 JSON（保存后不可查看）'"
        />
        <div class="form-hint" style="margin-left:0;margin-top:6px">
          所需权限：给服务账号授予 Compute Security Admin（roles/compute.securityAdmin），
          或自定义角色——经典规则需 compute.firewalls.get/update/list，
          防火墙策略需 compute.firewallPolicies.get/list/update（区域策略为 regionFirewallPolicies）。
        </div>
      </el-form-item>
    </el-form>
    <el-alert v-if="testResult" type="info" :closable="true" show-icon
      style="margin-bottom:8px" :title="testResult" @close="testResult = ''" />
    <div class="card-footer">
      <el-button type="primary" :loading="saving" :disabled="!!testing" @click="save(false, 'gcp')">保存配置</el-button>
      <el-button :loading="testing === 'gcp'" :disabled="saving || (!!testing && testing !== 'gcp')" @click="test('gcp')">测试连接</el-button>
    </div>
  
    </div>
  </el-card>
</template>

<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage } from 'element-plus/es/components/message/index'
import { ElMessageBox } from 'element-plus/es/components/message-box/index'
import { settings } from '@/api'

const loaded = ref(false)
// 配置完成默认折叠只留标题+状态标签，点击展开编辑；未配置保持展开
// 初始全折叠：数据加载回来前不先展开，避免闪一下再自动折叠
const collapsed = reactive({ master: true, cf: true, gcp: true })
let collapseInit = false
const saving = ref(false)
const testing = ref('')
const toggleLoading = ref(false)
const testResult = ref('')
const form = reactive({
  enabled: false,
  auto_block_whitelist: '',
  cf_api_token: '', cf_api_token_set: false,
  cf_zones: [], cf_rule_name: '',
  gcp_project_id: '', gcp_firewall_type: 'policy', gcp_firewall_policy_name: '', gcp_firewall_region: '',
  gcp_target_tags: '', gcp_target_service_accounts: '',
  gcp_service_account_json: '', gcp_service_account_json_set: false
})

// 折叠时标题行显示非密钥摘要，不展开也知道配了什么；密钥只报已配置
const masterSummary = computed(() => {
  const wl = form.auto_block_whitelist.split(/[,\n]/).map(s => s.trim()).filter(Boolean)
  return `自动封堵${form.enabled ? '已开启' : '已关闭'} · 白名单 ${wl.length ? wl.join('、') : '未配置'}`
})
const cfSummary = computed(() => {
  const zones = form.cf_zones.filter(z => z.name.trim()).map(z => z.name.trim())
  return `规则名 ${form.cf_rule_name.trim() || 'deny'} · Token ${form.cf_api_token_set ? '已配置' : '未配置'} · ${zones.length ? `映射域名 ${zones.join('、')}` : '按攻击域名自动查找 Zone'}`
})
const gcpSummary = computed(() => {
  const mode = form.gcp_firewall_type === 'classic' ? '经典规则' : '防火墙策略'
  const region = form.gcp_firewall_type !== 'classic' && form.gcp_firewall_region
    ? ` · 区域 ${form.gcp_firewall_region}` : ''
  return `项目 ${form.gcp_project_id || '未配置'} · ${mode} ${form.gcp_firewall_policy_name || '未配置'}${region} · 服务账号${form.gcp_service_account_json_set ? '已配置' : '未配置'}`
})

const applyState = (data) => {
  if (!data) return
  form.enabled = !!data.enabled
  form.auto_block_whitelist = data.auto_block_whitelist || ''
  form.cf_api_token = ''
  form.cf_api_token_set = !!data.cf_api_token_set
  form.cf_rule_name = data.cf_rule_name || ''
  form.cf_zones = (data.cf_zones && data.cf_zones.length)
    ? data.cf_zones.map(z => ({ name: z.name || '', zone_id: z.zone_id || '' }))
    : (data.cf_zone_id ? [{ name: '', zone_id: data.cf_zone_id }] : [{ name: '', zone_id: '' }])
  form.gcp_project_id = data.gcp_project_id || ''
  form.gcp_firewall_type = data.gcp_firewall_type || 'policy'
  form.gcp_firewall_policy_name = data.gcp_firewall_policy_name || ''
  form.gcp_firewall_region = data.gcp_firewall_region || ''
  form.gcp_target_tags = data.gcp_target_tags || ''
  form.gcp_target_service_accounts = data.gcp_target_service_accounts || ''
  form.gcp_service_account_json = ''
  form.gcp_service_account_json_set = !!data.gcp_service_account_json_set
  loaded.value = true
  if (!collapseInit) {
    collapseInit = true
    collapsed.master = true
    collapsed.cf = form.cf_api_token_set
    collapsed.gcp = form.gcp_service_account_json_set &&
      !!form.gcp_project_id && !!form.gcp_firewall_policy_name
  }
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

// silent=true 时不弹成功提示（测试连接前自动保存用）；返回是否保存成功
const save = async (silent = false, card = '') => {
  saving.value = true
  try {
    const res = await settings.saveAutoBlock({
      auto_block_whitelist: form.auto_block_whitelist,
      cf_api_token: form.cf_api_token,
      cf_zone_ids: form.cf_zones.filter(z => z.zone_id.trim() || z.name.trim()),
      cf_rule_name: form.cf_rule_name.trim(),
      gcp_project_id: form.gcp_project_id,
      gcp_firewall_type: form.gcp_firewall_type,
      gcp_firewall_policy_name: form.gcp_firewall_policy_name,
      gcp_firewall_region: form.gcp_firewall_region,
      gcp_target_tags: form.gcp_target_tags,
      gcp_target_service_accounts: form.gcp_target_service_accounts,
      gcp_service_account_json: form.gcp_service_account_json
    })
    // 保存成功立即清空密钥输入框，页面上不可再看/复制（只留已配置标记）
    form.cf_api_token = ''
    form.gcp_service_account_json = ''
    applyState(res.data)
    if (card) collapsed[card] = true  // 保存成功自动折叠该卡
    if (!silent) ElMessage.success(res.msg || '配置已保存')
    return true
  } catch (e) {
    // 保存失败保留输入以便重试
    ElMessage.error((e.message || '保存失败') + '（输入已保留，可修改后重试）')
    return false
  } finally {
    saving.value = false
  }
}

const addZone = () => form.cf_zones.push({ name: '', zone_id: '' })
const removeZone = (idx) => {
  form.cf_zones.splice(idx, 1)
  if (!form.cf_zones.length) form.cf_zones.push({ name: '', zone_id: '' })
}

// 测试结果带当前模式，便于确认测的是刚选的模式而不是旧配置
const channelLabel = (channel) => {
  if (channel === 'gcp') {
    const mode = form.gcp_firewall_type === 'classic' ? '经典规则' : '防火墙策略'
    return `GCP ${mode}「${form.gcp_firewall_policy_name || '未填名称'}」`
  }
  if (channel === 'cloudflare') return 'Cloudflare'
  return channel
}

const test = async (channel) => {
  if (saving.value || testing.value) return
  testing.value = channel
  try {
    // 测试接口读数据库已保存配置：先自动保存当前表单再测试，
    // 否则改了类型/名称没点保存，测的还是旧配置。
    // 保存后密钥框清空但 DB 有值，测试读 DB 不受影响。
    const label = channelLabel(channel)
    if (!(await save(true))) {
      testResult.value = `${label}：配置保存失败，未执行测试连接（输入已保留，改好后重试）`
      return
    }
    const res = await settings.testAutoBlock(channel)
    testResult.value = `${label}：${res.msg || '连接正常'}`
    ElMessage.success(res.msg || '连接正常')
  } catch (e) {
    testResult.value = `${channelLabel(channel)}：${e.message || '连接失败'}`
    ElMessage.error(e.message || '连接失败')
  } finally {
    testing.value = ''
  }
}
</script>

<style lang="scss" scoped>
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
.sec-form {
  max-width: 720px;
  :deep(.el-form-item) { margin-bottom: 20px; }
  :deep(.el-form-item__label) { color: var(--el-text-color-regular); font-size: 14px; }
  :deep(.el-input), :deep(.el-textarea) { width: 100%; }
}
.form-hint {
  display: block; width: 100%; margin-top: 6px;
  font-size: 12.5px; line-height: 1.6; color: var(--el-text-color-secondary);
}
:deep(.el-alert) { border-radius: 8px; line-height: 1.6; }
.card-footer {
  display: flex; align-items: center; gap: 10px;
  margin-top: 4px; padding-top: 16px;
  border-top: 1px solid var(--el-border-color-extra-light);
  .el-button { min-width: 96px; }
}
.zone-row { display: flex; gap: 10px; margin-bottom: 10px; align-items: center; }
</style>
