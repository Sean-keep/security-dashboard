<template>
  <!-- ══ 登录日志 ══
       三权口径：操作审计日志仍是审计管理员独占；系统管理员只放开登录记录，
       不授予 audit 权限、不扩大其他审计数据。 -->
  <el-alert v-if="!canViewLoginLogs" type="info" :closable="false" class="mb-16">
    登录记录可由<b>审计管理员</b>与<b>系统管理员</b>查看，操作审计日志为审计管理员独占。
    当前角色（{{ userStore.roleName }}）看不到。
  </el-alert>

  <el-card v-else shadow="never" class="mb-16">
    <template #header>
      <div class="card-header">
        <span class="card-title">{{ canAudit ? '日志中心' : '登录记录' }}</span>
        <div class="header-right">
          <el-select v-if="canAudit" v-model="logTypeFilter" size="small" style="width:130px" @change="logPage=1;loadLogs()">
            <el-option label="全部日志" value="" />
            <el-option label="登录记录" value="login" />
            <el-option label="操作日志" value="operation" />
          </el-select>
          <el-input
            v-model="logKeyword" size="small" clearable style="width:200px"
            placeholder="登录账号 / 登录地址(IP)"
            @keyup.enter="logPage=1;loadLogs()" @clear="logPage=1;loadLogs()"
          />
          <el-select v-model="logStatusFilter" size="small" style="width:110px" @change="logPage=1;loadLogs()">
            <el-option label="全部结果" value="" />
            <el-option label="成功" value="success" />
            <el-option label="失败" value="failure" />
          </el-select>
          <el-date-picker
            v-model="logDateRange" type="daterange" size="small" style="width:240px"
            value-format="YYYY-MM-DD" start-placeholder="开始日期" end-placeholder="结束日期"
            @change="logPage=1;loadLogs()"
          />
          <el-button size="small" type="primary" :loading="logLoading" @click="logPage=1;loadLogs()">查询</el-button>
          <el-button size="small" @click="resetLogFilters">重置</el-button>
        </div>
      </div>
    </template>
    <el-table :data="logList" stripe size="small" v-loading="logLoading">
      <el-table-column prop="created_at" label="登录/操作时间" width="180" show-overflow-tooltip />
      <el-table-column prop="log_type" label="类型" width="80" align="center">
        <template #default="{ row }">
          <el-tag :type="row.log_type === 'login' ? 'primary' : 'warning'" size="small">
            {{ row.log_type === 'login' ? '登录' : '操作' }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column prop="username" label="登录账号" width="140" show-overflow-tooltip />
      <el-table-column prop="action" label="操作" min-width="180" show-overflow-tooltip />
      <el-table-column prop="target" label="对象" width="150" show-overflow-tooltip />
      <el-table-column prop="ip_address" label="登录地址(IP)" width="150" show-overflow-tooltip />
      <el-table-column prop="user_agent" label="客户端" min-width="160" show-overflow-tooltip />
      <el-table-column prop="status" label="结果" width="80" align="center">
        <template #default="{ row }">
          <el-tag :type="row.status === 'success' ? 'success' : 'danger'" size="small">
            {{ row.status === 'success' ? '成功' : '失败' }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column prop="detail" label="详情" min-width="160" show-overflow-tooltip />
    </el-table>
    <div class="pagination-wrap">
      <el-pagination
        v-model:current-page="logPage"
        :page-size="20"
        :total="logTotal"
        layout="total, prev, pager, next"
        @current-change="loadLogs"
      />
    </div>
  </el-card>

  <!-- 通知队列：failed 停放可见可重发（入队≠送达，状态分开显示） -->
  <el-card v-if="canOperate" shadow="never" class="mb-16">
    <template #header>
      <div class="card-header">
        <span class="card-title">通知队列</span>
        <div class="header-right">
          <span class="outbox-counts">
            待发送 {{ outboxCounts.pending || 0 }} · 发送中 {{ outboxCounts.sending || 0 }}
            · 已送达 {{ outboxCounts.sent || 0 }} · 失败 {{ outboxCounts.failed || 0 }}
          </span>
          <el-select v-model="outboxStatus" size="small" style="width:130px" @change="outboxPage=1;loadOutbox()">
            <el-option label="全部状态" value="" />
            <el-option label="待发送" value="pending" />
            <el-option label="发送中" value="sending" />
            <el-option label="已送达" value="sent" />
            <el-option label="失败" value="failed" />
          </el-select>
          <el-button size="small" :loading="outboxLoading" @click="loadOutbox">刷新</el-button>
        </div>
      </div>
    </template>
    <el-table :data="outboxList" stripe size="small" v-loading="outboxLoading">
      <el-table-column prop="created_at" label="入队时间" width="170" show-overflow-tooltip />
      <el-table-column prop="channel" label="通道" width="90" align="center" />
      <el-table-column prop="recipient" label="接收方" width="130" show-overflow-tooltip />
      <el-table-column label="状态" width="110" align="center">
        <template #default="{ row }">
          <el-tag size="small" :type="outboxTagType(row.status)">{{ outboxLabel(row.status) }}</el-tag>
        </template>
      </el-table-column>
      <el-table-column label="尝试" width="80" align="center">
        <template #default="{ row }">{{ row.attempts }}/{{ row.max_attempts }}</template>
      </el-table-column>
      <el-table-column prop="preview" label="内容预览" min-width="200" show-overflow-tooltip />
      <el-table-column prop="last_error" label="最近错误" min-width="180" show-overflow-tooltip />
      <el-table-column prop="sent_at" label="送达时间" width="170" show-overflow-tooltip />
      <el-table-column label="操作" width="90" align="center">
        <template #default="{ row }">
          <el-button
            v-if="row.status === 'failed' || row.status === 'pending'"
            size="small" type="primary" plain
            :loading="retryingId === row.id"
            @click="retryOutbox(row)"
          >重发</el-button>
          <span v-else>-</span>
        </template>
      </el-table-column>
    </el-table>
    <div class="pagination-wrap">
      <el-pagination
        v-model:current-page="outboxPage"
        :page-size="20"
        :total="outboxTotal"
        layout="total, prev, pager, next"
        @current-change="loadOutbox"
      />
    </div>
  </el-card>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus/es/components/message/index'
import { settings } from '@/api'
import { useSystemSettings } from '../composables/useSystemSettings'
import { useUserStore } from '@/store/user'

const userStore = useUserStore()
const {
  logList,
  logTotal,
  logPage,
  logTypeFilter,
  logKeyword,
  logStatusFilter,
  logDateRange,
  logLoading,
  loadLogs,
  resetLogFilters
} = useSystemSettings()

const canAudit = computed(() => userStore.hasPerm('audit'))
const canViewLoginLogs = computed(() => userStore.hasPerm('audit', 'manage_system'))
const canOperate = computed(() => userStore.hasPerm('operate'))

const outboxList = ref([])
const outboxTotal = ref(0)
const outboxPage = ref(1)
const outboxStatus = ref('')
const outboxCounts = ref({})
const outboxLoading = ref(false)
const retryingId = ref(null)

const outboxLabel = (s) => ({ pending: '待发送', sending: '发送中', sent: '已送达', failed: '失败' }[s] || s)
const outboxTagType = (s) => s === 'sent' ? 'success' : s === 'failed' ? 'danger' : 'warning'

async function loadOutbox() {
  outboxLoading.value = true
  try {
    const res = await settings.notificationOutbox({
      status: outboxStatus.value, page: outboxPage.value, page_size: 20
    })
    const data = res.data || {}
    outboxList.value = data.list || []
    outboxTotal.value = data.total || 0
    outboxCounts.value = data.counts || {}
  } catch (e) {
    if (!e?._shown) ElMessage.error('通知队列加载失败')
  } finally {
    outboxLoading.value = false
  }
}

async function retryOutbox(row) {
  retryingId.value = row.id
  try {
    const res = await settings.retryNotificationOutbox(row.id)
    ElMessage.success(res.msg || '已重发')
    await loadOutbox()
  } catch (e) {
    if (!e?._shown) ElMessage.error('重发失败')
    await loadOutbox()
  } finally {
    retryingId.value = null
  }
}

onMounted(() => {
  if (canViewLoginLogs.value) {
    if (!canAudit.value) logTypeFilter.value = 'login'
    loadLogs()
  }
  if (canOperate.value) loadOutbox()
})
</script>

<style lang="scss" scoped>
.mb-16 { margin-bottom: 16px; }

.card-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
}
.header-right {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  justify-content: flex-end;
}

.card-title {
  font-size: 15px;
  font-weight: 600;
  color: var(--el-text-color-primary);
}

.outbox-counts {
  font-size: 12px;
  color: var(--el-text-color-secondary);
}
.pagination-wrap {
  display: flex;
  justify-content: flex-end;
  margin-top: 16px;
}
</style>
