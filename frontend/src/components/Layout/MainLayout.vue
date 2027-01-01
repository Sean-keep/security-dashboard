<template>
  <el-container class="main-layout">
    <!-- 左侧导航 -->
    <el-aside :width="isCollapse ? '64px' : '220px'" class="layout-aside">
      <div class="logo-area">
        <div class="logo-icon">
          <svg width="28" height="28" viewBox="0 0 24 24" fill="none">
            <path class="logo-mark" d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
          </svg>
        </div>
        <transition name="fade">
          <span v-if="!isCollapse" class="logo-text">{{ ui.siteTitle }}</span>
        </transition>
      </div>

      <el-menu
        :default-active="activeMenu"
        :default-openeds="openeds"
        :collapse="isCollapse"
        :collapse-transition="false"
        router
        class="sidebar-menu"
      >
        <!-- 一级固定菜单-->
        <el-menu-item index="/dashboard">
          <el-icon><Odometer /></el-icon>
          <template #title>仪表盘</template>
        </el-menu-item>
        <el-menu-item v-if="userStore.hasPerm('view_business')" index="/alerts">
          <el-icon><Bell /></el-icon>
          <template #title>告警管理</template>
        </el-menu-item>
        <el-menu-item v-if="userStore.hasPerm('view_business')" index="/addresses">
          <el-icon><Location /></el-icon>
          <template #title>地址列表</template>
        </el-menu-item>
        <el-menu-item v-if="userStore.hasPerm('view_business')" index="/blocklist">
          <el-icon><CircleClose /></el-icon>
          <template #title>封堵列表</template>
        </el-menu-item>
        <el-menu-item v-if="userStore.hasPerm('view_business')" index="/assets">
          <el-icon><Grid /></el-icon>
          <template #title>资产域名</template>
        </el-menu-item>
        <el-menu-item v-if="userStore.hasPerm('view_business')" index="/asset-posture">
          <el-icon><DataAnalysis /></el-icon>
          <template #title>资产态势</template>
        </el-menu-item>
        <el-menu-item v-if="userStore.hasPerm('view_business')" index="/whitelist">
          <el-icon><CircleCheck /></el-icon>
          <template #title>封堵白名单</template>
        </el-menu-item>
        <el-menu-item v-if="userStore.hasPerm('view_raw_logs')" index="/raw-logs">
          <el-icon><Document /></el-icon>
          <template #title>原始日志</template>
        </el-menu-item>
        <el-menu-item v-if="userStore.hasPerm('operate')" index="/rules">
          <el-icon><Connection /></el-icon>
          <template #title>规则管理</template>
        </el-menu-item>
        <el-menu-item v-if="userStore.hasPerm('operate', 'manage_system')" index="/scheduler">
          <el-icon><Clock /></el-icon>
          <template #title>调度中心</template>
        </el-menu-item>

        <!-- 日常巡检 / 系统设置：一直用 el-sub-menu，不要按 isCollapse 换成扁平项。
             折叠侧栏时 Element Plus 自带弹出子菜单（.menu-popper），
             以前那种「折叠就只留一个入口」的做法会让其余 7 个页面点不到。 -->
        <el-sub-menu index="inspect" popper-class="menu-popper">
          <template #title>
            <el-icon><Monitor /></el-icon>
            <span>日常巡检</span>
          </template>
          <el-menu-item v-if="userStore.hasPerm('operate', 'execute_scripts', 'manage_scripts')" index="/inspection/scripts">
            <span class="sub-dot">·</span>
            <template #title>脚本执行</template>
          </el-menu-item>
          <el-menu-item v-if="userStore.hasPerm('view_business')" index="/inspection/report">
            <span class="sub-dot">·</span>
            <template #title>巡检报告</template>
          </el-menu-item>
          <el-menu-item v-if="userStore.hasPerm('manage_system')" index="/remote">
            <span class="sub-dot">·</span>
            <template #title>远程接收</template>
          </el-menu-item>
          <el-menu-item v-if="userStore.hasPerm('view_business')" index="/inspection/metrics">
            <span class="sub-dot">·</span>
            <template #title>系统监控</template>
          </el-menu-item>
        </el-sub-menu>

        <el-sub-menu v-if="userStore.hasPerm('manage_accounts', 'manage_authz', 'audit', 'operate', 'manage_system')" index="settings" popper-class="menu-popper">
          <template #title>
            <el-icon><Tools /></el-icon>
            <span>系统设置</span>
          </template>
          <el-menu-item v-if="userStore.hasPerm('manage_accounts', 'manage_authz')" index="/settings/users">
            <span class="sub-dot">·</span>
            <template #title>用户管理</template>
          </el-menu-item>
          <el-menu-item v-if="userStore.hasPerm('manage_accounts', 'manage_authz', 'audit')" index="/settings/permissions">
            <span class="sub-dot">·</span>
            <template #title>权限管理</template>
          </el-menu-item>
          <el-menu-item v-if="userStore.hasPerm('manage_system')" index="/settings/ui">
            <span class="sub-dot">·</span>
            <template #title>界面管理</template>
          </el-menu-item>
          <el-menu-item v-if="userStore.hasPerm('manage_system')" index="/settings/connection">
            <span class="sub-dot">·</span>
            <template #title>连接设置</template>
          </el-menu-item>
          <el-menu-item v-if="userStore.hasPerm('manage_system')" index="/settings/security">
            <span class="sub-dot">·</span>
            <template #title>安全设置</template>
          </el-menu-item>
          <el-menu-item v-if="userStore.hasPerm('audit', 'operate', 'manage_system')" index="/settings/logs">
            <span class="sub-dot">·</span>
            <template #title>日志中心</template>
          </el-menu-item>
        </el-sub-menu>
      </el-menu>
    </el-aside>

    <!-- 右侧主内容 -->
    <el-container>
      <el-header class="layout-header">
        <div class="header-left">
          <el-button text @click="isCollapse = !isCollapse" class="collapse-btn">
            <el-icon size="20"><Fold v-if="!isCollapse" /><Expand v-else /></el-icon>
          </el-button>
          <el-breadcrumb separator="/">
            <el-breadcrumb-item :to="{ path: '/' }">首页</el-breadcrumb-item>
            <el-breadcrumb-item v-if="currentParentTitle">{{ currentParentTitle }}</el-breadcrumb-item>
            <el-breadcrumb-item>{{ currentTitle }}</el-breadcrumb-item>
          </el-breadcrumb>
        </div>
        <div class="header-right">
          <el-tooltip placement="bottom" :disabled="!schedulerJobs.length && schedulerRunning">
            <template #content>
              <div v-if="schedulerProblems.length" class="sched-tip-problems">
                <div v-for="(p, i) in schedulerProblems" :key="i" class="sched-tip-problem">⚠ {{ p }}</div>
              </div>
              <div v-if="schedulerHeartbeatAt" class="sched-tip-meta">
                心跳 {{ schedulerHeartbeatAt }}（{{ relTime(schedulerHeartbeatAge) }}）
                <template v-if="schedulerActivityAt">
                  ｜最近跑完 {{ relTime(schedulerActivityAge) }}
                </template>
              </div>
              <div v-for="job in schedulerJobs" :key="job.id" class="sched-tip-row">
                <span :style="{ color: jobDotColor(job) }">●</span> {{ job.name }}
                <span v-if="job.schedule" class="sched-tip-schedule">{{ job.schedule }}</span>
                <span v-if="job.next_run" class="sched-tip-next">下次: {{ job.next_run }}</span>
                <span v-if="job.last_run" class="sched-tip-next">
                  上次: {{ job.last_run }}（{{ statusText(job.last_status) }}
                  <template v-if="job.duration_ms">，{{ (job.duration_ms / 1000).toFixed(1) }}s</template>）
                </span>
              </div>
            </template>
            <router-link v-if="userStore.hasPerm('operate', 'manage_system')" to="/scheduler" class="scheduler-status" :class="{ 'is-down': !schedulerRunning }">
              <span class="status-dot" :class="schedulerRunning ? 'online' : 'offline'"></span>
              <span class="status-text">调度器: {{ schedulerJobs.length }}个任务</span>
            </router-link>
          </el-tooltip>
          <el-dropdown @command="handleUserCommand">
            <span class="user-info">
              <el-avatar :size="32" style="background: var(--el-color-primary);">
                {{ userStore.userInfo.nickname?.[0] || 'A' }}
              </el-avatar>
              <span class="username">{{ userStore.userInfo.nickname || userStore.userInfo.username }}</span>
              <el-icon><ArrowDown /></el-icon>
            </span>
            <template #dropdown>
              <el-dropdown-menu>
                <el-dropdown-item command="changePwd">修改密码</el-dropdown-item>
                <el-dropdown-item divided command="logout">退出登录</el-dropdown-item>
              </el-dropdown-menu>
            </template>
          </el-dropdown>
        </div>
      </el-header>

      <el-main class="layout-main">
        <div class="content-wrap">
          <router-view v-slot="{ Component }">
            <transition name="fade-slide" mode="out-in">
              <component :is="Component" />
            </transition>
          </router-view>
        </div>
      </el-main>
    </el-container>
  </el-container>

  <!-- 修改密码对话框 -->
  <el-dialog v-model="pwdDialogVisible" title="修改密码" width="400px" destroy-on-close>
    <el-form ref="pwdFormRef" :model="pwdForm" :rules="pwdRules" label-width="90px">
      <el-form-item label="原密码" prop="old_password">
        <el-input v-model="pwdForm.old_password" type="password" show-password placeholder="请输入原密码" />
      </el-form-item>
      <el-form-item label="新密码" prop="new_password">
        <el-input v-model="pwdForm.new_password" type="password" show-password placeholder="新密码（至少6位）" />
      </el-form-item>
      <el-form-item label="确认密码" prop="confirm_password">
        <el-input v-model="pwdForm.confirm_password" type="password" show-password placeholder="再输入一次" />
      </el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="pwdDialogVisible = false">取消</el-button>
      <el-button type="primary" :loading="pwdLoading" @click="submitChangePwd">确认修改</el-button>
    </template>
  </el-dialog>
</template>

<script setup>
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useUserStore } from '@/store/user'
import { useUiStore } from '@/store/ui'
import { auth, scheduler } from '@/api'
import { ElMessage } from 'element-plus/es/components/message/index'
import {
  Odometer, Document, Location, Bell, Connection, Clock, Monitor, Tools, CircleClose, Grid, CircleCheck, DataAnalysis,
  Fold, Expand, ArrowDown,
} from '@element-plus/icons-vue'

const route = useRoute()
const router = useRouter()
const userStore = useUserStore()
const ui = useUiStore()

const isCollapse = ref(ui.sidebarCollapse)

// ── 调度器状态 ──
// 只给个红点说「坏了」是不够的 —— tooltip 里要写清为什么坏了、每条任务上次
// 什么时候跑、跑成什么样。这几项 status 接口本来就返回了，早先全被丢掉。
const schedulerRunning = ref(false)
const schedulerJobs = ref([])
const schedulerProblems = ref([])
const schedulerHeartbeatAt = ref(null)
const schedulerHeartbeatAge = ref(null)
const schedulerActivityAt = ref(null)
const schedulerActivityAge = ref(null)
let schedulerTimer = null

const statusText = (s) => ({ success: '成功', error: '失败', missed: '漏跑' }[s] || '未跑过')
const jobDotColor = (job) => {
  if (job.schedule_error || job.last_status === 'error') return 'var(--el-color-danger)'
  if (job.last_status === 'missed' || job.stale) return 'var(--el-color-warning)'
  if (job.last_status === 'success') return 'var(--el-color-success)'
  return 'var(--el-text-color-disabled)'
}
const relTime = (secs) => {
  if (secs === null || secs === undefined) return '—'
  const s = Number(secs) || 0
  if (s < 60) return `${s} 秒前`
  if (s < 3600) return `${Math.floor(s / 60)} 分钟前`
  if (s < 86400) return `${Math.floor(s / 3600)} 小时前`
  return `${Math.floor(s / 86400)} 天前`
}

let schedulerInFlight = false
const fetchSchedulerStatus = async () => {
  // 双轮询去重：调度中心页自己也在轮询同一接口，页签隐藏时两边都停；
  // 在途未回不叠发，避免慢响应时请求堆积、错误提示刷屏。
  if (schedulerInFlight || document.hidden) return
  // 调度状态接口需 operate/manage_system（夜评 P1-3）：无权角色
  // 不轮询，免得每轮吃 403 还把状态点误报成故障
  if (!userStore.hasPerm('operate', 'manage_system')) return
  schedulerInFlight = true
  try {
    const res = await scheduler.status()
    // res 已经是 response.data（经过拦截器），再取 .data 是实际负载
    // {code:200, data:{running, heartbeat_at, jobs:[...], problems:[...]}}
    const payload = res.data || {}
    schedulerRunning.value = payload.running ?? false
    schedulerJobs.value = payload.jobs || []
    schedulerProblems.value = payload.problems || []
    schedulerHeartbeatAt.value = payload.heartbeat_at
    schedulerHeartbeatAge.value = payload.heartbeat_age_seconds
    schedulerActivityAt.value = payload.last_activity_at
    schedulerActivityAge.value = payload.last_activity_age_seconds
  } catch {
    schedulerRunning.value = false
    schedulerJobs.value = []
    schedulerProblems.value = ['调度状态接口不可用']
    schedulerHeartbeatAt.value = null
    schedulerHeartbeatAge.value = null
    schedulerActivityAt.value = null
    schedulerActivityAge.value = null
  } finally {
    schedulerInFlight = false
  }
}

onMounted(() => {
  // cookie 会话恢复：拉取当前用户（失败则由 401 拦截器处理）
  userStore.fetchMe().then(() => {
    // 缓存里标志可能已过期，以 /me 为准：仍需改密就离开业务布局
    if (userStore.mustChangePassword) { router.push('/change-password'); return }
    // 权限可能刚被矩阵收回：以 /me 的 permissions 复查当前页，
    // 无权就回仪表盘，别停在管理面靠一排 403 猜。
    const need = route.meta?.perms
    if (need?.length && !userStore.hasPerm(...need)) router.push('/dashboard')
  }).catch(() => {})
  // 外观配置（主题/主色/标题/默认折叠）。失败也无所谓，用默认值。
  ui.load().then(() => { isCollapse.value = ui.sidebarCollapse }).catch(() => {})
  fetchSchedulerStatus()
  schedulerTimer = setInterval(fetchSchedulerStatus, 30000)
})

onUnmounted(() => {
  if (schedulerTimer) clearInterval(schedulerTimer)
})

// 进来就在哪一组，哪一组默认展开 —— 否则直接开 /settings/users，
// 「系统设置」是合着的，看不出自己在这一组的哪一页。
// el-menu 只在挂载时读一次 default-openeds，之后的展开/收起由用户自己控制。
const openeds = computed(() => {
  const p = route.path
  if (p.startsWith('/inspection') || p === '/remote') return ['inspect']
  if (p.startsWith('/settings')) return ['settings']
  return []
})

// 当前激活的菜单项。用 path 不是 fullPath —— 带 query 时 fullPath
// 匹配不到任何 index，菜单就高亮不了。
const activeMenu = computed(() => route.path)

// 面包屑
const routeTitles = {
  '/dashboard': { parent: '', title: '仪表盘' },
  '/addresses': { parent: '', title: '地址列表' },
  '/alerts': { parent: '', title: '告警管理' },
  '/blocklist': { parent: '', title: '封堵列表' },
  '/assets': { parent: '', title: '资产域名' },
  '/asset-posture': { parent: '', title: '资产态势' },
  '/raw-logs': { parent: '', title: '原始日志' },
  '/whitelist': { parent: '', title: '封堵白名单' },
  '/rules': { parent: '', title: '规则管理' },
  '/scheduler': { parent: '', title: '调度中心' },
  '/inspection/scripts': { parent: '日常巡检', title: '脚本执行' },
  '/inspection/report': { parent: '日常巡检', title: '巡检报告' },
  '/inspection/metrics': { parent: '日常巡检', title: '系统监控' },
  '/remote': { parent: '日常巡检', title: '远程接收' },
  '/settings/users': { parent: '系统设置', title: '用户管理' },
  '/settings/permissions': { parent: '系统设置', title: '权限管理' },
  '/settings/ui': { parent: '系统设置', title: '界面管理' },
  '/settings/connection': { parent: '系统设置', title: '连接设置' },
  '/settings/security': { parent: '系统设置', title: '安全设置' },
  '/settings/logs': { parent: '系统设置', title: '日志中心' },
}

const currentParentTitle = computed(() => routeTitles[route.path]?.parent || '')
const currentTitle = computed(() => routeTitles[route.path]?.title || '')

// 密码修改
const pwdDialogVisible = ref(false)
const pwdLoading = ref(false)
const pwdFormRef = ref()
const pwdForm = ref({ old_password: '', new_password: '', confirm_password: '' })

const validateConfirm = (rule, value, callback) => {
  if (value !== pwdForm.value.new_password) callback(new Error('两次密码不一致'))
  else callback()
}
const pwdRules = {
  old_password: [{ required: true, message: '请输入原密码', trigger: 'blur' }],
  new_password: [
    { required: true, message: '请输入新密码', trigger: 'blur' },
    { min: 6, message: '密码至少6位', trigger: 'blur' }
  ],
  confirm_password: [
    { required: true, message: '请确认密码', trigger: 'blur' },
    { validator: validateConfirm, trigger: 'blur' }
  ]
}

const handleUserCommand = async (cmd) => {
  if (cmd === 'logout') {
    await userStore.logout()
    router.push('/login')
  } else if (cmd === 'changePwd') {
    pwdDialogVisible.value = true
    pwdForm.value = { old_password: '', new_password: '', confirm_password: '' }
  }
}

const submitChangePwd = async () => {
  try {
    await pwdFormRef.value.validate()
    pwdLoading.value = true
    await auth.changePassword({ old_password: pwdForm.value.old_password, new_password: pwdForm.value.new_password })
    userStore.clearMustChangePassword()
    ElMessage.success('密码修改成功')
    pwdDialogVisible.value = false
  } catch (e) {} finally { pwdLoading.value = false }
}
</script>

<style lang="scss" scoped>
.main-layout { height: 100vh; overflow: hidden; }

.layout-aside {
  background: var(--el-bg-color);
  border-right: 1px solid var(--el-border-color-light);
  transition: width 0.25s cubic-bezier(0.4, 0, 0.2, 1);
  overflow-x: hidden;
  display: flex;
  flex-direction: column;
}

.logo-area {
  height: 60px;
  display: flex;
  align-items: center;
  padding: 0 16px;
  gap: 10px;
  border-bottom: 1px solid var(--el-border-color-light);
  flex-shrink: 0;
}
.logo-icon { flex-shrink: 0; display: flex; align-items: center; }
.logo-mark { stroke: var(--el-color-primary); fill: none; }
.logo-text { font-size: 15px; font-weight: 600; color: var(--el-text-color-primary); white-space: nowrap; overflow: hidden; }

.sidebar-menu {
  border-right: none;
  flex: 1;
  background: transparent !important;
  --el-menu-bg-color: transparent;
  --el-menu-text-color: var(--el-text-color-regular);
  --el-menu-active-color: var(--el-color-primary);
  --el-menu-hover-bg-color: var(--el-fill-color-light);
  :deep(.el-menu-item) {
    height: 46px;
    line-height: 46px;
    margin: 1px 8px;
    border-radius: 8px;
    color: var(--el-text-color-regular);
    &:hover { background: var(--el-fill-color-light) !important; }
    &.is-active {
      background: var(--el-color-primary-light-9) !important;
      color: var(--el-color-primary) !important;
      font-weight: 600;
    }
  }
  :deep(.el-sub-menu) {
    .el-sub-menu__title {
      height: 46px;
      line-height: 46px;
      margin: 1px 8px;
      border-radius: 8px;
      padding: 0 20px 0 20px !important;
      color: var(--el-text-color-regular);
      &:hover { background: var(--el-fill-color-light) !important; }
    }
    &.is-active > .el-sub-menu__title {
      color: var(--el-color-primary) !important;
      font-weight: 600;
    }
    .el-menu {
      background: transparent !important;
      .el-menu-item {
        height: 40px;
        line-height: 40px;
        margin: 1px 8px;
        padding-left: 36px !important;
        font-size: 13px;
      }
    }
  }
}

.sub-dot {
  width: 16px;
  display: inline-block;
  color: var(--el-text-color-placeholder);
  font-size: 18px;
  line-height: 46px;
  text-align: center;
}

.layout-header {
  background: var(--el-bg-color);
  border-bottom: 1px solid var(--el-border-color-light);
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 16px;
  height: 60px;
  flex-shrink: 0;
}
.header-left { display: flex; align-items: center; gap: 12px; }
.header-right { display: flex; align-items: center; gap: 12px; }
.collapse-btn { padding: 6px; }
.user-info {
  display: flex; align-items: center; gap: 8px; cursor: pointer;
  padding: 4px 8px; border-radius: 6px;
  &:hover { background: var(--el-fill-color-light); }
}
.username { font-size: 14px; color: var(--el-text-color-primary); }

.scheduler-status {
  display: flex; align-items: center; gap: 6px;
  padding: 4px 10px; border-radius: 6px; cursor: pointer;
  font-size: 13px; color: var(--el-text-color-regular);
  text-decoration: none;
  &:hover { background: var(--el-fill-color-light); }
  &.is-down { color: var(--el-color-danger); }
}
.status-dot {
  width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0;
  &.online { background: var(--el-color-success); box-shadow: 0 0 4px var(--el-color-success-light-5); }
  &.offline { background: var(--el-color-danger); box-shadow: 0 0 4px var(--el-color-danger-light-5); }
}
.status-text { white-space: nowrap; }

/* 调度器 tooltip：毛病清单 + 心跳 + 每条任务的上次/下次，统一放在这里 */
.sched-tip-problems {
  max-width: 360px;
  margin-bottom: 6px;
  padding-bottom: 6px;
  border-bottom: 1px solid var(--el-border-color-lighter);
}
.sched-tip-problem {
  color: var(--el-color-danger);
  font-size: 12px;
  line-height: 1.5;
}
.sched-tip-meta {
  color: var(--el-text-color-secondary);
  font-size: 12px;
  margin-bottom: 6px;
  padding-bottom: 6px;
  border-bottom: 1px solid var(--el-border-color-lighter);
}
.sched-tip-row {
  padding: 2px 0;
  font-size: 12px;
  max-width: 420px;
}
.sched-tip-schedule {
  color: var(--el-text-color-secondary);
  margin-left: 6px;
}
.sched-tip-next {
  color: var(--el-text-color-secondary);
  margin-left: 6px;
}

.layout-main {
  background: var(--page-bg);
  overflow-y: auto;
  padding: 16px 20px 24px;
}
/* 全站内容宽度只在这里控制：拉宽到 1680 减少左右白边，
   各页面根容器不要再写 max-width + margin:auto 限宽。 */
.content-wrap {
  width: 100%;
  max-width: var(--content-max-width);
  margin: 0 auto;
}

.fade-enter-active, .fade-leave-active { transition: opacity 0.2s; }
.fade-enter-from, .fade-leave-to { opacity: 0; }
.fade-slide-enter-active, .fade-slide-leave-active { transition: all 0.2s ease; }
.fade-slide-enter-from { opacity: 0; transform: translateX(10px); }
.fade-slide-leave-to { opacity: 0; transform: translateX(-10px); }
</style>

<style>
/* 子菜单弹出层（el-sub-menu 展开时）。与侧栏同为浅色主题。 */
.menu-popper {
  background: var(--el-bg-color) !important;
  border: 1px solid var(--el-border-color-light) !important;
}
.menu-popper .el-menu {
  background: transparent !important;
}
.menu-popper .el-menu-item {
  color: var(--el-text-color-regular) !important;
  border-radius: 8px;
}
.menu-popper .el-menu-item:hover {
  background: var(--el-fill-color-light) !important;
  color: var(--el-text-color-primary) !important;
}
.menu-popper .el-menu-item.is-active {
  background: var(--el-color-primary-light-9) !important;
  color: var(--el-color-primary) !important;
  font-weight: 600;
}
</style>
