import { createRouter, createWebHashHistory } from 'vue-router'
import { getToken } from '@/api/token'
import { ROLE_PERMISSIONS } from '@/config/roles'

const routes = [
  { path: '/login', name: 'Login', component: () => import('@/views/Login/index.vue') },
  // 强制改密页：不在 MainLayout 内（改密前业务接口全 403，布局里的调度器
  // 状态等请求只会刷一排错误提示）
  { path: '/change-password', name: 'ChangePassword', component: () => import('@/views/ChangePassword/index.vue') },
  {
    path: '/',
    component: () => import('@/components/Layout/MainLayout.vue'),
    redirect: '/dashboard',
    children: [
      { path: 'dashboard', name: 'Dashboard', component: () => import('@/views/Dashboard/index.vue') },
      { path: 'addresses', name: 'AddressList', meta: { perms: ['view_business'] }, component: () => import('@/views/AddressList/index.vue') },
      { path: 'alerts', name: 'AlertList', meta: { perms: ['view_business'] }, component: () => import('@/views/AlertList/index.vue') },
      { path: 'blocklist', name: 'Blocklist', meta: { perms: ['view_business'] }, component: () => import('@/views/Blocklist/index.vue') },
      { path: 'assets', name: 'Assets', meta: { perms: ['view_business'] }, component: () => import('@/views/Assets/index.vue') },
      { path: 'asset-posture', name: 'AssetPosture', meta: { perms: ['view_business'] }, component: () => import('@/views/AssetPosture/index.vue') },
      { path: 'whitelist', name: 'Whitelist', meta: { perms: ['view_business'] }, component: () => import('@/views/Whitelist/index.vue') },
      { path: 'rules', name: 'RuleList', component: () => import('@/views/RuleList/index.vue'), meta: { perms: ['operate'] } },
      { path: 'scheduler', name: 'SchedulerCenter', component: () => import('@/views/SchedulerCenter/index.vue'), meta: { perms: ['operate', 'manage_system'] } },
      { path: 'raw-logs', name: 'RawLogQuery', meta: { perms: ['view_raw_logs'] }, component: () => import('@/views/RawLogQuery/index.vue') },
      { path: 'settings', redirect: '/settings/users' },
      { path: 'settings/users', name: 'SettingsUsers', component: () => import('@/views/SystemSettings/index.vue'), meta: { perms: ['manage_accounts', 'manage_authz'] } },
      { path: 'settings/permissions', name: 'SettingsPermissions', component: () => import('@/views/SystemSettings/index.vue'), meta: { perms: ['manage_accounts', 'manage_authz', 'audit'] } },
      { path: 'settings/ui', name: 'SettingsUi', component: () => import('@/views/SystemSettings/index.vue'), meta: { perms: ['manage_system'] } },
      { path: 'settings/connection', name: 'SettingsConnection', component: () => import('@/views/SystemSettings/index.vue'), meta: { perms: ['manage_system'] } },
      { path: 'settings/security', name: 'SettingsSecurity', component: () => import('@/views/SystemSettings/index.vue'), meta: { perms: ['manage_system'] } },
      { path: 'settings/logs', name: 'SettingsLogs', component: () => import('@/views/SystemSettings/index.vue'), meta: { perms: ['audit', 'operate', 'manage_system'] } },
      { path: 'inspection', redirect: '/inspection/scripts' },
      { path: 'inspection/scripts', name: 'InspectionScripts', component: () => import('@/views/InspectionScripts/index.vue'), meta: { perms: ['operate', 'execute_scripts', 'manage_scripts'] } },
      { path: 'inspection/report', name: 'InspectionReport', meta: { perms: ['view_business'] }, component: () => import('@/views/InspectionReport/index.vue') },
      { path: 'inspection/metrics', name: 'InspectionMetrics', meta: { perms: ['view_business'] }, component: () => import('@/views/InspectionMetrics/index.vue') },
      { path: 'remote', name: 'Remote', component: () => import('@/views/Remote/index.vue'), meta: { perms: ['manage_system'] } },
    ]
  }
]

const router = createRouter({
  history: createWebHashHistory(),
  routes
})

// 旧路由兼容：?tab= 参数 → 新路径
const SETTINGS_TAB_MAP = {
  users: 'users',
  permissions: 'permissions',
  ui: 'ui',
  connection: 'connection',
  security: 'security',
  logs: 'logs',
}
const INSPECTION_TAB_MAP = { scripts: 'scripts', traffic: 'report', metrics: 'metrics' }

router.beforeEach((to, from, next) => {
  if (to.path === '/settings' && to.query.tab) {
    const target = SETTINGS_TAB_MAP[to.query.tab]
    if (target) return next(`/settings/${target}`)
  }
  if (to.path === '/inspection' && to.query.tab) {
    const target = INSPECTION_TAB_MAP[to.query.tab]
    if (target) return next(`/inspection/${target}`)
  }
  // auth 守卫：/login 始终放行；其余路由 best-effort 检查（HttpOnly cookie 无法同步读取，
  // 真正的鉴权由 401 拦截器 + 静默刷新兜底）。无内存 token 且无缓存 userInfo 时视为未登录。
  if (to.path !== '/login') {
    const hasToken = !!getToken()
    let hasUserInfo = false
    let mustChangePassword = false
    try {
      const cached = JSON.parse(localStorage.getItem('userInfo') || '{}')
      hasUserInfo = !!(cached && (cached.id || cached.username || (cached.user && cached.user.id)))
      mustChangePassword = !!(cached && (cached.must_change_password || (cached.user && cached.user.must_change_password)))
    } catch {
      /* treat as no cached user */
    }
    if (!hasToken && !hasUserInfo) {
      return next('/login')
    }
    // 强制改密：标志随 userInfo 持久化，刷新/直达业务路由都拦回改密页。
    // 真正的强制在后端（改密前除改密外接口 403），这里只是不让人白点。
    if (mustChangePassword && to.path !== '/change-password') {
      return next('/change-password')
    }
    // 权限门控：meta.perms 任一命中才放行。权限取缓存 userInfo 的
    // permissions（空数组 = 无任何权限，不回退角色默认）；字段缺失
    // （旧缓存）才按角色默认推导。显隐/拦截只是不让人直达管理面白点，
    // 真正授权仍由后端逐接口挡。fetchMe 刷新后 MainLayout 会复查当前页。
    const need = to.meta?.perms
    if (need?.length && to.path !== '/dashboard') {
      let held = []
      try {
        const cached = JSON.parse(localStorage.getItem('userInfo') || '{}')
        const u = cached.user && (cached.user.role || cached.user.id) ? cached.user : cached
        held = Array.isArray(u.permissions)
          ? u.permissions
          : (ROLE_PERMISSIONS[u.role] || ROLE_PERMISSIONS[{ admin: 'sys_admin' }[u.role]] || [])
      } catch { held = [] }
      if (!need.some(n => held.includes(n))) return next('/dashboard')
    }
  }
  next()
})

export default router
