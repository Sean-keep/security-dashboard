import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import { setToken, getToken, clearToken } from '@/api/token'
import request from '@/api/request'
import { ROLE_PERMISSIONS, roleLabel, roleTag } from '@/config/roles'

function normalizeUser(info) {
  // Support both flat { role } and nested { user: { role } } formats.
  // must_change_password 可能在 user 内，也可能与 user 平级（登录响应），
  // 两种都收进 user 对象，持久化后路由守卫只看一处。
  if (info && info.user && (info.user.role || info.user.id || info.user.username)) {
    const user = { ...info.user }
    if (info.must_change_password !== undefined) {
      user.must_change_password = !!info.must_change_password
    }
    return user
  }
  return info || {}
}

// 旧角色名 → 新角色名。后端迁移会改库，但 localStorage 里可能还缓存着旧值。
const LEGACY_ROLE = { admin: 'sys_admin' }

export const useUserStore = defineStore('user', () => {
  const _raw = JSON.parse(localStorage.getItem('userInfo') || '{}')
  const _normalized = normalizeUser(_raw)

  // token 仅存内存（src/api/token.js），绝不写 localStorage
  const token = ref(getToken())
  /** @type {import('vue').Ref<import('@/api/types').User>} */
  const userInfo = ref(_normalized)

  const isLoggedIn = computed(
    () => !!token.value || !!(userInfo.value && (userInfo.value.id || userInfo.value.username))
  )

  const role = computed(() => {
    const u = userInfo.value || {}
    const r = u.role || (u.user && u.user.role) || 'viewer'
    return ROLE_PERMISSIONS[r] ? r : (LEGACY_ROLE[r] || 'viewer')
  })

  // 以后端返回的 permissions 为准；没拿到时才退回角色表推导。
  // 显隐只是省得点出 403 —— 越权一律由后端挡。
  const perms = computed(() => {
    const u = userInfo.value || {}
    // 后端明确返回空数组 = 该角色被矩阵收回全部权限，必须照单全收；
    // 只有字段缺失（旧缓存/未拉到 /me）才退回角色默认推导。
    if (Array.isArray(u.permissions)) return u.permissions
    return ROLE_PERMISSIONS[role.value] || []
  })

  const hasPerm = (...names) => {
    const held = perms.value
    return names.some(n => held.includes(n))
  }

  const isAdmin = computed(() => hasPerm('manage_accounts', 'manage_authz', 'audit', 'manage_system'))

  // 初始管理员 / 被重置密码后为 true：改密前除改密接口外一律 403（后端强制），
  // 前端靠这个标志把人拦在 /change-password。随 userInfo 持久化到
  // localStorage，刷新后守卫仍能拦住；改密成功后 clearMustChangePassword 清掉。
  const mustChangePassword = computed(() => !!(userInfo.value && userInfo.value.must_change_password))

  function clearMustChangePassword() {
    if (!userInfo.value) return
    userInfo.value = { ...userInfo.value, must_change_password: false }
    localStorage.setItem('userInfo', JSON.stringify(userInfo.value))
  }
  const roleName = computed(() => roleLabel(role.value))
  const roleTagType = computed(() => roleTag(role.value))

  // token 可选（cookie-first）；refresh 仅作占位兼容，不落盘
  function setAuth(t, _refresh, info) {
    if (t) {
      setToken(t)
    } else {
      clearToken()
    }
    token.value = getToken()
    const prevUser = userInfo.value && userInfo.value.username
    const normalized = normalizeUser(info)
    if (prevUser && normalized.username && prevUser !== normalized.username) {
      // 跨账号登录：整页刷新清模块级单例（P1-29），新会话 cookie 已落
      userInfo.value = normalized
      localStorage.setItem('userInfo', JSON.stringify(normalized))
      window.location.replace(normalized.must_change_password ? '/change-password' : '/dashboard')
      return
    }
    userInfo.value = normalized
    localStorage.setItem('userInfo', JSON.stringify(normalized))
  }

  function clearAuth() {
    clearToken()
    token.value = ''
    userInfo.value = {}
    localStorage.removeItem('userInfo')
  }

  async function logout() {
    // 等服务端清 cookie（短超时，夜评审 P1-30）：不等待时快速
    // 换号登录会被迟到的旧登出清掉新会话。超时/失败也继续本地
    // 清理；整页刷新清模块级单例状态（P1-29 跨账号残留）。
    try {
      await Promise.race([
        request.post('/auth/logout'),
        new Promise(resolve => setTimeout(resolve, 3000)),
      ])
    } catch { /* ignore */ }
    clearAuth()
    try { localStorage.removeItem('security-dashboard:pending-block-batch:v1') } catch { /* ignore */ }
    window.location.replace('/login')
  }

  // 启动时用 cookie 会话恢复用户信息
  async function fetchMe() {
    const res = await request.get('/auth/me')
    const info = res?.data
    const normalized = normalizeUser(info)
    userInfo.value = normalized
    localStorage.setItem('userInfo', JSON.stringify(normalized))
    return normalized
  }

  return {
    token, userInfo, isLoggedIn, role, perms, hasPerm,
    isAdmin, roleName, roleTagType, mustChangePassword, clearMustChangePassword,
    setAuth, clearAuth, logout, fetchMe,
  }
})
