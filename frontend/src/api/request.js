import axios from 'axios'
import { ElMessage } from 'element-plus/es/components/message/index'
import { getToken, setToken, clearToken } from './token'

// 确保 ElMessage 可用
const showMessage = (msg, type = 'error') => {
  if (typeof ElMessage !== 'undefined' && ElMessage[type]) {
    ElMessage[type](msg)
  } else {
    console.error('[ElMessage not available]', msg)
  }
}

// FastAPI HTTPException bodies use `detail`; the app envelope uses `msg`.
// 凭证错误 401 的 detail 带 `invalid_credentials:` 前缀（后端约定，
// 与 must_change_password 前缀同理）：展示时剥掉前缀，判断时看原文。
// 错误双弹防线：拦截器弹过提示就给 Error 打 _shown，调用方 catch 里
// `if (!e?._shown) ElMessage.error(...)` 只兜底未提示的错误。
// config.silent=true 的请求（轮询/降级拼装）拦截器不弹，由调用方呈现。
const markShown = (err) => { if (err && typeof err === 'object') err._shown = true; return err }
const showUnlessSilent = (config, msg) => {
  if (!config?.silent) showMessage(msg)
  return !config?.silent
}
const CREDENTIAL_RE = /^invalid_credentials:\s*/
const rawMsg = (data, fallback = '请求失败') => data?.msg || data?.detail || fallback
const extractMsg = (data, fallback = '请求失败') =>
  String(rawMsg(data, fallback)).replace(CREDENTIAL_RE, '')
// 凭证 401（登录密码输错 / 改密原密码输错）与会话 401（token 过期/
// 被撤销）必须分开：前者只提示，不清登录态、不刷新、不跳页——
// 否则登录输错整页刷新、改密输错被踢下线。登录接口的 401 只可能
// 是凭证错误（不依赖会话），无前缀时也按凭证错误处理兜底旧后端。
const isCredential401 = (data, url = '') =>
  CREDENTIAL_RE.test(String(rawMsg(data, ''))) ||
  (typeof url === 'string' && url.includes('/auth/login'))

const request = axios.create({
  baseURL: '/api',
  timeout: 30000,
  withCredentials: true
})

// 请求拦截器：仅在内存中有 token 时附加 Bearer（cookie 由 withCredentials 自动携带）
request.interceptors.request.use(config => {
  const token = getToken()
  if (token) {
    config.headers['Authorization'] = `Bearer ${token}`
  }
  return config
})

// 401 处理：清除登录态并跳到登录页（hash 路由）
// 注意：不能用 window.location.href = '/login' —— hash 模式下会整页重载并落到 #/ 根路由，
// 根路由无 auth 守卫会重定向回 #/dashboard，首个请求又 401，形成无限刷新死循环。
let redirecting = false
const clearAuthLocal = () => {
  clearToken()
  localStorage.removeItem('userInfo')
}
const redirectToLogin = () => {
  if (redirecting) return
  redirecting = true
  clearAuthLocal()
  if (window.location.hash !== '#/login') {
    window.location.hash = '#/login'
  }
  // 已在登录页：只清登录态，绝不整页刷新——刷新会丢掉用户刚输入的
  // 账号密码，看起来像「输错密码页面自己刷了」。
  // 留出时间让后续并发的 401 不再重复触发
  setTimeout(() => { redirecting = false }, 1000)
}

const isAuthUrl = (url = '') =>
  typeof url === 'string' && url.includes('/auth/refresh')

// 强制改密 403：后端在 must_change_password 时除改密外接口一律 403。
// 缓存标志可能过期（如管理员刚重置了密码），所以见到这类 403 就把标志
// 写回 localStorage 并跳改密页，而不是只弹一条错误让人对着空页面猜。
const MUST_CHANGE_RE = /must_change_password|须先修改密码|必须修改密码|强制改密|首次登录[^。]*改/
const handleMustChangePassword = (msg, url = '') => {
  if (!MUST_CHANGE_RE.test(String(msg || ''))) return false
  if (typeof url === 'string' && url.includes('/auth/change-password')) return false
  try {
    const cached = JSON.parse(localStorage.getItem('userInfo') || '{}')
    if (cached && (cached.id || cached.username)) {
      cached.must_change_password = true
      localStorage.setItem('userInfo', JSON.stringify(cached))
    }
  } catch { /* 缓存损坏时守卫会按未登录处理 */ }
  if (window.location.hash !== '#/change-password' && window.location.hash !== '#/login') {
    window.location.hash = '#/change-password'
  }
  return true
}

// ── 静默刷新（401 时只尝试一次，并发共享同一个 Promise） ──
let refreshPromise = null
const silentRefresh = () => {
  if (!refreshPromise) {
    refreshPromise = axios
      .post('/api/auth/refresh', {}, { withCredentials: true, timeout: 15000 })
      .then(resp => {
        const body = resp.data
        if (body && body.code === 200) {
          if (body.data && body.data.token) {
            setToken(body.data.token)
          }
          return body
        }
        // 业务失败（code !== 200）也视为刷新失败
        const err = new Error(body?.msg || body?.detail || '登录已过期')
        err.response = resp
        throw err
      })
      .finally(() => {
        refreshPromise = null
      })
  }
  return refreshPromise
}

// 401 分流：凭证错误只提示；会话过期尝试一次静默刷新并重放原
// 请求，失败则跳登录（redirecting 闩锁防抖）
const handleUnauthorized = async (originalConfig, originalError, data) => {
  const cfg = originalConfig || {}
  if (isCredential401(data, cfg.url)) {
    const err = originalError || new Error(extractMsg(data))
    if (showUnlessSilent(cfg, extractMsg(data, '用户名或密码错误'))) markShown(err)
    return Promise.reject(err)
  }
  // 刷新本身 401，或已经重放过一次：直接跳登录
  if (isAuthUrl(cfg.url) || cfg._retry) {
    clearAuthLocal()
    redirectToLogin()
    return Promise.reject(originalError || new Error('登录已过期'))
  }
  cfg._retry = true
  try {
    await silentRefresh()
    return request(cfg)
  } catch {
    clearAuthLocal()
    redirectToLogin()
    return Promise.reject(originalError || new Error('登录已过期'))
  }
}

// 响应拦截器：统一错误处理（成功仅 code === 200）
request.interceptors.response.use(
  async response => {
    const res = response.data
    // 如果是 Blob 下载（如 CSV 导出），直接返回（不走信封解包）。
    // 但后端业务错误也可能以 JSON Blob 回来（HTTP 200 + code!=200）：
    // 那不是文件，解析出来按错误抛，绝不能当导出成功下载一份报错 JSON。
    if (response.config?.responseType === 'blob') {
      const ctype = String(res?.type || response.headers?.['content-type'] || '')
      if (ctype.includes('json')) {
        try {
          const parsed = JSON.parse(await res.text())
          if (parsed && parsed.code !== undefined && parsed.code !== 200) {
            const msg = extractMsg(parsed, '导出失败')
            const err = new Error(msg)
            err.response = { ...response, data: parsed }
            if (showUnlessSilent(response.config, msg)) markShown(err)
            return Promise.reject(err)
          }
        } catch (e) {
          if (e?._shown || e?.response) throw e
          /* 不是 JSON 信封，按文件返回 */
        }
      }
      try {
        const cd = response.headers?.['content-disposition'] || response.headers?.['Content-Disposition'] || ''
        const star = /filename\*\s*=\s*UTF-8''([^;]+)/i.exec(cd)
        const plain = /filename\s*=\s*"([^"]+)"|filename\s*=\s*([^;]+)/i.exec(cd)
        const raw = star?.[1] || plain?.[1] || plain?.[2]
        if (raw) {
          res.filename = decodeURIComponent(raw.trim())
        }
      } catch {
        /* header missing or malformed — fall back to client-side name */
      }
      return res
    }
    if (res && res.code === 200) {
      return res
    }
    const code = res?.code
    const msg = extractMsg(res, '请求失败')
    if (code === 401) {
      return handleUnauthorized(response.config, Object.assign(new Error(msg), { response }), res)
    }
    const err = new Error(msg)
    err.response = response
    if (code === 403 && handleMustChangePassword(msg, response.config?.url)) {
      return Promise.reject(markShown(err))
    }
    if (showUnlessSilent(response.config, msg)) markShown(err)
    return Promise.reject(err)
  },
  async error => {
    // 取消请求等无 response 场景
    if (!error.response) {
      if (showUnlessSilent(error.config, error.message || '网络错误')) markShown(error)
      return Promise.reject(error)
    }
    const status = error.response.status
    let data = error.response.data
    // blob 导出 HTTP 错误：body 是 JSON Blob，解析出真实 msg，
    // 否则只会报「网络错误」且调用方可能把错误当文件处理。
    if (typeof Blob !== 'undefined' && data instanceof Blob) {
      try {
        data = JSON.parse(await data.text())
        error.response.data = data
      } catch { /* 非 JSON 错误体，保持原样 */ }
    }
    const msg = extractMsg(data, '网络错误')
    // 把后端 msg/detail 放进 Error.message：调用方 catch 里拼 e.message
    // 时能看到「CSRF 校验失败…/权限不足…」等真实原因，而不是 axios 的
    // 「Request failed with status code 403」通用文案。response/config 保留。
    if (msg && msg !== '网络错误') error.message = msg
    if (status === 401) {
      return handleUnauthorized(error.config, error, data)
    }
    if (status === 403 && handleMustChangePassword(msg, error.config?.url)) {
      return Promise.reject(markShown(error))
    }
    if (showUnlessSilent(error.config, msg)) markShown(error)
    return Promise.reject(error)
  }
)

export default request
