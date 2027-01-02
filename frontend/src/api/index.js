import request from './request'

// 接口结构类型见 ./types.js（JSDoc typedef，编辑器检查用，零运行时成本）

// ── 认证 ──
export const auth = {
  login: (data) => request.post('/auth/login', data),
  me: () => request.get('/auth/me'),
  refresh: () => request.post('/auth/refresh'),
  logout: () => request.post('/auth/logout'),
  changePassword: (data) => request.post('/auth/change-password', data),
  // 管理员踢出指定用户全部会话（manage_accounts）
  revokeUserSessions: (userId) => request.post(`/auth/users/${userId}/revoke-sessions`)
}

// ── 地址列表 ──
export const addresses = {
  list: (params) => request.get('/addresses', { params }),
  create: (data) => request.post('/addresses', data),
  update: (id, data) => request.put(`/addresses/${id}`, data),
  delete: (id) => request.delete(`/addresses/${id}`),
  batchDelete: (ids) => request.post('/addresses/batch-delete', { ids }),
  batchLookupCountry: (ids) => request.post('/addresses/batch-lookup-country', { ids }),
  migrateCountries: () => request.post('/addresses/migrate-countries'),
  exportCsv: (params) => request.get('/addresses/export', { params, responseType: 'blob' }),
}

// ── 规则列表 ──
export const rules = {
  list: (params) => request.get('/rules', { params }),
  create: (data) => request.post('/rules', data),
  get: (id) => request.get(`/rules/${id}`),
  update: (id, data) => request.put(`/rules/${id}`, data),
  delete: (id) => request.delete(`/rules/${id}`),
  run: (id) => request.post(`/rules/${id}/run`),
  execute: (id) => request.post(`/rules/${id}/execute`),
  esPreview: (data) => request.post('/rules/es-preview', data),
  esIndices: () => request.get('/rules/es-indices'),
  // TG 推送连通性测试（不落库，只用表单里当前填写的凭据发一条测试消息）
  telegramTest: (data) => request.post('/rules/telegram-test', data),
  // PromQL 即时查询（只读：不落库、不推进指标规则的持续计时）
  promqlTest: (data) => request.post('/rules/promql-test', data)
}

// ── 告警列表 ──
export const alerts = {
  /** @returns {Promise<import('./types').ApiEnvelope<import('./types').PagedList<import('./types').Alert>>>} */
  list: (params) => request.get('/alerts', { params }),
  stats: (opts) => request.get('/alerts/stats', opts),
  get: (id) => request.get(`/alerts/${id}`),
  /** @param {number} id @param {import('./types').AlertUpdate} data */
  update: (id, data) => request.put(`/alerts/${id}`, data),
  delete: (id) => request.delete(`/alerts/${id}`),
  // extra 可带 resolution_reason 等处置字段（批量解决时填写）
  batchUpdate: (ids, status, extra = {}) => request.post('/alerts/batch-update', { ids, status, ...extra }),
  batchDelete: (ids) => request.post('/alerts/batch-delete', { ids }),
  // 服务端 CSV 导出。拦截器对 responseType==='blob' 直接返回 Blob，不做信封解包。
  exportCsv: (params) => request.get('/alerts/export', { params, responseType: 'blob' })
}

// ── 系统设置 ──
export const settings = {
  users: () => request.get('/settings/users'),
  createUser: (data) => request.post('/settings/users', data),
  // 账号资料（昵称/密码/启用）。**不含 role** —— 改角色是「授权」，走 updateUserRole。
  updateUser: (id, data) => request.put(`/settings/users/${id}`, data),
  updateUserRole: (id, role) => request.put(`/settings/users/${id}/role`, { role }),
  deleteUser: (id) => request.delete(`/settings/users/${id}`),
  // 三权分立矩阵（任意登录用户可看，不是秘密）
  getPermissions: () => request.get('/settings/permissions'),
  // 整张「角色 → 权限」矩阵一次性提交。三权独占是跨角色的约束，一次存一行校验不了。
  savePermissions: (roles) => request.put('/settings/permissions', { roles }),
  getConfig: () => request.get('/settings/config'),
  // 界面外观最小配置（仅 ui_*，任意登录用户换主题用，不下发连接配置）
  getUiConfig: () => request.get('/settings/ui-config'),
  // 脚本执行总开关（manage_system；页面设置优先，缺键回退 .env 默认值）
  getScriptExecution: () => request.get('/settings/script-execution'),
  // payload 只带要改的开关：{enabled} 总开关 / {degraded_risk_accepted, confirm_risk} 降级风险确认
  saveScriptExecution: (payload) => request.put('/settings/script-execution',
    typeof payload === 'boolean' ? { enabled: payload } : payload),
  // 自动封堵配置（manage_system；凭据只回是否已配置）
  getAutoBlock: () => request.get('/settings/auto-block'),
  saveAutoBlock: (updates) => request.put('/settings/auto-block', { updates }),
  saveAutoBlockEnabled: (enabled) => request.put('/settings/auto-block/enabled', { enabled }),
  testAutoBlock: (channel) => request.post(`/settings/auto-block/test/${channel}`, {}, { timeout: 30000 }),
  saveConfig: (updates) => request.put('/settings/config', { updates }),
  loginLogs: (params) => request.get('/settings/login-logs', { params }),
  // 登录 IP 白名单（manage_system；空=不限制，保存带防锁死二次确认）
  getLoginIpAllowlist: () => request.get('/settings/login-ip-allowlist'),
  saveLoginIpAllowlist: (entries, confirmLockout) =>
    request.put('/settings/login-ip-allowlist', { entries, confirm_lockout: !!confirmLockout }, { silent: true }),
  getEsDefault: () => request.get('/settings/es-default'),
  // 连接测试：带编辑表单值 POST，测未保存配置（密钥留空=用已保存值），
  // 不再测已保存值冒充表单结果
  testEs: (form) => request.post('/settings/test-es', form || {}),
  testMysql: (form) => request.post('/settings/test-mysql', form || {}),
  testPrometheus: () => request.get('/settings/test-prometheus'),
  testGrafana: (form) => request.post('/settings/test-grafana', form || {}),
  // 日志中心
  logs: (params) => request.get('/logs', { params }),
  // 通知队列（outbox）：failed 可见可重发，不回吐 payload/凭据
  notificationOutbox: (params) => request.get('/logs/notification-outbox', { params }),
  retryNotificationOutbox: (id) => request.post(`/logs/notification-outbox/${id}/retry`, {}, { timeout: 30000 }),
}

// ── 封堵列表 ──
export const blocklist = {
  list: (params) => request.get('/blocklist', { params }),
  // 导出当前窗口+筛选全部命中 CSV（blob，拦截器不解包信封）
  exportCsv: (params) => request.get('/blocklist/export', { params, responseType: 'blob' }),
  block: (data) => request.post('/blocklist/block', data, { timeout: 60000 }),
  // 批量封堵多 IP：异步任务，提交即返回 job_id，前端轮询进度
  // （同步执行会撞 Nginx 60s 超时丢结果）
  blockBatch: (data) => request.post('/blocklist/block-batch', data, { timeout: 30000 }),
  blockBatchJobs: (params) => request.get('/blocklist/block-batch', { params }),
  blockBatchJob: (jobId) => request.get(`/blocklist/block-batch/${jobId}`),
  cancelBlockBatch: (jobId) => request.post(`/blocklist/block-batch/${jobId}/cancel`, {}),
  unblock: (id) => request.post(`/blocklist/${id}/unblock`, {}, { timeout: 60000 }),
  renew: (id, duration_hours) => request.post(`/blocklist/${id}/renew`, { duration_hours }),
  retry: (id, domain) => request.post(`/blocklist/${id}/retry`, { domain }, { timeout: 60000 }),
  confirm: (id, channels, domain, scriptId) => request.post(`/blocklist/${id}/confirm`, { channels, domain, script_id: scriptId }, { timeout: 60000 }),
  reject: (id) => request.post(`/blocklist/${id}/reject`, {}),
  verify: (id) => request.post(`/blocklist/${id}/verify`, {}, { timeout: 60000 }),
}

export const whitelist = {
  list: () => request.get('/whitelist'),
  create: (data) => request.post('/whitelist', data),
  update: (id, data) => request.put(`/whitelist/${id}`, data),
  remove: (id) => request.delete(`/whitelist/${id}`),
  syncLegacy: () => request.post('/whitelist/sync-legacy', {}),
}

export const assets = {
  list: (window = 'today') => request.get('/assets', { params: { window } }),
  create: (data) => request.post('/assets', data),
  update: (id, data) => request.put(`/assets/${id}`, data),
  remove: (id) => request.delete(`/assets/${id}`),
  posture: (window = 'today') => request.get('/assets/posture', { params: { window } }),
  postureDetail: (id, window = 'today') => request.get(`/assets/${id}/posture`, { params: { window } }),
  postureIp: (id, ip, window = 'today') => request.get(`/assets/${id}/posture/ip/${encodeURIComponent(ip)}`, { params: { window } }),
}

// ── Inspect API ──
// 长耗时操作单独放宽超时：服务端允许 pip install 120s，报告生成可能更久
export const inspectApi = {
  // Scripts
  listScripts: () => request.get('/inspect/scripts'),
  createScript: (data) => request.post('/inspect/scripts', data),
  updateScript: (id, data) => request.put(`/inspect/scripts/${id}`, data),
  deleteScript: (id) => request.delete(`/inspect/scripts/${id}`),
  // 脚本执行可能跑批处理，放宽到 90s
  executeScripts: (ids, extraEnv) => request.post('/inspect/scripts/execute', { script_ids: ids, extra_env: extraEnv || {} }, { timeout: 90000 }),
  executeAdhoc: (type, script) => request.post('/inspect/execute', { type, script }, { timeout: 90000 }),
  // 脚本执行历史（后端新增；未就绪时 404）
  listScriptRuns: (scriptId, params) => request.get(`/inspect/scripts/${scriptId}/runs`, { params }),
  // Traffic
  traffic: (params) => request.post('/inspect/traffic', params),
  // Grafana
  grafanaMetrics: (params) => request.get('/inspect/grafana-metrics', { params }),
  // VirusTotal
  lookupCountry: (ips) => request.post('/inspect/lookup-country', ips),
  // Python 解释器（选择器）。test 会真的跑一个二进制，放宽到 15s。
  listPythonInterpreters: () => request.post('/inspect/python-interpreters/discover', {}, { timeout: 20000 }), // 显式发现才执行探测；GET 只读缓存
  testPythonInterpreter: (path) => request.post('/inspect/python-interpreters/test', { path }, { timeout: 15000 }),
  // 只读提示用；operate 可见，脚本页的管理员与操作员都要看
  effectivePythonInterpreter: () => request.get('/inspect/python-interpreters/effective'),
  // Pip 包管理（服务端允许 120s，客户端给 180s 兜底）
  listPipPackages: () => request.post('/inspect/pip-packages/refresh', {}), // 显式刷新才执行 pip list；GET 只读缓存
  installPip: (pkg) => request.post('/inspect/pip-install', { package: pkg }, { timeout: 180000 }),
  uninstallPip: (pkg) => request.post('/inspect/pip-uninstall', { package: pkg }, { timeout: 180000 }),
  // 自定义指标
  listCustomMetrics: () => request.get('/inspect/custom-metrics'),
  createCustomMetric: (data) => request.post('/inspect/custom-metrics', data),
  updateCustomMetric: (id, data) => request.put(`/inspect/custom-metrics/${id}`, data),
  deleteCustomMetric: (id) => request.delete(`/inspect/custom-metrics/${id}`),
  // 服务器别名
  getServerAliases: () => request.get('/inspect/server-aliases'),
  setServerAliases: (aliases) => request.put('/inspect/server-aliases', aliases),
}

// ── 巡检报告 ──
// 报告生成 = 多脚本 + Prometheus 拉取，远超 30s 默认超时
export const reports = {
  // 生成报告是写操作（入库+可能跑脚本），必须 POST；GET 只读列表/详情
  inspection: (data) => request.post('/reports/inspection', data, { timeout: 180000 }),
  getSummaryTemplate: () => request.get('/reports/summary-template'),
  saveSummaryTemplate: (template, config) => request.put('/reports/summary-template', { template, config }),
  getSchedule: () => request.get('/reports/schedule'),
  saveSchedule: (data) => request.put('/reports/schedule', data),
  runScheduleNow: () => request.post('/reports/schedule/run-now', {}, { timeout: 180000 }),
}

// 巡检报告管理
export const reportMgmt = {
  list: (params) => request.get('/reports', { params }),
  get: (id) => request.get(`/reports/${id}`),
  delete: (id) => request.delete(`/reports/${id}`),
  generate: (data) => request.post('/reports/inspection', data, { timeout: 180000 }),
}


// ── 规则执行记录 ──
export const executionLogs = {
  list: (params) => request.get('/execution-logs', { params }),
  get: (id) => request.get(`/execution-logs/${id}`),
}

// ── 调度器 ──
export const scheduler = {
  // 轮询接口静默：失败由顶栏红点/调度中心手动刷新呈现，不刷屏弹窗
  status: () => request.get('/scheduler/status', { silent: true }),
  health: () => request.get('/scheduler/health', { silent: true }),
}

// ── 调度参数预检 ──
// 和保存校验走同一条后端路径（rule_runner.parse_schedule），打字时说合法、
// 存进去却不合法的两套逻辑会分叉。
export const schedulePreview = (schedule_type, schedule_value, count = 3) =>
  request.post('/rules/schedule-preview', { schedule_type, schedule_value, count })

// ── 首页概览 ──
// 优先走后端聚合接口 GET /dashboard/stats；404 时退回 3 端点拼装（Promise.allSettled，
// 单卡失败不影响其它卡，并返回 per-source 错误信息供 UI 展示）。
export const getDashboardStats = async (window = 'today') => {
  try {
    const res = await request.get('/dashboard/stats', { params: { window }, silent: true })
    const d = res.data || {}
    return {
      window: d.window || window,
      windowLabel: d.window_label || '',
      addressCount: d.address_count ?? 0,
      addressTotal: d.address_total ?? null,
      ruleCount: d.rule_count ?? 0,
      alertStats: d.alert || {},
      trend: d.trend || [],
      blocklist: d.blocklist || {},
      assets: d.assets || {},
      whitelist: d.whitelist || {},
      switches: d.switches || {},
      errors: {}
    }
  } catch (e) {
    // 仅在新端点不存在时回退；其它错误继续抛出
    const status = e?.response?.status
    const msg = String(e?.message || '')
    const is404 = status === 404 || msg.includes('404') || msg.includes('Not Found')
    if (!is404) throw e
  }

  // page_size=10：规则列表历史上下限是 ge=10，1 会被 422 拒掉，回退路径就哑了
  const [addrRes, ruleRes, alertRes] = await Promise.allSettled([
    request.get('/addresses', { params: { page_size: 10 }, silent: true }),
    request.get('/rules', { params: { page_size: 10 }, silent: true }),
    alerts.stats({ silent: true })
  ])
  const errors = {}
  const pickErr = (r, key) => {
    if (r.status === 'rejected') errors[key] = r.reason?.message || '加载失败'
  }
  pickErr(addrRes, 'addressCount')
  pickErr(ruleRes, 'ruleCount')
  pickErr(alertRes, 'alertStats')
  // 降级拼装拿不到封堵/资产/白名单/开关：标为未知，界面显示「—」，
  // 不能用空对象冒充全零（假零会让人以为没封堵没资产）。
  for (const k of ['blocklist', 'assets', 'whitelist', 'switches']) {
    errors[k] = '聚合接口不可用，降级拼装无此数据'
  }
  const alertData = alertRes.status === 'fulfilled' ? (alertRes.value.data || {}) : {}
  return {
    window,
    windowLabel: { today: '今天', yesterday: '昨天', '7d': '近7天' }[window] || '',
    addressCount: addrRes.status === 'fulfilled' ? (addrRes.value.data?.total ?? 0) : null,
    ruleCount: ruleRes.status === 'fulfilled' ? (ruleRes.value.data?.total ?? 0) : null,
    alertStats: alertData,
    trend: alertData.trend || [],
    blocklist: {},
    assets: {},
    whitelist: {},
    switches: {},
    errors
  }
}

// ── 远程接收接口（被动推送） ──
export const remoteApi = {
  listEndpoints: () => request.get('/remote/endpoints'),
  createEndpoint: (name, description) => request.post('/remote/endpoints', { name, description }),
  // data: { name, description, allow_anonymous, allowed_ips }
  updateEndpoint: (id, data) => request.put(`/remote/endpoints/${id}`, data),
  deleteEndpoint: (id) => request.delete(`/remote/endpoints/${id}`),
  rotateToken: (id) => request.post(`/remote/endpoints/${id}/rotate-token`),
  listLogs: (id, params) => request.get(`/remote/endpoints/${id}/logs`, { params }),
  clearLogs: (id) => request.delete(`/remote/endpoints/${id}/logs`),
  deleteLog: (id) => request.delete(`/remote/logs/${id}`),
  // 发送方：第一包特征聚出来的人。绑定只是给它起名字，**不是**进日报的闸门
  // —— 日报的闸门是接口勾选，勾了就取最近一条。
  listSenders: (params) => request.get('/remote/senders', { params }),
  bindSender: (id, displayName) => request.post(`/remote/senders/${id}/bind`, { display_name: displayName }),
  rejectSender: (id) => request.post(`/remote/senders/${id}/reject`),
  unbindSender: (id) => request.post(`/remote/senders/${id}/unbind`),
  deleteSender: (id) => request.delete(`/remote/senders/${id}`),
}

// ── 原始日志查询 ──
export const rawLogs = {
  query: (params) => request.post('/raw-logs/query', params),
  fields: () => request.get('/raw-logs/fields'),
}
