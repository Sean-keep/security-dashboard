import { ref, reactive } from 'vue'
import { settings, inspectApi } from '@/api'
import { useUserStore } from '@/store/user'
import { ElMessage } from 'element-plus/es/components/message/index'
import { ElMessageBox } from 'element-plus/es/components/message-box/index'
import { roleLabel } from '@/config/roles'

// ── 用户管理（账号钥匙 / 授权钥匙分开） ──
const users = ref([])
const accountDialogVisible = ref(false)
const roleDialogVisible = ref(false)
const isUserEdit = ref(false)
const editUserId = ref(null)
const userSaveLoading = ref(false)
const userFormRef = ref()
const userForm = ref({ username: '', password: '', nickname: '', role: 'operator', is_active: true })
const userRules = {
  username: [{ required: true, message: '请输入用户名', trigger: 'blur' }],
  password: [{ required: true, message: '请输入密码', trigger: 'blur' }, { min: 6, message: '密码至少6位', trigger: 'blur' }],
  nickname: [{ required: true, message: '请输入昵称', trigger: 'blur' }],
  role: [{ required: true, message: '请选择角色', trigger: 'change' }]
}

const roleTarget = ref(null)
const roleForm = ref({ role: 'operator' })

const loadUsers = async () => {
  try { users.value = (await settings.users()).data || [] } catch (e) { /* 无权时静默；UserPanel 有提示 */ }
}

// 账号资料：昵称 / 密码 / 启用。**不含角色** —— 那是授权的活。
const openAccountDialog = (row) => {
  if (row) {
    isUserEdit.value = true; editUserId.value = row.id
    userForm.value = { username: row.username, password: '', old_password: '', nickname: row.nickname, is_active: row.is_active }
  } else {
    isUserEdit.value = false; editUserId.value = null
    userForm.value = { username: '', password: '', nickname: '', role: 'operator', is_active: true }
  }
  accountDialogVisible.value = true
}

const submitAccount = async () => {
  try {
    await userFormRef.value.validate()
  } catch (_) {
    return  // 表单验证失败，el-form 自动显示字段错误
  }
  userSaveLoading.value = true
  try {
    if (isUserEdit.value) {
      const payload = {
        nickname: userForm.value.nickname,
        is_active: userForm.value.is_active,
      }
      if (userForm.value.password) {
        payload.password = userForm.value.password
        // 改自己密码必须验旧密（后端同样校验）
        if (userForm.value.old_password) payload.old_password = userForm.value.old_password
      }
      await settings.updateUser(editUserId.value, payload)
      ElMessage.success('账号更新成功')
    } else {
      await settings.createUser({ ...userForm.value })
      ElMessage.success('用户创建成功')
    }
    accountDialogVisible.value = false
    loadUsers()
  } catch (e) {
    // axios 拦截器已经 showMessage 了，这里仅作兜底
    console.error('submitAccount error:', e)
  } finally {
    userSaveLoading.value = false
  }
}

// 授权：只改角色。安全管理员的钥匙，系统管理员也开不了这扇门。
const openRoleDialog = (row) => {
  roleTarget.value = row
  roleForm.value = { role: row.role }
  roleDialogVisible.value = true
}

const submitRole = async () => {
  if (!roleTarget.value) return
  userSaveLoading.value = true
  try {
    await settings.updateUserRole(roleTarget.value.id, roleForm.value.role)
    ElMessage.success('角色已更新')
    roleDialogVisible.value = false
    loadUsers()
  } catch (e) {
    console.error('submitRole error:', e)
  } finally {
    userSaveLoading.value = false
  }
}

const deleteUser = (row) => {
  ElMessageBox.confirm(`确定删除用户「${row.username}」？`, '确认', { type: 'warning' })
    .then(async () => {
      await settings.deleteUser(row.id)
      ElMessage.success('删除成功')
      loadUsers()
    })
    .catch(() => {})
}

// ── 连接配置 ──
const esForm = reactive({ es_host: '', es_port: 9200, es_scheme: 'https', es_verify_certs: 'false', es_user: '', es_password: '', es_index: 'security-logs-*' })
const mysqlForm = reactive({ mysql_host: '', mysql_port: 3306, mysql_user: '', mysql_password: '', mysql_database: '' })
const grafanaForm = reactive({ grafana_url: '', grafana_auth_mode: 'apikey', grafana_api_key: '', grafana_user: '', grafana_password: '' })
// 后端对 secret 键脱敏为 ""，另给 secret_set 布尔。UI 用它显示「已配置，留空保持不变」，
// 绝不伪造 ******** 当作值；保存时空字符串=保持原值（后端约定）。
const secretSet = reactive({ es_password: false, mysql_password: false, grafana_api_key: false, grafana_password: false })

const esSaving = ref(false), esTesting = ref(false), esTestResult = ref(null)
const mysqlSaving = ref(false), mysqlTesting = ref(false), mysqlTestResult = ref(null)
const grafanaSaving = ref(false), grafanaTesting = ref(false), grafanaTestResult = ref(null)

// 连接编辑状态（预览 → 编辑模式切换）
const editingEs = ref(false), editingMysql = ref(false), editingGrafana = ref(false)
// 缓存原始值（取消时恢复）
const esBackup = ref({}), mysqlBackup = ref({}), grafanaBackup = ref({})

const startEditEs = () => { esBackup.value = { ...esForm }; editingEs.value = true }
const cancelEditEs = () => { Object.assign(esForm, esBackup.value); editingEs.value = false }
const startEditMysql = () => { mysqlBackup.value = { ...mysqlForm }; editingMysql.value = true }
const cancelEditMysql = () => { Object.assign(mysqlForm, mysqlBackup.value); editingMysql.value = false }
const startEditGrafana = () => { grafanaBackup.value = { ...grafanaForm }; editingGrafana.value = true }
const cancelEditGrafana = () => { Object.assign(grafanaForm, grafanaBackup.value); editingGrafana.value = false }

const configLoaded = ref(false)
const configLoadFailed = ref(false)
// 每项实际生效值来源：db=页面配置 / env=.env / default=默认值。
// 展开后才展示具体值与来源；折叠只显示已配置/未配置状态。
const configSources = reactive({})
const sourceLabel = (key) => ({ db: '页面配置', env: '.env', default: '默认值' }[configSources[key]] || '默认值')
const loadConfig = async () => {
  try {
    const res = await settings.getConfig()
    const groups = res.data || {}
    const flat = {}
    const flags = {}
    Object.values(groups).forEach(arr => arr.forEach(item => {
      flat[item.key] = item.value
      if (item.source) configSources[item.key] = item.source
      if (item.secret_set !== undefined) flags[item.key] = !!item.secret_set
    }))
    // es-default 顶层 password_set 兼容
    if (res.data?.password_set !== undefined) flags.es_password = !!res.data.password_set

    if (flat.es_host !== undefined) esForm.es_host = flat.es_host
    if (flat.es_port !== undefined) esForm.es_port = parseInt(flat.es_port)
    if (flat.es_scheme !== undefined) esForm.es_scheme = flat.es_scheme
    if (flat.es_verify_certs !== undefined) esForm.es_verify_certs = flat.es_verify_certs
    if (flat.es_user !== undefined) esForm.es_user = flat.es_user
    // secret 值后端恒为 ""；只记录是否已配置，不把伪造值塞进表单
    esForm.es_password = ''
    secretSet.es_password = flags.es_password ?? false
    if (flat.es_index !== undefined) esForm.es_index = flat.es_index

    if (flat.mysql_host !== undefined) mysqlForm.mysql_host = flat.mysql_host
    if (flat.mysql_port !== undefined) mysqlForm.mysql_port = parseInt(flat.mysql_port)
    if (flat.mysql_user !== undefined) mysqlForm.mysql_user = flat.mysql_user
    mysqlForm.mysql_password = ''
    secretSet.mysql_password = flags.mysql_password ?? false
    if (flat.mysql_database !== undefined) mysqlForm.mysql_database = flat.mysql_database

    if (flat.grafana_url !== undefined) grafanaForm.grafana_url = flat.grafana_url
    if (flat.grafana_auth_mode !== undefined) grafanaForm.grafana_auth_mode = flat.grafana_auth_mode
    grafanaForm.grafana_api_key = ''
    secretSet.grafana_api_key = flags.grafana_api_key ?? false
    if (flat.grafana_user !== undefined) grafanaForm.grafana_user = flat.grafana_user
    grafanaForm.grafana_password = ''
    secretSet.grafana_password = flags.grafana_password ?? false

    if (flat.login_max_attempts !== undefined) securityForm.login_max_attempts = parseInt(flat.login_max_attempts)
    if (flat.login_lockout_minutes !== undefined) securityForm.login_lockout_minutes = parseInt(flat.login_lockout_minutes)
    configLoaded.value = true
    configLoadFailed.value = false
  } catch (e) {
    // 加载失败绝不把默认值当真实配置放行保存 —— 那会用空值/默认
    // 覆盖后端真实连接配置。configLoaded 保持 false，保存/测试禁用。
    configLoadFailed.value = true
  }
}

// secret 字段 placeholder：已配置且当前为空时提示「留空保持不变」
const secretPlaceholder = (key, fallback) => (secretSet[key] ? '已配置，留空保持不变' : fallback)

const ensureConfigLoaded = () => {
  if (configLoaded.value) return true
  ElMessage.warning('配置尚未成功加载，已禁用保存/测试，避免用默认值覆盖真实配置；请刷新重试')
  return false
}
const saveEs = async () => {
  if (!ensureConfigLoaded()) return
  esSaving.value = true
  try {
    await settings.saveConfig({ es_host: esForm.es_host, es_port: String(esForm.es_port), es_scheme: esForm.es_scheme, es_verify_certs: esForm.es_verify_certs, es_user: esForm.es_user, es_password: esForm.es_password, es_index: esForm.es_index })
    if (esForm.es_password) secretSet.es_password = true
    esForm.es_password = ''  // 保存后立刻丢弃手输的明文，不留表单内存
    await loadConfig()
    ElMessage.success('ES 配置已保存')
    editingEs.value = false  // 保存后跳转回预览模式
  } catch (e) { if (!e?._shown) ElMessage.error('保存失败') }
  finally { esSaving.value = false }
}
const testEs = async () => {
  if (!ensureConfigLoaded()) return
  esTesting.value = true; esTestResult.value = null
  try { const r = await settings.testEs({ ...esForm }); esTestResult.value = r.data } catch (e) { esTestResult.value = { connected: false, error: e?.response?.data?.msg || '请求失败' } }
  finally { esTesting.value = false }
}

const saveMysql = async () => {
  if (!ensureConfigLoaded()) return
  mysqlSaving.value = true
  try {
    await settings.saveConfig({ mysql_host: mysqlForm.mysql_host, mysql_port: String(mysqlForm.mysql_port), mysql_user: mysqlForm.mysql_user, mysql_password: mysqlForm.mysql_password, mysql_database: mysqlForm.mysql_database })
    if (mysqlForm.mysql_password) secretSet.mysql_password = true
    mysqlForm.mysql_password = ''
    await loadConfig()
    ElMessage.success('MySQL 配置已保存')
    editingMysql.value = false
  }
  catch (e) { if (!e?._shown) ElMessage.error('保存失败') }
  finally { mysqlSaving.value = false }
}
const testMysql = async () => {
  if (!ensureConfigLoaded()) return
  mysqlTesting.value = true; mysqlTestResult.value = null
  try { const r = await settings.testMysql({ ...mysqlForm }); mysqlTestResult.value = r.data } catch (e) { mysqlTestResult.value = { connected: false, error: e?.response?.data?.msg || '请求失败' } }
  finally { mysqlTesting.value = false }
}

const saveGrafana = async () => {
  if (!ensureConfigLoaded()) return
  grafanaSaving.value = true
  try {
    await settings.saveConfig({ grafana_url: grafanaForm.grafana_url, grafana_auth_mode: grafanaForm.grafana_auth_mode, grafana_api_key: grafanaForm.grafana_api_key, grafana_user: grafanaForm.grafana_user, grafana_password: grafanaForm.grafana_password })
    if (grafanaForm.grafana_api_key) secretSet.grafana_api_key = true
    if (grafanaForm.grafana_password) secretSet.grafana_password = true
    grafanaForm.grafana_api_key = ''
    grafanaForm.grafana_password = ''
    await loadConfig()
    ElMessage.success('Grafana 配置已保存')
    editingGrafana.value = false
  }
  catch (e) { if (!e?._shown) ElMessage.error('保存失败') }
  finally { grafanaSaving.value = false }
}
const testGrafana = async () => {
  if (!ensureConfigLoaded()) return
  grafanaTesting.value = true; grafanaTestResult.value = null
  try { const r = await settings.testGrafana({ ...grafanaForm }); grafanaTestResult.value = r.data } catch (e) { grafanaTestResult.value = { connected: false, error: e?.response?.data?.msg || '请求失败' } }
  finally { grafanaTesting.value = false }
}

// ── 安全设置 ──
const securityForm = reactive({ login_max_attempts: 5, login_lockout_minutes: 15 })
const securitySaving = ref(false)
const securitySaved = ref(false)

const saveSecurity = async () => {
  if (!ensureConfigLoaded()) return
  securitySaving.value = true; securitySaved.value = false
  try {
    await settings.saveConfig({ login_max_attempts: String(securityForm.login_max_attempts), login_lockout_minutes: String(securityForm.login_lockout_minutes) })
    await loadConfig()
    securitySaved.value = true
    setTimeout(() => { securitySaved.value = false }, 2500)
  } catch (e) { if (!e?._shown) ElMessage.error('保存失败') }
  finally { securitySaving.value = false }
}

// ── 脚本执行总开关 ──
// 页面设置（数据库）优先；从没在页面上动过时吃 .env 的
// ENABLE_SCRIPT_EXECUTION 默认值。改完即时生效，不用重启服务。
// 开关开不等于人人能执行 —— execute_scripts 等权限闸照旧。
const scriptExec = reactive({ enabled: false, source: 'env', env_enabled: false, isolation: null })
const scriptExecLoading = ref(false)
const scriptExecLoaded = ref(false)

const loadScriptExecution = async () => {
  try {
    const r = await settings.getScriptExecution()
    Object.assign(scriptExec, r.data || {})
    scriptExecLoaded.value = true
  } catch (e) { /* 无 manage_system 时静默；面板显示无权提示 */ }
}

const toggleScriptExecution = async (next) => {
  // el-switch 先翻 v-model 再触发 change，此刻 scriptExec.enabled 已是新值
  const prev = !next
  if (next) {
    try {
      await ElMessageBox.confirm(
        '开启后，有脚本执行/管理权限的用户可以在服务器上运行巡检脚本（任意代码执行面，脚本不是沙箱）。确认开启？',
        '开启脚本执行',
        { type: 'warning', confirmButtonText: '确认开启', cancelButtonText: '取消' }
      )
    } catch (_) {
      scriptExec.enabled = prev  // 取消确认：开关拨回去
      return
    }
  }
  scriptExecLoading.value = true
  try {
    const r = await settings.saveScriptExecution(next)
    Object.assign(scriptExec, r.data || { enabled: next, source: 'db' })
    scriptExecLoaded.value = true
    ElMessage.success(next ? '脚本执行已开启，即时生效' : '脚本执行已关闭，即时生效')
  } catch (e) {
    scriptExec.enabled = prev  // 保存失败：回滚开关状态
    if (!e?._shown) ElMessage.error(e?.response?.data?.msg || e?.message || '保存失败，开关状态未改变')
  } finally {
    scriptExecLoading.value = false
  }
}

// ── 隔离降级风险确认 ──
// 隔离不可用默认拒绝执行；开启此开关 = 明示确认风险后以平台用户
// 降级执行（即时生效+审计）。隔离修好后应关掉，恢复默认拒绝。
const degradedRiskLoading = ref(false)

const toggleDegradedRisk = async (next) => {
  const iso = scriptExec.isolation || (scriptExec.isolation = {})
  const prev = !next
  if (next) {
    try {
      await ElMessageBox.confirm(
        '隔离不可用时脚本将以平台用户执行（未隔离，可读 backend/.env 与平台配置，uid 防火墙不作用）。'
        + '仅在隔离暂时修不好、确需恢复存量脚本时开启；隔离修好后请关掉。确认已了解风险并开启？',
        '确认降级执行风险',
        { type: 'warning', confirmButtonText: '确认风险并开启', cancelButtonText: '取消' }
      )
    } catch (_) {
      iso.degraded_risk_accepted = prev
      return
    }
  }
  degradedRiskLoading.value = true
  try {
    const r = await settings.saveScriptExecution({
      degraded_risk_accepted: next,
      confirm_risk: !!next,
    })
    Object.assign(scriptExec, r.data || {})
    ElMessage.success(r.msg || (next ? '已确认降级风险，即时生效' : '已撤销降级风险确认，恢复默认拒绝'))
  } catch (e) {
    iso.degraded_risk_accepted = prev
    if (!e?._shown) ElMessage.error(e?.response?.data?.msg || e?.message || '保存失败，开关状态未改变')
  } finally {
    degradedRiskLoading.value = false
  }
}

// ── Python 环境 ──
// 全局一个解释器。优先级：env SCRIPT_PYTHON_BIN（部署期硬钉，UI 只读）>
// SystemConfig script_python_bin > 应用解释器。
const pythonBin = ref('')
const pythonItems = ref([])
const pythonEffective = ref(null)   // {path, source, locked, version, ok, error}
const pythonSaving = ref(false)
const pythonTesting = ref(false)
const pythonTestResult = ref(null)
const editingPython = ref(false)

const loadPython = async () => {
  try {
    const r = await inspectApi.listPythonInterpreters()
    const data = r.data || {}
    pythonEffective.value = data.effective || null
    pythonItems.value = data.items || []
    // 表单初值取「已配置的值」；留空表示跟随应用解释器
    pythonBin.value = data.effective?.source === 'db' ? (data.effective?.path || '') : ''
    editingPython.value = false
  } catch (e) { /* 无权时静默；面板有提示 */ }
}

const startEditPython = () => {
  pythonBin.value = pythonEffective.value?.source === 'db' ? (pythonEffective.value?.path || '') : ''
  pythonTestResult.value = null
  editingPython.value = true
}

const cancelEditPython = () => {
  editingPython.value = false
  pythonTestResult.value = null
  pythonBin.value = pythonEffective.value?.source === 'db' ? (pythonEffective.value?.path || '') : ''
}

// 先测后存：路径填错就不该落库，否则下次跑脚本才炸。
const testPython = async () => {
  if (!pythonBin.value.trim()) { ElMessage.warning('请先选择或填写解释器路径'); return false }
  pythonTesting.value = true; pythonTestResult.value = null
  try {
    const r = await inspectApi.testPythonInterpreter(pythonBin.value.trim())
    pythonTestResult.value = r.data
    return !!r.data?.ok
  } catch (e) {
    pythonTestResult.value = { ok: false, error: e?.message || '测试请求失败' }
    return false
  } finally { pythonTesting.value = false }
}

const savePython = async () => {
  const path = pythonBin.value.trim()
  if (path) {
    const ok = await testPython()
    if (!ok) { ElMessage.error('解释器不可用，未保存'); return }
  }
  pythonSaving.value = true
  try {
    await settings.saveConfig({ script_python_bin: path })
    ElMessage.success(path ? 'Python 解释器已保存' : '已恢复为跟随应用解释器')
    editingPython.value = false
    await loadPython()
  } catch (e) { if (!e?._shown) ElMessage.error('保存失败') }
  finally { pythonSaving.value = false }
}

// ── 日志中心 ──
const logList = ref([]), logTotal = ref(0), logPage = ref(1), logTypeFilter = ref('')
const logKeyword = ref(''), logStatusFilter = ref(''), logDateRange = ref(null), logLoading = ref(false)
const loadLogs = async () => {
  logLoading.value = true
  try {
    const params = { page: logPage.value, page_size: 20 }
    if (logTypeFilter.value) params.log_type = logTypeFilter.value
    if (logKeyword.value.trim()) params.keyword = logKeyword.value.trim()
    if (logStatusFilter.value) params.status = logStatusFilter.value
    if (logDateRange.value?.length === 2) {
      params.date_from = logDateRange.value[0]
      params.date_to = logDateRange.value[1]
    }
    const r = await settings.logs(params)
    logList.value = r.data.list || r.data.items || []
    logTotal.value = r.data.total || 0
  } catch (e) {
    if (!e?._shown) ElMessage.error('日志加载失败')
  } finally {
    logLoading.value = false
  }
}
const resetLogFilters = () => {
  logTypeFilter.value = ''
  logKeyword.value = ''
  logStatusFilter.value = ''
  logDateRange.value = null
  logPage.value = 1
  loadLogs()
}

export function useSystemSettings() {
  const userStore = useUserStore()

  return {
    userStore,
    // users
    users,
    accountDialogVisible,
    roleDialogVisible,
    isUserEdit,
    editUserId,
    userSaveLoading,
    userFormRef,
    userForm,
    userRules,
    roleTarget,
    roleForm,
    roleLabel,
    loadUsers,
    openAccountDialog,
    openRoleDialog,
    submitAccount,
    submitRole,
    deleteUser,
    // connection
    esForm,
    mysqlForm,
    grafanaForm,
    secretSet,
    secretPlaceholder,
    esSaving,
    esTesting,
    esTestResult,
    mysqlSaving,
    mysqlTesting,
    mysqlTestResult,
    grafanaSaving,
    grafanaTesting,
    grafanaTestResult,
    editingEs,
    editingMysql,
    editingGrafana,
    startEditEs,
    cancelEditEs,
    startEditMysql,
    cancelEditMysql,
    startEditGrafana,
    cancelEditGrafana,
    loadConfig,
    configLoaded,
    configLoadFailed,
    configSources,
    sourceLabel,
    saveEs,
    testEs,
    saveMysql,
    testMysql,
    saveGrafana,
    testGrafana,
    // security
    securityForm,
    securitySaving,
    securitySaved,
    saveSecurity,
    // script execution switch
    scriptExec,
    scriptExecLoading,
    scriptExecLoaded,
    loadScriptExecution,
    toggleScriptExecution,
    degradedRiskLoading,
    toggleDegradedRisk,
    // python interpreter
    pythonBin,
    pythonItems,
    pythonEffective,
    pythonSaving,
    pythonTesting,
    pythonTestResult,
    editingPython,
    loadPython,
    startEditPython,
    cancelEditPython,
    testPython,
    savePython,
    // logs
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
  }
}
