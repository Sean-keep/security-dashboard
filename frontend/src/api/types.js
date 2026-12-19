/**
 * 前后端接口结构的类型定义（JSDoc typedef）—— 不引入 TypeScript 全量迁移的
 * 渐进方案：编辑器（VSCode 内置 TS 服务）靠这些 typedef 做补全与字段检查，
 * 构建/运行时零成本。后端改字段时先改这里，引用处在编辑器里立刻标红。
 *
 * 用法：在 .js 文件里
 *   /** @type {import('@/api/types').Alert} *\/  —— 注意别名 @ 在 jsconfig 里已映射
 * 或相对路径 import('./types')。文件头加 // @ts-check 可对单个文件开启检查；
 * 全量开启前先逐个文件修掉存量报错（见 frontend/jsconfig.json 说明）。
 *
 * 字段以「预定契约 + 现有接口实际返回」为准；后端未返回的字段标可选（[x]），
 * 不要因为 typedef 里有就假设运行时一定有值。
 */

// @ts-check

/**
 * 权限点。与后端 app/core/permissions.py PERMISSIONS、前端 config/roles.js
 * PERMISSION_DEFS 三处必须一致。
 * @typedef {'manage_accounts'|'manage_authz'|'audit'|'manage_system'|'operate'
 *   |'execute_scripts'|'manage_scripts'|'block_ip'} PermissionName
 */

/**
 * 角色名。
 * @typedef {'sys_admin'|'sec_admin'|'audit_admin'|'operator'|'viewer'} RoleName
 */

/**
 * 当前登录用户（GET /auth/me、登录响应的 user）。
 * @typedef {Object} User
 * @property {number} id
 * @property {string} username
 * @property {string} [nickname]
 * @property {RoleName} role
 * @property {PermissionName[]} [permissions] 后端返回的实际权限；缺失时前端按角色表推导
 * @property {boolean} [must_change_password] true 时除改密外接口一律 403，前端拦到 /change-password
 * @property {boolean} [is_active]
 * @property {string|null} [last_login]
 */

/**
 * 登录响应 data。must_change_password 可能在 user 内或与 user 平级，
 * store/user.js 的 normalizeUser 负责归一，业务代码只看 User 上的那份。
 * @typedef {Object} LoginResult
 * @property {string} [token]
 * @property {string} [refresh_token]
 * @property {User} user
 * @property {boolean} [must_change_password]
 */

/**
 * 告警处置状态。auto_resolved = 系统自动关，与人工 resolved 分开统计。
 * @typedef {'pending'|'confirmed'|'resolved'|'auto_resolved'|'false_positive'} AlertStatus
 */

/**
 * 告警（GET /alerts 列表项 / GET /alerts/{id}）。
 * @typedef {Object} Alert
 * @property {number} id
 * @property {number|null} [rule_id]
 * @property {string} [rule_name]
 * @property {string} title
 * @property {string} [content]
 * @property {string} [src_ip]
 * @property {string} [dst_ip]
 * @property {number} [event_count]
 * @property {'critical'|'high'|'medium'|'low'} severity
 * @property {AlertStatus} status
 * @property {string} [category]
 * @property {string} [handle_suggestion]
 * @property {string} [raw_log]
 * @property {string} [raw_logs] ES 原始日志 JSON 数组字符串
 * @property {string|null} [assignee] 负责人（用户名），指派时填写
 * @property {string|null} [due_at] 处理截止时间，逾期未解决前端红字
 * @property {string|null} [resolved_by] 解决人（用户名），后端落库
 * @property {string|null} [resolved_at] 解决时间，后端落库
 * @property {string|null} [resolution_reason] 解决原因，解决时填写
 * @property {string} created_at
 * @property {string|null} [confirmed_at]
 * @property {string|null} [last_seen_at]
 */

/**
 * 告警更新请求（PUT /alerts/{id}）。只传要改的字段。
 * @typedef {Object} AlertUpdate
 * @property {AlertStatus} [status]
 * @property {string} [handle_suggestion]
 * @property {string} [assignee] 空串 = 取消指派（null 后端视为不改）
 * @property {string|null} [due_at] 'YYYY-MM-DD HH:mm:ss'，null = 清除截止
 * @property {string} [resolution_reason] 随 status='resolved' 一起提交
 */

/**
 * 规则（GET /rules 列表项的常用字段；stages/actions 等 JSON 结构以
 * RuleFormDialog 的表单模型为准，这里只钉顶层字段防漂移）。
 * @typedef {Object} Rule
 * @property {number} id
 * @property {string} name
 * @property {string} [description]
 * @property {'log'|'metric'} [source_type] 日志规则 / 指标阈值规则
 * @property {string} [es_index]
 * @property {string} [schedule_type] once | interval | cron
 * @property {string} [schedule_value]
 * @property {boolean} is_enabled
 * @property {number|null} [created_by]
 * @property {string} created_at
 * @property {string} updated_at
 */

/**
 * 巡检脚本（GET /inspect/scripts）。
 * @typedef {Object} InspectScript
 * @property {number} id
 * @property {string} name
 * @property {'python'|'shell'} script_type
 * @property {string} [description]
 * @property {string} [content]
 * @property {boolean} [is_active]
 */

/**
 * 统一响应信封。request 拦截器只放行 code===200，业务代码拿到的是信封本身，
 * 数据在 .data 里（blob 导出除外，直接返回 Blob）。
 * @template T
 * @typedef {Object} ApiEnvelope
 * @property {number} code
 * @property {string} [msg]
 * @property {T} data
 */

/**
 * 分页列表 data。
 * @template T
 * @typedef {Object} PagedList
 * @property {T[]} list
 * @property {number} total
 * @property {number} [page]
 * @property {number} [page_size]
 */

export {}
