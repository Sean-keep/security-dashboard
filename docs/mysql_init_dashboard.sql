-- ============================================================
-- 安全态势监控平台 - MySQL 8 完整初始化 SQL
-- 库名: dashboard  (如实际使用其他库名，请全文替换)
-- 字符集: utf8mb4 / utf8mb4_unicode_ci
-- 引擎: InnoDB
-- 说明: 表结构与 backend/app/models/*.py 完全一致（29 张表，
--       含 blocklist.active_key、alerts.active_fingerprint 生成列+唯一键；一致性由
--       backend/tests/test_review_batch4_deploy.py 自动比对守卫，
--       模型加表/加列必须同步本文件与 scripts/check_mysql_schema.sql）。
--       外键要求被引用表先建，已按依赖顺序排列。
--       本文件已合并 backend/migrations/ 全部迁移脚本的结构变更
--       （清单见 docs/migrations.md），全新库只跑这一份即与当前
--       代码表结构一致，不必再逐个跑迁移（部署脚本仍会幂等重跑
--       一遍作兜底）。
--       存量库不要重跑本文件（CREATE TABLE IF NOT EXISTS 不会给
--       已存在的表补列），走 backend/migrations/ 的幂等迁移脚本，
--       登记见 docs/migrations.md。
-- ============================================================

SET NAMES utf8mb4;

CREATE DATABASE IF NOT EXISTS dashboard
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE dashboard;

-- ------------------------------------------------------------
-- 1. users (用户)  —— 被 rules.created_by 引用，必须先建
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
  id           INT          NOT NULL AUTO_INCREMENT,
  username     VARCHAR(64)  NOT NULL,
  password_hash VARCHAR(256) NOT NULL,
  nickname     VARCHAR(128) DEFAULT '',
  `role`       VARCHAR(32)  DEFAULT 'operator',
  is_active    TINYINT(1)   DEFAULT 1,
  -- 1 = 须先改密：除改密接口外一律 403。初始管理员与被重置密码的账号置 1
  must_change_password TINYINT(1) NOT NULL DEFAULT 0,
  last_login   DATETIME     NULL,
  login_count  INT          DEFAULT 0,
  error_count  INT          DEFAULT 0,
  locked_until DATETIME     NULL,
  created_at   DATETIME     NULL,
  PRIMARY KEY (id),
  UNIQUE KEY ix_users_username (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 2. login_logs (登录日志)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS login_logs (
  id          INT       NOT NULL AUTO_INCREMENT,
  username    VARCHAR(64) DEFAULT '',
  ip_address  VARCHAR(64) DEFAULT '',
  user_agent  VARCHAR(512) DEFAULT '',
  status      VARCHAR(32) DEFAULT 'fail',
  reason      VARCHAR(128) DEFAULT '',
  created_at  DATETIME  NULL,
  PRIMARY KEY (id),
  KEY ix_login_logs_username (username),
  KEY ix_login_logs_ip_address (ip_address),
  KEY ix_login_logs_created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 3. role_permissions (角色 → 权限点矩阵)
--    三权分立：系统管理员可勾选分配。种子行见文件末尾，
--    与 app/core/permissions.py 的 ROLE_PERMISSIONS 默认矩阵一致。
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS role_permissions (
  id          INT         NOT NULL AUTO_INCREMENT,
  `role`      VARCHAR(32) NOT NULL,
  permissions TEXT        NULL,
  updated_at  DATETIME    NULL,
  updated_by  VARCHAR(64) DEFAULT '',
  PRIMARY KEY (id),
  UNIQUE KEY ix_role_permissions_role (`role`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 4. rules (规则)  —— 引用 users.id
--    source_type: logs（ES 日志规则）/ metric（PromQL 指标规则）
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS rules (
  id              INT       NOT NULL AUTO_INCREMENT,
  name            VARCHAR(128) NOT NULL,
  description     TEXT      NULL,
  nodes           TEXT      NULL,
  stages          TEXT      NULL,
  output_mapping  TEXT      NULL,
  es_index        VARCHAR(256) DEFAULT 'security-logs-*',
  source_type     VARCHAR(16)  DEFAULT 'logs',
  metric_config   TEXT      NULL,
  schedule_type   VARCHAR(32)  DEFAULT 'once',
  schedule_value  VARCHAR(128) DEFAULT '',
  is_enabled      TINYINT(1)   DEFAULT 1,
  actions         TEXT      NULL,
  last_run        DATETIME  NULL,
  next_run        DATETIME  NULL,
  run_count       INT       DEFAULT 0,
  created_by      INT       NULL,
  created_at      DATETIME  NOT NULL,
  updated_at      DATETIME  NOT NULL,
  PRIMARY KEY (id),
  CONSTRAINT fk_rules_created_by FOREIGN KEY (created_by)
    REFERENCES users (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 5. rule_metric_states (指标规则持续状态)  —— 引用 rules.id
--    「条件连续成立满 N 分钟」的计时器，一行一个 series，落库
--    是因为 web 与调度器是两个进程、调度器重启不能清零计时。
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS rule_metric_states (
  id            INT         NOT NULL AUTO_INCREMENT,
  rule_id       INT         NOT NULL,
  series_key    VARCHAR(64) NOT NULL,
  series_labels TEXT        NULL,
  breach_since  DATETIME    NULL,
  firing        INT         DEFAULT 0,
  `last_value`  FLOAT       NULL,
  last_check_at DATETIME    NULL,
  created_at    DATETIME    NOT NULL,
  updated_at    DATETIME    NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_metric_state_rule_series (rule_id, series_key),
  KEY ix_rule_metric_states_rule_id (rule_id),
  CONSTRAINT fk_rule_metric_states_rule_id FOREIGN KEY (rule_id)
    REFERENCES rules (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 6. system_config (系统配置 KV)  —— key 是保留字，必须反引号
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS system_config (
  id          INT          NOT NULL AUTO_INCREMENT,
  `key`       VARCHAR(128) NOT NULL,
  value       TEXT         NULL,
  label       VARCHAR(128) DEFAULT '',
  description VARCHAR(256) DEFAULT '',
  group_name  VARCHAR(64)  DEFAULT 'general',
  updated_at  DATETIME     NULL,
  PRIMARY KEY (id),
  UNIQUE KEY ix_system_config_key (`key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 7. addresses (攻击地址)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS addresses (
  id           INT          NOT NULL AUTO_INCREMENT,
  ip_address   VARCHAR(64)  NOT NULL,
  country      VARCHAR(128) DEFAULT '',
  domain       VARCHAR(256) DEFAULT '',
  start_time   DATETIME     NULL,
  end_time     DATETIME     NULL,
  duration     INT          DEFAULT 0,
  attack_count INT          DEFAULT 0,
  last_window_count INT     NOT NULL DEFAULT 0,
  severity     VARCHAR(32)  DEFAULT 'medium',
  status       VARCHAR(32)  DEFAULT 'active',
  source       VARCHAR(64)  DEFAULT '',
  remark       TEXT         NULL,
  created_at   DATETIME     NOT NULL,
  updated_at   DATETIME     NOT NULL,
  PRIMARY KEY (id),
  KEY ix_addresses_ip_address (ip_address),
  KEY ix_addresses_domain_end (domain, end_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 8. alerts (告警)  —— 引用 rules.id
--    fingerprint/last_seen_at：同规则同源的重复告警按指纹去重，
--    不再插新行，而是抬 event_count / last_seen_at。
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS alerts (
  id             INT          NOT NULL AUTO_INCREMENT,
  rule_id        INT          NULL,
  rule_name      VARCHAR(128) DEFAULT '',
  title          VARCHAR(256) NOT NULL,
  content        TEXT         NULL,
  src_ip         VARCHAR(64)  DEFAULT '',
  dst_ip         VARCHAR(64)  DEFAULT '',
  event_count    INT          DEFAULT 1,
  last_window_count INT     NOT NULL DEFAULT 0,
  telegram_pending INT     NOT NULL DEFAULT 0,
  telegram_pending_actions TEXT NULL,
  severity       VARCHAR(32)  DEFAULT 'medium',
  status         VARCHAR(32)  DEFAULT 'pending',
  category       VARCHAR(64)  DEFAULT '',
  handle_suggestion TEXT      NULL,
  raw_log        TEXT         NULL,
  raw_logs       MEDIUMTEXT   NULL,
  fingerprint    VARCHAR(64)  DEFAULT '',
  -- 未关闭唯一键生成列：同 fingerprint 只许一条 pending/confirmed，
  -- 已关闭/空 fingerprint 为 NULL 不受约束。与模型
  -- Alert.active_fingerprint / 迁移 20270101 表达式一致。
  active_fingerprint VARCHAR(64) GENERATED ALWAYS AS (
    CASE WHEN status IN ('pending', 'confirmed')
      AND fingerprint IS NOT NULL AND fingerprint <> ''
      THEN fingerprint ELSE NULL END
  ) STORED,
  last_seen_at   DATETIME     NULL,
  created_at     DATETIME     NULL,
  confirmed_at   DATETIME     NULL,
  resolved_at    DATETIME     NULL,
  -- 处置闭环：负责人 / 截止 / 解决人 / 解决原因
  assignee       VARCHAR(64)  NOT NULL DEFAULT '',
  due_at         DATETIME     NULL,
  resolved_by    VARCHAR(64)  NOT NULL DEFAULT '',
  resolution_reason VARCHAR(255) NOT NULL DEFAULT '',
  PRIMARY KEY (id),
  UNIQUE KEY uq_alerts_active_fingerprint (active_fingerprint),
  KEY ix_alerts_src_ip (src_ip),
  KEY ix_alerts_fingerprint (fingerprint),
  KEY ix_alerts_last_seen_at (last_seen_at),
  KEY ix_alerts_created_at (created_at),
  CONSTRAINT fk_alerts_rule_id FOREIGN KEY (rule_id)
    REFERENCES rules (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 9. scripts (脚本)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS scripts (
  id          INT          NOT NULL AUTO_INCREMENT,
  name        VARCHAR(128) NOT NULL,
  script_type VARCHAR(32)  DEFAULT 'python',
  description TEXT         NULL,
  content     TEXT         NOT NULL,
  is_active   TINYINT(1)   DEFAULT 1,
  created_at  DATETIME     NULL,
  updated_at  DATETIME     NULL,
  PRIMARY KEY (id),
  KEY ix_scripts_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 10. script_run_logs (脚本执行审计)
--     谁跑了哪个脚本、何时、结果如何。只留 stdout/stderr 尾巴。
--     `trigger` 是 MySQL 保留字，必须反引号。
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS script_run_logs (
  id                 INT          NOT NULL AUTO_INCREMENT,
  script_id          INT          NULL,
  script_name        VARCHAR(128) DEFAULT '',
  script_version_hash VARCHAR(32) DEFAULT '',
  script_type        VARCHAR(32)  DEFAULT 'python',
  run_by             VARCHAR(64)  DEFAULT '',
  `trigger`          VARCHAR(32)  DEFAULT 'manual',
  exit_code          INT          NULL,
  duration_ms        INT          NULL,
  stdout_tail        MEDIUMTEXT   NULL,
  stderr_tail        MEDIUMTEXT   NULL,
  error              TEXT         NULL,
  started_at         DATETIME     NULL,
  finished_at        DATETIME     NULL,
  PRIMARY KEY (id),
  KEY ix_script_run_logs_script_id (script_id),
  KEY ix_script_run_logs_script_version_hash (script_version_hash),
  KEY ix_script_run_logs_run_by (run_by),
  KEY ix_script_run_logs_started_at (started_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 11. custom_metrics (自定义指标)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS custom_metrics (
  id          INT          NOT NULL AUTO_INCREMENT,
  name        VARCHAR(128) NOT NULL,
  description TEXT         NULL,
  promql      TEXT         NOT NULL,
  unit        VARCHAR(32)  DEFAULT '',
  created_at  DATETIME     NOT NULL,
  updated_at  DATETIME     NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uk_custom_metrics_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 12. rule_execution_logs (规则执行日志)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS rule_execution_logs (
  id            INT          NOT NULL AUTO_INCREMENT,
  rule_id       INT          NOT NULL,
  rule_name     VARCHAR(255) DEFAULT '',
  executed_at   DATETIME     NULL,
  alert_count   INT          DEFAULT 0,
  detail        TEXT         NULL,
  status        VARCHAR(50)  DEFAULT 'success',
  error_message TEXT         NULL,
  duration_ms   INT          DEFAULT 0,
  triggered_by  VARCHAR(32)  DEFAULT 'scheduler',
  PRIMARY KEY (id),
  KEY ix_rule_execution_logs_rule_id (rule_id),
  KEY ix_rule_execution_logs_executed_at (executed_at),
  -- 调度状态/指标按「每条规则最近执行」查询，复合索引避免全表扫描
  KEY ix_rule_execution_logs_rule_executed (rule_id, executed_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 13. ingest_endpoints (自定义 API 接收接口)
--     被 ingest_senders / ingest_logs 引用。
--     token 只存 SHA-256 哈希（sha256: 前缀共 71 字符，列宽 128），
--     明文只在创建/轮换时展示一次。last_received_at 是存活信号。
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ingest_endpoints (
  id          INT          NOT NULL AUTO_INCREMENT,
  name        VARCHAR(64)  NOT NULL COMMENT '接口名称（URL 路径段，唯一）',
  description TEXT         NULL COMMENT '接口说明',
  token       VARCHAR(128) NULL COMMENT '推送密钥哈希（sha256:）',
  allow_anonymous TINYINT(1) NOT NULL DEFAULT 0 COMMENT '兼容模式：允许无 token 推送（存量接口迁移标记）',
  allowed_ips TEXT         NULL COMMENT '兼容模式源 IP 白名单（IP/CIDR，逗号分隔，空=不限）',
  last_received_at DATETIME NULL COMMENT '最近一次成功接收时间',
  created_at  DATETIME     NULL,
  updated_at  DATETIME     NULL,
  PRIMARY KEY (id),
  UNIQUE KEY ix_ingest_endpoints_name (name),
  KEY ix_ingest_endpoints_token (token)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 14. ingest_senders (远程发送方识别)  —— 引用 ingest_endpoints.id
--     第一包特征（源 IP / UA / Content-Type / 载荷形状）聚出来的
--     发送方，绑定只是起名字标注，不是进日报的闸门。
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ingest_senders (
  id            INT          NOT NULL AUTO_INCREMENT,
  endpoint_id   INT          NOT NULL,
  endpoint_name VARCHAR(64)  NOT NULL,
  fingerprint   VARCHAR(64)  NOT NULL,
  src_ip        VARCHAR(64)  DEFAULT '' COMMENT '源 IP',
  user_agent    VARCHAR(256) DEFAULT '' COMMENT 'User-Agent',
  content_type  VARCHAR(128) DEFAULT '' COMMENT 'Content-Type',
  payload_shape VARCHAR(256) DEFAULT '' COMMENT '载荷顶层字段名（识别提示，可伪造）',
  display_name  VARCHAR(128) DEFAULT '' COMMENT '管理员绑定时起的名字',
  status        VARCHAR(16)  DEFAULT 'pending',
  sample_payload TEXT        NULL COMMENT '第一包载荷，供绑定时辨认',
  send_count    INT          DEFAULT 0,
  first_seen_at DATETIME     NULL,
  last_seen_at  DATETIME     NULL,
  bound_at      DATETIME     NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_ingest_senders_endpoint_fp (endpoint_id, fingerprint),
  KEY ix_ingest_senders_endpoint_id (endpoint_id),
  KEY ix_ingest_senders_endpoint_name (endpoint_name),
  KEY ix_ingest_senders_fingerprint (fingerprint),
  KEY ix_ingest_senders_status (status),
  KEY ix_ingest_senders_last_seen_at (last_seen_at),
  KEY ix_ingest_senders_endpoint_status (endpoint_id, status),
  CONSTRAINT fk_ingest_senders_endpoint_id FOREIGN KEY (endpoint_id)
    REFERENCES ingest_endpoints (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 15. ingest_logs (接收数据日志)
--     引用 ingest_endpoints.id (CASCADE) / ingest_senders.id (SET NULL)。
--     message_id 是源端幂等键，(endpoint_id, message_id) 唯一防重试重复落库。
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ingest_logs (
  id            INT          NOT NULL AUTO_INCREMENT,
  endpoint_id   INT          NOT NULL,
  endpoint_name VARCHAR(64)  NOT NULL,
  sender_id     INT          NULL,
  payload       TEXT         NULL COMMENT '源端推送的原始数据（JSON 文本）',
  sent_at       DATETIME     NULL COMMENT '源端发送时间 X-Sent-At',
  message_id    VARCHAR(128) NULL COMMENT '源端幂等键 X-Message-Id',
  received_at   DATETIME     NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_ingest_logs_endpoint_msg (endpoint_id, message_id),
  KEY ix_ingest_logs_endpoint_id (endpoint_id),
  KEY ix_ingest_logs_endpoint_name (endpoint_name),
  KEY ix_ingest_logs_sender_id (sender_id),
  KEY ix_ingest_logs_sent_at (sent_at),
  KEY ix_ingest_logs_received_at (received_at),
  KEY ix_ingest_logs_endpoint_received (endpoint_id, received_at),
  KEY ix_ingest_logs_endpoint_sent (endpoint_id, sent_at),
  CONSTRAINT fk_ingest_logs_endpoint_id FOREIGN KEY (endpoint_id)
    REFERENCES ingest_endpoints (id) ON DELETE CASCADE,
  CONSTRAINT fk_ingest_logs_sender_id FOREIGN KEY (sender_id)
    REFERENCES ingest_senders (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 16. inspection_reports (巡检报告)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS inspection_reports (
  id            INT          NOT NULL AUTO_INCREMENT,
  report_date   VARCHAR(20)  NOT NULL,
  generated_at  VARCHAR(30)  NOT NULL,
  address_count INT          DEFAULT 0,
  script_count  INT          DEFAULT 0,
  content       MEDIUMTEXT   NOT NULL,
  scripts_json  MEDIUMTEXT   NULL,
  created_by    VARCHAR(100) NOT NULL DEFAULT 'admin',
  source        VARCHAR(20)  DEFAULT 'manual',
  schedule_period VARCHAR(20) DEFAULT '',
  delivery_status VARCHAR(30) DEFAULT '',
  delivery_detail VARCHAR(500) DEFAULT '',
  created_at    DATETIME     NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_inspection_reports_date_creator (report_date, created_by),
  KEY ix_inspection_reports_report_date (report_date),
  KEY ix_inspection_reports_created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 16b. scheduled_report_runs (定时报告执行记录/原子占位)
-- claim_key 唯一约束防定时并发重复执行；手动与定时分开记账，
-- 手动不占当天定时。running 存活看 heartbeat_at：执行期间线程
-- 定期刷新，心跳失效或超最大运行时间才回收，心跳新鲜不回收。
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS scheduled_report_runs (
  id          INT          NOT NULL AUTO_INCREMENT,
  claim_key   VARCHAR(128) NOT NULL,
  plan_key    VARCHAR(64)  NOT NULL DEFAULT 'default',
  run_date    VARCHAR(20)  NOT NULL,
  `trigger`   VARCHAR(20)  NOT NULL DEFAULT 'scheduled',
  status      VARCHAR(30)  NOT NULL DEFAULT 'running',
  report_id   INT          NULL,
  detail      VARCHAR(500) DEFAULT '',
  started_at  DATETIME     NOT NULL,
  heartbeat_at DATETIME    NULL,
  finished_at DATETIME     NULL,
  created_at  DATETIME     NULL,
  updated_at  DATETIME     NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_scheduled_report_runs_claim_key (claim_key),
  KEY ix_scheduled_report_runs_claim_key (claim_key),
  KEY ix_scheduled_report_runs_run_date (run_date)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 17. operation_logs (统一操作/登录日志)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS operation_logs (
  id          INT          NOT NULL AUTO_INCREMENT,
  log_type    VARCHAR(50)  DEFAULT 'operation',
  username    VARCHAR(100) DEFAULT '',
  action      VARCHAR(255) DEFAULT '',
  target      VARCHAR(255) NULL,
  ip_address  VARCHAR(50)  NULL,
  user_agent  VARCHAR(512) NULL,
  status      VARCHAR(50)  DEFAULT 'success',
  detail      TEXT         NULL,
  created_at  DATETIME     NULL,
  PRIMARY KEY (id),
  KEY ix_operation_logs_log_type (log_type),
  KEY ix_operation_logs_username (username),
  KEY ix_operation_logs_ip_address (ip_address),
  KEY ix_operation_logs_status (status),
  KEY ix_operation_logs_created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 18. remote_hosts (远程孤岛主机)
--     token 只存 SHA-256 哈希（sha256: 前缀共 71 字符，列宽 128）。
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS remote_hosts (
  id          INT          NOT NULL AUTO_INCREMENT,
  alias       VARCHAR(128) NOT NULL,
  token       VARCHAR(128) NOT NULL,
  last_seen   DATETIME     NULL,
  created_at  DATETIME     NULL,
  created_by  VARCHAR(64)  DEFAULT '',
  PRIMARY KEY (id),
  UNIQUE KEY ix_remote_hosts_alias (alias),
  UNIQUE KEY ix_remote_hosts_token (token)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 19. remote_executions (远程执行结果)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS remote_executions (
  id          INT          NOT NULL AUTO_INCREMENT,
  host_id     INT          NOT NULL,
  host_alias  VARCHAR(128) DEFAULT '',
  script_id   INT          NULL,
  script_name VARCHAR(128) DEFAULT '',
  stdout      TEXT         NULL,
  stderr      TEXT         NULL,
  exit_code   INT          DEFAULT 0,
  received_at DATETIME     NULL,
  created_at  DATETIME     NULL,
  PRIMARY KEY (id),
  KEY ix_remote_executions_host_id (host_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 20. notification_outbox (通知发件箱)
--     规则动作先落库、异步发送+失败重试，避免同步链路里丢通知
--     （如 Telegram 推送）。status: pending/sent/failed，失败指数退避
--     重试（上限后 parked 为 failed）。payload 为 JSON，其中 bot_token
--     是 enc:v1: 密文，outbox 不是新的明文密钥存放处。
--     payload/last_error 是 TEXT，MySQL 不允许字面量默认值（ERROR 1101），
--     故 NOT NULL 无 DEFAULT，靠应用层 default='' 填。
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS notification_outbox (
  id              INT          NOT NULL AUTO_INCREMENT,
  channel         VARCHAR(32)  NOT NULL DEFAULT 'telegram',
  recipient       VARCHAR(255) NOT NULL DEFAULT '',
  payload         MEDIUMTEXT   NOT NULL,
  status          VARCHAR(16)  NOT NULL DEFAULT 'pending',
  attempts        INT          NOT NULL DEFAULT 0,
  next_attempt_at DATETIME     NULL,
  last_error      TEXT         NOT NULL,
  created_at      DATETIME     NOT NULL,
  updated_at      DATETIME     NOT NULL,
  sent_at         DATETIME     NULL,
  PRIMARY KEY (id),
  KEY ix_notification_outbox_status_next (status, next_attempt_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 21. blocklist (自动封堵台账) —— Cloudflare/GCP 两途径
--    status: active/expired/removed/failed；expires_at NULL=永久。
--    配置 cf_*/gcp_*/auto_block_* 存 system_config，页面首次保存
--    时创建，不预置（auto_block_enabled 缺键=关闭）。
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS blocklist (
  id           INT          NOT NULL AUTO_INCREMENT,
  ip           VARCHAR(64)  NOT NULL,
  channel      VARCHAR(32)  NOT NULL,
  domain       VARCHAR(256) DEFAULT '',
  source       VARCHAR(256) DEFAULT '',
  reason       TEXT         NULL,
  blocked_at   DATETIME     NULL,
  expires_at   DATETIME     NULL,
  status       VARCHAR(32)  DEFAULT 'active',
  operator     VARCHAR(128) DEFAULT '',
  error        TEXT         NULL,
  external_ref TEXT NULL,
  created_at   DATETIME     NOT NULL,
  updated_at   DATETIME     NOT NULL,
  last_checked_at DATETIME  NULL,
  verify_status VARCHAR(32) DEFAULT '',
  verify_error TEXT         NULL,
  -- 并发唯一键生成列：同 IP+渠道（CF 再按域名）只许一条
  -- active/pending；脚本渠道为 NULL 不受约束。与模型
  -- BlocklistEntry.active_key / 迁移 20261230 表达式一致。
  active_key   VARCHAR(384) GENERATED ALWAYS AS (
    CASE WHEN channel <> 'script' AND status IN ('active', 'pending')
      THEN CONCAT(ip, '|', channel, '|',
        CASE WHEN channel = 'cloudflare' THEN COALESCE(domain, '') ELSE '' END)
      ELSE NULL END
  ) STORED,
  PRIMARY KEY (id),
  UNIQUE KEY uq_blocklist_active_key (active_key),
  KEY ix_blocklist_ip (ip),
  KEY ix_blocklist_channel (channel),
  KEY ix_blocklist_status (status),
  KEY ix_blocklist_ip_channel_status (ip, channel, status),
  KEY ix_blocklist_status_expires (status, expires_at),
  KEY ix_blocklist_domain_status (domain, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 21b. block_batch_jobs（批量封堵异步任务：进度/逐条结果/幂等键/取消）
CREATE TABLE IF NOT EXISTS block_batch_jobs (
  id                INT          NOT NULL AUTO_INCREMENT,
  job_key           VARCHAR(64)  NOT NULL,
  idempotency_key   VARCHAR(128) NULL,
  payload_hash      VARCHAR(64)  DEFAULT '',
  operator          VARCHAR(128) NOT NULL DEFAULT '',
  status            VARCHAR(32)  NOT NULL DEFAULT 'queued',
  total_targets     INT          NOT NULL DEFAULT 0,
  completed_targets INT          NOT NULL DEFAULT 0,
  payload           MEDIUMTEXT   NULL,
  results           MEDIUMTEXT   NULL,
  error             TEXT         NULL,
  cancel_requested  TINYINT(1)   NOT NULL DEFAULT 0,
  worker_token      VARCHAR(64)  NOT NULL DEFAULT '',
  generation        INT          NOT NULL DEFAULT 0,
  lease_expires_at  DATETIME     NULL,
  started_at        DATETIME     NULL,
  finished_at       DATETIME     NULL,
  created_at        DATETIME     NOT NULL,
  updated_at        DATETIME     NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_block_batch_jobs_job_key (job_key),
  UNIQUE KEY uq_block_batch_jobs_operator_idem (operator, idempotency_key),
  KEY ix_block_batch_jobs_operator_status (operator, status),
  KEY ix_block_batch_jobs_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 22. whitelist_entries（封堵白名单）/ 23. domain_assets（域名资产）
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS whitelist_entries (
  id         INT          NOT NULL AUTO_INCREMENT,
  value      VARCHAR(64)  NOT NULL,
  reason     TEXT         NULL,
  created_by VARCHAR(128) DEFAULT '',
  expires_at DATETIME     NULL,
  enabled    TINYINT(1)   NOT NULL DEFAULT 1,
  source     VARCHAR(32)  DEFAULT 'manual',
  created_at DATETIME     NOT NULL,
  updated_at DATETIME     NOT NULL,
  PRIMARY KEY (id),
  KEY ix_whitelist_entries_value (value),
  KEY ix_whitelist_enabled_expires (enabled, expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS domain_assets (
  id               INT          NOT NULL AUTO_INCREMENT,
  domain           VARCHAR(256) NOT NULL,
  business_line    VARCHAR(128) DEFAULT '',
  owner            VARCHAR(128) DEFAULT '',
  importance       VARCHAR(32)  DEFAULT 'medium',
  asset_level      VARCHAR(8)   NOT NULL DEFAULT 'S3',
  allow_auto_block TINYINT(1)   NOT NULL DEFAULT 1,
  enabled          TINYINT(1)   NOT NULL DEFAULT 1,
  remark           TEXT         NULL,
  cf_zone_id       VARCHAR(64)  DEFAULT '',
  cf_zone_name     VARCHAR(256) DEFAULT '',
  created_by       VARCHAR(128) DEFAULT '',
  source           VARCHAR(32)  DEFAULT 'manual',
  confirmed        TINYINT(1)   NOT NULL DEFAULT 1,
  created_at       DATETIME     NOT NULL,
  updated_at       DATETIME     NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_domain_assets_domain (domain),
  KEY ix_domain_assets_domain (domain)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 24. address_domains（攻击 IP ↔ 域名一对多关联，CF 逐域名封堵）
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS address_domains (
  id             INT          NOT NULL AUTO_INCREMENT,
  ip_address     VARCHAR(64)  NOT NULL,
  domain         VARCHAR(256) NOT NULL,
  attack_count   INT          DEFAULT 0,
  last_window_count INT     NOT NULL DEFAULT 0,
  last_attack_at DATETIME     NULL,
  created_at     DATETIME     NOT NULL,
  updated_at     DATETIME     NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_address_domains_ip_domain (ip_address, domain),
  KEY ix_address_domains_ip (ip_address),
  KEY ix_address_domains_domain (domain)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 24b. address_domain_daily（逐日逐域名计数，评分归属只认当日行）
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS address_domain_daily (
  id             INT          NOT NULL AUTO_INCREMENT,
  ip_address     VARCHAR(64)  NOT NULL,
  domain         VARCHAR(256) NOT NULL,
  stat_date      DATE         NOT NULL,
  attack_count   INT          NOT NULL DEFAULT 0,
  last_attack_at DATETIME     NULL,
  created_at     DATETIME     NOT NULL,
  updated_at     DATETIME     NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_address_domain_daily_ip_domain_date (ip_address, domain, stat_date),
  KEY ix_address_domain_daily_ip_date (ip_address, stat_date),
  KEY ix_address_domain_daily_domain_date (domain, stat_date),
  KEY ix_address_domain_daily_date (stat_date)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 25. user_sessions（Refresh Token 服务端会话，可撤销）
--     jti 落库：轮换一次性使用，登出/改密/管理员踢出靠撤销行
--     生效。此前本文件缺整表，手动路径只跑 init 时登录刷新
--     直接 Unknown table（部署脚本靠随后重跑迁移才补上）。
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS user_sessions (
  id           INT          NOT NULL AUTO_INCREMENT,
  jti          VARCHAR(64)  NOT NULL COMMENT 'refresh token 的 jti',
  user_id      INT          NOT NULL COMMENT '所属用户',
  expires_at   DATETIME     NOT NULL COMMENT '与 JWT exp 对齐的过期时间（naive local）',
  revoked_at   DATETIME     NULL COMMENT '撤销时间，空=有效',
  created_at   DATETIME     NOT NULL,
  last_used_at DATETIME     NULL COMMENT '最近一次轮换使用时间',
  user_agent   VARCHAR(512) DEFAULT '' COMMENT '签发时 User-Agent',
  ip_address   VARCHAR(64)  DEFAULT '' COMMENT '签发时来源 IP',
  PRIMARY KEY (id),
  UNIQUE KEY ix_user_sessions_jti (jti),
  KEY ix_user_sessions_user_id (user_id),
  KEY ix_user_sessions_user_revoked (user_id, revoked_at),
  CONSTRAINT fk_user_sessions_user_id FOREIGN KEY (user_id)
    REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- 25b. count_watermarks（计数水位按规则/窗口隔离，夜评 P1-8）
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS count_watermarks (
  id         INT          NOT NULL AUTO_INCREMENT,
  scope      VARCHAR(32)  NOT NULL,
  entity_key VARCHAR(512) NOT NULL,
  rule_key   VARCHAR(128) NOT NULL,
  snapshot   INT          NOT NULL DEFAULT 0,
  prev_end   DATETIME     NULL,
  created_at DATETIME     NOT NULL,
  updated_at DATETIME     NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_count_watermarks_scope_entity_rule (scope, entity_key, rule_key),
  KEY ix_count_watermarks_scope_entity (scope, entity_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================================
-- 初始系统配置项（ES / MySQL / Grafana / Prometheus）
-- 缺失这些 key 时，前端设置页无法显示对应配置项，
-- 且 save_config 会跳过保存、连接测试读默认值（localhost/空）导致失败
-- ============================================================
INSERT INTO system_config (`key`, value, label, description, group_name, updated_at) VALUES
  ('prometheus_url', 'http://localhost:9090', 'Prometheus 地址', 'Prometheus 服务地址', 'prometheus', NOW()),
  ('prometheus_user', '', 'Prometheus 用户', 'Basic Auth 用户名（可选）', 'prometheus', NOW()),
  ('prometheus_password', '', 'Prometheus 密码', 'Basic Auth 密码（可选）', 'prometheus', NOW()),
  ('es_host', '', 'ES 地址', 'Elasticsearch 主机地址', 'es', NOW()),
  ('es_port', '9200', 'ES 端口', 'Elasticsearch 端口', 'es', NOW()),
  ('es_scheme', 'https', 'ES 协议', 'http 或 https', 'es', NOW()),
  ('es_verify_certs', 'true', 'ES 验证证书', 'https 时是否验证证书 (true/false)，默认校验；自签证书请配 CA，关闭须显式改 false', 'es', NOW()),
  ('es_user', '', 'ES 用户名', 'Elasticsearch 用户名（可选）', 'es', NOW()),
  ('es_password', '', 'ES 密码', 'Elasticsearch 密码（可选）', 'es', NOW()),
  ('es_index', 'security-logs-*', 'ES 索引', '查询使用的索引通配符', 'es', NOW()),
  ('mysql_host', 'localhost', 'MySQL 地址', 'MySQL 主机地址', 'mysql', NOW()),
  ('mysql_port', '3306', 'MySQL 端口', 'MySQL 端口', 'mysql', NOW()),
  ('mysql_user', 'root', 'MySQL 用户', 'MySQL 用户名', 'mysql', NOW()),
  ('mysql_password', '', 'MySQL 密码', 'MySQL 密码', 'mysql', NOW()),
  ('mysql_database', 'security_dashboard', 'MySQL 数据库', '数据库名', 'mysql', NOW()),
  ('grafana_url', '', 'Grafana 地址', 'Grafana URL，如 http://192.168.1.100:3000', 'grafana', NOW()),
  ('grafana_auth_mode', 'apikey', 'Grafana 认证方式', 'apikey 或 basic', 'grafana', NOW()),
  ('grafana_api_key', '', 'Grafana API Key', 'API Key（可选）', 'grafana', NOW()),
  ('grafana_user', '', 'Grafana 用户名', 'Basic Auth 用户名（可选）', 'grafana', NOW()),
  ('grafana_password', '', 'Grafana 密码', 'Basic Auth 密码（可选）', 'grafana', NOW())
ON DUPLICATE KEY UPDATE label=VALUES(label), description=VALUES(description), group_name=VALUES(group_name);
-- 注意：ON DUPLICATE 不更新 value/updated_at —— 重跑本文件只补缺失
-- 种子、刷新标签文案，绝不把用户已在设置页改好的 ES/MySQL/Grafana
-- 地址与密码覆盖回种子默认值（评审 P2 init SQL 重跑覆盖种子）。

-- ============================================================
-- 角色权限默认矩阵（与 app/core/permissions.py ROLE_PERMISSIONS 一致，
-- 含 2026-12-19 安全加固新增的 execute_scripts/manage_scripts/block_ip
-- 与 2026-12-31 晚评审新增的 view_business/view_raw_logs/export_alerts
-- （audit_admin 三者皆无、viewer 仅 view_business）；
-- updated_by 带 hardening-v1|bizperm-v1 标记，启动时 ensure_role_permissions 不会
-- 再把新权限点重复补入。只补缺失行，不覆盖已有勾选。）
-- ============================================================
INSERT IGNORE INTO role_permissions (`role`, permissions, updated_by) VALUES
  ('sys_admin',   'manage_accounts,manage_system,operate,execute_scripts,manage_scripts,block_ip,view_business,view_raw_logs,export_alerts', 'seed|hardening-v1|bizperm-v1'),
  ('sec_admin',   'manage_authz,operate,execute_scripts,view_business,view_raw_logs,export_alerts', 'seed|hardening-v1|bizperm-v1'),
  ('audit_admin', 'audit',                                'seed|hardening-v1|bizperm-v1'),
  ('operator',    'operate,view_business,view_raw_logs,export_alerts', 'seed|hardening-v1|bizperm-v1'),
  ('viewer',      'view_business',                        'seed|hardening-v1|bizperm-v1');

-- ============================================================
-- 初始管理员账号：本文件不种账号、不写已知口令哈希。
-- 已知初始口令是抢占窗口：全新部署先对外开放、管理员未及时
-- 首登时，任何人可用公开口令登录改密接管 sys_admin。
-- 建表后在 backend 目录执行（随机一次性口令只打印一次，
-- 首次登录强制改密）：
--   venv/bin/python scripts/create_initial_admin.py
-- deploy-ubuntu.sh 首次部署会自动执行这一步并打印口令。
-- ============================================================
