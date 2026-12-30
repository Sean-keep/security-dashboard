# 数据库迁移

2026-12-19 起引入 **Alembic** 作为模型变更的迁移工具（依赖已在
`backend/pyproject.toml` / `requirements.txt` 声明）。在此之前的存量迁移是
`backend/migrations/` 下的幂等 SQL 脚本，继续保留、可重复执行；两者关系：

- **新变更**：改模型 → 生成 Alembic 迁移 → 部署时先 `alembic upgrade head`
  再启动服务（见下「Alembic 流程」）。
- **存量 SQL 脚本**：历史记录与兜底。已部署的库按登记表逐个确认执行过；
  全新库用 `docs/mysql_init_dashboard.sql` 建表（已合并全部存量迁移的
  结构变更）后 `alembic stamp head`，不必再逐个跑存量迁移。
- **结构体检**：[`scripts/check_mysql_schema.sql`](../scripts/check_mysql_schema.sql)
  继续保留作升级前后核对（见 README「库表结构体检」），模型加字段时同步
  在它的 `_sc_expect` 里补一行。

必须知道的限制（Alembic 引入前一直成立，现在仍适用于没跑迁移的库）：

> `Base.metadata.create_all()` 只创建**缺失的表**，不会给已存在的表补列。
> 给已有模型加字段而没跑迁移，线上就是「表在、列没了」。

## 目录结构

```
backend/migrations/
  YYYYMMDD_description.sql   # 一次性、可重复执行的 DDL/DML 脚本
```

每个脚本必须满足：

1. **幂等** — 用 `information_schema` 守卫，重复执行不报错。
2. **可审计** — 文件头注释写清「为什么需要、对哪张表、什么时候引入」。
3. **默认可空或有回填** — 给已有行补列时提供 `UPDATE ... WHERE ... IS NULL`。

## 已有迁移

| 文件 | 作用 | 引入时间 |
| --- | --- | --- |
| `20260922_ingest_endpoint_token.sql` | `ingest_endpoints` 新增 `token` 列 + 索引，并给旧端点回填 token | 2026-09-22 |
| `20260923_alert_fingerprint_dedup.sql` | `alerts` 新增 `fingerprint` / `last_seen_at`，告警按指纹去重 | 2026-09-23 |
| `20260923_ingest_idempotency_and_liveness.sql` | `ingest_logs` 新增 `sent_at` / `message_id` + 唯一索引；`ingest_endpoints.last_received_at` 存活时间 | 2026-09-23 |
| `20260923_ingest_senders.sql` | 远程发送端识别（首次特征 + 配对绑定） | 2026-09-23 |
| `20260923_rbac_separation.sql` | 三权分立角色集；把 `users.role='admin'` 升级为 `sys_admin` | 2026-09-23 |
| `20260924_role_permissions.sql` | `role_permissions` 表：角色 → 权限点矩阵，含默认五行 | 2026-09-24 |
| `20260924_scheduler_observability.sql` | `rule_execution_logs` 新增 `duration_ms` / `triggered_by`；把 `scheduler_*` 挪到 `runtime` 分组（不进系统设置页） | 2026-09-24 |
| `20260929_metric_rules.sql` | `rules` 新增 `source_type` / `metric_config`；`rule_metric_states` 持续状态表（指标阈值规则的计时器） | 2026-09-29 |
| `20261219_security_hardening.sql` | 安全加固：`users.must_change_password`（初始管理员强制改密）、`ingest_endpoints`/`remote_hosts` token 列扩宽+存量明文哈希、`metrics_token` 哈希、`role_permissions` 补新权限点、TLS 校验默认行 | 2026-12-19 |
| `20261219_alert_outbox_indexes.sql` | `alerts` 处置闭环五列（`assignee` / `due_at` / `resolved_by` / `resolved_at` / `resolution_reason`）；`notification_outbox` 表（通知异步发送+重试）；`rule_execution_logs (rule_id, executed_at)` 复合索引 | 2026-12-19 |
| `20261229_auto_block_blocklist.sql` | `blocklist` 表：自动封堵台账（Cloudflare/GCP 两途径，含到期/失败状态）；配置项不预置、页面首次保存创建 | 2026-12-29 |
| `20261229_blocklist_domain.sql` | `blocklist` 加 `domain` 列：攻击域名，CF 按此路由到对应域名 Zone 安全规则封堵；旧行空、解封按 external_ref 兼容 | 2026-12-29 |
| `20261230_scheduled_report.sql` | `inspection_reports` 加 `source/schedule_period/delivery_status/delivery_detail`：定时报告来源、周期与发送结果 | 2026-12-30 |
| `20261230_whitelist_assets.sql` | `whitelist_entries` 封堵白名单 + `domain_assets` 域名资产两表；旧白名单页面一键迁移、读取兼容 | 2026-12-30 |
| `20261230_security_review_auth_remote.sql` | 安全评审 P1：`ingest_endpoints` 加 `allow_anonymous`（兼容模式）/`allowed_ips`（源 IP 白名单），首次执行把存量接口标兼容不直接断供；`user_sessions` 表（refresh token jti 落库，支持轮换/撤销）；`blocklist` 回查字段（last_checked_at/verify_status/verify_error）+ active_key 生成列唯一约束（同 IP+渠道只一条 active/pending，上线前先清重复行） | 2026-12-30 |
| `mysql_init_dashboard.sql`（`docs/`） | 首次建库的完整初始化 SQL：25 张表，已合并上表全部迁移的结构变更并与 `backend/app/models/*.py` 逐列核对一致，全新库只跑这一份即可；存量库不要重跑，走上表迁移 | 历史 |

## 执行方式

### 单体容器（推荐）

```bash
./scripts/deploy.sh migrate      # 跑 backend/migrations/ 下所有 .sql，全部幂等
```

### Docker Compose

```bash
docker compose exec -T mysql mysql -u"$MYSQL_USER" -p"$MYSQL_PASSWORD" security_dashboard \
  < backend/migrations/<文件名>.sql
```

### 手工部署

```bash
mysql -u<user> -p<pass> security_dashboard < backend/migrations/<文件名>.sql
```

> **注意**：`20260922_ingest_endpoint_token.sql` 末尾会 `SELECT` 出每个 ingest
> 端点的 `token`，方便拷进发送端的 `X-Ingest-Token` 请求头。这在部署日志里会
> 留下明文 —— 跑完记得确认日志去向。也可以之后在**远程端点管理**页面调用
> `POST /api/remote/endpoints/{id}/rotate-token` 换新 token（旧 token 立即失效）。

## Alembic 流程

```bash
cd backend
# 1. 改完 app/models/ 后生成迁移（人工检查生成的 upgrade/downgrade 再提交）
alembic revision --autogenerate -m "describe change"
# 2. 本地验证可逆性
alembic upgrade head && alembic downgrade -1 && alembic upgrade head
# 3. 部署：先迁移，再启动/重启服务
alembic upgrade head
# 4. 升级后核对结构（缺表/缺列/类型/索引）
mysql -u<user> -p<pass> security_dashboard < ../scripts/check_mysql_schema.sql
```

存量库首次接入 Alembic 时二选一：要么先把登记表里的 SQL 迁移全部执行
并体检通过，再 `alembic stamp head` 标记基线；要么直接
`alembic upgrade head` —— 基线迁移幂等补齐缺失表/列/索引并执行与两个
20261219 SQL 等价的数据步骤（token 哈希、权限补入、TLS 种子）。
两条路不要叠加执行。

约定：

1. 模型变更必须伴随迁移文件，同一个 PR 里提交；评审时检查（CI 暂未启用）。
2. 迁移默认可空或有回填，给已有行补列时写 `UPDATE ... WHERE ... IS NULL`。
3. `downgrade` 必须能跑（删列类操作在 downgrade 里注明数据不可恢复）。
4. 同步更新 `scripts/check_mysql_schema.sql` 的 `_sc_expect`
   （新复合索引登记到 `_sc_expect_index`）与 `docs/mysql_init_dashboard.sql` 基线。


## 2026-12-30 安全评审的兼容与部署说明

- **远程接收**：新建接口默认严格模式，必须带 `X-Ingest-Token`
  （创建时生成、只展示一次）。迁移首次执行时把当时已存在的接口
  统一标为兼容模式（`allow_anonymous=1`，旧语义下 token 对所有
  接口都是可选的），不直接断供；重复跑迁移不会误标之后新建的
  严格接口。兼容模式可在接口管理页配源 IP 白名单（IP/CIDR，
  仅约束无 token 推送，带正确 token 不受限），源端改好后逐个
  关闭兼容模式。带错误 token 任何模式都拒。限流按接口+来源 IP。
- **Refresh Token**：`user_sessions` 落 jti，一次性轮换（旧 token
  用后失效）；登出撤销当前会话，改密撤销全部旧会话并给当前设备
  重签，管理员可在用户管理页踢出指定用户全部会话
  （`POST /api/auth/users/{id}/revoke-sessions`，`manage_accounts`）。
  **存量 refresh token 无会话行，刷新时拒绝并要求重新登录，不设
  宽限期**；access token 不受影响，用户感知是下次续期时重登一次。
  管理员在用户管理里重置密码（settings.py）后，旧 refresh 在下次
  刷新时因 `must_change_password` 闸被全部撤销；需要立即断
  access 时请同时禁用账号。
- **Cookie / 加密密钥**：`COOKIE_SECURE` 代码与 `.env.example`
  生产默认均为开（HTTPS 或 Cloudflare/Nginx TLS 终止都应开）；
  存量纯 HTTP 部署升级后若登录不上，在 `.env` 显式置
  `COOKIE_SECURE=0`（启动会警告）并尽快上 HTTPS。
  `SECRET_ENCRYPTION_KEY` 未单独配置时启动打警告、不阻断；
  存量部署首次单独配置时先设为与当前 `SECRET_KEY` 相同的值
  （派生结果不变、存量密文可继续解），之后轮换 `SECRET_KEY`
  不再影响密文；直接换全新值会使存量密文不可解。全新部署直接
  `openssl rand -hex 32` 生成并备份。
- **调度器单实例锁**：`run_scheduler.py` 启动先抢锁（MySQL
  `GET_LOCK` 跨机互斥；SQLite 用文件锁，路径可用
  `SCHEDULER_LOCK_FILE` 指定），抢不到的实例待机不跑 job，
  主实例退出后自动接管。单实例行为不变。
