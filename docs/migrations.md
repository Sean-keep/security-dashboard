# 数据库迁移

部署实际执行的迁移是 `backend/migrations/` 下的幂等 SQL 脚本
（部署脚本按文件名序全量重跑），全新库用
`docs/mysql_init_dashboard.sql` 建表。**Alembic 基线停在
2026-12-19 快照，与当前模型已脱节**（此后模型变更都走 SQL
迁移、没有新增 Alembic revision）：`alembic upgrade head`
补不齐当前结构，**不能**代替 SQL 迁移部署；它只保留作历史
基线，存量库跑完 SQL 迁移+体检通过后可 `alembic stamp head`
标记。后续若要启用 Alembic，先按当前模型重做基线再切换，
不要两条路叠加执行。两者关系：

- **新变更**：改模型 → 写幂等 SQL 迁移（登记到下表）→ 同步
  `docs/mysql_init_dashboard.sql` 与 `scripts/check_mysql_schema.sql`
  （一致性有自动比对测试守卫）→ 部署脚本重跑迁移后启动服务。
- **存量 SQL 脚本**：部署路径本体。已部署的库按登记表逐个确认
  执行过；全新库用初始化 SQL 建表（已合并全部迁移的结构变更，
  含 `user_sessions` 整表与 `blocklist.active_key` 生成列），
  部署脚本仍会幂等重跑一遍迁移作兜底。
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
   **顺序守卫**：部署按文件名序执行，ALTER 型迁移若排在建表
   迁移之前（如 `20261230_asset_auto_discover.sql` 先于建
   `domain_assets` 的 `20261230_whitelist_assets.sql`），必须
   先 `CREATE TABLE IF NOT EXISTS`（当前完整结构）再 ALTER，
   否则跨版本升级、后端还没启动过时部署直接中止。加唯一键
   前先预检清理存量重复行（见 `20261230_security_review_auth_remote.sql`
   的 active_key 去重），不要让 ALTER 在部署中途失败。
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
| `20261230_asset_auto_discover.sql` | `domain_assets` 加 `source`/`confirmed`：攻击域名自动识别进资产，待确认只告警不自动封。文件头先按完整结构建表守卫（排在建表的 whitelist_assets 之前，跨版本升级不爆） | 2026-12-30 |
| `20261230_whitelist_assets.sql` | `whitelist_entries` 封堵白名单 + `domain_assets` 域名资产两表；旧白名单页面一键迁移、读取兼容 | 2026-12-30 |
| `20261230_scheduled_report.sql` | `inspection_reports` 加 `source/schedule_period/delivery_status/delivery_detail`：定时报告来源、周期与发送结果 | 2026-12-30 |
| `20261230_threat_score_indexes.sql` | 资产威胁评分（风险参考分）批量聚合索引：`addresses (domain, end_time)`、`blocklist (domain, status)`；评分口径为台账近7天近似归属、非逐事件精确统计，不建事件聚合表的取舍见脚本头注释 | 2026-12-30 |
| `20261231_inspection_report_unique.sql` | `inspection_reports` 加 `UNIQUE(report_date, created_by)`：先回填 `created_by` NULL、清理同日同人重复历史（保留 id 最大一条）再加键，防并发双生成出两份报告；保存处撞键回退更新 | 2026-12-31 |
| `20261231_scheduled_report_heartbeat.sql` | `scheduled_report_runs` 加 `heartbeat_at`：定时报告执行心跳，回收只看心跳失效/超最大运行时间，心跳新鲜不回收 | 2026-12-31 |
| `20261231_address_domains.sql` | `address_domains` 攻击 IP↔域名一对多关联表 + 存量 `addresses.domain` 回填：CF 逐域名封堵、地址列表显示全部域名 | 2026-12-31 |
| `20261231_blocklist_external_ref_text.sql` | `blocklist.external_ref` VARCHAR(256) 改 TEXT：脚本渠道 ref 含 500 字输出摘要全长约 570 字，严格模式落账失败；幂等守卫已是 TEXT 跳过 | 2026-12-31 |
| `20261231_asset_level.sql` | `domain_assets` 加 `asset_level` VARCHAR(8) 默认 S3：评分目标资产重要性 S1-S5（Threat Score V3.0 独立计分 S1=5..S5=1） | 2026-12-31 |
| `20261231_login_log_user_agent.sql` | `operation_logs` 加 `user_agent` VARCHAR(512) + 账号/IP/结果索引：日志中心登录记录显示客户端并按账号/IP/结果筛选 | 2026-12-31 |
| `20270101_alert_active_fingerprint_unique.sql` | `alerts` 加生成列 `active_fingerprint` + 唯一键：同 fingerprint 只许一条 pending/confirmed，存量重复未关闭行先合并计数、其余置 resolved 留痕，防并发/重试重复告警（评审 P1-12） | 2027-01-01 |
| `20270101_block_batch_jobs.sql` | `block_batch_jobs` 表：批量封堵异步任务（进度/逐条结果/幂等键/取消），同步批量改后台执行防 Nginx 超时丢结果 | 2027-01-01 |
| `20270101_block_batch_jobs_lease.sql` | `block_batch_jobs` 加 `worker_token/generation/lease_expires_at`：批量任务 lease 心跳、恢复清扫重排队与旧 worker fencing（晚评审 P1-7/8） | 2027-01-01 |
| `20270101_address_domain_daily.sql` | `address_domain_daily` 逐日逐域名计数表：评分归属只认当日行、全时累计不再当权重，多域名总数写入均分拆分；存量不回填，无逐日行历史日均分 | 2027-01-01 |
| `20270101_night_batch2_counting.sql` | `count_watermarks` 表（计数水位按规则/窗口隔离）+ `alerts.telegram_pending`（TG 入队失败/超上限待补推标记，夜评 P1-8/12） | 2027-01-01 |
| `mysql_init_dashboard.sql`（`docs/`） | 首次建库的完整初始化 SQL：29 张表，已合并上表全部迁移的结构变更并与 `backend/app/models/*.py` 逐列核对一致，全新库建表只跑这一份（不种管理员，初始管理员另跑 `backend/scripts/create_initial_admin.py` 随机口令创建）；存量库不要重跑，走上表迁移 | 历史 |

## 执行方式

### 单体容器（推荐）

```bash
./scripts/deploy.sh migrate      # 跑 backend/migrations/ 下所有 .sql，全部幂等
```

### Docker Compose

`docker compose up` 时 one-shot `init` 服务会自动全量重跑
`backend/migrations/` 下的幂等迁移（建表/建管理员之后，
`scripts/run_migrations.py` 执行，迁移目录只读挂载自当前
checkout），升级不用再手工逐个灌 SQL；迁移失败 init 非零
退出、backend 不启动，不会缺列还表面健康（评审 P1-17）。
手工补跑单个迁移仍可用：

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

## Alembic 流程（当前未启用部署，见文件头）

> 基线是 2026-12-19 快照，`alembic upgrade head` 补不齐当前
> 结构。下面流程仅供将来按当前模型重做基线、正式启用时参考；
> 现在部署一律走 SQL 迁移，不要用 upgrade head 代替。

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

存量库标记 Alembic 基线：先把登记表里的 SQL 迁移全部执行
并体检通过，再 `alembic stamp head`。不要直接
`alembic upgrade head` 部署——基线只等价于两个 20261219 SQL
（token 哈希、权限补入、TLS 种子），补不齐此后的表/列。

约定：

1. 模型变更必须伴随迁移文件，同一个 PR 里提交；评审时检查（CI 暂未启用）。
2. 迁移默认可空或有回填，给已有行补列时写 `UPDATE ... WHERE ... IS NULL`。
3. `downgrade` 必须能跑（删列类操作在 downgrade 里注明数据不可恢复）。
4. 同步更新 `scripts/check_mysql_schema.sql` 的 `_sc_expect`
   （新复合索引登记到 `_sc_expect_index`）与 `docs/mysql_init_dashboard.sql` 基线。
