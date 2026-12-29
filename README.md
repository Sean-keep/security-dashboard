# Security Dashboard V2

安全监控平台 —— FastAPI + Vue 3 + MySQL + Elasticsearch。

主要作用是**写巡检报告**：把 ES 里的攻击日志、脚本执行结果、远程端上报的数据聚成可交付的报告（`.doc` / TXT；`.doc` 实为 HTML 内容改扩展名，Word/WPS 可直接打开，**不是真 .docx**，见「巡检报告」说明）。

支持两种部署方式：**Docker（推荐）** 和 **手动部署**。

## 目录

- [技术栈](#技术栈)
- [功能模块](#功能模块)
- [三权分立](#三权分立)
- [调度器架构](#调度器架构)
- [快速启动（Docker）](#快速启动docker推荐)
- [手动部署](#手动部署不使用-docker)
- [数据库迁移](#数据库迁移)
- [库表结构体检](#库表结构体检)
- [依赖管理](#依赖管理)
- [测试](#测试)
- [监控接入](#监控接入metrics)
- [初始账号](#初始账号)
- [告警规则说明](#告警规则说明)

## 技术栈

| 层级 | 技术 |
|------|------|
| 前端 | Vue 3 + Vite + Element Plus + ECharts + Pinia |
| 后端 | FastAPI + SQLAlchemy 2.0 + Pydantic v2 |
| 调度 | APScheduler 3.11（独立进程） |
| 存储 | MySQL 8（业务数据）+ Elasticsearch 8（原始日志） |
| 部署 | Docker / Docker Compose + Nginx |

### 前置：日志范式化

ES 里的日志需要先范式化。当前用 logstash，nginx 日志的 grok 配置：

```grok
match => [
  "message", '(?<src_ip>[0-9a-fA-F:.]+) - - \[(?<log_time>\S+) \+0530\] "(?<request_method>\S+)\s(?<request_url>\S+)\s\S+\s(?<request_status>\d+)\s(?<request_leng>\d+).*',
  "message", '(?<log_time>\S+\s\S+)\s\[(?<log_level>\S+)\]\s(?<pid>\S+)\:\s\S+\s(?<error_msg>.*)\sclient\:\s(?<src_ip>[0-9a-fA-F:.]+),\sserver\:\s(?<server_name>\S+),\srequest\:\s(?<request>.*),\shost:.*'
]
```

## 功能模块

### 业务

| 模块 | 说明 |
|------|------|
| **仪表盘** | 告警概览、趋势、Top 攻击 IP |
| **原始日志** | Kibana 风格的 ES 查询界面：索引/字段/时间范围/查询语句/结果表格。每页 50 条，最多翻看最近 1000 条，**命中数照实报 ES 总数** |
| **地址列表** | 攻击 IP 台账，自动查询归属地，可一键封禁 |
| **告警管理** | 模板渲染、去重（指纹 + 冷却窗口）、危险等级自动升降、**CSV 导出**、批量处理、**处置闭环**（负责人 `assignee` / 截止 `due_at` / 解决人 `resolved_by` / 解决时间 `resolved_at` / 解决原因 `resolution_reason`，列表可指派、解决时填原因、逾期红字）。状态分五种，系统关的单记 `auto_resolved`，与人工「已解决」分开 |
| **规则管理** | 两种规则类型：**日志规则**（多阶段聚合、跨索引关联、AND/OR/NOT 条件树）与**指标阈值规则**（PromQL + 阈值 + 持续时长，见下）。告警趋势火花线、**Telegram 推送**（可先发测试消息） |
| **调度中心** | 调度器健康条、任务清单、近 24h 执行时间线、漏跑/失败统计、立即执行 |
| **脚本执行** | 自定义巡检脚本，带超时与内存闸门。**默认关闭**，可在系统设置 → 安全设置里开关（即时生效、变更记审计；页面未设置时以 `.env` 的 `ENABLE_SCRIPT_EXECUTION` 为默认值）；执行 / 管理 / 封禁是三个独立权限点 `execute_scripts` / `manage_scripts` / `block_ip`；pip 安装只允许 `PIP_ALLOWED_PACKAGES` 白名单内的包 |
| **巡检报告** | 按日期生成 `.doc` / TXT 报告，含 Top 攻击、服务器指标、脚本结果。`.doc` 是 HTML 内容改扩展名（`application/msword`），Word/WPS 能打开排版，但不是真 `.docx`（OOXML）；真 docx 列为剩余项 |
| **远程接收** | 开放端口接收远程端上报的数据（供日报取数），支持多端点、幂等去重、配对绑定 |
| **系统监控** | Grafana + Prometheus 指标展示（需配置数据源）。首次打开约 1.8s，30s 内再看秒开 |

### 系统设置

| 面板 | 说明 |
|------|------|
| **用户管理** | 建号 / 禁用 / 重置密码；**不含改角色**（改角色归授权） |
| **权限管理** | 角色 → 权限点矩阵，可勾选分配；三条底线硬校验（见下） |
| **界面管理** | 主题、主色、表格密度、侧边栏默认折叠、站点标题（全站一套） |
| **连接设置** | ES / MySQL / Grafana 连接配置与连通性测试 |
| **安全设置** | 登录锁定策略、VirusTotal 密钥、数据保留天数、Metrics 令牌 |
| **日志中心** | 登录日志 + 操作日志，支持筛选 |

### 主动作配置

规则触发后可配置：

- **写入 MySQL** — 落到地址列表
- **创建告警** — 模板渲染 `{src_ip}` / `{stage1.count}` 等占位符；条件满足时自动升危
- **推送到 Telegram** — 按规则独立配置 bot_token / chat_id；单次最多 20 条防刷屏。通知走 **outbox**：先落 `notification_outbox` 表再异步发送、失败按退避重试，最终失败留痕（`status=failed` + `last_error`），同步链路里不再丢通知

## 三权分立

权限模型按等保「三权分立」划分。三个**特权点**互斥：

| 权限点 | 含义 | 在任角色（默认） |
|--------|------|------------------|
| `manage_accounts` | 账号管理（建号/禁用/重置密码） | 系统管理员 `sys_admin` |
| `manage_authz` | 授权管理（改角色、改权限矩阵） | 安全管理员 `sec_admin` |
| `audit` | 审计（日志中心） | 审计管理员 `audit_admin` |

非特权点可自由分配：`manage_system`（系统配置）、`operate`（业务操作），以及
2026-12-19 从前两者中拆出的三个高风险点 —— 脚本与封禁不再搭业务操作的便车：

| 权限点 | 含义 |
|--------|------|
| `execute_scripts` | 脚本执行（执行已保存的巡检脚本） |
| `manage_scripts` | 脚本管理（脚本增删改、临时代码 adhoc 执行、pip 安装/卸载，受白名单约束） |
| `block_ip` | 封禁 IP（单条与批量封堵） |

默认矩阵（可在权限管理页勾选调整）：

| 角色 | 账号 | 授权 | 审计 | 系统配置 | 业务操作 | 脚本执行 | 脚本管理 | 封禁 IP |
|------|:----:|:----:|:----:|:--------:|:--------:|:--------:|:--------:|:--------:|
| `sys_admin` 系统管理员 | ✅ | — | — | ✅ | ✅ | ✅ | ✅ | ✅ |
| `sec_admin` 安全管理员 | — | ✅ | — | — | ✅ | ✅ | — | — |
| `audit_admin` 审计管理员 | — | — | ✅ | — | — | — | — | — |
| `operator` 业务操作员 | — | — | — | — | ✅ | — | — | — |
| `viewer` 只读用户 | — | — | — | — | — | — | — | — |

前端按权限点禁用对应按钮（脚本页、地址列表封禁），但那只是提示 ——
真正的拦截在后端，无权限调用接口直接 403。

矩阵本身可在**权限管理**页勾选调整（`manage_accounts` 或 `manage_authz` 持有者均可），但三条底线由 `validate_role_matrix` 硬校验，勾也踩不过去：

1. **三权互斥** — 一个角色不能同时握两项三权
2. **三权独占** — 每项三权只认一个在任角色
3. **三权必须有人接** — 每项三权至少有一个角色持有（否则平台锁死）

另有两条账号护栏：不能删除/禁用/改自己的角色；不能把最后一个在任系统管理员撤掉。

> 旧库里的 `admin` 角色在启动时会被自动升级为 `sys_admin`（`_migrate_legacy_roles`）。

## 调度器架构

**两个进程**：uvicorn（Web）+ `run_scheduler.py`（调度器）。APScheduler 用内存 JobStore，两个进程够不着对方的 job，所以**不引 IPC，改成对账**：

```
rules.py 改规则  →  置 scheduler_dirty = 1（system_config）
run_scheduler.py →  每 5 秒看一眼脏位，有就 reconcile
                 →  每 60 秒兜底全量对账一次 + 写进程心跳
```

几个必须知道的约定：

- **对账时不能无脑重加 job** —— `IntervalTrigger` 一被 replace 就把起算点重置，每分钟 reconcile 一次的话定时规则永远不会触发。`_job_specs` 记着调度参数指纹，没变就不碰。
- **双心跳** —— `scheduler_heartbeat` 是「主循环还在转」，`scheduler_last_activity` 是「最近一次真正跑完的任务」。只看前者会漏掉线程池卡死（绿灯骗人）。
- **漏跑留痕** —— `misfire_grace_time` 一过 / `max_instances=1` 丢弃，都会写一条 `status='missed'` 的执行日志。以前这两件事什么都不留。
- **执行只有一条路径** —— `app/services/rule_runner.py:run_rule()`，手动执行和定时执行都调它，只有 `triggered_by` 标记不同。
- **调度参数保存即校验** —— 非法 cron / 周期在保存时就被 400 拒绝，界面上有实时预览（`POST /api/rules/schedule-preview`，与保存校验同一条代码路径）。

## 快速启动（Docker，推荐）

Ubuntu 22.04 / 24.04 服务器可直接一键部署（裸机安装，不使用容器：
apt 装 MySQL/Python/Node/Nginx、生成密钥、systemd 托管后端与调度器、
首次初始化 / 升级备份+迁移、健康检查，幂等可重复跑）：

```bash
git clone https://github.com/Sean-keep/security-dashboard.git
cd security-dashboard
sudo bash scripts/deploy-ubuntu.sh            # 前端走 80 端口
sudo HTTP_PORT=8880 bash scripts/deploy-ubuntu.sh   # 或自定义端口
# 已有外部 MySQL（不装本机 MySQL；库须事先建好，账号须有建表/改表权限）：
sudo MYSQL_HOST=10.0.0.5 MYSQL_PORT=3306 MYSQL_USER=secapp \
  MYSQL_PASSWORD=xxx MYSQL_DATABASE=security_dashboard \
  bash scripts/deploy-ubuntu.sh
```

首次部署后用初始账号 `admin` / `ChangeMe2026` 登录（强制改密）。
可选参数（ES 连接、对外地址、防火墙等）见脚本文件头。

手动部署：

```bash
# 1. 配置环境变量
cp backend/.env.example .env
#    编辑 .env，填入所有必填密钥（SECRET_KEY / JWT_SECRET_KEY /
#    MYSQL_PASSWORD / MYSQL_ROOT_PASSWORD / ES_PASSWORD）

# 2. 启动容器栈（mysql + backend + frontend）
docker compose up -d

# 3. 初始化业务表（首次）
docker compose exec backend python scripts/create_scripts_table.py

# 4. 访问
open http://localhost
```

compose 起的是三个独立容器：`sec-mysql` / `sec-backend` / `sec-frontend`。调度器在 `sec-backend` 内与 Web 并行启动，无需额外配置。

> 另有单体容器部署方式（`security-dashboard-v2`：ubuntu:22.04 + mysqld + nginx + uvicorn + run_scheduler 四合一），用 `./scripts/deploy.sh [backend|frontend|migrate|all]` 增量同步代码。详见脚本文件头的踩坑记录。

### 环境变量

完整列表见 **[backend/.env.example](backend/.env.example)**。几个容易踩的：

| 变量 | 说明 |
|------|------|
| `ALLOW_INSECURE_DEFAULTS` | **生产必须 0**。置 1 允许占位密钥通过启动校验，等于公开 JWT 签名密钥 |
| `MYSQL_HOST` | compose 下必须是服务名 `mysql`，不是 `localhost` |
| `MYSQL_PASSWORD` | 留空会让后端**静默改用 SQLite**（`backend/data/security.db`），表现为连的 MySQL 看不到数据、登录 401 |
| `TRUSTED_PROXY_HEADERS` | 仅在 API 前有可信 nginx 时置 1 |
| `COOKIE_SECURE` | 仅 HTTPS 部署置 1 |
| `ES_VERIFY_CERTS` | **默认开启校验**（`true`）。内网自签证书请配 CA 证书；确需关闭须显式置 `false` 并知悉中间人风险（Grafana 连接同理，`grafana_verify_certs` 默认校验） |
| `ENABLE_SCRIPT_EXECUTION` | 脚本执行开关的**默认值**（默认 `false`）。日常开关在系统设置 → 安全设置里操作（需 `manage_system` 权限，即时生效、变更记审计），页面设置优先于此值；从没在页面上动过开关时才以此为准。脚本执行是任意代码执行面，开启时配合 `execute_scripts` / `manage_scripts` 权限点收紧授权 |
| `PIP_ALLOWED_PACKAGES` | pip 安装白名单（逗号分隔包名）。不在名单内的包一律拒绝安装；为空表示不允许装任何包 |
| `SECRET_ENCRYPTION_KEY` | 密钥加密主密钥（AES-GCM，`enc:v1:` 前缀，`cryptography`）。ES/Grafana/Telegram 等需主动调用的凭据加密落库；只需校验的 token（ingest/remote/metrics）哈希存储（`sha256:` 前缀）。主密钥只放环境变量/KMS，**不进数据库、不进 git**；丢失主密钥等于已加密凭据不可恢复 |

验证后端实际连的库：

```bash
cd backend && python -c "from app.core.config import settings; print(settings.USE_SQLITE, settings.database_url)"
# 期望：False mysql+pymysql://...
```

## 手动部署（不使用 Docker）

### 环境要求

| 组件 | 版本 |
|------|------|
| Python | ≥ 3.11 |
| Node.js | ≥ 18 |
| MySQL | ≥ 8.0（5.7 也可，需调整字符集） |
| Elasticsearch | 8.x（外部服务） |

### 1. 初始化数据库

```sql
CREATE DATABASE security_dashboard DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'your_mysql_user'@'%' IDENTIFIED BY 'your_password';
GRANT ALL PRIVILEGES ON security_dashboard.* TO 'your_mysql_user'@'%';
FLUSH PRIVILEGES;

-- 建表 + 默认配置 + 初始管理员
SOURCE docs/mysql_init_dashboard.sql;
```

### 2. 后端

```bash
cd backend
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\Activate.ps1
pip install -r requirements.txt

cp ../backend/.env.example .env   # 填入真实值
python scripts/create_scripts_table.py

# Web 服务（生产建议交给 systemd）
uvicorn app.main:app --host 0.0.0.0 --port 5000 --workers 1

# 调度器是独立进程，需另起
python run_scheduler.py
```

> ⚠️ 两个进程缺一不起：只起 uvicorn 时规则永远不会自动执行；只起 `run_scheduler.py` 时没有 API。

### 3. 前端

```bash
cd frontend
npm ci           # 按 package-lock.json 复现安装
npm run dev      # 开发，http://localhost:3000（vite.config.js 配置）
npm run build    # 生产，产物在 dist/
```

### 4. Nginx

```nginx
server {
    listen 80;
    server_name _;
    root /usr/share/nginx/html;   # dist 内容
    index index.html;

    # Vue Router 是 hash 模式，这条兜底对直达/刷新非根路径仍有用
    location / {
        try_files $uri $uri/ /index.html;
    }

    location /api/ {
        proxy_pass http://127.0.0.1:5000/api/;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        # 这两行对 PUT/POST 至关重要，不可省略 —— 否则地址编辑会被 422 拒绝
        proxy_set_header Content-Type $content_type;
        proxy_set_header Content-Length $content_length;
    }

    # 可选：Prometheus 抓取入口
    location /metrics {
        proxy_pass http://127.0.0.1:5000/metrics;
    }
}
```

### 5. systemd

**Web** — `/etc/systemd/system/sec-backend.service`

```ini
[Unit]
Description=Security Dashboard Backend
After=network.target mysql.service

[Service]
Type=simple
User=www-data
WorkingDirectory=/opt/security-dashboard/backend
EnvironmentFile=/opt/security-dashboard/backend/.env
ExecStart=/opt/security-dashboard/backend/venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 5000 --workers 1
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

**调度器** — `/etc/systemd/system/sec-scheduler.service`

```ini
[Unit]
Description=Security Dashboard Scheduler
After=network.target

[Service]
Type=simple
User=www-data
WorkingDirectory=/opt/security-dashboard/backend
EnvironmentFile=/opt/security-dashboard/backend/.env
ExecStart=/opt/security-dashboard/backend/venv/bin/python run_scheduler.py
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now sec-backend sec-scheduler
```

`run_scheduler.py` 已处理 SIGTERM（会调 `scheduler_service.stop()` 收线程池）。

## 项目结构

```
security-dashboard/
├── backend/
│   ├── app/
│   │   ├── api/            # 路由（rules / alerts / addresses / inspect / remote / ...）
│   │   ├── core/           # config、权限矩阵（permissions.py）、密码策略
│   │   ├── models/         # SQLAlchemy 模型
│   │   ├── schemas/        # Pydantic schema
│   │   ├── services/       # rule_runner / rule_executor / scheduler_service / es_service
│   │   │                   # metrics_service / metric_rule_engine（指标阈值规则）
│   │   └── utils/          # 时区等
│   ├── migrations/         # 幂等 SQL 迁移（见 docs/migrations.md）
│   ├── scripts/            # 初始化脚本
│   ├── tests/              # pytest 回归（497 项）
│   ├── .env.example        # 环境变量模板
│   └── run_scheduler.py    # 独立调度器进程
├── frontend/
│   └── src/
│       ├── views/          # 页面组件
│       ├── components/     # 布局与共用组件
│       ├── api/            # axios 封装与接口定义
│       ├── store/          # Pinia（user / ui）
│       ├── config/         # 角色标签等展示用常量
│       └── router/         # 路由（hash 模式）
├── docs/                   # 设计文档、迁移说明、基线 SQL
├── scripts/
│   ├── deploy.sh           # 增量同步进单体容器
│   └── check_mysql_schema.sql  # 库表结构体检（缺表/缺列/类型不符）
└── docker-compose.yml
```

## 数据库迁移

2026-12-19 起模型变更走 **Alembic**；`backend/migrations/` 下的幂等 SQL 是
存量迁移与兜底，登记在 **[docs/migrations.md](docs/migrations.md)**。
`Base.metadata.create_all()` 只补缺失的表、**不给已有表补列**，不能代替迁移。

```bash
cd backend
# 改完模型生成迁移（人工检查 upgrade/downgrade 后提交）
alembic revision --autogenerate -m "describe change"
# 部署：先迁移，再启动服务；升级后跑结构体检核对
alembic upgrade head
```

存量库首次接入 Alembic 二选一：先执行登记表里的 SQL 迁移
（含 `20261219_security_hardening.sql`、`20261219_alert_outbox_indexes.sql`）
并体检通过，再 `alembic stamp head`；或直接 `alembic upgrade head`
（基线幂等补齐缺失结构并执行等价数据步骤）。两条路覆盖同一结构，
**不要叠加执行**。

```bash
# 存量 SQL 迁移（单体容器 / compose）
./scripts/deploy.sh migrate
docker compose exec -T mysql mysql -u"$MYSQL_USER" -p"$MYSQL_PASSWORD" security_dashboard \
  < backend/migrations/<文件名>.sql
```

> **给模型加字段时的四步**（漏迁移就是「表在、列没了」）：
> 1. 改 `app/models/` 下的模型；
> 2. 生成 Alembic 迁移并验证 `upgrade → downgrade -1 → upgrade` 可逆；
> 3. 在 `scripts/check_mysql_schema.sql` 的 `_sc_expect` 里补一行（新复合索引登记 `_sc_expect_index`），同步 `docs/mysql_init_dashboard.sql` 基线；
> 4. 旧库升上来后拿[库表结构体检](#库表结构体检)核对一遍。

## 库表结构体检

`scripts/check_mysql_schema.sql` —— 把线上库的真实结构（`information_schema`）跟当前模型快照对一遍，抓**旧版本升上来之后的缺表 / 缺列 / 类型不符**。

```bash
# Docker 单体容器
docker exec -i security-dashboard-v2 sh -c \
  'set -a; . /opt/security-dashboard/backend/.env; set +a; \
   mysql -u"$MYSQL_USER" -p"$MYSQL_PASSWORD" "$MYSQL_DATABASE"' \
  < scripts/check_mysql_schema.sql

# 手动部署 / 任何能连上 MySQL 的机器
cd /opt/security-dashboard
set -a; . backend/.env; set +a
mysql -u"$MYSQL_USER" -p"$MYSQL_PASSWORD" "$MYSQL_DATABASE" \
  < scripts/check_mysql_schema.sql

# 或进 mysql 交互式里 source（路径写绝对路径）
mysql -u<user> -p security_dashboard
mysql> source /opt/security-dashboard/scripts/check_mysql_schema.sql
```

输出六个结果集：

| 结果集 | 含义 |
|--------|------|
| ① 缺表 | 整张表没有 |
| ② 缺列 | `create_all()` 补不了，必须 `ALTER` —— **最常见的升级事故** |
| ③ 类型不符 | 老字段类型跟现在对不上（只提示，`MODIFY` 会动已有数据） |
| ④ 补齐脚本 | 按「先建表 → 再加列 → 补索引 → 最后改类型」排好序，可直接拷去执行 |
| ⑤ 结论 | 四个数字全是 0 就说明结构对得上 |
| ⑥ 缺索引 | 登记的复合索引不存在（如 `rule_execution_logs (rule_id, executed_at)`） |

**安全性**：纯 SQL。业务表只通过 `information_schema` 读**结构元数据**，不读不改业务数据；写操作只落在 `_sc_*` 中间表上，跑完自删。账号需要该库的 `CREATE` / `DROP` 权限（README 那种 `GRANT ALL PRIVILEGES ON security_dashboard.*` 的账号没问题）。

**维护**：模型加了字段就在 `_sc_expect` 里补一行，共 6 列：

```sql
(表名, 列名, MySQL类型, 类型族, 是否NOT NULL, 是否主键)
-- 例：('rule_execution_logs','duration_ms','INT','int',0,0)
```

类型族只用于比对，取值 `int` / `bool` / `float` / `str` / `text` / `datetime` / `date` / `time` / `json` / `blob`。刻意不比类型字符串 —— `BOOL` 在 MySQL 里是 `tinyint(1)`，`MEDIUMTEXT` / `TEXT` 都算 `text`。

## 依赖管理

单一来源策略：**`backend/pyproject.toml` 声明依赖与兼容范围，
`backend/requirements.txt` 是与之对齐的锁定清单**（部署实际安装后者），
`requirements-dev.txt` 与 pyproject 的 `dev` extra 对齐。两处版本必须一致，
不要只改一边。

更新流程：

1. 改 `pyproject.toml` 的版本约束（大版本升级单独 PR，先看上游 breaking changes）；
2. 同步改 `requirements.txt`（锁定到实际验证过的版本）；例外：
   `elasticsearch>=8.11.0,<9.0.0` 保持范围（8.x 客户端兼容宽松、9.x 是破坏性大版本），
   `alembic` / `cryptography` 新引入先用兼容范围，跑稳后再锁定；
3. `passlib[bcrypt]==1.7.4` 与 `bcrypt==4.0.1` 是锁定组合（passlib 1.7.4 与
   bcrypt>=4.1 不兼容），换掉 passlib 前不要动任何一个；
4. 本地跑全量 pytest + 前端 lint/build，全绿再合并（CI 暂未启用，
   合并前靠本地验证；依赖漏洞扫描 pip-audit / npm audit 建议一并手动跑）。

前端依赖以 `frontend/package-lock.json` 为准，`npm ci` 复现安装；
Element Plus 组件/图标与 ECharts 均按需引入（见 `frontend/src/main.js`、
`frontend/src/utils/echarts.js` 注释），新增组件/图表类型时按注释补注册。

## 测试

后端 pytest 回归（497 项）覆盖鉴权、密码策略、三权分立、权限矩阵勾选分配、脚本执行闸门、ingest 令牌、调度参数校验与执行日志留痕、指标阈值状态机（持续时长 / 回落 / 没数据）：

```bash
cd backend
python -m venv .venv && .venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest tests/ -q
```

测试跑在 SQLite 内存库上，不需要 MySQL / Elasticsearch。`conftest.py` 自己设置 `ALLOW_INSECURE_DEFAULTS=1`、`USE_SQLITE=1` 与占位密钥 —— **仅供测试，不要在命令行手动加 `ALLOW_INSECURE_DEFAULTS=1`**。

前端：

```bash
cd frontend
npm run lint    # ESLint
npm run build
```

**CI 暂未启用**：仓库目前没有 GitHub Actions workflow，PR 不会自动跑测试。合并前请按上面命令在本地跑全量 pytest + 前端 lint/build。

## 监控接入（/metrics）

`GET /metrics` 输出 Prometheus 文本格式，**手写实现，不引 `prometheus_client`**。指标只含计数与耗时，不吐规则名 / 查询语句（避免基数爆炸和信息泄露）。

| 指标 | 类型 | 含义 |
|------|------|------|
| `scheduler_up` | gauge | 调度器心跳是否新鲜（1=是） |
| `scheduler_heartbeat_age_seconds` | gauge | 进程心跳距今秒数 |
| `scheduler_last_activity_age_seconds` | gauge | 最近一次任务跑完距今秒数 |
| `scheduler_jobs` | gauge | 已排期任务数（含内置 retention） |
| `scheduler_stale_rules` | gauge | `next_run` 已过期的规则数 |
| `rule_runs_24h{status}` | gauge | 近 24h 执行次数，按 success/error/missed 分 |
| `rule_missed_24h` | gauge | 近 24h 漏跑次数 |
| `rule_last_success_timestamp{rule_id}` | gauge | 最近一次成功执行的时间戳 |
| `rule_last_run_duration_seconds{rule_id}` | gauge | 最近一次执行耗时 |
| `rule_consecutive_failures{rule_id}` | gauge | 连续失败次数 |

**鉴权**：在「系统设置 → 安全设置」填了 `metrics_token` 后，抓取必须用
**请求头**带 token —— `Authorization: Bearer <值>` 或 `X-Metrics-Token: <值>`（否则 401/403，常量时间比较）。
token 不再走 URL 查询参数（会进代理/访问日志）；留空则开放，适合内网抓取。
Prometheus 抓取配置示例：

```yaml
scrape_configs:
  - job_name: security-dashboard
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/security-dashboard-token
    static_configs:
      - targets: ['<host>:5000']
```

## 初始账号

首次初始化的数据库会带一个管理员，初始密码只是**一次性入场券**：

| 字段 | 值 |
|------|-----|
| 账号 | `admin` |
| 初始密码 | `ChangeMe2026` |

> **强制改密**：初始管理员 `must_change_password=1`，首次登录后被拦在
> 改密页（`/change-password`），改密完成前除改密接口外一律 403，旧密码随即失效。
> 管理员在「用户管理」重置他人密码后，对方同样被强制改密。
> 登录与 `GET /auth/me` 返回 `must_change_password`，前端据此跳转并持久化标志，
> 刷新页面也绕不过去；真正的强制在后端。
>
> 密码策略（`app/core/policy.py`）：至少 8 位、同时含字母和数字，拒绝常见弱口令（`admin123`、`12345678`、`changeme` 等）。不满足的密码在建号 / 改密时被直接拒绝并返回具体中文原因。
>
> 只影响**新初始化**的库。已有库的账号和密码哈希不变。
>
> 旧库里角色叫 `admin` 的账号，启动时自动升级为 `sys_admin`。这意味着它会**失去** `audit`（日志中心）和 `manage_authz`（改角色）—— 那两把钥匙按三权分立应分给审计管理员和安全管理员。

## 告警规则说明

规则列表里有两种类型，判定方式不同，动作（创建告警 / 写 MySQL / 推 Telegram）通用：

| 类型 | 判定方式 | 典型用途 |
|------|----------|----------|
| **日志规则** | ES 多阶段聚合查询 | 「5 分钟内同一 IP 的 404 ≥ 50 次」 |
| **指标阈值规则** | Grafana/Prometheus 的 PromQL + 阈值 | 「CPU 持续 5 分钟 > 80%」 |

### 指标阈值规则（PromQL）

填 PromQL + 比较符 + 阈值 + 持续时长，平台每 **60 秒**查一次 Grafana/Prometheus。调度表单对指标规则隐藏 —— 检查粒度是固定的，只问「持续多久」。

```
表达式:  avg(rate(node_cpu_seconds_total{mode!="idle"}[5m])) by (instance) * 100
条件:    > 80
持续:    5 分钟
```

**「持续」不是「均值」**。语义是条件**连续**成立满 N 分钟才告警，中间任何一次掉下阈值就**重新计时**。所以别图省事写成 `avg_over_time(cpu[5m]) > 80` —— 那是「5 分钟均值超 80」，一个尖峰然后掉下去也能触发，语义就不对了。

每条 series **独立计时**。`sum by (le, job, route)` 这种聚合下，同名接口跨服务不会撞进同一条告警（告警的 `src_ip` 由 `job`/`route` 拼出身份）。

#### 没数据就当没数据

「持续 N 分钟」只能由**收到的**观测撑起来。一次检查里某条 series 没取到有效值，这次就等于它没上报：

| 情况 | 处理 |
|------|------|
| **彻底消失**（exporter 挂了 / 实例下线） | 在告警的 → 关掉 + 发「已恢复（数据中断）」，状态行删掉 |
| **没取到值**（还在结果里但是 NaN） | 同上。接口这一分钟没流量时，`histogram_quantile` 对全 0 桶返回的就是 NaN |
| **查询失败**（Grafana 不可达） | **一行状态都不写** —— 既不重置计时，也不关单。连查询都没跑成，谈不上 series 上报了什么 |

执行摘要里会把账写清楚：`收到 262 条 series，47 条有取值，215 条无取值（按没数据处理）`。

> **低流量接口会开了又关**。一分钟只有几个请求的接口，P95 在阈值上下抖，配合「没数据就关」就会反复开关告警。想压掉这个噪音，把流量下限写进表达式：
>
> ```
> histogram_quantile(0.95, sum by (le, route) (rate(http_request_duration_seconds_bucket[5m])))
>   and sum by (le, route) (rate(http_request_duration_seconds_count[5m])) > 0.2
> ```

#### 恢复与告警状态

| 时机 | 动作 |
|------|------|
| 条件回落到阈值以下 | 关告警 + 发「已恢复」 |
| series 没数据了 | 关告警 + 发「已恢复（数据中断）」 |
| 未凑满时长就回落 | **不发**任何通知（本来就没告警过） |

告警状态五种：`pending` / `confirmed`（人工跟进中）/ `resolved`（人工处理完）/ `auto_resolved`（系统自动关）/ `false_positive`。处置闭环字段：`assignee`（负责人）/ `due_at`（截止）/ `resolved_by`（解决人）/ `resolved_at`（解决时间）/ `resolution_reason`（解决原因）—— 人工解决时在界面填写原因，解决人与时间由后端落库；系统自动关记 `auto_resolved`，与人工解决分开统计（MTTR 只算人工那部分）。

#### 从 Grafana 抄表达式要改两处

Grafana 的变量是 Go 模板，平台不吃那套：

| Grafana 写法 | 平台写法 |
|--------------|----------|
| `[$interval]` | `[5m]` / `[1m]` 写死 |
| `job=~"$job"` | 写成 `job="20k_prod_api"`，或干脆去掉这个筛选 |
| `{{$labels.route}}` / `{{ $value }}` | `{route}` / `{value}` |

时间窗口还决定「最近」有多长：`[5m]` 更稳但滞后（和「持续 1 分钟」叠起来等于双重平滑），`[1m]` 更跟手但低流量下 NaN 更多（见上）。

### 日志规则（ES 多阶段聚合）

- **Stage 1** — 时间窗口内聚合（如 5 分钟内同一 IP 的 404 请求 ≥ 50 次）
- **Stage 2** — 跨索引关联分析（取攻击目标域名）
- **Stage 3** — 二次聚合统计

触发后按模板渲染 `{src_ip}`、`{stage1.count}` 等占位符写入告警。

### 过滤条件逻辑运算（日志规则）

```json
{
  "logic": "and",
  "filters": [
    {"field": "src_ip", "operator": "not_equals", "value": "127.0.0.1"},
    {
      "logic": "or",
      "filters": [
        {"field": "status", "operator": "equals", "value": "404"},
        {"field": "status", "operator": "equals", "value": "500"}
      ]
    }
  ]
}
```

运算符：比较（等于/不等于/大于/大于等于/小于/小于等于）、文本（包含/不包含/开头是/结尾是）、存在（存在/不存在）、其他（IN、BETWEEN）。

### 调度方式（日志规则）

| 执行方式 | 取值 | 示例 |
|----------|------|------|
| 手动执行 | `once` | — |
| 周期执行 | `interval` | `5 minutes` / `2 hours` / `1 days` |
| Cron | `cron` | `0 9 * * *`（分 时 日 月 周） |

表单里有实时排期预览；保存前会再校验一次，非法表达式无法存库。

> 指标阈值规则不走这张表 —— 固定 `interval` / `60 seconds`，保存时强制写死。

## 封堵（Cloudflare / GCP / 脚本统一入口）

统一封堵入口：地址列表每行只有一个「封堵」按钮，点开弹窗勾选渠道
（Cloudflare 按攻击域名 / GCP / 脚本，可多选，选脚本时在弹窗内选脚本，
弹窗带出该行 IP 与攻击域名）；告警、封堵台账手动添加是同一弹窗形态。
规则动作「封堵源 IP」同样三渠道可多选，封堵方式二选一：

- **手动确认**（表单默认，更安全）：命中只在「封堵台账」生成待确认记录，
  人工点「确认封堵」才真正执行，也可驳回留痕。
- **自动封堵**：命中立即封。Telegram 通知会附带封堵结果。

Cloudflare/GCP 总开关在 **系统设置 → 安全设置 → 自动封堵**，默认关闭：
开关关时 CF/GCP 自动模式不执行、手动确认会被拒。脚本渠道受脚本执行
开关控制（页面入口另需 block_ip 权限）。三渠道都进同一封堵台账
（脚本记录脚本名/exit_code/输出摘要；脚本无自动解封语义，到期只
标记 expired 并提示需人工/脚本解封）。已封 IP 到期自动解封
（调度器每 5 分钟扫台账）。旧脚本封禁接口保留兼容，内部复用统一服务。

防误封：内网/保留地址、配置白名单（IP/CIDR）、地址台账标记白名单的 IP
永不封堵。**开启前务必把平台自身出口 IP 与办公网段加入白名单。**
凭据在系统设置页面填写、加密落库、接口不回吐明文，不要发到聊天或写进代码。

### Cloudflare（域名安全规则）

封堵规则建在域名 **安全性 → 安全规则**（WAF 自定义规则）里：平台维护一条
专属规则 `(ip.src in {IP 集合})` → Block，IP 随台账增删自动更新
（每条规则最多 100 个 IP，超出自动分片多条）。

同个 Cloudflare 账号有多个域名时，按**攻击域名**封堵：配置是
域名 → Zone ID 映射表（多行，域名填域名本身、不是备注）。攻击打哪个
域名，就只在那个域名下面的安全规则里封（精确匹配优先，子域名匹配
父域名 Zone）；攻击域名为空或未配置对应域名时 CF 不下发，台账记
pending/failed 并写明原因（手动模式确认时可改选域名），绝不误封
其他域名，GCP 途径不受影响。台账记录攻击域名与实际封堵 Zone，
解封/到期/重试只动那个 Zone。旧版单 Zone ID 配置可读取，但没有
域名映射、匹配不到攻击域名时不会封，需在系统设置补上域名。

配置（系统设置 → 安全设置 → Cloudflare 封堵）：

1. Cloudflare 控制台 → 我的个人资料 → API 令牌，创建令牌，
   权限给 **区域 → WAF → 编辑**，区域资源限定到全部目标域名。
2. 每个域名的 Zone ID 在该域名概览页右下角，逐行添加。
3. 填入 Token + 域名列表，保存后点「测试连接」（逐域名报结果）。

### GCP（VPC 防火墙策略）

往控制台 **VPC 网络 → 防火墙** 的防火墙策略（Network Firewall Policy）
里加 deny ingress 规则（单 IP /32，优先级自动分配避让已有规则），
解封即删规则。策略需已关联到目标 VPC 网络才生效。

配置（系统设置 → 安全设置 → GCP 防火墙策略封堵）：

1. GCP 控制台 → IAM → 服务账号，建专用账号，角色给
   **Compute Security Admin**（或自定义角色只给
   `compute.networkFirewallPolicies.get/update`），下载 JSON 密钥。
2. 填 Project ID、防火墙策略名（区域策略再填区域，全局留空）、
   粘贴服务账号 JSON；目标网络标签/服务账号可选（留空对策略关联的
   全部实例生效）。
3. 保存后点「测试连接」。


## 效果图

<img width="1868" height="778" alt="image" src="https://github.com/user-attachments/assets/4bc84414-30f1-43b9-9fd9-b90e971558f7" />

<img width="1884" height="614" alt="image" src="https://github.com/user-attachments/assets/a438dbd7-8fce-4077-b82a-7ecd1518c2da" />

<img width="1865" height="634" alt="image" src="https://github.com/user-attachments/assets/3a757f86-3f6a-4fd0-a246-03f5140c72d3" />

<img width="1873" height="634" alt="image" src="https://github.com/user-attachments/assets/7d99932a-4a47-4ea6-97bb-3d5baeafdef1" />
