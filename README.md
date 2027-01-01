# Security Dashboard

安全巡检与告警运营平台：把 Elasticsearch 攻击日志、Prometheus 指标、巡检脚本和远程上报数据，变成告警、攻击地址台账、封堵动作和可交付的巡检报告。

技术栈：Vue 3 + Element Plus 前端，FastAPI + SQLAlchemy 后端，MySQL 存业务数据，Elasticsearch 存原始日志，APScheduler 独立调度进程。

核心链路：

```text
ES 攻击日志 / Prometheus 指标 / 巡检脚本 / 远程上报
        → 规则引擎（串联判定）
        → 告警 + 攻击地址台账 + 资产域名
        → 封堵（Cloudflare / GCP / 脚本）+ Telegram 通知
        → 巡检报告（手动 / 定时，TG / 邮箱 / 存档）
```

## 目录

- [功能全貌](#功能全貌)
- [快速启动](#快速启动)
- [首次登录与初始配置](#首次登录与初始配置)
- [告警规则](#告警规则)
- [封堵：Cloudflare / GCP / 脚本](#封堵cloudflare--gcp--脚本)
- [白名单与资产域名](#白名单与资产域名)
- [巡检脚本与隔离](#巡检脚本与隔离)
- [巡检报告](#巡检报告)
- [远程接收](#远程接收)
- [系统监控口径](#系统监控口径)
- [权限模型](#权限模型)
- [安全说明](#安全说明)
- [配置参考](#配置参考)
- [部署细节](#部署细节)
- [数据库迁移与结构体检](#数据库迁移与结构体检)
- [开发与测试](#开发与测试)
- [项目结构](#项目结构)
- [常见问题](#常见问题)

## 功能全貌

| 模块 | 做什么 |
|------|--------|
| 仪表盘 | 一屏看完：可切今天/昨天/近7天，攻击地址、告警、封堵、被攻击资产、告警趋势、防护状态、窗口告警逐卡同窗口；资产总数/开关为当前状态；卡片可点跳转 |
| 原始日志 | Kibana 风格 ES 查询：索引、字段、时间范围、Lucene 语句、结果表格；每页 50 条，最多翻看最近 1000 条，命中数照实报 ES 总数 |
| 地址列表 | 攻击 IP 台账，含全部关联攻击域名（一 IP 多域名）与归属地，攻击时间按北京时间显示；每行一个「封堵」按钮 |
| 告警管理 | 去重、危险等级、CSV 导出、批量处理、处置闭环（负责人、截止、解决人、解决原因） |
| 规则管理 | 日志规则（ES 多阶段串联）与指标阈值规则（PromQL）；Telegram 推送走 outbox 落库重试 |
| 封堵列表 | Cloudflare / GCP / 脚本三渠道统一列表：今天/昨天/近7天/全部窗口（列表与统计卡同口径）、待确认、生效中、失败重试、解封、续期、到期自动解封、外部状态回查 |
| 封堵白名单 | IP / CIDR 白名单，永远不被封堵；可设到期，过期自动失效 |
| 资产域名 | 域名登记、自动识别、威胁评分（0–100）、是否允许自动封堵 |
| 资产态势 | 按资产维度看攻击：今天/昨天/近7天窗口逐字段同口径（攻击/趋势/来源国家/新IP/复犯/封堵覆盖率）；点资产看攻击 IP、时间线、路径/状态码样本 |
| 调度中心 | 调度器健康、任务清单、近 24h 执行时间线、漏跑/失败统计、立即执行 |
| 巡检脚本 | 自定义脚本隔离执行，默认关闭，页面开关控制 |
| 巡检报告 | 按模板生成报告，手动或定时，发送 Telegram / 邮箱或只存档 |
| 远程接收 | 接收远程端上报数据供报告取数，Token 认证 |
| 系统监控 | CPU / 内存 / 磁盘（全部真实挂载点），时间范围含最近 30 分钟 |
| 系统设置 | 用户、权限、界面、连接、安全、日志中心 |

## 快速启动

### Ubuntu 裸机（推荐）

Ubuntu 22.04 / 24.04，裸机安装不用容器。脚本装 MySQL 8、Python 3.11+、Node 20、Nginx，生成密钥，构建前端，Nginx 托管并反代 `/api/` 到本机 5000 端口。

```bash
git clone https://github.com/Sean-keep/security-dashboard.git
cd security-dashboard
sudo bash scripts/deploy-ubuntu.sh                 # 前端 80 端口
sudo HTTP_PORT=8880 bash scripts/deploy-ubuntu.sh  # 自定义端口
```

脚本幂等，重复运行即升级：

- 先停旧后端/调度器并确认退出（无 systemd 也一样，防迁移期间旧调度器写库、双进程并存），再更新代码
- 先备份数据库（`backups/` 目录 700、备份文件 600，保留最近 7 份轮转，`BACKUP_KEEP` 可调；备份失败中止升级），再跑幂等迁移，不清数据
- 已有 `backend/.env` 不覆盖，只补缺失项
- 会变的是代码拉到最新、前端重建、服务重启；本地手改代码会被覆盖
- 自定义过 `HTTP_PORT` / `INSTALL_DIR` 的，升级时带同样参数
- 先 `git pull` 再跑脚本，避免脚本边运行边被自己更新替换

### 已有 Nginx / 同机多域名

已有 Nginx 配置时脚本不修改其指向/root，前端产物落到匹配 server 块的现有 root。同机多域名按 `server_name` 匹配，不按 `default_server`/第一个块猜：

```bash
sudo PUBLIC_URL=https://sec.example.com bash scripts/deploy-ubuntu.sh
# 或只给域名：sudo SERVER_NAME=sec.example.com bash scripts/deploy-ubuntu.sh
```

- 都不传时用已有 `backend/.env` 的 `ALLOWED_ORIGINS` 域名作软目标，再靠平台部署标记（root 内 `.security-dashboard-deploy`）/存量产物指纹唯一识别；多站点仍无法区分时明确报错列出各块，不写错站点
- 只有 443 块（443-only）时识别 443 块落盘，生效核对走 https 带 SNI/Host；80 纯跳转块不作落盘目标
- 落盘强校验：目标含 `.git`/`package.json`+`src`/`backend` 等源码特征或 `index.php` 等用户站点特征一律拒绝；非空目录须含平台标记/指纹，确属本平台 root 时 `ALLOW_UNMARKED_WEB_ROOT=1` 放行。产物先拷同父目录 staging 再 rename 原子切换，旧目录整目录备份保留最近 2 份（同父目录 `.security-dashboard-frontend-backup-*`），`.well-known` 带入新产物
- `TRUSTED_PROXY_HEADERS` 不再强制开启：脚本自有 Nginx 站点、或核查现有 Nginx `/api/` 确实覆写 `X-Real-IP`/`X-Forwarded-For` 为 `$remote_addr` 时才置 1；未覆写时新配置默认 0 并打印配置片段（脚本不擅自改你的 Nginx）；存量 `.env` 为 1 但核查确认未覆写时自动翻转 0 并明示（判定 IP 变对端地址，白名单须含对端；修好覆写后传 `TRUSTED_PROXY_HEADERS=1` 重跑恢复），无法核查（无 proxy_pass）时保留只警告。前面挂 Cloudflare 时 `$remote_addr` 是边缘节点 IP，按访客 IP 做登录白名单需先用 `real_ip` 模块还原

### 外部 MySQL

已有自己的 MySQL 时不用装本机库。命令行传连接信息，或先写进 `backend/.env` 再跑脚本：

```bash
sudo MYSQL_HOST=10.0.0.5 MYSQL_PORT=3306 MYSQL_USER=secapp \
  MYSQL_PASSWORD=xxx MYSQL_DATABASE=security_dashboard \
  bash scripts/deploy-ubuntu.sh
```

`MYSQL_HOST` 不是本机地址即进入外部库模式；外部库经 localhost 端口转发、sidecar 或 Compose 服务名 `mysql` 接入时必须显式传 `EXTERNAL_DB=1`（最高优先级，写回 `.env` 持久化），否则会被误判本机库、静默切到空的本地库：

- 不装 mysql-server（只装客户端），不启动本机 MySQL，不建库建用户
- 只连外部库做备份、初始化、迁移
- 已配好的外部连接不会被脚本改回本机
- 库须事先建好，账号须有该库建表/改表权限，本机 IP 须在白名单内
- 外部库密码不自动生成，缺 `MYSQL_USER` / `MYSQL_PASSWORD` / `MYSQL_DATABASE` 直接报错

### 无 systemd 环境

容器式环境（无 systemd）也能跑：脚本跳过所有 `systemctl`，Nginx、后端、调度器直接拉起进程，日志落 `backend/data/`（`sec-backend.log` / `sec-scheduler.log`，pid 记录在同目录 `sec-backend.pid` / `sec-scheduler.pid`）。升级时先按 PID 停旧进程并确认退出（只认本安装目录的进程，不误杀同机其他应用），停不掉直接报错中止，不在旧调度器运行时迁移。前面挂 Cloudflare 或自有反代时，把回源指到本机 Nginx 端口即可。

### 内网访问

内网 IP:端口直接访问：后端默认只绑 `127.0.0.1:5000` 经同机 Nginx 反代；现有 Nginx 上游写内网 IP:5000 时脚本自动跟随绑该 IP。直连内网 IP:5000 访问须显式传 `BACKEND_BIND_HOST=<内网 IP>`（或 `0.0.0.0` 全网卡，务必防火墙只放行可信网段）部署，有效值写回 `backend/.env`，`start.sh`/`deploy.sh`/compose 同名同口径。转发头只认 `TRUSTED_PROXY_CIDRS` 内对端，过宽网段（`0.0.0.0/0` 等）会被拒绝/丢弃。CSRF 校验只比对 hostname、忽略端口和 scheme，内网 http、Cloudflare TLS 终止回源 http 都不会误拦。纯 http 访问时注意 `COOKIE_SECURE` 要置 0，否则浏览器不回传 Cookie、登录不上（见「安全说明」）。

### 健康检查

部署最后以直连后端为准：

```bash
curl -s http://127.0.0.1:5000/health
# {"status":"healthy","database":"ok","version":"2.0.0","pid":1234,"started_at":...}
```

部署脚本不只看 `healthy`：还核对 `pid` 不是更新前的旧进程、`started_at` 在本轮拉起之后，并验调度器进程存活——旧进程没停干净占着 5000 时回的 healthy 不算部署成功。直连探活打实际绑定地址（绑内网 IP 时不探回环）。前端生效核对带 Host 头（https 带 SNI）请求选中 server 块的 `index.html` 并与落盘新哈希比对，且入口探活必须通（按 `nginx -T` 选中块实际反代的 location 选路径：只有 `/api/` 反代探 `/api/health`——后端提供该别名，不必给 Nginx 加 `/health` location；只有 `/health` 反代探 `/health`。上游写内网 IP 或 upstream 名时后端绑定自动对齐上游地址，不改用户 Nginx。静态页通但 `/api/` 502 不算成功），不一致/不通默认报错不假成功；入口不在本机（自有反代回源）时传 `ALLOW_NGINX_ROOT_CONFLICT=1` 放行。已有部署无 `.git`（容器拷贝式布局）时脚本在停机前拦截报错，不先停机再 clone 失败。

### Docker Compose（可选）

```bash
cp .env.example .env   # 填入必填密钥
docker compose up -d --build
docker compose logs init   # 首次启动：随机初始管理员口令只打印在 init 日志里
# 访问 http://localhost，用 admin + 上面的一次性口令登录并立即改密
```

compose 起 `sec-mysql` / `sec-init`（一次性）/ `sec-backend` / `sec-frontend` 四个容器，调度器在后端容器内并行启动。`init` 每次 `compose up` 都跑：建缺失表，且仅当 users 为空时创建初始管理员（随机一次性口令只打印一次，也可在 `.env` 设 `INITIAL_ADMIN_PASSWORD` 自选）；已有账号时跳过，绝不重置存量账号。以前全新 compose 没有管理员、登录不了，现已首启自动创建，不用再手动 exec 建表/建管理员。

## 首次登录与初始配置

初始账号 `admin`，口令为部署时随机生成的一次性口令（部署脚本创建时只打印一次，请立即保存；也可用 `INITIAL_ADMIN_PASSWORD` 自选）。没有写死的已知初始口令。首次登录强制改密，改密完成前除改密接口外一律 403，改密完成前请勿把平台对外开放。密码至少 8 位、含字母和数字，常见弱口令会被拒绝。手动部署建表后需在 backend 目录执行 `python scripts/create_initial_admin.py` 创建初始管理员（已有账号时拒绝执行，不重置存量账号）；Compose 由 init 服务首启自动创建，口令看 `docker compose logs init`。

登录后建议按顺序配置（都在页面里完成，凭据不要发到聊天或写进代码）：

1. **连接设置**：ES、Grafana 地址与账号，点测试连接。卡片默认折叠只显示状态，点开才显示地址；数据库没存的项回退显示 `.env` 生效值并标注来源；密钥只显示「已配置」。
2. **安全设置 → 自动封堵**：先把平台自身出口 IP 和办公网段加进白名单，再配置 Cloudflare / GCP，最后打开总开关。建议先用手动确认模式封一个测试 IP 核对落点，再开自动。
3. **安全设置 → 脚本执行**：需要跑巡检脚本时再打开（默认关闭）。
4. **规则管理**：建第一条日志规则或指标规则，Telegram 推送可先发测试消息。

设置页通用规则：配置完成的卡片默认折叠、保存成功自动折叠；密钥保存后立即清空输入框、页面不可查看、接口不回吐明文，更换需重新粘贴覆盖；测试连接会先自动保存当前表单再测。

## 告警规则

两种规则类型，动作通用（写地址台账、创建告警、推 Telegram、封堵源 IP）：

| 类型 | 判定方式 | 典型用途 |
|------|----------|----------|
| 日志规则 | ES 多阶段聚合，串联条件 | 5 分钟内同一 IP 的 404 ≥ 50 次 |
| 指标阈值规则 | PromQL + 阈值 + 持续时长 | CPU 持续 5 分钟 > 80% |

### 日志规则：多阶段串联

多阶段是**串联条件，全部满足才告警**，典型形态：

- **阶段1** 获取攻击 IP（时间窗内聚合，如同一 IP 404 ≥ 50 次）
- **阶段2** 获取攻击域名（可跨索引关联）
- **阶段3** 获取攻击总次数并达标

阶段2 取不到域名时不告警是规则本意，不是 bug。平台会先按攻击 IP 独立补查域名（原始文档直查、字段形态逐个尝试、必要时放宽时间窗），补查仍无才丢弃该行并在日志写明卡点。

排查约定：

- 字段是否需要 `.keyword` 按该阶段实际查询索引的 mapping 判断
- 空字符串视为缺失，不会遮蔽后续阶段的真实域名，也不会借用 IP 不匹配文档的域名
- 每阶段执行打日志（索引 / 时间窗 / 过滤 / 返回条数），执行详情含阶段诊断与域名来源，先看调度日志区分真不匹配还是查询坏了
- 攻击时间按北京时间入库与显示，不受宿主机时区影响（存量旧值不回改）

过滤条件支持 AND / OR / NOT 条件树，运算符含比较、文本包含、存在、IN、BETWEEN。调度方式：手动、周期（`5 minutes` / `2 hours`）、Cron（`0 9 * * *`）；表单有实时排期预览，非法表达式保存时被拒绝。

前置条件：ES 日志需先范式化出 `src_ip`、`server_name` 等字段（当前用 Logstash grok 解析 nginx access / error 日志）。

### 指标阈值规则

填 PromQL + 比较符 + 阈值 + 持续时长，平台每 60 秒查一次 Grafana / Prometheus。

```text
表达式:  100 * (1 - avg by (instance) (rate(node_cpu_seconds_total{mode="idle"}[5m])))
条件:    > 80
持续:    5 分钟
```

- 「持续」是条件**连续**成立满 N 分钟，中间掉下阈值重新计时；不要写成 `avg_over_time(...[5m]) > 80`，那是均值语义
- 每条 series 独立计时
- 没数据就当没数据：series 消失或 NaN 时关告警并发「已恢复（数据中断）」；查询失败则一行状态都不写，不重置计时也不关单
- 条件回落关告警并发「已恢复」；未凑满时长就回落不发通知
- 从 Grafana 抄表达式要改：`[$interval]` 写死为 `[5m]`，`$job` 变量写成具体值，`{{$labels.route}}` 改 `{route}`

告警状态：`pending` / `confirmed` / `resolved`（人工）/ `auto_resolved`（系统自动关）/ `false_positive`。处置闭环字段：负责人、截止、解决人、解决时间、解决原因。

Telegram 通知走 outbox：先落库再异步发送，失败退避重试，最终失败留痕，同步链路不丢通知。单次最多 20 条防刷屏。

## 封堵：Cloudflare / GCP / 脚本

统一封堵入口：地址列表每行一个「封堵」按钮，弹窗勾选渠道（Cloudflare / GCP / 脚本，可多选，选脚本时在弹窗内选脚本，带出该行 IP 与攻击域名）；告警、封堵列表手动添加是同一弹窗。规则动作「封堵源 IP」同样三渠道多选。

封堵方式二选一：

- **手动确认**（默认，更安全）：命中只生成待确认记录，人工确认才执行，可驳回留痕
- **自动封堵**：命中立即封，Telegram 通知附带结果

总开关在系统设置 → 安全设置 → 自动封堵，默认关闭：关时 Cloudflare / GCP 自动模式不执行、手动确认被拒。脚本渠道受脚本执行开关控制，页面入口另需 `block_ip` 权限。

三渠道都进同一封堵列表：可解封、续期、失败重试；已封到期调度器每 5 分钟自动解封；脚本记录脚本名、exit_code、输出摘要，无自动解封语义，到期只标记并提示人工解封。列表支持状态回查：手动点「回查」或调度定期核对外部规则是否仍含该 IP，不一致标异常，不自动删人工规则、不自动重封。

> 防误封：内网/保留地址、白名单 IP、地址台账标记白名单的 IP 永不封堵。开启前务必把平台自身出口 IP 与办公网段加入白名单。

### Cloudflare（域名安全规则）

封堵写在被攻击域名 **安全性 → 安全规则**（WAF 自定义规则）里。同个 Cloudflare 账号多个域名时，只封攻击域名下面的规则，不封其他域名；一个 IP 攻击多个域名时逐域名下发、封堵列表每域名一条记录（GCP/脚本按 IP 一条），地址列表显示全部关联域名、封堵弹窗可勾选；攻击域名为空或未配置时 CF 不下发、封堵列表写明原因，GCP 不受影响。

- **自动查 Zone**：只配 Token 即可，平台按攻击域名逐级剥子域自动查找主域名 Zone；域名→Zone 映射是可选覆盖，填了优先。查不到时报错列出 Token 当前可见的 Zone
- **完全同名规则**：只认与「封堵规则名」完全同名的规则（默认 `deny`，可自定义），`deny_gaf` 等近似名绝不匹配
- **语义校验**：同名规则必须 `action=block`、启用中、表达式为纯 IP 集合 `(ip.src in {...})`（集合里只能是 IP）。带 host 等复合条件、CIDR 网段、停用、allow/skip/log/challenge，或 `not ip.src in {...}` / `not (ip.src in {...})` 取反加白形态，一律拒绝写入并报错（封堵列表记失败），不报假成功；把规则改成纯形态或在系统设置改封堵规则名后重试。回查同样按语义判断，规则被改坏会标异常
- 没有同名规则时按该名新建 block 规则并置顶；每条规则最多 100 个 IP，超出自动分片
- 封堵成功提示与封堵列表写清落点域名、规则名与规则 ID，可去 Cloudflare 后台 Custom rules 核对

配置（系统设置 → 安全设置 → Cloudflare 封堵）：

1. Cloudflare 控制台 → 我的个人资料 → API 令牌，权限选 **Zone** 类的 **Zone Read + WAF Edit**（旧名 Firewall Services Edit）。不要选 Account WAF / DNS Firewall，那是账号级规则集与 DNS 防火墙，对不上域名安全规则
2. Zone Resources 选 **All zones**，或至少包含要封的全部域名
3. 填入 Token（规则名、域名映射按需），点「测试连接」

### GCP（防火墙策略 / 经典规则双模式）

设置里先选防火墙类型，封堵列表记录实际模式，之后改配置不影响旧记录解封：

| 模式 | 封堵动作 | 适用 |
|------|----------|------|
| 经典防火墙规则 | 往规则 `sourceRanges` 加 IP/32，解封移除 | VPC 网络 → 防火墙里的经典规则；日志引用 `network:default/firewall:deny` 就是这种 |
| 防火墙策略 | Network Firewall Policy 加 deny ingress 规则（单 IP /32，优先级自动避让），解封删规则 | 策略须已关联目标 VPC 网络；区域策略必须填区域 |

规则所有权校验：平台只认自己创建并带平台标记的规则。人工规则里已包含目标 IP 时记为「外部已拦截」，不认领、不删除；解封前重读规则核验归属，标记不符、规则已不含该 IP 或还含其他网段时拒绝整条删除，封堵列表保持生效并留痕。经典模式只摘平台加的 IP，人工原有 `sourceRanges` 不动。经典规则 `sourceRanges` 为空时平台拒绝封堵（空集可能被 GCP 解释为默认 `0.0.0.0/0` 全网 deny，写入单个 IP 会窄化封堵范围；本意是暂无封堵请在控制台填占位网段 `192.0.2.1/32`）；解封摘掉最后一个 IP 时自动写该占位网段，绝不 PATCH 空集。

配置（系统设置 → 安全设置 → GCP 防火墙封堵）：

1. GCP 控制台 → IAM → 服务账号，授予 **Compute Security Admin**（`roles/compute.securityAdmin`），或自定义角色：经典规则需 `compute.firewalls.get/update`，策略需 `compute.firewallPolicies.get/list/update`。下载 JSON 密钥
2. 填 Project ID（项目 ID，不是项目名/编号）、选类型、填策略名或经典规则名（策略模式按需填区域）、粘贴服务账号 JSON；目标标签/服务账号可选
3. 点「测试连接」。404 诊断会列出项目下实际存在的策略并提示是否切换模式；403 写明缺哪个权限、该加什么角色

## 白名单与资产域名

### 封堵白名单

独立页面管理，条目含 IP / CIDR、原因、添加人、到期（可永久）、启用/停用。所有渠道封堵前统一检查：自动命中跳过并记日志，手动封堵直接拒绝；过期自动失效。旧文本白名单与地址台账标记兼容读取，页面可一键迁移。地址台账 `status=whitelist` 标记与白名单同权：标记/移出/删除白名单行须 `block_ip` 并记审计，`operate` 只能维护普通地址字段

一致性边界：白名单条目与旧文本配置在进程内缓存（解析后网段），每次检查先查一次 DB 版本戳（白名单表条数/最近更新时间/最大 id/启用数 + 旧配置行更新时间与值长度，一条聚合轻查询）校验缓存。多 worker / 多实例部署时，一个进程经页面或 ORM 增删改、启停白名单（含改旧文本配置），其它进程下一次检查即感知并重查，不等缓存过期；本进程页面操作更是立即失效。两个例外最迟 5 秒（缓存 TTL）后才生效：绕过应用直接用 SQL 改条目值/到期时间且不动 `updated_at`、条数、启用数与旧配置值长度；以及检查发生在已开启的长事务内、隔离级别看不到对方新提交时（新请求/新事务即恢复即时感知）。地址台账 `status=whitelist` 标记不进缓存，单查与批量检查（一次 IN 查询）都实时查库，天然跨进程一致。不要靠直改数据库做紧急放行，走白名单页面。

### 资产域名

独立页面管理主域名：业务线、负责人、重要程度、是否允许自动封堵、备注；子域名自动归属主域名。点资产行弹框看详情与评分构成，列表一屏看完主要信息。

- **自动识别**：告警/地址台账出现新攻击域名时，按主域名归一化自动创建资产，标记「自动识别、待确认」，自动封堵默认关。待确认资产只告警不自动封堵，手动封堵不受影响；在资产页确认后再拨自动封堵开关
- **资产闸**：资产外域名、或资产未开自动封堵时，只告警不自动封。未登记任何资产时行为与旧版一致；新域名首次出现会被识别为待确认并拦下自动封堵，这是预期效果
- **威胁评分**：每资产威胁评分与综合风险分双分（均 0–100，列表按综合风险分排序，点分数看构成）。基础权重：当日攻击次数30、近7天独立IP10、攻击严重程度15（按IP+资产+日归属、今日该等级独立IP数分段，单条Critical不满格，误报不计）、最近攻击时间10、未封堵风险15（只统计已确认恶意IP，手动待确认不计分母，未开自动封堵最高一半）、攻击请求获得200响应5（辅助证据，200不等于确认利用成功，文档时间未知不计今日）、攻击趋势5（今日 vs 过去7天去峰日均）、历史告警继承5（今日之前未解决逐条48h半衰期衰减取最高，今日告警不重复继承，已解决/误报归零，超7天0），基础分95归一为威胁评分；目标资产重要性为乘数（S1×1.10/S2×1.05/S3×1.00/S4×0.95/S5×0.90，`asset_level` 固定不随攻击变）只作用于综合风险分，低等级资产高危威胁不被掩盖。攻击来源威胁无情报源已移除（死权重），接入情报源后再启用。当日次数每日清零，`attack_count_24h` 为滚动24小时、近7天含今日共7个自然日；今日无攻击但未封+历史未处理不是零风险。白名单 IP 的攻击次数与分值不计入评分；评分只展示与排序，不直接决定封堵
- **攻击概览窗口**：资产域名列表「攻击概览」可切今天/昨天/近7天，攻击次数、独立 IP、已封/未封、最近攻击逐字段同窗口（白名单不计），风险参考分不随窗口变
- Cloudflare Zone 映射命中会在资产上回填展示
- **资产态势**：左侧栏「资产态势」按资产维度聚合攻击行为，白名单 IP 不计，待确认资产单独标记；列表与详情可切今天/昨天/近7天，攻击次数、趋势、来源国家、新IP/复犯、封堵覆盖率逐字段同窗口（风险参考分是标准评分口径不随窗口变）；详情攻击 IP、攻击类型样本与点 IP 图表同步所选窗口；攻击 IP 列表可勾选多个未封 IP 批量封堵（统一选 CF/GCP/脚本渠道与时长，CF 逐 IP 逐关联域名下发、GCP/脚本逐 IP，白名单跳过明示，部分失败逐条显示）

## 巡检脚本与隔离

巡检脚本用于查短信网关余额等监控内容，支持 Python 与 Shell，默认关闭。开关在系统设置 → 安全设置（需 `manage_system`，即时生效、变更记审计）；`.env` 的 `ENABLE_SCRIPT_EXECUTION` 只是默认值，页面设置优先。开启是任意代码执行面，配合权限点收紧授权：

| 权限点 | 能做什么 |
|--------|----------|
| `execute_scripts` | 执行已保存脚本 |
| `manage_scripts` | 增删改脚本、临时代码执行、pip 安装/卸载、读脚本源码 |
| `operate` | 只看脚本名称、描述、状态，看不到源码 |

隔离设计（不是容器沙箱）：

- **专用用户**：以 `secscript` 低权限用户执行（部署脚本自动创建并配降权），读不到 `backend/.env` 与平台配置。严格模式 `SCRIPT_ISOLATION_STRICT` 是三态：`true` 时降权不可用（用户不存在、sudo 失败）拒绝执行（fail-closed），新部署由部署脚本在实测降权成功后自动写入、默认即严格；显式 `false` 是回退开关，降级同用户执行，日志与结果明确告警降级原因与修法，部署脚本不覆盖显式值；存量 `.env` 没有这一键时同样默认拒绝降级（不再以平台用户静默执行）。存量脚本不打死：先重跑 `scripts/deploy-ubuntu.sh`（建 `secscript`+sudoers、实测降权、缺键自动补 `true`）恢复隔离；隔离暂时修不好时，系统管理员在系统设置 → 安全设置开启「降级执行风险确认」（二次确认+审计、即时生效）即可恢复降级执行，修好后关掉即恢复默认拒绝
- **最小环境**：子进程只带 PATH / HOME / TMPDIR 与脚本专属注入变量，平台密钥和数据库连接不继承。脚本源码与注入凭据经 stdin 交给固定 bootstrap 执行，不进进程 argv（`/proc/<pid>/cmdline` 全局可读）；脚本读 stdin 为 EOF（与旧版一致）
- **限额**：内存、CPU 时间、单文件大小、进程数、句柄、输出大小都有上限；输出边读边截断，不在父进程全量缓冲；超时杀整个进程组
- **临时目录**：每次运行独立临时目录作 HOME / TMPDIR，属主隔离用户、0700，跑完删除
- **网络**：Python 脚本出网放行（查余额照常），私网/回环/链路本地（含云元数据 169.254.169.254）拦截，DNS 解析到内网也拒绝；内网接口填 `SCRIPT_NETWORK_ALLOWLIST` 放行。Python 与 Shell 统一由部署脚本装的 OS 级防火墙拦截（iptables/ip6tables 独立链 SECSCRIPT_OUT 跳转插 OUTPUT 链首，按 secscript uid DROP 私网/回环/metadata，IPv6 未就绪不写成功标记；Python 注入守卫含 UDP sendto 只是第二层）；防火墙标记绑定 boot_id + 网络命名空间 + 已装规则摘要，重启/容器重建后旧标记判过期（安装脚本动手前与失败时都删除标记，开机 unit 与 root 入口每次启动重装）；标记过期/缺失时默认拒绝两种脚本执行（STRICT 与存量未设置同口径），已确认降级风险时放行并在结果明示未隔离。**升级到含新鲜度绑定的版本后须重跑部署脚本重装防火墙**，否则 STRICT 下脚本会被拒绝并明示原因。容器缺 NET_ADMIN 装不上规则时需在宿主机装或给容器加 NET_ADMIN
- **统一入口**：手动、临时代码、封堵脚本、报告勾选脚本全部走同一隔离执行器，全部写统一执行审计（ScriptRunLog）
- **安全筛查**：AST 检查拦截 `os`、`subprocess`、`eval`、`open` 等危险写法，放行 `import sys` 等正常用法。筛查定位是防误操作，不是安全边界，真正的隔离靠专用用户、限额与网络拦截
- pip 只允许固定版本加 `PIP_ALLOWED_PACKAGES` 白名单，默认空即不允许安装。解释器探测与 pip 与脚本同一条隔离降权路径以 `secscript` 执行（探测任意路径/pip 构建钩子以平台用户跑可读 `.env`）；pip 装进脚本专用 venv（`SCRIPT_PIP_VENV_DIR`，默认 `backend/data/script-venv`，部署脚本预建并 chown 给隔离用户），其包供巡检脚本 import，不装入应用 venv，包列表也只列脚本 venv。旧版装进应用 venv 的包仍可被脚本 import，但不在 pip 列表管理。已确认降级风险时 pip 回退平台用户+应用 venv 并在结果明示；无人确认时降级直接拒绝
- **cgroup 清理**：`systemd-run --scope` 先实测可用性（非 root 后端建系统 scope 常被 polkit 拒绝），不可用自动回退进程组 kill + 环境标记扫描，结果字段 `cgroup_scope/cgroup_scope_reason` 与 stderr 告警明示，不再因 scope 建不了打死全部脚本

不防的：读全机可读文件、访问公网、Shell 网络。不可信代码不要放进来跑。解释器路径须对 `secscript` 可执行，否则同样降级告警（STRICT 开启时拒绝执行）。

## 巡检报告

按现有模板生成报告：Top 攻击、封堵 IP 清单（攻击地址/攻击域名/攻击时间/封堵时间 + 汇总统计，按报告窗口封堵时间取数）、服务器指标、勾选脚本结果、远程接收数据。手动导出 `.doc`（HTML 内容改扩展名）/ TXT；定时发送为真 `.docx`（标准库 OOXML 生成，不引 python-docx 依赖），封堵清单同步进 Word。

- **手动生成**：巡检报告页选范围与板块生成，报告列表可预览、下载。生成接口是 POST（有副作用：执行勾选脚本、落库），GET 只读
- **定时生成**：巡检报告页配置启用开关、每天/每周加执行日与时间（北京时间）、报告范围（昨天 / 最近 7 天 / 最近 30 天）、发送方式多选；调度器每分钟检查到期，执行记录表唯一键原子占位保证同一天不重复（running 超 2 小时可回收重跑），「立即执行一次」手动触发与定时分开记账、不跳过当天定时。脚本执行未开启时跳过勾选脚本并记日志
- **模板与发送权限**：默认模板含勾选脚本时保存需 `execute_scripts`（模板是定时自动执行的已授权清单，执行时复核停用/删除并跳过），「立即执行一次」含脚本时同样校验；发送配置（SMTP/TG Token、收件人、发送渠道）改动需 `manage_system`，`operate` 只能改启用/周期/时间/范围。报告只执行启用（`is_active`）脚本
- **发送方式**：Telegram 走 outbox 发 Word（`.docx`）文档附件加简短 caption（长报告不再塞消息正文，失败退避重试）；邮箱 SMTP 发简短正文加 `.docx` 附件；都不选只存档。邮箱默认不启用、SMTP 配置折叠可选，未配时勾选邮箱保存会明确提示。邮箱不能匿名发送，必须配 SMTP 服务器、端口（465 SSL / 587 STARTTLS）、账号、授权码、发件与收件地址
- 报告列表显示来源（手动/定时）与发送状态；失败记日志，配了 Telegram 时发失败提醒，不静默
- Telegram Bot Token、SMTP 密码加密落库、页面不可查看

## 远程接收

开放端点接收远程端上报数据，供报告取数。支持多端点、幂等去重、发送方识别与配对绑定。

- **新建接口必须带 Token**：请求头 `X-Ingest-Token`，创建时只展示一次，哈希存储
- **存量接口兼容模式**：迁移后统一标记为兼容模式（允许无 Token），页面黄色警告，可配源 IP 白名单，逐个关闭兼容模式后强制 Token。错 Token 任何模式都拒绝
- 限流按接口加来源 IP 计数（含认证失败尝试），一个发送方刷爆不影响其他发送方
- 不要为了兼容旧脚本永久保留匿名写入；旧脚本逐步补 Token 后关掉兼容模式

## 系统监控口径

数据源 Grafana / Prometheus（node_exporter），时间范围含最近 30 分钟 / 1 小时 / 6 小时 / 今日 / 7 天，百分比钳在 0–100。

| 指标 | 口径 |
|------|------|
| CPU | `100 * (1 - avg by (instance) (rate(node_cpu_seconds_total{mode="idle"}[5m])))`。不要用非 idle 模式求平均，分母会变成核数×模式数，低估约 7 倍 |
| 内存 | `(MemTotal - MemAvailable) / MemTotal`，与 `free` 常用口径一致 |
| 磁盘 | `(size - avail) / size`，对齐 `df` 的 Use% |

磁盘监控全部真实挂载点，逐盘整行显示均值/峰值/曲线，`/` 第一、其余按用量降序，巡检报告同步列全部。伪文件系统（tmpfs/overlay/squashfs 等）、系统路径（`/proc`、`/sys`、`/dev`、`/run`、docker/kubelet/snap 内部挂载）与 `/boot`（含 `/boot/efi`）不监控；NFS/CIFS 保留。同一设备多个挂载点（bind mount）按设备去重，与 `df -h` 一致。瞬时指标与监控页同一口径，磁盘取全部挂载中最满一个。

## 权限模型

按等保三权分立：三个特权点互斥。

| 权限点 | 含义 | 默认在任角色 |
|--------|------|--------------|
| `manage_accounts` | 账号管理（建号/禁用/重置密码） | `sys_admin` 系统管理员 |
| `manage_authz` | 授权管理（改角色、改权限矩阵） | `sec_admin` 安全管理员 |
| `audit` | 审计（日志中心） | `audit_admin` 审计管理员 |

非特权点：`manage_system`（系统配置）、`operate`（业务操作）、`execute_scripts`、`manage_scripts`、`block_ip`（封禁 IP）。

| 角色 | 账号 | 授权 | 审计 | 系统配置 | 业务操作 | 脚本执行 | 脚本管理 | 封禁 IP |
|------|:----:|:----:|:----:|:--------:|:--------:|:--------:|:--------:|:--------:|
| `sys_admin` | ✅ | — | — | ✅ | ✅ | ✅ | ✅ | ✅ |
| `sec_admin` | — | ✅ | — | — | ✅ | ✅ | — | — |
| `audit_admin` | — | — | ✅ | — | — | — | — | — |
| `operator` | — | — | — | — | ✅ | — | — | — |
| `viewer` | — | — | — | — | — | — | — | — |

矩阵可在权限管理页勾选调整，三条底线硬校验：三权互斥、三权独占、三权必须有人接。不能删除/禁用/改自己的角色，不能禁用/删除/改走最后一个在任系统/安全/审计管理员（先任命接班人）。首装只有系统管理员时，安全/审计管理员缺位可由系统管理员在用户管理直建首任（强制首次登录改密、任命记审计）；一旦有人在任直建关闭，后续任命先建普通账号、本人改密后由安全管理员改角色，系统管理员不能重置安全/审计管理员密码。前端按权限禁用按钮只是提示，真正的拦截在后端，无权限调用接口直接 403。旧库 `admin` 角色启动时自动升级为 `sys_admin`（失去审计与授权两把钥匙）。

## 安全说明

- **会话可撤销**：Refresh Token 带 JTI 并落服务端会话表，一次性轮换（并发双刷只成一个）；登出撤销当前会话，改密/管理员重置撤销该用户全部会话，管理员可强制踢出。存量旧 Refresh Token 无会话行，升级后需重登一次（Access Token 不受影响）。Access Token 无状态、最长再活 8 小时，立即断开需禁用账号
- **CSRF**：Cookie 认证的写接口校验请求来源，只比 hostname、忽略端口与 scheme，兼容内网 IP:端口访问和 Cloudflare TLS 终止；跨站及同站子域来源拒绝，Cookie 写请求缺 Origin/Referer 拒绝（非浏览器客户端用 Bearer）。Bearer 与无 Cookie 机器入口不校验；登录/刷新/登出防登录 CSRF
- **Cookie**：`COOKIE_SECURE` 按入口 scheme：浏览器走 HTTPS（Cloudflare/Nginx TLS 终止回源 http 同理）置 1；纯 http 访问置 0，否则浏览器不回传 Cookie 登录不持久。Compose 入口只有明文 HTTP，默认 0，前面加 TLS 终止后在 `.env` 置 1；置 0 时启动打警告
- **凭据存储**：需主动调用的凭据（ES/Grafana 密码、CF Token、GCP 服务账号、Telegram Bot Token、SMTP 密码）AES-GCM 加密落库；只需校验的 Token（远程接收、Metrics）哈希存储。接口不回吐明文，审计只记键名
- **加密主密钥**：`SECRET_ENCRYPTION_KEY` 生产单独配置并纳入备份；留空从 `SECRET_KEY` 派生并启动告警。存量部署首次单独配置先设为与当前 `SECRET_KEY` 相同的值，直接换新值会使存量密文不可解。主密钥只放环境变量，不进数据库、不进 git
- **TLS 校验**：ES/Grafana 默认校验证书；内网自签证书确需关闭须显式置 false 并知悉中间人风险
- **Metrics**：`GET /metrics` 输出 Prometheus 文本，只含计数与耗时。填了 `metrics_token` 后抓取必须用请求头带 Token（`Authorization: Bearer` 或 `X-Metrics-Token`），不走 URL 参数；留空开放，适合内网抓取
- **登录防护**：失败锁定（默认 5 次锁 15 分钟，页面可调）、强制改密、密码策略
- **封堵并发**：封堵列表唯一约束加进程内锁防重复创建；Cloudflare/GCP 读改写冲突时重读重试，不覆盖他人 IP
- `ALLOW_INSECURE_DEFAULTS` 生产必须为 0，置 1 等于公开 JWT 签名密钥

调度器单实例保护：MySQL 部署用 `GET_LOCK` 跨机互斥，SQLite/单机用文件锁；双实例时一个待机并写待机心跳，调度中心明确提示，主机实例退出后待机可接管，不会重复执行任务。锁机制本身出错（`GET_LOCK` 异常等）默认 fail-closed：不启动调度、待机重试，调度中心显示锁失败原因；只有显式 `SCHEDULER_LOCK_FAIL_OPEN=true` 才降级无锁运行。持锁连接每 60 秒验活，失效重新抢锁，抢不到停本实例待机。

## 配置参考

完整列表见 [backend/.env.example](backend/.env.example)。凭据类配置（Cloudflare、GCP、Telegram、SMTP、ES/Grafana 密码）只在系统设置页面填，不写进 `.env` 以外的文件、不发聊天。页面配置优先，数据库未存时回退 `.env` 并标注来源。

| 变量 | 说明 |
|------|------|
| `SECRET_KEY` / `JWT_SECRET_KEY` | 必填，随机 32 字符以上；占位值启动拒绝 |
| `SECRET_ENCRYPTION_KEY` | 加密主密钥，生产单独配置（见安全说明） |
| `MYSQL_HOST` | 非本机地址即外部 MySQL 模式；compose 下填服务名 `mysql` |
| `MYSQL_PASSWORD` | 必填；留空后端可能改用 SQLite，表现为数据对不上 |
| `COOKIE_SECURE` | HTTPS 部署 1；纯 http 内网访问 0 |
| `ALLOWED_ORIGINS` | 前后端分离部署的浏览器来源白名单；同源访问留空或默认即可，内网访问不用填 |
| `TRUSTED_PROXY_HEADERS` | 仅当 API 前有可信反代改写转发头时置 1；可直连 API 时开等于可伪造 |
| `ES_VERIFY_CERTS` / `GRAFANA_VERIFY_CERTS` | 默认 true；自签证书确需关闭显式置 false |
| `ENABLE_SCRIPT_EXECUTION` | 脚本执行默认值，页面开关优先 |
| `PIP_ALLOWED_PACKAGES` | pip 白名单，默认空即禁止安装 |
| `SCRIPT_PIP_VENV_DIR` | pip 脚本专用 venv 目录，空=`backend/data/script-venv`（须隔离用户可写，部署脚本预建） |
| `SCRIPT_ISOLATION_ENABLED` / `SCRIPT_RUN_USER` | 脚本隔离与专用用户（默认 `secscript`） |
| `SCRIPT_ISOLATION_STRICT` | 隔离严格模式三态：true 降级拒绝执行（新部署默认，部署脚本实测降权成功后缺键自动补）；false 显式降级告警执行（回退开关，不被部署脚本覆盖）；未设置=存量无键，同样默认拒绝降级；页面「降级执行风险确认」开关（审计、即时生效）或显式 false 才放行 |
| `SCHEDULER_LOCK_FAIL_OPEN` | 调度器锁出错降级无锁运行（默认 false，fail-closed 待机） |
| `SCRIPT_BLOCK_PRIVATE_NETWORK` / `SCRIPT_NETWORK_ALLOWLIST` | 脚本私网拦截（Python 进程内 + Shell uid 防火墙）与内网白名单（Shell 需填 IP/CIDR） |
| `INGEST_RATE_LIMIT_PER_MINUTE` | 远程接收限流，按接口加来源 IP |
| `TELEGRAM_PROXY` | Telegram 出网代理（`socks5://` 或 `http://`），直连不通时填 |
| `ALLOW_INSECURE_DEFAULTS` | 生产必须 0 |

验证后端实际连的库：

```bash
cd backend && python -c "from app.core.config import settings; print(settings.USE_SQLITE, settings.database_url)"
```

## 部署细节

两个进程缺一不可：uvicorn（Web）加 `run_scheduler.py`（调度器）。只起 Web 时规则不自动执行、报告不定时生成；只起调度器没有 API。

调度器约定：

- APScheduler 内存 JobStore，改规则置脏位，调度器每 5 秒对账、每 60 秒兜底全量对账并写心跳
- 对账不无脑重加 job，调度参数没变就不碰，避免重置起算点导致永不触发
- 双心跳：主循环心跳加最近任务完成时间，线程池卡死不会绿灯骗人
- 漏跑留痕：错过执行窗口写 `missed` 执行日志
- 手动与定时执行同一条路径，只有触发标记不同
- 单实例锁见安全说明；下次执行时间不会被空值抹掉，缺失时按调度参数推算并标「预计」

手动部署要点（不用部署脚本时）：Python ≥ 3.11、Node ≥ 18、MySQL ≥ 8.0；先导入 `docs/mysql_init_dashboard.sql` 建表（不种管理员账号），后端 `pip install -r requirements.txt` 后在 backend 目录执行 `python scripts/create_initial_admin.py` 创建随机口令初始管理员，再起 uvicorn 与调度器，前端 `npm ci && npm run build` 后由 Nginx 托管并反代 `/api/`、`/health`、`/metrics` 到 127.0.0.1:5000。Nginx 反代需转发 `Host`、`X-Forwarded-Host`、`X-Forwarded-Proto`、`Content-Type`、`Content-Length`。

## 数据库迁移与结构体检

全新库只跑一份完整初始化 SQL：`docs/mysql_init_dashboard.sql`（已合并全部迁移结构变更，含种子配置；不种管理员账号，初始管理员由 `backend/scripts/create_initial_admin.py` 随机口令创建）。首次部署脚本也会跑幂等迁移补齐。

存量库升级走 `backend/migrations/` 下幂等 SQL，登记表见 [docs/migrations.md](docs/migrations.md)；部署脚本升级时自动执行。`create_all()` 只建缺失表、不给已有表补列，不能代替迁移。Alembic 基线已引入，后续模型变更生成 Alembic 迁移并与 SQL 迁移、初始化 SQL、结构体检同步。

升级注意：

- 封堵列表唯一约束上线前，先清掉重复的生效中记录
- 存量远程接收接口迁移后为兼容模式，逐个补 Token 后关闭
- 存量登录会话升级后需重登一次

结构体检把线上库结构与模型快照对一遍，抓缺表、缺列、类型不符、缺索引：

```bash
cd /opt/security-dashboard
set -a; . backend/.env; set +a
mysql -u"$MYSQL_USER" -p"$MYSQL_PASSWORD" "$MYSQL_DATABASE" \
  < scripts/check_mysql_schema.sql
```

结论四项全 0 即结构对齐。脚本只读结构元数据，中间表跑完自删。

## 开发与测试

```bash
# 后端（SQLite 内存库，不需要 MySQL / ES）
cd backend
python -m venv .venv
.venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest tests/ -q

# 前端
cd frontend
npm ci
npm run lint    # 含 Element Plus 组件注册核对，漏注册直接报错
npm run build
```

CI 暂未启用，合并前本地跑一条 `bash scripts/pre-merge.sh`（后端全量 pytest + 前端 lint/build，任一失败非零退出；`--backend` / `--frontend` 可只跑一半）。依赖单一来源：`backend/pyproject.toml` 声明范围，`backend/requirements.txt` 锁定清单，两处同步改；`passlib[bcrypt]` 与 `bcrypt` 是锁定组合，不要单独动。前端依赖以 `package-lock.json` 为准，Element Plus 与 ECharts 按需引入，新增组件按 `frontend/src/main.js` 注释补注册。

真实环境验证边界：Cloudflare/GCP/ES/Prometheus/Telegram/SMTP 多为 mock 或半实测，MySQL 结构用 MariaDB 兼容验证过初始化导入与迁移幂等；上线后先手动封一个测试 IP、发一条测试通知、生成一份报告核对，再开自动。

## 项目结构

```text
security-dashboard/
├── backend/
│   ├── app/
│   │   ├── api/          # 路由：规则/告警/地址/封堵/资产/白名单/报告/远程/设置
│   │   ├── core/         # 配置、权限矩阵、密码策略、密钥加密
│   │   ├── models/       # SQLAlchemy 模型
│   │   └── services/     # 规则引擎、封堵、调度、ES、指标、报告、脚本隔离
│   ├── migrations/       # 幂等 SQL 迁移
│   ├── tests/            # pytest 回归
│   └── run_scheduler.py  # 独立调度器进程
├── frontend/src/
│   ├── views/            # 页面：仪表盘/地址/告警/规则/封堵列表/资产/白名单/报告/设置
│   ├── components/       # 布局与共用组件
│   └── api/              # 接口定义
├── docs/                 # 初始化 SQL、迁移说明
├── scripts/
│   ├── deploy-ubuntu.sh        # 裸机一键部署/升级
│   └── check_mysql_schema.sql  # 结构体检
└── docker-compose.yml
```

## 常见问题

**部署报健康检查未通过，但服务正常？**
以直连后端为准：`curl -s http://127.0.0.1:5000/health` 返回 `healthy` 即后端正常。再经入口验反代链路：`curl -s http://<域名>/api/health`（只有 `/api/` 反代、没配 `/health` location 的存量 Nginx 也通）。入口 502 多半上游地址与后端绑定不一致，部署脚本会按上游自动对齐绑定；仍不通看脚本输出的 HTTP 码与响应摘要。

**写操作报 CSRF 校验失败？**
当前版本已兼容内网 IP:端口与 Cloudflare 回源，先确认部署的是最新版。仍报错看后端日志的拒绝原因（来源 hostname 与 Host 对不上），检查反代是否改写了 Host 且没转发 `X-Forwarded-Host`。

**登录不上、登录后马上掉线？**
纯 http 访问时 `COOKIE_SECURE` 须为 0；HTTPS 部署保持 1。升级后旧会话需重登一次属预期。

**GCP 测试连接 404 / 403？**
404 先分清经典规则还是防火墙策略，诊断会列出项目下实际策略；403 是服务账号权限不够，授予 Compute Security Admin 后等一两分钟再测。Project ID 填项目 ID，不是项目名。

**Cloudflare 提示未找到对应 Zone？**
Token 权限须是 Zone 类 Zone Read + WAF Edit，Zone Resources 含该域名。报错会列出 Token 可见的 Zone。

**封堵提示成功，Cloudflare 后台没看到？**
看封堵列表落点：对应域名 → Security → WAF → Custom rules，找与封堵规则名完全同名的规则（默认 `deny`）。近似名规则不会被写入；同名规则若是 `not ip.src in {...}` 加白语义，平台会拒绝写入并报错，先改规则形态或换封堵规则名。

**攻击域名没显示、告警不发？**
串联规则阶段2 取不到域名不告警是本意。看调度日志每阶段返回条数与补查结果，区分真无数据还是字段形态不对。

**新域名为什么不自动封堵？**
新攻击域名自动识别为待确认资产，自动封堵默认关。在资产域名页确认并打开自动封堵开关后生效；手动封堵不受影响。

**设置里看不到填的内容？**
卡片默认折叠只显示状态，点开才显示地址；密钥只显示「已配置」，保存后不可查看。

**脚本执行不了？**
依次查：安全设置脚本执行开关、账号 `execute_scripts` / `manage_scripts` 权限、脚本是否被安全筛查拦截（`os`、`open` 等）、解释器对 `secscript` 是否可执行、结果里有没有降级告警。

**远程上报被拒？**
新建接口必须带 `X-Ingest-Token`；存量兼容模式可配源 IP 白名单。错 Token 任何模式都拒；限流按接口加来源 IP。

**CPU 数值比以前高很多？**
旧口径低估约 7 倍，修正后是真实值，见系统监控口径。

**磁盘监控出现不认识的挂载点？**
真实挂载全部监控，bind mount 已按设备去重，`/boot` 与伪文件系统已排除。与 `df -h` 对照，剩下的就是真实盘。

## 效果图

<img width="1868" height="778" alt="image" src="https://github.com/user-attachments/assets/4bc84414-30f1-43b9-9fd9-b90e971558f7" />

<img width="1884" height="614" alt="image" src="https://github.com/user-attachments/assets/a438dbd7-8fce-4077-b82a-7ecd1518c2da" />

<img width="1865" height="634" alt="image" src="https://github.com/user-attachments/assets/3a757f86-3f6a-4fd0-a246-03f5140c72d3" />

<img width="1873" height="634" alt="image" src="https://github.com/user-attachments/assets/7d99932a-4a47-4ea6-97bb-3d5baeafdef1" />
