-- ============================================================
-- 定时报告执行记录表：原子占位防并发 + 手动/定时分开记账
-- （2026-12-30，第二轮复审整改）
-- claim_key 唯一约束裁决定时并发：scheduled:{plan}:{date} 同一天
-- 只有一个赢家；手动 manual:{plan}:{date}:{uuid} 不占当天定时，
-- 不再靠 last_run_date 读-改-写占位（并发挡不住、手动顶掉定时）。
-- status=running 超 2 小时可回收重跑。
-- 幂等：CREATE TABLE IF NOT EXISTS，可重复执行。启动时
-- Base.metadata.create_all 也会建此表，本迁移供手动升级存量库。
-- ============================================================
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
  finished_at DATETIME     NULL,
  created_at  DATETIME     NULL,
  updated_at  DATETIME     NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_scheduled_report_runs_claim_key (claim_key),
  KEY ix_scheduled_report_runs_claim_key (claim_key),
  KEY ix_scheduled_report_runs_run_date (run_date)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
