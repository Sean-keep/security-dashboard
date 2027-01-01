-- 批量封堵异步任务表（评审 2027-01-01 P1-16/19）。
-- 同步批量在 Nginx 默认 60s 超时后结果丢失、重试重复执行；
-- 改为提交落任务表 + 后台线程执行，前端轮询进度/逐条结果，
-- (operator, idempotency_key) 唯一键保证同键重复提交不重复下发。
-- 幂等：CREATE TABLE IF NOT EXISTS 可重复执行。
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
