-- 逐日逐域名计数表（晚间评审 P1-16/17）。
-- address_domains.attack_count 是全时累计，评分拿它当当日份额
-- 权重会让历史量级偷走今日份额；本表按 (ip, 主域名, 自然日)
-- 记当日增量，评分归属只认当日行。多域名记录总数写入时均分
-- 拆到各域名。存量不回填：无逐日行的历史日评分按当日合格
-- 关联均分（不用累计比例），新写入起逐日精确到增量口径。
-- 幂等：CREATE TABLE IF NOT EXISTS 可重复执行。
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
