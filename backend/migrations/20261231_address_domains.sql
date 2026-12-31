-- ============================================================
-- 攻击 IP ↔ 域名一对多关联（2026-12-31）：addresses 以 IP 为行、
-- domain 只留最新一个，一个 IP 攻击多个域名时 CF 逐域名封堵会漏。
-- address_domains 按 (ip, 主域名) 一行保存全部关联，封堵逐域名
-- 下发、地址列表显示全部域名。存量 addresses.domain 回填关联
-- （主域名归一化在应用层，SQL 回填按原域名小写去端口，子域名行
-- 后续写入时由 upsert 归一化主域名并存）。幂等可重复执行。
-- ============================================================

CREATE TABLE IF NOT EXISTS address_domains (
  id             INT          NOT NULL AUTO_INCREMENT,
  ip_address     VARCHAR(64)  NOT NULL,
  domain         VARCHAR(256) NOT NULL,
  attack_count   INT          DEFAULT 0,
  last_attack_at DATETIME     NULL,
  created_at     DATETIME     NOT NULL,
  updated_at     DATETIME     NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_address_domains_ip_domain (ip_address, domain),
  KEY ix_address_domains_ip (ip_address),
  KEY ix_address_domains_domain (domain)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 存量回填：每个 IP 的最新域名先进关联（同 IP 多行取次数最大一行）
INSERT IGNORE INTO address_domains
  (ip_address, domain, attack_count, last_attack_at, created_at, updated_at)
SELECT a.ip_address,
       LOWER(SUBSTRING_INDEX(TRIM(a.domain), ':', 1)),
       MAX(a.attack_count), MAX(a.end_time), NOW(), NOW()
FROM addresses a
WHERE a.domain IS NOT NULL AND TRIM(a.domain) NOT IN ('', '0')
  AND LOWER(TRIM(a.domain)) LIKE '%.%'
GROUP BY a.ip_address, LOWER(SUBSTRING_INDEX(TRIM(a.domain), ':', 1));
