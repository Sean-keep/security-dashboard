#!/usr/bin/env bash
# 脚本隔离用户出站私网防火墙（OS 级，Python/Shell 统一策略）。
#
# 原理：iptables/ip6tables owner 模块按 uid 匹配——只有以隔离用户
# （默认 secscript）运行的进程受限，平台自身（secapp/root）不受
# 影响。私网/回环/链路本地（含云 metadata 169.254.169.254）/
# 保留段 DROP，公网默认放行（短信网关余额等授权接口照常）。
# SCRIPT_NETWORK_ALLOWLIST 里的 IP/CIDR 先 ACCEPT（内网接口/DNS
# 解析器确需访问时填 IP/CIDR；主机名无法进防火墙，Python 守卫
# 仍按主机名放行，Shell 需填其 IP）。
#
# 幂等：-C 检查后才 -A/-I，重复运行不堆规则。成功后写标记文件
# 供后端判断 Shell 网络隔离是否生效（后端无权读 iptables）。
# 规则重启后丢失：systemd 部署由 sec-script-firewall.service
# 开机重装；容器/无 systemd 重跑部署脚本即重装。
set -u
SCRIPT_USER="${SCRIPT_RUN_USER:-secscript}"
MARKER="${SCRIPT_NETWORK_FIREWALL_MARKER:-/etc/security-dashboard/script-firewall.ok}"
ALLOWLIST="${SCRIPT_NETWORK_ALLOWLIST:-}"

uid="$(id -u "$SCRIPT_USER" 2>/dev/null)" || {
  echo "隔离用户 $SCRIPT_USER 不存在" >&2; exit 1; }
command -v iptables >/dev/null 2>&1 || {
  echo "iptables 不存在（apt-get install -y iptables）" >&2; exit 1; }

V4_DROP="0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16
172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16
198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4
255.255.255.255/32"
V6_DROP="::1/128 ::/128 fc00::/7 fe80::/10 ff00::/8 2001:db8::/32"

fail=0
for net in $V4_DROP; do
  iptables -C OUTPUT -m owner --uid-owner "$uid" -d "$net" -j DROP 2>/dev/null \
    || iptables -A OUTPUT -m owner --uid-owner "$uid" -d "$net" -j DROP \
    || fail=1
done
if command -v ip6tables >/dev/null 2>&1; then
  for net in $V6_DROP; do
    ip6tables -C OUTPUT -m owner --uid-owner "$uid" -d "$net" -j DROP 2>/dev/null \
      || ip6tables -A OUTPUT -m owner --uid-owner "$uid" -d "$net" -j DROP \
      || fail=1
  done
else
  echo "警告：ip6tables 不存在，IPv6 私网未限制" >&2
fi
# 白名单 ACCEPT 插到链首，优先于 DROP
OLD_IFS="$IFS"; IFS=','
for entry in $ALLOWLIST; do
  entry="$(printf '%s' "$entry" | tr -d ' ')"
  [ -n "$entry" ] || continue
  case "$entry" in
    *:*)
      ip6tables -C OUTPUT -m owner --uid-owner "$uid" -d "$entry" -j ACCEPT 2>/dev/null \
        || ip6tables -I OUTPUT 1 -m owner --uid-owner "$uid" -d "$entry" -j ACCEPT \
        || echo "警告：白名单 $entry 写入失败（需 IP/CIDR）" >&2 ;;
    *.*)
      iptables -C OUTPUT -m owner --uid-owner "$uid" -d "$entry" -j ACCEPT 2>/dev/null \
        || iptables -I OUTPUT 1 -m owner --uid-owner "$uid" -d "$entry" -j ACCEPT \
        || echo "警告：白名单 $entry 写入失败（需 IP/CIDR）" >&2 ;;
    *)
      echo "警告：白名单 $entry 是主机名，防火墙只认 IP/CIDR，Shell 访问需填 IP" >&2 ;;
  esac
done
IFS="$OLD_IFS"

[ "$fail" = "0" ] || { echo "防火墙规则写入失败（容器缺 NET_ADMIN？）" >&2; exit 1; }
# 校验关键规则确实在（metadata + 回环）
iptables -C OUTPUT -m owner --uid-owner "$uid" -d 169.254.0.0/16 -j DROP 2>/dev/null \
  && iptables -C OUTPUT -m owner --uid-owner "$uid" -d 127.0.0.0/8 -j DROP 2>/dev/null \
  || { echo "防火墙规则校验失败" >&2; exit 1; }

mkdir -p "$(dirname "$MARKER")"
printf 'uid=%s user=%s installed_at=%s\n' "$uid" "$SCRIPT_USER" \
  "$(date '+%Y-%m-%d %H:%M:%S')" > "$MARKER"
chmod 644 "$MARKER"
echo "脚本防火墙就绪：uid=$uid 私网/回环/metadata DROP，标记 $MARKER"
