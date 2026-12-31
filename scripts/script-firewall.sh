#!/usr/bin/env bash
# 脚本隔离用户出站私网防火墙（OS 级，Python/Shell 统一策略）。
# 独立链 SECSCRIPT_OUT，跳转插 OUTPUT 链首，防已有 ACCEPT 绕过。
# 标记只在 IPv4+IPv6（或 IPv6 内核禁用）全部校验成功后写入；
# 任一失败删除旧标记并退出非零。动手前先删旧标记，安装中途被杀
# 也不留过期成功标记。标记绑定 boot_id + 网络命名空间 inode +
# 已装规则 sha256 摘要：重启/容器重建后后端凭 boot_id/netns
# 判旧标记过期（规则已随之消失），不拿旧标记冒充生效。
set -u
SCRIPT_USER="${SCRIPT_RUN_USER:-secscript}"
MARKER="${SCRIPT_NETWORK_FIREWALL_MARKER:-/etc/security-dashboard/script-firewall.ok}"
ALLOWLIST="${SCRIPT_NETWORK_ALLOWLIST:-}"
CHAIN="SECSCRIPT_OUT"
fail_exit() { echo "$1" >&2; rm -f "$MARKER" 2>/dev/null || true; exit 1; }
# 先删旧标记：重装期间/失败后都不能让旧标记继续冒充生效。
rm -f "$MARKER" 2>/dev/null || true
uid="$(id -u "$SCRIPT_USER" 2>/dev/null)" || fail_exit "隔离用户 $SCRIPT_USER 不存在"
command -v iptables >/dev/null 2>&1 || fail_exit "iptables 不存在（apt-get install -y iptables）"
V4_DROP="0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 255.255.255.255/32"
V6_DROP="::1/128 ::/128 fc00::/7 fe80::/10 ff00::/8 2001:db8::/32"
ipv6_state="ok"
if ! command -v ip6tables >/dev/null 2>&1; then
  if [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null)" = "1" ]; then
    ipv6_state="disabled"
  else
    fail_exit "ip6tables 不存在且 IPv6 未禁用，IPv6 私网无法限制，拒绝写成功标记"
  fi
fi
build_chain() {
  local bin="$1" drops="$2" family="$3" net entry old_ifs
  "$bin" -N "$CHAIN" 2>/dev/null || true
  "$bin" -F "$CHAIN" || return 1
  old_ifs="$IFS"; IFS=','
  for entry in $ALLOWLIST; do
    entry="$(printf '%s' "$entry" | tr -d ' ')"
    [ -n "$entry" ] || continue
    case "$entry" in
      *:*) [ "$family" = "6" ] && { "$bin" -A "$CHAIN" -m owner --uid-owner "$uid" -d "$entry" -j ACCEPT || echo "警告：白名单 $entry 写入失败（需 IP/CIDR）" >&2; } ;;
      *.*) [ "$family" = "4" ] && { "$bin" -A "$CHAIN" -m owner --uid-owner "$uid" -d "$entry" -j ACCEPT || echo "警告：白名单 $entry 写入失败（需 IP/CIDR）" >&2; } ;;
      *) [ "$family" = "4" ] && echo "警告：白名单 $entry 是主机名，防火墙只认 IP/CIDR" >&2 ;;
    esac
  done
  IFS="$old_ifs"
  for net in $drops; do
    "$bin" -A "$CHAIN" -m owner --uid-owner "$uid" -d "$net" -j DROP || return 1
  done
  while "$bin" -C OUTPUT -j "$CHAIN" 2>/dev/null; do
    "$bin" -D OUTPUT -j "$CHAIN" || break
  done
  "$bin" -I OUTPUT 1 -j "$CHAIN" || return 1
  [ "$("$bin" -S OUTPUT 2>/dev/null | sed -n '2p')" = "-A OUTPUT -j $CHAIN" ] || return 1
}
build_chain iptables "$V4_DROP" 4 || fail_exit "IPv4 防火墙规则写入失败（容器缺 NET_ADMIN？）"
iptables -C "$CHAIN" -m owner --uid-owner "$uid" -d 169.254.0.0/16 -j DROP \
  && iptables -C "$CHAIN" -m owner --uid-owner "$uid" -d 127.0.0.0/8 -j DROP \
  || fail_exit "IPv4 防火墙规则校验失败"
if [ "$ipv6_state" = "ok" ]; then
  build_chain ip6tables "$V6_DROP" 6 || fail_exit "IPv6 防火墙规则写入失败（容器缺 NET_ADMIN？）"
  ip6tables -C "$CHAIN" -m owner --uid-owner "$uid" -d ::1/128 -j DROP \
    && ip6tables -C "$CHAIN" -m owner --uid-owner "$uid" -d fe80::/10 -j DROP \
    || fail_exit "IPv6 防火墙规则校验失败"
fi
boot_id="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"
[ -n "$boot_id" ] || fail_exit "读不到 boot_id，无法写新鲜度绑定标记"
netns="$(stat -c %i /proc/self/ns/net 2>/dev/null)"
[ -n "$netns" ] || fail_exit "读不到网络命名空间 inode，无法写新鲜度绑定标记"
command -v sha256sum >/dev/null 2>&1 || fail_exit "sha256sum 不存在，无法计算规则摘要"
iptables -S "$CHAIN" >/dev/null 2>&1 || fail_exit "IPv4 规则读回失败，拒绝写标记"
if [ "$ipv6_state" = "ok" ]; then
  ip6tables -S "$CHAIN" >/dev/null 2>&1 || fail_exit "IPv6 规则读回失败，拒绝写标记"
fi
rules_digest="$({ echo "uid=$uid chain=$CHAIN v6=$ipv6_state"; iptables -S "$CHAIN"; if [ "$ipv6_state" = "ok" ]; then ip6tables -S "$CHAIN"; else echo "v6=disabled"; fi; } | sha256sum | cut -d' ' -f1)"
case "$rules_digest" in
  *[!0-9a-f]*|"") fail_exit "规则摘要计算失败" ;;
esac
[ "${#rules_digest}" = "64" ] || fail_exit "规则摘要计算失败"
mkdir -p "$(dirname "$MARKER")" || fail_exit "标记目录创建失败"
marker_tmp="$(mktemp "$(dirname "$MARKER")/.script-firewall.ok.XXXXXX")" || fail_exit "标记临时文件创建失败"
printf 'uid=%s user=%s chain=%s v4=ok v6=%s boot_id=%s netns=%s rules_digest=%s installed_at=%s\n' \
  "$uid" "$SCRIPT_USER" "$CHAIN" "$ipv6_state" "$boot_id" "$netns" "$rules_digest" \
  "$(date '+%Y-%m-%dT%H:%M:%S%z')" > "$marker_tmp" || { rm -f "$marker_tmp"; fail_exit "标记写入失败"; }
chmod 644 "$marker_tmp"
mv -f "$marker_tmp" "$MARKER" || { rm -f "$marker_tmp"; fail_exit "标记落位失败"; }
echo "脚本防火墙就绪：uid=$uid 独立链 $CHAIN 私网/回环/metadata DROP（v6=$ipv6_state），标记 $MARKER"
