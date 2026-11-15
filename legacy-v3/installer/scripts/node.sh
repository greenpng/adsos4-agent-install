#!/usr/bin/env bash
# AdsOS 添加节点命令的引导脚本（docs/06-operations/installation.md 第 8 节，docs/02-architecture/node-lifecycle.md
# 第 5.2 节第 1 步）。面板生成的添加节点命令下载并执行它：
#
#   curl -fsSL https://get.example.com/platform/<平台版本>/node.sh | sudo bash -s -- \
#     --gateway <端点列表> --ca-sha256 <指纹> --ticket <加入票据>
#
# 它只做三件事：检查运行条件；把本平台版本的 adsos-agent 下载到节点代理状态目录中的程序目录，核对内嵌的
# SHA-256；然后以 exec 把执行交给 adsos-agent join。加入票据经环境变量 ADSOS_JOIN_TICKET 交给节点代理，exec
# 之后不再出现在本进程的命令行中。
#
# 本文件是模板：下面以 ADSOS_ 开头、值为 @...@ 的赋值由发布工具（adsos-release node-script）按签名的平台版本
# 清单和下载服务的地址写入，模板本身拒绝执行。每个平台版本一份，节点代理与面板同一平台版本（不能比面板新，
# 升级与回滚 Q-97）。其余参数原样交给 adsos-agent join，--state-dir 不接受。再次执行时已经下载且一致的程序
# 不再下载。
#
# 退出码：1 下载或核对失败；2 用法错误或运行条件不满足；交给节点代理之后由 adsos-agent join 决定（0 入网成功
# 或已经入网）。
set -euo pipefail

ADSOS_PLATFORM_VERSION='@platform_version@'
ADSOS_DOWNLOAD_URL='@download_url@'
ADSOS_AGENT_SHA256='@agent_sha256@'
# 1 只出现在测试环境的平台版本中：下载服务的地址可以是 http。
ADSOS_ALLOW_HTTP='@allow_http@'

STATE_DIR=/var/lib/adsos-agent

say() { printf 'node.sh: %s\n' "$*" >&2; }

die() {
  local code="$1"
  shift
  say "$*"
  exit "$code"
}

check_environment() {
  case "$ADSOS_PLATFORM_VERSION" in
    @*) die 2 "这是未生成的模板，请使用面板中生成的添加节点命令" ;;
  esac
  [ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] ||
    die 2 "只支持 Linux x86_64，本机是 $(uname -s) $(uname -m)"
  [ "$(id -u)" = 0 ] || die 2 "需要以 root 身份执行（在添加节点命令中使用 sudo）"
  local c
  for c in curl sha256sum mktemp; do
    command -v "$c" >/dev/null 2>&1 || die 2 "缺少命令 $c，请先安装后重试"
  done
}

# check_state_dir：状态目录必须是 root 拥有、权限 0700 的目录，不是符号链接；不存在时创建。与节点代理的规则
# 一致（节点生命周期第 3.3 节），不自动收紧权限。
check_state_dir() {
  if [ ! -e "$STATE_DIR" ] && [ ! -L "$STATE_DIR" ]; then
    mkdir -p "${STATE_DIR%/*}"
    mkdir -m 0700 "$STATE_DIR"
  fi
  [ ! -L "$STATE_DIR" ] && [ -d "$STATE_DIR" ] || die 2 "$STATE_DIR 不是目录"
  local owner mode
  owner="$(stat -c %u "$STATE_DIR")"
  mode="$(stat -c %a "$STATE_DIR")"
  [ "$owner" = 0 ] && [ "$mode" = 700 ] ||
    die 2 "$STATE_DIR 的属主是 uid $owner、权限是 $mode，应当是 root 和 700；请确认目录没有被他人改动后再修正"
}

# 正在下载的临时文件，中断时删除。
partial=""

cleanup() {
  [ -z "$partial" ] || rm -f -- "$partial"
}

# fetch <下载服务上平台版本目录中的路径> <SHA-256> <目标文件>：已有且一致时不下载；否则下载到临时文件，核对后
# 改名。
fetch() {
  local path="$1" want="$2" dest="$3" got
  if [ -f "$dest" ] && [ ! -L "$dest" ]; then
    got="$(sha256sum <"$dest" | cut -d' ' -f1)"
    if [ "$got" = "$want" ]; then
      say "$path 已经存在且一致"
      return 0
    fi
  fi
  local proto='=https'
  [ "$ADSOS_ALLOW_HTTP" != 1 ] || proto='=http,https'
  partial="$(mktemp --suffix=.partial "$dest.XXXXXX")"
  say "下载 $path"
  if ! curl --fail --silent --show-error --location --proto "$proto" --proto-redir "$proto" --connect-timeout 20 \
    --max-time 600 --retry 3 --retry-delay 2 -o "$partial" "$ADSOS_DOWNLOAD_URL/platform/$ADSOS_PLATFORM_VERSION/$path"; then
    die 1 "下载 $path 失败；请检查本机到 $ADSOS_DOWNLOAD_URL 的网络（含代理设置）后重新执行添加节点命令"
  fi
  got="$(sha256sum <"$partial" | cut -d' ' -f1)"
  if [ "$got" != "$want" ]; then
    die 1 "$path 的 SHA-256 是 $got，与本脚本中的 $want 不一致，已删除下载的文件；请从面板重新复制添加节点命令后重试，仍然不一致时请联系官方"
  fi
  chmod 0755 "$partial"
  mv -f -- "$partial" "$dest"
  partial=""
}

main() {
  local ticket="" args=()
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --ticket)
        [ "$#" -ge 2 ] || die 2 "--ticket 需要一个值"
        ticket="$2"
        shift 2
        ;;
      --ticket=*)
        ticket="${1#--ticket=}"
        shift
        ;;
      --state-dir | --state-dir=*)
        die 2 "$1 不能经本脚本指定"
        ;;
      *)
        args+=("$1")
        shift
        ;;
    esac
  done
  [ -n "$ticket" ] || die 2 "缺少 --ticket；请从面板复制完整的添加节点命令"
  check_environment
  trap cleanup EXIT
  trap 'exit 130' INT TERM HUP
  umask 022
  check_state_dir
  local bin="$STATE_DIR/bin/$ADSOS_PLATFORM_VERSION"
  mkdir -p "$bin"
  say "AdsOS 平台版本 $ADSOS_PLATFORM_VERSION"
  fetch bin/adsos-agent "$ADSOS_AGENT_SHA256" "$bin/adsos-agent"
  export ADSOS_JOIN_TICKET="$ticket"
  say "交给 adsos-agent join 执行"
  # 标准输入是添加节点命令的管道（本脚本的其余部分），节点代理不需要它。
  exec "$bin/adsos-agent" join "${args[@]}" </dev/null
}

# 整个脚本读完之后才执行：经管道下载时，传输中断不会执行半个脚本。
main "$@"
