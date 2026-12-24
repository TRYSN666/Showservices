#!/bin/sh
# showservices 安装: /usr/local/bin/showservices 命令 (TUI, 无需 systemd 服务)
set -eu

SRC=$(cd "$(dirname "$0")/.." && pwd)

chmod 0755 "$SRC/showservices.py"
ln -sfn "$SRC/showservices.py" /usr/local/bin/showservices

# 修补 terminfo: cud1=\n (LF) 时 ncurses 对"向下移动"会合成参数错误的
# VPR 相对移动, 首屏自上而下整屏错位; 给常见 TERM 各编一份 cud1=\E[B
# 的私有 terminfo 目录, TUI 启动时通过 TERMINFO 优先使用。
TERM_DIR="$SRC/terminfo"
rm -rf "$TERM_DIR"
mkdir -p "$TERM_DIR"
for t in xterm-256color xterm xterm-direct screen-256color tmux-256color \
         st-256color vt100 vt220 linux ansi; do
    if infocmp -1 "$t" >/dev/null 2>&1; then
        infocmp -1 "$t" | tail -n +2 | sed 's/cud1=\\n/cud1=\\E[B/' \
            | tic -o "$TERM_DIR" - >/dev/null 2>&1 || true
    fi
done

# 清理旧版 web 面板残留
if [ -f /etc/systemd/system/showservices.service ]; then
    systemctl disable --now showservices.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/showservices.service
    systemctl daemon-reload
fi
rm -rf "$SRC/web" "$SRC/deploy/showservices.service"

echo "showservices 已安装:"
echo "  showservices          TUI 面板 (项目大类 → 详细业务)"
echo "  showservices table    终端表格"
echo "  showservices --json   JSON 输出"
