#!/bin/sh
set -eu

# 首次启动必须设置管理员密码，否则宿主机通过端口映射访问时无法登录。
if [ -z "${PDAV_ADMIN_PASSWORD:-}" ] && [ ! -f /data/dav_data.db ]; then
    echo "首次启动请设置 PDAV_ADMIN_PASSWORD（可写入 .env 或通过 -e 传入）。" >&2
    exit 1
fi

exec python main.py "$@"
