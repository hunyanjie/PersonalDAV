"""示例插件：监听联系人变更并记录日志。"""

from utils.event_bus import EVENT_CONTACTS_CHANGED


def on_load(ctx):
    ctx.log("示例插件已加载")

    def on_contacts_changed(*args, **kwargs):
        ctx.log("收到联系人变更事件")

    ctx.on(EVENT_CONTACTS_CHANGED, on_contacts_changed)
