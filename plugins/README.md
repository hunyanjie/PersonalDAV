# PersonalDAV 插件目录

每个插件放在独立子目录中，例如：

```text
plugins/
└── my_plugin/
    ├── plugin.json
    └── main.py
```

`plugin.json` 示例：

```json
{
  "id": "my_plugin",
  "name": "我的插件",
  "version": "1.0.0",
  "description": "插件说明",
  "entry": "main.py",
  "enabled_by_default": false
}
```

默认入口文件是插件目录下的 `main.py`。如果入口放在子目录，可以在
`plugin.json` 中用 `entry` 指定（也兼容别名 `main`），例如：

```json
{
  "entry": "src/plugin/main.py"
}
```

入口必须位于当前插件目录内，不能使用 `../` 越出插件目录。

默认只加载在设置 `enabled_plugins` 中列出的插件；该设置可以是 JSON 数组
`["my_plugin"]` 或逗号分隔字符串 `my_plugin,other_plugin`。也可以把
`enabled_by_default` 设为 `true`。

插件入口支持 `on_load(ctx)`、`register(ctx)` 或 `setup(ctx)`，可选择导出
`on_unload()`。`ctx` 提供：

- `ctx.on(event_type, callback)`：订阅 EventBus，返回取消订阅函数
- `ctx.emit(event_type, *args, **kwargs)`：发布事件
- `ctx.get_setting(key, default)`：读取设置
- `ctx.vfs`：VFS 管理器，可通过 `ctx.vfs.register_provider("/@cloud", provider)` 注册云盘等自定义存储
- `ctx.plugin_dir` / `ctx.data_dir`：插件目录和数据目录
- `ctx.log(message, level="info")`：写日志

可用事件常量见 `utils/event_bus.py`。插件是本地受信任 Python 代码，加载前请确认来源。
