"""MQTT 通知插件：监听 PersonalDAV 事件并发布 JSON 消息。"""

from __future__ import annotations

import json
import uuid
from datetime import datetime

from utils.event_bus import (
    EVENT_CONTACTS_CHANGED,
    EVENT_EVENTS_CHANGED,
    EVENT_SETTINGS_CHANGED,
)

_client = None


def _payload(event_type: str, args, kwargs) -> str:
    detail = None
    if args:
        try:
            detail = str(args[0])[:500]
        except Exception:
            detail = None
    return json.dumps(
        {
            "source": "PersonalDAV",
            "event": event_type,
            "detail": detail,
            "timestamp": datetime.now().isoformat(),
        },
        ensure_ascii=False,
    )


def on_load(ctx):
    global _client
    broker = str(ctx.get_setting("mqtt_broker", "") or "").strip()
    if not broker:
        ctx.log("MQTT 未配置 Broker 地址（设置键 mqtt_broker），插件暂不发布消息", "warning")
        return
    try:
        import paho.mqtt.client as mqtt
    except ImportError:
        ctx.log("缺少 paho-mqtt 依赖，请安装：pip install -e \".[mqtt]\"", "warning")
        return
    try:
        port = int(ctx.get_setting("mqtt_port", "1883") or "1883")
    except ValueError:
        port = 1883
    topic = str(ctx.get_setting("mqtt_topic", "personaldav/events") or "personaldav/events").strip()
    username = str(ctx.get_setting("mqtt_username", "") or "")
    password = str(ctx.get_setting("mqtt_password", "") or "")
    tls = str(ctx.get_setting("mqtt_tls", "False")).lower() in ("1", "true", "yes", "on")
    try:
        try:
            client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION1, client_id=f"personaldav-{uuid.uuid4().hex[:8]}")
        except AttributeError:
            client = mqtt.Client(client_id=f"personaldav-{uuid.uuid4().hex[:8]}")
        if username or password:
            client.username_pw_set(username, password)
        if tls:
            client.tls_set()
        client.connect_async(broker, port, keepalive=60)
        client.loop_start()
        _client = client
        ctx.log(f"MQTT 已连接 {broker}:{port}，主题 {topic}")

        def _on_event(event_type):
            def _handler(*args, **kwargs):
                try:
                    if _client is not None:
                        _client.publish(topic, _payload(event_type, args, kwargs), qos=0, retain=False)
                except Exception as exc:
                    ctx.log(f"MQTT 发布失败: {exc}", "warning")
            return _handler

        for event_type in (EVENT_CONTACTS_CHANGED, EVENT_EVENTS_CHANGED, EVENT_SETTINGS_CHANGED):
            ctx.on(event_type, _on_event(event_type))
    except Exception as exc:
        ctx.log(f"MQTT 启动失败: {exc}", "error")
        _client = None


def on_unload():
    global _client
    if _client is not None:
        try:
            _client.loop_stop()
            _client.disconnect()
        except Exception:
            pass
        _client = None
