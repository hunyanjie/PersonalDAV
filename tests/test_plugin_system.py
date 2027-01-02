import json
import os
import shutil
import tempfile
import unittest

from services.plugin_manager import PluginManager
from utils.event_bus import event_bus


def _write_plugin(root, plugin_id, *, enabled_by_default=False, body=None, entry=None, manifest_extra=None):
    directory = os.path.join(root, plugin_id)
    os.makedirs(directory, exist_ok=True)
    manifest = {
        "id": plugin_id,
        "name": plugin_id,
        "version": "1.0.0",
        "enabled_by_default": enabled_by_default,
    }
    if entry is not None:
        manifest["entry"] = entry
    if manifest_extra:
        manifest.update(manifest_extra)
    with open(os.path.join(directory, "plugin.json"), "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, ensure_ascii=False)
    if body is not None:
        actual_entry = entry or "main.py"
        target = os.path.join(directory, actual_entry)
        os.makedirs(os.path.dirname(target) or directory, exist_ok=True)
        with open(target, "w", encoding="utf-8") as handle:
            handle.write(body)


class TestPluginSystem(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pdav-plugins-")

    def tearDown(self):
        for plugin_id in list(getattr(self, "_loaded", [])):
            try:
                self.manager.unload_plugin(plugin_id)
            except Exception:
                pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _manager(self):
        self.manager = PluginManager(self.tmp)
        self._loaded = []
        return self.manager

    def test_disabled_plugin_is_scanned_but_not_loaded(self):
        _write_plugin(self.tmp, "demo", body="def on_load(ctx):\n    pass\n")
        manager = self._manager()
        items = manager.list_plugins()
        self.assertEqual([item["id"] for item in items], ["demo"])
        self.assertFalse(items[0]["loaded"])
        self.assertEqual(manager.load_enabled(enabled_ids=[]), [])

    def test_default_entry_is_main_py(self):
        _write_plugin(self.tmp, "defaultmain", body="def on_load(ctx):\n    pass\n")
        manager = self._manager()
        manager.load_plugin("defaultmain")
        self.assertTrue(manager._records["defaultmain"].loaded)
        self.assertEqual(manager._records["defaultmain"].entry.name, "main.py")

    def test_entry_can_point_to_nested_path(self):
        _write_plugin(
            self.tmp,
            "nested",
            entry="src/plugin/main.py",
            body="def on_load(ctx):\n    pass\n",
        )
        manager = self._manager()
        manager.load_plugin("nested")
        self.assertTrue(manager._records["nested"].loaded)
        self.assertEqual(manager._records["nested"].entry.name, "main.py")

    def test_entry_alias_main_is_supported(self):
        _write_plugin(
            self.tmp,
            "aliasmain",
            body="def on_load(ctx):\n    pass\n",
            manifest_extra={"main": "custom/main.py"},
        )
        os.makedirs(os.path.join(self.tmp, "aliasmain", "custom"), exist_ok=True)
        with open(os.path.join(self.tmp, "aliasmain", "custom", "main.py"), "w", encoding="utf-8") as handle:
            handle.write("def on_load(ctx):\n    pass\n")
        manager = self._manager()
        manager.load_plugin("aliasmain")
        self.assertTrue(manager._records["aliasmain"].loaded)

    def test_enabled_plugin_receives_event_and_unsubscribe_on_unload(self):
        body = (
            "events = []\n"
            "def on_load(ctx):\n"
            "    def handler(*args, **kwargs):\n"
            "        events.append((args, kwargs))\n"
            "    ctx.on('pdav_test_event', handler)\n"
            "def on_unload():\n"
            "    events.append('unloaded')\n"
        )
        _write_plugin(self.tmp, "listener", body=body)
        manager = self._manager()
        results = manager.load_enabled(enabled_ids=["listener"])
        self.assertEqual(results[0]["id"], "listener")
        self.assertTrue(results[0]["loaded"])
        module = manager._records["listener"].module
        event_bus.publish("pdav_test_event", "hello")
        self.assertEqual(module.events, [(("hello",), {})])
        self.assertTrue(manager.unload_plugin("listener"))
        self.assertEqual(module.events[-1], "unloaded")
        event_bus.publish("pdav_test_event", "after")
        self.assertEqual(len(module.events), 2)

    def test_enabled_by_default_loads_without_setting(self):
        _write_plugin(self.tmp, "auto", enabled_by_default=True, body="def on_load(ctx):\n    pass\n")
        manager = self._manager()
        results = manager.load_enabled(enabled_ids=[])
        self.assertEqual([item["id"] for item in results], ["auto"])
        self.assertTrue(results[0]["loaded"])

    def test_plugin_load_error_is_isolated(self):
        _write_plugin(
            self.tmp,
            "broken",
            body="def on_load(ctx):\n    raise RuntimeError('boom')\n",
        )
        _write_plugin(self.tmp, "good", body="def on_load(ctx):\n    pass\n")
        manager = self._manager()
        manager.load_plugin("broken")
        self.assertFalse(manager._records["broken"].loaded)
        self.assertIn("boom", manager._records["broken"].error)
        manager.load_plugin("good")
        self.assertTrue(manager._records["good"].loaded)

    def test_path_traversal_manifest_is_rejected(self):
        _write_plugin(self.tmp, "escape", body="", entry="../../outside.py")
        manager = self._manager()
        self.assertEqual(manager.list_plugins(), [])

    def test_reload_replaces_hook(self):
        _write_plugin(
            self.tmp,
            "reloadable",
            body=(
                "events = []\n"
                "def on_load(ctx):\n"
                "    ctx.on('pdav_reload_event', lambda *a: events.append('v1'))\n"
            ),
        )
        manager = self._manager()
        manager.load_plugin("reloadable")
        first = manager._records["reloadable"].module
        with open(os.path.join(self.tmp, "reloadable", "main.py"), "w", encoding="utf-8") as handle:
            handle.write(
                "events = []\n"
                "def on_load(ctx):\n"
                "    ctx.on('pdav_reload_event', lambda *a: events.append('v2'))\n"
            )
        manager.reload_plugin("reloadable")
        second = manager._records["reloadable"].module
        event_bus.publish("pdav_reload_event")
        self.assertEqual(first.events, [])
        self.assertEqual(second.events, ["v2"])

    def test_set_enabled_persists_and_loads(self):
        from services.settings_service import SettingsService
        from tests._test_db import init_temp_db
        init_temp_db("pdav-plugins-")
        SettingsService._instance = None
        SettingsService._cache.clear()
        _write_plugin(self.tmp, "demo", body="loaded = True\n")
        mgr = PluginManager(self.tmp)
        self.assertFalse(mgr.is_enabled("demo"))
        record = mgr.set_enabled("demo", True)
        self.assertTrue(record.loaded)
        self.assertTrue(mgr.is_enabled("demo"))
        self.assertIn("demo", SettingsService().get_setting("enabled_plugins", ""))
        mgr.set_enabled("demo", False)
        self.assertFalse(mgr.is_enabled("demo"))
        self.assertFalse(mgr._records["demo"].loaded)

    def test_plugin_warning_is_recorded(self):
        _write_plugin(
            self.tmp,
            "needsconfig",
            body="def on_load(ctx):\n    ctx.log('missing config', 'warning')\n",
        )
        manager = self._manager()
        record = manager.load_plugin("needsconfig")
        self.assertTrue(record.loaded)
        self.assertIn("missing config", record.warning)
        self.assertEqual(record.to_dict()["warning"], record.warning)
        self.assertEqual(record.unread_count(), 1)
        self.assertEqual(record.to_dict()["unread"], 1)
        self.assertEqual(record.to_dict()["issues"][0]["message"], "missing config")
        manager.mark_read("needsconfig")
        self.assertEqual(record.unread_count(), 0)
        manager.unload_plugin("needsconfig")
        self.assertEqual(manager._records["needsconfig"].warning, "")

    def test_manifest_settings_keys_are_exposed(self):
        _write_plugin(
            self.tmp,
            "configurable",
            body="def on_load(ctx):\n    pass\n",
            manifest_extra={"settings": ["mqtt_broker", "mqtt_tls"]},
        )
        manager = self._manager()
        items = manager.list_plugins()
        self.assertEqual(items[0]["settings"], ["mqtt_broker", "mqtt_tls"])

    def test_rescan_keeps_loaded_state_and_unread_issues(self):
        _write_plugin(
            self.tmp,
            "sticky",
            body="def on_load(ctx):\n    ctx.log('need config', 'warning')\n",
        )
        manager = self._manager()
        manager.load_plugin("sticky")
        manager.scan()
        record = manager._records["sticky"]
        self.assertTrue(record.loaded)
        self.assertEqual(record.unread_count(), 1)
        self.assertIn("need config", record.issues[0]["message"])

    def test_context_unsubscribe_function(self):
        _write_plugin(
            self.tmp,
            "cancel",
            body=(
                "events = []\n"
                "def on_load(ctx):\n"
                "    cancel = ctx.on('pdav_cancel_event', lambda *a: events.append('hit'))\n"
                "    cancel()\n"
            ),
        )
        manager = self._manager()
        manager.load_plugin("cancel")
        event_bus.publish("pdav_cancel_event")
        self.assertEqual(manager._records["cancel"].module.events, [])


if __name__ == "__main__":
    unittest.main()
