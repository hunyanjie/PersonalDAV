import importlib.util
import io
import os
import tempfile
import shutil
import unittest
from datetime import datetime

from services.vfs.base import VFSNotFound, normalize_vfs_path
from services.vfs.manager import VFSManager


def _load_plugin(path):
    spec = importlib.util.spec_from_file_location("pdav_test_plugin_" + os.path.basename(os.path.dirname(path)), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _FakeBody:
    def __init__(self, data):
        self._data = data
        self._pos = 0

    def read(self, n=-1):
        if n is None or n < 0:
            chunk = self._data[self._pos:]
            self._pos = len(self._data)
            return chunk
        chunk = self._data[self._pos:self._pos + n]
        self._pos += len(chunk)
        return chunk


class _FakeS3Client:
    def __init__(self):
        self.objects = {
            "root/a.txt": b"hello",
            "root/sub/b.txt": b"world",
        }

    def list_objects_v2(self, Bucket, Prefix="", Delimiter=None, MaxKeys=1000):
        prefixes = set()
        contents = []
        for key, data in self.objects.items():
            if not key.startswith(Prefix):
                continue
            rest = key[len(Prefix):]
            if Delimiter and Delimiter in rest:
                prefixes.add(Prefix + rest.split(Delimiter)[0] + Delimiter)
            else:
                contents.append({"Key": key, "Size": len(data), "LastModified": datetime(2026, 1, 1)})
        result = {"Contents": contents[:MaxKeys]}
        if prefixes:
            result["CommonPrefixes"] = [{"Prefix": p} for p in sorted(prefixes)]
        return result

    def head_object(self, Bucket, Key):
        if Key in self.objects:
            return {"ContentLength": len(self.objects[Key]), "LastModified": datetime(2026, 1, 1)}
        raise FileNotFoundError(Key)

    def get_object(self, Bucket, Key):
        if Key not in self.objects:
            raise FileNotFoundError(Key)
        return {"Body": _FakeBody(self.objects[Key])}


class TestIntegrations(unittest.TestCase):
    def setUp(self):
        from tests._test_db import init_temp_db
        init_temp_db("pdav-s3-test-")
        from services.file_mount_service import FileMountService
        FileMountService._instance = None
        self.tmp = tempfile.mkdtemp(prefix="pdav-s3-test-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_s3_provider_list_stat_read(self):
        module = _load_plugin(os.path.join(os.getcwd(), "plugins", "s3_storage", "plugin.py"))
        provider = module.S3Provider(_FakeS3Client(), "bucket", "root")
        root = provider.stat("/@s3")
        self.assertTrue(root.is_dir)
        items = provider.list("/@s3")
        names = {(i.name, i.is_dir) for i in items}
        self.assertIn(("a.txt", False), names)
        self.assertIn(("sub", True), names)
        self.assertEqual(provider.read_bytes("/@s3/a.txt"), b"hello")
        with self.assertRaises(VFSNotFound):
            provider.stat("/@s3/missing.txt")
        with self.assertRaises(VFSNotFound):
            provider._key("/other/path")

    def test_vfs_manager_custom_provider_root_and_unregister(self):
        module = _load_plugin(os.path.join(os.getcwd(), "plugins", "s3_storage", "plugin.py"))
        manager = VFSManager()
        provider = module.S3Provider(_FakeS3Client(), "bucket", "root")
        manager.register_provider("/@s3", provider)
        root = manager.list("/")
        cloud = [item for item in root if item.get("path") == "/@s3"]
        self.assertEqual(len(cloud), 1)
        self.assertTrue(cloud[0]["is_dir"])
        self.assertTrue(cloud[0]["remote"])
        manager.unregister_provider("/@s3")
        self.assertFalse(any(item.get("path") == "/@s3" for item in manager.list("/")))

    def test_onedrive_and_gdrive_providers_with_fake_clients(self):
        class FakeClient:
            def __init__(self):
                self.files = {
                    "docs": {"name": "docs", "is_dir": True, "size": 0, "modified_at": "2026-01-01"},
                    "docs/a.txt": {"name": "a.txt", "is_dir": False, "size": 5, "modified_at": "2026-01-01"},
                }
            def list_children(self, rel):
                prefix = rel + "/" if rel else ""
                out = []
                for key, info in self.files.items():
                    if key.startswith(prefix) and "/" not in key[len(prefix):]:
                        out.append(dict(info))
                return out
            def stat(self, rel):
                if not rel:
                    return {"name": "Cloud", "is_dir": True, "size": 0, "modified_at": ""}
                if rel not in self.files:
                    raise KeyError(rel)
                return dict(self.files[rel])
            def read_bytes(self, rel, max_bytes=None):
                data = b"hello"
                return data[:max_bytes] if max_bytes is not None else data
            def download(self, rel, dest):
                with open(dest, "wb") as handle:
                    handle.write(b"hello")

        for folder, prefix, protocol in (("onedrive_storage", "/@onedrive", "OneDrive"), ("gdrive_storage", "/@gdrive", "Google Drive")):
            module = _load_plugin(os.path.join(os.getcwd(), "plugins", folder, "plugin.py"))
            provider_cls = module.OneDriveProvider if folder == "onedrive_storage" else module.GoogleDriveProvider
            provider = provider_cls(FakeClient())
            root = provider.stat(prefix)
            self.assertTrue(root.is_dir)
            items = provider.list(prefix)
            names = {(i.name, i.is_dir) for i in items}
            self.assertIn(("docs", True), names)
            sub = provider.list(f"{prefix}/docs")
            self.assertEqual(sub[0].name, "a.txt")
            self.assertEqual(sub[0].path, f"{prefix}/docs/a.txt")
            self.assertEqual(sub[0].protocol, protocol)
            self.assertEqual(provider.read_bytes(f"{prefix}/docs/a.txt"), b"hello")
            with self.assertRaises(VFSNotFound):
                provider.stat(f"{prefix}/missing.txt")
            with self.assertRaises(VFSNotFound):
                provider._rel("/other/path")

    def test_mqtt_payload(self):
        module = _load_plugin(os.path.join(os.getcwd(), "plugins", "mqtt_notifier", "plugin.py"))
        import json
        data = json.loads(module._payload("contacts_changed", ("uid-1",), {}))
        self.assertEqual(data["source"], "PersonalDAV")
        self.assertEqual(data["event"], "contacts_changed")
        self.assertEqual(data["detail"], "uid-1")


if __name__ == "__main__":
    unittest.main()
