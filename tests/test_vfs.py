import os
import tempfile
import unittest

from services.vfs import (
    LocalVFSProvider,
    RemoteVFSProvider,
    VFSAccessDenied,
    VFSManager,
    VFSNotFound,
    VFSProvider,
    VFSReadOnly,
    VFSStat,
    normalize_vfs_path,
)


class FakeMountService:
    def __init__(self, root):
        self.root = root

    def get_root_entries(self):
        return [{
            "name": "docs",
            "path": "/docs",
            "is_dir": True,
            "size": 0,
            "modified_at": "2026-01-01T00:00:00",
        }]

    def resolve(self, path):
        if path == "/":
            raise ValueError("Root path")
        if path == "/docs":
            return "docs", self.root
        if path == "/docs/traversal":
            raise ValueError("Path traversal")
        if path.startswith("/docs/"):
            return "docs", os.path.join(self.root, path[len("/docs/"):])
        raise ValueError(f"Mount not found: {path}")


class FakeTemporaryFile:
    def __init__(self, target):
        self.target = target


class FakeRemoteService:
    def __init__(self, target):
        self.target = target

    def root_entries(self):
        return [{
            "name": "NAS",
            "path": "/@remote/conn-1",
            "is_dir": True,
            "size": 0,
            "modified_at": "",
            "remote": True,
            "protocol": "WEBDAV",
        }]

    def get(self, key):
        if key == "conn-1":
            return {"name": "NAS", "protocol": "WEBDAV"}
        return None

    def list(self, key, subpath):
        if key != "conn-1":
            raise FileNotFoundError("连接不存在")
        if subpath == "/":
            return [{
                "name": "a.txt",
                "path": "/@remote/conn-1/a.txt",
                "is_dir": False,
                "size": 3,
                "modified_at": "2026-01-01T00:00:00",
            }]
        if subpath == "/a.txt":
            raise ValueError("a.txt is file")
        raise FileNotFoundError("未找到目录")

    def fetch(self, key, subpath):
        if key == "conn-1" and subpath == "/a.txt":
            return self.target
        raise FileNotFoundError("未找到文件")


class MemoryVFSProvider(VFSProvider):
    name = "memory"
    read_only = False

    def __init__(self):
        self.files = {"/@cloud": b"", "/@cloud/hello.txt": b"hello"}

    def list(self, path):
        if path != "/@cloud":
            raise VFSNotFound(path)
        return [VFSStat("hello.txt", "/@cloud/hello.txt", False, 5, provider="memory")]

    def stat(self, path):
        if path not in self.files:
            raise VFSNotFound(path)
        return VFSStat(path.rsplit("/", 1)[-1] or "/", path, path == "/@cloud", len(self.files[path]), provider="memory")

    def materialize(self, path):
        raise NotImplementedError

    def read_bytes(self, path, max_bytes=None):
        if path not in self.files:
            raise VFSNotFound(path)
        raw = self.files[path]
        return raw if max_bytes is None else raw[: max_bytes + 1]

    def write_bytes(self, path, data):
        self.files[path] = data


class TestVFS(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pdav-vfs-")
        self.file_path = os.path.join(self.tmp, "a.txt")
        with open(self.file_path, "w", encoding="utf-8") as handle:
            handle.write("abc")
        os.makedirs(os.path.join(self.tmp, "sub"), exist_ok=True)
        with open(os.path.join(self.tmp, "sub", "b.txt"), "w", encoding="utf-8") as handle:
            handle.write("b")

    def test_normalize_path_rejects_traversal(self):
        self.assertEqual(normalize_vfs_path("docs//a.txt"), "/docs/a.txt")
        self.assertEqual(normalize_vfs_path(""), "/")
        with self.assertRaises(VFSAccessDenied):
            normalize_vfs_path("/docs/../secret")

    def test_local_provider_list_stat_read_write(self):
        provider = LocalVFSProvider(FakeMountService(self.tmp))
        root = provider.list("/")
        self.assertEqual(root[0].name, "docs")
        self.assertTrue(root[0].is_dir)
        children = provider.list("/docs")
        self.assertEqual([item.name for item in children], ["a.txt", "sub"])
        stat = provider.stat("/docs/a.txt")
        self.assertFalse(stat.is_dir)
        self.assertEqual(stat.size, 3)
        self.assertEqual(provider.read_bytes("/docs/a.txt"), b"abc")
        provider.write_bytes("/docs/a.txt", b"updated")
        self.assertEqual(provider.read_bytes("/docs/a.txt"), b"updated")
        with self.assertRaises(VFSNotFound):
            provider.list("/docs/missing")

    def test_local_provider_maps_errors(self):
        provider = LocalVFSProvider(FakeMountService(self.tmp))
        with self.assertRaises(VFSAccessDenied):
            provider.list("/docs/traversal")

    def test_remote_provider_is_read_only_and_caches(self):
        provider = RemoteVFSProvider(FakeRemoteService(self.file_path))
        root = provider.list("/@remote")
        self.assertEqual(root[0].name, "NAS")
        self.assertEqual(root[0].protocol, "WEBDAV")
        children = provider.list("/@remote/conn-1")
        self.assertEqual(children[0].path, "/@remote/conn-1/a.txt")
        self.assertTrue(children[0].read_only)
        stat = provider.stat("/@remote/conn-1/a.txt")
        self.assertEqual(stat.size, 3)
        self.assertEqual(provider.read_bytes("/@remote/conn-1/a.txt"), b"abc")
        with self.assertRaises(VFSReadOnly):
            provider.write_bytes("/@remote/conn-1/a.txt", b"x")

    def test_manager_combines_root_and_registers_custom_provider(self):
        local = LocalVFSProvider(FakeMountService(self.tmp))
        remote = RemoteVFSProvider(FakeRemoteService(self.file_path))
        manager = VFSManager(local_provider=local, remote_provider=remote)
        root_paths = [item["path"] for item in manager.list("/")]
        self.assertIn("/docs", root_paths)
        self.assertIn("/@remote/conn-1", root_paths)
        self.assertEqual(manager.materialize("/@remote/conn-1/a.txt"), self.file_path)

        memory = MemoryVFSProvider()
        manager.register_provider("/@cloud", memory)
        self.assertEqual(manager.list("/@cloud")[0]["name"], "hello.txt")
        self.assertEqual(manager.read_bytes("/@cloud/hello.txt"), b"hello")
        manager.write_bytes("/@cloud/new.txt", b"new")
        self.assertEqual(manager.read_bytes("/@cloud/new.txt"), b"new")

    def test_unknown_provider_path_falls_back_to_local(self):
        local = LocalVFSProvider(FakeMountService(self.tmp))
        manager = VFSManager(local_provider=local, remote_provider=RemoteVFSProvider(FakeRemoteService(self.file_path)))
        self.assertEqual(manager.stat("/docs/a.txt")["provider"], "local")
        with self.assertRaises(VFSNotFound):
            manager.materialize("/docs/missing.txt")


if __name__ == "__main__":
    unittest.main()
