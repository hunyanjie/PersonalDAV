"""远程连接统一浏览：路径拆分与连接列表。"""

import unittest
from unittest.mock import patch

from services.remote_browse_service import (
    RemoteBrowseService,
    is_remote_path,
    split_remote_path,
)


class TestRemotePaths(unittest.TestCase):
    def test_remote_path_detection(self):
        self.assertTrue(is_remote_path("/@remote"))
        self.assertTrue(is_remote_path("/@remote/conn-1/docs"))
        self.assertFalse(is_remote_path("/docs"))

    def test_split_remote_path(self):
        self.assertEqual(split_remote_path("/@remote/conn-1/docs/a.txt"), ("conn-1", "/docs/a.txt"))
        self.assertEqual(split_remote_path("/@remote/conn-1"), ("conn-1", "/"))


class TestRemoteConnections(unittest.TestCase):
    def test_connections_from_saved_records(self):
        row = (7, "WEBDAV", "example.local", 8080, "alice", "", "utf-8", "我的 NAS")
        with (
            patch("services.remote_browse_service.Database") as db_cls,
            patch("services.remote_browse_service.decrypt", return_value=""),
            patch("services.smb_service.SMBService") as smb_cls,
        ):
            db_cls.return_value.query.return_value = [row]
            smb_cls.return_value.get_mounted_shares.return_value = {"success": True, "data": []}
            connections = RemoteBrowseService().connections()
        self.assertEqual(len(connections), 1)
        self.assertEqual(connections[0]["name"], "我的 NAS")
        self.assertEqual(connections[0]["protocol"], "WEBDAV")


if __name__ == "__main__":
    unittest.main()
