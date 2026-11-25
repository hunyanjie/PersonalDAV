import unittest
from unittest.mock import patch


class FakeTree:
    def __init__(self):
        self.rows = []

    def delete(self, *items):
        self.rows = [row for row in self.rows if row and row[0] not in items]

    def get_children(self):
        return []

    def insert(self, parent, index, values):
        self.rows.append(values)


class FakeTab:
    def __init__(self):
        self.mounts_tree = FakeTree()


class TestRemoteMountRows(unittest.TestCase):
    def test_connection_rows_include_username_and_keep_mount_point(self):
        from ui.tabs.remote_mount_manager import RemoteMountManager

        tab = FakeTab()
        with patch("ui.tabs.remote_mount_manager.SMBService") as smb_cls, \
                patch("ui.tabs.remote_mount_manager.Database") as db_cls:
            smb_cls.return_value.get_mounted_shares.return_value = {"success": True, "data": []}
            db_cls.return_value.query.return_value = [
                ("FTP", "localhost", 21, "anonymous", "FTP://localhost:21")
            ]
            manager = RemoteMountManager(tab)
            manager.refresh()

        row = tab.mounts_tree.rows[0]
        self.assertEqual(len(row), 5)
        self.assertEqual(row[2], "anonymous")
        self.assertEqual(row[3], "FTP://localhost:21")
        self.assertEqual(row[4], "已保存连接")

    def test_smb_rows_keep_mount_point_in_last_column(self):
        from ui.tabs.remote_mount_manager import RemoteMountManager

        tab = FakeTab()
        with patch("ui.tabs.remote_mount_manager.SMBService") as smb_cls, \
                patch("ui.tabs.remote_mount_manager.Database") as db_cls:
            smb_cls.return_value.get_mounted_shares.return_value = {
                "success": True,
                "data": [{
                    "server": "nas",
                    "username": "alice",
                    "share": "photos",
                    "mount_point": "/mnt/smb/photos",
                }],
            }
            db_cls.return_value.query.return_value = []
            manager = RemoteMountManager(tab)
            manager.refresh()

        row = tab.mounts_tree.rows[0]
        self.assertEqual(row, ("SMB", "nas", "alice", "photos", "/mnt/smb/photos"))


if __name__ == "__main__":
    unittest.main()
