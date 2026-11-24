import os
import tempfile
import unittest

from utils.path_helper import remap_legacy_project_path


class TestLegacyProjectPath(unittest.TestCase):
    def test_remaps_old_project_prefix_when_target_exists(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = os.path.join(tmp, "PersonalDAV")
            data = os.path.join(project, "data")
            os.makedirs(data)
            old = "D:/old/location/PersonalDAV/data"
            self.assertEqual(remap_legacy_project_path(old, project), data)

    def test_keeps_path_when_no_matching_suffix(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = os.path.join(tmp, "PersonalDAV")
            os.makedirs(project)
            old = "D:/old/location/PersonalDAV/not-there"
            self.assertEqual(remap_legacy_project_path(old, project), old)


if __name__ == "__main__":
    unittest.main()
