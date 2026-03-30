import os
import tempfile
import unittest
import gc

from demo_data import build_basic_demo_events, seed_events
from security_db import SecurityDatabase


class DatabaseTestCase(unittest.TestCase):
    def setUp(self):
        os.environ["DISABLE_CHROMA"] = "1"
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_security_logs.db")
        self.db = SecurityDatabase(self.db_path)

    def tearDown(self):
        self.db = None
        gc.collect()
        self.temp_dir.cleanup()
        os.environ.pop("DISABLE_CHROMA", None)

    def seed_basic_demo(self):
        return seed_events(self.db, build_basic_demo_events())


class AsyncDatabaseTestCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        os.environ["DISABLE_CHROMA"] = "1"
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_security_logs.db")
        self.db = SecurityDatabase(self.db_path)

    def tearDown(self):
        self.db = None
        gc.collect()
        self.temp_dir.cleanup()
        os.environ.pop("DISABLE_CHROMA", None)

    def seed_basic_demo(self):
        return seed_events(self.db, build_basic_demo_events())
