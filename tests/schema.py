"""Exercise embedded SQL on SQLite independently of the in-memory ACL."""
import sqlite3
import unittest
from pathlib import Path

MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations"


class SchemaTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript("""
            PRAGMA foreign_keys = ON;
            CREATE TABLE users(id INTEGER PRIMARY KEY);
            INSERT INTO users VALUES (7);
        """)
        self.db.executescript((MIGRATIONS / "up.sql").read_text())
        self.db.executescript("""
            INSERT INTO roles(name,slug) VALUES ('Admin','admin');
            INSERT INTO permissions(name,slug) VALUES ('View','view');
            INSERT INTO permission_role(permission_id,role_id) VALUES (1,1);
            INSERT INTO role_user(role_id,user_id) VALUES (1,7);
            INSERT INTO permission_user(permission_id,user_id) VALUES (1,7);
        """)

    def test_defaults_and_failed_writes(self):
        for sql in [
            "INSERT INTO permissions(name,slug) VALUES ('Other','view')",
            "INSERT INTO roles(name,slug) VALUES ('Other','admin')",
            "INSERT INTO role_user(role_id,user_id) VALUES (9,7)",
        ]:
            with self.assertRaises(sqlite3.IntegrityError):
                self.db.execute(sql)
        self.assertEqual(self.db.execute("SELECT resource,system FROM permissions").fetchall(),
                         [("System", 0)])
        self.assertEqual(self.db.execute("SELECT role_id,user_id FROM role_user").fetchall(), [(1,7)])

    def test_revoke_direct_then_cascade(self):
        self.db.execute("DELETE FROM permission_user WHERE user_id=7")
        query = """SELECT slug FROM permissions JOIN permission_role ON permissions.id=permission_id
                   JOIN role_user USING(role_id) WHERE user_id=7"""
        self.assertEqual(self.db.execute(query).fetchall(), [("view",)])
        self.db.execute("DELETE FROM roles")
        self.assertEqual(self.db.execute(query).fetchall(), [])
        for table in ["role_user", "permission_role"]:
            self.assertEqual(self.db.execute(f"SELECT * FROM {table}").fetchall(), [])

    def test_scopes_do_not_coerce_numeric_slugs_or_duplicate_users(self):
        self.db.executescript("""
            INSERT INTO users VALUES (8);
            INSERT INTO roles(name,slug) VALUES ('Member','1');
            INSERT INTO role_user(role_id,user_id) VALUES (2,8),(1,7);
        """)
        sql = (MIGRATIONS.parent / "queries/having_roles.sql").read_text()
        for keys, expected in [
            ('[1]', [(7,)]), ('["1"]', [(8,)]), ('[2,"admin"]', [(7,), (8,)]),
            ('[]', []), ('[true,null,"other"]', []),
        ]:
            self.assertEqual(self.db.execute(sql, (keys,)).fetchall(), expected)

    def test_combined_query_order_and_revocation(self):
        self.db.executescript("""
            INSERT INTO permissions(name,slug) VALUES ('Create','create'),('Edit','edit');
            INSERT INTO permission_user(permission_id,user_id) VALUES (2,7);
            INSERT INTO permission_role(permission_id,role_id) VALUES (3,1);
        """)
        sql = (MIGRATIONS.parent / "queries/combined.sql").read_text()
        self.assertEqual(self.db.execute(sql, (7,)).fetchall(), [("view",), ("create",), ("edit",)])
        self.db.execute("DELETE FROM permission_user WHERE permission_id=1")
        self.assertEqual(self.db.execute(sql, (7,)).fetchall(), [("create",), ("view",), ("edit",)])
        self.db.execute("DELETE FROM users WHERE id=7")
        self.assertEqual(self.db.execute(sql, (7,)).fetchall(), [])

    def test_rollback_keeps_users(self):
        self.db.executescript((MIGRATIONS / "down.sql").read_text())
        self.assertEqual(self.db.execute("SELECT * FROM users").fetchall(), [(7,)])
        self.db.executescript((MIGRATIONS / "up.sql").read_text())


if __name__ == "__main__":
    unittest.main()
