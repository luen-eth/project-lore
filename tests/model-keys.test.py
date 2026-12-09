"""Exercise the production vault schema in SQLite, without compiling Lore."""
import pathlib
import re
import sqlite3
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCHEMA = re.search(r'const SCHEMA: &str = r#"(.*?)"#;',
                   (ROOT / "src/db/modelkeys.rs").read_text(), re.S).group(1)


class VaultReferences(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.executescript(SCHEMA)
        self.db.execute("INSERT INTO model_api_keys(id,provider,name,nonce,secret) VALUES(?,?,?,?,?)",
                        ("a", "anthropic", "Team", b"nonce", b"ciphertext"))
        self.db.execute("INSERT INTO model_api_keys(id,provider,name,nonce,secret) VALUES(?,?,?,?,?)",
                        ("b", "deepseek", "Team", b"nonce2", b"ciphertext2"))
        self.db.commit()

    def tearDown(self):
        self.db.close()

    def test_migration_can_run_twice_without_losing_keys(self):
        self.db.executescript(SCHEMA)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM model_api_keys").fetchone()[0], 2)

    def test_cross_provider_binding_rejected_even_without_fk_pragma(self):
        self.assertEqual(self.db.execute("PRAGMA foreign_keys").fetchone()[0], 0)
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("INSERT INTO model_key_bindings VALUES('whatsapp','deepseek','a','now')")
        self.db.execute("INSERT INTO model_key_bindings VALUES('whatsapp','anthropic','a','now')")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE model_key_bindings SET key_id='b'")

    def test_rotation_preserves_both_consumer_references(self):
        for consumer in ("whatsapp", "builtin:claude-builtin"):
            self.db.execute("INSERT INTO model_key_bindings VALUES(?,'anthropic','a','now')", (consumer,))
        self.db.execute("UPDATE model_api_keys SET secret=?,revision=revision+1 WHERE id='a' AND revision=1", (b"new cipher",))
        self.assertEqual(self.db.execute("SELECT revision FROM model_api_keys WHERE id='a'").fetchone()[0], 2)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM model_key_bindings WHERE key_id='a'").fetchone()[0], 2)
        self.assertEqual(self.db.execute("UPDATE model_api_keys SET secret=? WHERE id='a' AND revision=1", (b"stale",)).rowcount, 0)

    def test_bound_key_cannot_be_deleted_or_reassigned(self):
        self.db.execute("INSERT INTO model_key_bindings VALUES('whatsapp','anthropic','a','now')")
        for sql in ("DELETE FROM model_api_keys WHERE id='a'", "UPDATE model_api_keys SET provider='openai' WHERE id='a'", "UPDATE model_api_keys SET id='other' WHERE id='a'"):
            with self.assertRaises(sqlite3.IntegrityError):
                self.db.execute(sql)

    def test_disconnection_retains_durable_opt_out(self):
        self.db.execute("INSERT INTO model_key_bindings VALUES('whatsapp','anthropic','a','now')")
        self.db.execute("UPDATE model_key_bindings SET key_id=NULL")
        self.db.execute("DELETE FROM model_api_keys WHERE id='a'")
        self.assertEqual(self.db.execute("SELECT key_id FROM model_key_bindings WHERE consumer='whatsapp'").fetchone(), (None,))

    def test_binding_and_mode_change_rollback_together(self):
        with self.assertRaises(sqlite3.IntegrityError):
            with self.db:
                self.db.execute("INSERT INTO model_key_bindings VALUES('builtin:claude-builtin','anthropic','a','now')")
                self.db.execute("INSERT INTO model_agent_auth VALUES('claude-builtin','invalid')")
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM model_key_bindings").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
