"""Small no-build checks executing the production SQLite schema/predicates."""
import re
import sqlite3
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / 'crates/lore-gateway'
SOURCE = (ROOT / 'src/node/capabilities.rs').read_text()
NODE = (ROOT / 'src/node.rs').read_text()

def sql_strings(source):
    # Production SQL here uses plain Rust string literals, with no escapes.
    return [m.group(1) for m in re.finditer(r'"((?:[^"\\]|\\.)*)"', source, re.S)
            if m.group(1).lstrip().startswith(('CREATE ', 'SELECT ', 'UPDATE ', 'DELETE ', '\nCREATE ', '\n    PRAGMA'))]

class Storage(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        schema = re.search(r'const SCHEMA: &str = "(.*?)";', NODE, re.S).group(1)
        caps = re.search(r'const SCHEMA: &str = "(.*?)";', SOURCE, re.S).group(1)
        self.db.executescript(schema + caps)
        self.db.execute("INSERT INTO capability_notices VALUES ('grant','peer','Example',1,'null','[\"agent_status\"]','[]',1,'approved',200)")
        self.db.execute("INSERT INTO outbox VALUES ('response',300,'encrypted',NULL,0)")
        self.db.execute("INSERT INTO capability_outbox VALUES ('response','grant')")

    def query(self, prefix):
        return next(s for s in sql_strings(SOURCE) if s.startswith(prefix))

    def test_revoked_or_expired_grants_remove_queued_payloads(self):
        purge = self.query('DELETE FROM outbox WHERE id IN')
        self.db.execute(purge, (100,))
        self.assertEqual(self.db.execute('SELECT count(*) FROM outbox').fetchone()[0], 1)
        self.db.execute("UPDATE capability_notices SET state='revoked'")
        self.db.execute(purge, (100,))
        self.assertEqual(self.db.execute('SELECT count(*) FROM outbox').fetchone()[0], 0)

    def test_expiry_removes_payload_without_waiting_for_remote_ack(self):
        self.db.execute(self.query('DELETE FROM outbox WHERE id IN'), (201,))
        self.assertEqual(self.db.execute('SELECT count(*) FROM outbox').fetchone()[0], 0)

    def test_queue_claim_has_no_replay_after_running(self):
        self.db.execute("INSERT INTO capability_incoming VALUES('call','grant','peer','{}','pending',200)")
        pick = self.query('SELECT id,grant_id,peer,body FROM capability_incoming WHERE')
        self.assertEqual(len(self.db.execute(pick, (100,)).fetchall()), 1)
        claim = self.query("UPDATE capability_incoming SET status='running'")
        self.assertEqual(self.db.execute(claim, ('call',)).rowcount, 1)
        self.assertEqual(self.db.execute(claim, ('call',)).rowcount, 0)
        self.assertEqual(self.db.execute(pick, (100,)).fetchall(), [])

    def test_results_require_same_peer_pending_call_and_live_grant(self):
        self.db.execute("INSERT INTO capability_calls VALUES('call','grant','peer','{}','pending','null',200)")
        update = self.query('UPDATE capability_calls SET status=?1,result=?2')
        self.assertEqual(self.db.execute(update, ('complete','{}','call','other',100)).rowcount, 0)
        self.assertEqual(self.db.execute(update, ('complete','{}','call','peer',100)).rowcount, 1)
        self.assertEqual(self.db.execute(update, ('complete','{}','call','peer',100)).rowcount, 0)
        self.db.execute("UPDATE capability_calls SET status='pending'")
        self.db.execute("UPDATE capability_notices SET state='revoked'")
        self.assertEqual(self.db.execute(update, ('complete','{}','call','peer',100)).rowcount, 0)

if __name__ == '__main__':
    unittest.main()
