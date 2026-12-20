"""Exercise pairing with two identically named clients on a disposable local Lore."""
import concurrent.futures
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time


def smoke(port, token):
    def rpc(method, **params):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
        try:
            conn.request("POST", "/mcp", json.dumps({
                "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
            }), {
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "Authorization": f"Bearer {token}",
                "MCP-Protocol-Version": "2025-06-18",
            })
            response = conn.getresponse()
            assert response.status == 200, response.status
            raw = response.read().decode()
            if raw.startswith(("event:", "data:", ":")):
                raw = next(line[5:] for line in raw.splitlines() if line.startswith("data:"))
            return json.loads(raw)["result"]
        finally:
            conn.close()

    def call(name, reject=False, **args):
        result = rpc("tools/call", name=name, arguments=args)
        assert result.get("isError", False) == reject, (name, list(args))
        return result["content"][0]["text"]

    def hello(project, branch):
        text = call("hello", project=project, path=f"/work/{project}", agent="twin",
                    repo="none", commit="none", title="Pairing test", branch=branch)
        assert "pair" in text and "join" in text
        return re.search(r"^Session (s_\w+) opened", text, re.M)[1]

    a, b, c = hello("sample", "client"), hello("sample", "server"), hello("other", "other")
    assert len({a, b, c}) == 3
    assert {"pair", "pair_delete"} <= {tool["name"] for tool in rpc("tools/list")["tools"]}

    def pair(session, action="sync", **params):
        text = call("pair", session_id=session, action=action, **params)
        assert all(secret not in text for secret in (a, b, c, token))
        return json.loads(text)

    assert pair(c, "join")["state"] == "waiting"
    call("pair", reject=True, session_id=c, action="join", project="sample")
    assert pair(a, "join", topic="separate")["state"] == "waiting"
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        list(pool.map(lambda s: pair(s, "join", scope="client" if s == a else "server"), (a, b)))
        left, right = pair(a), pair(b)
        assert left["state"] == right["state"] == "matched"
        assert left["self_id"] != right["self_id"]
        assert [p["id"] for p in left["peers"]] == [right["self_id"]]
        assert left["peers"][0]["scope"] == "server"
        assert pair(a, topic="separate")["state"] == pair(c)["state"] == "waiting"
        start = left["cursor"]

        def send(session):
            return pair(session, after=start, message="one" if session == a else "two",
                        request_id="first")

        list(pool.map(send, (a, b)))
        send(a)
        for session in (a, b):
            page = pair(session, after=start)
            events = page["events"]
            assert sorted(e["body"] for e in events) == ["one", "two"]
            assert start < events[0]["id"] < events[1]["id"] == page["cursor"]
            assert not page["more"]
        cursor = page["cursor"]
        assert not pair(a, after=cursor)["events"]
        pending = pool.submit(pair, a, after=cursor, wait_seconds=5)
        time.sleep(0.2)
        assert not pending.done()
        pair(b, after=cursor, message="ready")
        updates = pending.result(timeout=3)
        assert [e["body"] for e in updates["events"]] == ["ready"]
        pair(b, message="follow-up")
        hint = call("checkin", session_id=a, note="checkpoint")
        assert "pair(action=sync)" in hint and "follow-up" not in hint
        assert pair(a, after=updates["cursor"])["events"][0]["body"] == "follow-up"
        assert "pair(action=sync)" not in call("checkin", session_id=a, note="synced")
        assert pair(a, after=10**12)["reset"] is True
    assert pair(b, "leave")["state"] == "left"
    assert pair(a)["state"] == "waiting"
    call("pair", reject=True, session_id=b, action="sync")
    # A directory lookup may cross project boundaries but never joins a room.
    assert [row["topic"] for row in pair(a, "list")["channels"]] == ["main", "separate"]
    assert pair(a, "list", all_projects=True)["total"] == 3
    remote = pair(a, "list", project="OTHER", topic=" Main ")
    assert remote["channels"][0]["participants"] == 1
    call("pair", reject=True, session_id=a, action="sync", project="other")
    call("pair_delete", reject=True, session_id=a, all_projects=True,
         delete_token=remote["delete_token"])
    pair(c, message="keep this private")
    call("pair_delete", reject=True, session_id=a, project="other", topic="main",
         delete_token=remote["delete_token"])

    def close(expected, **selection):
        preview = pair(a, "list", **selection)
        assert "keep this private" not in json.dumps(preview)
        assert preview["total"] == expected
        result = call("pair_delete", session_id=a, delete_token=preview["delete_token"], **selection)
        assert json.loads(result)["deleted"] == expected

    close(1, project="other", topic="main")
    call("pair", reject=True, session_id=c, action="sync")
    assert pair(c, "join")["events"][0]["kind"] == "join"
    pair(a, "join")
    close(2, project="sample")
    assert pair(c)["state"] == "waiting"
    pair(a, "join")
    close(2, all_projects=True)
    assert pair(a, "list", all_projects=True)["total"] == 0
    print("PASS: channel discovery, stale previews, single, project and global deletion")
    print("PASS: pairing, isolation, concurrent messages, retry, cursor, wait and leave")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as data:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        token = secrets.token_hex(32)
        env = {k: v for k, v in os.environ.items() if not k.startswith("LORE_")}
        env.update(LORE_BIND=f"127.0.0.1:{port}", LORE_DATA_DIR=data,
                   LORE_EMBEDDINGS="off", LORE_TOKEN=token)
        proc = subprocess.Popen([Path(sys.argv[1]).resolve(strict=True)], cwd=data, env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(200):
                if proc.poll() is not None:
                    raise RuntimeError("Lore exited during startup")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=1):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise TimeoutError("Lore did not start")
            smoke(port, token)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
