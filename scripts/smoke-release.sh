#!/bin/bash
set -euo pipefail

[[ $# == 3 ]] || { echo 'Usage: smoke-release.sh amd64|arm64 ARCHIVE_DIRECTORY IMAGE' >&2; exit 2; }
arch=$1
directory=$(cd "$2" && pwd -P)
image=$3
case "$(uname -m):$arch" in x86_64:amd64|aarch64:arm64) ;; *) echo 'Smoke tests require the native architecture' >&2; exit 1 ;; esac
work=$(mktemp -d)
container=''
cleanup() {
    if [[ -n "$container" ]]; then docker rm -f "$container" >/dev/null 2>&1 || true; fi
    rm -rf "$work"
}
trap cleanup EXIT
mkdir "$work/bin"
chmod 0755 "$work/bin"
tar -xzf "$directory/project-lore-linux-$arch.tar.gz" -C "$work/bin" lore lore-whatsapp

# This test-only credential is used only in the network-disabled container.
# A random value avoids reusing a test login between runs.
smoke_password=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
printf '::add-mask::%s\n' "$smoke_password"
container=$(docker run --detach --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 128 --memory 1g \
    --tmpfs /data:rw,uid=10001,gid=10001,mode=0700 \
    --tmpfs /tmp:rw,mode=1777 \
    --mount "type=bind,src=$work/bin,dst=/release,readonly" \
    --env LORE_DATA_DIR=/data --env LORE_BIND=127.0.0.1:8080 \
    --env LORE_EMBEDDINGS=off --env "LORE_ADMIN_PASSWORD=$smoke_password" \
    --entrypoint /release/lore "$image")
ready=false
for attempt in {1..30}; do
    if docker exec "$container" /release/lore healthcheck; then ready=true; break; fi
    if [[ $(docker inspect --format '{{.State.Running}}' "$container") != true ]]; then break; fi
    sleep 1
done
if [[ "$ready" != true ]]; then docker logs --tail 100 "$container"; exit 1; fi
docker rm -f "$container" >/dev/null
container=''

printf '%s\n' '{"id":"release-smoke","cmd":"status"}' | \
    timeout 30s docker run --rm --interactive --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 128 --memory 1g \
    --tmpfs /data:rw,uid=10001,gid=10001,mode=0700 \
    --tmpfs /tmp:rw,mode=1777 \
    --mount "type=bind,src=$work/bin,dst=/release,readonly" \
    --entrypoint /release/lore-whatsapp "$image" -db /data/bridge.sqlite > "$work/bridge.jsonl"
python3 - "$work/bridge.jsonl" <<'PY'
import json, sys
rows = [json.loads(line) for line in open(sys.argv[1]) if line.strip()]
reply = next(row for row in rows if row.get('id') == 'release-smoke')
assert reply.get('ok') is True, 'bridge status failed'
assert not reply.get('connected') and not reply.get('logged_in'), 'smoke unexpectedly used an account'
print('Native Lore health and offline WhatsApp bridge smoke passed')
PY
