#!/bin/sh
set -eu

directory=/run/lore-runner-auth
agents="claude-builtin codex-builtin deepseek-builtin opencode-builtin gemini-builtin"

read_token() {
    token=$(cat "$1")
    case "$token" in
        *[!0-9a-f]*) token= ;;
    esac
    if [ "${#token}" -ne 64 ]; then
        echo "Invalid generated runner credential in $1" >&2
        exit 1
    fi
}

case "$1" in
    init)
        [ "${LORE_RUNNER_AUTH_MODE:-}" != manual ] || exit 0
        umask 077
        for agent in $agents; do
            path="$directory/$agent"
            chgrp 10001 "$path"
            chmod 0750 "$path"
            if [ ! -e "$path/token" ]; then
                temp=$(mktemp "$path/.token.XXXXXX")
                trap 'rm -f "$temp"' EXIT
                od -An -v -tx1 -N32 /dev/urandom | tr -d ' \n' > "$temp"
                read_token "$temp"
                chgrp 10001 "$temp"
                chmod 0640 "$temp"
                # Publish atomically without replacing a credential created by another init.
                ln -T "$temp" "$path/token" || [ -f "$path/token" ]
                rm -f "$temp"
                trap - EXIT
            fi
            read_token "$path/token"
        done
        ;;
    server)
        shift
        if [ -z "${LORE_RUNNER_TOKENS:-}" ]; then
            for agent in $agents; do
                read_token "$directory/$agent/token"
                LORE_RUNNER_TOKENS="${LORE_RUNNER_TOKENS:+$LORE_RUNNER_TOKENS,}$agent:$token"
            done
            export LORE_RUNNER_TOKENS
        fi
        exec lore "$@"
        ;;
    runner)
        shift
        if [ "${LORE_RUNNER_AUTH_MODE:-}" != manual ]; then
            export LORE_RUNNER_TOKEN_FILE="$directory/token"
        fi
        exec lore runner "$@"
        ;;
    *)
        echo "Expected init, server or runner" >&2
        exit 2
        ;;
esac
