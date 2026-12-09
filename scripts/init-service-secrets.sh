#!/bin/sh
# One-shot Compose initializer. Each service receives only its own read-only
# volume. Never pass the vault key here or print generated credentials.
set -eu
set -f
LC_ALL=C
export LC_ALL
umask 077

root=${LORE_SERVICE_SECRETS_DIR:-/run/lore-service-secrets}
runner_uid=${LORE_SERVICE_SECRETS_RUNNER_UID:-0}
lore_uid=${LORE_SERVICE_SECRETS_LORE_UID:-10001}
browser_uid=${LORE_SERVICE_SECRETS_BROWSER_UID:-65534}

fail() { printf 'service secrets: %s\n' "$1" >&2; exit 1; }
trim() { printf '%s' "$1" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'; }

for uid in "$runner_uid" "$lore_uid" "$browser_uid"; do
    case "$uid" in ''|*[!0-9]*) fail 'service UIDs must be non-negative integers' ;; esac
    [ "${#uid}" -le 10 ] && [ "$uid" -le 4294967294 ] || fail 'service UID is out of range'
done
case "$root" in /*) ;; *) fail 'LORE_SERVICE_SECRETS_DIR must be absolute' ;; esac
[ -d "$root" ] && [ ! -L "$root" ] || fail 'the secrets root must be a real directory'

prepare_dir() {
    directory=$1
    owner=$2
    [ ! -L "$directory" ] || fail 'a secrets directory is a symbolic link'
    if [ ! -e "$directory" ]; then mkdir -m 0700 -- "$directory"; fi
    [ -d "$directory" ] || fail 'a secrets mount is not a directory'
    previous_owner=$(stat -c '%u' -- "$directory")
    [ "$previous_owner" = 0 ] || [ "$previous_owner" = "$owner" ] || fail 'a secrets directory has an unexpected owner'
    chown "$owner:$owner" -- "$directory"
    chmod 0700 -- "$directory"
}

# Read only regular, singly linked private files. Bound reads before cat, and
# allow at most one final newline; command substitution must not hide damage.
read_private() {
    file=$1
    owner=$2
    maximum=$3
    [ ! -L "$file" ] && [ -f "$file" ] || fail 'a secret file is not a regular file'
    [ "$(stat -c '%u' -- "$file")" = "$owner" ] || fail 'a secret file has an unexpected owner'
    [ "$(stat -c '%a' -- "$file")" = 600 ] || fail 'a secret file must have mode 0600'
    [ "$(stat -c '%h' -- "$file")" = 1 ] || fail 'a secret file must not have hard links'
    size=$(stat -c '%s' -- "$file")
    [ "$size" -gt 0 ] && [ "$size" -le "$maximum" ] || fail 'a secret file has an invalid size'
    value=$(head -c "$((maximum + 1))" -- "$file")
    length=${#value}
    if [ "$size" -ne "$length" ]; then
        [ "$size" -eq "$((length + 1))" ] || fail 'a secret file has invalid trailing data'
        last=$(tail -c 1 -- "$file" | od -An -tu1 | tr -d ' \n')
        [ "$last" = 10 ] || fail 'a secret file has invalid trailing data'
    fi
    printf '%s' "$value"
}

validate_token() {
    value=$1
    minimum=$2
    [ "${#value}" -ge "$minimum" ] && [ "${#value}" -le 8192 ] || fail 'a service token has an invalid length'
    case "$value" in *[!A-Za-z0-9._~+/=-]*) fail 'a service token has invalid characters' ;; esac
}

new_token() {
    value=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
    [ "${#value}" -eq 64 ] || fail 'the operating system did not provide enough randomness'
    case "$value" in *[!0-9a-f]*) fail 'the operating system returned invalid randomness' ;; esac
    printf '%s' "$value"
}

# The hard-link publish is an atomic no-clobber operation. A failed initializer
# can leave only a private temporary file, never a partially written token.
publish_new() (
    destination=$1
    owner=$2
    value=$3
    temporary=$(mktemp "${destination%/*}/.secret.XXXXXXXXXX")
    trap 'rm -f -- "$temporary"' EXIT
    trap 'exit 1' HUP INT TERM
    printf '%s\n' "$value" > "$temporary"
    chmod 0600 -- "$temporary"
    chown "$owner:$owner" -- "$temporary"
    sync -f -- "$temporary"
    if ! ln -- "$temporary" "$destination" 2>/dev/null; then
        [ -e "$destination" ] || [ -L "$destination" ] || fail 'a service token could not be published'
    fi
    rm -f -- "$temporary"
    sync -f -- "${destination%/*}"
)

ensure_token() {
    destination=$1
    owner=$2
    wanted=$3
    minimum=$4
    if [ -n "$wanted" ]; then validate_token "$wanted" "$minimum"; fi
    if [ ! -e "$destination" ] && [ ! -L "$destination" ]; then
        candidate=$wanted
        if [ -z "$candidate" ]; then candidate=$(new_token); fi
        publish_new "$destination" "$owner" "$candidate"
    fi
    actual=$(read_private "$destination" "$owner" 8193)
    validate_token "$actual" "$minimum"
    [ -z "$wanted" ] || [ "$wanted" = "$actual" ] || fail 'a configured token differs from the saved token; keep the saved value or rotate it deliberately'
    printf '%s' "$actual"
}

env_claude= env_codex= env_deepseek= env_opencode= env_gemini=
saved_claude= saved_codex= saved_deepseek= saved_opencode= saved_gemini=

# Legacy imports may use the existing two- or three-part format. Automatic
# Compose services have fixed identities; custom agents keep the raw env/file
# configuration path instead of this initializer.
parse_manifest() {
    scope=$1
    raw=$2
    [ "${#raw}" -le 65536 ] || fail 'a runner manifest exceeds the size limit'
    old_ifs=$IFS
    IFS=,
    set -- $raw
    IFS=$old_ifs
    for entry do
        entry=$(trim "$entry")
        [ -n "$entry" ] || continue
        case "$entry" in *:*) ;; *) fail 'a runner manifest entry has no separator' ;; esac
        agent=$(trim "${entry%%:*}")
        agent=$(printf '%s' "$agent" | tr '[:upper:]' '[:lower:]')
        remainder=${entry#*:}
        kind=
        case "$remainder" in *:*) kind=$(trim "${remainder%%:*}"); secret=$(trim "${remainder#*:}") ;; *) secret=$(trim "$remainder") ;; esac
        case "$agent:$kind" in
            claude-builtin:|claude-builtin:claude|claude-builtin:claude/anthropic) name=claude ;;
            codex-builtin:|codex-builtin:codex|codex-builtin:codex/openai) name=codex ;;
            deepseek-builtin:|deepseek-builtin:opencode|deepseek-builtin:opencode/deepseek) name=deepseek ;;
            opencode-builtin:|opencode-builtin:opencode/opencode-go) name=opencode ;;
            gemini-builtin:|gemini-builtin:gemini|gemini-builtin:gemini/google) name=gemini ;;
            *) fail 'a runner manifest names an unsupported Compose agent or provider' ;;
        esac
        validate_token "$secret" 24
        case "$scope:$name" in
            env:claude) [ -z "$env_claude" ] || fail 'a runner manifest repeats an agent'; env_claude=$secret ;;
            env:codex) [ -z "$env_codex" ] || fail 'a runner manifest repeats an agent'; env_codex=$secret ;;
            env:deepseek) [ -z "$env_deepseek" ] || fail 'a runner manifest repeats an agent'; env_deepseek=$secret ;;
            env:opencode) [ -z "$env_opencode" ] || fail 'a runner manifest repeats an agent'; env_opencode=$secret ;;
            env:gemini) [ -z "$env_gemini" ] || fail 'a runner manifest repeats an agent'; env_gemini=$secret ;;
            saved:claude) [ -z "$saved_claude" ] || fail 'a saved runner manifest repeats an agent'; saved_claude=$secret ;;
            saved:codex) [ -z "$saved_codex" ] || fail 'a saved runner manifest repeats an agent'; saved_codex=$secret ;;
            saved:deepseek) [ -z "$saved_deepseek" ] || fail 'a saved runner manifest repeats an agent'; saved_deepseek=$secret ;;
            saved:opencode) [ -z "$saved_opencode" ] || fail 'a saved runner manifest repeats an agent'; saved_opencode=$secret ;;
            saved:gemini) [ -z "$saved_gemini" ] || fail 'a saved runner manifest repeats an agent'; saved_gemini=$secret ;;
            *) fail 'invalid manifest scope' ;;
        esac
    done
}

resolve_import() {
    individual=$(trim "$1")
    manifest=$2
    saved=$3
    if [ -n "$individual" ]; then validate_token "$individual" 24; fi
    [ -z "$individual" ] || [ -z "$manifest" ] || [ "$individual" = "$manifest" ] || fail 'the individual runner token and legacy manifest disagree'
    wanted=${individual:-$manifest}
    [ -z "$wanted" ] || [ -z "$saved" ] || [ "$wanted" = "$saved" ] || fail 'a configured runner token differs from the saved manifest'
    printf '%s' "${wanted:-$saved}"
}

parse_manifest env "${LORE_RUNNER_TOKENS:-}"
for name in claude codex deepseek opencode gemini; do prepare_dir "$root/$name" "$runner_uid"; done
prepare_dir "$root/lore" "$lore_uid"
prepare_dir "$root/browser" "$browser_uid"

manifest_path=$root/lore/runner-tokens
if [ -e "$manifest_path" ] || [ -L "$manifest_path" ]; then
    saved_manifest=$(read_private "$manifest_path" "$lore_uid" 65536)
    parse_manifest saved "$saved_manifest"
    [ -n "$saved_claude" ] && [ -n "$saved_codex" ] && [ -n "$saved_deepseek" ] && [ -n "$saved_opencode" ] && [ -n "$saved_gemini" ] || fail 'the saved runner manifest is incomplete'
fi

want_claude=$(resolve_import "${LORE_RUNNER_TOKEN_CLAUDE:-}" "$env_claude" "$saved_claude")
want_codex=$(resolve_import "${LORE_RUNNER_TOKEN_CODEX:-}" "$env_codex" "$saved_codex")
want_deepseek=$(resolve_import "${LORE_RUNNER_TOKEN_DEEPSEEK:-}" "$env_deepseek" "$saved_deepseek")
want_opencode=$(resolve_import "${LORE_RUNNER_TOKEN_OPENCODE:-}" "$env_opencode" "$saved_opencode")
want_gemini=$(resolve_import "${LORE_RUNNER_TOKEN_GEMINI:-}" "$env_gemini" "$saved_gemini")
claude=$(ensure_token "$root/claude/token" "$runner_uid" "$want_claude" 24)
codex=$(ensure_token "$root/codex/token" "$runner_uid" "$want_codex" 24)
deepseek=$(ensure_token "$root/deepseek/token" "$runner_uid" "$want_deepseek" 24)
opencode=$(ensure_token "$root/opencode/token" "$runner_uid" "$want_opencode" 24)
gemini=$(ensure_token "$root/gemini/token" "$runner_uid" "$want_gemini" 24)

browser=$(trim "${LORE_BROWSER_TOKEN:-}")
if [ -n "$browser" ]; then validate_token "$browser" 32; fi
for copy in lore browser; do
    case "$copy" in lore) file=$root/lore/browser-token; owner=$lore_uid ;; browser) file=$root/browser/token; owner=$browser_uid ;; esac
    if [ -e "$file" ] || [ -L "$file" ]; then
        stored=$(read_private "$file" "$owner" 8193)
        validate_token "$stored" 32
        [ -z "$browser" ] || [ "$browser" = "$stored" ] || fail 'the configured or saved browser tokens disagree'
        browser=$stored
    fi
done
if [ -z "$browser" ]; then browser=$(new_token); fi
browser=$(ensure_token "$root/lore/browser-token" "$lore_uid" "$browser" 32)
browser_copy=$(ensure_token "$root/browser/token" "$browser_uid" "$browser" 32)
[ "$browser" = "$browser_copy" ] || fail 'the browser token copies disagree'

manifest="claude-builtin:$claude,codex-builtin:$codex,deepseek-builtin:$deepseek,opencode-builtin:$opencode,gemini-builtin:$gemini"
if [ "${saved_manifest:-}" != "$manifest" ]; then
    temporary=$(mktemp "$root/lore/.manifest.XXXXXXXXXX")
    trap 'rm -f -- "$temporary"' EXIT
    trap 'exit 1' HUP INT TERM
    printf '%s\n' "$manifest" > "$temporary"
    chmod 0600 -- "$temporary"
    chown "$lore_uid:$lore_uid" -- "$temporary"
    sync -f -- "$temporary"
    mv -fT -- "$temporary" "$manifest_path"
    sync -f -- "$root/lore"
fi
printf 'Service credentials are ready.\n'
