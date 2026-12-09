# Agent usage limits

`agent_usage_limits` is a read-only MCP tool. Start a Lore session with
`hello`, then call it with `session_id`, an optional `agent`, and optional
`refresh: true`. It reads only built-in agents whose owner has enabled
sharing (`available`). A request for an unshared or unknown agent returns
the same unavailable error. Built-in runs cannot use the help tool gate
to inspect other accounts. The signed-in Agents panel reads the same
report through the existing AI Status routes.

The report keeps these categories separate:

* `subscription_windows`: the last observed usage, the remaining percentage
  for a current window, its reset time and whether the window has expired.
* `api_rate_limits`: numeric rate headers actually returned by the usage
  endpoint. They describe that endpoint; they do not promise the same
  throughput for model inference. Missing headers mean unavailable.
* `balances`: provider balance or credits, never a subscription allowance.
* `local_daily`: Lore's own task count and configured cap, resetting at
  midnight UTC. This is independent of the model account's limits.

Every account reports its actual `fetched_at`, collector `source`,
`data_status` and refresh state. A cache older than fifteen minutes,
an offline account or a failed refresh is marked stale. Expired windows
have no current `remaining_percent`. Missing or malformed values never
mean zero usage. Refresh is asynchronous, deduplicated and allowed at most
once per account per five minutes. Read again when `fetching` is true.
No refresh starts model inference or consumes a rate-limit reset credit.

## Sources

* Claude Code's documented [status-line data](https://code.claude.com/docs/en/statusline)
  supplies independent five-hour and weekly windows after a CLI response.
  A small status-line hook retains only numeric fields in the disposable
  CLI home. It cannot export transcripts, account identifiers or tokens.
  Unsupported or absent fields are unavailable. Existing installations
  without a fresh sample retain the older OAuth usage collector as a
  clearly labelled compatibility source.
* Codex uses the [app-server account API](https://developers.openai.com/codex/app-server/)
  and `account/rateLimits/read`, including multiple metered buckets.
  Existing compatible usage-endpoint fallback is labelled separately.
  API-key mode is never presented as a ChatGPT subscription quota.
* OpenCode Go uses its documented [usage endpoint](https://opencode.ai/docs/console/go/#usage),
  with the legacy endpoint tried only after HTTP 404.
* DeepSeek supplies the [balance endpoint](https://api-docs.deepseek.com/api/get-user-balance/).
  A balance has no fabricated reset time or subscription percentage.

Credentials remain in the runner or encrypted model-key vault. A key or
account change invalidates usage snapshots; a late answer for the previous
account cannot repopulate the cache.

## Verification without compilation

Run `node --test tests/agent-usage.test.cjs`. These fixtures execute the
status-line hook and the UI's actual freshness/remaining helpers, using
temporary directories and no credentials or provider calls. Rust
regression cases cover report visibility, malformed readings and cache
invalidation; running those tests requires a separately authorized build.
