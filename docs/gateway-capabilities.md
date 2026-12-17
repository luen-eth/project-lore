# Gateway permission packages

Gateway capability grants are separate from reviewed text exports. Both
participants must run a Lore node that understands the new capability messages.
The existing central relay transports their signed encrypted envelopes without
interpreting them, so it does not need a deployment for this feature. Older Lore
nodes reject the new message variants; a legacy text permission grants no service
or agent rights. The reviewed-text request and export flow remains available.

## Consent

| Package | Requested operations |
| --- | --- |
| Agent Status | Read the selected agents' public status |
| Integration Read | Agent Status plus selected GitHub repositories, Dokploy services and Cloudflare zones |
| Task | Integration Read plus isolated task start and that grant's task results |
| Full Access | All listed Gateway operations, including GitHub writes, deployments and DNS changes |
| Custom | The explicitly selected operations |

The target owner first adds exact resource identifiers to the local catalogue,
then verifies the sender fingerprint and approves a subset of the requested
operations and resources. Requests last 1–8 hours; approvals can be shorter,
down to one minute, and never longer than requested. A grant holds at most 32
resources. Adding a catalogue entry alone grants nobody access.

Removing a catalogue resource atomically revokes every grant that contains it.
Re-adding the resource does not revive those grants. Explicit revocation and
expiry stop subsequent calls, suppress queued results and stop running tasks.
An upstream operation already sent before revocation may finish; revocation
cannot roll back an external service's completed write.

## Typed service operations

Gateway is a fixed-operation adapter rather than an arbitrary HTTP transport.
Every call names a granted operation and an exact resource:

- GitHub: repository information, ten open issues or pull requests, or one UTF-8
  file; create an issue, comment on an issue, create/update a small text file.
  File reads are at most 12,000 base64 bytes; writes are at most 6,000 UTF-8 bytes.
  Private credential filenames and CI definitions are excluded. Existing
  credential-leak checks and public-repository publication guards also apply.
- Dokploy: a small status projection and deployment of a selected application
  or compose service. Environment variables, provider credentials and SSH are
  outside the adapter. Lore's protected-deployment guard remains active.
- Cloudflare: selected zone information or twenty DNS records; create, update or
  delete A, AAAA, CNAME, TXT and NS records within the selected zone.
- Agent Status: name, display name, CLI kind, model, readiness state and whether
  the runner supports isolated Gateway tasks. Private task titles and terminal
  details are omitted.

Arguments are limited to 8 KiB and a result to 16 KiB. Results are projected to
the documented fields and scrubbed using Lore's existing credential guards.
Known credential redaction supplements access isolation; it is not a permission
boundary. A response that is too large fails explicitly rather than silently
returning a partial service result.

The target checks the grant when an envelope arrives, when a queued call is
taken, immediately before a provider request, and before releasing its result.
Execution is at most once: interrupted running calls are not automatically
replayed, since a write may already have happened upstream. Service operations
are recorded in the local operations log without secrets. Neither vault
contents nor SSH, mail, wallet or local Lore-memory tools are exposed.

## Isolated tasks and compatibility

This release supports **Claude Code 2.1.328 or later in API mode only** for remote
tasks. It requires an available connected agent, a working encrypted vault, a
selected Anthropic API key that decrypts successfully, a synchronized runner key
selection, and the runner's explicit isolated-mode declaration. Unsupported
agents remain usable for status; the approval form does not offer them for task
execution. Task admission repeats these checks.

Claude subscription mode, Codex, Gemini and OpenCode remote tasks are not
enabled. Their complete native-tool restrictions have not been implemented in
this Gateway adapter. The local task and chat behavior of those agents is
unchanged.

Remote runs use a new `gateway` run kind and **runner protocol 3**. Lore and its
runners must be released together from matching source; protocol-2 runners are
refused at handshake, and an older run parser cannot turn a Gateway task into
an ordinary chat by ignoring an optional restriction flag.

A Gateway run starts in a new empty workspace and a fresh temporary CLI home,
without cloning a repository or restoring conversation history. It receives
only the remote request and the grant's operations/resources. Native shell,
file, browser and subagent tools are disabled. Its CLI arguments come from
`assets/gateway-claude-args.json`: `--bare`, `--restricted`, `--tools ""`,
`--disable-slash-commands`, no settings sources and `dontAsk`. Only the explicitly
configured Lore MCP server is connected, with `--strict-mcp-config`. The only
preapproved and callable Lore tools are `hello`, `bye` and `gateway_operation`.
The CLI may retain its inert `EndConversation` marker. Static schemas for other
Lore tools can still appear in the MCP tool list; server-side authorization
refuses every call to them before the tool executes.

The API credential authenticates the model process locally; it is never a tool
result or Gateway payload. Bare mode does not load OAuth credentials. Hooks,
plugins, skills, memory files and configuration discovery are disabled, and no
plugin, settings, subagent, additional-directory or resume flags are accepted
from the peer. The run cannot access Lore's native service tools or git proxy.
Authorized service work goes through `gateway_operation`, which also respects
the local agent's provider permissions. A Task package adds no GitHub write,
deployment or DNS-change permission; those need their own explicit grant.

Tasks are bounded by the grant expiry, the local question time limit and the
agent's daily task cap. Revocation is checked on every authenticated tool call
and by the task worker. Only the same grant and peer can read the task's final
answer, and nested tasks are denied. The final answer is at most 10,000 UTF-8
bytes, subject to the 16 KiB serialized result limit.

The CLI restrictions follow the official [CLI reference](https://code.claude.com/docs/en/cli-reference)
and [headless/bare-mode documentation](https://code.claude.com/docs/en/headless).
The [managed MCP reference](https://code.claude.com/docs/en/managed-mcp) documents
how strict configuration excludes other servers or refuses incompatible managed
configuration.

## Verification

`node --test tests/gateway-panel.test.cjs tests/gateway-policy.test.cjs` checks
browser form behavior and the policy asset consumed by the runner. Run
`python3 tests/gateway-storage.test.py` to check SQLite queue predicates and
`cargo test --locked -p lore-gateway` for the [embedded relay](lore-network.md). Rust source parsing and `git diff --check` are
available without compiling and were used for the initial implementation.
Rust unit tests cover grants, typed endpoints, RunScope and CLI arguments.
The [release workflow](../.github/workflows/release.yml) runs the Rust suite and
builds and smoke-tests native amd64/arm64 archives before publication. Its run
results record the evidence for each release. Offline checks do not establish
a live cross-node, credentialed model-task result.
