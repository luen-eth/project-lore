# Shared model API keys

**Agents → API Keys** is the canonical vault for Anthropic, OpenAI, DeepSeek,
OpenCode Go and Gemini API keys. Give each key a name; multiple keys for one
provider are supported. The server encrypts each value with the existing
`LORE_VAULT_KEY`, using the provider and immutable key identity as authenticated
context. No new administrator secret is required.

## Selection and rotation

Agent cards offer **Shared API keys**. Claude's card additionally selects
**Subscription** or **API key** explicitly. Subscription is the default. API
mode supplies the selected Anthropic key and excludes subscription credentials
from that CLI home; there is no silent fallback to a differently billed account.
Codex retains its ChatGPT sign-in when a shared OpenAI key is selected and returns
to it when the key selection is disconnected. Existing Gemini Google-sign-in
priority remains unchanged.

WhatsApp offers a saved-key selector alongside provider/model selection. Its
model list is fetched using that exact key. Saving checks both the key revision
and prior selection again after discovery, so a concurrent rotation or another
tab cannot apply a model list fetched with a different credential. Pasting a
new WhatsApp key creates a named vault record and selects it atomically with the
validated settings.

Replacing a key preserves its identity and all consumer references. An outdated
edit is rejected using the key revision. A bound key cannot be deleted, and a
key's provider/identity cannot be changed. **Disconnect** removes a consumer's
selection while keeping the shared record. The database retains an explicit
opt-out so a legacy environment value cannot silently restore that selection.

## Runner synchronization

The authenticated, source-pinned internal runner channel transfers only selected
API keys. The canonical copy remains encrypted in Lore; managed runtime keys
stay in runner memory and disposable CLI homes/environments. Subscription OAuth
credentials and refresh tokens are never exported into this vault.

On first connection, supported legacy API fields are imported and re-encrypted.
Only after the encrypted record/reference commits does the runner clear those
legacy API fields. Unsupported custom-provider disk entries are preserved but
are not activated by the managed provider catalogue. Failed imports keep the
legacy source and block new managed starts until the issue is resolved.

Synchronization uses a snapshot of encrypted records, revisions, authentication
mode and connection generation. Rotation/reconnection invalidates that snapshot;
an older acknowledgement cannot mark new selections ready. New tasks/terminals
wait until synchronization succeeds. Existing activity can finish; the new
selection is applied when the runner is idle. Synchronization retries every
15 seconds. Usage telemetry is invalidated when an account/key changes.

The standalone model-catalogue command still receives placeholder values, never
real keys. A run receives only its chosen provider's key, while owner terminals
retain their existing privileges. Model key management does not widen a run's
repository, integration or Gateway authorization.

## Administration and backups

Key metadata is visible to signed-in users with Agents or Integrations
permission. Creating/replacing/deleting key records requires Integrations;
assigning them to an agent requires Agents. WhatsApp settings use Integrations.
Sensitive mutations require a recent sign-in and the same-origin write guard.
Responses contain names, provider, hints, revisions and references, never a
credential, encryption nonce or ciphertext. Activity logs name only the action.

Existing WhatsApp ciphertext is opened under its original encryption context,
re-sealed in the shared vault and read back before the old copy is cleared. A
wrong vault key cannot silently substitute another account. Full SQLite backups
carry encrypted key records and selections; plain memory JSON backups do not.
Restoring a full backup still requires the original `LORE_VAULT_KEY`.

## Upgrade and validation

Lore and its runners must use the same new source release (runner protocol 3).
Older binaries do not understand the shared-key synchronization and restricted
Gateway task mode. Publishing this source does not replace a running binary or
create a release. Initial implementation was checked without compiling or
calling live accounts. The [release workflow](../.github/workflows/release.yml)
now gates publication on native builds, Rust/Go and offline UI/database tests,
archive verification and isolated startup checks on both Linux architectures.
Use its run results as the release-specific evidence; no owner account is
required by those checks.

Small checks run directly against the production SQL and JavaScript:

```sh
python3 tests/model-keys.test.py
node --test tests/model-keys.test.cjs tests/whatsapp-models.test.cjs
```

They cover provider/reference boundaries, rotation, deletion, transactional
rollback, durable opt-outs, stale UI responses and exact-key model discovery.
Rust migration, cryptographic-domain and runner/account regression tests are
included in the normal Rust suite. Live provider accounts and end-to-end
WhatsApp sessions remain separate from the offline release gate.
