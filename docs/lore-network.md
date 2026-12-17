# Lore Network

Open **Settings → Lore Network** with all permissions. The existing
`/admin/gateway` address, map and client database still work.

| Connect to a Gateway | Host a Gateway | Role |
| --- | --- | --- |
| Off | Off | Standalone, the default |
| On | Off | Client of one gateway |
| Off | On | Gateway for invited servers |
| On | On | Hybrid, with an independent client and host |

Hosting does not enroll this Lore, publish its data or bridge networks.
The map shows the gateway this client joined. The hosting panel lists
nodes on the local relay, including unlisted members. Nodes appear online
for two minutes after their last profile update.

## Host a gateway

1. Use a build that includes Lore Network. For a source checkout, set
   `LORE_BUILD_MODE=source` when building the Compose stack. The default
   release image needs a release containing this change. Configure the Lore
   admin password. Only the admin-enabled Lore server starts hosting.
2. Route a dedicated public HTTPS hostname to the private gateway port.
   For Dokploy, select the Lore service and container port **8098**.
   Leave the normal Lore domain on 8080. Native Lore defaults to
   `127.0.0.1:8098`. The container sets `LORE_GATEWAY_BIND=0.0.0.0:8098`
   and Compose publishes no public port. For a proxy on the Docker host,
   add `127.0.0.1:8098:8098` under the service's `ports` in a local override.
3. Enable **Host a Gateway**. Enter an HTTPS origin such as
   `https://gateway.example.org` and save. This records the address for
   invitations. Configure DNS, certificates and routing separately. Check
   `/healthz` on that hostname for `ok`. The listener serves only the relay.
4. Choose **Create invitation**. Share the address and code privately.
   Only the creation response displays the code. It expires in 24 hours and
   admits one node. The embedded relay omits the old `POST /v1/invites` API.
5. **Block** rejects a node's credentials and clears queued messages to and
   from it. **Unblock** allows its next profile update. Turning hosting off
   closes the listener and keeps registrations and unexpired invitations.
   It leaves the client connection alone.

## Join a gateway

Enable **Connect to a Gateway**. Enter the HTTPS origin, display name and
one-time code. Choose whether to appear on the map and save. Invitations
grant membership only. Verify the sender fingerprint independently before
granting [access to resources](gateway-capabilities.md). The relay sees
identities, profiles, advertised counts, routing and timing. Messages stay
encrypted between nodes. Members control all access to their own tools.

The limit defaults to 120 authenticated requests per node per UTC minute.
Operators can choose 1–120. Very low limits may interrupt sync. Rate-limit
enrollment and public routes at the proxy. Keep tokens, request bodies
and invitation codes out of logs. Capacity is 1,000 members, 512 unused
invitations and 32 outgoing or 48 incoming queued messages per node.

## Move an existing standalone relay

The implementation lives in [crates/lore-gateway](../crates/lore-gateway),
imported from [lore-gateway at f29f09d](https://github.com/luen-eth/lore-gateway/tree/f29f09d719107b94e73b772e20652b37d788cadc)
with its MIT license. Updates belong in project-lore.

1. Stop the old relay and destination Lore. Back up both data directories
   including SQLite WAL files. Keep an untouched backup for rollback.
2. Use SQLite's `.backup` on the old `GATEWAY_DB` to produce a consistent
   snapshot. Place it at `$LORE_DATA_DIR/gateway.sqlite` (Docker
   `/data/gateway.sqlite`) with private permissions and Lore ownership.
   Preserve any existing destination database and sidecars separately.
   Never replace `gateway-node.sqlite`, which holds the client identity.
   There is no automatic merge of two membership databases.
3. Start Lore. The schema upgrades in place and a legacy database starts
   with hosting off. Enable hosting, keep the old HTTPS origin and route
   it to the new listener. Check health and a returning member. Existing
   credentials, queued envelopes and unexpired invitations remain valid.
4. Retire the old operator token and use the panel to issue invitations.
   For rollback, stop hosting, restore the old backup and return the proxy
   to the original service. Changes made since the backup will be absent.
   Never run both relays against the same file.

For compatibility the workspace still builds the standalone binary with
`cargo build --locked -p lore-gateway --bin lore-gateway`. Normal Lore
installations need only the `lore` binary.
