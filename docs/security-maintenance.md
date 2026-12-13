# Security maintenance

The **Servers → Security updates** section separates inventory, review and application.

| Target | Input | Application |
|---|---|---|
| Ubuntu and Debian | Distribution release and exact source versions | Optional APT security upgrades |
| RHEL, Rocky and AlmaLinux 9 and 10 | Owner-approved local RPM bundle | Selected signed in-place upgrades |
| Enrolled Compose and Dokploy images | Two signed, pre-staged image digests | Explicit owner action with health checks and automatic rollback |
| Other images, application commits and dependency sets | Owner-supplied CycloneDX inventories | Manual rollout and recorded evidence |

No existing server or application is enrolled automatically. The new schema is additive. `LORE_VAULT_KEY` remains the key protecting the existing SSH vault; this feature does not introduce or export credentials.

## Operating-system pilot

1. Add a server using the existing Servers view and verify its SSH host key.
2. Enable its maintenance policy in **Report only** mode. The selected host needs `/usr/bin/python3`, `python3-apt`, and access to `https://api.osv.dev`. No software is installed merely to produce a report. Source package names, versions and the distribution release are sent to OSV; keys, addresses and owner credentials are not sent.
3. Run a report and inspect the findings, package coverage, service health and source timestamp. Unsupported distributions, missing dependencies, incomplete/paginated feeds, request failures or capped output are failures or incomplete evidence; they never become a clean report.
4. To enable automatic maintenance, explicitly select packages, systemd `.service` health checks, a UTC maintenance window, and a complete pilot report from the previous seven days. The default severity threshold is CVSS 8.0. Automatic mode requires a recent administrator sign-in. Lore's own host supports reports only.
5. Choose **Lore scheduler** for scheduled local execution, or name a registered agent. An assigned agent can use `security_update_jobs` and `security_update_trigger` to start a due job and follow its result. This is an explicit maintenance permission, independent of general SSH access. The agent cannot supply a shell command, address, credential, package-manager flag or alternative identity. Shared tokens, run tokens and Gateway tasks are rejected. Terminal service caps still apply.

The fixed maintenance helper uses the existing SSH vault and pinned host key. It inventories installed binary and source versions with `python3-apt`. Distribution-specific OSV queries and Debian version comparisons preserve backport/epoch semantics: an old upstream version alone is not classified as vulnerable. The helper evaluates OSV affected ranges for the installed source version and records advisory IDs, fix versions and CVSS vectors.

Automatic eligibility requires all of the following:

- A supported CVSS v3 or v4 score at or above the saved threshold. For v4, make the Python [cvss 3.6 package](https://pypi.org/project/cvss/3.6/) available to the system Python used by maintenance. The highest valid score in the existing record is used. Invalid vectors, missing modules and v2-only data do not produce a numeric v4 score. If no supported score remains, review is required. Debian does not itself assign CVSS; a separately attributed OSV CVE vector can supply it when available.
- A published fix applicable to that exact distribution/source package and a newer candidate whose source version includes it.
- An explicitly selected installed package and a trusted security-origin candidate. Ubuntu's regular `release-security` archive and Debian's `Debian-Security` archive are supported. Ubuntu Pro/ESM, new kernel package names, held packages and dependency changes needing unselected packages require separate review.
- The same policy generation, SSH host/account/key binding, enabled agent assignment and operations switch immediately before applying. Changing the host or either SSH key requires a new report and owner review.
- A current maintenance window and passing service checks. APT metadata is refreshed before applying; signatures, exact versions and origins are revalidated. Relaxed APT authentication or explicit insecure/trusted overrides refuse the update. `allow_unauthenticated=False` is passed explicitly to commit.

The transaction may upgrade only the selected installed packages. It may not add packages, remove packages, downgrade, override holds or widen its dependency set. Installed versions and service status are checked afterward. Lore reports `updated`, `no_patch`, `reboot_required`, `review_required` or `failed` and never reboots a server automatically. An SSH timeout is an **unknown update outcome**, not success. A failed/interrupted automatic run blocks another automatic run until a newer complete report is explicitly selected and reviewed in the policy.

Policy creation and changes are available only to administrators with every permission. HTTP mutation routes require a recent sign-in and the existing same-origin write guard. The database enforces one running job per server, and the executor also obeys SSH concurrency/rate limits. A two-worker global maintenance limit prevents a saved policy list from opening unlimited SSH jobs.

Optional WhatsApp notifications go only to the configured owner number when enabled for that policy. They contain the run ID, server ID, status and finding count, not raw command output, addresses, package inventories or keys. Notification success/failure is stored separately from the update result.

## Offline RPM updates

The RPM backend handles only packages the owner has approved and staged.
It does not inventory the entire host or contact an advisory feed.
Use a root-owned /etc/lore-maintenance/rpm directory. Keep its ancestors
and files free of group and other write permissions and symlinks. The report
account needs read access. Place each signed RPM at <sha256>.rpm using
its lowercase file hash. In approved.json supply the distribution from
/etc/os-release, an expiry in Unix seconds within the next seven days and
one to 128 entries. The following example is deliberately inactive. Replace
the zero expiry, digest, names and versions with the approved release data.

~~~json
{
  "distribution": "rocky:9.5",
  "expires_at": 0,
  "packages": [{
    "name": "example",
    "advisory": "UPDATE-1",
    "installed": "example x86_64 0:1.0-1",
    "candidate": "example x86_64 0:1.0-2",
    "sha256": "<64 lowercase hexadecimal characters>",
    "severity": [{"type": "CVSS_V4", "score": "<published vector>"}]
  }]
}
~~~

The helper validates the file hash, RPM signature, name, architecture and
installed version. It rejects kernel packages, multiple installed versions
and obsoleting packages. Only allowlisted packages meeting the policy
threshold enter the transaction. The [RPM transaction check](https://rpm.org/docs/4.19.x/man/rpm.8.html)
must succeed before installation. No dependency downloads, forced downgrades
or unattended OS rollback are requested. Changing the bundle requires a new
pilot review. For package failures, inspect the recorded result and restore
from the host's own backup if needed.

## Image, Dokploy and dependency candidates

In **Image, application and dependency updates**, identify an image, Dokploy application ID or repository and supply its current/candidate immutable references. Docker references must be full `sha256:` digests. Application/dependency references may also be full commit hashes. Mutable tags, branches and truncated hashes are rejected.

Supply current and candidate CycloneDX JSON SBOMs, each capped at 256 KiB and 300 components. Only normalized component identities are retained; arbitrary SBOM metadata is discarded. Supported Package URL ecosystems are npm, PyPI, Maven, Go, crates.io, NuGet and Packagist. Nested components are counted. Unsupported components, mismatched versions and missing Package URLs remain visible as uncovered inventory. Debian/Ubuntu binary-package Package URLs are not silently treated as source packages; use the operating-system workflow or separate source/distro evidence.

**Analyze current and candidate** queries exact package versions using the fixed OSV batch endpoint. The report records retrieval time, references, per-component advisory matches, coverage gaps and current/candidate advisory sets. A feed failure or incomplete/paginated response cannot produce a complete reviewable result. Two analyses may run concurrently, with request, response and overall time limits.

A complete analysis younger than 24 hours may be promoted with a written review note. Generation and state checks reject stale tabs, concurrent analysis/review and edits after review. Review does not execute a build, deploy, package operation or Docker command. The UI clearly identifies the SBOMs as owner-supplied: matching a supplied digest is not a cryptographic proof that the SBOM came from that image.

After rollout through the owner's existing process, the owner can record the observed immutable reference, passed/failed health result, health summary and an HTTPS evidence reference. The observed reference must match the reviewed candidate. The result is labeled **owner-recorded**, never machine-verified. Failed health checks have a separate attention state. Credential-bearing/query-string evidence URLs are rejected and are never fetched automatically.

### Signed image enrollment

Use a verified external server with operations enabled and a 600-second SSH
maximum. Keep the maintenance configuration, public verification key and
Compose files on the host, owned by root, with no symlinks or group/other
write access. Both digests must already be present in its local Docker
engine. Install Docker with Compose v2 at /usr/bin/docker, and Cosign and
Syft under /usr/local/bin. The existing maintenance account must be able to
run the fixed helper. No Docker socket is mounted into Lore.

Configure /etc/lore-maintenance/targets.json as an array. Each target
approves exactly one transition. Replace the placeholders before use.

```json
[
  {
    "kind": "docker_image",
    "resource": "registry.example.invalid/team/web",
    "image": "registry.example.invalid/team/web",
    "service": "web", "replicas": 1,
    "project": "demo", "compose_file": "/etc/demo/compose.yml",
    "current_ref": "sha256:<current digest>",
    "candidate_ref": "sha256:<candidate digest>",
    "public_key": "/etc/lore-maintenance/images.pub",
    "allow_rollout": false
  }
]
```

- **Compose** uses a dedicated lore-web.override.json alongside the base
  file for the web service. Enroll it with only the existing image field,
  e.g. `{"services":{"web":{"image":"registry.example.invalid/team/web@sha256:<current digest>"}}}`.
  Use both files for subsequent Compose operations. Lore updates the override
  atomically and [recreates only that service](https://docs.docker.com/reference/cli/docker/compose/up/).
- **Dokploy** uses kind `dokploy_application`. Set resource to the application
  ID and service to the actual appName. Replace project and compose_file
  with api (the HTTPS base ending in /api) and api_key_file (a root-only
  file on the host). Only [Docker-provider applications](https://docs.dokploy.com/docs/api/application)
  using public images with no saved registry credentials are eligible.
  All replicas must run on the enrolled single-node Swarm host.
- **Health** requires a Docker HEALTHCHECK and the declared replica count.
  Set allow_rollout to true only for an authorized image pair. Changing this
  flag, the configured pair or the verification key requires recollection.

Choose **Generate both SBOMs and save**. Lore checks both signatures with
[Cosign](https://docs.sigstore.dev/cosign/verifying/verify/) and collects
[Syft CycloneDX inventories](https://oss.anchore.com/docs/guides/sbom/formats/).
The normal component and coverage limits still apply. Collection saves a draft.
Review the complete result, then confirm the exact target digest separately.
The executor rechecks the host, signatures, inventory binding and baseline
before switching. It requires three consecutive healthy observations of the
target image. On a failed check it attempts to restore the previous digest
and verifies its health. A third-party release, interrupted connection or
restart can leave the outcome unknown. Inspect the actual deployment before
retrying. Rollback restores the image only. Database migrations and persistent
volumes require the application owner's recovery procedure.

## Implementation and validation

The operating-system executor is `scripts/security-update-helper.py`, invoked with a constant command and JSON input through the existing SSH implementation. It does not accept model-generated code or commands. The Rust policy engine, store and admin routes are `src/security_updates.rs`, `src/db/security_updates.rs` and `src/admin/security_updates.rs`; typed MCP access is in `src/securitytools.rs`. Candidate analysis, state transitions and UI routes are in the corresponding `security_candidates` modules.

Offline checks include provider doubles and local package fixtures.

```sh
python3 tests/security-updates.test.py
python3 tests/maintenance-rollout.test.py
node --test tests/security-updates.test.cjs tests/security-candidates.test.cjs
node --check assets/security-updates.js
node --check assets/security-candidates.js
```

The fixtures exercise CVSS examples, backport/epoch comparisons through `dpkg --compare-versions`, missing severity/fixes, signature/origin rejection, selected-package scope, dependency widening, holds/downgrades/removals, expired windows, failed health checks and database run locking. They do not connect to SSH hosts, query live advisory services or alter installed packages. Rust authorization/schema tests belong to the normal Rust suite. Initial implementation used no-build checks; the [release workflow](../.github/workflows/release.yml) now requires native builds, automated tests and isolated startup checks before publication. Consult its run results for release-specific evidence. Live SSH/APT integration and production rollout remain separate from the offline release gate.

## Primary specifications

- [Ubuntu OSV records and distribution/source version mapping](https://documentation.ubuntu.com/security/security-updates/osv/)
- [Ubuntu security update archives](https://documentation.ubuntu.com/security/security-updates/)
- [Debian Security Tracker](https://security-tracker.debian.org/tracker/)
- [Debian security FAQ: CVSS policy](https://www.debian.org/security/faq/)
- [OSV batch API and pagination](https://google.github.io/osv.dev/post-v1-querybatch/)
- [Python APT package API](https://apt-team.pages.debian.net/python-apt/library/apt.package.html)
- [Python APT transaction API](https://apt-team.pages.debian.net/python-apt/library/apt.cache.html)
- [FIRST CVSS v3.1 specification](https://www.first.org/cvss/v3.1/specification-document)
- [CycloneDX JSON specification](https://cyclonedx.org/docs/1.6/json/)

CVSS is owned by FIRST.Org, Inc. and used by permission. Reports retain the vector alongside the computed base score.
