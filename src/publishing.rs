//! External sessions only. The repository dispatcher checks the session,
//! account and write grant and records one operation for each call.
//! Git credentials never pass through the caller's checkout.
use super::super::{Lore, vaulttools};
use super::{Failure, Upstream, blocking, encode_path, git_ref, internal};
use crate::{filevault::BlobReader, gitproxy, leakscan, ops, packscan};
use axum::http::request::Parts;
use rmcp::schemars;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, time::Duration};

const MIB: usize = 1024 * 1024;
// Bound plaintext in memory, including concurrent calls. No temporary plaintext files.
static TRANSFER: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VaultInput {
    /// Numeric Vault file ID (from vault_files or the upload receipt).
    file_id: i64,
    /// Exact version to use, starting at 1.
    version: i64,
    /// SHA-256 of the local bytes, 64 hex digits.
    sha256: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PushArgs {
    pub session_id: String,
    /// GitHub owner/name.
    pub repo: String,
    /// personal (default) or organization.
    pub account: Option<String>,
    /// Existing branch, e.g. main.
    branch: String,
    /// Full 40-digit SHA of the current remote branch tip.
    expected_head: String,
    /// Full 40-digit SHA of the local commit to push.
    head: String,
    /// Self-contained Git pack of expected_head..head, without a bundle header.
    pack: VaultInput,
    /// Must match actual visibility. For public repos first review the full commit range.
    public: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    /// Final filename, including any extension.
    name: String,
    /// Exact Vault source, previously checked for publication.
    source: VaultInput,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReleaseArgs {
    pub session_id: String,
    /// GitHub owner/name.
    pub repo: String,
    /// personal (default) or organization.
    pub account: Option<String>,
    /// Git tag, e.g. v1.0.0 or build-0123456789ab.
    tag: String,
    /// Full 40-digit SHA already pushed to this repository.
    target_sha: String,
    title: String,
    notes: String,
    /// Complete list of files (up to 20, 192 MiB total). Empty for a notes-only release.
    pub assets: Vec<Asset>,
    /// Existing draft ID to resume with the same metadata and assets.
    draft_id: Option<u64>,
    /// Must match actual visibility. Review public notes and files, including archive contents.
    public: bool,
    /// False creates or verifies a draft. True publishes after verification.
    #[serde(default)]
    pub publish: bool,
}

fn hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_hexdigit())
}

impl VaultInput {
    fn validate(&mut self) -> Result<(), String> {
        if self.file_id <= 0 || self.version <= 0 || !hex(&self.sha256, 64) {
            return Err("provide a positive Vault file_id, version and full SHA-256".into());
        }
        self.sha256.make_ascii_lowercase();
        Ok(())
    }
}

impl PushArgs {
    pub(super) fn validate(mut self) -> Result<Self, String> {
        self.branch = git_ref("branch", &self.branch)?;
        if self.branch.starts_with("refs/")
            || self
                .branch
                .split('/')
                .any(|s| s.starts_with('.') || s.ends_with(".lock"))
        {
            return Err("use a short branch name such as main".into());
        }
        self.head.make_ascii_lowercase();
        self.expected_head.make_ascii_lowercase();
        for id in [&self.head, &self.expected_head] {
            if !hex(id, 40) || id.bytes().all(|b| b == b'0') {
                return Err("expected_head and head must be nonzero, full Git commit IDs".into());
            }
        }
        if self.expected_head == self.head {
            return Err("no new commits to push".into());
        }
        self.pack.validate()?;
        Ok(self)
    }
}

fn simple_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && !name.starts_with(['.', '-'])
        && !name.ends_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

impl ReleaseArgs {
    pub(super) fn validate(mut self) -> Result<Self, String> {
        if !simple_name(&self.tag)
            || self.tag.ends_with(".lock")
            || !hex(&self.target_sha, 40)
            || self.title.trim().is_empty()
            || self.title.len() > 250
            || self.notes.len() > 100_000
            || self.assets.len() > 20
            || self.draft_id == Some(0)
        {
            return Err("check tag, target_sha, title, notes, draft_id and asset count".into());
        }
        self.target_sha.make_ascii_lowercase();
        let mut names = HashSet::new();
        for asset in &mut self.assets {
            asset.source.validate()?;
            if !simple_name(&asset.name) || !names.insert(asset.name.to_ascii_lowercase()) {
                return Err("each asset needs a unique filename using letters, digits, dots, underscores or hyphens".into());
            }
        }
        Ok(self)
    }
}

async fn check_destination(api: &mut Upstream<'_>, public: bool) -> Result<(), Failure> {
    let repo = api
        .json("GET", api.repo_path(""), &[], None, "repository visibility")
        .await?;
    if repo["private"].as_bool() != Some(!public)
        || !repo["full_name"]
            .as_str()
            .is_some_and(|v| v.eq_ignore_ascii_case(&format!("{}/{}", api.owner, api.name)))
    {
        return Err(Failure::plain(
            "repository or visibility mismatch; check owner/name and public",
        ));
    }
    Ok(())
}

fn source_bytes(
    lore: &Lore,
    caller: &vaulttools::VaultCaller,
    input: &VaultInput,
    budget: usize,
) -> Result<Vec<u8>, String> {
    let unavailable = "Vault file or version is unavailable";
    let file = lore
        .db
        .vault_file(input.file_id)
        .map_err(internal)?
        .ok_or(unavailable)?;
    let version = vaulttools::readable_version(&lore.db, &file, Some(input.version), caller)
        .map_err(internal)?;
    let Some(version) = version else {
        lore.vault_log(
            Some(file.id),
            Some(input.version),
            "denied",
            caller,
            0,
            "GitHub",
        );
        return Err(unavailable.into());
    };
    if version.size <= 0 || version.size as u64 > budget as u64 {
        return Err("empty file or transfer exceeds the size limit".into());
    }
    if version.sha256 != input.sha256
        || !version.secret_findings.is_empty()
        || leakscan::name_rule(&file.name).is_some()
    {
        return Err("Vault SHA-256 mismatch or file flagged as sensitive".into());
    }
    let data = BlobReader::open(
        &lore.db,
        &lore.vault_key()?,
        &lore.file_vault,
        &file,
        &version,
    )
    .and_then(BlobReader::read_all)
    .map_err(|_| "cannot verify Vault content")?;
    if format!("{:x}", Sha256::digest(&data)) != input.sha256 {
        return Err("decrypted file SHA-256 mismatch".into());
    }
    lore.vault_log(
        Some(file.id),
        Some(input.version),
        "download",
        caller,
        version.size,
        "GitHub preflight",
    );
    Ok(data)
}

// GitHub's two non-JSON request bodies. Both origins are constants. Ignore
// upload_url in upstream JSON and never follow redirects or echo raw replies.
enum Post<'a> {
    Pack,
    Asset(u64, &'a str),
}

async fn post_bytes(
    api: &mut Upstream<'_>,
    op: Post<'_>,
    bytes: Vec<u8>,
) -> Result<Vec<u8>, Failure> {
    let repo = format!("{}/{}", api.owner, api.name);
    let (origin, path, auth, content_type) = match op {
        Post::Pack => (
            "https://github.com",
            format!("/{repo}.git/git-receive-pack"),
            gitproxy::basic("x-access-token", &api.granted.secret),
            "application/x-git-receive-pack-request",
        ),
        Post::Asset(id, name) => (
            "https://uploads.github.com",
            format!(
                "/repos/{repo}/releases/{id}/assets?name={}",
                encode_path(name)
            ),
            format!("Bearer {}", api.granted.secret.expose()),
            "application/octet-stream",
        ),
    };
    #[cfg(test)]
    let origin = if api.base.starts_with("http://127.0.0.1:") {
        &api.base
    } else {
        origin
    };
    let credential =
        ops::sensitive_header(&auth).map_err(|_| Failure::plain("invalid credential header"))?;
    let mut request = api
        .http
        .post(format!("{origin}{path}"))
        .timeout(Duration::from_secs(300))
        .header("authorization", credential)
        .header("content-type", content_type);
    request = match op {
        Post::Pack => request.header("accept", "application/x-git-receive-pack-result"),
        Post::Asset(..) => request
            .header("accept", "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28"),
    };
    let interrupted =
        |_| Failure::plain("transfer interrupted; check the remote state before retrying");
    let mut response = request.body(bytes).send().await.map_err(interrupted)?;
    api.status = response.status().as_u16();
    if !response.status().is_success() {
        return Err(Failure::http(
            api.status,
            &Value::Null,
            "binary transfer",
            &api.provider,
        ));
    }
    let mut reply = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(interrupted)? {
        if reply.len() + chunk.len() > ops::MAX_RESPONSE_BYTES {
            return Err(Failure::plain("oversized transfer response"));
        }
        reply.extend_from_slice(&chunk);
    }
    Ok(reply)
}

fn checked_pack(
    args: &PushArgs,
    pack: Vec<u8>,
    scanner: &leakscan::Scanner,
) -> Result<Vec<u8>, String> {
    if !pack.starts_with(b"PACK") {
        return Err("expected a raw Git pack; use scripts/lore-pack.py".into());
    }
    let command = format!(
        "{} {} refs/heads/{}\0report-status ofs-delta\n",
        args.expected_head, args.head, args.branch
    );
    let mut body = format!("{:04x}{command}0000", command.len() + 4).into_bytes();
    body.extend_from_slice(&pack);
    drop(pack);
    match packscan::check_request(&body, None, scanner, &packscan::LIMITS).verdict {
        packscan::Verdict::Clean => (),
        packscan::Verdict::Found(_) => {
            return Err("the push contains sensitive data or a private file".into());
        }
        _ => {
            return Err(
                "pack could not be fully scanned; use a smaller self-contained pack".into(),
            );
        }
    }
    let view = packscan::push_view(&body, None, &packscan::LIMITS)?;
    if !view.complete
        || !view.malformed_commits.is_empty()
        || !view.commits.contains_key(&args.head)
    {
        return Err("incomplete pack or malformed commit".into());
    }
    let mut pending = vec![&args.head];
    let mut seen = HashSet::new();
    while let Some(commit) = pending.pop() {
        if commit == &args.expected_head {
            return Ok(body);
        }
        if seen.insert(commit)
            && let Some((_, parents)) = view.commits.get(commit)
        {
            pending.extend(parents);
        }
    }
    Err("pack does not prove a fast-forward from expected_head".into())
}

async fn branch_tip(api: &mut Upstream<'_>, branch: &str) -> Result<String, Failure> {
    let path = api.repo_path(&format!("/git/ref/heads/{}", encode_path(branch)));
    let value = api.json("GET", path, &[], None, "branch head").await?;
    value["object"]["sha"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| Failure::plain("missing branch head"))
}

pub(super) async fn push(
    lore: &Lore,
    parts: &Parts,
    api: &mut Upstream<'_>,
    args: PushArgs,
) -> Result<String, Failure> {
    let _slot = TRANSFER
        .try_acquire()
        .map_err(|_| Failure::plain("another transfer is in progress; retry later"))?;
    check_destination(api, args.public).await?;
    let tip = branch_tip(api, &args.branch).await?;
    if tip == args.head {
        return Ok(format!("Already at {}", args.head));
    }
    if tip != args.expected_head {
        return Err(Failure::plain(
            "branch moved; fetch and review the range again",
        ));
    }
    let (this, parts, scanner) = (
        lore.clone(),
        parts.clone(),
        leakscan::Scanner::new(&api.guard),
    );
    let (args, body) = blocking(move || {
        let caller = this.vault_caller(&parts, &args.session_id)?;
        let pack = source_bytes(&this, &caller, &args.pack, 64 * MIB)?;
        if !scanner.hits(args.branch.as_bytes()).is_empty() {
            return Err("sensitive branch name".into());
        }
        let body = checked_pack(&args, pack, &scanner)?;
        Ok((args, body))
    })
    .await
    .map_err(Failure::plain)?;
    let report = post_bytes(api, Post::Pack, body).await?;
    if !gitproxy::push_accepted(&report, &format!("refs/heads/{}", args.branch)) {
        return Err(Failure::plain(
            "GitHub did not confirm the push; check branch protection and the remote tip",
        ));
    }
    if branch_tip(api, &args.branch).await? != args.head {
        return Err(Failure::plain(
            "remote tip changed after the push; inspect it before retrying",
        ));
    }
    Ok(format!(
        "Verified https://github.com/{}/{}/commit/{}",
        api.owner, api.name, args.head
    ))
}

fn verified_asset(value: &Value, spec: &Asset, size: usize) -> bool {
    value["name"] == spec.name
        && value["state"] == "uploaded"
        && value["size"].as_u64() == Some(size as u64)
        && value["digest"] == format!("sha256:{}", spec.source.sha256)
}

impl ReleaseArgs {
    // The updater consumes Latest as a complete pair of Linux builds.
    fn is_lore(&self) -> bool {
        super::repository(&self.repo).is_ok_and(|(owner, name)| {
            format!("{owner}/{name}").eq_ignore_ascii_case(crate::self_update::DEFAULT_REPO)
        })
    }

    fn check_lore_assets(&self, data: &[Vec<u8>]) -> Result<(), String> {
        if !self.is_lore() {
            return Ok(());
        }
        if self.tag != format!("build-{}", &self.target_sha[..12]) || data.len() != 4 {
            return Err("Lore requires build-<12 character commit prefix> and both Linux archives with checksums".into());
        }
        let content = |name: &str| {
            self.assets
                .iter()
                .zip(data)
                .find(|(asset, _)| asset.name == name)
                .ok_or_else(|| format!("missing {name}"))
        };
        for arch in ["amd64", "arm64"] {
            let name = format!("project-lore-linux-{arch}.tar.gz");
            let (spec, archive) = content(&name)?;
            let (_, checksum) = content(&format!("{name}.sha256"))?;
            if !archive.starts_with(&[0x1f, 0x8b, 8])
                || checksum.as_slice() != format!("{}  {name}\n", spec.source.sha256).as_bytes()
            {
                return Err(format!("invalid archive or checksum for {arch}"));
            }
        }
        Ok(())
    }

    async fn check_source(&self, api: &mut Upstream<'_>) -> Result<(), Failure> {
        if self.is_lore() && branch_tip(api, "main").await? != self.target_sha {
            return Err(Failure::plain(
                "Lore main moved; validate and package its new head",
            ));
        }
        self.check_tag(api, false).await
    }

    fn metadata(&self) -> Value {
        json!({"tag_name":self.tag,"target_commitish":self.target_sha,"name":self.title,
            "body":self.notes,"draft":true,"prerelease":false})
    }

    fn check_draft(
        &self,
        value: &Value,
        sizes: &[usize],
        complete: bool,
    ) -> Result<HashSet<String>, Failure> {
        if value["draft"] != true
            || value["prerelease"] != false
            || value["tag_name"] != self.tag
            || value["target_commitish"] != self.target_sha
            || value["name"] != self.title
            || value["body"].as_str().unwrap_or("").replace("\r\n", "\n")
                != self.notes.replace("\r\n", "\n")
        {
            return Err(Failure::plain(
                "draft metadata mismatch or release is already published",
            ));
        }
        let mut seen = HashSet::new();
        for item in value["assets"]
            .as_array()
            .ok_or_else(|| Failure::plain("missing draft asset list"))?
        {
            let found = self
                .assets
                .iter()
                .zip(sizes)
                .find(|(spec, size)| verified_asset(item, spec, **size));
            let Some((spec, _)) = found else {
                return Err(Failure::plain(
                    "unexpected, incomplete or mismatched draft asset; no files overwritten",
                ));
            };
            if !seen.insert(spec.name.clone()) {
                return Err(Failure::plain("duplicate asset in draft"));
            }
        }
        if complete && seen.len() != self.assets.len() {
            return Err(Failure::plain("draft is missing requested assets"));
        }
        Ok(seen)
    }

    async fn check_tag(&self, api: &mut Upstream<'_>, required: bool) -> Result<(), Failure> {
        let path = api.repo_path(&format!("/git/ref/tags/{}", self.tag));
        let (status, tag, whole) = api.send("GET", path, &[], None).await?;
        if status == 404 && !required {
            return Ok(());
        }
        if status != 200
            || !whole
            || tag["object"]["type"] != "commit"
            || tag["object"]["sha"] != self.target_sha
        {
            return Err(Failure::plain(
                "tag could not be verified as a direct reference to target_sha",
            ));
        }
        Ok(())
    }

    async fn finish(
        &self,
        api: &mut Upstream<'_>,
        id: u64,
        data: Vec<Vec<u8>>,
    ) -> Result<String, Failure> {
        let path = api.repo_path(&format!("/releases/{id}"));
        let sizes: Vec<_> = data.iter().map(Vec::len).collect();
        let draft = api.json("GET", path.clone(), &[], None, "draft").await?;
        let seen = self.check_draft(&draft, &sizes, false)?;
        for ((spec, bytes), size) in self.assets.iter().zip(data).zip(&sizes) {
            if seen.contains(&spec.name) {
                continue;
            }
            let response = post_bytes(api, Post::Asset(id, &spec.name), bytes).await?;
            let value: Value = serde_json::from_slice(&response)
                .map_err(|_| Failure::plain("invalid upload receipt"))?;
            if !verified_asset(&value, spec, *size) {
                return Err(Failure::plain(
                    "GitHub upload receipt did not match the pinned file",
                ));
            }
        }
        let refreshed = api
            .json("GET", path.clone(), &[], None, "draft verification")
            .await?;
        self.check_draft(&refreshed, &sizes, true)?;
        if !self.publish {
            return Ok(format!(
                "Verified draft_id={id} with {} assets. Repeat the manifest with draft_id and publish=true to publish.",
                sizes.len()
            ));
        }
        check_destination(api, self.public).await?;
        self.check_source(api).await?;
        let live = api
            .json(
                "PATCH",
                path,
                &[],
                Some(json!({"draft":false,"make_latest":"true"})),
                "release publication",
            )
            .await?;
        if live["draft"] != false || live["tag_name"] != self.tag || live["id"].as_u64() != Some(id)
        {
            return Err(Failure::plain(
                "publication response not confirmed; check the release",
            ));
        }
        self.check_tag(api, true).await?;
        Ok(format!(
            "Published https://github.com/{}/{}/releases/tag/{} at {} ({} verified assets)",
            api.owner,
            api.name,
            self.tag,
            self.target_sha,
            sizes.len()
        ))
    }
}

pub(super) async fn release(
    lore: &Lore,
    parts: &Parts,
    api: &mut Upstream<'_>,
    args: ReleaseArgs,
) -> Result<String, Failure> {
    let _slot = TRANSFER
        .try_acquire()
        .map_err(|_| Failure::plain("another transfer is in progress; retry later"))?;
    check_destination(api, args.public).await?;
    let (this, parts, scanner) = (
        lore.clone(),
        parts.clone(),
        leakscan::Scanner::new(&api.guard),
    );
    let (args, data) = blocking(move || {
        let caller = this.vault_caller(&parts, &args.session_id)?;
        if !scanner.scan_json(&args.metadata(), None).is_empty() {
            return Err("sensitive release metadata".into());
        }
        let mut remaining = 192 * MIB;
        let mut data = vec![];
        for spec in &args.assets {
            let bytes = source_bytes(&this, &caller, &spec.source, remaining)?;
            if !scanner.scan_file(&bytes, &spec.name).is_empty()
                || !scanner.hits(spec.name.as_bytes()).is_empty()
            {
                return Err("asset flagged as sensitive".into());
            }
            remaining -= bytes.len();
            data.push(bytes);
        }
        args.check_lore_assets(&data)?;
        Ok((args, data))
    })
    .await
    .map_err(Failure::plain)?;
    let commit_path = api.repo_path(&format!("/git/commits/{}", args.target_sha));
    let commit = api
        .json("GET", commit_path, &[], None, "target commit")
        .await?;
    if commit["sha"] != args.target_sha {
        return Err(Failure::plain("target SHA mismatch"));
    }
    args.check_source(api).await?;
    let id = match args.draft_id {
        Some(id) => id,
        None => {
            let draft = api
                .json(
                    "POST",
                    api.repo_path("/releases"),
                    &[],
                    Some(args.metadata()),
                    "release draft",
                )
                .await?;
            draft["id"]
                .as_u64()
                .filter(|n| *n > 0)
                .ok_or_else(|| Failure::plain("missing draft ID"))?
        }
    };
    args.finish(api, id, data).await.map_err(|mut failure| {
        failure.message = format!(
            "Release ID {id}: {}. Check its state before resuming with draft_id.",
            failure.message
        );
        failure
    })
}

#[cfg(test)]
mod tests {
    use super::super::RepoCall;
    use super::*;
    use axum::{
        Router,
        extract::{Request, State},
        http::StatusCode,
        response::{IntoResponse, Response},
        routing::any,
    };
    use std::{
        io::Write,
        path::{Path, PathBuf},
        process::{Command, Stdio},
        sync::{Arc, Mutex},
    };
    use vaulttools::tests::{hello, key, owner_file, parts, test_lore};

    #[test]
    fn manifest_is_strict() {
        let item =
            json!({"name":"a.tar.gz","source":{"file_id":1,"version":1,"sha256":"b".repeat(64)}});
        let mut raw = json!({"session_id":"test","repo":"owner/example","public":true,"target_sha":"a".repeat(40),
            "tag":"v1","title":"V1","notes":"","assets":[item]});
        let parse = |v: Value| serde_json::from_value::<ReleaseArgs>(v).unwrap().validate();
        let args = parse(raw.clone()).unwrap();
        assert!(!args.publish);
        let mut draft = args.metadata();
        draft["assets"] = json!([]);
        assert!(args.check_draft(&draft, &[7], true).is_err());
        draft["assets"] =
            json!([{"state":"uploaded","name":"a.tar.gz","size":7,"digest":"sha256:bad"}]);
        assert!(args.check_draft(&draft, &[7], false).is_err());
        draft["assets"][0]["digest"] = json!(format!("sha256:{}", "b".repeat(64)));
        assert!(args.check_draft(&draft, &[7], true).is_ok());
        draft["draft"] = json!(false);
        assert!(args.check_draft(&draft, &[7], true).is_err());
        let duplicate = raw["assets"][0].clone();
        raw["assets"].as_array_mut().unwrap().push(duplicate);
        assert!(parse(raw.clone()).is_err());
        raw["assets"][1]["name"] = json!("../secret");
        assert!(parse(raw).is_err());
    }

    #[test]
    fn lore_requires_both_archives_and_matching_checksums() {
        let mut args: ReleaseArgs = serde_json::from_value(json!({
            "session_id":"test","repo":crate::self_update::DEFAULT_REPO,"public":true,
            "target_sha":"a".repeat(40),"tag":"build-aaaaaaaaaaaa","title":"build","notes":"","assets":[]
        })).unwrap();
        let mut data = vec![];
        assert!(args.check_lore_assets(&data).is_err());
        for arch in ["amd64", "arm64"] {
            let name = format!("project-lore-linux-{arch}.tar.gz");
            let digest = "b".repeat(64);
            for file in [name.clone(), format!("{name}.sha256")] {
                args.assets.push(Asset {
                    name: file,
                    source: VaultInput {
                        file_id: 1,
                        version: 1,
                        sha256: digest.clone(),
                    },
                });
            }
            data.push(vec![0x1f, 0x8b, 8]);
            data.push(format!("{digest}  {name}\n").into_bytes());
        }
        assert!(args.check_lore_assets(&data).is_ok());
        data.swap(1, 3);
        assert!(args.check_lore_assets(&data).is_err());
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .current_dir(dir)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgSign=false",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    #[derive(Default)]
    struct Mock {
        repo: PathBuf,
        draft: Value,
        assets_sent: usize,
        pushes: usize,
        corrupt_receipt: bool,
    }
    type Shared = Arc<Mutex<Mock>>;
    const ASSET: &[u8] = b"\x00exact release bytes\xff";
    async fn github(State(state): State<Shared>, request: Request) -> Response {
        let (parts, body) = request.into_parts();
        let bytes = axum::body::to_bytes(body, MIB).await.unwrap();
        let mut mock = state.lock().unwrap();
        let path = parts.uri.path();
        let method = parts.method.as_str();
        let auth = parts.headers["authorization"].to_str().unwrap();
        if path.ends_with("/git-receive-pack") {
            assert!(auth.starts_with("Basic "));
            assert_eq!(
                parts.headers["content-type"],
                "application/x-git-receive-pack-request"
            );
            let mut child = Command::new("git")
                .args(["receive-pack", "--stateless-rpc"])
                .arg(&mock.repo)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(&bytes).unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(output.status.success());
            mock.pushes += 1;
            return output.stdout.into_response();
        }
        assert_eq!(auth, "Bearer publishing-test-value");
        let tip = git(&mock.repo, &["rev-parse", "refs/heads/main"]);
        let result = match (method, path.strip_prefix("/repos/test/repo").unwrap()) {
            ("GET", "") => json!({"private":false,"full_name":"test/repo"}),
            ("GET", "/git/ref/heads/main") => json!({"object":{"sha":tip}}),
            ("GET", p) if p == format!("/git/commits/{tip}") => json!({"sha":tip}),
            ("GET", "/git/ref/tags/v1") if mock.draft["draft"] == false => {
                json!({"object":{"sha":tip,"type":"commit"}})
            }
            ("GET", "/git/ref/tags/v1") => return StatusCode::NOT_FOUND.into_response(),
            ("POST", "/releases") => {
                assert!(mock.draft.is_null());
                mock.draft = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(mock.draft["draft"], true);
                mock.draft["id"] = json!(42);
                mock.draft["assets"] = json!([]);
                mock.draft["upload_url"] = json!("https://example.invalid/ignore");
                mock.draft.clone()
            }
            ("GET", "/releases/42") => mock.draft.clone(),
            ("POST", "/releases/42/assets") => {
                assert_eq!(parts.headers["content-type"], "application/octet-stream");
                assert_eq!(parts.uri.query(), Some("name=release.bin"));
                assert_eq!(bytes.as_ref(), ASSET);
                mock.assets_sent += 1;
                let mut asset = json!({"name":"release.bin","size":ASSET.len(),"state":"uploaded",
                    "digest":format!("sha256:{:x}",Sha256::digest(&bytes))});
                mock.draft["assets"] = json!([asset.clone()]);
                if mock.corrupt_receipt {
                    asset["digest"] = json!("wrong");
                }
                asset
            }
            ("PATCH", "/releases/42") => {
                assert_eq!(
                    serde_json::from_slice::<Value>(&bytes).unwrap()["draft"],
                    false
                );
                assert_eq!(mock.assets_sent, 1);
                mock.draft["draft"] = json!(false);
                mock.draft.clone()
            }
            _ => panic!("unexpected request {method} {path}"),
        };
        axum::Json(result).into_response()
    }

    #[tokio::test]
    async fn vault_to_git_and_release_with_real_receive_pack() {
        let dir = crate::testdir::temp(format!("lore-publishing-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-b", "main"]);
        git(&dir, &["commit", "--allow-empty", "-m", "start"]);
        let old = git(&dir, &["rev-parse", "HEAD"]);
        git(&dir, &["clone", "--bare", ".", "remote.git"]);
        std::fs::write(dir.join("readme.txt"), "test").unwrap();
        git(&dir, &["add", "readme.txt"]);
        git(&dir, &["commit", "-m", "add file"]);
        git(&dir, &["commit", "--allow-empty", "-m", "finish"]);
        let head = git(&dir, &["rev-parse", "HEAD"]);
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/lore-pack.py");
        let out = Command::new("python3")
            .current_dir(&dir)
            .arg(script)
            .args([&old, "HEAD", "--output-dir", "."])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let meta: Value = serde_json::from_slice(&out.stdout).unwrap();
        let pack = std::fs::read(dir.join(meta["path"].as_str().unwrap())).unwrap();
        let state = Arc::new(Mutex::new(Mock {
            repo: dir.join("remote.git"),
            corrupt_receipt: true,
            ..Default::default()
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new()
            .fallback(any(github))
            .with_state(state.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut lore = test_lore("publishing");
        let session = hello(&lore, "codex").await;
        let caller = parts("codex", "lore.test");
        let (nonce, secret) = key().encrypt("github", "", "publishing-test-value");
        lore.db
            .set_vault("github", "", &nonce, &secret, "alue")
            .unwrap();
        lore.github_api_base = Some(format!("http://{address}"));
        let file = owner_file(&lore, "", "change.pack", &pack);
        let args = json!({"session_id":session,"repo":"test/repo","branch":"main","public":true,
            "expected_head":old,"head":head,"pack":{"file_id":file,"version":1,"sha256":meta["sha256"]}});
        let push =
            |v: Value| lore.repo_tool(&caller, RepoCall::Push(serde_json::from_value(v).unwrap()));
        let mut stale = args.clone();
        stale["expected_head"] = json!("1".repeat(40));
        let invalid: PushArgs = serde_json::from_value(stale.clone()).unwrap();
        assert!(checked_pack(&invalid, pack, &leakscan::Scanner::default()).is_err());
        assert!(push(stale).await.unwrap_err().contains("branch moved"));
        lore.db.set_ops_level("codex", "github", "read").unwrap();
        assert!(push(args.clone()).await.unwrap_err().contains("read-only"));
        lore.db.set_ops_level("codex", "github", "full").unwrap();
        assert!(push(args.clone()).await.unwrap().contains(&head));
        assert!(push(args).await.unwrap().contains("Already"));
        assert_eq!(state.lock().unwrap().pushes, 1);

        let asset = owner_file(&lore, "", "build.bin", ASSET);
        let mut manifest = json!({"session_id":session,"repo":"test/repo","public":true,
            "tag":"v1","target_sha":head,"title":"V1","notes":"First release","assets":[
                {"name":"release.bin","source":{"file_id":asset,"version":1,"sha256":"0".repeat(64)}}]});
        let release = |v: Value| {
            lore.repo_tool(
                &caller,
                RepoCall::Release(serde_json::from_value(v).unwrap()),
            )
        };
        assert!(
            release(manifest.clone())
                .await
                .unwrap_err()
                .contains("SHA-256")
        );
        manifest["assets"][0]["source"]["sha256"] = json!(format!("{:x}", Sha256::digest(ASSET)));
        let mut other = manifest.clone();
        other["public"] = json!(false);
        assert!(release(other).await.unwrap_err().contains("visibility"));
        let mut sensitive = manifest.clone();
        sensitive["notes"] = json!("publishing-test-value");
        assert!(release(sensitive).await.unwrap_err().contains("sensitive"));
        let hidden = owner_file(&lore, "", "hidden.bin", ASSET);
        lore.db
            .update_vault_file(
                hidden,
                &crate::db::FileEdit {
                    agent_access: Some("none".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        let mut denied = manifest.clone();
        denied["assets"][0]["source"]["file_id"] = json!(hidden);
        assert!(release(denied).await.unwrap_err().contains("unavailable"));
        assert!(state.lock().unwrap().draft.is_null());
        assert!(
            release(manifest.clone())
                .await
                .unwrap_err()
                .contains("Release ID 42")
        );
        assert_eq!(state.lock().unwrap().draft["draft"], true);
        manifest["draft_id"] = json!(42);
        assert!(
            release(manifest.clone())
                .await
                .unwrap()
                .contains("Verified draft")
        );
        manifest["publish"] = json!(true);
        assert!(
            release(manifest.clone())
                .await
                .unwrap()
                .contains("Published")
        );
        assert!(
            release(manifest)
                .await
                .unwrap_err()
                .contains("already published")
        );
        assert_eq!(state.lock().unwrap().assets_sent, 1);
        assert!(!format!("{:?}", lore.db.ops_log(50).unwrap()).contains("publishing-test-value"));
    }
}
