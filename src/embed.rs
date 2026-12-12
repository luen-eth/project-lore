//! Local multilingual embeddings, computed in-process with ONNX Runtime.
//!
//! One background worker owns the models. It loads the model in use, so the
//! server answers immediately and search falls back to full-text only until
//! the model is ready, embeds what has no vector yet, and switches models at
//! runtime when the owner picks another one on the admin page:
//!
//! 1. the new model is loaded next to the old one, which keeps answering
//!    searches over the old vectors;
//! 2. every entry and file is embedded again into a second column
//!    (`embedding_next`), with progress published to open admin pages;
//! 3. one transaction moves the new vectors into place and records the new
//!    model, then the old model is dropped from memory.
//!
//! Every vector is tagged with the model that made it, and the database only
//! compares or stores a vector whose model matches the one recorded for the
//! column, so vectors of two models (384 vs 768 dimensions, or two models of
//! the same size) are never compared. A crash at any point leaves the old
//! vectors in place (or, after step 3, the new ones); the switch resumes on
//! the next start.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, RwLock},
    time::Duration,
};

use anyhow::{Context, Result, anyhow};
use fastembed::{
    EmbeddingModel, InitOptionsUserDefined, Pooling, TextEmbedding, TextInitOptions,
    TokenizerFiles, UserDefinedEmbeddingModel,
};
use serde::Serialize;
use tokio::sync::broadcast;

use crate::db::Db;

/// The embedding models lore can use: chosen on the admin page, with
/// `LORE_EMBEDDING_MODEL` as the default when nothing was chosen there.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Model {
    E5Small,
    E5Base,
    E5Large,
    BgeM3,
    /// Google's EmbeddingGemma 300M, the 4-bit ONNX export.
    #[default]
    Gemma300m,
    BekkoA25m,
    BekkoA8m,
}

/// Where a model's weights come from.
enum Source {
    /// A model fastembed knows and downloads itself.
    Builtin(EmbeddingModel),
    /// A model fastembed does not know: lore downloads the ONNX file and the
    /// tokenizer files from this Hugging Face repository and loads them as a
    /// user-defined model with mean pooling.
    Hub(&'static str),
}

/// What the admin page says about a model, measured in
/// project-lore-notes/embedding-eval (REPORT.md).
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Hints {
    /// Size of the downloaded files.
    pub disk_mb: u32,
    /// Resident memory of the loaded model, measured.
    pub ram_mb: u32,
    /// nDCG@10 on lore's mixed Turkish/English retrieval benchmark.
    pub ndcg: f32,
    /// Milliseconds to embed one entry on 4 CPUs.
    pub entry_ms: u32,
    pub note: &'static str,
}

impl Model {
    pub const ALL: [Model; 7] = [
        Self::E5Small,
        Self::E5Base,
        Self::E5Large,
        Self::BgeM3,
        Self::Gemma300m,
        Self::BekkoA25m,
        Self::BekkoA8m,
    ];

    pub fn parse(name: &str) -> Option<Self> {
        match name.trim().to_lowercase().as_str() {
            "e5-small" => Some(Self::E5Small),
            "e5-base" => Some(Self::E5Base),
            "e5-large" => Some(Self::E5Large),
            "bge-m3" => Some(Self::BgeM3),
            "embeddinggemma-300m" | "embeddinggemma" | "gemma-300m" => Some(Self::Gemma300m),
            "bekko-a25m" | "bekko-embedding-v1-a25m" => Some(Self::BekkoA25m),
            "bekko-a8m" | "bekko-embedding-v1-a8m" => Some(Self::BekkoA8m),
            _ => None,
        }
    }

    /// The name recorded with the vectors. It changes when the weights do
    /// (another variant is another name), so vectors are never reused across.
    pub fn name(self) -> &'static str {
        match self {
            Self::E5Small => "e5-small",
            Self::E5Base => "e5-base",
            Self::E5Large => "e5-large",
            Self::BgeM3 => "bge-m3",
            Self::Gemma300m => "embeddinggemma-300m",
            Self::BekkoA25m => "bekko-a25m",
            Self::BekkoA8m => "bekko-a8m",
        }
    }

    /// Every accepted spelling, for error messages.
    pub fn names() -> String {
        Self::ALL
            .iter()
            .map(|model| model.name())
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn source(self) -> Source {
        match self {
            Self::E5Small => Source::Builtin(EmbeddingModel::MultilingualE5Small),
            Self::E5Base => Source::Builtin(EmbeddingModel::MultilingualE5Base),
            Self::E5Large => Source::Builtin(EmbeddingModel::MultilingualE5Large),
            Self::BgeM3 => Source::Builtin(EmbeddingModel::BGEM3),
            Self::Gemma300m => Source::Builtin(EmbeddingModel::EmbeddingGemma300MQ4),
            Self::BekkoA25m | Self::BekkoA8m => Source::Hub(self.repo()),
        }
    }

    /// The Hugging Face repository the weights are downloaded from.
    pub fn repo(self) -> &'static str {
        match self {
            Self::E5Small => "intfloat/multilingual-e5-small",
            Self::E5Base => "intfloat/multilingual-e5-base",
            Self::E5Large => "Qdrant/multilingual-e5-large-onnx",
            Self::BgeM3 => "BAAI/bge-m3",
            Self::Gemma300m => "onnx-community/embeddinggemma-300m-ONNX",
            Self::BekkoA25m => "hotchpotch/bekko-embedding-v1-a25m",
            Self::BekkoA8m => "hotchpotch/bekko-embedding-v1-a8m",
        }
    }

    /// The directory the download lands in under the model cache.
    fn cache_folder(self) -> String {
        format!("models--{}", self.repo().replace('/', "--"))
    }

    pub fn dimensions(self) -> usize {
        match self {
            Self::E5Small | Self::BekkoA25m | Self::BekkoA8m => 384,
            Self::E5Base | Self::Gemma300m => 768,
            Self::E5Large | Self::BgeM3 => 1024,
        }
    }

    /// Query-to-entry cosine similarity below which a semantic match is
    /// noise. Each model has its own score band, calibrated on lore's
    /// benchmark (project-lore-notes/embedding-eval/REPORT.md).
    pub fn min_similarity(self) -> f32 {
        // The benchmark's rule (keep 90% of the relevant top-10 matches)
        // gives 0.82 / 0.80 / 0.80 for E5 and 0.50 for BGE-M3; the values
        // in use since before it are within 0.02 and stay.
        match self {
            Self::E5Small | Self::E5Base | Self::E5Large => 0.80,
            Self::BgeM3 => 0.48,
            Self::Gemma300m => 0.38,
            Self::BekkoA25m => 0.39,
            Self::BekkoA8m => 0.35,
        }
    }

    /// Entry-to-entry similarity above which two entries are drawn as linked.
    pub fn link_similarity(self) -> f32 {
        // 90% of real near-duplicates (same fact, other wording or
        // language) stay linked; e5-small's 0.86 is what the rule gives
        // there too. BGE-M3's old 0.56 linked twice as much.
        match self {
            Self::E5Small => 0.86,
            Self::E5Base | Self::E5Large => 0.88,
            Self::BgeM3 => 0.77,
            Self::Gemma300m => 0.71,
            Self::BekkoA25m => 0.62,
            Self::BekkoA8m => 0.56,
        }
    }

    /// The text put before a query and before a stored entry. E5 is trained
    /// with role prefixes, EmbeddingGemma with task prompts; BGE-M3 and Bekko
    /// take raw text.
    pub fn prefixes(self) -> (&'static str, &'static str) {
        match self {
            Self::E5Small | Self::E5Base | Self::E5Large => ("query: ", "passage: "),
            Self::Gemma300m => ("task: search result | query: ", "title: none | text: "),
            Self::BgeM3 | Self::BekkoA25m | Self::BekkoA8m => ("", ""),
        }
    }

    pub fn hints(self) -> Hints {
        let (disk_mb, ram_mb, ndcg, entry_ms, note) = match self {
            Self::E5Small => (465, 1030, 0.83, 53, "MIT"),
            Self::E5Base => (1100, 1830, 0.90, 32, "MIT"),
            Self::E5Large => (2100, 1820, 0.93, 176, "MIT"),
            Self::BgeM3 => (2200, 1820, 0.97, 179, "MIT; the most RAM"),
            Self::Gemma300m => (215, 530, 0.96, 39, "Gemma terms of use; recommended"),
            Self::BekkoA25m => (235, 800, 0.95, 12, "MIT"),
            Self::BekkoA8m => (165, 670, 0.92, 4, "MIT; the fastest"),
        };
        Hints {
            disk_mb,
            ram_mb,
            ndcg,
            entry_ms,
            note,
        }
    }

    /// Loads the model, downloading it into `cache_dir` the first time.
    fn load(self, cache_dir: &Path) -> Result<TextEmbedding> {
        match self.source() {
            Source::Builtin(model) => TextEmbedding::try_new(
                TextInitOptions::new(model)
                    .with_cache_dir(cache_dir.to_path_buf())
                    .with_show_download_progress(false),
            )
            .map_err(|e| anyhow!("loading {} failed: {e}", self.name())),
            Source::Hub(repo) => {
                let api = hf_hub::api::sync::ApiBuilder::from_cache(hf_hub::Cache::new(
                    cache_dir.to_path_buf(),
                ))
                .with_progress(false)
                .build()
                .context("initialising the Hugging Face client")?;
                let repo = api.model(repo.to_string());
                let read = |file: &str| -> Result<Vec<u8>> {
                    let path = repo
                        .get(file)
                        .with_context(|| format!("downloading {file} of {}", self.name()))?;
                    std::fs::read(&path).with_context(|| format!("reading {}", path.display()))
                };
                // The default ONNX export: fp32 transformer, int8 token table.
                let model = UserDefinedEmbeddingModel::new(
                    read("onnx/model.onnx")?,
                    TokenizerFiles {
                        tokenizer_file: read("tokenizer.json")?,
                        config_file: read("config.json")?,
                        special_tokens_map_file: read("special_tokens_map.json")?,
                        tokenizer_config_file: read("tokenizer_config.json")?,
                    },
                )
                .with_pooling(Pooling::Mean);
                TextEmbedding::try_new_from_user_defined(model, InitOptionsUserDefined::default())
                    .map_err(|e| anyhow!("loading {} failed: {e}", self.name()))
            }
        }
    }
}

/// A vector and the model that made it. The database stores or compares it
/// only against vectors of the same model.
#[derive(Clone, Debug, PartialEq)]
pub struct Embedded {
    pub model: &'static str,
    pub values: Vec<f32>,
}

/// L2-normalises in place: stored vectors are unit length, so a dot product
/// is the cosine similarity.
pub fn normalize(vector: &mut [f32]) {
    let norm = vector.iter().map(|v| v * v).sum::<f32>().sqrt();
    if norm > 0.0 {
        vector.iter_mut().for_each(|v| *v /= norm);
    }
}

struct Loaded {
    kind: Model,
    session: Mutex<TextEmbedding>,
}

impl Loaded {
    fn embed(&self, prefix: &str, text: &str) -> Result<Embedded> {
        let mut session = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let mut vectors = session
            .embed(vec![format!("{prefix}{text}")], None)
            .map_err(|e| anyhow!("embedding failed: {e}"))?;
        let mut values = vectors
            .pop()
            .ok_or_else(|| anyhow!("no embedding returned"))?;
        normalize(&mut values);
        Ok(Embedded {
            model: self.kind.name(),
            values,
        })
    }

    fn passage(&self, text: &str) -> Result<Embedded> {
        self.embed(self.kind.prefixes().1, text)
    }
}

/// What the worker is doing, for the admin page.
#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct Status {
    /// The model whose vectors search uses, once loaded.
    pub active: Option<&'static str>,
    /// The model being switched to, while a switch runs.
    pub target: Option<&'static str>,
    /// off, loading, embedding, switching, ready or failed.
    pub phase: &'static str,
    /// Progress of the current embedding pass.
    pub done: usize,
    pub total: usize,
    pub error: Option<String>,
    /// The server's resident memory when the status last changed, in MiB.
    pub rss_mb: u64,
}

/// A switch's progress reaches open pages every this many vectors.
const PROGRESS_EVERY: usize = 16;

struct Inner {
    enabled: bool,
    /// `LORE_EMBEDDING_MODEL`: used until a model is chosen on the page.
    default: Model,
    cache_dir: PathBuf,
    /// `LORE_MIN_SIMILARITY`, when set: replaces every model's own value.
    min_override: Option<f32>,
    active: RwLock<Option<Arc<Loaded>>>,
    status: Mutex<Status>,
    /// Set (and notified) to make the worker look at the selection again.
    wake: (Mutex<bool>, Condvar),
    events: broadcast::Sender<Status>,
}

#[derive(Clone)]
pub struct Embedder {
    inner: Arc<Inner>,
}

impl Default for Embedder {
    fn default() -> Self {
        Self::disabled()
    }
}

/// The resident set size of this process in MiB (Linux), 0 elsewhere.
pub fn rss_mb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|line| line.starts_with("VmRSS:"))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|kb| kb.parse::<u64>().ok())
        })
        .map_or(0, |kb| kb / 1024)
}

/// Gives memory freed by a dropped model back to the system: glibc keeps
/// freed arenas for reuse otherwise, and the RSS would not go down.
fn release_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim only walks the allocator's own free lists.
    unsafe {
        libc::malloc_trim(0);
    }
}

impl Embedder {
    /// An embedder that never becomes ready (semantic search disabled).
    pub fn disabled() -> Self {
        Self::new(false, Model::default(), PathBuf::new(), None)
    }

    fn new(enabled: bool, default: Model, cache_dir: PathBuf, min_override: Option<f32>) -> Self {
        let (events, _) = broadcast::channel(16);
        Self {
            inner: Arc::new(Inner {
                enabled,
                default,
                cache_dir,
                min_override,
                active: RwLock::new(None),
                status: Mutex::new(Status {
                    phase: if enabled { "loading" } else { "off" },
                    ..Status::default()
                }),
                wake: (Mutex::new(false), Condvar::new()),
                events,
            }),
        }
    }

    /// Starts the worker: it loads the model in use, embeds what lacks a
    /// vector, and carries out (or resumes) a switch to the chosen model.
    pub fn spawn(default: Model, cache_dir: PathBuf, db: Db, min_override: Option<f32>) -> Self {
        let embedder = Self::new(true, default, cache_dir, min_override);
        let worker = embedder.clone();
        std::thread::Builder::new()
            .name("embeddings".into())
            .spawn(move || worker.run(&db))
            .expect("starting the embedding worker");
        embedder
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.enabled
    }

    pub fn is_ready(&self) -> bool {
        self.loaded().is_some()
    }

    fn loaded(&self) -> Option<Arc<Loaded>> {
        self.inner
            .active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The model whose vectors search uses, once it is loaded.
    pub fn active_model(&self) -> Option<Model> {
        self.loaded().map(|loaded| loaded.kind)
    }

    /// The model search uses, or will use once loaded; `None` when off.
    pub fn model_name(&self) -> Option<&'static str> {
        if !self.inner.enabled {
            return None;
        }
        Some(self.active_model().unwrap_or(self.inner.default).name())
    }

    /// The model `LORE_EMBEDDING_MODEL` names.
    pub fn default_model(&self) -> Model {
        self.inner.default
    }

    pub fn min_similarity(&self) -> f32 {
        self.inner.min_override.unwrap_or_else(|| {
            self.active_model()
                .unwrap_or(self.inner.default)
                .min_similarity()
        })
    }

    pub fn link_similarity(&self) -> f32 {
        self.active_model()
            .unwrap_or(self.inner.default)
            .link_similarity()
    }

    pub fn status(&self) -> Status {
        self.inner
            .status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Status changes, for the admin page's event stream.
    pub fn subscribe(&self) -> broadcast::Receiver<Status> {
        self.inner.events.subscribe()
    }

    fn set_status(&self, change: impl FnOnce(&mut Status)) {
        let status = {
            let mut status = self.inner.status.lock().unwrap_or_else(|e| e.into_inner());
            change(&mut status);
            status.active = self.active_model().map(Model::name);
            status.rss_mb = rss_mb();
            status.clone()
        };
        let _ = self.inner.events.send(status);
    }

    pub fn embed_query(&self, text: &str) -> Result<Option<Embedded>> {
        let Some(loaded) = self.loaded() else {
            return Ok(None);
        };
        loaded.embed(loaded.kind.prefixes().0, text).map(Some)
    }

    pub fn embed_passage(&self, text: &str) -> Result<Option<Embedded>> {
        let Some(loaded) = self.loaded() else {
            return Ok(None);
        };
        loaded.passage(text).map(Some)
    }

    /// Makes the worker look at the chosen model again: after a choice on
    /// the admin page, or after a restore replaced the database.
    pub fn wake(&self) {
        let (flag, signal) = &self.inner.wake;
        *flag.lock().unwrap_or_else(|e| e.into_inner()) = true;
        signal.notify_all();
    }

    #[cfg(test)]
    pub(crate) fn take_wake(&self) -> bool {
        let mut flag = self.inner.wake.0.lock().unwrap();
        std::mem::take(&mut *flag)
    }

    /// Records the owner's choice and starts the switch in the background.
    pub fn select(&self, db: &Db, model: Model) -> Result<()> {
        if !self.inner.enabled {
            anyhow::bail!("semantic search is off (LORE_EMBEDDINGS=off)");
        }
        db.select_embedding_model(model.name())?;
        self.wake();
        Ok(())
    }

    /// The model the worker works towards: the owner's choice, else the
    /// default.
    pub fn target(&self, db: &Db) -> Model {
        db.selected_embedding_model()
            .ok()
            .flatten()
            .as_deref()
            .and_then(Model::parse)
            .unwrap_or(self.inner.default)
    }

    /// Embeds every entry, then every file version, without a vector, with
    /// the model in use, and returns how many entries it embedded. Safe to
    /// call repeatedly and next to the worker.
    pub fn backfill(&self, db: &Db) -> Result<usize> {
        let Some(loaded) = self.loaded() else {
            return Ok(0);
        };
        let done = backfill_with(&loaded, db, false, &mut |_| {})?;
        if done > 0 {
            tracing::info!(count = done, "embedded entries and files");
        }
        Ok(done)
    }

    fn run(&self, db: &Db) {
        loop {
            let again = match self.step(db) {
                Ok(again) => again,
                Err(error) => {
                    tracing::warn!(%error, "embedding worker failed; using full-text search where needed");
                    self.set_status(|status| {
                        status.phase = "failed";
                        status.error = Some(format!("{error:#}"));
                    });
                    false
                }
            };
            if again {
                continue;
            }
            // Sleep until woken; look again every ten minutes in any case,
            // so a failed download is retried.
            let (flag, signal) = &self.inner.wake;
            let guard = flag.lock().unwrap_or_else(|e| e.into_inner());
            let (mut guard, _) = signal
                .wait_timeout_while(guard, Duration::from_secs(600), |woken| !*woken)
                .unwrap_or_else(|e| e.into_inner());
            *guard = false;
        }
    }

    fn load(&self, model: Model) -> Result<Arc<Loaded>> {
        let session = model.load(&self.inner.cache_dir)?;
        Ok(Arc::new(Loaded {
            kind: model,
            session: Mutex::new(session),
        }))
    }

    /// One pass of the worker. `Ok(true)` asks for another pass at once
    /// (the choice changed while it worked).
    fn step(&self, db: &Db) -> Result<bool> {
        let target = self.target(db);
        // 1. A model in memory that matches the stored vectors.
        if self.loaded().is_none() {
            let stored = db.embedding_model()?;
            let stored_model = stored.as_deref().and_then(Model::parse);
            let keep_old =
                matches!(stored_model, Some(model) if model != target) && db.embedded_count()? > 0;
            let model = if keep_old {
                stored_model.expect("checked above")
            } else {
                // Nothing worth keeping: start with the chosen model.
                db.use_embedding_model(target.name())?;
                target
            };
            self.set_status(|status| {
                status.phase = "loading";
                status.target = (model != target).then(|| target.name());
                status.error = None;
            });
            let loaded = self.load(model)?;
            *self.inner.active.write().unwrap_or_else(|e| e.into_inner()) = Some(loaded);
            tracing::info!(model = model.name(), "embedding model ready");
        }
        let active = self.loaded().expect("loaded above");
        // A restore can bring vectors of another model: they are dropped.
        if db.embedding_model()?.as_deref() != Some(active.kind.name()) {
            db.use_embedding_model(active.kind.name())?;
        }
        // 2. Vectors the model in use still owes.
        let total = db.missing_embedding_count(false)?;
        if total > 0 {
            self.set_status(|status| {
                status.phase = "embedding";
                status.done = 0;
                status.total = total;
            });
            let count = backfill_with(&active, db, false, &mut |done| {
                if done % PROGRESS_EVERY == 0 || done == total {
                    self.set_status(|status| status.done = done);
                }
            })?;
            tracing::info!(
                count,
                model = active.kind.name(),
                "embedded entries and files"
            );
        }
        if active.kind == target {
            db.clear_embedding_switch()?;
            self.set_status(|status| {
                status.phase = "ready";
                status.target = None;
                status.done = 0;
                status.total = 0;
                status.error = None;
            });
            return Ok(false);
        }
        // 3. The switch: the new model next to the old one.
        drop(active);
        self.set_status(|status| {
            status.phase = "loading";
            status.target = Some(target.name());
            status.done = 0;
            status.total = 0;
            status.error = None;
        });
        let next = self.load(target)?;
        db.begin_embedding_switch(target.name())?;
        loop {
            let total = db.missing_embedding_count(true)?;
            self.set_status(|status| {
                status.phase = "switching";
                status.done = 0;
                status.total = total;
            });
            let mut changed = false;
            backfill_with(&next, db, true, &mut |done| {
                if done % PROGRESS_EVERY == 0 || done == total {
                    self.set_status(|status| status.done = done);
                    // Another choice made meanwhile ends this switch.
                    if self.target(db) != target {
                        changed = true;
                    }
                }
            })?;
            if changed || self.target(db) != target {
                // Another model was chosen meanwhile: start over with it.
                db.clear_embedding_switch()?;
                drop(next);
                release_memory();
                return Ok(true);
            }
            // Entries written meanwhile get the old model's vector too, so
            // search keeps covering them until the switch.
            self.backfill(db)?;
            if db.finish_embedding_switch(target.name())? {
                break;
            }
        }
        let before = rss_mb();
        let old = self
            .inner
            .active
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .replace(next);
        let old_name = old.as_ref().map(|old| old.kind.name());
        // The last reference goes when a search still using it finishes.
        drop(old);
        release_memory();
        let after = rss_mb();
        tracing::info!(
            from = old_name,
            to = target.name(),
            rss_before_mb = before,
            rss_after_mb = after,
            "switched embedding model; the old one is unloaded"
        );
        self.set_status(|status| {
            status.phase = "ready";
            status.target = None;
            status.done = 0;
            status.total = 0;
        });
        Ok(false)
    }

    /// The models found in the cache, with the bytes each takes.
    pub fn cached_models(&self) -> Vec<(Model, u64)> {
        Model::ALL
            .iter()
            .filter_map(|model| {
                let dir = self.inner.cache_dir.join(model.cache_folder());
                dir.is_dir().then(|| (*model, dir_size(&dir)))
            })
            .collect()
    }

    /// Deletes a model's downloaded files. The model in use and the one
    /// being switched to are refused. Returns the bytes freed.
    pub fn delete_cached(&self, db: &Db, model: Model) -> Result<u64> {
        if self.active_model() == Some(model) || self.target(db) == model {
            anyhow::bail!("{} is in use and cannot be deleted", model.name());
        }
        let dir = self.inner.cache_dir.join(model.cache_folder());
        if !dir.is_dir() {
            return Ok(0);
        }
        let size = dir_size(&dir);
        std::fs::remove_dir_all(&dir).with_context(|| format!("deleting {}", dir.display()))?;
        tracing::info!(
            model = model.name(),
            bytes = size,
            "deleted a cached embedding model"
        );
        Ok(size)
    }
}

/// Embeds entries, then file versions, that lack a vector (in the
/// `embedding_next` column when `next`). Calls `progress` after each one.
fn backfill_with(
    loaded: &Loaded,
    db: &Db,
    next: bool,
    progress: &mut dyn FnMut(usize),
) -> Result<usize> {
    let mut done = 0;
    loop {
        let batch = db.entries_missing_embeddings(next, 32)?;
        if batch.is_empty() {
            break;
        }
        let mut stored = 0;
        for entry in batch {
            let vector = loaded.passage(&entry.embedding_text())?;
            if db.store_embedding(&entry, &vector)? {
                stored += 1;
            }
            done += 1;
            progress(done);
        }
        // Edits can invalidate a whole batch. Continue with the new text
        // unless a restore or model switch took this column away.
        if stored == 0 {
            let model = if next {
                db.next_embedding_model()?
            } else {
                db.embedding_model()?
            };
            if model.as_deref() != Some(loaded.kind.name()) {
                return Ok(done);
            }
        }
    }
    loop {
        let batch = db.files_missing_embeddings(next, 32)?;
        if batch.is_empty() {
            break;
        }
        let mut stored = 0;
        for file in batch {
            let vector = loaded.passage(&file.embedding_text())?;
            if db.store_file_embedding(file.id, &vector)? {
                stored += 1;
            }
            done += 1;
            progress(done);
        }
        if stored == 0 {
            return Ok(done);
        }
    }
    Ok(done)
}

fn dir_size(dir: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| match entry.file_type() {
            // hf-hub's snapshots are symlinks into blobs: count blobs only.
            Ok(kind) if kind.is_symlink() => 0,
            Ok(kind) if kind.is_dir() => dir_size(&entry.path()),
            _ => entry.metadata().map_or(0, |meta| meta.len()),
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_model_parses_from_its_name_and_aliases() {
        for model in Model::ALL {
            assert_eq!(Model::parse(model.name()), Some(model));
            assert_eq!(Model::parse(&model.name().to_uppercase()), Some(model));
        }
        for alias in ["embeddinggemma", "gemma-300m", " EmbeddingGemma-300M "] {
            assert_eq!(Model::parse(alias), Some(Model::Gemma300m));
        }
        assert_eq!(
            Model::parse("bekko-embedding-v1-a8m"),
            Some(Model::BekkoA8m)
        );
        assert_eq!(
            Model::parse("bekko-embedding-v1-a25m"),
            Some(Model::BekkoA25m)
        );
        assert_eq!(Model::parse("gemma"), None);
        assert_eq!(Model::parse(""), None);
    }

    #[test]
    fn names_are_distinct_and_listed() {
        let names: std::collections::HashSet<_> = Model::ALL.iter().map(|m| m.name()).collect();
        assert_eq!(names.len(), Model::ALL.len());
        for model in Model::ALL {
            assert!(Model::names().contains(model.name()));
        }
    }

    #[test]
    fn prompts_follow_each_model_card() {
        assert_eq!(
            Model::Gemma300m.prefixes(),
            ("task: search result | query: ", "title: none | text: ")
        );
        assert_eq!(Model::E5Small.prefixes(), ("query: ", "passage: "));
        assert_eq!(Model::BekkoA8m.prefixes(), ("", ""));
        assert_eq!(Model::BgeM3.prefixes(), ("", ""));
    }

    #[test]
    fn sources_and_dimensions_match_fastembed() {
        for model in Model::ALL {
            if let Source::Builtin(builtin) = model.source() {
                let info = TextEmbedding::get_model_info(&builtin).unwrap();
                assert_eq!(info.dim, model.dimensions(), "{}", model.name());
                assert_eq!(info.model_code, model.repo(), "{}", model.name());
            }
            assert!(model.repo().contains('/'), "{}", model.name());
            assert!(model.cache_folder().starts_with("models--"));
        }
        assert_eq!(
            Model::Gemma300m.repo(),
            "onnx-community/embeddinggemma-300m-ONNX"
        );
        assert_eq!(
            Model::BekkoA8m.cache_folder(),
            "models--hotchpotch--bekko-embedding-v1-a8m"
        );
    }

    #[test]
    fn thresholds_are_in_range() {
        for model in Model::ALL {
            let (min, link) = (model.min_similarity(), model.link_similarity());
            assert!(0.0 < min && min < link && link < 1.0, "{}", model.name());
        }
    }

    #[test]
    fn normalize_makes_unit_vectors() {
        let mut v = vec![3.0, 4.0];
        normalize(&mut v);
        assert!((v[0] - 0.6).abs() < 1e-6 && (v[1] - 0.8).abs() < 1e-6);
        let mut zero = vec![0.0, 0.0];
        normalize(&mut zero);
        assert_eq!(zero, vec![0.0, 0.0]);
    }

    #[test]
    fn a_disabled_embedder_is_off() {
        let embedder = Embedder::disabled();
        assert!(!embedder.is_ready());
        assert_eq!(embedder.model_name(), None);
        assert_eq!(embedder.status().phase, "off");
        assert_eq!(embedder.embed_query("x").unwrap(), None);
    }

    /// A runtime switch with real models: the worker starts with one,
    /// switches when another is chosen, search answers throughout, and the
    /// old model leaves memory. `cargo test -- --ignored a_runtime_switch`
    /// (LORE_TEST_MODEL_CACHE reuses a cache).
    #[test]
    #[ignore = "downloads and loads two models"]
    fn a_runtime_switch_reembeds_everything_and_unloads_the_old_model() {
        let cache = std::env::var("LORE_TEST_MODEL_CACHE")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir().join("lore-model-cache"));
        let dir = crate::testdir::temp(format!("lore-switch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = Db::open(&dir.join("lore.db")).unwrap();
        for n in 0..60 {
            db.insert(&crate::db::NewEntry {
                project: format!("p{}", n % 6),
                kind: "note".into(),
                title: format!("Note {n}: disk full on server {n}"),
                body: "docker builder prune freed space; sunucu diski doldu".into(),
                agent: "test".into(),
                ..Default::default()
            })
            .unwrap();
        }
        let wait = |embedder: &Embedder,
                    events: &mut broadcast::Receiver<Status>,
                    model: Model|
         -> Vec<Status> {
            let mut seen = Vec::new();
            for _ in 0..600 {
                loop {
                    match events.try_recv() {
                        Ok(status) => seen.push(status),
                        Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
                        Err(_) => break,
                    }
                }
                let status = embedder.status();
                if status.phase == "ready" && status.active == Some(model.name()) {
                    return seen;
                }
                assert_ne!(status.phase, "failed", "{status:?}");
                std::thread::sleep(Duration::from_millis(500));
            }
            panic!("no switch to {} in five minutes", model.name());
        };
        // LORE_TEST_SWITCH=from,to picks the two models.
        let pair = std::env::var("LORE_TEST_SWITCH").unwrap_or_default();
        let mut names = pair.split(',').filter_map(Model::parse);
        let from = names.next().unwrap_or(Model::BekkoA8m);
        let to = names.next().unwrap_or(Model::Gemma300m);
        let embedder = Embedder::spawn(from, cache, db.clone(), None);
        let mut events = embedder.subscribe();
        wait(&embedder, &mut events, from);
        assert_eq!(db.embedding_model().unwrap().as_deref(), Some(from.name()));
        assert_eq!(db.missing_embedding_count(false).unwrap(), 0);
        let rss_one = rss_mb();

        embedder.select(&db, to).unwrap();
        // Search keeps answering by meaning during the switch.
        let query = embedder.embed_query("disk doldu").unwrap().unwrap();
        assert!(
            !db.search("zz", Some(&query), None, None, 5, 0.0)
                .unwrap()
                .is_empty()
        );
        let seen = wait(&embedder, &mut events, to);
        assert!(seen.iter().any(|s| s.phase == "switching"), "{seen:?}");
        let peak = seen.iter().map(|s| s.rss_mb).max().unwrap_or(0);
        let rss_after = rss_mb();
        assert_eq!(db.embedding_model().unwrap().as_deref(), Some(to.name()));
        assert_eq!(db.next_embedding_model().unwrap(), None);
        assert_eq!(db.missing_embedding_count(false).unwrap(), 0);
        let query = embedder.embed_query("disk doldu").unwrap().unwrap();
        assert_eq!(query.values.len(), to.dimensions());
        let hits = db.search("zz", Some(&query), None, None, 5, 0.0).unwrap();
        assert_eq!(hits.len(), 5);
        eprintln!(
            "RSS: {} alone {rss_one} MiB, peak during the switch {peak} MiB, {} alone {rss_after} MiB",
            from.name(),
            to.name()
        );
        assert!(
            rss_after < peak,
            "the old model's memory was not given back"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Loads each model for real (downloads it on the first run) and checks
    /// the vectors: `cargo test -- --ignored loads_`. Set
    /// LORE_TEST_MODEL_CACHE to reuse a cache.
    #[test]
    #[ignore = "downloads and loads the models"]
    fn loads_every_model_and_ranks_the_matching_text_first() {
        let cache = std::env::var("LORE_TEST_MODEL_CACHE")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir().join("lore-model-cache"));
        let only = std::env::var("LORE_TEST_MODELS").unwrap_or_default();
        for model in Model::ALL {
            if !only.is_empty()
                && !only
                    .split(',')
                    .any(|name| Model::parse(name) == Some(model))
            {
                continue;
            }
            let loaded = Loaded {
                kind: model,
                session: Mutex::new(model.load(&cache).unwrap()),
            };
            let query = loaded
                .embed(model.prefixes().0, "sunucuda disk doldu")
                .unwrap();
            let right = loaded
                .passage("Server disk full: Docker build cache filled /var/lib/docker")
                .unwrap();
            let wrong = loaded.passage("Recipe: tomato soup with basil").unwrap();
            assert_eq!(query.model, model.name());
            assert_eq!(query.values.len(), model.dimensions(), "{}", model.name());
            let norm: f32 = query.values.iter().map(|v| v * v).sum();
            assert!((norm - 1.0).abs() < 1e-4);
            let dot = |a: &Embedded, b: &Embedded| -> f32 {
                a.values.iter().zip(&b.values).map(|(x, y)| x * y).sum()
            };
            assert!(
                dot(&query, &right) > dot(&query, &wrong),
                "{} ranks the wrong text first",
                model.name()
            );
        }
    }
}
