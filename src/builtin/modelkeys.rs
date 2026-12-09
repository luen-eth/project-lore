//! Internal synchronization of encrypted key references with runner RAM.
//! Credentials never pass through an admin response or an MCP tool.

use super::*;
use crate::{modelkeys, runner::protocol::{ModelKey, Secret}, vault::VaultKey};
use sha2::{Digest, Sha256};

struct ModelSnapshot {
    stamp: String,
    mode: String,
    keys: Vec<crate::db::StoredModelKey>,
}

impl Hub {
    pub fn with_model_vault(mut self, key: Option<VaultKey>) -> Self {
        self.model_vault=key;
        self
    }

    fn model_snapshot(&self, agent:&str)->Result<ModelSnapshot> {
        // A reply from a replaced runner must never mark its successor
        // ready. Drop the link lock before reading the database.
        let generation=self.inner().links.get(agent).map(|link|link.generation)
            .ok_or_else(||anyhow::anyhow!("runner is offline"))?;
        let mode=self.db.model_auth_mode(agent)?;
        let mut keys=Vec::new();
        let mut hash=Sha256::new();
        hash.update(generation.to_le_bytes());
        hash.update(mode.as_bytes());
        hash.update([0]);
        for binding in self.db.model_key_bindings(Some(&format!("builtin:{agent}")))? {
            hash.update(binding.provider.as_bytes());
            hash.update([0]);
            if let Some(id)=binding.key_id {
                let key=self.db.model_key(&id)?.ok_or_else(||anyhow::anyhow!("selected model key is missing"))?;
                if key.provider!=binding.provider {bail!("selected model key belongs to another provider");}
                hash.update(id.as_bytes());hash.update(key.revision.to_le_bytes());
                keys.push(key);
            }
            hash.update([0]);
        }
        Ok(ModelSnapshot{stamp:format!("{:x}",hash.finalize()),mode,keys})
    }

    fn model_stamp(&self, agent:&str)->Result<String> {
        Ok(self.model_snapshot(agent)?.stamp)
    }

    pub fn model_keys_ready(&self,agent:&str)->bool {
        if self.model_vault.is_none() {return true;}
        let Ok(stamp)=self.model_stamp(agent) else{return false};
        self.model_ready.lock().unwrap_or_else(|e|e.into_inner()).get(agent)==Some(&stamp)
    }

    pub fn invalidate_model_keys(&self,agent:&str) {
        self.model_ready.lock().unwrap_or_else(|e|e.into_inner()).remove(agent);
        self.limits.invalidate(agent);
    }

    /// Reconnecting runners import only legacy API keys. Existing bindings,
    /// including explicit disconnects, win over all legacy sources.
    pub async fn sync_model_keys(&self,agent:&str)->Result<()> {
        let Some(vault)=self.model_vault.as_ref() else{return Ok(())};
        let _serial=self.model_sync.lock().await;
        let Some((kind,own_provider))=self.link(agent) else {bail!("runner is offline")};
        let consumer=format!("builtin:{agent}");
        let exported=self.request(agent,|id|ToRunner::ReadModelKeys{id},Duration::from_secs(20)).await
            .map_err(|_|anyhow::anyhow!("runner is not ready to synchronize API keys"))?;
        let FromRunner::ModelKeys{keys,..}=exported else {bail!("runner is not ready to synchronize API keys")};
        if keys.len()>8 {bail!("runner reported too many provider keys");}
        let allowed=|provider:&str| match kind {
            Kind::Claude=>provider=="anthropic",
            Kind::Codex=>provider=="openai",
            Kind::Gemini=>provider=="gemini",
            Kind::Opencode=>crate::modelkeys::valid_provider(provider) && provider!="gemini",
        };
        for item in keys {
            if !allowed(&item.provider) {bail!("runner reported an unsupported provider");}
            if self.db.model_key_selection(&consumer,&item.provider)?.is_none() {
                let key=modelkeys::seal_import(vault,&item.provider,&format!("{agent} {}",item.provider),item.value.expose())?;
                self.db.import_model_key(&consumer,&key)?;
            }
        }
        // Hash and decrypt the same rows. Resolving bindings again after
        // hashing can select a different account during a concurrent edit.
        let snapshot=self.model_snapshot(agent)?;
        let mut selected=Vec::new();
        for key in &snapshot.keys {
            if !allowed(&key.provider) {bail!("a selected key does not match this agent");}
            let value=modelkeys::open(vault,key)?;
            selected.push(ModelKey{provider:key.provider.clone(),value:Secret::new(value.expose())});
        }
        let mode=snapshot.mode;
        if kind==Kind::Claude && mode=="api_key" && !selected.iter().any(|k|k.provider=="anthropic") {
            bail!("select an Anthropic key before using API mode");
        }
        let stamp=snapshot.stamp;
        if self.model_stamp(agent)?!=stamp {bail!("API key selections changed during synchronization");}
        let answer=self.request(agent,|id|ToRunner::ApplyModelKeys{id,keys:selected,claude_mode:mode},Duration::from_secs(20)).await
            .map_err(|_|anyhow::anyhow!("runner is not ready to synchronize API keys"))?;
        if !matches!(answer,FromRunner::Done{ok:true,..}) {bail!("runner is not ready to synchronize API keys");}
        if self.model_stamp(agent)?!=stamp {bail!("API key selections changed during synchronization");}
        self.model_ready.lock().unwrap_or_else(|e|e.into_inner()).insert(agent.into(),stamp);
        self.limits.invalidate(agent);
        let _=own_provider;
        let _=self.request(agent,|id|ToRunner::Status{id},Duration::from_secs(20)).await;
        Ok(())
    }

    pub(super) fn start_model_key_sync(self:&Arc<Self>,agent:String,generation:u64) {
        if self.model_vault.is_none(){return;}
        self.invalidate_model_keys(&agent);
        let weak=Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                let Some(hub)=weak.upgrade() else{return};
                if !hub.inner().links.get(&agent).is_some_and(|l|l.generation==generation){return;}
                if !hub.model_keys_ready(&agent) {
                    // Fixed error message only: upstream errors can contain keys.
                    if hub.sync_model_keys(&agent).await.is_err() {
                        tracing::debug!(agent=%agent,"API key synchronization is pending");
                    }
                }
                drop(hub);
                tokio::time::sleep(Duration::from_secs(15)).await;
            }
        });
    }
}
