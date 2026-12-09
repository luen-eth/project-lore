//! The canonical copy is encrypted in Lore. A runner receives only the
//! selected API keys and holds them in memory for subsequent CLI homes.

use super::*;
use crate::runner::protocol::ModelKey;

pub(super) struct ManagedKeys {
    keys:Vec<ModelKey>,
    claude_mode:String,
}

impl Driver {
    pub(crate) fn has_managed_model_keys(&self)->bool {
        self.managed_keys.lock().unwrap_or_else(|e|e.into_inner()).is_some()
    }

    pub(crate) fn managed_api_key(&self,provider:&str)->Option<String> {
        self.managed_keys.lock().unwrap_or_else(|e|e.into_inner()).as_ref()
            .and_then(|keys|keys.keys.iter().find(|k|k.provider==provider))
            .map(|key|key.value.expose().to_string())
    }

    pub(crate) fn claude_uses_api_key(&self)->bool {
        self.kind()==Kind::Claude && self.managed_keys.lock().unwrap_or_else(|e|e.into_inner())
            .as_ref().is_some_and(|keys|keys.claude_mode=="api_key")
    }

    fn model_key_var(&self,provider:&str)->Option<String> {
        match self.kind() {
            Kind::Claude if provider=="anthropic"=>Some("ANTHROPIC_API_KEY".into()),
            Kind::Codex if provider=="openai"=>Some("CODEX_API_KEY".into()),
            Kind::Gemini if provider=="gemini"=>Some(GEMINI_KEY_VAR.into()),
            Kind::Opencode=>self.opencode_providers().into_iter().find(|p|p.id==provider).map(|p|p.key_var),
            _=>None,
        }
    }

    pub(super) fn effective_model_vars(&self,mut disk:Vec<(String,String)>)->Vec<(String,String)> {
        let managed=self.managed_keys.lock().unwrap_or_else(|e|e.into_inner());
        let Some(managed)=managed.as_ref() else {
            // Historical Anthropic keys are importable, but cannot change
            // subscription billing merely because a legacy file exists.
            if self.kind()==Kind::Claude {disk.retain(|(name,_)|name==CLAUDE_TOKEN_VAR);}
            return disk;
        };
        disk.retain(|(name,_)| name==CLAUDE_TOKEN_VAR && managed.claude_mode=="subscription");
        for key in &managed.keys {
            if self.kind()==Kind::Claude && managed.claude_mode!="api_key" {continue;}
            if let Some(name)=self.model_key_var(&key.provider) {disk.push((name,key.value.expose().to_string()));}
        }
        disk
    }

    /// Read only API fields; auth.json tokens/refresh tokens and Claude
    /// subscription credentials are deliberately never exported.
    pub async fn export_model_keys(&self)->Result<Vec<ModelKey>> {
        if self.has_managed_model_keys(){return Ok(Vec::new());}
        let _slot=self.exclusive("an API key migration").await?;
        if self.has_managed_model_keys(){return Ok(Vec::new());}
        let mut out=Vec::new();
        let providers:Vec<String>=match self.kind() {
            Kind::Claude=>vec!["anthropic".into()],
            Kind::Codex=>vec!["openai".into()],
            Kind::Gemini=>vec!["gemini".into()],
            Kind::Opencode=>self.opencode_providers().into_iter().filter(|p|crate::modelkeys::valid_provider(&p.id)).map(|p|p.id).collect(),
        };
        let disk=self.disk_vars();
        for provider in providers {
            let Some(var)=self.model_key_var(&provider) else{continue};
            let mut value=disk.iter().find(|(name,_)|name==&var).map(|(_,v)|v.clone())
                .or_else(||std::env::var(&var).ok().filter(|v|!v.trim().is_empty()));
            if self.kind()==Kind::Codex && let Some(bytes)=sandbox::read_regular(&self.codex_auth(),MAX_CREDENTIAL_FILE)
                && let Ok(json)=serde_json::from_slice::<serde_json::Value>(&bytes)
                && let Some(key)=json.get("OPENAI_API_KEY").and_then(|v|v.as_str()).filter(|v|!v.trim().is_empty()) {
                value=Some(key.to_string());
            }
            if let Some(value)=value {
                crate::modelkeys::validate_secret(&value)?;
                out.push(ModelKey{provider,value:Secret::new(value)});
            }
        }
        Ok(out)
    }

    pub async fn apply_model_keys(&self,keys:Vec<ModelKey>,claude_mode:&str)->Result<()> {
        if keys.len()>8 || !matches!(claude_mode,"subscription"|"api_key") {bail!("invalid API key selection");}
        let mut seen=std::collections::HashSet::new();
        for key in &keys {
            if self.model_key_var(&key.provider).is_none() || !seen.insert(&key.provider) {bail!("invalid API provider selection");}
            crate::modelkeys::validate_secret(key.value.expose())?;
        }
        if self.kind()==Kind::Claude && claude_mode=="api_key" && !keys.iter().any(|k|k.provider=="anthropic") {
            bail!("select an Anthropic API key");
        }
        let _slot=self.exclusive("an API key selection").await?;
        let _account_change=crate::runner::limits::AccountChange::begin();
        // Remove only API providers the central vault can import. A
        // custom provider's legacy key stays available for a future
        // migration, but authoritative selections never activate it.
        let imported_vars:Vec<_>=crate::modelkeys::PROVIDERS.iter()
            .filter_map(|(provider,_)|self.model_key_var(provider)).collect();
        let keep:Vec<_>=self.disk_vars().into_iter().filter(|(name,_)|!imported_vars.contains(name))
            .map(|(name,value)|format!("{name}={value}")).collect();
        if self.secrets_file().exists() {
            write_private(&self.secrets_file(),(keep.join("\n")+"\n").as_bytes())?;
        }
        if self.kind()==Kind::Codex && let Some(bytes)=sandbox::read_regular(&self.codex_auth(),MAX_CREDENTIAL_FILE)
            && let Ok(mut json)=serde_json::from_slice::<serde_json::Value>(&bytes)
            && json.get("OPENAI_API_KEY").is_some_and(|v|v.is_string()) {
            json.as_object_mut().context("invalid Codex auth record")?.remove("OPENAI_API_KEY");
            write_private(&self.codex_auth(),json.to_string().as_bytes())?;
        }
        *self.managed_keys.lock().unwrap_or_else(|e|e.into_inner())=Some(ManagedKeys{keys,claude_mode:claude_mode.into()});
        Ok(())
    }
}
