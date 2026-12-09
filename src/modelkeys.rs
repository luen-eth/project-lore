//! Model keys are sealed once and referenced by WhatsApp and CLI runners.
//! No API exposes decrypted keys. Provider identities and key ids are part
//! of the authenticated encryption context.

use anyhow::{Result, bail};
use crate::{db::{Db, StoredModelKey}, vault::{Secret, VaultKey}};

pub const PROVIDERS: &[(&str,&str)] = &[
    ("anthropic","Anthropic"), ("openai","OpenAI"), ("deepseek","DeepSeek"),
    ("opencode-go","OpenCode Go"), ("gemini","Google Gemini"),
];

pub fn valid_provider(provider:&str)->bool { PROVIDERS.iter().any(|(id,_)| *id==provider) }

pub fn validate_secret(raw:&str)->Result<&str> {
    let value=raw.trim();
    if value.len()<8 || value.len()>8192 || value.chars().any(|c|c.is_whitespace()||c.is_control()) {
        bail!("an API key must be 8 to 8192 characters without spaces or control characters");
    }
    Ok(value)
}

pub fn seal(vault:&VaultKey,id:Option<&str>,provider:&str,name:&str,raw:&str)->Result<StoredModelKey> {
    if !valid_provider(provider) { bail!("unsupported model provider"); }
    let name=name.trim();
    if name.is_empty() || name.chars().count()>80 || name.chars().any(char::is_control) { bail!("name the key with 1 to 80 printable characters"); }
    let raw=validate_secret(raw)?;
    let id=match id {
        Some(id)=>id.to_string(),
        None=>{let mut bytes=[0u8;16];getrandom::fill(&mut bytes).map_err(|_|anyhow::anyhow!("random source unavailable"))?;format!("mk_{}",bytes.iter().map(|b|format!("{b:02x}")).collect::<String>())},
    };
    let (nonce,secret)=vault.encrypt(provider,&format!("model-key:{id}"),raw);
    let hint=raw.chars().rev().take(4).collect::<String>().chars().rev().collect();
    Ok(StoredModelKey{id,provider:provider.into(),name:name.into(),nonce,secret,hint,revision:1})
}

pub fn open(vault:&VaultKey,key:&StoredModelKey)->Result<Secret> {
    vault.decrypt(&key.provider,&format!("model-key:{}",key.id),&key.nonce,&key.secret)
}

/// Imports must not collide with an owner-chosen display name, or fail
/// just because an old agent name is longer than the current name limit.
pub(crate) fn seal_import(vault:&VaultKey,provider:&str,label:&str,raw:&str)->Result<StoredModelKey> {
    let mut key=seal(vault,None,provider,"Imported API key",raw)?;
    let label:String=label.chars().filter(|c|!c.is_control()).take(60).collect();
    key.name=format!("{} {}",label,&key.id[3..15]);
    Ok(key)
}

/// Explicit disconnection and decryption failure both fail closed; callers
/// must never fall back to another account when a reference exists.
pub fn resolve(db:&Db,vault:&VaultKey,consumer:&str,provider:&str)->Result<Option<Secret>> {
    let Some(Some(id))=db.model_key_selection(consumer,provider)? else {return Ok(None)};
    let key=db.model_key(&id)?.ok_or_else(||anyhow::anyhow!("the selected API key no longer exists"))?;
    if key.provider!=provider {bail!("the selected API key belongs to another provider");}
    Ok(Some(open(vault,&key)?))
}

pub fn stored_secrets(db:&Db,vault:&VaultKey)->Result<Vec<Secret>> {
    let mut values=Vec::new();
    for info in db.model_keys()? {
        if let Some(key)=db.model_key(&info.id)? && let Ok(value)=open(vault,&key) {values.push(value);}
    }
    Ok(values)
}

/// Existing WhatsApp keys are decrypted under their original domain and
/// immediately re-sealed. A failed import leaves the old ciphertext intact.
pub fn migrate_whatsapp(db:&Db,vault:&VaultKey)->Result<()> {
    let settings=db.whatsapp_settings()?;
    for (provider,nonce,cipher,context) in [
        ("deepseek",&settings.secret_nonce,&settings.secret,"whatsapp:deepseek_api_key"),
        ("anthropic",&settings.anthropic_secret_nonce,&settings.anthropic_secret,"whatsapp:anthropic_api_key"),
    ] {
        if cipher.is_empty() {continue;}
        if db.model_key_selection("whatsapp",provider)?.is_none() {
            let value=vault.decrypt("whatsapp",context,nonce,cipher)?;
            let key=seal_import(vault,provider,&format!("WhatsApp {provider}"),value.expose())?;
            db.import_model_key("whatsapp",&key)?;
        }
        // Read back before removing the legacy copy. An explicit unbind is
        // also deliberate, and must not be undone by a later startup.
        let selection=db.model_key_selection("whatsapp",provider)?;
        if selection.is_some() {
            let mut patch=crate::db::WhatsappSettingsPatch::default();
            if let Some(Some(id))=&selection {
                let key=db.model_key(id)?.ok_or_else(||anyhow::anyhow!("the selected API key no longer exists"))?;
                if key.provider!=provider {bail!("the selected API key belongs to another provider");}
                open(vault,&key)?;
                patch.expected_model_revision=Some((id.clone(),key.revision));
            }
            patch.expected_model_binding=Some((provider.into(),selection));
            patch.expected_provider_secret=Some((provider.into(),nonce.clone(),cipher.clone()));
            if provider=="deepseek" {patch.secret=Some(None);} else {patch.anthropic_secret=Some(None);}
            db.save_whatsapp_settings(&patch)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn test_db(name:&str)->Db {
        let dir=crate::testdir::temp(format!("lore-model-keys-{name}-{}",std::process::id()));
        let _=std::fs::remove_dir_all(&dir);
        Db::open(&dir.join("lore.db")).unwrap()
    }

    #[test]
    fn model_keys_are_sealed_for_one_identity_and_provider() {
        let vault=VaultKey::from_env_value(&"12".repeat(32)).unwrap().unwrap();
        let mut key=seal(&vault,None,"anthropic","test","unit-model-credential").unwrap();
        assert_eq!(open(&vault,&key).unwrap().expose(),"unit-model-credential");
        key.id.push('x'); assert!(open(&vault,&key).is_err());
        key.id.pop(); key.provider="openai".into(); assert!(open(&vault,&key).is_err());
    }

    #[test]
    fn whatsapp_migration_preserves_named_keys_and_runs_only_once() {
        let db=test_db("migration");
        let vault=VaultKey::from_env_value(&"34".repeat(32)).unwrap().unwrap();
        let owner=seal(&vault,None,"deepseek","WhatsApp deepseek","unit-owner-credential").unwrap();
        db.save_model_key(&owner,None).unwrap();
        let (nonce,cipher)=vault.encrypt("whatsapp","whatsapp:deepseek_api_key","unit-legacy-credential");
        db.save_whatsapp_settings(&crate::db::WhatsappSettingsPatch {
            secret:Some(Some((nonce,cipher,"test".into()))),..Default::default()
        }).unwrap();
        migrate_whatsapp(&db,&vault).unwrap();
        migrate_whatsapp(&db,&vault).unwrap();
        assert_eq!(db.model_keys().unwrap().len(),2);
        assert_eq!(resolve(&db,&vault,"whatsapp","deepseek").unwrap().unwrap().expose(),"unit-legacy-credential");
        assert_eq!(open(&vault,&db.model_key(&owner.id).unwrap().unwrap()).unwrap().expose(),"unit-owner-credential");
        assert!(!db.whatsapp_settings().unwrap().has_secret());
        let metadata=serde_json::to_string(&db.model_keys().unwrap()).unwrap();
        assert!(!metadata.contains("unit-owner-credential") && !metadata.contains("unit-legacy-credential"));
        let imported=seal_import(&vault,"deepseek",&"a".repeat(128),"unit-import-credential").unwrap();
        assert!(imported.name.chars().count()<=80);
    }

    #[test]
    fn unreadable_legacy_data_is_retained_until_a_deliberate_selection_exists() {
        let db=test_db("bad-legacy");
        let vault=VaultKey::from_env_value(&"56".repeat(32)).unwrap().unwrap();
        db.save_whatsapp_settings(&crate::db::WhatsappSettingsPatch {
            secret:Some(Some((vec![1],vec![2],"test".into()))),..Default::default()
        }).unwrap();
        assert!(migrate_whatsapp(&db,&vault).is_err());
        assert_eq!(db.whatsapp_settings().unwrap().secret,vec![2]);
        assert!(db.model_keys().unwrap().is_empty());
        // A prior explicit disconnect wins even if obsolete bytes are corrupt.
        db.bind_model_key("whatsapp","deepseek",None).unwrap();
        migrate_whatsapp(&db,&vault).unwrap();
        assert!(!db.whatsapp_settings().unwrap().has_secret());
        assert_eq!(db.model_key_selection("whatsapp","deepseek").unwrap(),Some(None));
        assert!(db.model_keys().unwrap().is_empty());
    }
}
