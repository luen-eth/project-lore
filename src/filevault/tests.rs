use super::*;

fn key() -> VaultKey {
    VaultKey::from_env_value(&"12".repeat(32)).unwrap().unwrap()
}

fn temp_db(name: &str) -> Db {
    let dir = std::env::temp_dir().join(format!("lore-filevault-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    Db::open(&dir.join("lore.db")).unwrap()
}

fn vault() -> FileVault {
    let vault = FileVault::default();
    *vault.free_space.lock().unwrap() = Some(u64::MAX / 2);
    vault
}

fn owner() -> Writer {
    Writer::default()
}

fn meta(folder: &str, name: &str, provenance: Provenance) -> VersionMeta {
    VersionMeta {
        folder: folder.into(),
        name: name.into(),
        description: None,
        tags: None,
        provenance,
        content_type: None,
        policy: crate::db::WritePolicy::default(),
    }
}

fn by_owner() -> Provenance {
    Provenance {
        kind: "user".into(),
        by: "admin".into(),
        via: "admin".into(),
        source: "upload".into(),
        ..Default::default()
    }
}

fn read(
    db: &Db,
    vault: &FileVault,
    file_id: i64,
    version: Option<i64>,
) -> Result<Vec<u8>, ReadError> {
    let file = db.vault_file(file_id).unwrap().unwrap();
    let version = db.vault_version(file_id, version).unwrap().unwrap();
    BlobReader::open(db, &key(), vault, &file, &version)?.read_all()
}

/// No temporary upload file is left next to the database.
fn no_temp_files(db: &Db) -> bool {
    std::fs::read_dir(db.data_dir())
        .unwrap()
        .flatten()
        .all(|item| !item.file_name().to_string_lossy().contains("vaultput"))
}

#[test]
fn contents_round_trip_at_every_chunk_boundary() {
    let db = temp_db("round-trip");
    let vault = vault();
    let guard = ops::Guard::default();
    for (index, size) in [0usize, 1, CHUNK, CHUNK + 1, 5 * 1024 * 1024]
        .into_iter()
        .enumerate()
    {
        let content: Vec<u8> = (0..size).map(|i| (i * 31 % 251) as u8).collect();
        let saved = save_bytes(
            &db,
            &key(),
            &vault,
            &guard,
            &owner(),
            &meta("t", &format!("f{index}.bin"), by_owner()),
            &content,
        )
        .unwrap();
        assert!(matches!(saved, Saved::Created { version: 1, .. }));
        assert_eq!(
            read(&db, &vault, saved.file_id(), None).unwrap(),
            content,
            "{size}"
        );
        let file = db.vault_file(saved.file_id()).unwrap().unwrap();
        assert_eq!(file.size as usize, size);
        let expected: String = sha2::Sha256::digest(&content)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(file.sha256, expected);
        // On disk: the magic, never the plaintext.
        let version = db.vault_version(saved.file_id(), None).unwrap().unwrap();
        let raw = std::fs::read(vault.blob_path(&db, &version.blob)).unwrap();
        assert!(raw.starts_with(MAGIC));
        if size >= 64 {
            assert!(!raw.windows(64).any(|w| w == &content[..64]));
        }
    }
    // Saving the same content again adds nothing.
    let content = b"same".to_vec();
    let first = save_bytes(
        &db,
        &key(),
        &vault,
        &guard,
        &owner(),
        &meta("", "same.txt", by_owner()),
        &content,
    )
    .unwrap();
    let again = save_bytes(
        &db,
        &key(),
        &vault,
        &guard,
        &owner(),
        &meta("", "same.txt", by_owner()),
        &content,
    )
    .unwrap();
    assert_eq!(
        again,
        Saved::Unchanged {
            file_id: first.file_id(),
            version: 1
        }
    );
    let changed = save_bytes(
        &db,
        &key(),
        &vault,
        &guard,
        &owner(),
        &meta("", "same.txt", by_owner()),
        b"other",
    )
    .unwrap();
    assert_eq!(
        changed,
        Saved::Versioned {
            file_id: first.file_id(),
            version: 2
        }
    );
    assert_eq!(
        read(&db, &vault, first.file_id(), Some(1)).unwrap(),
        content
    );
    assert!(no_temp_files(&db));
    // Orphans: none; then a stray blob is reported, never removed alone.
    assert!(orphans(&db, &vault).unwrap().orphans.is_empty());
    let stray = vault.dir(&db).join("ab").join("abcdef.lv");
    std::fs::create_dir_all(stray.parent().unwrap()).unwrap();
    std::fs::write(&stray, b"x").unwrap();
    let found = orphans(&db, &vault).unwrap();
    assert_eq!(found.orphans, vec!["abcdef".to_string()]);
    assert!(stray.exists());
    assert_eq!(remove_orphans(&db, &vault).unwrap().0, 1);
    assert!(!stray.exists());
}

#[test]
fn damaged_or_swapped_content_fails_cleanly() {
    let db = temp_db("damage");
    let vault = vault();
    let guard = ops::Guard::default();
    let content: Vec<u8> = (0..(3 * CHUNK + 100)).map(|i| (i % 256) as u8).collect();
    let a = save_bytes(
        &db,
        &key(),
        &vault,
        &guard,
        &owner(),
        &meta("", "a.bin", by_owner()),
        &content,
    )
    .unwrap();
    let b = save_bytes(
        &db,
        &key(),
        &vault,
        &guard,
        &owner(),
        &meta("", "b.bin", by_owner()),
        &content,
    )
    .unwrap();
    let va = db.vault_version(a.file_id(), None).unwrap().unwrap();
    let vb = db.vault_version(b.file_id(), None).unwrap().unwrap();
    let path = vault.blob_path(&db, &va.blob);
    let pristine = std::fs::read(&path).unwrap();
    let check = |bytes: &[u8]| {
        std::fs::write(&path, bytes).unwrap();
        read(&db, &vault, a.file_id(), None)
    };
    // A flipped byte.
    let mut flipped = pristine.clone();
    flipped[200] ^= 1;
    assert_eq!(check(&flipped), Err(ReadError::Damaged));
    // The last chunk cut off (the chunk before it is not sealed as last).
    let frame = 4 + CHUNK + TAG;
    let truncated = pristine[..8 + 3 * frame].to_vec();
    assert_eq!(check(&truncated), Err(ReadError::Damaged));
    // Two chunks swapped.
    let mut swapped = pristine[..8].to_vec();
    swapped.extend_from_slice(&pristine[8 + frame..8 + 2 * frame]);
    swapped.extend_from_slice(&pristine[8..8 + frame]);
    swapped.extend_from_slice(&pristine[8 + 2 * frame..]);
    assert_eq!(check(&swapped), Err(ReadError::Damaged));
    assert_eq!(check(&pristine).unwrap(), content);
    // Another version's blob under this name: its key is bound to its own.
    std::fs::copy(vault.blob_path(&db, &vb.blob), &path).unwrap();
    assert_eq!(
        read(&db, &vault, a.file_id(), None),
        Err(ReadError::Damaged)
    );
    std::fs::write(&path, &pristine).unwrap();
    // A wrapped key moved to another row.
    rusqlite::Connection::open(db.data_dir().join("lore.db"))
        .unwrap()
        .execute(
            "UPDATE vault_file_versions SET key_nonce = ?1, key_wrapped = ?2 WHERE id = ?3",
            rusqlite::params![vb.key_nonce, vb.key_wrapped, va.id],
        )
        .unwrap();
    assert_eq!(
        read(&db, &vault, a.file_id(), None),
        Err(ReadError::Damaged)
    );
    // A missing blob.
    std::fs::remove_file(vault.blob_path(&db, &vb.blob)).unwrap();
    assert_eq!(
        read(&db, &vault, b.file_id(), None),
        Err(ReadError::Missing)
    );
    assert_eq!(orphans(&db, &vault).unwrap().missing, vec![vb.blob.clone()]);
    // A different vault key.
    let other = VaultKey::from_env_value(&"34".repeat(32)).unwrap().unwrap();
    let file = db.vault_file(a.file_id()).unwrap().unwrap();
    assert!(
        BlobReader::open(
            &db,
            &other,
            &vault,
            &file,
            &db.vault_version(a.file_id(), None).unwrap().unwrap()
        )
        .is_err()
    );
}

#[test]
fn every_limit_refuses_with_its_name_and_leaves_nothing() {
    let db = temp_db("limits");
    let mut vault = vault();
    vault.config = FileConfig {
        file_max: 100,
        agent_file_max: 50,
        quota: 300,
        agent_quota: 120,
        run_quota: 80,
        run_max_files: 2,
        min_free: 1000,
        ..FileConfig::default()
    };
    let guard = ops::Guard::default();
    let agent = Writer {
        agent: true,
        token_agent: "codex".into(),
        run_id: None,
    };
    let run = Writer {
        run_id: Some("r-1".into()),
        ..agent.clone()
    };
    let by_agent = |run: Option<&str>| Provenance {
        kind: "agent".into(),
        by: "codex".into(),
        token_agent: "codex".into(),
        via: if run.is_some() {
            "run".into()
        } else {
            "env".into()
        },
        run_id: run.map(str::to_string),
        source: "mcp".into(),
        ..Default::default()
    };
    let save = |writer: &Writer, name: &str, size: usize, provenance: Provenance| {
        save_bytes(
            &db,
            &key(),
            &vault,
            &guard,
            writer,
            &meta("", name, provenance),
            &vec![b'a' + (size % 20) as u8; size],
        )
    };
    let error = save(&owner(), "big", 101, by_owner()).unwrap_err();
    assert!(
        error.message().contains("LORE_VAULT_FILE_MAX_MIB") && error.status() == 413,
        "{error:?}"
    );
    let error = save(&agent, "big", 51, by_agent(None)).unwrap_err();
    assert!(error.message().contains("LORE_VAULT_AGENT_FILE_MAX_MIB"));
    save(&agent, "a1", 50, by_agent(None)).unwrap();
    save(&agent, "a2", 49, by_agent(None)).unwrap();
    let error = save(&agent, "a3", 30, by_agent(None)).unwrap_err();
    assert!(
        error.message().contains("LORE_VAULT_AGENT_QUOTA_MIB") && error.status() == 507,
        "{error:?}"
    );
    let other = Writer {
        token_agent: "claude".into(),
        run_id: Some("r-1".into()),
        ..agent.clone()
    };
    let by_run = Provenance {
        token_agent: "claude".into(),
        by: "claude".into(),
        ..by_agent(Some("r-1"))
    };
    save(&other, "r1", 40, by_run.clone()).unwrap();
    let error = save(&other, "r2", 41, by_run.clone()).unwrap_err();
    assert!(
        error.message().contains("LORE_VAULT_RUN_QUOTA_MIB"),
        "{error:?}"
    );
    save(&other, "r2", 10, by_run.clone()).unwrap();
    let error = save(&other, "r3", 1, by_run.clone()).unwrap_err();
    assert!(
        error.message().contains("LORE_VAULT_RUN_MAX_FILES"),
        "{error:?}"
    );
    let _ = run;
    save(&owner(), "o1", 100, by_owner()).unwrap();
    let error = save(&owner(), "o2", 60, by_owner()).unwrap_err();
    assert!(
        error.message().contains("the vault is full")
            && error.message().contains("LORE_VAULT_QUOTA_MIB"),
        "{error:?}"
    );
    // The disk check.
    *vault.free_space.lock().unwrap() = Some(1010);
    let error = save(&owner(), "o3", 20, by_owner()).unwrap_err();
    assert!(
        error.message().contains("LORE_VAULT_MIN_FREE_MIB"),
        "{error:?}"
    );
    // A stream over its maximum or short of its declared size: no blob,
    // no temporary file, no row.
    let files_before = db.vault_file_count().unwrap();
    // The janitor knows the temporary name.
    let probe = BlobWriter::new(&db, "s", 10).unwrap();
    assert!(crate::db::is_temp_name(
        &probe.temp.file_name().unwrap().to_string_lossy()
    ));
    drop(probe);
    let mut writer = BlobWriter::new(&db, "s", 10).unwrap();
    assert!(writer.write(b"0123456789A").is_err());
    drop(writer);
    let mut writer = BlobWriter::new(&db, "s", 10).unwrap();
    writer.write(b"0123").unwrap();
    assert_eq!(
        writer.finish(Some(10), &guard).unwrap_err(),
        SaveError::Early
    );
    assert!(no_temp_files(&db));
    assert_eq!(db.vault_file_count().unwrap(), files_before);
    assert!(orphans(&db, &vault).unwrap().orphans.is_empty());
}

#[test]
fn secrets_are_flagged_never_refused_and_types_are_detected() {
    let db = temp_db("flags");
    let vault = vault();
    let guard = ops::Guard::new(["an-own-secret-of-lore-123"], Vec::new());
    let saved = save_bytes(
        &db,
        &key(),
        &vault,
        &guard,
        &owner(),
        &meta("", "config.txt", by_owner()),
        b"aws_access_key_id = AKIAIOSFODNN7EXAMPLE\nan-own-secret-of-lore-123\n", // lore:allow-secret
    )
    .unwrap();
    let file = db.vault_file(saved.file_id()).unwrap().unwrap();
    assert!(file.flagged);
    let version = db.vault_version(file.id, None).unwrap().unwrap();
    assert!(!version.secret_findings.is_empty());
    assert!(
        !version.secret_findings.contains("AKIA")
            && !version.secret_findings.contains("an-own-secret")
    );
    let named = save_bytes(
        &db,
        &key(),
        &vault,
        &guard,
        &owner(),
        &meta("", "id_ed25519", by_owner()),
        b"x",
    )
    .unwrap();
    assert!(db.vault_file(named.file_id()).unwrap().unwrap().flagged);
    assert_eq!(db.flagged_vault_versions().unwrap().len(), 2);
    let plain = save_bytes(
        &db,
        &key(),
        &vault,
        &guard,
        &owner(),
        &meta("", "notes.md", by_owner()),
        b"# hi",
    )
    .unwrap();
    let plain = db.vault_file(plain.file_id()).unwrap().unwrap();
    assert!(!plain.flagged && plain.is_text && plain.content_type == "text/markdown");
    assert_eq!(
        detect_type(b"\x89PNG\r\n\x1a\nxxxx", "a", false),
        "image/png"
    );
    assert_eq!(
        detect_type(b"PK\x03\x04", "a.zip", false),
        "application/zip"
    );
    assert_eq!(detect_type(b"<svg/>", "a.svg", true), "image/svg+xml");
    assert_eq!(
        detect_type(&[0, 1, 2], "a", false),
        "application/octet-stream"
    );
    assert!(!is_text(&[b'a', 0]));
}
