//! Checks on SQL text before it is sent, server side.
//!
//! These checks are one layer of several, never the only one: a read-level
//! query also runs in a READ ONLY transaction (and, on PostgreSQL as a
//! superuser, as the `pg_read_all_data` role), and every query is sent as
//! a single prepared statement, which both servers refuse to hold more
//! than one statement. The checks here close what a read-only transaction
//! does not:
//!
//! - at every level, statements that reach the database host rather than
//!   its data (`COPY`, server-side file functions, `lo_import`/`lo_export`,
//!   `ALTER SYSTEM`, untrusted procedural languages, foreign servers;
//!   MySQL's `LOAD_FILE`, `INTO OUTFILE`, `LOAD DATA`, plugins, global
//!   settings);
//! - at read level, a statement must start with a reading keyword
//!   (`SELECT`, `WITH`, `EXPLAIN`, `SHOW`, `VALUES`, `TABLE`, and on MySQL
//!   `DESCRIBE`); in MySQL that also keeps out every statement with an
//!   implicit commit, which would end the read-only transaction first;
//! - at read level on PostgreSQL, the functions that change settings or
//!   run SQL given as text (`set_config`, which could leave the read-only
//!   role, `query_to_xml` and the like, `ts_stat`, `crosstab`, `dblink`),
//!   signal other backends, or write through side doors; Unicode-escaped
//!   identifiers (`U&"…"`), which could spell any of these;
//! - at read level on MySQL, executable comments (`/*! … */`), which run
//!   code a reader of the text does not see, and the lock functions.
//!
//! The name checks look at the whole text, string literals and comments
//! included, with quotes and backticks removed: a lexer that disagreed
//! with the server about where a string ends cannot hide a name from
//! them. The price is that a query mentioning such a name in a literal is
//! refused at read level; the message says why.

/// Which server's SQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Postgres,
    Mysql,
}

/// Words that start a reading statement.
const PG_READ_FIRST: &[&str] = &["select", "with", "explain", "show", "values", "table"];
const MYSQL_READ_FIRST: &[&str] = &[
    "select", "with", "explain", "describe", "desc", "show", "values", "table",
];

/// Names refused at every level on PostgreSQL: they reach the database
/// host (its files, its configuration, programs, other servers). A prefix
/// ends with `*`.
const PG_HOST_NAMES: &[&str] = &[
    "pg_read_file",
    "pg_read_binary_file",
    "pg_ls_dir",
    "pg_ls_logdir",
    "pg_ls_waldir",
    "pg_ls_tmpdir",
    "pg_ls_archive_statusdir",
    "pg_ls_logicalsnapdir",
    "pg_ls_logicalmapdir",
    "pg_ls_replslotdir",
    "pg_stat_file",
    "pg_file_write",
    "pg_file_rename",
    "pg_file_unlink",
    "pg_file_sync",
    "pg_logdir_ls",
    "lo_import",
    "lo_export",
    "dblink*",
    "pg_reload_conf",
    "pg_rotate_logfile",
    "pg_promote",
    "plpythonu",
    "plpython2u",
    "plpython3u",
    "plperlu",
    "pltclu",
];

/// Phrases (consecutive words) refused at every level on PostgreSQL.
const PG_HOST_PHRASES: &[&[&str]] = &[
    &["alter", "system"],
    &["create", "extension"],
    &["language", "c"],
    &["foreign", "data", "wrapper"],
    &["create", "server"],
    &["copy"],
];

/// Names refused at read level on PostgreSQL besides the host names.
const PG_READ_NAMES: &[&str] = &[
    "set_config",
    "query_to_xml",
    "query_to_xmlschema",
    "query_to_xml_and_xmlschema",
    "cursor_to_xml",
    "cursor_to_xmlschema",
    "ts_stat",
    "ts_rewrite",
    "crosstab*",
    "connectby",
    "pg_terminate_backend",
    "pg_cancel_backend",
    "pg_notify",
    "pg_switch_wal",
    "pg_create_restore_point",
    "pg_create_physical_replication_slot",
    "pg_create_logical_replication_slot",
    "pg_drop_replication_slot",
    "pg_logical_emit_message",
    "pg_replication_origin*",
    "pg_advisory_lock*",
    "pg_advisory_xact_lock*",
    "pg_try_advisory*",
    "lo_*",
    "nextval",
    "setval",
    // Side effects a rollback does not undo (replication slots, backups,
    // statistics, WAL), for PostgreSQL before 14 and users with
    // REPLICATION, where no reading role applies.
    "pg_copy_*_replication_slot",
    "pg_copy_physical_replication_slot",
    "pg_copy_logical_replication_slot",
    "pg_replication_slot_advance",
    "pg_logical_slot_*",
    "pg_create_*_replication_slot",
    "pg_start_backup",
    "pg_stop_backup",
    "pg_backup_*",
    "pg_stat_reset*",
    "pg_wal_replay_*",
    "pg_rotate_logfile",
    "pg_promote",
    // Password verifiers and user mappings (pg_read_all_data reads them).
    "pg_authid",
    "pg_shadow",
    "pg_user_mapping",
    "pg_user_mappings",
];

/// Names refused at every level on MySQL and MariaDB.
const MYSQL_HOST_NAMES: &[&str] = &["load_file", "outfile", "dumpfile", "sys_exec", "sys_eval"];

/// Phrases refused at every level on MySQL and MariaDB.
const MYSQL_HOST_PHRASES: &[&[&str]] = &[
    &["load", "data"],
    &["load", "xml"],
    &["install", "plugin"],
    &["install", "component"],
    &["uninstall", "plugin"],
    &["uninstall", "component"],
    &["set", "global"],
    &["set", "persist"],
    &["set", "persist_only"],
];

/// Names refused at read level on MySQL and MariaDB.
const MYSQL_READ_NAMES: &[&str] = &[
    "get_lock",
    "release_lock",
    "release_all_locks",
    // Optimizer hints and settings that would lift the server's timeout.
    "set_var",
    "max_execution_time",
    "max_statement_time",
];

/// The first block comment that is not an optimizer hint (`/*+`), as it
/// starts; MySQL runs `/*! … */` and MariaDB `/*M! … */` as code, and a
/// reader cannot tell. Every block comment but `/*+` is refused at read
/// level.
fn executable_comment(lower: &str) -> Option<String> {
    let mut rest = lower;
    while let Some(at) = rest.find("/*") {
        let after = &rest[at + 2..];
        if !after.starts_with('+') {
            return Some(format!("/*{}", after.chars().take(4).collect::<String>()));
        }
        rest = after;
    }
    None
}

/// The longest SQL text accepted.
pub const MAX_SQL_BYTES: usize = super::MAX_QUERY_BYTES;

/// Why `sql` may not run at this level, or `Ok`.
pub fn check(sql: &str, dialect: Dialect, read: bool) -> Result<(), String> {
    if sql.trim().is_empty() {
        return Err("the SQL is empty".into());
    }
    if sql.len() > MAX_SQL_BYTES {
        return Err(format!(
            "the SQL is too long: at most {} KiB",
            MAX_SQL_BYTES / 1024
        ));
    }
    if sql.contains('\0') {
        return Err("the SQL contains a NUL byte".into());
    }
    let lower = sql.to_lowercase();
    let words = words(&lower);
    let (host_names, host_phrases) = match dialect {
        Dialect::Postgres => (PG_HOST_NAMES, PG_HOST_PHRASES),
        Dialect::Mysql => (MYSQL_HOST_NAMES, MYSQL_HOST_PHRASES),
    };
    if let Some(name) = find_name(&words, host_names) {
        return Err(format!(
            "lore never sends `{name}`: it reaches the database server's host (files, \
             programs, configuration or other servers), not its data"
        ));
    }
    if let Some(phrase) = find_phrase(&words, host_phrases) {
        let hint = if phrase == "copy" {
            " (read a table with SELECT instead)"
        } else {
            ""
        };
        return Err(format!(
            "lore never sends `{}`: it reaches the database server's host, not its data{hint}",
            phrase.to_uppercase()
        ));
    }
    let statements = split_statements(sql, dialect);
    if statements > 1 {
        return Err("send one statement per call (no `;` between statements)".into());
    }
    if !read {
        return Ok(());
    }
    match dialect {
        Dialect::Postgres => {
            let squeezed: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
            if squeezed.contains("u&\"") || squeezed.contains("u&'") {
                return Err(
                    "read access refuses Unicode-escaped names and strings (`U&\"…\"`): write \
                     them plainly"
                        .into(),
                );
            }
            if let Some(name) = find_name(&words, PG_READ_NAMES) {
                return Err(read_refusal(&name));
            }
        }
        Dialect::Mysql => {
            if let Some(comment) = executable_comment(&lower) {
                return Err(format!(
                    "read access refuses block comments other than optimizer hints (`/*+ … */`); \
                     `{comment}` can run code the text hides (MySQL `/*!`, MariaDB `/*M!`)"
                ));
            }
            if let Some(name) = find_name(&words, MYSQL_READ_NAMES) {
                return Err(read_refusal(&name));
            }
        }
    }
    let first = first_keyword(sql, dialect).unwrap_or_default();
    let allowed = match dialect {
        Dialect::Postgres => PG_READ_FIRST,
        Dialect::Mysql => MYSQL_READ_FIRST,
    };
    if !allowed.contains(&first.as_str()) {
        return Err(format!(
            "read access allows only statements that read ({}); `{}` is not one. Ask the owner \
             for write access to this connection and send it with `mode: \"write\"`",
            allowed
                .iter()
                .map(|w| w.to_uppercase())
                .collect::<Vec<_>>()
                .join(", "),
            if first.is_empty() {
                "?".to_string()
            } else {
                first.to_uppercase()
            }
        ));
    }
    Ok(())
}

fn read_refusal(name: &str) -> String {
    format!(
        "read access refuses `{name}`: it changes settings or state, or runs SQL given as text \
         (lore checks the whole text, literals included)"
    )
}

/// The words of the text: runs of letters, digits, `_` and `$`, with
/// quotes and backticks dropped first (so `"set_config"` is `set_config`).
fn words(lower: &str) -> Vec<String> {
    let cleaned: String = lower.chars().filter(|c| !matches!(c, '"' | '`')).collect();
    cleaned
        .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect()
}

fn find_name(words: &[String], names: &[&str]) -> Option<String> {
    for word in words {
        for name in names {
            let hit = match name.split_once('*') {
                Some((prefix, suffix)) => {
                    word.len() >= prefix.len() + suffix.len()
                        && word.starts_with(prefix)
                        && word.ends_with(suffix)
                }
                None => word == name,
            };
            if hit {
                return Some(word.clone());
            }
        }
    }
    None
}

fn find_phrase(words: &[String], phrases: &[&[&str]]) -> Option<String> {
    for phrase in phrases {
        if phrase.is_empty() || words.len() < phrase.len() {
            continue;
        }
        if words
            .windows(phrase.len())
            .any(|window| window.iter().zip(phrase.iter()).all(|(a, b)| a == b))
        {
            return Some(phrase.join(" "));
        }
    }
    None
}

/// The text with comments and string literals blanked, as the server's
/// lexer reads it (best effort; the server's own single-statement rule
/// backs this up).
pub fn strip(sql: &str, dialect: Dialect) -> String {
    let chars: Vec<char> = sql.chars().collect();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        // -- comment (MySQL needs a space after it, but blanking more is safe)
        if c == '-' && next == Some('-') || (dialect == Dialect::Mysql && c == '#') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            out.push(' ');
            continue;
        }
        if c == '/' && next == Some('*') {
            // PostgreSQL nests block comments; MySQL does not.
            let mut depth = 1;
            i += 2;
            while i < chars.len() && depth > 0 {
                if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                } else if dialect == Dialect::Postgres
                    && chars[i] == '/'
                    && chars.get(i + 1) == Some(&'*')
                {
                    depth += 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        if c == '\'' || c == '"' || (dialect == Dialect::Mysql && c == '`') {
            let quote = c;
            let backslash = dialect == Dialect::Mysql
                || (quote == '\''
                    && i > 0
                    && matches!(chars[i - 1], 'e' | 'E')
                    && (i < 2 || !chars[i - 2].is_alphanumeric()));
            i += 1;
            while i < chars.len() {
                if backslash && chars[i] == '\\' {
                    i += 2;
                    continue;
                }
                if chars[i] == quote {
                    if chars.get(i + 1) == Some(&quote) {
                        i += 2;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            i += 1;
            out.push(if quote == '\'' { '\'' } else { 'x' });
            continue;
        }
        if dialect == Dialect::Postgres && c == '$' {
            // $tag$ … $tag$
            let mut j = i + 1;
            while j < chars.len() && (chars[j].is_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            let tag_is_param = j > i + 1 && chars[i + 1..j].iter().all(|c| c.is_ascii_digit());
            if j < chars.len() && chars[j] == '$' && !tag_is_param {
                let tag: String = chars[i..=j].iter().collect();
                let rest: String = chars[j + 1..].iter().collect();
                match rest.find(&tag) {
                    Some(end) => {
                        i = j + 1 + rest[..end].chars().count() + tag.chars().count();
                    }
                    None => i = chars.len(),
                }
                out.push('\'');
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// How many statements the text holds (empty ones between `;` ignored).
pub fn split_statements(sql: &str, dialect: Dialect) -> usize {
    strip(sql, dialect)
        .split(';')
        .filter(|part| !part.trim().is_empty())
        .count()
}

/// The first keyword, lowercased, after comments and opening parentheses.
pub fn first_keyword(sql: &str, dialect: Dialect) -> Option<String> {
    let stripped = strip(sql, dialect);
    let rest = stripped.trim_start_matches(|c: char| c.is_whitespace() || c == '(');
    let word: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    (!word.is_empty()).then(|| word.to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PG: Dialect = Dialect::Postgres;
    const MY: Dialect = Dialect::Mysql;

    #[test]
    fn reading_statements_pass_at_read_level() {
        for sql in [
            "SELECT * FROM users WHERE id = $1",
            "  -- a comment\n select 1",
            "/* c */ (SELECT 1) UNION (SELECT 2)",
            "WITH x AS (SELECT 1) SELECT * FROM x",
            "EXPLAIN SELECT 1",
            "SHOW server_version",
            "TABLE users",
            "SELECT 'it''s; fine'",
            "SELECT $$a;b$$, $tag$ ; $tag$",
            "SELECT 1;",
        ] {
            assert_eq!(check(sql, PG, true), Ok(()), "{sql}");
        }
        for sql in [
            "SELECT * FROM t",
            "DESCRIBE t",
            "SHOW TABLES",
            "select 'a\\'; b'",
        ] {
            assert_eq!(check(sql, MY, true), Ok(()), "{sql}");
        }
    }

    #[test]
    fn writing_statements_are_refused_at_read_level_only() {
        for sql in [
            "DELETE FROM users",
            "update t set a = 1",
            "INSERT INTO t VALUES (1)",
            "DROP TABLE t",
            "SET TRANSACTION READ WRITE",
            "COMMIT",
            "BEGIN",
            "DO $$ BEGIN END $$",
            "CALL p()",
            "VACUUM",
            "/* SELECT */ DELETE FROM t",
        ] {
            assert!(check(sql, PG, true).is_err(), "{sql}");
            if !sql.starts_with("DO") && !sql.starts_with("SET") {
                assert_eq!(check(sql, PG, false), Ok(()), "{sql} at write level");
            }
        }
        for sql in [
            "DELETE FROM t",
            "CREATE TABLE t (a int)",
            "TRUNCATE t",
            "LOCK TABLES t READ",
        ] {
            assert!(check(sql, MY, true).is_err(), "{sql}");
            assert_eq!(check(sql, MY, false), Ok(()), "{sql} at write level");
        }
    }

    #[test]
    fn a_second_statement_is_refused_at_every_level() {
        for sql in [
            "SELECT 1; DELETE FROM t",
            "SELECT 1; -- x\n DROP TABLE t",
            "SELECT 'a'; SELECT 'b'",
        ] {
            assert!(check(sql, PG, true).is_err(), "{sql}");
            assert!(check(sql, PG, false).is_err(), "{sql}");
        }
        assert!(check("SELECT 1; DELETE FROM t", MY, false).is_err());
    }

    #[test]
    fn functions_that_leave_read_only_are_refused_even_quoted() {
        for sql in [
            "SELECT set_config('role', 'postgres', true)",
            "SELECT \"set_config\"('role', 'postgres', true)",
            "SELECT pg_catalog.SET_CONFIG('role','x',true)",
            "SELECT query_to_xml('delete from t', true, true, '')",
            "SELECT * FROM ts_stat('select 1')",
            "SELECT pg_terminate_backend(123)",
            "SELECT nextval('s')",
            "SELECT lo_create(0)",
            "SELECT U&\"\\0073et_config\"('role','x',true)",
            "SELECT u & 'x'",
            "SELECT pg_copy_physical_replication_slot('a', 'b')",
            "SELECT pg_stat_reset()",
            "SELECT pg_start_backup('x', true, true)",
            "SELECT * FROM pg_logical_slot_get_changes('s', NULL, NULL)",
            "SELECT pg_create_physical_replication_slot('s')",
            "SELECT pg_replication_slot_advance('s', '0/0')",
            "SELECT pg_wal_replay_pause()",
            "SELECT pg_backup_start('x')",
            "SELECT rolpassword FROM pg_authid",
        ] {
            assert!(check(sql, PG, true).is_err(), "{sql}");
        }
        // Mentioning one in a literal is refused too (whole-text check).
        assert!(check("SELECT 'set_config'", PG, true).is_err());
    }

    #[test]
    fn host_reaching_statements_are_refused_at_every_level() {
        for sql in [
            "COPY t TO PROGRAM 'id'",
            "copy (select 1) to '/tmp/x'",
            "SELECT pg_read_file('/etc/passwd')",
            "SELECT lo_export(1, '/tmp/x')",
            "ALTER SYSTEM SET x = 1",
            "CREATE EXTENSION dblink",
            "SELECT dblink_exec('host=x', 'drop table t')",
            "CREATE FUNCTION f() RETURNS int LANGUAGE c AS 'x'",
            "CREATE FUNCTION f() RETURNS int LANGUAGE plpython3u AS 'x'",
            "CREATE SERVER s FOREIGN DATA WRAPPER postgres_fdw",
        ] {
            assert!(check(sql, PG, false).is_err(), "{sql}");
        }
        for sql in [
            "SELECT LOAD_FILE('/etc/passwd')",
            "SELECT * FROM t INTO OUTFILE '/tmp/x'",
            "SELECT 1 INTO DUMPFILE '/tmp/x'",
            "LOAD DATA LOCAL INFILE 'x' INTO TABLE t",
            "SET GLOBAL general_log = 1",
            "INSTALL PLUGIN x SONAME 'x.so'",
        ] {
            assert!(check(sql, MY, false).is_err(), "{sql}");
        }
    }

    #[test]
    fn mysql_executable_comments_are_refused_at_read_level() {
        // Review: MariaDB runs `/*M! … */` too; every block comment but a
        // hint is refused at read level.
        for sql in [
            "/*M! CREATE TABLE pwn AS */ SELECT 1 AS a",
            "/*M!100100 CREATE OR REPLACE TABLE orders AS */ SELECT 1 AS a",
            "/*m!KILL*/ (SELECT 1)",
            "/* M! DO */ SELECT 1",
            "SELECT 1 /* plain */",
            "/*M!SET STATEMENT max_statement_time=0 FOR*/ SELECT SLEEP(40)",
            "SELECT /*+ SET_VAR(max_execution_time=0) */ SLEEP(40)",
        ] {
            assert!(check(sql, MY, true).is_err(), "{sql}");
        }
        assert!(check("SELECT /*+ MAX_EXECUTION_TIME(100) */ 1", MY, true).is_err());
        assert_eq!(
            check("SELECT /*+ NO_INDEX_MERGE(t) */ * FROM t", MY, true),
            Ok(())
        );
        assert!(check("SELECT 1 /*!, (SELECT 1) */", MY, true).is_err());
        assert!(check("/*!50000 DELETE FROM t */", MY, true).is_err());
        assert!(check("SELECT GET_LOCK('x', 10)", MY, true).is_err());
    }

    #[test]
    fn the_lexer_finds_the_first_keyword_and_statements() {
        assert_eq!(
            first_keyword("/* x /* nested */ */ select 1", PG).as_deref(),
            Some("select")
        );
        assert_eq!(
            first_keyword("# c\nshow tables", MY).as_deref(),
            Some("show")
        );
        assert_eq!(split_statements("SELECT E'a\\'; b'", PG), 1);
        assert_eq!(split_statements("SELECT $1; ", PG), 1);
        assert_eq!(split_statements("SELECT ';' ; SELECT 2", PG), 2);
        assert!(check("", PG, true).is_err());
        assert!(check("SELECT 1\0", PG, true).is_err());
    }
}
