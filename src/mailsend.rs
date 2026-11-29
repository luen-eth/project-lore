//! Building and sending mail from the stored mailbox over SMTP with the
//! mailbox's account and password:
//! - `mail_reply` builds a reply from the original message's own headers
//!   (`Reply-To`, else `From`), so a reply goes only to the address the
//!   original names;
//! - `mail_send` builds a new message to plain e-mail addresses (`To` and
//!   optional `Cc`).
//!
//! Everything here is pure (building the message) or generic over the
//! stream (the SMTP dialogue), so the tests drive it without a network;
//! `mail` opens the connections, on the mailbox's session thread.

use base64::Engine as _;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

/// SMTP over implicit TLS (submissions).
pub const SMTP_DEFAULT_PORT: u16 = 465;
/// Longest reply or message text an agent may send.
pub const MAX_BODY_CHARS: usize = 20_000;
/// Longest subject accepted or kept (on a reply, after `Re: `).
pub const MAX_SUBJECT_CHARS: usize = 200;
/// Most recipients (`To` and `Cc` together) one message may address.
pub const MAX_RECIPIENTS: usize = 10;
/// Longest address accepted (RFC 5321).
const MAX_ADDRESS_CHARS: usize = 254;
/// Longest message id kept; longer ones are dropped from the threading
/// headers, not cut.
const MAX_ID_CHARS: usize = 250;
/// The references a reply carries at most: the newest ones, then the
/// original's own id.
const MAX_REFERENCES: usize = 10;
/// One SMTP answer line and the lines of one answer, at most: a server
/// that sends more is not read further.
const MAX_REPLY_LINE: u64 = 2048;
const MAX_REPLY_LINES: usize = 100;

/// The reply text the agent sent, checked: not empty, at most
/// `MAX_BODY_CHARS`, line breaks normalised to `\n`, control characters
/// (terminal escapes) other than tabs dropped.
pub fn check_body(body: &str) -> Result<String, String> {
    let body = body.replace("\r\n", "\n").replace('\r', "\n");
    let body: String = body
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect();
    let body = body.trim_matches('\n').trim_end().to_string();
    if body.trim().is_empty() {
        return Err("this call needs a `body`: the text to send".into());
    }
    if body.chars().count() > MAX_BODY_CHARS {
        return Err(format!(
            "the reply may be at most {MAX_BODY_CHARS} characters long"
        ));
    }
    Ok(body)
}

/// A plain e-mail address lore sends to or from: `local@domain`, ASCII,
/// no spaces, quotes, angle brackets or other characters that could
/// change an SMTP command or a header line.
pub fn is_address(address: &str) -> bool {
    if address.is_empty() || address.len() > MAX_ADDRESS_CHARS || !address.is_ascii() {
        return false;
    }
    let Some((local, domain)) = address.rsplit_once('@') else {
        return false;
    };
    let local_ok = !local.is_empty()
        && local.len() <= 64
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~.".contains(c));
    let domain_ok = domain.contains('.')
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    local_ok && domain_ok
}

/// A message id lore repeats in `In-Reply-To` and `References`, without
/// its angle brackets: printable ASCII, no space, no brackets.
fn clean_id(id: &str) -> Option<String> {
    let id = id.trim().trim_start_matches('<').trim_end_matches('>');
    (!id.is_empty()
        && id.len() <= MAX_ID_CHARS
        && id
            .chars()
            .all(|c| c.is_ascii_graphic() && !matches!(c, '<' | '>' | '"' | '\\')))
    .then(|| id.to_string())
}

/// What a reply needs from the original message's headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Original {
    /// Where the reply goes: `Reply-To`, else `From`, the first address.
    pub to: String,
    /// The reply's subject: the original's with `Re: ` in front (once).
    pub subject: String,
    /// The original's id, without brackets, when it has a usable one.
    pub message_id: Option<String>,
    /// The thread so far: the original's references (the newest few)
    /// followed by its own id.
    pub references: Vec<String>,
}

/// Reads the original's header lines. Fails when neither `Reply-To` nor
/// `From` holds an address lore can send to.
pub fn original_from_header(header: &[u8]) -> Result<Original, String> {
    let mut raw = header.to_vec();
    if !raw.ends_with(b"\r\n\r\n") && !raw.ends_with(b"\n\n") {
        raw.extend_from_slice(b"\r\n");
    }
    let message = mail_parser::MessageParser::default()
        .parse(&raw)
        .ok_or("the original message's headers could not be read")?;
    let first_address = |list: Option<mail_parser::AddressList<'_>>| -> Option<String> {
        list?
            .mailboxes()
            .find_map(|mailbox| mailbox.address().map(|address| address.trim().to_string()))
    };
    let to = first_address(message.reply_to())
        .filter(|address| is_address(address))
        .or_else(|| first_address(message.from()).filter(|address| is_address(address)))
        .ok_or(
            "the original message names no address a reply can go to (its Reply-To and From \
             are missing or not plain addresses)",
        )?;
    let subject = reply_subject(message.subject().unwrap_or(""));
    let message_id = message.message_id().and_then(clean_id);
    let mut references: Vec<String> = message
        .references()
        .map(|list| list.iter().filter_map(clean_id).collect())
        .unwrap_or_default();
    if references.is_empty()
        && let Some(list) = message.in_reply_to()
    {
        references = list.iter().filter_map(clean_id).collect();
    }
    if let Some(id) = &message_id {
        references.retain(|reference| reference != id);
    }
    let keep = MAX_REFERENCES.saturating_sub(usize::from(message_id.is_some()));
    if references.len() > keep {
        references.drain(..references.len() - keep);
    }
    references.extend(message_id.clone());
    Ok(Original {
        to,
        subject,
        message_id,
        references,
    })
}

/// Comma-separated plain e-mail addresses (`local@domain`), deduplicated
/// case-insensitively while keeping their order.
pub fn check_addresses(raw: &str, field: &str, allow_empty: bool) -> Result<Vec<String>, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return if allow_empty {
            Ok(Vec::new())
        } else {
            Err(format!(
                "the message needs `{field}`: at least one plain e-mail address"
            ))
        };
    }
    let mut out: Vec<String> = Vec::new();
    for part in raw.split(',') {
        let address = part.trim();
        if !is_address(address) {
            return Err(format!(
                "`{field}` must hold plain e-mail addresses such as name@example.com \
                 (separated by commas, without display names or angle brackets)"
            ));
        }
        if !out
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(address))
        {
            out.push(address.to_string());
        }
    }
    Ok(out)
}

/// The subject line an agent wrote for a new message: one line, not empty,
/// at most `MAX_SUBJECT_CHARS` characters.
pub fn check_subject(subject: &str) -> Result<String, String> {
    let flat: String = subject
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let flat = flat.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.is_empty() {
        return Err("the message needs a `subject`".into());
    }
    if flat.chars().count() > MAX_SUBJECT_CHARS {
        return Err(format!(
            "the subject may be at most {MAX_SUBJECT_CHARS} characters long"
        ));
    }
    Ok(flat)
}

/// `Re: ` and the original subject on one line, once: a subject that
/// already starts with `Re:` keeps its own.
pub fn reply_subject(subject: &str) -> String {
    let flat: String = subject
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let flat = flat.split_whitespace().collect::<Vec<_>>().join(" ");
    let subject = if flat
        .get(..3)
        .is_some_and(|start| start.eq_ignore_ascii_case("re:"))
    {
        flat
    } else if flat.is_empty() {
        "Re:".to_string()
    } else {
        format!("Re: {flat}")
    };
    subject.chars().take(MAX_SUBJECT_CHARS).collect()
}

/// A header value: as it is when it is short printable ASCII, otherwise as
/// RFC 2047 encoded words (UTF-8, base64), folded onto lines of their own.
fn header_text(text: &str) -> String {
    if text.len() <= 65 && text.chars().all(|c| c == ' ' || c.is_ascii_graphic()) {
        return text.to_string();
    }
    let mut words = Vec::new();
    let mut chunk = String::new();
    for c in text.chars() {
        // 39 bytes of UTF-8 make 52 of base64: a word is 64, under 78 even
        // after `Subject: `.
        if chunk.len() + c.len_utf8() > 39 {
            words.push(std::mem::take(&mut chunk));
        }
        chunk.push(c);
    }
    if !chunk.is_empty() {
        words.push(chunk);
    }
    words
        .iter()
        .map(|word| {
            format!(
                "=?UTF-8?B?{}?=",
                base64::engine::general_purpose::STANDARD.encode(word.as_bytes())
            )
        })
        .collect::<Vec<_>>()
        .join("\r\n ")
}

/// The date header for `seconds` since 1970 (UTC), as RFC 5322 writes it.
pub fn rfc5322_date(seconds: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = (seconds / 86_400) as i64;
    let rest = seconds % 86_400;
    // Days to a civil date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{}, {day} {} {year} {:02}:{:02}:{:02} +0000",
        DAYS[days.rem_euclid(7) as usize],
        MONTHS[(month - 1) as usize],
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// A new message id at the sender's domain: 16 random bytes in hex.
pub fn new_message_id(from: &str) -> String {
    let mut bytes = [0u8; 16];
    let _ = getrandom::fill(&mut bytes);
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let domain = from.rsplit_once('@').map_or("lore.invalid", |(_, domain)| domain);
    format!("lore.{hex}@{domain}")
}

/// The reply as it goes over the wire: header lines, a blank line and the
/// text in base64 (so no line is too long and none starts with a dot),
/// every line ended by CRLF. `from` and `original.to` are plain addresses
/// (`is_address`); the subject is encoded; the ids are clean.
pub fn compose(
    from: &str,
    original: &Original,
    body: &str,
    date: &str,
    message_id: &str,
) -> Vec<u8> {
    let mut out = String::new();
    let mut header = |name: &str, value: &str| {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    };
    header("Date", date);
    header("From", &format!("<{from}>"));
    header("To", &format!("<{}>", original.to));
    header("Subject", &header_text(&original.subject));
    header("Message-ID", &format!("<{message_id}>"));
    if let Some(id) = &original.message_id {
        header("In-Reply-To", &format!("<{id}>"));
    }
    if !original.references.is_empty() {
        let references: Vec<String> = original
            .references
            .iter()
            .map(|id| format!("<{id}>"))
            .collect();
        header("References", &references.join("\r\n "));
    }
    header("MIME-Version", "1.0");
    header("Content-Type", "text/plain; charset=utf-8");
    header("Content-Transfer-Encoding", "base64");
    header("Auto-Submitted", "auto-generated");
    out.push_str("\r\n");
    let text = body.replace('\n', "\r\n");
    let encoded = base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
    for line in encoded.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push_str("\r\n");
    }
    out.into_bytes()
}

/// A new message (not a reply) as it goes over the wire: `Date`, `From`,
/// `To`, optional `Cc`, `Subject`, `Message-ID`, MIME headers and the
/// base64-encoded plain-text body, every line ended by CRLF. Every address
/// in `from`, `to` and `cc` is a plain address (`is_address`).
pub fn compose_new(
    from: &str,
    to: &[String],
    cc: &[String],
    subject: &str,
    body: &str,
    date: &str,
    message_id: &str,
) -> Vec<u8> {
    let mut out = String::new();
    let mut header = |name: &str, value: &str| {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    };
    let list = |addresses: &[String]| -> String {
        addresses
            .iter()
            .map(|address| format!("<{address}>"))
            .collect::<Vec<_>>()
            .join(",\r\n ")
    };
    header("Date", date);
    header("From", &format!("<{from}>"));
    header("To", &list(to));
    if !cc.is_empty() {
        header("Cc", &list(cc));
    }
    header("Subject", &header_text(subject));
    header("Message-ID", &format!("<{message_id}>"));
    header("MIME-Version", "1.0");
    header("Content-Type", "text/plain; charset=utf-8");
    header("Content-Transfer-Encoding", "base64");
    header("Auto-Submitted", "auto-generated");
    out.push_str("\r\n");
    let text = body.replace('\n', "\r\n");
    let encoded = base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
    for line in encoded.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push_str("\r\n");
    }
    out.into_bytes()
}

/// Why sending did not work, as a sentence safe to show (never the
/// password; the server's own words are cut to one short line).
#[derive(Debug, PartialEq, Eq)]
pub enum SmtpError {
    /// The connection broke or the server's answer could not be read.
    Transport(String),
    /// The server refused the login.
    Login,
    /// The server refused the sender, the recipient or the message.
    Refused(String),
}

/// One SMTP answer: its code and the text of its last line.
#[derive(Debug)]
struct Answer {
    code: u16,
    lines: Vec<String>,
}

impl Answer {
    fn text(&self) -> String {
        let text = self.lines.last().map(String::as_str).unwrap_or("");
        let flat: String = text
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(200)
            .collect();
        flat.trim().to_string()
    }
}

async fn read_answer<R>(reader: &mut BufReader<R>) -> Result<Answer, SmtpError>
where
    R: AsyncRead + Unpin,
{
    let broke = || SmtpError::Transport("the mail server's answer could not be read".into());
    let mut lines = Vec::new();
    loop {
        let mut line = Vec::new();
        let read = (&mut *reader)
            .take(MAX_REPLY_LINE)
            .read_until(b'\n', &mut line)
            .await
            .map_err(|_| broke())?;
        if read == 0 || !line.ends_with(b"\n") {
            return Err(broke());
        }
        let line = String::from_utf8_lossy(&line)
            .trim_end_matches(['\r', '\n'])
            .to_string();
        let code = line
            .get(..3)
            .filter(|code| code.chars().all(|c| c.is_ascii_digit()))
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(broke)?;
        let more = line.as_bytes().get(3) == Some(&b'-');
        lines.push(line.get(4..).unwrap_or("").to_string());
        if !more {
            return Ok(Answer { code, lines });
        }
        if lines.len() >= MAX_REPLY_LINES {
            return Err(broke());
        }
    }
}

async fn command<S>(
    reader: &mut BufReader<S>,
    line: &str,
) -> Result<Answer, SmtpError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let stream = reader.get_mut();
    stream
        .write_all(format!("{line}\r\n").as_bytes())
        .await
        .map_err(|_| SmtpError::Transport("the connection broke".into()))?;
    stream
        .flush()
        .await
        .map_err(|_| SmtpError::Transport("the connection broke".into()))?;
    read_answer(reader).await
}

/// A refusal for `what` with the server's code and words.
fn refused(what: &str, answer: &Answer) -> SmtpError {
    SmtpError::Refused(format!(
        "the mail server refused {what}: {} {}",
        answer.code,
        answer.text()
    ))
}

/// The message with SMTP's dot-stuffing and the ending `.` line.
fn data_lines(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len() + 8);
    let mut start_of_line = true;
    for &byte in message {
        if start_of_line && byte == b'.' {
            out.push(b'.');
        }
        out.push(byte);
        start_of_line = byte == b'\n';
    }
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

/// One message to one recipient over an open connection.
pub async fn deliver<S>(
    stream: S,
    helo: &str,
    account: &str,
    password: &str,
    from: &str,
    to: &str,
    message: &[u8],
) -> Result<(), SmtpError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let recipients = [to.to_string()];
    deliver_to(stream, helo, account, password, from, &recipients, message).await
}

/// One message over an open connection: the greeting, `EHLO`, `AUTH`
/// (PLAIN, else LOGIN), `MAIL FROM`, one `RCPT TO` per recipient, `DATA`
/// and `QUIT`. `from` and every entry of `recipients` are plain addresses
/// (`is_address`); the account and the password are one line each
/// (`mail::check_password`).
pub async fn deliver_to<S>(
    stream: S,
    helo: &str,
    account: &str,
    password: &str,
    from: &str,
    recipients: &[String],
    message: &[u8],
) -> Result<(), SmtpError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if recipients.is_empty() {
        return Err(SmtpError::Refused("the message has no recipient".into()));
    }
    let b64 = |text: &str| base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
    let mut reader = BufReader::new(stream);
    let greeting = read_answer(&mut reader).await?;
    if greeting.code != 220 {
        return Err(refused("the connection", &greeting));
    }
    let ehlo = command(&mut reader, &format!("EHLO {helo}")).await?;
    if ehlo.code != 250 {
        return Err(refused("EHLO", &ehlo));
    }
    let mechanisms: Vec<String> = ehlo
        .lines
        .iter()
        .filter_map(|line| {
            let upper = line.to_ascii_uppercase();
            upper
                .strip_prefix("AUTH ")
                .or_else(|| upper.strip_prefix("AUTH="))
                .map(str::to_string)
        })
        .flat_map(|list| {
            list.split_whitespace()
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .collect();
    let has = |name: &str| mechanisms.iter().any(|mechanism| mechanism == name);
    if has("PLAIN") || !has("LOGIN") {
        let answer = command(
            &mut reader,
            &format!("AUTH PLAIN {}", b64(&format!("\0{account}\0{password}"))),
        )
        .await?;
        if answer.code != 235 {
            return Err(SmtpError::Login);
        }
    } else {
        let answer = command(&mut reader, "AUTH LOGIN").await?;
        if answer.code != 334 {
            return Err(SmtpError::Login);
        }
        let answer = command(&mut reader, &b64(account)).await?;
        if answer.code != 334 {
            return Err(SmtpError::Login);
        }
        let answer = command(&mut reader, &b64(password)).await?;
        if answer.code != 235 {
            return Err(SmtpError::Login);
        }
    }
    let answer = command(&mut reader, &format!("MAIL FROM:<{from}>")).await?;
    if answer.code != 250 {
        return Err(refused("the sender", &answer));
    }
    for to in recipients {
        let answer = command(&mut reader, &format!("RCPT TO:<{to}>")).await?;
        if !matches!(answer.code, 250 | 251) {
            return Err(refused("the recipient", &answer));
        }
    }
    let answer = command(&mut reader, "DATA").await?;
    if answer.code != 354 {
        return Err(refused("the message", &answer));
    }
    {
        let stream = reader.get_mut();
        stream
            .write_all(&data_lines(message))
            .await
            .map_err(|_| SmtpError::Transport("the connection broke".into()))?;
        stream
            .flush()
            .await
            .map_err(|_| SmtpError::Transport("the connection broke".into()))?;
    }
    let answer = read_answer(&mut reader).await?;
    if answer.code != 250 {
        return Err(refused("the message", &answer));
    }
    // The message is accepted; a failed goodbye changes nothing.
    let _ = command(&mut reader, "QUIT").await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn bodies_are_checked() {
        assert!(check_body("").is_err());
        assert!(check_body(" \n\r\n ").is_err());
        assert_eq!(check_body("Hi,\r\nthanks.\r\n").unwrap(), "Hi,\nthanks.");
        // Terminal escapes go, tabs stay.
        assert_eq!(check_body("a\u{1b}[31mb\tc").unwrap(), "a[31mb\tc");
        assert!(check_body(&"x".repeat(MAX_BODY_CHARS)).is_ok());
        assert!(check_body(&"x".repeat(MAX_BODY_CHARS + 1)).is_err());
    }

    #[test]
    fn only_plain_addresses_pass() {
        for good in ["ana@example.com", "a.b+tag@mail.example.co.uk", "x_y-z@a-b.io"] {
            assert!(is_address(good), "{good}");
        }
        for bad in [
            "",
            "ana",
            "ana@",
            "@example.com",
            "ana@localhost",
            "ana@exa mple.com",
            "ana@example.com>\r\nRCPT TO:<evil@example.com",
            "\"ana\"@example.com",
            "ana@ex\u{e4}mple.com",
            "ana..b@example.com",
            ".ana@example.com",
            "ana@-example.com",
            "<ana@example.com>",
        ] {
            assert!(!is_address(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_reply_goes_to_reply_to_then_from() {
        let header = b"From: Ana <ana@example.com>\r\nReply-To: Desk <desk@example.com>\r\n\
                       Subject: Invoice\r\nMessage-ID: <m1@example.com>\r\n\
                       References: <a@x.com> <b@x.com>\r\n\r\n";
        let original = original_from_header(header).unwrap();
        assert_eq!(original.to, "desk@example.com");
        assert_eq!(original.subject, "Re: Invoice");
        assert_eq!(original.message_id.as_deref(), Some("m1@example.com"));
        assert_eq!(
            original.references,
            ["a@x.com", "b@x.com", "m1@example.com"]
        );

        // No Reply-To: From. In-Reply-To stands in for missing References.
        let header = b"From: ana@example.com\r\nSubject: RE: Invoice\r\n\
                       Message-ID: <m2@example.com>\r\nIn-Reply-To: <m1@example.com>\r\n";
        let original = original_from_header(header).unwrap();
        assert_eq!(original.to, "ana@example.com");
        assert_eq!(original.subject, "RE: Invoice");
        assert_eq!(original.references, ["m1@example.com", "m2@example.com"]);

        // A Reply-To that is not a plain address falls back to From.
        let header = b"From: ana@example.com\r\nReply-To: \"x\" <bad address@@>\r\n\r\n";
        assert_eq!(original_from_header(header).unwrap().to, "ana@example.com");

        // Nothing to reply to.
        assert!(original_from_header(b"Subject: hi\r\n\r\n").is_err());
        assert!(original_from_header(b"From: undisclosed-recipients:;\r\n\r\n").is_err());
    }

    #[test]
    fn references_are_capped_and_cleaned() {
        let many: Vec<String> = (0..30).map(|n| format!("<r{n}@x.com>")).collect();
        let header = format!(
            "From: ana@example.com\r\nMessage-ID: <own@x.com>\r\nReferences: {} <bad\"id> \r\n\r\n",
            many.join(" ")
        );
        let original = original_from_header(header.as_bytes()).unwrap();
        assert_eq!(original.references.len(), MAX_REFERENCES);
        assert_eq!(original.references.last().unwrap(), "own@x.com");
        assert_eq!(original.references[0], "r21@x.com");
        assert!(original.references.iter().all(|id| !id.contains('"')));
    }

    #[test]
    fn subjects_get_re_once_and_stay_on_one_line() {
        assert_eq!(reply_subject("Invoice"), "Re: Invoice");
        assert_eq!(reply_subject("re: Invoice"), "re: Invoice");
        assert_eq!(reply_subject(""), "Re:");
        assert_eq!(reply_subject("a\r\nBcc: evil@x.com"), "Re: a Bcc: evil@x.com");
        assert_eq!(
            reply_subject(&"y".repeat(500)).chars().count(),
            MAX_SUBJECT_CHARS
        );
        // Not ASCII: still one character boundary at the cut.
        assert!(reply_subject(&"ş".repeat(500)).chars().all(|c| c != '\u{fffd}'));
    }

    #[test]
    fn dates_are_written_as_rfc5322() {
        assert_eq!(rfc5322_date(0), "Thu, 1 Jan 1970 00:00:00 +0000");
        // 2026-11-29 18:05:09 UTC.
        assert_eq!(
            rfc5322_date(1_795_975_509),
            "Sun, 29 Nov 2026 18:05:09 +0000"
        );
        assert_eq!(rfc5322_date(951_782_400), "Tue, 29 Feb 2000 00:00:00 +0000");
    }

    #[test]
    fn message_ids_are_new_and_at_the_senders_domain() {
        let one = new_message_id("me@example.com");
        let two = new_message_id("me@example.com");
        assert_ne!(one, two);
        assert!(one.starts_with("lore.") && one.ends_with("@example.com"), "{one}");
        assert!(clean_id(&one).is_some());
    }

    #[test]
    fn the_message_threads_and_encodes() {
        let original = Original {
            to: "ana@example.com".into(),
            subject: "Re: Teşekkürler".into(),
            message_id: Some("m1@example.com".into()),
            references: vec!["a@x.com".into(), "m1@example.com".into()],
        };
        let body = "Merhaba,\n.hidden line\nteşekkürler.";
        let raw = compose(
            "me@example.com",
            &original,
            body,
            "Sun, 29 Nov 2026 18:05:09 +0000",
            "lore.1@example.com",
        );
        let text = String::from_utf8(raw.clone()).unwrap();
        // Every line ends with CRLF and none is too long.
        assert!(text.ends_with("\r\n"));
        for line in text.split("\r\n") {
            assert!(!line.contains('\n') && !line.contains('\r'), "{line:?}");
            assert!(line.len() <= 78, "{line}");
        }
        assert!(text.contains("From: <me@example.com>\r\n"));
        assert!(text.contains("To: <ana@example.com>\r\n"));
        assert!(text.contains("In-Reply-To: <m1@example.com>\r\n"));
        assert!(text.contains("References: <a@x.com>\r\n <m1@example.com>\r\n"));
        assert!(text.contains("Subject: =?UTF-8?B?"));
        // It parses back to the same subject, addresses and text.
        let parsed = mail_parser::MessageParser::default().parse(&raw).unwrap();
        assert_eq!(parsed.subject(), Some("Re: Teşekkürler"));
        assert_eq!(parsed.in_reply_to().unwrap().first(), Some("m1@example.com"));
        assert_eq!(
            parsed.body_text(0).unwrap().replace("\r\n", "\n"),
            body
        );
        // Without an id there are no threading headers.
        let bare = Original {
            message_id: None,
            references: Vec::new(),
            ..original
        };
        let raw = compose("me@example.com", &bare, "x", "d", "i@x.com");
        let text = String::from_utf8(raw).unwrap();
        assert!(!text.contains("In-Reply-To") && !text.contains("References"));
    }

    #[test]
    fn dots_are_stuffed() {
        assert_eq!(data_lines(b"a\r\n.b\r\n..c\r\n"), b"a\r\n..b\r\n...c\r\n.\r\n");
        assert_eq!(data_lines(b".x"), b"..x\r\n.\r\n");
    }

    /// A scripted SMTP server on one end of an in-memory pipe: it answers
    /// each command with the next line of `answers` and records what came.
    async fn scripted(
        answers: Vec<&'static str>,
        log: Arc<Mutex<Vec<String>>>,
    ) -> tokio::io::DuplexStream {
        let (client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(server);
            let mut lines = BufReader::new(read).lines();
            let mut answers = answers.into_iter();
            let Some(greeting) = answers.next() else {
                return;
            };
            if write.write_all(greeting.as_bytes()).await.is_err() {
                return;
            }
            let mut in_data = false;
            while let Ok(Some(line)) = lines.next_line().await {
                log.lock().unwrap().push(line.clone());
                if in_data {
                    if line != "." {
                        continue;
                    }
                    in_data = false;
                } else if line == "DATA" {
                    in_data = true;
                }
                let Some(answer) = answers.next() else {
                    return;
                };
                if write.write_all(answer.as_bytes()).await.is_err() {
                    return;
                }
                if line == "QUIT" {
                    return;
                }
            }
        });
        client
    }

    const HAPPY: &[&str] = &[
        "220 mail.example.com ESMTP\r\n",
        "250-mail.example.com\r\n250-SIZE 10240000\r\n250 AUTH PLAIN LOGIN\r\n",
        "235 2.7.0 Authentication successful\r\n",
        "250 2.1.0 Ok\r\n",
        "250 2.1.5 Ok\r\n",
        "354 End data with <CR><LF>.<CR><LF>\r\n",
        "250 2.0.0 Ok: queued\r\n",
        "221 2.0.0 Bye\r\n",
    ];

    #[tokio::test]
    async fn a_message_is_delivered_with_auth_plain() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let stream = scripted(HAPPY.to_vec(), log.clone()).await;
        deliver(
            stream,
            "lore",
            "me@example.com",
            "mail-password-1",
            "me@example.com",
            "ana@example.com",
            b"Subject: x\r\n\r\n.dot\r\n",
        )
        .await
        .unwrap();
        let log = log.lock().unwrap().clone();
        let plain = base64::engine::general_purpose::STANDARD
            .encode(b"\0me@example.com\0mail-password-1");
        assert_eq!(
            log,
            [
                "EHLO lore".to_string(),
                format!("AUTH PLAIN {plain}"),
                "MAIL FROM:<me@example.com>".into(),
                "RCPT TO:<ana@example.com>".into(),
                "DATA".into(),
                "Subject: x".into(),
                "".into(),
                "..dot".into(),
                ".".into(),
                "QUIT".into(),
            ]
        );
    }

    #[tokio::test]
    async fn auth_login_is_used_when_plain_is_not_offered() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let stream = scripted(
            vec![
                "220 hi\r\n",
                "250-hi\r\n250 AUTH LOGIN\r\n",
                "334 VXNlcm5hbWU6\r\n",
                "334 UGFzc3dvcmQ6\r\n",
                "235 ok\r\n",
                "250 ok\r\n",
                "250 ok\r\n",
                "354 go\r\n",
                "250 queued\r\n",
                "221 bye\r\n",
            ],
            log.clone(),
        )
        .await;
        deliver(stream, "lore", "me", "pw-123456", "me@x.com", "a@x.com", b"x\r\n")
            .await
            .unwrap();
        let log = log.lock().unwrap().clone();
        assert_eq!(log[1], "AUTH LOGIN");
        assert_eq!(log[2], base64::engine::general_purpose::STANDARD.encode("me"));
        assert_eq!(
            log[3],
            base64::engine::general_purpose::STANDARD.encode("pw-123456")
        );
    }

    #[tokio::test]
    async fn refusals_say_what_was_refused() {
        // A wrong password.
        let mut answers = HAPPY.to_vec();
        answers[2] = "535 5.7.8 Authentication failed\r\n";
        let log = Arc::new(Mutex::new(Vec::new()));
        let stream = scripted(answers, log.clone()).await;
        let error = deliver(stream, "lore", "me", "pw-123456", "me@x.com", "a@x.com", b"x")
            .await
            .unwrap_err();
        assert_eq!(error, SmtpError::Login);
        // Nothing after the failed login.
        assert!(!log.lock().unwrap().iter().any(|line| line.starts_with("MAIL")));

        // A refused recipient: the server's words, cut to one line.
        let mut answers = HAPPY.to_vec();
        answers[4] = "550 5.1.1 <a@x.com>: Recipient address rejected\r\n";
        let stream = scripted(answers, Arc::new(Mutex::new(Vec::new()))).await;
        let error = deliver(stream, "lore", "me", "pw-123456", "me@x.com", "a@x.com", b"x")
            .await
            .unwrap_err();
        let SmtpError::Refused(text) = error else {
            panic!("{error:?}");
        };
        assert!(text.contains("refused the recipient: 550"), "{text}");

        // A server that is not SMTP.
        let stream = scripted(
            vec!["HTTP/1.1 400 Bad Request\r\n"],
            Arc::new(Mutex::new(Vec::new())),
        )
        .await;
        assert!(matches!(
            deliver(stream, "lore", "me", "pw-123456", "me@x.com", "a@x.com", b"x").await,
            Err(SmtpError::Transport(_))
        ));
    }

    #[tokio::test]
    async fn an_endless_answer_is_not_read_forever() {
        let (client, server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let (_read, mut write) = tokio::io::split(server);
            let line = vec![b'2'; 64 * 1024];
            let _ = write.write_all(&line).await;
        });
        assert!(matches!(
            deliver(client, "lore", "me", "pw-123456", "me@x.com", "a@x.com", b"x").await,
            Err(SmtpError::Transport(_))
        ));
        // Endless continuation lines.
        let (client, server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let (_read, mut write) = tokio::io::split(server);
            for _ in 0..500 {
                if write.write_all(b"220-more\r\n").await.is_err() {
                    return;
                }
            }
        });
        assert!(matches!(
            deliver(client, "lore", "me", "pw-123456", "me@x.com", "a@x.com", b"x").await,
            Err(SmtpError::Transport(_))
        ));
    }

    #[test]
    fn addresses_and_subjects_for_new_messages_are_checked() {
        assert_eq!(
            check_addresses(" ana@example.com, bo@example.com , ANA@example.com ", "to", false)
                .unwrap(),
            vec!["ana@example.com", "bo@example.com"]
        );
        assert!(check_addresses("  ", "to", false).is_err());
        assert!(check_addresses("  ", "cc", true).unwrap().is_empty());
        assert!(check_addresses("Ana <ana@example.com>", "to", false).is_err());
        assert!(check_addresses("ana@example.com, ", "to", false).is_err());

        assert!(check_subject(" \r\n ").is_err());
        assert_eq!(
            check_subject("Hello\r\nBcc: evil@x.com").unwrap(),
            "Hello Bcc: evil@x.com"
        );
        assert!(check_subject(&"s".repeat(MAX_SUBJECT_CHARS)).is_ok());
        assert!(check_subject(&"s".repeat(MAX_SUBJECT_CHARS + 1)).is_err());
    }

    #[tokio::test]
    async fn new_messages_encode_headers_and_deliver_to_every_recipient() {
        let to = vec!["ana@example.com".to_string(), "bo@example.com".to_string()];
        let cc = vec!["ops@example.com".to_string()];
        let subject = "A very long ASCII subject line that exceeds sixty-five bytes so RFC 2047 folds it";
        let body = "Merhaba,\n.dot line\nselamlar.";
        let raw = compose_new(
            "me@example.com",
            &to,
            &cc,
            subject,
            body,
            "Sun, 29 Nov 2026 18:05:09 +0000",
            "lore.2@example.com",
        );
        let text = String::from_utf8(raw.clone()).unwrap();
        for line in text.split("\r\n") {
            assert!(line.len() <= 78, "{line}");
        }
        assert!(!text.contains("In-Reply-To") && !text.contains("References"));
        let parsed = mail_parser::MessageParser::default().parse(&raw).unwrap();
        assert_eq!(parsed.subject(), Some(subject));
        assert_eq!(parsed.to().unwrap().mailboxes().count(), 2);
        assert_eq!(parsed.cc().unwrap().mailboxes().count(), 1);
        assert_eq!(parsed.body_text(0).unwrap().replace("\r\n", "\n"), body);

        let log = Arc::new(Mutex::new(Vec::new()));
        let stream = scripted(
            vec![
                "220 mail.example.com ESMTP\r\n",
                "250-mail.example.com\r\n250 AUTH PLAIN\r\n",
                "235 ok\r\n",
                "250 ok\r\n",
                "250 ok\r\n",
                "250 ok\r\n",
                "250 ok\r\n",
                "354 go\r\n",
                "250 queued\r\n",
                "221 bye\r\n",
            ],
            log.clone(),
        )
        .await;
        let recipients = vec![
            "ana@example.com".into(),
            "bo@example.com".into(),
            "ops@example.com".into(),
        ];
        deliver_to(
            stream,
            "example.com",
            "me@example.com",
            "mail-password-1",
            "me@example.com",
            &recipients,
            &raw,
        )
        .await
        .unwrap();
        let sent = log.lock().unwrap().clone();
        let rcpts: Vec<&String> = sent.iter().filter(|line| line.starts_with("RCPT")).collect();
        assert_eq!(
            rcpts,
            [
                &"RCPT TO:<ana@example.com>".to_string(),
                &"RCPT TO:<bo@example.com>".to_string(),
                &"RCPT TO:<ops@example.com>".to_string(),
            ]
        );
    }
}
