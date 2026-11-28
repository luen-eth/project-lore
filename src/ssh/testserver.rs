//! An in-process SSH server for the tests (russh's own server): one user,
//! one accepted public key, scripted commands, and a record of what it
//! saw. No Docker and no system sshd.
//!
//! | Command | Behaviour |
//! |---|---|
//! | `echo <x>` | `<x>` and a newline on stdout |
//! | `err <x>` | `<x>` and a newline on stderr |
//! | `exit <n>` | exit status n |
//! | `cat` | echoes stdin |
//! | `cat > '<path>'` | stores stdin as a file (then `chmod` passes) |
//! | `cat -- '<path>'` | prints a stored file, or exit 1 with an error |
//! | `big <n>` | n bytes of `x` on stdout |
//! | `sleep <s>` | sleeps s seconds, then exit 0 |
//! | `signal KILL` | exit signal KILL, core dumped |
//! | `binary` | invalid UTF-8 |

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use russh::{
    Channel, ChannelId, Sig,
    keys::{Algorithm, PrivateKey, PublicKey, ssh_key::private::Ed25519Keypair},
    server::{self, Auth, Msg, Session},
};

/// What the server saw, in order: `connect`, `auth <user> <algorithm>`,
/// `exec <command>`.
pub type Events = Arc<Mutex<Vec<String>>>;

pub struct TestServer {
    pub addr: SocketAddr,
    pub events: Events,
    pub files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    pub host_key: PrivateKey,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A fixed ed25519 key from a seed.
pub fn ed25519(seed: u8) -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
}

/// The system random source, for keys generated in the tests.
pub struct SystemRng;

impl rand_core::TryRng for SystemRng {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        getrandom::fill(&mut bytes).unwrap();
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes).unwrap();
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dst).unwrap();
        Ok(())
    }
}

impl rand_core::TryCryptoRng for SystemRng {}

/// A fresh RSA key of `bits` bits as OpenSSH PEM.
pub fn rsa_pem(bits: usize) -> String {
    use russh::keys::ssh_key::private::{KeypairData, RsaKeypair};
    let keypair = RsaKeypair::random(&mut SystemRng, bits).unwrap();
    PrivateKey::new(KeypairData::Rsa(keypair), "test")
        .unwrap()
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .unwrap()
        .to_string()
}

/// A key from the test fixtures (`src/testdata/ssh`).
pub fn fixture(name: &str) -> PrivateKey {
    russh::keys::decode_secret_key(&fixture_text(name), None).unwrap()
}

/// A fixture key's text. The fixtures are the ssh-key crate's published
/// test vectors (`ssh-key` 0.7.0-rc.12, `tests/examples`), some converted
/// to PKCS#8 / PKCS#1 with ssh-keygen; their first line carries lore's
/// leak-scan marker, which is taken off here.
pub fn fixture_text(name: &str) -> String {
    let path = format!("{}/src/testdata/ssh/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(path)
        .unwrap()
        .replacen(" lore:allow-secret", "", 1)
}

/// How the server is set up.
pub struct Options {
    pub host_key: PrivateKey,
    pub user: String,
    pub client_key: PublicKey,
    /// The host-key and signature algorithms it offers; `None` for
    /// russh's defaults.
    pub algorithms: Option<Vec<Algorithm>>,
    /// Listen here instead of a fresh port (a restart).
    pub addr: Option<SocketAddr>,
}

impl TestServer {
    pub async fn start(options: Options) -> Self {
        let mut config = server::Config {
            keys: vec![options.host_key.clone()],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            inactivity_timeout: Some(Duration::from_secs(60)),
            ..Default::default()
        };
        if let Some(algorithms) = options.algorithms {
            config.preferred.key = algorithms.into();
        }
        let config = Arc::new(config);
        let listener =
            tokio::net::TcpListener::bind(options.addr.unwrap_or(([127, 0, 0, 1], 0).into()))
                .await
                .unwrap();
        let addr = listener.local_addr().unwrap();
        let events: Events = Arc::default();
        let files: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::default();
        let (events_in, files_in) = (events.clone(), files.clone());
        let (user, key) = (options.user, options.client_key);
        let task = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                events_in.lock().unwrap().push("connect".into());
                let handler = Handler {
                    user: user.clone(),
                    key: key.clone(),
                    events: events_in.clone(),
                    files: files_in.clone(),
                    pending: HashMap::new(),
                };
                let config = config.clone();
                tokio::spawn(async move {
                    if let Ok(running) = server::run_stream(config, socket, handler).await {
                        let _ = running.await;
                    }
                });
            }
        });
        Self {
            addr,
            events,
            files,
            host_key: options.host_key,
            task,
        }
    }

    /// The events so far.
    pub fn seen(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }

    /// Stops listening; the port is free again shortly after.
    pub async fn stop(self) -> SocketAddr {
        let addr = self.addr;
        self.task.abort();
        tokio::time::sleep(Duration::from_millis(50)).await;
        addr
    }
}

/// What a channel waits for at EOF.
enum Pending {
    /// `cat`: echo stdin.
    Echo(Vec<u8>),
    /// `cat > path`: store stdin.
    Store(String, Vec<u8>),
}

struct Handler {
    user: String,
    key: PublicKey,
    events: Events,
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    pending: HashMap<ChannelId, Pending>,
}

/// The path in `cat > '<path>'` or `cat -- '<path>'`, unquoted the POSIX
/// way (only single-quoted words, as lore writes them).
fn unquote(word: &str) -> Option<String> {
    let mut out = String::new();
    let mut rest = word.trim();
    while !rest.is_empty() {
        if let Some(inner) = rest.strip_prefix('\'') {
            let end = inner.find('\'')?;
            out.push_str(&inner[..end]);
            rest = &inner[end + 1..];
        } else {
            let after = rest.strip_prefix("\\'")?;
            out.push('\'');
            rest = after;
        }
    }
    Some(out)
}

impl server::Handler for Handler {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.events
            .lock()
            .unwrap()
            .push(format!("auth {user} {}", key.algorithm.as_str()));
        if user == self.user && key.public_key.key_data() == self.key.key_data() {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        match self.pending.get_mut(&channel) {
            Some(Pending::Echo(buffer)) | Some(Pending::Store(_, buffer)) => {
                buffer.extend_from_slice(data)
            }
            None => {}
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        match self.pending.remove(&channel) {
            Some(Pending::Echo(buffer)) => {
                let handle = session.handle();
                tokio::spawn(async move {
                    for chunk in buffer.chunks(16 * 1024) {
                        let _ = handle.data(channel, chunk.to_vec()).await;
                    }
                    finish(&handle, channel, 0).await;
                });
            }
            Some(Pending::Store(path, buffer)) => {
                self.events
                    .lock()
                    .unwrap()
                    .push(format!("stored {} bytes", buffer.len()));
                self.files.lock().unwrap().insert(path, buffer);
                let handle = session.handle();
                tokio::spawn(async move { finish(&handle, channel, 0).await });
            }
            None => {}
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).to_string();
        self.events.lock().unwrap().push(format!("exec {command}"));
        session.channel_success(channel)?;
        let handle = session.handle();
        // `cat > 'p' && chmod 0644 'p'` stores, whatever follows.
        let first = command.split(" && ").next().unwrap_or("").to_string();
        if first == "cat" {
            self.pending.insert(channel, Pending::Echo(Vec::new()));
            return Ok(());
        }
        if let Some(path) = first.strip_prefix("cat > ") {
            let path = unquote(path).unwrap_or_default();
            self.pending
                .insert(channel, Pending::Store(path, Vec::new()));
            return Ok(());
        }
        let files = self.files.clone();
        tokio::spawn(async move {
            let (verb, rest) = first.split_once(' ').unwrap_or((first.as_str(), ""));
            match verb {
                "echo" => {
                    let _ = handle.data(channel, format!("{rest}\n").into_bytes()).await;
                    finish(&handle, channel, 0).await;
                }
                "err" => {
                    let _ = handle
                        .extended_data(channel, 1, format!("{rest}\n").into_bytes())
                        .await;
                    finish(&handle, channel, 0).await;
                }
                "exit" => finish(&handle, channel, rest.trim().parse().unwrap_or(1)).await,
                "big" => {
                    let mut left: usize = rest.trim().parse().unwrap_or(0);
                    let chunk = vec![b'x'; 32 * 1024];
                    while left > 0 {
                        let n = left.min(chunk.len());
                        if handle.data(channel, chunk[..n].to_vec()).await.is_err() {
                            return;
                        }
                        left -= n;
                    }
                    finish(&handle, channel, 0).await;
                }
                "sleep" => {
                    let seconds: u64 = rest.trim().parse().unwrap_or(1);
                    let _ = handle.data(channel, b"started\n".to_vec()).await;
                    tokio::time::sleep(Duration::from_secs(seconds)).await;
                    finish(&handle, channel, 0).await;
                }
                "signal" => {
                    let _ = handle
                        .exit_signal_request(channel, Sig::KILL, true, String::new(), "en".into())
                        .await;
                    let _ = handle.eof(channel).await;
                    let _ = handle.close(channel).await;
                }
                "binary" => {
                    let _ = handle
                        .data(channel, vec![b'o', b'k', 0xff, 0xfe, b'\n'])
                        .await;
                    finish(&handle, channel, 0).await;
                }
                "cat" if rest.starts_with("-- ") => {
                    let path = unquote(&rest[3..]).unwrap_or_default();
                    let content = files.lock().unwrap().get(&path).cloned();
                    match content {
                        Some(content) => {
                            for chunk in content.chunks(16 * 1024) {
                                let _ = handle.data(channel, chunk.to_vec()).await;
                            }
                            finish(&handle, channel, 0).await;
                        }
                        None => {
                            let _ = handle
                                .extended_data(
                                    channel,
                                    1,
                                    format!("cat: {path}: No such file or directory\n")
                                        .into_bytes(),
                                )
                                .await;
                            finish(&handle, channel, 1).await;
                        }
                    }
                }
                _ => {
                    let _ = handle
                        .extended_data(
                            channel,
                            1,
                            format!("{verb}: command not found\n").into_bytes(),
                        )
                        .await;
                    finish(&handle, channel, 127).await;
                }
            }
        });
        Ok(())
    }
}

async fn finish(handle: &server::Handle, channel: ChannelId, status: u32) {
    let _ = handle.exit_status_request(channel, status).await;
    let _ = handle.eof(channel).await;
    let _ = handle.close(channel).await;
}
