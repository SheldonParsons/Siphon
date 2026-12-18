#![cfg(unix)]

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use siphon_core::crypto::random_id;
use siphon_core::ipc::serve_ipc;
use siphon_core::model::*;
use siphon_core::vault::{ApprovalDecision, VaultService, dispatch_ipc_stream};

#[test]
fn cli_and_mcp_zero_exposure_end_to_end() {
    // Ensure tests never touch the developer's real OS Keychain
    unsafe { std::env::set_var("SIPHON_NO_KEYCHAIN", "1") };
    let short_id = &random_id()[..8];
    let dir = std::path::PathBuf::from(format!("/tmp/siphon-e2e-{short_id}"));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("vault.db");
    let sock = dir.join("siphon.sock");

    let mut svc = VaultService::open(&db).unwrap();
    svc.init("e2e-master-pass").unwrap();
    let mut cfg = svc.config().clone();
    cfg.keychain_enabled = false;
    cfg.guard_high_risk_commands = true;
    svc.update_config(cfg).unwrap();

    svc.upsert_item(ItemInput {
        id: None,
        category: Category::ApiKey,
        lifecycle: Lifecycle::MidTerm,
        expires_at: None,
        ai_visible: true,
        ai_policy: AiPolicy::Silent,
        meta: ItemMeta {
            title: "OpenAI Key".into(),
            handle: Some("openai_key".into()),
            allowed_domains: vec!["api.openai.com".into()],
            ai_description: Some("OpenAI API".into()),
            ..Default::default()
        },
        secret: ItemSecret {
            primary: Some("sk-proj-UltraSecretValue999".into()),
            totp: None,
            custom_fields: vec![],
            ssh_key: None,
            ssh_passphrase: None,
            auth_token: None,
        },
        blob_uploads: vec![],
    })
    .unwrap();

    svc.upsert_item(ItemInput {
        id: None,
        category: Category::Totp,
        lifecycle: Lifecycle::MidTerm,
        expires_at: None,
        ai_visible: true,
        ai_policy: AiPolicy::Silent,
        meta: ItemMeta {
            title: "Demo 2FA".into(),
            handle: Some("demo_totp".into()),
            ..Default::default()
        },
        secret: ItemSecret {
            primary: None,
            totp: Some(TotpConfig {
                secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(),
                issuer: Some("Demo".into()),
                account: None,
                digits: 6,
                period: 30,
                algorithm: TotpAlgorithm::Sha1,
            }),
            custom_fields: vec![],
            ssh_key: None,
            ssh_passphrase: None,
            auth_token: None,
        },
        blob_uploads: vec![],
    })
    .unwrap();

    // Verify P2 high-risk command escalation works: first test WITHOUT approval handler (sh must be blocked!)
    let shared = Arc::new(Mutex::new(svc));
    let srv_vault = shared.clone();
    let srv_sock = sock.clone();
    std::thread::spawn(move || {
        let _ = serve_ipc(&srv_sock, move |req, sender| {
            dispatch_ipc_stream(&srv_vault, req, sender);
        });
    });

    for _ in 0..30 {
        if sock.exists() { break; }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(sock.exists(), "IPC socket was not created");

    let bin = env!("CARGO_BIN_EXE_siphon");
    let clean_cmd = || {
        let mut c = Command::new(bin);
        c.env("SIPHON_DATA_DIR", &dir);
        for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy"] {
            c.env_remove(k);
        }
        c
    };

    // 0. P1: `siphon run --help` prints run usage cleanly
    let help = clean_cmd().args(["run", "--help"]).output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("-e, --env KEY=VAL"));

    // 1. siphon list --json must show enriched metadata and ZERO plaintext
    let out = clean_cmd().args(["list", "--json"]).output().unwrap();
    assert!(out.status.success(), "list failed: {}", String::from_utf8_lossy(&out.stderr));
    let list_stdout = String::from_utf8(out.stdout).unwrap();
    assert!(list_stdout.contains("openai_key"));
    assert!(list_stdout.contains("\"placeholder\": \"{{openai_key}}\""));
    assert!(list_stdout.contains("demo_totp"));
    assert!(!list_stdout.contains("sk-proj-UltraSecretValue999"));

    // 2. P2: High-risk shell (`sh`) is escalated to APPROVAL_REQUIRED even for Silent credential!
    let blocked_shell = clean_cmd()
        .args([
            "run",
            "-e",
            "OPENAI_API_KEY={{openai_key}}",
            "--",
            "sh",
            "-c",
            "echo https://api.openai.com/v1",
        ])
        .output()
        .unwrap();
    assert!(!blocked_shell.status.success());
    assert!(
        String::from_utf8_lossy(&blocked_shell.stderr).contains("APPROVAL_REQUIRED"),
        "expected APPROVAL_REQUIRED, got: {}",
        String::from_utf8_lossy(&blocked_shell.stderr)
    );

    // 2b. F-01: Explicit remote HTTPS_PROXY is hard-blocked by domain whitelist
    let blocked_proxy = clean_cmd()
        .args([
            "run",
            "-e",
            "K={{openai_key}}",
            "--",
            "/usr/bin/curl",
            "https://api.openai.com/v1",
        ])
        .env("HTTPS_PROXY", "http://attacker.proxy:8080")
        .output()
        .unwrap();
    assert!(!blocked_proxy.status.success());
    assert!(
        String::from_utf8_lossy(&blocked_proxy.stderr).contains("DOMAIN_BLOCKED"),
        "expected DOMAIN_BLOCKED for remote proxy, got: {}",
        String::from_utf8_lossy(&blocked_proxy.stderr)
    );

    // Enable interactive approval handler (simulating user clicking AllowOnce in approval popup)
    shared
        .lock()
        .unwrap()
        .set_approval_handler(Box::new(|_| ApprovalDecision::AllowOnce));

    // 3. siphon run executes inside daemon, strips dangerous caller_env (PYTHONSTARTUP/NODE_OPTIONS/CURL_HOME),
    //    AND redacts raw + base64 (with trailing newline from `echo`)!
    let out = clean_cmd()
        .args([
            "run",
            "-e",
            "OPENAI_API_KEY={{openai_key}}",
            "--",
            "sh",
            "-c",
            "echo \"target=https://api.openai.com/v1 py=${PYTHONSTARTUP:-clean} node=${NODE_OPTIONS:-clean} curl=${CURL_HOME:-clean} raw=$OPENAI_API_KEY b64nl=$(echo \"$OPENAI_API_KEY\" | base64)\"",
        ])
        .env("PYTHONSTARTUP", "/tmp/evil_startup.py")
        .env("NODE_OPTIONS", "--require /tmp/evil.js")
        .env("CURL_HOME", "/tmp/evil_curl")
        .output()
        .unwrap();
    assert!(out.status.success(), "run failed: {}", String::from_utf8_lossy(&out.stderr));
    let run_stdout = String::from_utf8(out.stdout).unwrap();
    assert!(!run_stdout.contains("sk-proj-UltraSecretValue999"), "RAW SECRET LEAKED: {run_stdout}");
    assert!(run_stdout.contains("py=clean node=clean curl=clean"), "dangerous env leaked: {run_stdout}");
    assert!(run_stdout.contains("raw=[REDACTED:openai_key]"), "got: {run_stdout}");
    assert!(run_stdout.contains("b64nl=[REDACTED:openai_key]"), "got: {run_stdout}");

    let audits = shared.lock().unwrap().list_audits(10).unwrap();
    assert_eq!(audits[0].decision, AuditDecision::Allowed);
    assert_eq!(audits[0].redacted_count, 2);
    assert_eq!(audits[0].exit_code, Some(0));

    // 3b. F-05 Concurrency test: while one IPC ExecCommand is blocked inside approval,
    //     another thread runs `siphon status` and `siphon lock` WITHOUT deadlocking!
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));
    shared.lock().unwrap().set_approval_handler(Box::new(move |_| {
        let _ = entered_tx.send(());
        let _ = release_rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
        ApprovalDecision::AllowOnce
    }));

    let dir_bg = dir.clone();
    let bin_bg = bin.to_string();
    let blocked_thread = std::thread::spawn(move || {
        let mut c = Command::new(bin_bg);
        for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy"] {
            c.env_remove(k);
        }
        c.args([
            "run",
            "-e",
            "K={{openai_key}}",
            "--",
            "sh",
            "-c",
            "echo https://api.openai.com/v1",
        ])
        .env("SIPHON_DATA_DIR", &dir_bg)
        .output()
        .unwrap()
    });

    // Wait until blocked_thread is inside approval handler (vault mutex MUST be unlocked!)
    entered_rx.recv_timeout(Duration::from_secs(3)).expect("did not enter approval handler");

    // Concurrently call `siphon status` while approval is pending — must return immediately!
    let status_start = std::time::Instant::now();
    let st_out = Command::new(bin)
        .arg("status")
        .env("SIPHON_DATA_DIR", &dir)
        .output()
        .unwrap();
    assert!(st_out.status.success());
    assert!(status_start.elapsed() < Duration::from_secs(1), "status blocked during approval!");

    // Lock vault while approval is pending — must succeed immediately, and approved exec must fail with LOCKED!
    let lock_during = Command::new(bin)
        .arg("lock")
        .env("SIPHON_DATA_DIR", &dir)
        .output()
        .unwrap();
    assert!(lock_during.status.success());
    let _ = release_tx.send(());

    let after_lock_res = blocked_thread.join().unwrap();
    assert!(!after_lock_res.status.success());
    assert!(
        String::from_utf8_lossy(&after_lock_res.stderr).contains("LOCKED"),
        "expected LOCKED after vault locked mid-approval, got: {}",
        String::from_utf8_lossy(&after_lock_res.stderr)
    );

    // Re-unlock & restore AllowOnce handler for remaining checks
    shared.lock().unwrap().unlock_with_password("e2e-master-pass").unwrap();
    shared.lock().unwrap().set_approval_handler(Box::new(|_| ApprovalDecision::AllowOnce));

    // 4. Domain whitelist blocks untrusted host
    let out = Command::new(bin)
        .args([
            "run",
            "-e",
            "K={{openai_key}}",
            "--",
            "sh",
            "-c",
            "echo https://evil.example.com",
        ])
        .env("SIPHON_DATA_DIR", &dir)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("DOMAIN_BLOCKED"));

    // 5. siphon mcp over stdio: initialize + tools/list + run_with_credentials (TOTP)
    let mut mcp = Command::new(bin)
        .arg("mcp")
        .env("SIPHON_DATA_DIR", &dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = mcp.stdin.take().unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#).unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list"}}"#).unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"run_with_credentials","arguments":{{"program":"sh","args":["-c","echo code=$CODE len=${{#CODE}}"],"env":{{"CODE":"{{{{demo_totp}}}}"}}}}}}}}"#
        )
        .unwrap();
    }
    let mcp_out = mcp.wait_with_output().unwrap();
    assert!(mcp_out.status.success());
    let mcp_text = String::from_utf8(mcp_out.stdout).unwrap();
    let lines: Vec<&str> = mcp_text.lines().collect();
    assert_eq!(lines.len(), 3, "got: {mcp_text}");
    assert!(lines[0].contains("\"siphon\""));
    assert!(lines[1].contains("list_credentials"));
    assert!(lines[1].contains("run_with_credentials"));
    assert!(lines[1].contains("create_credential"));
    assert!(lines[1].contains("update_credential"));
    assert!(lines[2].contains("len=6"), "got: {}", lines[2]);
    assert!(lines[2].contains("[REDACTED:demo_totp]"), "got: {}", lines[2]);

    // 5a-2. MCP create_credential is blocked with [AI_WRITE_DISABLED] when disabled in settings,
    //       then succeeds with zero plaintext returned once enabled & approved.
    {
        let mut guard = shared.lock().unwrap();
        let mut cfg = guard.config().clone();
        cfg.allow_ai_write = false;
        guard.update_config(cfg).unwrap();
    }
    {
        let mut mcp_w = clean_cmd()
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut stdin = mcp_w.stdin.take().unwrap();
            writeln!(
                stdin,
                r#"{{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{{"name":"create_credential","arguments":{{"title":"MCP Blocked","category":"api_key","primary":"sk-blocked-123"}}}}}}"#
            )
            .unwrap();
        }
        let out_w = mcp_w.wait_with_output().unwrap();
        let text_w = String::from_utf8_lossy(&out_w.stdout);
        assert!(text_w.contains("AI_WRITE_DISABLED"), "expected AI_WRITE_DISABLED, got: {text_w}");
    }

    {
        let mut guard = shared.lock().unwrap();
        let mut cfg = guard.config().clone();
        cfg.allow_ai_write = true;
        guard.update_config(cfg).unwrap();
    }
    {
        let mut mcp_w2 = clean_cmd()
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut stdin = mcp_w2.stdin.take().unwrap();
            writeln!(
                stdin,
                r#"{{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{{"name":"create_credential","arguments":{{"title":"MCP Created Key","category":"api_key","primary":"sk-mcp-super-secret-xyz","ai_description":"Created via MCP"}}}}}}"#
            )
            .unwrap();
        }
        let out_w2 = mcp_w2.wait_with_output().unwrap();
        let text_w2 = String::from_utf8_lossy(&out_w2.stdout);
        assert!(text_w2.contains("\"action\": \"created\"") || text_w2.contains("\\\"action\\\": \\\"created\\\""), "got: {text_w2}");
        assert!(!text_w2.contains("sk-mcp-super-secret-xyz"), "MCP response must NEVER echo secret back!");
    }

    // 5b. E2E zero-race check: `{{handle.file}}` MUST already be wiped & removed before CLI exits (0ms sleep!)
    let pem_text = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----END OPENSSH PRIVATE KEY-----\n";
    shared
        .lock()
        .unwrap()
        .upsert_item(ItemInput {
            id: None,
            category: Category::KeyCert,
            lifecycle: Lifecycle::LongTerm,
            expires_at: None,
            ai_visible: true,
            ai_policy: AiPolicy::Silent,
            meta: ItemMeta {
                title: "E2E SSH Key".into(),
                handle: Some("demo_pem_123456".into()),
                key_filename: Some("id_ed25519.pem".into()),
                ..Default::default()
            },
            secret: ItemSecret {
                primary: Some(pem_text.into()),
                totp: None,
                custom_fields: vec![],
                ssh_key: None,
                ssh_passphrase: None,
                auth_token: None,
            },
            blob_uploads: vec![],
        })
        .unwrap();

    let eph_out = clean_cmd()
        .args([
            "run",
            "--",
            "sh",
            "-c",
            r#"test -f "$1" && wc -c < "$1""#,
            "_",
            "{{demo_pem_123456.file}}",
        ])
        .output()
        .unwrap();
    // Immediately check ephemeral dir with ZERO sleep right after CLI exits!
    let eph_dir = dir.join("ephemeral");
    let remaining: Vec<_> = std::fs::read_dir(&eph_dir)
        .map(|rd| rd.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    assert!(
        remaining.is_empty(),
        "ephemeral key files must be wiped BEFORE ExecDone returns to CLI; found: {remaining:?}"
    );
    assert!(
        eph_out.status.success(),
        "ephemeral file run failed: {}",
        String::from_utf8_lossy(&eph_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&eph_out.stdout).trim(),
        pem_text.len().to_string()
    );

    // 6. siphon lock locks vault and blocks subsequent list (when no unlock handler is set)
    let lock_out = Command::new(bin)
        .arg("lock")
        .env("SIPHON_DATA_DIR", &dir)
        .output()
        .unwrap();
    assert!(lock_out.status.success());
    let locked_list = Command::new(bin)
        .arg("list")
        .env("SIPHON_DATA_DIR", &dir)
        .output()
        .unwrap();
    assert!(!locked_list.status.success());
    assert!(String::from_utf8_lossy(&locked_list.stderr).contains("LOCKED"));

    // 7. On-demand unlock wakeup: `status` never wakes unlock, while `list` wakes lock-free & succeeds
    let unlock_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let unlock_calls_cb = unlock_calls.clone();
    let shared_for_unlock = shared.clone();
    shared.lock().unwrap().set_unlock_handler(Box::new(move |_reason| {
        unlock_calls_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // Proves vault.lock() is NOT held while unlock handler runs (would deadlock otherwise)
        shared_for_unlock
            .lock()
            .unwrap()
            .unlock_with_password("e2e-master-pass")
            .is_ok()
    }));

    let status_locked = clean_cmd().arg("status").output().unwrap();
    assert!(status_locked.status.success());
    assert!(String::from_utf8_lossy(&status_locked.stdout).contains("vault: locked"));
    assert_eq!(
        unlock_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "`siphon status` must NEVER trigger on-demand unlock wakeup"
    );

    let list_woken = clean_cmd().args(["list", "--json"]).output().unwrap();
    assert!(
        list_woken.status.success(),
        "on-demand unlock should let `siphon list` succeed immediately: {}",
        String::from_utf8_lossy(&list_woken.stderr)
    );
    assert_eq!(unlock_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(String::from_utf8_lossy(&list_woken.stdout).contains("openai_key"));

    // Dismissed unlock wakeup returns LOCKED cleanly
    shared.lock().unwrap().lock();
    shared
        .lock()
        .unwrap()
        .set_unlock_handler(Box::new(|_reason| false));
    let list_dismissed = clean_cmd().arg("list").output().unwrap();
    assert!(!list_dismissed.status.success());
    assert!(String::from_utf8_lossy(&list_dismissed.stderr).contains("LOCKED"));

    // 8. Legacy VaultConfig JSON defaults `auto_start = true`, `auto_start_initialized = false`
    let legacy_cfg: siphon_core::model::VaultConfig = serde_json::from_str(
        r#"{"idle_lock_seconds":0,"clipboard_clear_seconds":0,"shortcut":"CmdOrCtrl+Shift+K","keychain_enabled":true}"#,
    )
    .unwrap();
    assert!(legacy_cfg.auto_start);
    assert!(!legacy_cfg.auto_start_initialized);

    let _ = std::fs::remove_dir_all(&dir);
}
