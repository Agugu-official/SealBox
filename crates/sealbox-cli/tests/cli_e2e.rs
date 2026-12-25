use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestWorkspace {
    dir: PathBuf,
}

impl TestWorkspace {
    fn new(label: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "sealbox_cli_e2e_{label}_{}_{nanos:x}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create test workspace");
        Self { dir }
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TestWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn native_7z_dll() -> Option<PathBuf> {
    let p = workspace_root().join("build/native/win-x64/7z.dll");
    p.is_file().then_some(p)
}

fn native_console_sfx() -> Option<PathBuf> {
    let p = workspace_root().join("build/native/win-x64/7zCon.sfx");
    p.is_file().then_some(p)
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sealbox"))
        .args(args)
        .output()
        .expect("spawn sealbox CLI")
}

fn run_cli_with_lib(lib: &Path, args: &[&str]) -> Output {
    let lib_str = lib.to_string_lossy().into_owned();
    let mut full_args = vec!["--sevenzip-lib", lib_str.as_str()];
    full_args.extend_from_slice(args);
    Command::new(env!("CARGO_BIN_EXE_sealbox"))
        .args(&full_args)
        .output()
        .expect("spawn sealbox CLI with 7z lib")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Minimal valid 1x1 red PNG image bytes (no external encoder crate needed in CLI tests).
fn tiny_1x1_png() -> Vec<u8> {
    // Valid 1x1 RGB PNG (IHDR + IDAT + IEND with verified CRCs).
    vec![
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, // PNG signature
        0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, // IHDR len + type
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, // 1x1
        0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53, 0xDE, // RGB, CRC
        0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, // IDAT len + type
        0x08, 0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, // zlib data
        0x18, 0xDD, 0x8D, 0xB0, // IDAT CRC
        0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, // IEND
        0xAE, 0x42, 0x60, 0x82, // IEND CRC
    ]
}

fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.max(1);
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let val = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        out.push((val >> 56) as u8);
    }
    out
}

#[test]
fn cli_hash_all_manifest_and_verify() {
    let ws = TestWorkspace::new("hash");
    let f1 = ws.path().join("alpha.txt");
    let f2 = ws.path().join("beta.bin");
    fs::write(&f1, b"abc").unwrap();
    fs::write(&f2, b"123456789").unwrap();

    // --algo all prints all 9 digests including exact NIST / 7-Zip vectors
    let out = run_cli(&["hash", f1.to_str().unwrap(), "--algo", "all"]);
    assert!(out.status.success(), "stderr: {}", stderr_str(&out));
    let text = stdout_str(&out);
    assert!(text.contains("352441c2"), "missing CRC32: {text}");
    assert!(text.contains("2cd8094a1a277627"), "missing CRC64: {text}");
    assert!(
        text.contains("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        "missing SHA-256: {text}"
    );
    assert!(
        text.contains("6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"),
        "missing BLAKE3: {text}"
    );

    // Generate manifest & verify OK
    let manifest = ws.path().join("checksums.sha256");
    let out = run_cli(&[
        "hash",
        f1.to_str().unwrap(),
        f2.to_str().unwrap(),
        "--algo",
        "sha256",
        "--manifest",
        manifest.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr_str(&out));
    assert!(manifest.is_file());

    let verify_ok = run_cli(&["hash", "--verify", manifest.to_str().unwrap()]);
    assert!(
        verify_ok.status.success(),
        "stdout: {}\nstderr: {}",
        stdout_str(&verify_ok),
        stderr_str(&verify_ok)
    );
    assert!(stdout_str(&verify_ok).contains("2 ok, 0 mismatch"));

    // Corrupt beta.bin -> verify fails with MISMATCH
    fs::write(&f2, b"tampered!").unwrap();
    let verify_bad = run_cli(&["hash", "--verify", manifest.to_str().unwrap()]);
    assert!(!verify_bad.status.success());
    assert!(stdout_str(&verify_bad).contains("MISMATCH"));
}

#[test]
fn cli_par2_create_verify_damage_and_repair() {
    let ws = TestWorkspace::new("par2");
    let data_path = ws.path().join("archive.bin");
    let original: Vec<u8> = (0..16_384).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect();
    fs::write(&data_path, &original).unwrap();

    let par2_index = ws.path().join("archive.bin.par2");
    let out = run_cli(&[
        "par2",
        "create",
        data_path.to_str().unwrap(),
        "--redundancy",
        "25",
        "--slice-size",
        "1024",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr_str(&out));
    assert!(par2_index.is_file());

    let verify_clean = run_cli(&["par2", "verify", par2_index.to_str().unwrap()]);
    assert!(
        verify_clean.status.success(),
        "stderr: {}",
        stderr_str(&verify_clean)
    );
    assert!(stdout_str(&verify_clean).contains("All Intact: true"));

    // Corrupt two slices inside archive.bin
    let mut damaged = original.clone();
    damaged[100] ^= 0xFF;
    damaged[3500] ^= 0xAA;
    fs::write(&data_path, &damaged).unwrap();

    let verify_damaged = run_cli(&["par2", "verify", par2_index.to_str().unwrap()]);
    assert!(!verify_damaged.status.success());
    let dmg_out = stdout_str(&verify_damaged);
    assert!(dmg_out.contains("DAMAGED"), "output: {dmg_out}");
    assert!(dmg_out.contains("Repairable: true"), "output: {dmg_out}");

    let repair_out = run_cli(&["par2", "repair", par2_index.to_str().unwrap()]);
    assert!(
        repair_out.status.success(),
        "stderr: {}",
        stderr_str(&repair_out)
    );
    assert!(stdout_str(&repair_out).contains("verified=true"));
    assert_eq!(fs::read(&data_path).unwrap(), original);
}

#[test]
fn cli_vault_add_list_delete_sync_and_keygen() {
    let ws = TestWorkspace::new("vault");
    let vault_a = ws.path().join("a.sbvault");
    let vault_b = ws.path().join("b.sbvault");
    let remote_dir = ws.path().join("cloud_sync");
    let key_path = ws.path().join("my_2fa.key");

    // Keygen works without --path / --master-password
    let kg = run_cli(&[
        "vault",
        "keygen",
        "--output",
        key_path.to_str().unwrap(),
        "--bytes",
        "128",
    ]);
    assert!(kg.status.success(), "stderr: {}", stderr_str(&kg));
    assert_eq!(fs::metadata(&key_path).unwrap().len(), 128);
    let kg_out = stdout_str(&kg);
    assert!(kg_out.contains("Keyfile fingerprint:"), "stdout: {kg_out}");
    let expected_fp = sealbox_core::keyfile::fingerprint_keyfile(&key_path).unwrap();
    let raw_kf_hash = sealbox_core::keyfile::hash_keyfile_streaming(&key_path).unwrap();
    let raw_kf_hash_hex: String = raw_kf_hash.iter().map(|b| format!("{b:02x}")).collect();
    assert!(
        kg_out.contains(&expected_fp),
        "keygen stdout must print one-way public fingerprint: {kg_out}"
    );
    assert!(
        !kg_out.contains(&raw_kf_hash_hex),
        "keygen stdout must NEVER print raw SHA-256(keyfile) secret salt!"
    );

    // Keygen refuses to overwrite existing file
    let kg_dup = run_cli(&[
        "vault",
        "keygen",
        "--output",
        key_path.to_str().unwrap(),
        "--bytes",
        "128",
    ]);
    assert!(!kg_dup.status.success());

    // Add two entries to vault A
    let secret_1 = "SuperSecret_Vault_Entry_#1";
    let add1 = run_cli(&[
        "vault",
        "--path",
        vault_a.to_str().unwrap(),
        "--master-password",
        "MasterPass!2026",
        "add",
        "entry-one",
        secret_1,
        "--priority",
        "5",
        "--tag",
        "work",
    ]);
    assert!(add1.status.success(), "stderr: {}", stderr_str(&add1));

    let add2 = run_cli(&[
        "vault",
        "--path",
        vault_a.to_str().unwrap(),
        "--master-password",
        "MasterPass!2026",
        "add",
        "entry-two",
        "SecondSecret_#2",
    ]);
    assert!(add2.status.success(), "stderr: {}", stderr_str(&add2));

    // List never exposes plaintext secrets
    let list_a = run_cli(&[
        "vault",
        "--path",
        vault_a.to_str().unwrap(),
        "--master-password",
        "MasterPass!2026",
        "list",
    ]);
    assert!(list_a.status.success(), "stderr: {}", stderr_str(&list_a));
    let list_out = stdout_str(&list_a);
    assert!(list_out.contains("entry-one"));
    assert!(list_out.contains("entry-two"));
    assert!(!list_out.contains(secret_1), "secret leaked in vault list!");

    // Delete entry #1
    let del1 = run_cli(&[
        "vault",
        "--path",
        vault_a.to_str().unwrap(),
        "--master-password",
        "MasterPass!2026",
        "delete",
        "--id",
        "1",
    ]);
    assert!(del1.status.success(), "stderr: {}", stderr_str(&del1));

    // Sync vault A -> cloud_sync (as shared.sbvault), then sync vault B <- cloud_sync
    let sync_a = run_cli(&[
        "vault",
        "--path",
        vault_a.to_str().unwrap(),
        "--master-password",
        "MasterPass!2026",
        "sync",
        "--remote-dir",
        remote_dir.to_str().unwrap(),
        "--remote-name",
        "shared.sbvault",
    ]);
    assert!(sync_a.status.success(), "stderr: {}", stderr_str(&sync_a));

    let sync_b = run_cli(&[
        "vault",
        "--path",
        vault_b.to_str().unwrap(),
        "--master-password",
        "MasterPass!2026",
        "sync",
        "--remote-dir",
        remote_dir.to_str().unwrap(),
        "--remote-name",
        "shared.sbvault",
    ]);
    assert!(sync_b.status.success(), "stderr: {}", stderr_str(&sync_b));

    let list_b = run_cli(&[
        "vault",
        "--path",
        vault_b.to_str().unwrap(),
        "--master-password",
        "MasterPass!2026",
        "list",
    ]);
    assert!(list_b.status.success());
    let list_b_out = stdout_str(&list_b);
    assert!(!list_b_out.contains("entry-one"), "tombstone must propagate");
    assert!(list_b_out.contains("entry-two"));
}

#[test]
fn cli_presets_list_and_export_scripts() {
    let list = run_cli(&["presets"]);
    assert!(list.status.success(), "stderr: {}", stderr_str(&list));
    let out = stdout_str(&list);
    for id in [
        "balanced-7z",
        "ultra-7z-lzma2",
        "fast-zstd",
        "universal-zip",
        "store-only",
    ] {
        assert!(out.contains(id), "missing preset {id}: {out}");
    }

    let ps = run_cli(&[
        "presets",
        "export-script",
        "--preset",
        "fast-zstd",
        "--shell",
        "powershell",
        "--output",
        "my archive.7z",
        "my folder",
    ]);
    assert!(ps.status.success(), "stderr: {}", stderr_str(&ps));
    let ps_out = stdout_str(&ps);
    assert!(ps_out.contains("sealbox compress"));
    assert!(ps_out.contains("'my archive.7z'"));
    assert!(ps_out.contains("--method zstd"));
    assert!(ps_out.contains("--high-speed"));

    let sh = run_cli(&[
        "presets",
        "export-script",
        "--preset",
        "universal-zip",
        "--shell",
        "bash",
        "--output",
        "out.zip",
        "dir with spaces",
        "--auth-placeholder",
    ]);
    assert!(sh.status.success(), "stderr: {}", stderr_str(&sh));
    let sh_out = stdout_str(&sh);
    assert!(sh_out.contains("'dir with spaces'"));
    assert!(sh_out.contains("--format zip"));
    assert!(sh_out.contains("<PASSWORD>"));
}

#[test]
fn cli_e2e_engine_full_stage2_workflow() {
    let Some(lib) = native_7z_dll() else {
        eprintln!("Skipping engine CLI E2E: build/native/win-x64/7z.dll not found");
        return;
    };

    let ws = TestWorkspace::new("engine_stage2");
    let src = ws.path().join("project");
    fs::create_dir_all(&src).unwrap();

    let readme_txt = "Hello SealBox Stage 2 CLI!\nLine 2 of previewable text.\n".repeat(40);
    let png_bytes = tiny_1x1_png();
    let random_bin = pseudo_random_bytes(8192, 0xCAFE_BABE);

    fs::write(src.join("readme.txt"), &readme_txt).unwrap();
    fs::write(src.join("pixel.png"), &png_bytes).unwrap();
    fs::write(src.join("random.bin"), &random_bin).unwrap();
    fs::write(src.join(".DS_Store"), b"mac junk").unwrap();
    fs::write(src.join("Thumbs.db"), b"win junk").unwrap();
    fs::write(src.join("ignored.log"), b"gitignored log").unwrap();
    fs::write(src.join("skip.bak"), b"excluded by glob").unwrap();
    fs::write(src.join(".gitignore"), "*.log\n").unwrap();

    // Generate 2FA keyfile
    let keyfile = ws.path().join("cli_2fa.key");
    let kg = run_cli(&[
        "vault",
        "keygen",
        "--output",
        keyfile.to_str().unwrap(),
        "--bytes",
        "64",
    ]);
    assert!(kg.status.success());

    // 1. Compress ZIP with 2FA keyfile, AES256, comment, filters, high-speed mode
    let zip_path = ws.path().join("bundle.zip");
    let comp = run_cli_with_lib(
        &lib,
        &[
            "compress",
            zip_path.to_str().unwrap(),
            src.to_str().unwrap(),
            "--format",
            "zip",
            "--zip-encryption",
            "AES256",
            "--password",
            "UserPass123",
            "--keyfile",
            keyfile.to_str().unwrap(),
            "--comment",
            "Stage2 CLI Comment",
            "--high-speed",
            "--respect-gitignore",
            "--exclude",
            "*.bak",
        ],
    );
    assert!(
        comp.status.success(),
        "compress failed:\nstdout: {}\nstderr: {}",
        stdout_str(&comp),
        stderr_str(&comp)
    );
    assert!(stdout_str(&comp).contains("High-speed mode:"));

    // 2. Inspect displays archive comment & Zip-Bomb risk assessment
    let insp = run_cli_with_lib(
        &lib,
        &[
            "inspect",
            zip_path.to_str().unwrap(),
            "--password",
            "UserPass123",
            "--keyfile",
            keyfile.to_str().unwrap(),
        ],
    );
    assert!(insp.status.success(), "stderr: {}", stderr_str(&insp));
    let insp_out = stdout_str(&insp);
    assert!(insp_out.contains("Comment: Stage2 CLI Comment"), "{insp_out}");
    assert!(insp_out.contains("Zip-Bomb Risk: Safe"), "{insp_out}");

    // 3. List with --detect-codepage & verify filtered files are absent
    let lst = run_cli_with_lib(
        &lib,
        &[
            "list",
            zip_path.to_str().unwrap(),
            "--password",
            "UserPass123",
            "--keyfile",
            keyfile.to_str().unwrap(),
            "--codepage",
            "utf8",
            "--detect-codepage",
        ],
    );
    assert!(lst.status.success(), "stderr: {}", stderr_str(&lst));
    let lst_out = stdout_str(&lst);
    assert!(lst_out.contains("Detected codepage candidates:"));
    assert!(lst_out.contains("readme.txt"));
    assert!(lst_out.contains("pixel.png"));
    assert!(!lst_out.contains(".DS_Store"));
    assert!(!lst_out.contains("Thumbs.db"));
    assert!(!lst_out.contains("ignored.log"));
    assert!(!lst_out.contains("skip.bak"));

    // 4. Test zero-disk integrity with 2FA (passes) and wrong password (fails)
    let test_ok = run_cli_with_lib(
        &lib,
        &[
            "test",
            zip_path.to_str().unwrap(),
            "--password",
            "UserPass123",
            "--keyfile",
            keyfile.to_str().unwrap(),
        ],
    );
    assert!(test_ok.status.success(), "stderr: {}", stderr_str(&test_ok));
    assert!(stdout_str(&test_ok).contains("OK:"));

    let test_bad = run_cli_with_lib(
        &lib,
        &[
            "test",
            zip_path.to_str().unwrap(),
            "--password",
            "UserPass123",
        ],
    );
    assert!(!test_bad.status.success(), "missing keyfile must fail test");

    // 5. Extract with --max-bytes too small must reject before writing
    let blocked_out = ws.path().join("blocked");
    let ext_blocked = run_cli_with_lib(
        &lib,
        &[
            "extract",
            zip_path.to_str().unwrap(),
            "--output",
            blocked_out.to_str().unwrap(),
            "--password",
            "UserPass123",
            "--keyfile",
            keyfile.to_str().unwrap(),
            "--max-bytes",
            "16",
        ],
    );
    assert!(!ext_blocked.status.success());
    assert!(stderr_str(&ext_blocked).contains("size limit exceeded"));

    // 6. Smart Extract with 2FA keyfile + generous --max-bytes
    let smart_out = ws.path().join("smart_out");
    let ext_ok = run_cli_with_lib(
        &lib,
        &[
            "extract",
            zip_path.to_str().unwrap(),
            "--output",
            smart_out.to_str().unwrap(),
            "--password",
            "UserPass123",
            "--keyfile",
            keyfile.to_str().unwrap(),
            "--smart",
            "--max-bytes",
            "1048576",
        ],
    );
    assert!(ext_ok.status.success(), "stderr: {}", stderr_str(&ext_ok));
    assert_eq!(
        fs::read_to_string(smart_out.join("project/readme.txt")).unwrap(),
        readme_txt
    );
    assert_eq!(
        fs::read(smart_out.join("project/pixel.png")).unwrap(),
        png_bytes
    );

    // 7. In-RAM Preview: text, hex, and image dimensions
    let plain_zip = ws.path().join("preview_pack.zip");
    let p_comp = run_cli_with_lib(
        &lib,
        &[
            "compress",
            plain_zip.to_str().unwrap(),
            src.join("readme.txt").to_str().unwrap(),
            src.join("pixel.png").to_str().unwrap(),
            "--format",
            "zip",
        ],
    );
    assert!(p_comp.status.success(), "stderr: {}", stderr_str(&p_comp));

    // Entry 0: readme.txt (Text preview & Hex preview)
    let prev_txt = run_cli_with_lib(
        &lib,
        &[
            "preview",
            plain_zip.to_str().unwrap(),
            "--index",
            "0",
            "--codepage",
            "utf8",
            "--max-bytes",
            "4096",
        ],
    );
    assert!(
        prev_txt.status.success(),
        "stderr: {}",
        stderr_str(&prev_txt)
    );
    let prev_txt_out = stdout_str(&prev_txt);
    assert!(prev_txt_out.contains("[Text,"), "{prev_txt_out}");
    assert!(
        prev_txt_out.contains("Hello SealBox Stage 2 CLI!"),
        "{prev_txt_out}"
    );

    let prev_hex = run_cli_with_lib(
        &lib,
        &[
            "preview",
            plain_zip.to_str().unwrap(),
            "--index",
            "0",
            "--hex",
            "--max-bytes",
            "4096",
        ],
    );
    assert!(prev_hex.status.success(), "stderr: {}", stderr_str(&prev_hex));
    assert!(stdout_str(&prev_hex).contains("00000000  48 65 6C 6C 6F"));

    // Oversized entry rejected cleanly by --max-bytes RAM cap
    let prev_cap = run_cli_with_lib(
        &lib,
        &[
            "preview",
            plain_zip.to_str().unwrap(),
            "--index",
            "0",
            "--hex",
            "--max-bytes",
            "32",
        ],
    );
    assert!(!prev_cap.status.success());
    assert!(stderr_str(&prev_cap).contains("size limit exceeded"));

    // Entry 1: pixel.png (Image dimensions decoded strictly in RAM)
    let prev_img = run_cli_with_lib(
        &lib,
        &["preview", plain_zip.to_str().unwrap(), "--index", "1"],
    );
    assert!(prev_img.status.success(), "stderr: {}", stderr_str(&prev_img));
    let prev_img_out = stdout_str(&prev_img);
    assert!(prev_img_out.contains("[Image]"), "{prev_img_out}");
    assert!(prev_img_out.contains("Format: PNG"), "{prev_img_out}");
    assert!(prev_img_out.contains("Dimensions: 1x1"), "{prev_img_out}");

    // 8. In-place Update: add, rename, delete
    let extra = ws.path().join("added.txt");
    fs::write(&extra, b"newly added via cli update").unwrap();
    let upd = run_cli_with_lib(
        &lib,
        &[
            "update",
            plain_zip.to_str().unwrap(),
            "--add",
            extra.to_str().unwrap(),
            "--rename",
            "0=docs/readme_v2.txt",
            "--delete-index",
            "1",
        ],
    );
    assert!(upd.status.success(), "stderr: {}", stderr_str(&upd));

    let lst_after = run_cli_with_lib(&lib, &["list", plain_zip.to_str().unwrap()]);
    assert!(lst_after.status.success());
    let lst_after_out = stdout_str(&lst_after);
    assert!(lst_after_out.contains("docs/readme_v2.txt"), "{lst_after_out}");
    assert!(lst_after_out.contains("added.txt"), "{lst_after_out}");
    assert!(!lst_after_out.contains("pixel.png"), "{lst_after_out}");

    // 9. Batch Convert zip -> 7z (keeping original)
    let conv_dir = ws.path().join("converted");
    let conv = run_cli_with_lib(
        &lib,
        &[
            "convert",
            plain_zip.to_str().unwrap(),
            "--output-dir",
            conv_dir.to_str().unwrap(),
            "--format",
            "7z",
        ],
    );
    assert!(conv.status.success(), "stderr: {}", stderr_str(&conv));
    let converted_7z = conv_dir.join("preview_pack.7z");
    assert!(converted_7z.is_file());
    assert!(plain_zip.is_file());

    // 10. Diagnose healthy 7z & truncated 7z
    let diag_ok = run_cli(&["diagnose-7z", converted_7z.to_str().unwrap()]);
    assert!(diag_ok.status.success());
    assert!(stdout_str(&diag_ok).contains("Appears Truncated: false"));

    let trunc_7z = ws.path().join("truncated.7z");
    let orig_7z_bytes = fs::read(&converted_7z).unwrap();
    fs::write(&trunc_7z, &orig_7z_bytes[..orig_7z_bytes.len() - 10]).unwrap();
    let diag_bad = run_cli(&["diagnose-7z", trunc_7z.to_str().unwrap()]);
    assert!(diag_bad.status.success());
    assert!(stdout_str(&diag_bad).contains("Appears Truncated: true"));

    // 11. Repair damaged ZIP (chopped EOCD)
    let broken_zip = ws.path().join("broken.zip");
    let orig_zip_bytes = fs::read(&plain_zip).unwrap();
    fs::write(&broken_zip, &orig_zip_bytes[..orig_zip_bytes.len() - 18]).unwrap();
    let fixed_zip = ws.path().join("fixed.zip");
    let rep = run_cli(&[
        "repair",
        broken_zip.to_str().unwrap(),
        "--output",
        fixed_zip.to_str().unwrap(),
    ]);
    assert!(rep.status.success(), "stderr: {}", stderr_str(&rep));
    assert!(stdout_str(&rep).contains("Had Valid EOCD: false"));
    let test_fixed = run_cli_with_lib(&lib, &["test", fixed_zip.to_str().unwrap()]);
    assert!(
        test_fixed.status.success(),
        "repaired zip failed test: {}",
        stderr_str(&test_fixed)
    );

    // 12. Password Recovery (mask + quiet redaction + wordlist with --rules & checkpoint)
    let locked_zip = ws.path().join("locked_mask.zip");
    let lc = run_cli_with_lib(
        &lib,
        &[
            "compress",
            locked_zip.to_str().unwrap(),
            extra.to_str().unwrap(),
            "--format",
            "zip",
            "--zip-encryption",
            "ZipCrypto",
            "--password",
            "73",
        ],
    );
    assert!(lc.status.success(), "stderr: {}", stderr_str(&lc));

    let rec_norm = run_cli_with_lib(
        &lib,
        &[
            "recover",
            locked_zip.to_str().unwrap(),
            "--mask",
            "?d?d",
            "--threads",
            "2",
        ],
    );
    assert!(
        rec_norm.status.success(),
        "stderr: {}",
        stderr_str(&rec_norm)
    );
    // Child output is captured through a pipe, even when this test runs in a terminal.
    assert!(stdout_str(&rec_norm).contains("Recovered password: [REDACTED]"));
    assert!(!stdout_str(&rec_norm).contains("Recovered password: 73"));
    assert!(!stderr_str(&rec_norm).contains("Recovered password: 73"));

    let rec_quiet = run_cli_with_lib(
        &lib,
        &[
            "recover",
            locked_zip.to_str().unwrap(),
            "--mask",
            "?d?d",
            "--quiet",
        ],
    );
    assert!(rec_quiet.status.success());
    let q_out = stdout_str(&rec_quiet);
    let q_err = stderr_str(&rec_quiet);
    assert!(q_out.trim() == "Recovered password: [REDACTED]");
    assert!(q_err.is_empty(), "quiet mode wrote to stderr");

    let locked_dict = ws.path().join("locked_dict.zip");
    let ld = run_cli_with_lib(
        &lib,
        &[
            "compress",
            locked_dict.to_str().unwrap(),
            extra.to_str().unwrap(),
            "--format",
            "zip",
            "--zip-encryption",
            "ZipCrypto",
            "--password",
            "534lb0x", // leetspeak of "sealbox"
        ],
    );
    assert!(ld.status.success());
    let wordlist = ws.path().join("words.txt");
    fs::write(&wordlist, "alpha\nbeta\nsealbox\ngamma\n").unwrap();
    let cp_path = ws.path().join("recover.ckpt.json");
    let rec_dict = run_cli_with_lib(
        &lib,
        &[
            "recover",
            locked_dict.to_str().unwrap(),
            "--wordlist",
            wordlist.to_str().unwrap(),
            "--rules",
            "--checkpoint",
            cp_path.to_str().unwrap(),
        ],
    );
    assert!(
        rec_dict.status.success(),
        "stderr: {}",
        stderr_str(&rec_dict)
    );
    assert!(stdout_str(&rec_dict).trim() == "Recovered password: [REDACTED]");
    assert!(!stdout_str(&rec_dict).contains("534lb0x"));
    assert!(!stderr_str(&rec_dict).contains("534lb0x"));

    // 13. Compress with --preset, --volume-size, --dict-size, --word-size
    let split_7z = ws.path().join("split.7z");
    let big_file = ws.path().join("big.bin");
    fs::write(&big_file, pseudo_random_bytes(120 * 1024, 0x1234_5678)).unwrap();
    let sp = run_cli_with_lib(
        &lib,
        &[
            "compress",
            split_7z.to_str().unwrap(),
            big_file.to_str().unwrap(),
            "--preset",
            "fast-zstd",
            "--volume-size",
            "50000",
        ],
    );
    assert!(sp.status.success(), "stderr: {}", stderr_str(&sp));
    assert!(ws.path().join("split.7z.001").is_file());
    assert!(ws.path().join("split.7z.002").is_file());

    // 14. Compress with --sfx console (when built stub is present)
    if let Some(sfx_stub) = native_console_sfx() {
        let sfx_exe = ws.path().join("self_extract.exe");
        let sfx_res = run_cli_with_lib(
            &lib,
            &[
                "compress",
                sfx_exe.to_str().unwrap(),
                extra.to_str().unwrap(),
                "--sfx",
                "console",
                "--sfx-stub",
                sfx_stub.to_str().unwrap(),
            ],
        );
        assert!(
            sfx_res.status.success(),
            "SFX compress failed:\nstdout: {}\nstderr: {}",
            stdout_str(&sfx_res),
            stderr_str(&sfx_res)
        );
        assert!(stdout_str(&sfx_res).contains("verified=true"));
        assert!(sfx_exe.is_file());
    }
}

fn run_cli_with_lib_and_env(
    lib: &Path,
    args: &[&str],
    set_envs: &[(&str, &str)],
    remove_envs: &[&str],
) -> Output {
    let lib_str = lib.to_string_lossy().into_owned();
    let mut full_args = vec!["--sevenzip-lib", lib_str.as_str()];
    full_args.extend_from_slice(args);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sealbox"));
    cmd.args(&full_args);
    for key in remove_envs {
        cmd.env_remove(key);
    }
    for (k, v) in set_envs {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn sealbox CLI with env")
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

fn build_synthetic_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut cd = Vec::new();

    for &(name, data) in entries {
        let name_bytes = name.as_bytes();
        let lfh_offset = buf.len() as u32;
        let crc = crc32_ieee(data);
        let size = data.len() as u32;
        let flags: u16 = 0x0800; // EFS UTF-8 filename flag

        // Local File Header
        buf.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        buf.extend_from_slice(&20u16.to_le_bytes());
        buf.extend_from_slice(&flags.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes()); // Store
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&crc.to_le_bytes());
        buf.extend_from_slice(&size.to_le_bytes());
        buf.extend_from_slice(&size.to_le_bytes());
        buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(name_bytes);
        buf.extend_from_slice(data);

        // Central Directory Header
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&flags.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // Store
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&size.to_le_bytes());
        cd.extend_from_slice(&size.to_le_bytes());
        cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&lfh_offset.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }

    let cd_offset = buf.len() as u32;
    let cd_size = cd.len() as u32;
    buf.extend_from_slice(&cd);

    let count = entries.len() as u16;
    buf.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());
    buf.extend_from_slice(&cd_size.to_le_bytes());
    buf.extend_from_slice(&cd_offset.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());

    buf
}

#[test]
fn cli_e2e_extract_overwrite_skip_rename_and_overwrite() {
    let Some(lib) = native_7z_dll() else {
        eprintln!("Skipping engine CLI E2E: build/native/win-x64/7z.dll not found");
        return;
    };

    let ws = TestWorkspace::new("overwrite_modes");
    let src_dir = ws.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    let hello = src_dir.join("hello.txt");
    let other = src_dir.join("other.txt");
    fs::write(&hello, "NEW_CONTENT").unwrap();
    fs::write(&other, "OTHER_CONTENT").unwrap();

    for fmt in ["zip", "7z"] {
        let arc = ws.path().join(format!("pack.{fmt}"));
        let comp = run_cli_with_lib(
            &lib,
            &[
                "compress",
                arc.to_str().unwrap(),
                hello.to_str().unwrap(),
                other.to_str().unwrap(),
                "--format",
                fmt,
            ],
        );
        assert!(comp.status.success(), "stderr: {}", stderr_str(&comp));

        // 1. --overwrite skip preserves ORIGINAL and still extracts non-conflicting sibling
        let out_skip = ws.path().join(format!("out_skip_{fmt}"));
        fs::create_dir_all(&out_skip).unwrap();
        fs::write(out_skip.join("hello.txt"), "ORIGINAL_CONTENT").unwrap();
        let skip_res = run_cli_with_lib(
            &lib,
            &[
                "extract",
                arc.to_str().unwrap(),
                "--output",
                out_skip.to_str().unwrap(),
                "--overwrite",
                "skip",
            ],
        );
        assert!(
            skip_res.status.success(),
            "skip failed ({fmt}): {}",
            stderr_str(&skip_res)
        );
        assert_eq!(
            fs::read_to_string(out_skip.join("hello.txt")).unwrap(),
            "ORIGINAL_CONTENT"
        );
        assert_eq!(
            fs::read_to_string(out_skip.join("other.txt")).unwrap(),
            "OTHER_CONTENT"
        );

        // 2. --overwrite rename preserves ORIGINAL and creates `hello (1).txt` with NEW_CONTENT
        let out_rename = ws.path().join(format!("out_rename_{fmt}"));
        fs::create_dir_all(&out_rename).unwrap();
        fs::write(out_rename.join("hello.txt"), "ORIGINAL_CONTENT").unwrap();
        let rename_res = run_cli_with_lib(
            &lib,
            &[
                "extract",
                arc.to_str().unwrap(),
                "--output",
                out_rename.to_str().unwrap(),
                "--overwrite",
                "rename",
            ],
        );
        assert!(
            rename_res.status.success(),
            "rename failed ({fmt}): {}",
            stderr_str(&rename_res)
        );
        assert_eq!(
            fs::read_to_string(out_rename.join("hello.txt")).unwrap(),
            "ORIGINAL_CONTENT"
        );
        assert_eq!(
            fs::read_to_string(out_rename.join("hello (1).txt")).unwrap(),
            "NEW_CONTENT"
        );
        assert_eq!(
            fs::read_to_string(out_rename.join("other.txt")).unwrap(),
            "OTHER_CONTENT"
        );

        // 3. --overwrite overwrite replaces ORIGINAL with NEW_CONTENT
        let out_overwrite = ws.path().join(format!("out_overwrite_{fmt}"));
        fs::create_dir_all(&out_overwrite).unwrap();
        fs::write(out_overwrite.join("hello.txt"), "ORIGINAL_CONTENT").unwrap();
        let ov_res = run_cli_with_lib(
            &lib,
            &[
                "extract",
                arc.to_str().unwrap(),
                "--output",
                out_overwrite.to_str().unwrap(),
                "--overwrite",
                "overwrite",
            ],
        );
        assert!(
            ov_res.status.success(),
            "overwrite failed ({fmt}): {}",
            stderr_str(&ov_res)
        );
        assert_eq!(
            fs::read_to_string(out_overwrite.join("hello.txt")).unwrap(),
            "NEW_CONTENT"
        );
    }
}

#[test]
fn cli_e2e_sealbox_password_env_auth() {
    let Some(lib) = native_7z_dll() else {
        eprintln!("Skipping engine CLI E2E: build/native/win-x64/7z.dll not found");
        return;
    };

    let ws = TestWorkspace::new("env_password");
    let src_file = ws.path().join("secret_note.txt");
    let payload = "Top-secret file unlocked solely via SEALBOX_PASSWORD env var!";
    fs::write(&src_file, payload).unwrap();

    let arc = ws.path().join("env_locked.7z");
    let env_secret = "EnvOnlySecret#2026!";

    // Compress using ONLY SEALBOX_PASSWORD (no --password CLI flag)
    let comp = run_cli_with_lib_and_env(
        &lib,
        &[
            "compress",
            arc.to_str().unwrap(),
            src_file.to_str().unwrap(),
            "--format",
            "7z",
            "--encrypt-headers",
            "true",
        ],
        &[("SEALBOX_PASSWORD", env_secret)],
        &[],
    );
    assert!(
        comp.status.success(),
        "compress with SEALBOX_PASSWORD failed: {}",
        stderr_str(&comp)
    );
    assert!(!stdout_str(&comp).contains(env_secret));
    assert!(!stderr_str(&comp).contains(env_secret));

    // Without SEALBOX_PASSWORD, inspect / test / extract must fail
    let insp_no_env = run_cli_with_lib_and_env(
        &lib,
        &["inspect", arc.to_str().unwrap()],
        &[],
        &["SEALBOX_PASSWORD"],
    );
    assert!(!insp_no_env.status.success());

    let test_wrong_env = run_cli_with_lib_and_env(
        &lib,
        &["test", arc.to_str().unwrap()],
        &[("SEALBOX_PASSWORD", "WrongEnvSecret")],
        &[],
    );
    assert!(!test_wrong_env.status.success());

    // With SEALBOX_PASSWORD, inspect / list / test / extract all succeed without --password
    let insp_ok = run_cli_with_lib_and_env(
        &lib,
        &["inspect", arc.to_str().unwrap()],
        &[("SEALBOX_PASSWORD", env_secret)],
        &[],
    );
    assert!(
        insp_ok.status.success(),
        "inspect failed: {}",
        stderr_str(&insp_ok)
    );
    assert!(stdout_str(&insp_ok).contains("Encrypted Headers: true"));
    assert!(!stdout_str(&insp_ok).contains(env_secret));
    assert!(!stderr_str(&insp_ok).contains(env_secret));

    let list_ok = run_cli_with_lib_and_env(
        &lib,
        &["list", arc.to_str().unwrap()],
        &[("SEALBOX_PASSWORD", env_secret)],
        &[],
    );
    assert!(
        list_ok.status.success(),
        "list failed: {}",
        stderr_str(&list_ok)
    );
    assert!(stdout_str(&list_ok).contains("secret_note.txt"));

    let test_ok = run_cli_with_lib_and_env(
        &lib,
        &["test", arc.to_str().unwrap()],
        &[("SEALBOX_PASSWORD", env_secret)],
        &[],
    );
    assert!(
        test_ok.status.success(),
        "test failed: {}",
        stderr_str(&test_ok)
    );
    assert!(stdout_str(&test_ok).contains("OK:"));

    let out_dir = ws.path().join("extracted");
    let ext_ok = run_cli_with_lib_and_env(
        &lib,
        &[
            "extract",
            arc.to_str().unwrap(),
            "--output",
            out_dir.to_str().unwrap(),
        ],
        &[("SEALBOX_PASSWORD", env_secret)],
        &[],
    );
    assert!(
        ext_ok.status.success(),
        "extract with SEALBOX_PASSWORD failed: {}",
        stderr_str(&ext_ok)
    );
    assert!(!stdout_str(&ext_ok).contains(env_secret));
    assert!(!stderr_str(&ext_ok).contains(env_secret));
    assert_eq!(
        fs::read_to_string(out_dir.join("secret_note.txt")).unwrap(),
        payload
    );
}

#[test]
fn cli_e2e_list_escapes_ansi_and_bidi_controls() {
    let Some(lib) = native_7z_dll() else {
        eprintln!("Skipping engine CLI E2E: build/native/win-x64/7z.dll not found");
        return;
    };

    let ws = TestWorkspace::new("list_ansi_bidi");
    let zip_path = ws.path().join("terminal_spoof.zip");
    let zip_bytes = build_synthetic_stored_zip(&[
        ("bad\x1b[31mred.txt", b"ansi"),
        ("evil\u{202E}fdp.exe", b"bidi"),
        ("bell\x07name.txt", b"bel"),
        ("clean.txt", b"ok"),
    ]);
    fs::write(&zip_path, zip_bytes).unwrap();

    let out = run_cli_with_lib(
        &lib,
        &["list", zip_path.to_str().unwrap(), "--detect-codepage"],
    );
    assert!(
        out.status.success(),
        "sealbox list failed: {}",
        stderr_str(&out)
    );
    let text = stdout_str(&out);

    assert!(
        !text.contains('\x1b'),
        "raw ESC byte MUST NEVER appear in sealbox list stdout: {text:?}"
    );
    assert!(
        !text.contains('\u{202E}'),
        "raw Bidi RLO U+202E MUST NEVER appear in sealbox list stdout: {text:?}"
    );
    assert!(
        !text.contains('\x07'),
        "raw BEL byte MUST NEVER appear in sealbox list stdout: {text:?}"
    );
    assert!(
        text.contains(r"bad\x1B[31mred.txt"),
        "expected escaped ANSI ESC sequence in stdout: {text}"
    );
    assert!(
        text.contains(r"evil\u{202E}fdp.exe"),
        "expected escaped Bidi RLO sequence in stdout: {text}"
    );
    assert!(
        text.contains(r"bell\x07name.txt"),
        "expected escaped BEL control sequence in stdout: {text}"
    );
    assert!(text.contains("clean.txt"), "missing clean entry: {text}");
}

#[test]
fn cli_e2e_smart_strip_single_dir_refuses_preexisting_junction_or_symlink() {
    let Some(lib) = native_7z_dll() else {
        eprintln!("Skipping engine CLI E2E: build/native/win-x64/7z.dll not found");
        return;
    };

    let ws = TestWorkspace::new("smart_strip_junction");
    let src_root = ws.path().join("src").join("mybundle");
    fs::create_dir_all(src_root.join("sub")).unwrap();
    fs::write(src_root.join("sub/pwn.txt"), "ATTACKER_OVERWRITE").unwrap();

    // Archive stem `mybundle` matches sole top-level directory `mybundle/`, triggering
    // SmartExtractMode::ExtractAndStripTopDir when `--smart --strip-single-dir` is passed.
    let arc = ws.path().join("mybundle.zip");
    let comp = run_cli_with_lib(
        &lib,
        &[
            "compress",
            arc.to_str().unwrap(),
            src_root.to_str().unwrap(),
            "--format",
            "zip",
        ],
    );
    assert!(
        comp.status.success(),
        "compress mybundle.zip failed: {}",
        stderr_str(&comp)
    );

    // Positive control: clean destination strips `mybundle/` cleanly -> `clean_out/sub/pwn.txt`
    let clean_out = ws.path().join("clean_out");
    let clean_res = run_cli_with_lib(
        &lib,
        &[
            "extract",
            arc.to_str().unwrap(),
            "--output",
            clean_out.to_str().unwrap(),
            "--smart",
            "--strip-single-dir",
        ],
    );
    assert!(
        clean_res.status.success(),
        "clean smart strip failed: {}",
        stderr_str(&clean_res)
    );
    assert!(
        stdout_str(&clean_res).contains("strip redundant top dir"),
        "expected ExtractAndStripTopDir mode: {}",
        stdout_str(&clean_res)
    );
    assert_eq!(
        fs::read_to_string(clean_out.join("sub/pwn.txt")).unwrap(),
        "ATTACKER_OVERWRITE"
    );

    // Adversarial case: pre-existing junction (Windows) or symlink (Unix) inside output_dir
    // pointing to an external victim directory MUST be refused with UnsafePath.
    let victim_dir = ws.path().join("victim_outside");
    fs::create_dir_all(&victim_dir).unwrap();
    let victim_file = victim_dir.join("pwn.txt");
    fs::write(&victim_file, "PRECIOUS_VICTIM_DATA").unwrap();

    let guarded_out = ws.path().join("guarded_out");
    fs::create_dir_all(&guarded_out).unwrap();
    let link_path = guarded_out.join("sub");

    #[cfg(windows)]
    {
        let mk = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link_path.to_string_lossy(),
                &victim_dir.to_string_lossy(),
            ])
            .output()
            .expect("spawn mklink /J");
        assert!(
            mk.status.success(),
            "mklink /J failed: {}",
            stderr_str(&mk)
        );
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&victim_dir, &link_path).expect("create symlink");
    }

    let attack_res = run_cli_with_lib(
        &lib,
        &[
            "extract",
            arc.to_str().unwrap(),
            "--output",
            guarded_out.to_str().unwrap(),
            "--smart",
            "--strip-single-dir",
        ],
    );

    // Always remove the junction/symlink before assertions so TestWorkspace cleanup stays clean.
    #[cfg(windows)]
    let _ = fs::remove_dir(&link_path);
    #[cfg(unix)]
    let _ = fs::remove_file(&link_path);

    assert!(
        !attack_res.status.success(),
        "--smart --strip-single-dir MUST refuse pre-existing junction/symlink in output_dir! stdout={}\nstderr={}",
        stdout_str(&attack_res),
        stderr_str(&attack_res)
    );
    let err_lower = stderr_str(&attack_res).to_ascii_lowercase();
    assert!(
        err_lower.contains("unsafe"),
        "expected UnsafePath error in stderr, got: {}",
        stderr_str(&attack_res)
    );
    assert_eq!(
        fs::read_to_string(&victim_file).unwrap(),
        "PRECIOUS_VICTIM_DATA",
        "external victim file MUST NOT be modified through junction/symlink!"
    );
}

fn crc32_ieee_cli(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

fn build_synthetic_zip_cli(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut cd = Vec::new();
    for &(name, data) in entries {
        let nb = name.as_bytes();
        let lfh_off = buf.len() as u32;
        let crc = crc32_ieee_cli(data);
        let sz = data.len() as u32;
        let flags: u16 = 0x0800; // UTF-8
        buf.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        buf.extend_from_slice(&20u16.to_le_bytes());
        buf.extend_from_slice(&flags.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&crc.to_le_bytes());
        buf.extend_from_slice(&sz.to_le_bytes());
        buf.extend_from_slice(&sz.to_le_bytes());
        buf.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(nb);
        buf.extend_from_slice(data);

        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&flags.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&sz.to_le_bytes());
        cd.extend_from_slice(&sz.to_le_bytes());
        cd.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&lfh_off.to_le_bytes());
        cd.extend_from_slice(nb);
    }
    let cd_off = buf.len() as u32;
    let cd_sz = cd.len() as u32;
    buf.extend_from_slice(&cd);
    let count = entries.len() as u16;
    buf.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());
    buf.extend_from_slice(&cd_sz.to_le_bytes());
    buf.extend_from_slice(&cd_off.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf
}

#[test]
fn cli_stderr_and_vault_list_sanitize_ansi_esc_and_bidi_rlo() {
    let Some(lib) = native_7z_dll() else {
        eprintln!("Skipping cli_stderr_and_vault_list_sanitize_ansi_esc_and_bidi_rlo: 7z.dll not found");
        return;
    };

    let ws = TestWorkspace::new("terminal_sanitize");
    let bad_zip = ws.path().join("spoof.zip");
    fs::write(
        &bad_zip,
        build_synthetic_zip_cli(&[("evil\u{202E}fdp\x1b[31m.exe", b"payload")]),
    )
    .unwrap();

    // `extract --smart` invokes `plan_smart_extract` -> `SealBoxError::UnsafePath(raw_entry_path)`
    // which previously leaked raw ESC and Bidi RLO directly to stderr.
    let out_dir = ws.path().join("out");
    let res = run_cli_with_lib(
        &lib,
        &[
            "extract",
            bad_zip.to_str().unwrap(),
            "--output",
            out_dir.to_str().unwrap(),
            "--smart",
        ],
    );
    assert!(!res.status.success());
    let err = stderr_str(&res);
    assert!(
        !err.contains('\x1b') && !err.contains('\u{202E}'),
        "CLI stderr MUST sanitize raw ESC and Bidi RLO bytes! stderr={err:?}"
    );
    assert!(
        err.contains("\\u{202E}") && err.contains("\\x1B"),
        "CLI stderr should show escaped control sequences: stderr={err:?}"
    );

    // Vault add with `--password-stdin` and ESC/RLO label + tag must sanitize stdout on add & list.
    use std::io::Write as _;
    use std::process::Stdio;
    let vault_path = ws.path().join("sanitized.sbvault");
    let mut add_child = Command::new(env!("CARGO_BIN_EXE_sealbox"))
        .env("SEALBOX_MASTER_PASSWORD", "Master#Sanitize99")
        .args([
            "vault",
            "--path",
            vault_path.to_str().unwrap(),
            "add",
            "lbl\x1b[31m\u{202E}spoof",
            "--password-stdin",
            "--tag",
            "tag\x1b[32m\u{202E}x",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn vault add --password-stdin");
    add_child
        .stdin
        .take()
        .unwrap()
        .write_all(b"EntrySecret#Stdin123\n")
        .unwrap();
    let add_out = add_child.wait_with_output().unwrap();
    assert!(
        add_out.status.success(),
        "vault add --password-stdin failed: {}",
        stderr_str(&add_out)
    );
    let add_stdout = stdout_str(&add_out);
    assert!(!add_stdout.contains('\x1b') && !add_stdout.contains('\u{202E}'));

    let list_out = Command::new(env!("CARGO_BIN_EXE_sealbox"))
        .env("SEALBOX_MASTER_PASSWORD", "Master#Sanitize99")
        .args(["vault", "--path", vault_path.to_str().unwrap(), "list"])
        .output()
        .expect("spawn vault list");
    assert!(list_out.status.success(), "stderr: {}", stderr_str(&list_out));
    let list_stdout = stdout_str(&list_out);
    assert!(
        !list_stdout.contains('\x1b') && !list_stdout.contains('\u{202E}'),
        "vault list MUST sanitize raw ESC/RLO in labels and tags: {list_stdout:?}"
    );
    assert!(
        list_stdout.contains("\\x1B") && list_stdout.contains("\\u{202E}"),
        "vault list should print escaped label/tag controls: {list_stdout:?}"
    );
    assert!(!list_stdout.contains("EntrySecret#Stdin123"));
}

#[test]
fn cli_convert_warns_when_dropping_source_encryption_and_supports_password_stdin() {
    let Some(lib) = native_7z_dll() else {
        eprintln!(
            "Skipping cli_convert_warns_when_dropping_source_encryption_and_supports_password_stdin: 7z.dll not found"
        );
        return;
    };

    use std::io::Write as _;
    use std::process::Stdio;

    let ws = TestWorkspace::new("convert_enc_warn");
    let src_file = ws.path().join("secret.txt");
    fs::write(&src_file, b"confidential-convert-payload").unwrap();

    let src_arc = ws.path().join("enc.zip");
    let comp = run_cli_with_lib(
        &lib,
        &[
            "compress",
            src_arc.to_str().unwrap(),
            src_file.to_str().unwrap(),
            "--format",
            "zip",
            "--password",
            "SrcPass#2026",
        ],
    );
    assert!(comp.status.success(), "stderr: {}", stderr_str(&comp));

    // Convert with `--password-stdin` and NO `--output-password` -> must warn on stderr!
    let out_dir = ws.path().join("converted");
    let mut conv = Command::new(env!("CARGO_BIN_EXE_sealbox"))
        .args([
            "--sevenzip-lib",
            lib.to_str().unwrap(),
            "convert",
            src_arc.to_str().unwrap(),
            "--output-dir",
            out_dir.to_str().unwrap(),
            "--format",
            "7z",
            "--password-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sealbox convert --password-stdin");
    conv.stdin
        .take()
        .unwrap()
        .write_all(b"SrcPass#2026\n")
        .unwrap();
    let conv_out = conv.wait_with_output().unwrap();
    assert!(
        conv_out.status.success(),
        "convert failed: stdout={}\nstderr={}",
        stdout_str(&conv_out),
        stderr_str(&conv_out)
    );
    let conv_err = stderr_str(&conv_out);
    assert!(
        conv_err.contains("UNENCRYPTED") && conv_err.contains("--output-password"),
        "expected encryption-drop warning on stderr, got: {conv_err:?}"
    );
    assert!(out_dir.join("enc.7z").is_file());
}

#[test]
fn cli_hash_verify_and_compress_reject_reparse_or_oversized_targets() {
    let ws = TestWorkspace::new("cli_reparse_and_manifest_cap");

    // 1. `sealbox hash --verify` rejects oversized (>16 MiB) manifest without OOM.
    let huge_manifest = ws.path().join("huge.sha256");
    let f = fs::File::create(&huge_manifest).unwrap();
    f.set_len(17 * 1024 * 1024).unwrap();
    drop(f);
    let verify_huge = run_cli(&["hash", "--verify", huge_manifest.to_str().unwrap()]);
    assert!(
        !verify_huge.status.success(),
        "oversized hash manifest must be rejected"
    );

    // 2. `sealbox hash --verify` rejects symlink / Windows junction manifest target.
    let sub_dir = ws.path().join("target_dir");
    fs::create_dir(&sub_dir).unwrap();
    let trap_manifest = ws.path().join("trap.sha256");
    #[cfg(unix)]
    {
        let real_manifest = ws.path().join("real.sha256");
        fs::write(&real_manifest, "").unwrap();
        std::os::unix::fs::symlink(&real_manifest, &trap_manifest).unwrap();
    }
    #[cfg(windows)]
    {
        let mk = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &trap_manifest.to_string_lossy(),
                &sub_dir.to_string_lossy(),
            ])
            .output()
            .expect("spawn mklink /J");
        assert!(mk.status.success());
    }
    let verify_link = run_cli(&["hash", "--verify", trap_manifest.to_str().unwrap()]);
    #[cfg(windows)]
    let _ = fs::remove_dir(&trap_manifest);
    #[cfg(unix)]
    let _ = fs::remove_file(&trap_manifest);
    assert!(
        !verify_link.status.success(),
        "symlink/reparse hash manifest must be rejected"
    );

    // 3. `sealbox compress` rejects symlink / Windows junction output path without clobbering victim.
    if let Some(lib) = native_7z_dll() {
        let src_file = ws.path().join("input.txt");
        fs::write(&src_file, b"hello").unwrap();
        let victim = ws.path().join("victim.txt");
        fs::write(&victim, b"SAFE-VICTIM").unwrap();
        let trap_out = ws.path().join("trap_out.zip");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&victim, &trap_out).unwrap();
        #[cfg(windows)]
        {
            let mk = Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &trap_out.to_string_lossy(),
                    &sub_dir.to_string_lossy(),
                ])
                .output()
                .expect("spawn mklink /J");
            assert!(mk.status.success());
        }
        let comp = run_cli_with_lib(
            &lib,
            &[
                "compress",
                trap_out.to_str().unwrap(),
                src_file.to_str().unwrap(),
                "--format",
                "zip",
            ],
        );
        #[cfg(windows)]
        let _ = fs::remove_dir(&trap_out);
        #[cfg(unix)]
        let _ = fs::remove_file(&trap_out);

        assert!(
            !comp.status.success(),
            "compress onto symlink/reparse output must fail"
        );
        assert_eq!(fs::read(&victim).unwrap(), b"SAFE-VICTIM");
    }
}

#[test]
fn cli_e2e_vault_rekey_rotates_master_and_redacts_secrets() {
    use sealbox_core::password::{PasswordVault, SecretPassword};
    use sealbox_core::vault::SqlitePasswordVault;

    let ws = TestWorkspace::new("vault_rekey");
    let vault_path = ws.path().join("rekey.sbvault");
    let missing_vault = ws.path().join("does_not_exist.sbvault");

    let old_master = "OldMaster#RekeyCanary1";
    let new_master = "NewMaster#RekeyCanary2";
    let third_master = "ThirdMaster#RekeyCanary3";
    let wrong_master = "WrongMaster#RekeyCanary0";
    let entry_secret = "StoredEntry#RekeyCanary9";

    // Rekeying a nonexistent vault path must fail cleanly without creating a new DB.
    let missing_res = run_cli(&[
        "vault",
        "--path",
        missing_vault.to_str().unwrap(),
        "--master-password",
        old_master,
        "rekey",
        "--new-master-password",
        new_master,
    ]);
    assert!(!missing_res.status.success());
    assert!(
        !missing_vault.exists(),
        "rekey on missing vault must not create a new vault file"
    );

    // Seed vault with an active entry.
    let add = run_cli(&[
        "vault",
        "--path",
        vault_path.to_str().unwrap(),
        "--master-password",
        old_master,
        "add",
        "archive-alpha",
        entry_secret,
        "--priority",
        "4",
        "--tag",
        "prod",
    ]);
    assert!(add.status.success(), "stderr: {}", stderr_str(&add));

    // Wrong current master must fail without mutating vault and without leaking any secret.
    let bad_rekey = run_cli(&[
        "vault",
        "--path",
        vault_path.to_str().unwrap(),
        "--master-password",
        wrong_master,
        "rekey",
        "--new-master-password",
        new_master,
    ]);
    assert!(!bad_rekey.status.success());
    let bad_combined = format!("{}\n{}", stdout_str(&bad_rekey), stderr_str(&bad_rekey));
    for secret in [old_master, new_master, wrong_master, entry_secret] {
        assert!(
            !bad_combined.contains(secret),
            "secret leaked on failed vault rekey: {bad_combined}"
        );
    }

    // Rotate via `--new-master-password-file` (with CRLF) + `--json`.
    let new_pw_file = ws.path().join("new_master.pw");
    fs::write(&new_pw_file, format!("{new_master}\r\n")).unwrap();
    let rekey_file = run_cli(&[
        "vault",
        "--path",
        vault_path.to_str().unwrap(),
        "--master-password",
        old_master,
        "rekey",
        "--new-master-password-file",
        new_pw_file.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        rekey_file.status.success(),
        "vault rekey (file) failed:\nstdout={}\nstderr={}",
        stdout_str(&rekey_file),
        stderr_str(&rekey_file)
    );
    let rekey_stdout = stdout_str(&rekey_file);
    let rekey_stderr = stderr_str(&rekey_file);
    assert!(
        rekey_stdout.contains("\"rekeyed\": true"),
        "expected JSON status: {rekey_stdout}"
    );
    for secret in [old_master, new_master, entry_secret] {
        assert!(
            !rekey_stdout.contains(secret) && !rekey_stderr.contains(secret),
            "secret leaked in vault rekey output!"
        );
    }

    // Old master must now fail; new master must succeed and preserve existing secrets.
    let list_old = run_cli(&[
        "vault",
        "--path",
        vault_path.to_str().unwrap(),
        "--master-password",
        old_master,
        "list",
    ]);
    assert!(
        !list_old.status.success(),
        "old master must no longer unlock vault"
    );

    let list_new = run_cli(&[
        "vault",
        "--path",
        vault_path.to_str().unwrap(),
        "--master-password",
        new_master,
        "list",
    ]);
    assert!(
        list_new.status.success(),
        "new master must unlock vault: {}",
        stderr_str(&list_new)
    );
    let list_new_out = stdout_str(&list_new);
    assert!(list_new_out.contains("archive-alpha"), "{list_new_out}");
    assert!(!list_new_out.contains(entry_secret));

    let opened =
        SqlitePasswordVault::open(&vault_path, &SecretPassword::new(new_master)).unwrap();
    let records = opened.list_records().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(
        opened.get_secret(records[0].id).unwrap().expose(),
        entry_secret
    );
    drop(opened);

    // Second rotation via `SEALBOX_MASTER_PASSWORD` + `--new-master-password-env`.
    let rekey_env = Command::new(env!("CARGO_BIN_EXE_sealbox"))
        .env("SEALBOX_MASTER_PASSWORD", new_master)
        .env("SEALBOX_CUSTOM_NEXT_MASTER", third_master)
        .args([
            "vault",
            "--path",
            vault_path.to_str().unwrap(),
            "rekey",
            "--new-master-password-env",
            "SEALBOX_CUSTOM_NEXT_MASTER",
        ])
        .output()
        .expect("spawn vault rekey with env");
    assert!(
        rekey_env.status.success(),
        "vault rekey (env) failed: {}",
        stderr_str(&rekey_env)
    );
    let env_combined = format!("{}\n{}", stdout_str(&rekey_env), stderr_str(&rekey_env));
    for secret in [new_master, third_master, entry_secret] {
        assert!(
            !env_combined.contains(secret),
            "secret leaked in env vault rekey output!"
        );
    }

    assert!(
        SqlitePasswordVault::open(&vault_path, &SecretPassword::new(new_master)).is_err(),
        "second master must fail after second rotation"
    );
    let reopened =
        SqlitePasswordVault::open(&vault_path, &SecretPassword::new(third_master)).unwrap();
    let recs = reopened.list_records().unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(
        reopened.get_secret(recs[0].id).unwrap().expose(),
        entry_secret
    );
}

#[test]
fn cli_e2e_vault_import_txt_csv_json_dedup_and_redaction() {
    use sealbox_core::password::{PasswordVault, SecretPassword};
    use sealbox_core::vault::SqlitePasswordVault;
    use sealbox_core::vault_import::{VaultImportFormat, VaultImportReport};

    let ws = TestWorkspace::new("vault_import");
    let vault_path = ws.path().join("import.sbvault");
    let master = "ImportMaster#Canary2026";

    let sec_txt_1 = "TxtSecret#CanaryAlpha1";
    let sec_txt_2 = "TxtSecret#CanaryBeta2";
    let sec_csv_new = "CsvSecret#CanaryGamma3";
    let sec_json_new = "JsonSecret#CanaryDelta4";

    // 1. Plain-text wordlist with `#` comment and blank lines (`--format auto --json`)
    let txt_file = ws.path().join("wordlist.txt");
    fs::write(
        &txt_file,
        format!("# exported password list\n\n{sec_txt_1}\n{sec_txt_2}\n"),
    )
    .unwrap();
    let imp_txt = run_cli(&[
        "vault",
        "--path",
        vault_path.to_str().unwrap(),
        "--master-password",
        master,
        "import",
        txt_file.to_str().unwrap(),
        "--format",
        "auto",
        "--tag",
        "wordlist",
        "--json",
    ]);
    assert!(
        imp_txt.status.success(),
        "vault import txt failed: {}",
        stderr_str(&imp_txt)
    );
    let txt_stdout = stdout_str(&imp_txt);
    let txt_stderr = stderr_str(&imp_txt);
    for secret in [master, sec_txt_1, sec_txt_2] {
        assert!(!txt_stdout.contains(secret) && !txt_stderr.contains(secret));
    }
    let txt_report: VaultImportReport =
        sealbox_core::from_json_str(&txt_stdout).expect("parse txt import JSON");
    assert_eq!(
        txt_report.detected_format,
        Some(VaultImportFormat::PlainTextLines)
    );
    assert_eq!(txt_report.inserted, 2);
    assert_eq!(txt_report.deduplicated, 0);
    assert_eq!(txt_report.skipped, 2);
    assert_eq!(txt_report.invalid_rows, 0);

    // 2. CSV with header, 1 duplicate from TXT, 1 new entry, and 1 invalid empty-password row
    let csv_file = ws.path().join("entries.csv");
    fs::write(
        &csv_file,
        format!(
            "label,password,tags,priority\n\
             dup-entry,{sec_txt_1},legacy,1\n\
             csv-entry,\"{sec_csv_new}\",\"work;docs\",9\n\
             broken-row,,bad,0\n"
        ),
    )
    .unwrap();
    let imp_csv = run_cli(&[
        "vault",
        "--path",
        vault_path.to_str().unwrap(),
        "--master-password",
        master,
        "import",
        csv_file.to_str().unwrap(),
        "--format",
        "csv",
        "--tag",
        "from-csv",
        "--json",
    ]);
    assert!(
        imp_csv.status.success(),
        "vault import csv failed: {}",
        stderr_str(&imp_csv)
    );
    let csv_stdout = stdout_str(&imp_csv);
    let csv_stderr = stderr_str(&imp_csv);
    for secret in [master, sec_txt_1, sec_csv_new] {
        assert!(!csv_stdout.contains(secret) && !csv_stderr.contains(secret));
    }
    let csv_report: VaultImportReport =
        sealbox_core::from_json_str(&csv_stdout).expect("parse csv import JSON");
    assert_eq!(csv_report.detected_format, Some(VaultImportFormat::Csv));
    assert_eq!(csv_report.inserted, 1);
    assert_eq!(csv_report.deduplicated, 1);
    assert_eq!(csv_report.invalid_rows, 1);

    // 3. JSON (legacy 7-Zip-Password-Manager + duplicate + tombstone), human summary + repeat dedup
    let json_file = ws.path().join("legacy_export.json");
    fs::write(
        &json_file,
        format!(
            r#"{{
  "entries": [
    {{ "Name": "legacy-item", "Password": "{sec_json_new}", "Group": "games", "Priority": 5 }},
    {{ "label": "dup-csv", "password": "{sec_csv_new}" }},
    {{ "label": "deleted-old", "password": "DeletedSecret#Canary0", "deleted": true }}
  ]
}}"#
        ),
    )
    .unwrap();
    let imp_json = run_cli(&[
        "vault",
        "--path",
        vault_path.to_str().unwrap(),
        "--master-password",
        master,
        "import",
        json_file.to_str().unwrap(),
        "--format",
        "json",
        "--tag",
        "from-json",
    ]);
    assert!(
        imp_json.status.success(),
        "vault import json failed: {}",
        stderr_str(&imp_json)
    );
    let json_stdout = stdout_str(&imp_json);
    let json_stderr = stderr_str(&imp_json);
    assert!(json_stdout.contains("format=json"), "{json_stdout}");
    assert!(json_stdout.contains("inserted=1"), "{json_stdout}");
    assert!(json_stdout.contains("deduplicated=1"), "{json_stdout}");
    assert!(json_stdout.contains("skipped=1"), "{json_stdout}");
    for secret in [master, sec_json_new, sec_csv_new, "DeletedSecret#Canary0"] {
        assert!(!json_stdout.contains(secret) && !json_stderr.contains(secret));
    }

    // Re-importing the exact same JSON file deduplicates every active entry (0 new inserts).
    let imp_repeat = run_cli(&[
        "vault",
        "--path",
        vault_path.to_str().unwrap(),
        "--master-password",
        master,
        "import",
        json_file.to_str().unwrap(),
        "--format",
        "json",
        "--json",
    ]);
    assert!(
        imp_repeat.status.success(),
        "repeat vault import failed: {}",
        stderr_str(&imp_repeat)
    );
    let repeat_report: VaultImportReport =
        sealbox_core::from_json_str(&stdout_str(&imp_repeat)).expect("parse repeat import JSON");
    assert_eq!(repeat_report.inserted, 0);
    assert_eq!(repeat_report.deduplicated, 2);
    assert_eq!(repeat_report.skipped, 1);

    // Verify all 4 unique secrets are intact in the encrypted vault.
    let db = SqlitePasswordVault::open(&vault_path, &SecretPassword::new(master)).unwrap();
    let records = db.list_records().unwrap();
    assert_eq!(records.len(), 4);
    let stored_secrets: Vec<String> = records
        .iter()
        .map(|r| db.get_secret(r.id).unwrap().expose().to_string())
        .collect();
    for expected in [sec_txt_1, sec_txt_2, sec_csv_new, sec_json_new] {
        assert!(
            stored_secrets.iter().any(|s| s == expected),
            "missing imported secret in vault"
        );
    }
}

#[test]
fn cli_e2e_extract_recursive_nested_zips_and_delete_intermediate() {
    use sealbox_core::recursive::RecursiveExtractReport;

    let Some(lib) = native_7z_dll() else {
        eprintln!("Skipping engine CLI E2E: build/native/win-x64/7z.dll not found");
        return;
    };

    let ws = TestWorkspace::new("extract_recursive");

    // Build inner.zip containing `deep/payload.txt` via real 7z.dll
    let inner_src = ws.path().join("inner_src");
    fs::create_dir_all(inner_src.join("deep")).unwrap();
    let payload_text = "Nested recursive extraction payload #2026!";
    fs::write(inner_src.join("deep/payload.txt"), payload_text).unwrap();

    let inner_zip = ws.path().join("inner.zip");
    let comp_inner = run_cli_with_lib(
        &lib,
        &[
            "compress",
            inner_zip.to_str().unwrap(),
            inner_src.join("deep").to_str().unwrap(),
            "--format",
            "zip",
        ],
    );
    assert!(
        comp_inner.status.success(),
        "compress inner.zip failed: {}",
        stderr_str(&comp_inner)
    );

    // Build outer.zip containing `inner.zip` and `outer_note.txt` via real 7z.dll
    let outer_note = ws.path().join("outer_note.txt");
    fs::write(&outer_note, "Outer layer sibling note").unwrap();
    let outer_zip = ws.path().join("outer.zip");
    let comp_outer = run_cli_with_lib(
        &lib,
        &[
            "compress",
            outer_zip.to_str().unwrap(),
            inner_zip.to_str().unwrap(),
            outer_note.to_str().unwrap(),
            "--format",
            "zip",
        ],
    );
    assert!(
        comp_outer.status.success(),
        "compress outer.zip failed: {}",
        stderr_str(&comp_outer)
    );

    // 1. Default `--recursive=false` preserves single-layer behavior (does NOT unpack inner.zip).
    let out_single = ws.path().join("out_single");
    let single_res = run_cli_with_lib(
        &lib,
        &[
            "extract",
            outer_zip.to_str().unwrap(),
            "--output",
            out_single.to_str().unwrap(),
        ],
    );
    assert!(
        single_res.status.success(),
        "single-layer extract failed: {}",
        stderr_str(&single_res)
    );
    assert!(out_single.join("inner.zip").is_file());
    assert!(!out_single.join("deep/payload.txt").exists());

    // 2. `--recursive --json` unpacks inner.zip and preserves intermediate by default.
    let out_keep = ws.path().join("out_keep");
    let rec_keep = run_cli_with_lib(
        &lib,
        &[
            "extract",
            outer_zip.to_str().unwrap(),
            "--output",
            out_keep.to_str().unwrap(),
            "--recursive",
            "--max-depth",
            "3",
            "--json",
        ],
    );
    assert!(
        rec_keep.status.success(),
        "recursive extract (keep) failed:\nstdout={}\nstderr={}",
        stdout_str(&rec_keep),
        stderr_str(&rec_keep)
    );
    let keep_report: RecursiveExtractReport =
        sealbox_core::from_json_str(&stdout_str(&rec_keep)).expect("parse recursive JSON report");
    assert_eq!(keep_report.archives_extracted, 2);
    assert_eq!(keep_report.max_depth_reached, 1);
    assert_eq!(keep_report.intermediates_deleted, 0);
    assert_eq!(keep_report.cycles_detected, 0);
    // Smart extract creates `outer/` subdir because outer.zip has 2 root items.
    let outer_subdir = out_keep.join("outer");
    assert!(
        outer_subdir.join("inner.zip").is_file(),
        "intermediate inner.zip must be preserved by default"
    );
    assert_eq!(
        fs::read_to_string(outer_subdir.join("deep/payload.txt")).unwrap(),
        payload_text
    );

    // 3. `--recursive --delete-intermediate --no-smart` unpacks flat and deletes intermediate inner.zip while preserving outer.zip.
    let out_del = ws.path().join("out_del");
    let rec_del = run_cli_with_lib(
        &lib,
        &[
            "extract",
            outer_zip.to_str().unwrap(),
            "--output",
            out_del.to_str().unwrap(),
            "--recursive",
            "--max-depth",
            "3",
            "--delete-intermediate",
            "--no-smart",
        ],
    );
    assert!(
        rec_del.status.success(),
        "recursive extract (delete-intermediate) failed:\nstdout={}\nstderr={}",
        stdout_str(&rec_del),
        stderr_str(&rec_del)
    );
    let del_stdout = stdout_str(&rec_del);
    assert!(
        del_stdout.contains("intermediates_deleted=1"),
        "expected intermediate deletion summary: {del_stdout}"
    );
    assert_eq!(
        fs::read_to_string(out_del.join("deep/payload.txt")).unwrap(),
        payload_text
    );
    assert_eq!(
        fs::read_to_string(out_del.join("outer_note.txt")).unwrap(),
        "Outer layer sibling note"
    );
    assert!(
        !out_del.join("inner.zip").exists(),
        "intermediate inner.zip must be deleted after successful inner extraction"
    );
    assert!(
        outer_zip.is_file(),
        "depth-0 outer archive must never be deleted by --delete-intermediate"
    );
}

#[test]
fn cli_e2e_bench_smoke_with_real_7z() {
    use sealbox_core::bench::{BenchReport, ProbeBenchMode};

    let Some(lib) = native_7z_dll() else {
        eprintln!("Skipping engine CLI E2E: build/native/win-x64/7z.dll not found");
        return;
    };

    // 1. JSON mode smoke test with real 7z.dll
    let json_out = run_cli_with_lib(
        &lib,
        &[
            "bench",
            "--sample-kib",
            "64",
            "--rounds",
            "1",
            "--warmup",
            "1",
            "--probe-candidates",
            "2",
            "--json",
        ],
    );
    assert!(
        json_out.status.success(),
        "sealbox bench --json failed:\nstdout={}\nstderr={}",
        stdout_str(&json_out),
        stderr_str(&json_out)
    );
    let json_stdout = stdout_str(&json_out);
    let json_stderr = stderr_str(&json_out);
    for canary in ["SealBox#Bench2026!Target", "SealBox#Bench2026!SanityWrong"] {
        assert!(
            !json_stdout.contains(canary) && !json_stderr.contains(canary),
            "benchmark secret leaked in JSON output!"
        );
    }

    let report: BenchReport =
        sealbox_core::from_json_str(&json_stdout).expect("parse sealbox bench JSON");
    assert!(report.interleaved, "benchmark cases must be interleaved");
    assert_eq!(report.sample_bytes, 64 * 1024);
    assert_eq!(report.warmup_rounds, 1);
    assert_eq!(report.measured_rounds, 1);
    assert_eq!(report.probe_candidates, 2);
    assert!(!report.cancelled);
    assert_eq!(report.cases.len(), 9);

    let hit_case = report
        .cases
        .iter()
        .find(|c| c.name == "probe_encrypted_7z_hit")
        .expect("probe_encrypted_7z_hit case");
    assert_eq!(hit_case.probe_mode, Some(ProbeBenchMode::ValidMatch));
    assert_eq!(hit_case.stats.sample_count, 1);
    assert_eq!(hit_case.stats.error_count, 0);
    assert!(hit_case.stats.ops_per_sec.is_some());
    assert!(hit_case.stats.throughput_mib_per_sec.is_none());

    let miss_case = report
        .cases
        .iter()
        .find(|c| c.name == "probe_encrypted_7z_fast_fail")
        .expect("probe_encrypted_7z_fast_fail case");
    assert_eq!(miss_case.probe_mode, Some(ProbeBenchMode::FastFailOnly));
    assert_eq!(miss_case.stats.sample_count, 1);
    assert_eq!(miss_case.stats.error_count, 0);
    assert!(miss_case.stats.ops_per_sec.is_some());
    assert!(miss_case.stats.throughput_mib_per_sec.is_none());

    for core_case_name in [
        "compress_7z_lzma2",
        "extract_7z_lzma2",
        "compress_zip_deflate",
        "extract_zip_deflate",
        "hash_streaming_multi",
    ] {
        let case = report
            .cases
            .iter()
            .find(|c| c.name == core_case_name)
            .unwrap_or_else(|| panic!("missing case {core_case_name}"));
        assert_eq!(
            case.stats.sample_count, 1,
            "{core_case_name} should succeed: {:?}",
            case.measured_samples
        );
        assert!(case.stats.throughput_mib_per_sec.is_some());
    }

    // 2. Default Markdown output mode smoke test
    let md_out = run_cli_with_lib(
        &lib,
        &[
            "bench",
            "--sample-kib",
            "32",
            "--rounds",
            "1",
            "--warmup",
            "1",
            "--probe-candidates",
            "2",
        ],
    );
    assert!(
        md_out.status.success(),
        "sealbox bench markdown failed:\nstdout={}\nstderr={}",
        stdout_str(&md_out),
        stderr_str(&md_out)
    );
    let md_stdout = stdout_str(&md_out);
    let md_stderr = stderr_str(&md_out);
    assert!(md_stdout.contains("# SealBox Benchmark Report"), "{md_stdout}");
    assert!(md_stdout.contains("## Locked Conditions"), "{md_stdout}");
    assert!(
        md_stdout.contains("## Pooled Steady-State Results"),
        "{md_stdout}"
    );
    assert!(md_stdout.contains("valid_match"), "{md_stdout}");
    assert!(md_stdout.contains("fast_fail_only"), "{md_stdout}");
    for canary in ["SealBox#Bench2026!Target", "SealBox#Bench2026!SanityWrong"] {
        assert!(
            !md_stdout.contains(canary) && !md_stderr.contains(canary),
            "benchmark secret leaked in Markdown output!"
        );
    }
}
