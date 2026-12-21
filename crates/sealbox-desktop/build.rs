use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=ui");
    let config = slint_build::CompilerConfiguration::new().with_style("fluent".into());
    slint_build::compile_with_config("ui/app.slint", config)
        .expect("failed to compile Slint UI");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "windows" && target_env == "msvc" {
        let manifest_dir =
            PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
        let manifest_path = manifest_dir.join("sealbox-desktop.exe.manifest");
        println!("cargo:rerun-if-changed={}", manifest_path.display());
        println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bins=/MANIFESTINPUT:{}",
            manifest_path.display()
        );

        compile_windows_resources(&manifest_dir);
    }
}

fn compile_windows_resources(manifest_dir: &Path) {
    println!("cargo:rerun-if-changed=sealbox-desktop.rc");
    println!("cargo:rerun-if-changed=assets/sealbox.ico");

    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let sdk_arch = match target_arch.as_str() {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        "x86" => "x86",
        _ => "x64",
    };

    let Some(tool) = find_windows_rc(sdk_arch) else {
        println!(
            "cargo:warning=Windows SDK rc.exe not found; skipping sealbox-desktop.rc icon and version resource embedding"
        );
        return;
    };

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let out_res = out_dir.join("sealbox-desktop.res");
    let rc_path = manifest_dir.join("sealbox-desktop.rc");

    let mut cmd = Command::new(&tool.rc_exe);
    cmd.current_dir(manifest_dir)
        .arg("/nologo")
        .arg("/fo")
        .arg(&out_res);
    for inc_dir in &tool.include_dirs {
        cmd.arg("/I").arg(inc_dir);
    }
    cmd.arg(&rc_path);

    let output = cmd.output().unwrap_or_else(|err| {
        panic!(
            "failed to invoke Windows Resource Compiler ({}): {err}",
            tool.rc_exe.display()
        )
    });

    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!(
            "rc.exe failed with status {} compiling {}:\nstdout:\n{}\nstderr:\n{}",
            output.status,
            rc_path.display(),
            stdout,
            stderr
        );
    }

    println!("cargo:rustc-link-arg-bins={}", out_res.display());
}

struct WindowsRcTool {
    rc_exe: PathBuf,
    include_dirs: Vec<PathBuf>,
}

fn find_windows_rc(sdk_arch: &str) -> Option<WindowsRcTool> {
    // 1. Search PATH for rc.exe first.
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("rc.exe");
            if candidate.is_file() {
                let include_dirs = resolve_sdk_include_dirs(Some(&candidate));
                return Some(WindowsRcTool {
                    rc_exe: candidate,
                    include_dirs,
                });
            }
        }
    }

    // 2. Check WindowsSdkDir + WindowsSDKVersion environment variables.
    if let (Ok(sdk_dir), Ok(sdk_ver)) = (
        std::env::var("WindowsSdkDir"),
        std::env::var("WindowsSDKVersion"),
    ) {
        let sdk_dir = sdk_dir.trim().trim_end_matches(['\\', '/']);
        let sdk_ver = sdk_ver.trim().trim_end_matches(['\\', '/']);
        if !sdk_dir.is_empty() && !sdk_ver.is_empty() {
            let kit_root = PathBuf::from(sdk_dir);
            let candidate = kit_root
                .join("bin")
                .join(sdk_ver)
                .join(sdk_arch)
                .join("rc.exe");
            if candidate.is_file() {
                let mut include_dirs = collect_kit_includes(&kit_root, sdk_ver);
                if include_dirs.len() < 2 {
                    let fallback = resolve_sdk_include_dirs(Some(&candidate));
                    if fallback.len() >= 2 {
                        include_dirs = fallback;
                    }
                }
                return Some(WindowsRcTool {
                    rc_exe: candidate,
                    include_dirs,
                });
            }
        }
    }

    // 3. Scan standard Windows Kits 10 installation roots for highest SDK version.
    let mut best: Option<(Vec<u32>, PathBuf, PathBuf, String)> = None;
    for kit_root in standard_windows_kit_roots() {
        let bin_dir = kit_root.join("bin");
        let Ok(entries) = std::fs::read_dir(&bin_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let file_type = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => continue,
            };
            if !file_type.is_dir() {
                continue;
            }
            let ver_name = entry.file_name().to_string_lossy().into_owned();
            let Some(parsed_ver) = parse_sdk_version(&ver_name) else {
                continue;
            };
            let candidate = entry.path().join(sdk_arch).join("rc.exe");
            if !candidate.is_file() {
                continue;
            }
            let replace = match &best {
                None => true,
                Some((best_ver, _, _, _)) => parsed_ver > *best_ver,
            };
            if replace {
                best = Some((parsed_ver, candidate, kit_root.clone(), ver_name));
            }
        }
    }

    best.map(|(_, rc_exe, kit_root, ver_name)| {
        let mut include_dirs = collect_kit_includes(&kit_root, &ver_name);
        if include_dirs.len() < 2 {
            let fallback = find_highest_kit_includes(&kit_root);
            if fallback.len() >= 2 {
                include_dirs = fallback;
            }
        }
        WindowsRcTool {
            rc_exe,
            include_dirs,
        }
    })
}

fn standard_windows_kit_roots() -> [PathBuf; 2] {
    [
        PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10"),
        PathBuf::from(r"C:\Program Files\Windows Kits\10"),
    ]
}

fn parse_sdk_version(name: &str) -> Option<Vec<u32>> {
    let parts: Vec<u32> = name
        .split('.')
        .map(|segment| segment.parse::<u32>().ok())
        .collect::<Option<Vec<_>>>()?;
    if parts.is_empty() {
        None
    } else {
        Some(parts)
    }
}

fn collect_kit_includes(kit_root: &Path, sdk_ver: &str) -> Vec<PathBuf> {
    let base = kit_root.join("Include").join(sdk_ver);
    let um = base.join("um");
    let shared = base.join("shared");
    let mut dirs = Vec::new();
    if um.is_dir() {
        dirs.push(um);
    }
    if shared.is_dir() {
        dirs.push(shared);
    }
    dirs
}

fn find_highest_kit_includes(kit_root: &Path) -> Vec<PathBuf> {
    let include_root = kit_root.join("Include");
    let Ok(entries) = std::fs::read_dir(&include_root) else {
        return Vec::new();
    };
    let mut best: Option<(Vec<u32>, Vec<PathBuf>)> = None;
    for entry in entries.flatten() {
        let ver_name = entry.file_name().to_string_lossy().into_owned();
        let Some(parsed_ver) = parse_sdk_version(&ver_name) else {
            continue;
        };
        let dirs = collect_kit_includes(kit_root, &ver_name);
        if dirs.len() < 2 {
            continue;
        }
        let replace = match &best {
            None => true,
            Some((best_ver, _)) => parsed_ver > *best_ver,
        };
        if replace {
            best = Some((parsed_ver, dirs));
        }
    }
    best.map(|(_, dirs)| dirs).unwrap_or_default()
}

fn derive_kit_root_and_version(rc_path: &Path) -> Option<(&Path, &str)> {
    // Expected layout: <kit_root>\bin\<ver>\<arch>\rc.exe
    let arch_dir = rc_path.parent()?;
    let ver_dir = arch_dir.parent()?;
    let bin_dir = ver_dir.parent()?;
    let kit_root = bin_dir.parent()?;
    if !bin_dir
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("bin"))
    {
        return None;
    }
    let ver_name = ver_dir.file_name()?.to_str()?;
    Some((kit_root, ver_name))
}

fn resolve_sdk_include_dirs(rc_exe: Option<&Path>) -> Vec<PathBuf> {
    if let Some((kit_root, ver_name)) = rc_exe.and_then(derive_kit_root_and_version) {
        let dirs = collect_kit_includes(kit_root, ver_name);
        if dirs.len() >= 2 {
            return dirs;
        }
        let highest = find_highest_kit_includes(kit_root);
        if highest.len() >= 2 {
            return highest;
        }
    }

    // Fallback: WindowsSdkDir + WindowsSDKVersion env vars.
    if let (Ok(sdk_dir), Ok(sdk_ver)) = (
        std::env::var("WindowsSdkDir"),
        std::env::var("WindowsSDKVersion"),
    ) {
        let sdk_dir = sdk_dir.trim().trim_end_matches(['\\', '/']);
        let sdk_ver = sdk_ver.trim().trim_end_matches(['\\', '/']);
        if !sdk_dir.is_empty() && !sdk_ver.is_empty() {
            let dirs = collect_kit_includes(Path::new(sdk_dir), sdk_ver);
            if dirs.len() >= 2 {
                return dirs;
            }
        }
    }

    // Fallback: standard Windows Kits 10 Include roots.
    for kit_root in standard_windows_kit_roots() {
        let dirs = find_highest_kit_includes(&kit_root);
        if dirs.len() >= 2 {
            return dirs;
        }
    }

    Vec::new()
}
