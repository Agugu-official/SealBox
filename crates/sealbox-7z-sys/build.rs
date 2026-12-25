fn main() {
    println!("cargo:rerun-if-changed=../../engine/sealbox-engine-7z/include/sealbox_7z.h");
    println!("cargo:rerun-if-changed=../../engine/sealbox-engine-7z/CMakeLists.txt");
    println!("cargo:rerun-if-changed=../../engine/sealbox-engine-7z/src/sevenzip_abi.hpp");
    println!("cargo:rerun-if-changed=../../engine/sealbox-engine-7z/src/internal.hpp");
    println!("cargo:rerun-if-changed=../../engine/sealbox-engine-7z/src/sealbox_7z.cpp");
    println!("cargo:rerun-if-changed=../../engine/sealbox-engine-7z/src/platform_fs.cpp");
    println!("cargo:rerun-if-changed=../../engine/sealbox-engine-7z/src/streams.cpp");
    println!("cargo:rerun-if-changed=../../engine/sealbox-engine-7z/src/callbacks.cpp");
    println!("cargo:rerun-if-changed=../../engine/sealbox-engine-7z/src/archive_write.cpp");
    println!("cargo:rerun-if-env-changed=SEALBOX_ENABLE_UNRAR");

    #[cfg(feature = "native-engine")]
    {
        // Cargo is authoritative. An environment override is only a consistency
        // check, never an independent switch for the linked native adapter.
        let enable_unrar = !cfg!(feature = "foss");
        if let Some(value) = std::env::var_os("SEALBOX_ENABLE_UNRAR") {
            let requested = match value.to_string_lossy().trim().to_ascii_lowercase().as_str() {
                "1" | "on" | "true" | "yes" => true,
                "0" | "off" | "false" | "no" => false,
                _ => panic!("SEALBOX_ENABLE_UNRAR must be ON or OFF"),
            };
            assert_eq!(
                requested, enable_unrar,
                "SEALBOX_ENABLE_UNRAR conflicts with the Cargo flavor; use OFF with --features foss or ON without foss"
            );
        }

        // Always build Release profile so MSVC links release CRT (/MD) matching Rust's msvcrt.lib.
        let dst = cmake::Config::new("../../engine/sealbox-engine-7z")
            .profile("Release")
            .define(
                "SEALBOX_ENABLE_UNRAR",
                if enable_unrar { "ON" } else { "OFF" },
            )
            .build();
        println!("cargo:rustc-link-search=native={}/lib", dst.display());
        println!("cargo:rustc-link-lib=static=sealbox_engine_7z");
        match std::env::var("CARGO_CFG_TARGET_OS").as_deref() {
            Ok("windows") => println!("cargo:rustc-link-lib=oleaut32"),
            Ok("macos") | Ok("ios") => println!("cargo:rustc-link-lib=c++"),
            Ok("linux") => {
                println!("cargo:rustc-link-lib=stdc++");
                println!("cargo:rustc-link-lib=dl");
            }
            Ok("android") => println!("cargo:rustc-link-lib=c++_shared"),
            _ => {}
        }
    }
}
