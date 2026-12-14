fn main() {
    println!("cargo:rerun-if-changed=../../engine/sealbox-engine-7z/include/sealbox_7z.h");
    println!("cargo:rerun-if-changed=../../engine/sealbox-engine-7z/CMakeLists.txt");
    println!("cargo:rerun-if-changed=../../engine/sealbox-engine-7z/src/sevenzip_abi.hpp");
    println!("cargo:rerun-if-changed=../../engine/sealbox-engine-7z/src/sealbox_7z.cpp");

    #[cfg(feature = "native-engine")]
    {
        // Always build Release profile so MSVC links release CRT (/MD) matching Rust's msvcrt.lib.
        let dst = cmake::Config::new("../../engine/sealbox-engine-7z")
            .profile("Release")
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
