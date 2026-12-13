fn main() {
    println!("cargo:rerun-if-changed=../../engine/sealbox-engine-7z/include/sealbox_7z.h");
    println!("cargo:rerun-if-changed=../../engine/sealbox-engine-7z/CMakeLists.txt");
    println!("cargo:rerun-if-changed=../../engine/sealbox-engine-7z/src/sealbox_7z.cpp");

    #[cfg(feature = "native-engine")]
    {
        let dst = cmake::Config::new("../../engine/sealbox-engine-7z").build();
        println!("cargo:rustc-link-search=native={}/lib", dst.display());
        println!("cargo:rustc-link-lib=static=sealbox_engine_7z");
    }
}
