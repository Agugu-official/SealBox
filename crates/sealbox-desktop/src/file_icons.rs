//! Pure-Rust 6-tier Material Icon Theme sprite-atlas classifier.
//!
//! Zero heap allocations on the lookup hot path: every archive row maps to a compact `i32`
//! cell index inside `assets/icons/material-atlas.png` (or `-1` for symlinks, which render
//! via the native red vector `SymlinkIcon` for highest security visibility).

#[cfg(test)]
pub const ATLAS_COLS: i32 = 16;
#[cfg(test)]
pub const ATLAS_ROWS: i32 = 11;
#[cfg(test)]
pub const ATLAS_CELL_PX: i32 = 48;
#[cfg(test)]
pub const ATLAS_DUAL_COUNT: i32 = 16;
#[cfg(test)]
pub const ATLAS_ICON_COUNT: i32 = ATLAS_COLS * ATLAS_ROWS;

/// Sentinel returned for symbolic links so the UI renders the native danger vector icon.
pub const ICON_SYMLINK: i32 = -1;

// Row 0 (0..15): Dark-mode slots with matching Light-mode contrast variants in Row 1 (16..31).
pub(crate) const ICON_JAVASCRIPT: i32 = 0;
pub(crate) const ICON_TEST_JS: i32 = 1;
pub(crate) const ICON_JSON: i32 = 2;
pub(crate) const ICON_LOCK: i32 = 3;
pub(crate) const ICON_DATABASE: i32 = 4;
pub(crate) const ICON_EDITORCONFIG: i32 = 5;
pub(crate) const ICON_TOML: i32 = 6;
pub(crate) const ICON_ZIP: i32 = 7;
pub(crate) const ICON_TABLE: i32 = 8;
pub(crate) const ICON_VERIFIED: i32 = 9;
pub(crate) const ICON_GITHUB_ACTIONS: i32 = 10;
pub(crate) const ICON_RUST: i32 = 11;
pub(crate) const ICON_CONSOLE: i32 = 12;
pub(crate) const ICON_KEY: i32 = 13;
pub(crate) const ICON_DOCUMENT: i32 = 14;
pub(crate) const ICON_FILE: i32 = 15;

// Row 2 (32..47): Exact repo, build, and config filenames.
pub(crate) const ICON_README: i32 = 32;
pub(crate) const ICON_CERTIFICATE: i32 = 33;
pub(crate) const ICON_CMAKE: i32 = 34;
pub(crate) const ICON_GIT: i32 = 35;
pub(crate) const ICON_DOCKER: i32 = 36;
pub(crate) const ICON_MAKEFILE: i32 = 37;
pub(crate) const ICON_NODEJS: i32 = 38;
pub(crate) const ICON_TSCONFIG: i32 = 39;
pub(crate) const ICON_GRADLE: i32 = 40;
pub(crate) const ICON_TUNE: i32 = 41;
pub(crate) const ICON_CLAUDE: i32 = 42;
pub(crate) const ICON_AGENT: i32 = 43;
pub(crate) const ICON_ESLINT: i32 = 44;
pub(crate) const ICON_PRETTIER: i32 = 45;
pub(crate) const ICON_NPM: i32 = 46;
pub(crate) const ICON_YARN: i32 = 47;

// Row 3 (48..63): Package managers, metadata, compound TS, and C-family/Go/Java.
pub(crate) const ICON_PNPM: i32 = 48;
pub(crate) const ICON_NIX: i32 = 49;
pub(crate) const ICON_BAZEL: i32 = 50;
pub(crate) const ICON_MESON: i32 = 51;
pub(crate) const ICON_CHANGELOG: i32 = 52;
pub(crate) const ICON_CONTRIBUTING: i32 = 53;
pub(crate) const ICON_CODEOWNERS: i32 = 54;
pub(crate) const ICON_FAVICON: i32 = 55;
pub(crate) const ICON_TEST_TS: i32 = 56;
pub(crate) const ICON_TS_DEF: i32 = 57;
pub(crate) const ICON_CPP: i32 = 58;
pub(crate) const ICON_HPP: i32 = 59;
pub(crate) const ICON_C: i32 = 60;
pub(crate) const ICON_H: i32 = 61;
pub(crate) const ICON_GO: i32 = 62;
pub(crate) const ICON_JAVA: i32 = 63;

// Row 4 (64..79): Systems, mobile, GPU, scripting, and TS/React.
pub(crate) const ICON_KOTLIN: i32 = 64;
pub(crate) const ICON_CSHARP: i32 = 65;
pub(crate) const ICON_SWIFT: i32 = 66;
pub(crate) const ICON_SLINT: i32 = 67;
pub(crate) const ICON_ZIG: i32 = 68;
pub(crate) const ICON_ASSEMBLY: i32 = 69;
pub(crate) const ICON_DART: i32 = 70;
pub(crate) const ICON_CUDA: i32 = 71;
pub(crate) const ICON_SHADER: i32 = 72;
pub(crate) const ICON_PROTO: i32 = 73;
pub(crate) const ICON_GRAPHQL: i32 = 74;
pub(crate) const ICON_GODOT: i32 = 75;
pub(crate) const ICON_POWERSHELL: i32 = 76;
pub(crate) const ICON_TYPESCRIPT: i32 = 77;
pub(crate) const ICON_REACT: i32 = 78;
pub(crate) const ICON_REACT_TS: i32 = 79;

// Row 5 (80..95): Dynamic languages and web markup/styles.
pub(crate) const ICON_PYTHON: i32 = 80;
pub(crate) const ICON_RUBY: i32 = 81;
pub(crate) const ICON_PHP: i32 = 82;
pub(crate) const ICON_LUA: i32 = 83;
pub(crate) const ICON_PERL: i32 = 84;
pub(crate) const ICON_R: i32 = 85;
pub(crate) const ICON_ELIXIR: i32 = 86;
pub(crate) const ICON_HASKELL: i32 = 87;
pub(crate) const ICON_SCALA: i32 = 88;
pub(crate) const ICON_CLOJURE: i32 = 89;
pub(crate) const ICON_HTML: i32 = 90;
pub(crate) const ICON_CSS: i32 = 91;
pub(crate) const ICON_SASS: i32 = 92;
pub(crate) const ICON_LESS: i32 = 93;
pub(crate) const ICON_VUE: i32 = 94;
pub(crate) const ICON_SVELTE: i32 = 95;

// Row 6 (96..111): Config, docs, office, diffs, discs, and media.
pub(crate) const ICON_ASTRO: i32 = 96;
pub(crate) const ICON_YAML: i32 = 97;
pub(crate) const ICON_XML: i32 = 98;
pub(crate) const ICON_SETTINGS: i32 = 99;
pub(crate) const ICON_MARKDOWN: i32 = 100;
pub(crate) const ICON_LOG: i32 = 101;
pub(crate) const ICON_PDF: i32 = 102;
pub(crate) const ICON_WORD: i32 = 103;
pub(crate) const ICON_POWERPOINT: i32 = 104;
pub(crate) const ICON_TEX: i32 = 105;
pub(crate) const ICON_DIFF: i32 = 106;
pub(crate) const ICON_DISC: i32 = 107;
pub(crate) const ICON_SVG: i32 = 108;
pub(crate) const ICON_IMAGE: i32 = 109;
pub(crate) const ICON_AUDIO: i32 = 110;
pub(crate) const ICON_VIDEO: i32 = 111;

// Row 7 (112..127): Fonts, binaries, maps, and auxiliary metadata.
pub(crate) const ICON_FONT: i32 = 112;
pub(crate) const ICON_EXE: i32 = 113;
pub(crate) const ICON_DLL: i32 = 114;
pub(crate) const ICON_LIB: i32 = 115;
pub(crate) const ICON_ANDROID: i32 = 116;
pub(crate) const ICON_WASM: i32 = 117;
pub(crate) const ICON_HEX: i32 = 118;
pub(crate) const ICON_XAML: i32 = 119;
pub(crate) const ICON_JS_MAP: i32 = 120;
pub(crate) const ICON_CSS_MAP: i32 = 121;
pub(crate) const ICON_JSCONFIG: i32 = 122;
pub(crate) const ICON_GODOT_ASSETS: i32 = 123;
pub(crate) const ICON_JSON_SCHEMA: i32 = 124;
pub(crate) const ICON_TASKFILE: i32 = 125;
pub(crate) const ICON_ROBOT: i32 = 126;
pub(crate) const ICON_CREDITS: i32 = 127;

// Rows 8..10 (128..175): 24 semantic folder pairs (closed, open).
pub(crate) const FOLDER_DEFAULT: (i32, i32) = (128, 129);
pub(crate) const FOLDER_SRC: (i32, i32) = (130, 131);
pub(crate) const FOLDER_TEST: (i32, i32) = (132, 133);
pub(crate) const FOLDER_DOCS: (i32, i32) = (134, 135);
pub(crate) const FOLDER_GITHUB: (i32, i32) = (136, 137);
pub(crate) const FOLDER_GH_WORKFLOWS: (i32, i32) = (138, 139);
pub(crate) const FOLDER_GIT: (i32, i32) = (140, 141);
pub(crate) const FOLDER_SCRIPTS: (i32, i32) = (142, 143);
pub(crate) const FOLDER_IMAGES: (i32, i32) = (144, 145);
pub(crate) const FOLDER_ANDROID: (i32, i32) = (146, 147);
pub(crate) const FOLDER_WINDOWS: (i32, i32) = (148, 149);
pub(crate) const FOLDER_LINUX: (i32, i32) = (150, 151);
pub(crate) const FOLDER_MACOS: (i32, i32) = (152, 153);
pub(crate) const FOLDER_PACKAGES: (i32, i32) = (154, 155);
pub(crate) const FOLDER_CORE: (i32, i32) = (156, 157);
pub(crate) const FOLDER_LIB: (i32, i32) = (158, 159);
pub(crate) const FOLDER_UI: (i32, i32) = (160, 161);
pub(crate) const FOLDER_CONFIG: (i32, i32) = (162, 163);
pub(crate) const FOLDER_DIST: (i32, i32) = (164, 165);
pub(crate) const FOLDER_IMPORT: (i32, i32) = (166, 167);
pub(crate) const FOLDER_INCLUDE: (i32, i32) = (168, 169);
pub(crate) const FOLDER_FONT: (i32, i32) = (170, 171);
pub(crate) const FOLDER_I18N: (i32, i32) = (172, 173);
pub(crate) const FOLDER_ARCHIVE: (i32, i32) = (174, 175);

/// Returns `(closed_icon_index, open_icon_index)` for a directory node without allocating.
pub fn classify_folder_icon_pair(full_path: &str, name: &str) -> (i32, i32) {
    let trimmed_path = trim_trailing_seps(full_path);
    let leaf = if !name.is_empty() {
        trim_trailing_seps(name)
    } else {
        path_leaf(trimmed_path)
    };

    if leaf.eq_ignore_ascii_case("workflows") && parent_leaf_eq(trimmed_path, ".github") {
        return FOLDER_GH_WORKFLOWS;
    }

    match_folder_name(leaf)
}

/// Classifies an archive entry into a sprite-atlas cell index using 6 strict priority tiers:
/// 1. `is_symlink` -> [`ICON_SYMLINK`] (`-1`, native red vector icon)
/// 2. `is_dir` -> semantic closed folder icon
/// 3. Path context (e.g. `.github/workflows/*.{yml,yaml}`)
/// 4. Exact filename (case-insensitive)
/// 5. Compound suffix (e.g. `*.test.mjs`, `*.spec.ts`, `*.d.ts`, `*.tar.zst`)
/// 6. Single extension fallback (90-120+ languages/formats)
pub fn classify_file_icon_index(
    full_path: &str,
    name: &str,
    is_dir: bool,
    is_symlink: bool,
) -> i32 {
    if is_symlink {
        return ICON_SYMLINK;
    }
    if is_dir {
        return classify_folder_icon_pair(full_path, name).0;
    }

    let path = trim_trailing_seps(full_path);
    let leaf = if !name.is_empty() {
        path_leaf(name)
    } else {
        path_leaf(path)
    };

    // Tier 3: Path-context rules
    if is_github_workflow_file(path, leaf) {
        return ICON_GITHUB_ACTIONS;
    }

    // Tier 4: Exact filename rules (ASCII case-insensitive, zero heap alloc)
    if let Some(icon) = match_exact_filename(leaf) {
        return icon;
    }

    // Tier 5: Compound suffix rules
    if let Some(icon) = match_compound_suffix(leaf) {
        return icon;
    }

    // Tier 6: Single suffix rules
    if let Some(ext) = single_extension(leaf) {
        return match_single_extension(ext);
    }

    ICON_FILE
}

fn match_folder_name(leaf: &str) -> (i32, i32) {
    let mut buf = [0u8; 64];
    let Some(lower) = to_ascii_lower_stack(leaf, &mut buf) else {
        return FOLDER_DEFAULT;
    };
    match lower {
        "src" | "source" | "sources" => FOLDER_SRC,
        "tests" | "test" | "__tests__" | "spec" | "specs" => FOLDER_TEST,
        "docs" | "doc" | "documentation" => FOLDER_DOCS,
        ".github" => FOLDER_GITHUB,
        ".git" => FOLDER_GIT,
        "scripts" | "script" | "bin" => FOLDER_SCRIPTS,
        "assets" | "images" | "img" | "icons" | "res" | "resources" | "media" => FOLDER_IMAGES,
        "android" => FOLDER_ANDROID,
        "platform" | "windows" | "win" | "win32" | "win64" | "windows-shell" => FOLDER_WINDOWS,
        "linux" => FOLDER_LINUX,
        "macos" | "darwin" | "osx" | "mac" => FOLDER_MACOS,
        "crates" | "packages" | "modules" | "pkg" => FOLDER_PACKAGES,
        "engine" | "core" => FOLDER_CORE,
        "lib" | "libs" => FOLDER_LIB,
        "ui" | "components" | "views" | "widgets" => FOLDER_UI,
        "config" | "configs" | ".agents" | ".vscode" | ".idea" => FOLDER_CONFIG,
        "build" | "dist" | "out" | "target" | "output" => FOLDER_DIST,
        "vendor" | "third_party" | "third-party" | "node_modules" | "deps" => FOLDER_IMPORT,
        "include" | "headers" => FOLDER_INCLUDE,
        "fonts" | "font" => FOLDER_FONT,
        "i18n" | "locales" | "l10n" | "lang" => FOLDER_I18N,
        "archive" | "archives" | "backup" | "backups" => FOLDER_ARCHIVE,
        _ => FOLDER_DEFAULT,
    }
}

fn match_exact_filename(leaf: &str) -> Option<i32> {
    let mut buf = [0u8; 96];
    let lower = to_ascii_lower_stack(leaf, &mut buf)?;

    if matches!(
        lower,
        "readme" | "readme.md" | "readme.mdx" | "readme.txt" | "readme.rst"
    ) || lower.starts_with("readme.")
    {
        return Some(ICON_README);
    }
    if matches!(lower, "license" | "copying" | "notice" | "unlicense")
        || lower.starts_with("license.")
        || lower.starts_with("license-")
        || lower.starts_with("license_")
        || lower.starts_with("copying.")
    {
        return Some(ICON_CERTIFICATE);
    }
    if matches!(lower, "changelog" | "changelog.md" | "history.md")
        || lower.starts_with("changelog.")
    {
        return Some(ICON_CHANGELOG);
    }
    if matches!(lower, "contributing" | "contributing.md")
        || lower.starts_with("contributing.")
    {
        return Some(ICON_CONTRIBUTING);
    }
    if matches!(lower, "credits" | "credits.md" | "third_party_notices.md" | "authors" | "authors.md") {
        return Some(ICON_CREDITS);
    }
    if matches!(lower, "codeowners") {
        return Some(ICON_CODEOWNERS);
    }
    if matches!(lower, "agents.md" | "gemini.md") {
        return Some(ICON_AGENT);
    }
    if lower == "claude.md" {
        return Some(ICON_CLAUDE);
    }
    if lower == "robots.txt" {
        return Some(ICON_ROBOT);
    }
    if lower == "cmakelists.txt" {
        return Some(ICON_CMAKE);
    }
    if matches!(lower, "cargo.toml") {
        return Some(ICON_RUST);
    }
    if matches!(lower, "cargo.lock") {
        return Some(ICON_LOCK);
    }
    if matches!(
        lower,
        ".gitignore" | ".gitattributes" | ".gitmodules" | ".gitkeep" | ".mailmap"
    ) {
        return Some(ICON_GIT);
    }
    if lower == ".editorconfig" {
        return Some(ICON_EDITORCONFIG);
    }
    if lower == "dockerfile"
        || lower.starts_with("dockerfile.")
        || lower.ends_with(".dockerfile")
        || matches!(
            lower,
            ".dockerignore"
                | "docker-compose.yml"
                | "docker-compose.yaml"
                | "compose.yml"
                | "compose.yaml"
        )
        || (lower.starts_with("docker-compose.") && (lower.ends_with(".yml") || lower.ends_with(".yaml")))
    {
        return Some(ICON_DOCKER);
    }
    if matches!(lower, "makefile" | "gnumakefile" | "bsdmakefile") {
        return Some(ICON_MAKEFILE);
    }
    if matches!(lower, "package.json" | "package-lock.json") {
        return Some(ICON_NODEJS);
    }
    if lower == "tsconfig.json" || (lower.starts_with("tsconfig.") && lower.ends_with(".json")) {
        return Some(ICON_TSCONFIG);
    }
    if lower == "jsconfig.json" || (lower.starts_with("jsconfig.") && lower.ends_with(".json")) {
        return Some(ICON_JSCONFIG);
    }
    if matches!(
        lower,
        "build.gradle" | "build.gradle.kts" | "settings.gradle" | "settings.gradle.kts" | "gradlew" | "gradlew.bat"
    ) {
        return Some(ICON_GRADLE);
    }
    if lower == ".env" || lower.starts_with(".env.") {
        return Some(ICON_TUNE);
    }
    if lower.starts_with(".eslintrc") || lower.starts_with("eslint.config.") {
        return Some(ICON_ESLINT);
    }
    if lower.starts_with(".prettierrc") || lower.starts_with("prettier.config.") {
        return Some(ICON_PRETTIER);
    }
    if matches!(lower, ".npmrc" | ".npmignore") {
        return Some(ICON_NPM);
    }
    if lower == "yarn.lock" || lower.starts_with(".yarnrc") {
        return Some(ICON_YARN);
    }
    if matches!(lower, "pnpm-lock.yaml" | "pnpm-workspace.yaml" | ".pnpmfile.cjs") {
        return Some(ICON_PNPM);
    }
    if matches!(lower, "build" | "workspace" | "workspace.bazel" | "build.bazel") {
        return Some(ICON_BAZEL);
    }
    if matches!(lower, "meson.build" | "meson_options.txt") {
        return Some(ICON_MESON);
    }
    if matches!(lower, "taskfile.yml" | "taskfile.yaml" | "justfile") {
        return Some(ICON_TASKFILE);
    }
    if matches!(lower, "favicon.ico" | "favicon.png" | "favicon.svg") {
        return Some(ICON_FAVICON);
    }
    if lower.ends_with(".lock") && lower.len() > 5 {
        return Some(ICON_LOCK);
    }
    None
}

fn match_compound_suffix(leaf: &str) -> Option<i32> {
    let mut buf = [0u8; 96];
    let lower = to_ascii_lower_suffix(leaf, &mut buf);

    if has_any_suffix(
        lower,
        &[
            ".test.js",
            ".test.mjs",
            ".test.cjs",
            ".test.jsx",
            ".spec.js",
            ".spec.mjs",
            ".spec.cjs",
            ".spec.jsx",
        ],
    ) {
        return Some(ICON_TEST_JS);
    }
    if has_any_suffix(
        lower,
        &[".test.ts", ".test.tsx", ".spec.ts", ".spec.tsx"],
    ) {
        return Some(ICON_TEST_TS);
    }
    if has_any_suffix(lower, &[".d.ts", ".d.mts", ".d.cts"]) {
        return Some(ICON_TS_DEF);
    }
    if has_any_suffix(
        lower,
        &[
            ".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tar.lz4", ".tar.lz5", ".tar.br",
            ".tar.lz",
        ],
    ) {
        return Some(ICON_ZIP);
    }
    if has_any_suffix(lower, &[".js.map", ".mjs.map", ".cjs.map", ".ts.map"]) {
        return Some(ICON_JS_MAP);
    }
    if lower.ends_with(".css.map") {
        return Some(ICON_CSS_MAP);
    }
    if lower.ends_with(".schema.json") {
        return Some(ICON_JSON_SCHEMA);
    }
    if has_any_suffix(lower, &[".min.js", ".min.mjs", ".min.cjs"]) {
        return Some(ICON_JAVASCRIPT);
    }
    if lower.ends_with(".min.css") {
        return Some(ICON_CSS);
    }
    None
}

fn match_single_extension(ext: &str) -> i32 {
    let mut buf = [0u8; 24];
    let Some(lower) = to_ascii_lower_stack(ext, &mut buf) else {
        return ICON_FILE;
    };

    match lower {
        // C / C++ (headers distinctly purple, sources blue)
        "cpp" | "cc" | "cxx" | "c++" | "cppm" | "ixx" => ICON_CPP,
        "hpp" | "hh" | "hxx" | "h++" | "inl" => ICON_HPP,
        "c" => ICON_C,
        "h" => ICON_H,

        // Systems & mobile
        "rs" => ICON_RUST,
        "go" => ICON_GO,
        "java" | "jar" | "class" => ICON_JAVA,
        "kt" | "kts" => ICON_KOTLIN,
        "cs" | "csx" => ICON_CSHARP,
        "swift" => ICON_SWIFT,
        "slint" => ICON_SLINT,
        "zig" | "zon" => ICON_ZIG,
        "asm" | "s" | "nasm" => ICON_ASSEMBLY,
        "dart" => ICON_DART,
        "cu" | "cuh" => ICON_CUDA,
        "glsl" | "hlsl" | "wgsl" | "vert" | "frag" | "comp" | "geom" | "metal" => ICON_SHADER,
        "proto" => ICON_PROTO,
        "graphql" | "gql" => ICON_GRAPHQL,
        "gd" | "gdscript" | "tscn" | "tres" => ICON_GODOT,
        "godot" | "import" | "uid" => ICON_GODOT_ASSETS,
        "nix" => ICON_NIX,
        "bzl" | "bazel" => ICON_BAZEL,
        "gradle" => ICON_GRADLE,

        // Scripts & frontend
        "ps1" | "psm1" | "psd1" => ICON_POWERSHELL,
        "sh" | "bash" | "zsh" | "fish" | "ksh" | "bat" | "cmd" => ICON_CONSOLE,
        "js" | "mjs" | "cjs" => ICON_JAVASCRIPT,
        "ts" | "mts" | "cts" => ICON_TYPESCRIPT,
        "jsx" => ICON_REACT,
        "tsx" => ICON_REACT_TS,
        "py" | "pyi" | "pyw" => ICON_PYTHON,
        "rb" | "rake" | "gemspec" => ICON_RUBY,
        "php" | "phtml" => ICON_PHP,
        "lua" | "luau" => ICON_LUA,
        "pl" | "pm" => ICON_PERL,
        "r" | "rmd" => ICON_R,
        "ex" | "exs" => ICON_ELIXIR,
        "hs" | "lhs" => ICON_HASKELL,
        "scala" | "sc" => ICON_SCALA,
        "clj" | "cljs" | "cljc" | "edn" => ICON_CLOJURE,
        "html" | "htm" | "xhtml" => ICON_HTML,
        "css" => ICON_CSS,
        "scss" | "sass" => ICON_SASS,
        "less" => ICON_LESS,
        "vue" => ICON_VUE,
        "svelte" => ICON_SVELTE,
        "astro" => ICON_ASTRO,
        "sql" | "sqlite" | "sqlite3" | "db" | "mdb" => ICON_DATABASE,
        "xaml" | "ui" => ICON_XAML,

        // Config & docs
        "json" | "jsonc" | "json5" | "hjson" => ICON_JSON,
        "toml" => ICON_TOML,
        "yml" | "yaml" => ICON_YAML,
        "xml" | "plist" | "csproj" | "vcxproj" | "rc" | "manifest" | "svgz" | "nuspec" => {
            ICON_XML
        }
        "ini" | "cfg" | "conf" | "props" | "targets" | "properties" | "env" | "def" => {
            ICON_SETTINGS
        }
        "cmake" => ICON_CMAKE,
        "mk" => ICON_MAKEFILE,
        "md" | "mdx" | "markdown" => ICON_MARKDOWN,
        "txt" | "rst" | "adoc" | "text" => ICON_DOCUMENT,
        "log" => ICON_LOG,
        "csv" | "tsv" | "xls" | "xlsx" | "ods" => ICON_TABLE,
        "pdf" => ICON_PDF,
        "doc" | "docx" | "odt" | "rtf" => ICON_WORD,
        "ppt" | "pptx" | "odp" => ICON_POWERPOINT,
        "tex" | "latex" | "bib" => ICON_TEX,
        "diff" | "patch" => ICON_DIFF,

        // Archives, discs & recovery/vault
        "7z" | "zip" | "rar" | "tar" | "gz" | "tgz" | "bz2" | "tbz2" | "xz" | "txz" | "zst"
        | "tzst" | "lz4" | "lz5" | "lizard" | "br" | "cab" | "arj" | "lzh" | "cbz" | "cbr" => {
            ICON_ZIP
        }
        "iso" | "img" | "dmg" | "vhd" | "vhdx" | "wim" => ICON_DISC,
        "par2" | "sig" | "asc" | "sha256" | "blake3" | "md5" => ICON_VERIFIED,
        "sbvault" | "sbkey" | "key" | "pem" | "crt" | "cer" | "pfx" | "p12" => ICON_KEY,
        "lock" => ICON_LOCK,

        // Images, audio, video & fonts
        "svg" => ICON_SVG,
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "ico" | "tiff" | "tif" | "avif"
        | "qoi" | "jxl" => ICON_IMAGE,
        "mp3" | "wav" | "ogg" | "flac" | "m4a" | "aac" | "opus" | "wma" => ICON_AUDIO,
        "mp4" | "mkv" | "avi" | "mov" | "webm" | "wmv" | "flv" | "m4v" => ICON_VIDEO,
        "ttf" | "otf" | "woff" | "woff2" | "eot" => ICON_FONT,

        // Binaries & packages
        "exe" | "msi" | "appimage" | "deb" | "rpm" => ICON_EXE,
        "dll" | "so" | "dylib" | "sys" => ICON_DLL,
        "lib" | "a" | "rlib" | "obj" | "o" | "pdb" => ICON_LIB,
        "apk" | "aab" | "dex" => ICON_ANDROID,
        "wasm" | "wat" => ICON_WASM,
        "bin" | "dat" | "raw" | "hex" | "elf" => ICON_HEX,

        _ => ICON_FILE,
    }
}

fn trim_trailing_seps(s: &str) -> &str {
    s.trim_end_matches(['/', '\\'])
}

fn path_leaf(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

fn parent_leaf_eq(path: &str, expected: &str) -> bool {
    let trimmed = trim_trailing_seps(path);
    let Some((parent, _)) = trimmed.rsplit_once(['/', '\\']) else {
        return false;
    };
    path_leaf(trim_trailing_seps(parent)).eq_ignore_ascii_case(expected)
}

fn is_github_workflow_file(full_path: &str, leaf: &str) -> bool {
    let is_yaml = leaf
        .rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml"));
    if !is_yaml {
        return false;
    }
    let Some((parent, _)) = full_path.rsplit_once(['/', '\\']) else {
        return false;
    };
    let parent = trim_trailing_seps(parent);
    path_leaf(parent).eq_ignore_ascii_case("workflows") && parent_leaf_eq(parent, ".github")
}

fn single_extension(leaf: &str) -> Option<&str> {
    let (stem, ext) = leaf.rsplit_once('.')?;
    if stem.is_empty() || ext.is_empty() {
        None
    } else {
        Some(ext)
    }
}

fn has_any_suffix(s: &str, suffixes: &[&str]) -> bool {
    suffixes.iter().any(|suffix| s.ends_with(suffix))
}

fn to_ascii_lower_stack<'a>(s: &str, buf: &'a mut [u8]) -> Option<&'a str> {
    let bytes = s.as_bytes();
    if bytes.len() > buf.len() || !bytes.is_ascii() {
        return None;
    }
    for (dst, &src) in buf.iter_mut().zip(bytes.iter()) {
        *dst = src.to_ascii_lowercase();
    }
    std::str::from_utf8(&buf[..bytes.len()]).ok()
}

fn to_ascii_lower_suffix<'a>(s: &str, buf: &'a mut [u8]) -> &'a str {
    let bytes = s.as_bytes();
    let start = bytes.len().saturating_sub(buf.len());
    let slice = &bytes[start..];
    for (dst, &src) in buf.iter_mut().zip(slice.iter()) {
        *dst = if src.is_ascii() {
            src.to_ascii_lowercase()
        } else {
            b'?'
        };
    }
    std::str::from_utf8(&buf[..slice.len()]).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    const ATLAS_PNG: &[u8] = include_bytes!("../assets/icons/material-atlas.png");

    #[test]
    fn atlas_png_header_matches_declared_grid() {
        assert!(ATLAS_PNG.len() > 24);
        assert_eq!(&ATLAS_PNG[0..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(&ATLAS_PNG[12..16], b"IHDR");
        let w = u32::from_be_bytes([ATLAS_PNG[16], ATLAS_PNG[17], ATLAS_PNG[18], ATLAS_PNG[19]]);
        let h = u32::from_be_bytes([ATLAS_PNG[20], ATLAS_PNG[21], ATLAS_PNG[22], ATLAS_PNG[23]]);
        assert_eq!(w as i32, ATLAS_COLS * ATLAS_CELL_PX);
        assert_eq!(h as i32, ATLAS_ROWS * ATLAS_CELL_PX);
    }

    #[test]
    fn all_icon_constants_and_folder_pairs_are_in_bounds() {
        let single_icons = [
            ICON_JAVASCRIPT,
            ICON_TEST_JS,
            ICON_JSON,
            ICON_LOCK,
            ICON_DATABASE,
            ICON_EDITORCONFIG,
            ICON_TOML,
            ICON_ZIP,
            ICON_TABLE,
            ICON_VERIFIED,
            ICON_GITHUB_ACTIONS,
            ICON_RUST,
            ICON_CONSOLE,
            ICON_KEY,
            ICON_DOCUMENT,
            ICON_FILE,
            ICON_README,
            ICON_CERTIFICATE,
            ICON_CMAKE,
            ICON_GIT,
            ICON_DOCKER,
            ICON_MAKEFILE,
            ICON_NODEJS,
            ICON_TSCONFIG,
            ICON_GRADLE,
            ICON_TUNE,
            ICON_CLAUDE,
            ICON_AGENT,
            ICON_ESLINT,
            ICON_PRETTIER,
            ICON_NPM,
            ICON_YARN,
            ICON_PNPM,
            ICON_NIX,
            ICON_BAZEL,
            ICON_MESON,
            ICON_CHANGELOG,
            ICON_CONTRIBUTING,
            ICON_CODEOWNERS,
            ICON_FAVICON,
            ICON_TEST_TS,
            ICON_TS_DEF,
            ICON_CPP,
            ICON_HPP,
            ICON_C,
            ICON_H,
            ICON_GO,
            ICON_JAVA,
            ICON_KOTLIN,
            ICON_CSHARP,
            ICON_SWIFT,
            ICON_SLINT,
            ICON_ZIG,
            ICON_ASSEMBLY,
            ICON_DART,
            ICON_CUDA,
            ICON_SHADER,
            ICON_PROTO,
            ICON_GRAPHQL,
            ICON_GODOT,
            ICON_POWERSHELL,
            ICON_TYPESCRIPT,
            ICON_REACT,
            ICON_REACT_TS,
            ICON_PYTHON,
            ICON_RUBY,
            ICON_PHP,
            ICON_LUA,
            ICON_PERL,
            ICON_R,
            ICON_ELIXIR,
            ICON_HASKELL,
            ICON_SCALA,
            ICON_CLOJURE,
            ICON_HTML,
            ICON_CSS,
            ICON_SASS,
            ICON_LESS,
            ICON_VUE,
            ICON_SVELTE,
            ICON_ASTRO,
            ICON_YAML,
            ICON_XML,
            ICON_SETTINGS,
            ICON_MARKDOWN,
            ICON_LOG,
            ICON_PDF,
            ICON_WORD,
            ICON_POWERPOINT,
            ICON_TEX,
            ICON_DIFF,
            ICON_DISC,
            ICON_SVG,
            ICON_IMAGE,
            ICON_AUDIO,
            ICON_VIDEO,
            ICON_FONT,
            ICON_EXE,
            ICON_DLL,
            ICON_LIB,
            ICON_ANDROID,
            ICON_WASM,
            ICON_HEX,
            ICON_XAML,
            ICON_JS_MAP,
            ICON_CSS_MAP,
            ICON_JSCONFIG,
            ICON_GODOT_ASSETS,
            ICON_JSON_SCHEMA,
            ICON_TASKFILE,
            ICON_ROBOT,
            ICON_CREDITS,
        ];
        for idx in single_icons {
            assert!(
                (0..ATLAS_ICON_COUNT).contains(&idx),
                "icon index {idx} out of range 0..{ATLAS_ICON_COUNT}"
            );
            if idx < ATLAS_DUAL_COUNT {
                assert!(idx + ATLAS_DUAL_COUNT < ATLAS_ICON_COUNT);
            }
        }

        let folder_pairs = [
            FOLDER_DEFAULT,
            FOLDER_SRC,
            FOLDER_TEST,
            FOLDER_DOCS,
            FOLDER_GITHUB,
            FOLDER_GH_WORKFLOWS,
            FOLDER_GIT,
            FOLDER_SCRIPTS,
            FOLDER_IMAGES,
            FOLDER_ANDROID,
            FOLDER_WINDOWS,
            FOLDER_LINUX,
            FOLDER_MACOS,
            FOLDER_PACKAGES,
            FOLDER_CORE,
            FOLDER_LIB,
            FOLDER_UI,
            FOLDER_CONFIG,
            FOLDER_DIST,
            FOLDER_IMPORT,
            FOLDER_INCLUDE,
            FOLDER_FONT,
            FOLDER_I18N,
            FOLDER_ARCHIVE,
        ];
        for (closed, open) in folder_pairs {
            assert!((0..ATLAS_ICON_COUNT).contains(&closed));
            assert!((0..ATLAS_ICON_COUNT).contains(&open));
            assert_ne!(closed, open);
        }
    }

    #[test]
    fn six_tier_file_classification_rules() {
        // Tier 1: symlink always wins
        assert_eq!(
            classify_file_icon_index("src/main.rs", "main.rs", false, true),
            ICON_SYMLINK
        );
        assert_eq!(
            classify_file_icon_index("src", "src", true, true),
            ICON_SYMLINK
        );

        // Tier 2: directories map to closed semantic folder index
        assert_eq!(
            classify_file_icon_index("crates/sealbox-desktop/src", "src", true, false),
            FOLDER_SRC.0
        );
        assert_eq!(
            classify_file_icon_index("SealBox/.github/workflows", "workflows", true, false),
            FOLDER_GH_WORKFLOWS.0
        );

        // Tier 3: path context
        assert_eq!(
            classify_file_icon_index(".github/workflows/ci.yml", "ci.yml", false, false),
            ICON_GITHUB_ACTIONS
        );
        assert_eq!(
            classify_file_icon_index(
                "SealBox\\.github\\workflows\\release.YAML",
                "release.YAML",
                false,
                false
            ),
            ICON_GITHUB_ACTIONS
        );
        assert_eq!(
            classify_file_icon_index("docs/ci.yml", "ci.yml", false, false),
            ICON_YAML
        );

        // Tier 4: exact filenames
        assert_eq!(
            classify_file_icon_index("CMakeLists.txt", "CMakeLists.txt", false, false),
            ICON_CMAKE
        );
        assert_eq!(
            classify_file_icon_index("Cargo.toml", "Cargo.toml", false, false),
            ICON_RUST
        );
        assert_eq!(
            classify_file_icon_index("Cargo.lock", "Cargo.lock", false, false),
            ICON_LOCK
        );
        assert_eq!(
            classify_file_icon_index("README.md", "README.md", false, false),
            ICON_README
        );
        assert_eq!(
            classify_file_icon_index("LICENSE", "LICENSE", false, false),
            ICON_CERTIFICATE
        );
        assert_eq!(
            classify_file_icon_index(".gitignore", ".gitignore", false, false),
            ICON_GIT
        );
        assert_eq!(
            classify_file_icon_index(".editorconfig", ".editorconfig", false, false),
            ICON_EDITORCONFIG
        );
        assert_eq!(
            classify_file_icon_index("AGENTS.md", "AGENTS.md", false, false),
            ICON_AGENT
        );

        // Tier 5: compound suffixes
        let test_mjs = classify_file_icon_index("scripts/safe-git.test.mjs", "safe-git.test.mjs", false, false);
        let plain_mjs = classify_file_icon_index("scripts/safe-git.mjs", "safe-git.mjs", false, false);
        assert_eq!(test_mjs, ICON_TEST_JS);
        assert_eq!(plain_mjs, ICON_JAVASCRIPT);
        assert_ne!(test_mjs, plain_mjs);
        assert_eq!(
            classify_file_icon_index("web/types.d.ts", "types.d.ts", false, false),
            ICON_TS_DEF
        );
        assert_eq!(
            classify_file_icon_index("backup.tar.zst", "backup.tar.zst", false, false),
            ICON_ZIP
        );
        assert_eq!(
            classify_file_icon_index("app.spec.ts", "app.spec.ts", false, false),
            ICON_TEST_TS
        );

        // Tier 6: single suffixes (distinct C++ vs HPP vs C vs H, PS1 vs SH, etc.)
        let cpp = classify_file_icon_index("engine/archive_write.cpp", "archive_write.cpp", false, false);
        let hpp = classify_file_icon_index("engine/internal.hpp", "internal.hpp", false, false);
        let c = classify_file_icon_index("src/main.c", "main.c", false, false);
        let h = classify_file_icon_index("include/api.h", "api.h", false, false);
        assert_eq!(cpp, ICON_CPP);
        assert_eq!(hpp, ICON_HPP);
        assert_eq!(c, ICON_C);
        assert_eq!(h, ICON_H);
        assert_ne!(cpp, hpp);
        assert_ne!(c, h);

        assert_eq!(
            classify_file_icon_index("scripts/build-7z.ps1", "build-7z.ps1", false, false),
            ICON_POWERSHELL
        );
        assert_eq!(
            classify_file_icon_index("scripts/build-7z.sh", "build-7z.sh", false, false),
            ICON_CONSOLE
        );
        assert_eq!(
            classify_file_icon_index("ui/app.slint", "app.slint", false, false),
            ICON_SLINT
        );
        assert_eq!(
            classify_file_icon_index("vault/secrets.sbvault", "secrets.sbvault", false, false),
            ICON_KEY
        );
        assert_eq!(
            classify_file_icon_index("data/check.par2", "check.par2", false, false),
            ICON_VERIFIED
        );
        assert_eq!(
            classify_file_icon_index("misc/unknown.xyz", "unknown.xyz", false, false),
            ICON_FILE
        );
        assert_eq!(
            classify_file_icon_index("misc/NOEXT", "NOEXT", false, false),
            ICON_FILE
        );
        // Non-ASCII names safely fall back to ICON_FILE (or matching ASCII extension)
        assert_eq!(
            classify_file_icon_index("文档/说明.txt", "说明.txt", false, false),
            ICON_DOCUMENT
        );
        assert_eq!(
            classify_file_icon_index("文档/无后缀", "无后缀", false, false),
            ICON_FILE
        );
    }

    #[test]
    fn semantic_folder_pairs_match_expected_names() {
        let cases = [
            ("root/src", "src", FOLDER_SRC),
            ("root/tests", "tests", FOLDER_TEST),
            ("root/docs", "docs", FOLDER_DOCS),
            (".github", ".github", FOLDER_GITHUB),
            (".github/workflows", "workflows", FOLDER_GH_WORKFLOWS),
            ("workflows", "workflows", FOLDER_DEFAULT),
            (".git", ".git", FOLDER_GIT),
            ("scripts", "scripts", FOLDER_SCRIPTS),
            ("assets", "assets", FOLDER_IMAGES),
            ("android", "android", FOLDER_ANDROID),
            ("platform", "platform", FOLDER_WINDOWS),
            ("platform/linux", "linux", FOLDER_LINUX),
            ("platform/macos", "macos", FOLDER_MACOS),
            ("crates", "crates", FOLDER_PACKAGES),
            ("engine", "engine", FOLDER_CORE),
            ("lib", "lib", FOLDER_LIB),
            ("ui", "ui", FOLDER_UI),
            (".agents", ".agents", FOLDER_CONFIG),
            ("out", "out", FOLDER_DIST),
            ("vendor", "vendor", FOLDER_IMPORT),
            ("include", "include", FOLDER_INCLUDE),
            ("fonts", "fonts", FOLDER_FONT),
            ("locales", "locales", FOLDER_I18N),
            ("backups", "backups", FOLDER_ARCHIVE),
            ("random_folder", "random_folder", FOLDER_DEFAULT),
        ];
        for (path, name, expected) in cases {
            assert_eq!(
                classify_folder_icon_pair(path, name),
                expected,
                "folder {path} ({name})"
            );
        }
    }
}
