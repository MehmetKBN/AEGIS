fn main() {
    let mc_dir = sqlite3mc_src::source_dir();
    cc::Build::new()
        .file(mc_dir.join(sqlite3mc_src::SOURCE_FILE))
        .include(mc_dir)
        .define("CODEC_TYPE", "CODEC_TYPE_SQLCIPHER")
        .define("SQLITE_HAS_CODEC", "1")
        .define("SQLITE_TEMP_STORE", "2")
        .define("SQLITE_THREADSAFE", "1")
        .define("SQLITE_ENABLE_FTS5", "1")
        .define("SQLITE_ENABLE_JSON1", "1")
        .define("SQLITE_OMIT_LOAD_EXTENSION", "1")
        .define("SQLITE_DQS", "0")
        .warnings(false)
        .compile("sqlcipher");

    println!("cargo:rustc-link-lib=advapi32");
    tauri_build::build();
}
