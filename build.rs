fn main() {
    println!("cargo:rerun-if-changed=assets/lore-icon.ico");
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/lore-icon.ico");
        res.set("ProductName", "Lore");
        res.set("FileDescription", "Lore Knowledge Pack Compiler & CPU FAQ Agent");
        res.compile().expect("Failed to embed Windows icon resource");
    }
}
