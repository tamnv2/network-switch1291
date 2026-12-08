fn main() {
    println!("cargo:rerun-if-changed=assets/network.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut r = winresource::WindowsResource::new();
        r.set_icon("assets/network.ico");
        r.set("ProductName", "Network Switch 1291");
        r.set("FileDescription", "Network Switch 1291");
        r.set_manifest(r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges></security></trustInfo></assembly>"#);
        r.compile()
            .expect("Windows icon/resource compilation failed");
    }
}
