fn main() {
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/icon.ico");
        res.set("ProductName", "GameNetCheck");
        res.set("FileDescription", "Network diagnostics tool");
        res.set("FileVersion", "3.1.0");
        res.set("ProductVersion", "3.1.0");
        res.set("LegalCopyright", "Copyright © 2025");
        res.compile().expect("Failed to compile Windows resources");
    }
}
