fn main() {
    let app_name = "GameNetCheck";
    let version = env!("CARGO_PKG_VERSION");
    let target_arch = std::env::consts::ARCH;

    println!("{} v{}", app_name, version);
    println!("Architecture: {}", target_arch);
}
