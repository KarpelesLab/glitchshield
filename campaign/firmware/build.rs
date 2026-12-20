// Passes the linker script to the bare-metal link, wherever cargo is
// invoked from.
fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo::rerun-if-changed=link.x");
    println!("cargo::rustc-link-arg-bins=-T{dir}/link.x");
}
