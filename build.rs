fn main() {
    // The runtime library, by name: no -dev package needed.
    println!("cargo:rustc-link-arg-bins=-l:libpam.so.0");
}
