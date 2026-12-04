// Helper binary for generating foreign-language bindings:
//   cargo run --features bindgen --bin uniffi-bindgen -- \
//     generate --library target/release/libironvault_core.so --language kotlin --out-dir <dir>
fn main() {
    uniffi::uniffi_bindgen_main()
}
