use std::path::PathBuf;
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let root = manifest_dir.parent().unwrap().parent().unwrap();
    let gen = root.join("scripts/gen_tls_test_certs.sh");
    println!("cargo:rerun-if-changed={}", gen.display());
    println!("cargo:rerun-if-changed={}", manifest_dir.join("testdata/ca_ed25519.der").display());
    let status = Command::new("bash")
        .arg(&gen)
        .status()
        .expect("invoke scripts/gen_tls_test_certs.sh");
    assert!(status.success(), "gen_tls_test_certs.sh failed");
}
