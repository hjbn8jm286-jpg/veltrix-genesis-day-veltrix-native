# Ephemeral TLS Test Fixtures

All `.der` and `.pem` files in this directory are synthetic, non-secret ephemeral test certificates and test keys generated locally on demand by `scripts/gen_tls_test_certs.sh` (also invoked automatically from `crates/tls/build.rs` and `userspace/apps_tls/build.rs`).

They are intentionally excluded from version control (`.gitignore`) so no private key material is ever committed to Git.
