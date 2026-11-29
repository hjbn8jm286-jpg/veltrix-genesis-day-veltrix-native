// Veltrix Native — ARM64 notes
//
// Genesis 0.0.1 boots as a UEFI application (aarch64-unknown-uefi).
// The Rust `uefi` crate supplies the PE/COFF entry; this file documents
// the future handoff point for a custom EL1 entry once we exit boot services
// and own the machine without firmware runtime.
//
// Future (post-0.0.1) assembly responsibilities:
//   - exception vector table
//   - EL2→EL1 transition helpers
//   - context switch stubs for the microkernel
//
// Kept as a tracked artifact so the Assembly requirement is explicit and
// versioned. Linked optionally by build scripts in later milestones.

.global veltrix_asm_marker
veltrix_asm_marker:
    ret
