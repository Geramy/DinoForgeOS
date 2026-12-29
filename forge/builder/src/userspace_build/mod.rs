//! Ring-3 userspace ELF64 builder, Clang C++/musl demo compiler, SDK/sysroot stager,
//! and `BINFS.PACK` packer.

mod cpp_demos;
mod rust_bins;
mod staging;

pub use rust_bins::{UserspaceArtifacts, build_userspace_and_binfs};
