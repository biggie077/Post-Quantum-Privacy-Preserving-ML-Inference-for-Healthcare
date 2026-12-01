//! Builds the zkVM guest with the RISC Zero toolchain, or embeds a prebuilt one.
//!
//! Set `PPML_PREBUILT_GUEST` to the absolute path of a guest binary (for
//! example `native/msz_lrs/prebuilt/msz-lrs-guest.bin`) to skip the RISC Zero
//! toolchain. Useful on hosts where `rzup` cannot run, such as glibc < 2.30.
//! The image ID is recomputed from the file, so it always matches what is
//! embedded, and is printed as a build warning for comparison.

use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=PPML_PREBUILT_GUEST");
    match env::var_os("PPML_PREBUILT_GUEST") {
        None => {
            risc0_build::embed_methods();
        }
        Some(path) => embed_prebuilt(PathBuf::from(path)),
    }
}

fn embed_prebuilt(path: PathBuf) {
    let path = fs::canonicalize(&path)
        .unwrap_or_else(|e| panic!("PPML_PREBUILT_GUEST={}: {e}", path.display()));
    println!("cargo:rerun-if-changed={}", path.display());
    let blob = fs::read(&path).expect("cannot read the prebuilt guest");
    let id = risc0_binfmt::compute_image_id(&blob)
        .expect("PPML_PREBUILT_GUEST is not a RISC Zero guest binary");
    println!("cargo:warning=using prebuilt guest {}, image ID {id}", path.display());
    let file = path.display().to_string();
    let source = format!(
        "pub const MSZ_LRS_GUEST_ELF: &[u8] = include_bytes!({file:?});\n\
         pub const MSZ_LRS_GUEST_PATH: &str = {file:?};\n\
         pub const MSZ_LRS_GUEST_ID: [u32; 8] = {:?};\n",
        id.as_words()
    );
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("methods.rs");
    fs::write(out, source).expect("cannot write methods.rs");
}
