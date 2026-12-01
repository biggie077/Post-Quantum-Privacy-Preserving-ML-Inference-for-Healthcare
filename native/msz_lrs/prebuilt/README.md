# Prebuilt zkVM guest

`msz-lrs-guest.bin` is the RISC Zero guest (`methods/guest`) compiled with the
RISC Zero toolchain, for hosts where that toolchain cannot be installed (for
example `rzup` needs glibc 2.30 or newer, so it does not run on CentOS 7).

| | |
| --- | --- |
| Image ID | `5962a41d672ace03b8cac624c31c509111725140df18c8365c2a41a0722de585` |
| SHA-256 of the file | `f1affca8099607c66281915e17de5bd532d58461d4cd325b35380d267bcff992` |
| Built from | commit `a9b38e4` sources (guest, `core`, vendored `pq-mayo` 0.6.0 with MAYO-TOY), risc0-zkvm 3.0.6 |

This is the guest behind every result in `results/`. To use it, set an
absolute path when building the native prover:

```bash
PPML_PREBUILT_GUEST=$PWD/native/msz_lrs/prebuilt/msz-lrs-guest.bin \
  cargo build --release --manifest-path native/msz_lrs/Cargo.toml
```

The build prints the image ID it computed from the file; it must match the one
above. If you change the guest, `core` or the vendored MAYO code, this file is
stale: rebuild without `PPML_PREBUILT_GUEST` on a machine with `rzup` and copy
`target/riscv-guest/msz-lrs-methods/msz-lrs-guest/riscv32im-risc0-zkvm-elf/release/msz-lrs-guest.bin`
here.
