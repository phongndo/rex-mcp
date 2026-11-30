{
  mkShell,
  rustPlatform,
  cargo,
  rustc,
  clippy,
  rustfmt,
  rust-analyzer,
  cargo-nextest,
  nixfmt,
}:

mkShell {
  packages = [
    cargo
    rustc
    clippy
    rustfmt
    rust-analyzer
    cargo-nextest
    nixfmt
  ];

  RUST_SRC_PATH = rustPlatform.rustLibSrc;
}
