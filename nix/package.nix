{
  lib,
  rustPlatform,
}:

let
  workspace = (lib.importTOML ../Cargo.toml).workspace.package;

  # djs reads files outside its crates (`../djs-libm/src` and `../../builtins/gen`). Cargo sees
  # the whole git checkout, but Nix vendors each crate on its own, so those paths are
  # recreated next to the vendored crates from the same revision.
  djs =
    let
      lock = lib.importTOML ../Cargo.lock;
      core = lib.findFirst (p: p.name == "djs-core") (throw "djs-core is not in Cargo.lock") lock.package;
    in
    builtins.fetchGit {
      url = "https://github.com/earendil-works/djs.git";
      rev = lib.last (lib.splitString "#" core.source);
      allRefs = true;
    };
in
rustPlatform.buildRustPackage {
  pname = "rex-mcp";
  inherit (workspace) version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../crates
    ];
  };

  cargoLock = {
    lockFile = ../Cargo.lock;
    allowBuiltinFetchGit = true;
  };

  postPatch = ''
    ln -s djs-libm-0.0.0 "$cargoDepsCopy/djs-libm"
    mkdir -p "$cargoDepsCopy/../builtins"
    ln -s ${djs}/builtins/gen "$cargoDepsCopy/../builtins/gen"
  '';

  cargoBuildFlags = [
    "--package"
    "rex-mcp"
  ];

  # CI runs the test suite; some tests need a Rex server or free local ports.
  doCheck = false;

  meta = {
    description = "MCP server for the Rex terminal multiplexer";
    homepage = workspace.repository;
    license = lib.licenses.mit;
    mainProgram = "rex-mcp";
    platforms = lib.platforms.darwin ++ lib.platforms.linux;
  };
}
