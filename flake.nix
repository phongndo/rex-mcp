{
  description = "rex-mcp: universal MCP server for the Rex terminal multiplexer";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    { nixpkgs, rust-overlay, ... }:
    let
      systems = [
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];

      forAllSystems =
        function:
        nixpkgs.lib.genAttrs systems (
          system:
          let
            pkgs = import nixpkgs {
              inherit system;
              overlays = [ (import rust-overlay) ];
            };
          in
          function {
            inherit pkgs;
            rustToolchain = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
          }
        );
    in
    {
      packages = forAllSystems (
        { pkgs, rustToolchain }:
        let
          inherit (pkgs) lib;
          workspace = (lib.importTOML ./Cargo.toml).workspace.package;
          rustPlatform = pkgs.makeRustPlatform {
            cargo = rustToolchain;
            rustc = rustToolchain;
          };
        in
        rec {
          rex-mcp = rustPlatform.buildRustPackage {
            pname = "rex-mcp";
            inherit (workspace) version;

            src = lib.fileset.toSource {
              root = ./.;
              fileset = lib.fileset.unions [
                ./Cargo.toml
                ./Cargo.lock
                ./LICENSE
                ./crates
              ];
            };
            cargoLock = {
              lockFile = ./Cargo.lock;
              allowBuiltinFetchGit = true;
            };
            cargoBuildFlags = [
              "--package"
              "rex-mcp"
            ];

            meta = {
              description = "Universal MCP server CLI for the Rex terminal multiplexer.";
              homepage = workspace.repository;
              license = lib.licenses.mit;
              mainProgram = "rex-mcp";
              platforms = lib.platforms.unix;
            };
          };
          default = rex-mcp;
        }
      );

      formatter = forAllSystems (
        { pkgs, ... }:
        pkgs.writeShellApplication {
          name = "format-flake";
          runtimeInputs = [ pkgs.nixfmt ];
          text = ''exec nixfmt "$PWD/flake.nix"'';
        }
      );

      devShells = forAllSystems (
        { pkgs, rustToolchain }:
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              rustToolchain
              cargo-audit
              git
              nixfmt
              ripgrep
            ];
            RUST_SRC_PATH = "${rustToolchain}/lib/rustlib/src/rust/library";
          };
        }
      );
    };
}
