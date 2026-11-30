{
  description = "MCP server for the Rex terminal multiplexer";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      systems = [
        # nixpkgs 26.11 drops x86_64-darwin; Intel Macs use the install script or Homebrew.
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # `rex-mcp` is the latest release's binary once nix/release.json records one, so
      # installing it downloads rather than compiles. `rex-mcp-source` builds this checkout.
      released = builtins.pathExists ./nix/release.json;
      rexMcp = pkgs: if released then pkgs.callPackage ./nix/release.nix { } else rexMcpSource pkgs;
      rexMcpSource = pkgs: pkgs.callPackage ./nix/package.nix { };
    in
    {
      overlays.default = final: _prev: {
        rex-mcp = rexMcp final;
        rex-mcp-source = rexMcpSource final;
      };

      packages = forAllSystems (pkgs: rec {
        rex-mcp = rexMcp pkgs;
        rex-mcp-source = rexMcpSource pkgs;
        default = rex-mcp;
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.callPackage ./nix/shell.nix { };
      });

      checks = forAllSystems (pkgs: {
        inherit (self.packages.${pkgs.stdenv.hostPlatform.system}) rex-mcp rex-mcp-source;
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt-tree);
    };
}
