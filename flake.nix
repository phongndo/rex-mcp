{
  description = "MCP server for the Rex terminal multiplexer";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      overlays.default = final: _prev: {
        rex-mcp = final.callPackage ./nix/package.nix { };
      };

      packages = forAllSystems (pkgs: rec {
        rex-mcp = pkgs.callPackage ./nix/package.nix { };
        default = rex-mcp;
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.callPackage ./nix/shell.nix { };
      });

      checks = forAllSystems (pkgs: {
        inherit (self.packages.${pkgs.stdenv.hostPlatform.system}) rex-mcp;
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt-tree);
    };
}
