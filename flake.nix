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

      # Installing never compiles: `rex-mcp` is the released binary that nix/release.json pins,
      # which the Release workflow writes. `rex-mcp-source` builds this checkout, for
      # development and CI only.
      released = builtins.pathExists ./nix/release.json;
      rexMcp =
        pkgs:
        if released then
          pkgs.callPackage ./nix/release.nix { }
        else
          throw "rex-mcp has no release yet, so there is no binary to install. To compile this checkout instead, use rex-mcp-source.";
      rexMcpSource = pkgs: pkgs.callPackage ./nix/package.nix { };
    in
    {
      overlays.default = final: _prev: {
        rex-mcp = rexMcp final;
        rex-mcp-source = rexMcpSource final;
      };

      packages = forAllSystems (
        pkgs:
        {
          rex-mcp-source = rexMcpSource pkgs;
        }
        # Without a release there is no `rex-mcp` or default package, rather than a build.
        // lib.optionalAttrs released rec {
          rex-mcp = rexMcp pkgs;
          default = rex-mcp;
        }
      );

      devShells = forAllSystems (pkgs: {
        default = pkgs.callPackage ./nix/shell.nix { };
      });

      checks = forAllSystems (pkgs: self.packages.${pkgs.stdenv.hostPlatform.system});

      formatter = forAllSystems (pkgs: pkgs.nixfmt-tree);
    };
}
