# The released binary for this system, from the hashes the Release workflow records in
# nix/release.json. It downloads instead of compiling.
{
  lib,
  stdenvNoCC,
  fetchurl,
}:

let
  release = lib.importJSON ./release.json;
  inherit (stdenvNoCC.hostPlatform) system;
  source =
    release.systems.${system}
      or (throw "rex-mcp ${release.version} has no release binary for ${system}");
in
stdenvNoCC.mkDerivation {
  pname = "rex-mcp";
  inherit (release) version;

  src = fetchurl { inherit (source) url sha256; };

  # Statically linked on Linux, and only macOS's own libraries there.
  dontConfigure = true;
  dontBuild = true;
  dontFixup = true;

  installPhase = ''
    runHook preInstall
    install -Dm755 rex-mcp $out/bin/rex-mcp
    install -Dm644 -t $out/share/doc/rex-mcp LICENSE README.md
    if [ -f THIRD_PARTY_LICENSES.html ]; then
      install -Dm644 -t $out/share/doc/rex-mcp THIRD_PARTY_LICENSES.html
    fi
    runHook postInstall
  '';

  doInstallCheck = true;
  installCheckPhase = ''
    [ "$($out/bin/rex-mcp --version)" = "rex-mcp ${release.version}" ]
  '';

  meta = {
    description = "MCP server for the Rex terminal multiplexer";
    homepage = "https://github.com/phongndo/rex-mcp";
    license = lib.licenses.mit;
    mainProgram = "rex-mcp";
    platforms = builtins.attrNames release.systems;
    sourceProvenance = [ lib.sourceTypes.binaryNativeCode ];
  };
}
