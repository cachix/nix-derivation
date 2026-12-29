let
  pkgs =
    import
      (builtins.fetchTarball {
        url = "https://github.com/NixOS/nixpkgs/archive/619c39f6eac5d1ed6b8f073a9414baf7034b2356.tar.gz";
        sha256 = "sha256-oa2P5WZer1A4wuhatl92JyHHEjrrOdIyuvTuI5LUi9Q=";
      })
      {
        config = { };
        overlays = [ ];
      };
  store = pkgs.nixVersions.nixComponents_2_35.nix-store;
  fixture =
    name: sha256:
    pkgs.fetchurl {
      inherit sha256;
      name = "${name}.aterm";
      url = "https://raw.githubusercontent.com/NixOS/nix/2.34.4/src/libstore-tests/data/derivation/${name}.drv";
    };
in
pkgs.mkShell {
  packages = with pkgs; [
    cacert
    cargo
    rustc
    util-linux
  ];
  NIX_BENCH_HELLO = fixture "hello" "27f98789abc1a4cdb2a2255dac8c82dd324d11097bb270b9f8f2922b9a03ba13";
  NIX_BENCH_FIREFOX = fixture "firefox" "2276acdc487daaa98d4100b0fec5085199c63820fc376735bd9ed92947f8fccf";
  NIX_BENCH_VERSION = store.version;
  CRATE_BENCH_VERSION = (builtins.fromTOML (builtins.readFile ../../Cargo.toml)).package.version;
  NIX_BENCH_DRIVER =
    pkgs.runCommand "nix-derivation-driver"
      {
        nativeBuildInputs = [
          pkgs.clang
          pkgs.pkg-config
        ];
        buildInputs = [ store ];
      }
      ''
        clang++ -O3 -DNDEBUG ${./nix.cc} $(pkg-config --cflags --libs nix-store) -o "$out"
      '';
}
