{
  lib,
  stdenv,
  flakever,
  zig,
  mkShell,
}:
stdenv.mkDerivation (finalAttrs: {
  pname = "mirage";
  inherit (flakever) version;

  src = lib.cleanSource ../../.;

  zigDeps = zig.fetchDeps {
    inherit (finalAttrs) src pname version;
    hash = "sha256-YOukxTdUxnXrgT8oL4BVrfJlE0JOt8xOCAm2HthL/fc=";
  };

  nativeBuildInputs = [
    zig
  ];

  postConfigure = ''
    ln -s ${finalAttrs.zigDeps} "$ZIG_GLOBAL_CACHE_DIR/p"
  '';

  doCheck = true;

  passthru.shell = mkShell {
    name = "mirage-dev-shell";
    packages = [
      zig
    ];
  };
})
