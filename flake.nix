{
  description = "Skeletal: secrets and password management for Linux";

  inputs.nixpkgs.url = "https://channels.nixos.org/nixos-unstable/nixexprs.tar.xz";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAll (pkgs: rec {
        skeletal = pkgs.rustPlatform.buildRustPackage {
          pname = "skeletal";
          version = "0.0.1";
          src = pkgs.lib.cleanSource ./.;
          cargoLock.lockFile = ./Cargo.lock;
          meta = {
            description = "Secrets and password management for Linux";
            license = with pkgs.lib.licenses; [ agpl3Only mit asl20 ];
            mainProgram = "skel";
          };
        };
        default = skeletal;
      });

      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [ cargo rustc rustfmt clippy cargo-deny cargo-vet cargo-fuzz ];
        };
      });

      checks = forAll (pkgs: {
        build = self.packages.${pkgs.system}.skeletal;
      });
    };
}
