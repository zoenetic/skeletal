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
        # The desktop helpers (Skeletal's own prompt window, the COSMIC
        # panel applet and the search popup). Their own workspace, so
        # libcosmic never enters the core crates' builds.
        helpers = pkgs.rustPlatform.buildRustPackage {
          pname = "skeletal-helpers";
          version = "0.0.1";
          src = pkgs.lib.cleanSource ./.;
          cargoRoot = "helpers";
          buildAndTestSubdir = "helpers";
          # libcosmic and its forks come from GitHub. Update this hash when
          # helpers/Cargo.lock changes: `nix build .#helpers` prints the new one.
          cargoHash = "sha256-r85WjCQ3ypyb/0QLQiiJBJpzXIpiyosn7xKOyOo1h1s=";
          nativeBuildInputs = [ pkgs.pkg-config ];
          buildInputs = with pkgs; [ libxkbcommon wayland expat fontconfig freetype ];
          # The windowing and GPU libraries are loaded at run time.
          postFixup = ''
            for f in $out/bin/*; do
              patchelf --add-rpath ${pkgs.lib.makeLibraryPath (with pkgs; [
                wayland libxkbcommon vulkan-loader libGL
                xorg.libX11 xorg.libXcursor xorg.libXi xorg.libXrandr
              ])} "$f"
            done
          '';
          meta.license = pkgs.lib.licenses.agpl3Only;
        };

        skeletal = pkgs.rustPlatform.buildRustPackage {
          pname = "skeletal";
          version = "0.0.1";
          src = pkgs.lib.cleanSource ./.;
          cargoLock.lockFile = ./Cargo.lock;
          # skeletald starts skel-prompt, and trusts skel-applet and
          # skel-popup, only from its own folder, so they're copied in, not
          # linked. After fixup: its rpath shrinking would drop the Wayland
          # and GPU libraries, which are dlopen'd, not linked.
          postFixup = ''
            cp ${helpers}/bin/skel-prompt ${helpers}/bin/skel-applet ${helpers}/bin/skel-popup $out/bin/
          '';
          postInstall = ''
            install -Dm644 helpers/skel-applet/data/dev.skeletal.Applet.desktop \
              $out/share/applications/dev.skeletal.Applet.desktop
          '';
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
          packages = with pkgs; [ cargo rustc rustfmt clippy cargo-deny cargo-vet cargo-fuzz pkg-config ];
          buildInputs = with pkgs; [ libxkbcommon wayland expat fontconfig freetype ];
        };
      });

      checks = forAll (pkgs: {
        build = self.packages.${pkgs.system}.skeletal;
        # The helpers can reach the libraries they load at run time.
        helpers-rpath = pkgs.runCommand "helpers-rpath" { nativeBuildInputs = [ pkgs.patchelf ]; } ''
          for f in skel-prompt skel-applet skel-popup; do
            rp=$(patchelf --print-rpath ${self.packages.${pkgs.system}.skeletal}/bin/$f)
            for lib in wayland libxkbcommon vulkan-loader; do
              case "$rp" in *"$lib"*) ;; *) echo "$f: no $lib in rpath: $rp"; exit 1 ;; esac
            done
          done
          touch $out
        '';
      });
    };
}
