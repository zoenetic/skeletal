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
          cargoHash = "sha256-OGelRuzbA47vmeUKmhtjYqY1I1L+lxvr2gkj0IpnoUo=";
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
            # systemd user units: the socket from login, skeletald on first
            # use. nixpkgs' fixup moves them to share/systemd/user and
            # links lib/systemd/user there, so both paths work.
            for u in skeletald.socket skeletald.service; do
              mkdir -p $out/lib/systemd/user
              substitute packaging/systemd/$u $out/lib/systemd/user/$u \
                --subst-var-by bindir $out/bin
            done
          '';
          meta = {
            description = "Secrets and password management for Linux";
            license = with pkgs.lib.licenses; [ agpl3Only mit asl20 ];
            mainProgram = "skel";
          };
        };
        default = skeletal;
      });

      # NixOS: `services.skeletal.enable = true;` installs Skeletal and
      # listens on every user's socket from login.
      nixosModules.default = { config, lib, pkgs, ... }:
        let cfg = config.services.skeletal; in
        {
          options.services.skeletal = {
            enable = lib.mkEnableOption "Skeletal, with skeletald started at login";
            package = lib.mkOption {
              type = lib.types.package;
              default = self.packages.${pkgs.stdenv.hostPlatform.system}.skeletal;
              defaultText = lib.literalExpression "skeletal.packages.\${system}.skeletal";
              description = "The Skeletal package to use.";
            };
          };
          config = lib.mkIf cfg.enable {
            environment.systemPackages = [ cfg.package ];
            systemd.packages = [ cfg.package ];
            systemd.user.sockets.skeletald.wantedBy = [ "sockets.target" ];
          };
        };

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
        # On a NixOS machine with the module on: the socket is there from
        # login, before skeletald runs, and the first `skel` starts it.
        service = pkgs.testers.runNixOSTest {
          name = "skeletald-at-login";
          nodes.machine = {
            imports = [ self.nixosModules.default ];
            services.skeletal.enable = true;
            users.users.alice = { isNormalUser = true; uid = 1000; linger = true; };
          };
          testScript = ''
            def alice(cmd):
                return f"su - alice -c 'XDG_RUNTIME_DIR=/run/user/1000 {cmd}'"

            machine.wait_for_unit("user@1000.service")
            machine.wait_until_succeeds(alice("systemctl --user is-active skeletald.socket"))
            machine.succeed("test -S /run/user/1000/skeletal/skeletald.sock")
            machine.succeed("test $(stat -c %a /run/user/1000/skeletal) = 700")
            machine.succeed("test $(stat -c %a /run/user/1000/skeletal/skeletald.sock) = 600")
            machine.fail(alice("systemctl --user is-active skeletald.service"))

            out = machine.succeed(alice("skel status 2>&1 || true"))
            assert "skel init" in out, out
            machine.succeed(alice("systemctl --user is-active skeletald.service"))
            pid = machine.succeed(alice("systemctl --user show -P MainPID skeletald.service")).strip()
            machine.succeed(f"test $(readlink /proc/{pid}/exe) = $(readlink -f $(which skeletald))")

            # Stopped (or crashed), it comes back on the next use.
            machine.succeed(alice("systemctl --user stop skeletald.service"))
            machine.succeed("test -S /run/user/1000/skeletal/skeletald.sock")
            machine.succeed(alice("skel status 2>&1 || true"))
            machine.succeed(alice("systemctl --user is-active skeletald.service"))
          '';
        };
      });
    };
}
