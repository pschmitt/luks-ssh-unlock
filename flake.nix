{
  description = "Unlock LUKS-encrypted hosts remotely over SSH";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    # Builds the dependencies in their own derivation, so CI caches and hosts
    # reuse them instead of recompiling every crate on each change.
    crane.url = "github:ipetkov/crane";
    # The source console-core is built from, in place of the checkout of its
    # rev in Cargo.lock. Consumers make it follow their own console input, so
    # this parser reads the console config those hosts run.
    # scripts/bump-console-core.sh keeps it on the Cargo.lock rev here.
    console = {
      url = "github:pschmitt/console";
      flake = false;
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
      crane,
      console,
    }:
    let
      # The static measurer initrd-checksum uploads, one binary per target
      # arch.
      measureFor = pkgs: pkgs.callPackage ./nix/measure.nix { inherit crane; };
      packageFor =
        pkgs:
        pkgs.callPackage ./nix/package.nix {
          craneLib = crane.mkLib pkgs;
          initrdMeasure = measureFor pkgs;
          consoleSrc = console;
        };
      eachSystem = flake-utils.lib.eachSystem [ "x86_64-linux" "aarch64-linux" ] (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          luks-ssh-unlock = packageFor pkgs;
        in
        {
          packages = {
            default = luks-ssh-unlock;
            inherit luks-ssh-unlock;
            initrd-measure = measureFor pkgs;
            entrypoint = pkgs.callPackage ./nix/entrypoint.nix { };
          };

          apps.default = {
            type = "app";
            program = "${luks-ssh-unlock}/bin/luks-ssh-unlock";
          };

          # The package build runs the unit tests.
          checks = {
            inherit luks-ssh-unlock;
            checksum-receiver =
              pkgs.runCommand "checksum-receiver-test" { nativeBuildInputs = [ pkgs.python3 ]; }
                ''
                  CHECKSUM_RECEIVER=${./nix/checksum-receiver.py} python ${./tests/checksum_receiver_test.py}
                  touch "$out"
                '';
            # Evaluates a NixOS system with one instance and checks the
            # rendered units point at this flake's package.
            nixos-module =
              let
                nixos = nixpkgs.lib.nixosSystem {
                  inherit system;
                  modules = [
                    self.nixosModules.default
                    # Importing it twice (nixos-config does) must not define the package twice.
                    self.nixosModules.default
                    {
                      services.luks-ssh-unlock = {
                        enable = true;
                        helper = {
                          enable = true;
                          users = [ "alice" ];
                          adminUsers = [ "bob" ];
                          protectConfig = true;
                        };
                        instances.smoke = {
                          hostname = "target.example.invalid";
                          sshProxyProgram = "/run/current-system/sw/bin/example-proxy";
                          # `vnc` and `defaultView = "vnc"` are the old names
                          # of the graphical console; they must keep working.
                          defaultView = "vnc";
                          key = "/run/secrets/ssh_key";
                          passphraseFile = "/run/secrets/luks";
                          serialConsole = {
                            type = "oci";
                            parameters.identity = "/home/user/.ssh/id_rsa";
                          };
                          vnc = {
                            port = 5901;
                            passwordFile = "/run/secrets/vnc";
                            viewOnly = true;
                          };
                          dhcpListener = {
                            enable = true;
                            interface = "any";
                            clientHostname = "target";
                          };
                        };
                        instances.kvm = {
                          hostname = "kvm-target.example.invalid";
                          defaultView = "console";
                          key = "/run/secrets/ssh_key";
                          passphraseFile = "/run/secrets/luks";
                          console = {
                            type = "pikvm";
                            url = "https://pikvm.example.invalid";
                            passwordFile = "/run/secrets/pikvm";
                            tlsFingerprint = "AF:55:29:1D:9A:A4:07:0B:62:ED:50:F5:A9:E0:55:68:8E:2E:0D:BB:7A:B9:4E:D9:78:EF:7E:78:0E:A1:4F:B7";
                            switchOutput = "server0_switch";
                            switchInput = "server0_led";
                          };
                        };
                      };
                      boot.loader.grub.enable = false;
                      fileSystems."/" = {
                        device = "none";
                        fsType = "tmpfs";
                      };
                      system.stateVersion = "25.05";
                    }
                  ];
                };
                inherit (nixos.config.systemd) services;
                start = builtins.unsafeDiscardStringContext services.luks-ssh-unlock-smoke.serviceConfig.ExecStart;
                dhcp = builtins.unsafeDiscardStringContext services.luks-ssh-unlock-dhcp-listener-smoke.serviceConfig.ExecStart;
                console = builtins.fromJSON nixos.config.environment.etc."luks-ssh-unlock/smoke.console.json".text;
                vnc = builtins.fromJSON nixos.config.environment.etc."luks-ssh-unlock/smoke.vnc.json".text;
                pikvm = builtins.fromJSON nixos.config.environment.etc."luks-ssh-unlock/kvm.vnc.json".text;
                inherit (nixos.config.systemd) sockets;
                basicHelper = services."luks-ssh-unlock-helper-basic@".serviceConfig;
                adminHelper = services."luks-ssh-unlock-helper-admin@".serviceConfig;
                users = nixos.config.users.users;
              in
              # The helper's sockets decide what a connection may do: each is
              # reachable by its own group only, never by everyone.
              assert sockets.luks-ssh-unlock-helper-basic.socketConfig.SocketMode == "0660";
              assert sockets.luks-ssh-unlock-helper-basic.socketConfig.SocketGroup == "luks-ssh-unlock";
              assert sockets.luks-ssh-unlock-helper-admin.socketConfig.SocketMode == "0660";
              assert sockets.luks-ssh-unlock-helper-admin.socketConfig.SocketGroup == "luks-ssh-unlock-admin";
              assert sockets.luks-ssh-unlock-helper-basic.socketConfig.Accept;
              assert nixpkgs.lib.hasInfix "helper serve --policy basic" (
                builtins.unsafeDiscardStringContext basicHelper.ExecStart
              );
              assert nixpkgs.lib.hasInfix "--policy admin" (
                builtins.unsafeDiscardStringContext adminHelper.ExecStart
              );
              assert basicHelper.CapabilityBoundingSet == [ "" ] && basicHelper.NoNewPrivileges;
              assert basicHelper.StandardInput == "socket";
              assert builtins.elem "luks-ssh-unlock" users.alice.extraGroups;
              assert !(builtins.elem "luks-ssh-unlock-admin" users.alice.extraGroups);
              assert builtins.elem "luks-ssh-unlock-admin" users.bob.extraGroups;
              assert nixos.config.environment.etc."luks-ssh-unlock/smoke.env".mode == "0600";
              assert nixpkgs.lib.hasInfix "SSH_PROXY_PROGRAM=/run/current-system/sw/bin/example-proxy"
                nixos.config.environment.etc."luks-ssh-unlock/smoke.env".text;
              assert vnc.type == "vnc";
              # The view the dashboard shows first.
              assert vnc.default && !(console ? default);
              assert
                vnc.parameters == {
                  host = "127.0.0.1";
                  port = 5901;
                  passwordFile = "/run/secrets/vnc";
                  viewOnly = true;
                  resizeRemote = false;
                  allowRemote = false;
                };
              assert console.type == "oci";
              assert console.parameters.identity == "/home/user/.ssh/id_rsa";
              # A PiKVM console carries only its own settings (the dashboard
              # rejects others).
              assert pikvm.type == "pikvm" && pikvm.default;
              assert
                pikvm.parameters == {
                  url = "https://pikvm.example.invalid";
                  passwordFile = "/run/secrets/pikvm";
                  tlsFingerprint = "AF:55:29:1D:9A:A4:07:0B:62:ED:50:F5:A9:E0:55:68:8E:2E:0D:BB:7A:B9:4E:D9:78:EF:7E:78:0E:A1:4F:B7";
                  switchOutput = "server0_switch";
                  switchInput = "server0_led";
                  viewOnly = false;
                };
              assert start == builtins.unsafeDiscardStringContext "${luks-ssh-unlock}/bin/luks-ssh-unlock run";
              assert nixpkgs.lib.hasPrefix
                (builtins.unsafeDiscardStringContext "${luks-ssh-unlock}/bin/luks-ssh-unlock-dhcp-listener")
                dhcp;
              pkgs.runCommand "luks-ssh-unlock-nixos-module-check" { } "touch $out";
          }
          # A VM in its initrd, checked over SSH and then tampered with. It
          # needs KVM, which the aarch64 GitHub runners do not offer; nixbot
          # runs it for x86_64.
          // nixpkgs.lib.optionalAttrs (system == "x86_64-linux") {
            initrd-checksum-vm = import ./nix/vm-test.nix {
              inherit pkgs;
              nixosModule = self.nixosModules.default;
              package = luks-ssh-unlock;
            };
          };

          formatter = pkgs.nixfmt;

          devShells.default = pkgs.mkShell {
            inputsFrom = [ luks-ssh-unlock ];
            packages = with pkgs; [
              cargo
              rustc
              clippy
              rustfmt
              cargo-deny
              rust-analyzer
              shellcheck
              nixfmt
              statix
              deadnix
              openssh
            ];
          };
        }
      );
    in
    eachSystem
    // {
      circus.consumerBuilds.nixos-config = {
        repository = "pschmitt/nixos-config";
        ref = "main";
        input = "luks-ssh-unlock";
        follows = [
          "nixpkgs"
          "flake-utils"
        ];
        packages.aarch64-linux = [
          "luks-ssh-unlock"
        ];
      };

      # Expose both Linux architectures to Circus.
      hydraJobs = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (system: {
        packages = self.packages.${system};
        checks = self.checks.${system};
      });

      overlays.default = _final: prev: {
        luks-ssh-unlock = packageFor prev;
      };

      # The flake's own package is the default, so the module needs no overlay.
      # The key makes NixOS import it once, however many modules import it.
      nixosModules.default = {
        key = "github:pschmitt/luks-ssh-unlock#nixosModules.default";
        imports = [
          ./nix/module.nix
          ./nix/helper.nix
          (
            { lib, pkgs, ... }:
            {
              services.luks-ssh-unlock.package =
                lib.mkDefault
                  self.packages.${pkgs.stdenv.hostPlatform.system}.default;
            }
          )
        ];
      };
      nixosModules.luks-ssh-unlock = self.nixosModules.default;
    };
}
