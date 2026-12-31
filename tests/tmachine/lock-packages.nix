# SPDX-License-Identifier: Apache-2.0

# `nix run .#lock-tmachine-packages`: regenerates packages-lock.json, the pins
# packages.nix installs, for both guest architectures. It needs network access
# but no VM: scripts/lock_packages.py reads the package databases straight
# from the pinned cloud images and resolves with apt and dnf.
{
  pkgs,
  cloudImages,
  requests,
}:
let
  layers = pkgs.lib.mapAttrs (_: request: {
    inherit request;
    # Where each repository's key is, by its URL.
    keys = pkgs.lib.listToAttrs (
      map (repository: {
        name = repository.key.url;
        # apt only reads an armored key from a file named .asc.
        value = "${pkgs.fetchurl (repository.key // { name = "apt-key.asc"; })}";
      }) (request.repositories or [ ])
    );
    bases = pkgs.lib.mapAttrs (_: image: {
      image = "${image}";
      hash = image.outputHash;
    }) cloudImages.${request.distro};
  }) requests;
in
pkgs.writeShellApplication {
  name = "lock-tmachine-packages";
  runtimeInputs = [
    pkgs.apt
    pkgs.btrfs-progs
    pkgs.dnf4
    pkgs.dpkg
    pkgs.e2fsprogs
    pkgs.fakeroot
    pkgs.git
    pkgs.python3
    pkgs.qemu-utils
    pkgs.rpm
    pkgs.util-linux
  ];
  text = ''
    root=$(git rev-parse --show-toplevel)
    exec python3 ${./scripts/lock_packages.py} \
      ${pkgs.writeText "tmachine-package-requests.json" (builtins.toJSON layers)} \
      "$root/tests/tmachine/packages-lock.json"
  '';
}
