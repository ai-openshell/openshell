# SPDX-License-Identifier: Apache-2.0

# Everything setup playbooks install in a guest. Setup layers build in a VM
# with no network, so packages, release binaries and container images come
# from here, pinned by hash. The guest's architecture matches the host's.
{ pkgs, isAarch64 }:

let
  pick = choices: if isAarch64 then choices.aarch64 else choices.x86_64;
  # A directory holding the files, which a playbook copies to the guest.
  directory =
    name: files:
    pkgs.runCommand name { } (
      ''
        mkdir "$out"
      ''
      + pkgs.lib.concatMapStrings (file: ''
        cp ${file} "$out/${file.name}"
      '') files
    );

  # cargo-nextest for the guest, matching the host's version.
  nextestVersion =
    let
      version = "0.9.143";
    in
    assert pkgs.lib.assertMsg (
      pkgs.cargo-nextest.version == version
    ) "the guest cargo-nextest (${version}) must match the host's (${pkgs.cargo-nextest.version})";
    version;
  nextestAsset = pick {
    aarch64 = {
      name = "cargo-nextest-${nextestVersion}-aarch64-unknown-linux-musl.tar.gz";
      sha256 = "0560ce0ce017f368c54b5db86588370fc03b470985490fa81200e62a657dda05";
    };
    x86_64 = {
      name = "cargo-nextest-${nextestVersion}-x86_64-unknown-linux-musl.tar.gz";
      sha256 = "6d891c18105ec2d33f6e441a4f92b7ccab47ba263e22055c8bb66884243f3389";
    };
  };
  cargoNextestArchive = pkgs.fetchurl {
    url = "https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-${nextestVersion}/${nextestAsset.name}";
    inherit (nextestAsset) sha256;
  };

  # Docker Engine for Ubuntu 24.04 from download.docker.com, plus pigz from
  # the noble release pocket, which docker-ce recommends. The image ships
  # every other dependency.
  dockerArch = pick {
    aarch64 = "arm64";
    x86_64 = "amd64";
  };
  dockerDeb =
    name: hashes:
    pkgs.fetchurl {
      name = "${name}_${dockerArch}.deb";
      url = "https://download.docker.com/linux/ubuntu/dists/noble/pool/stable/${dockerArch}/${name}_${dockerArch}.deb";
      sha256 = pick hashes;
    };
  dockerDebs = directory "docker-debs" [
    (dockerDeb "containerd.io_2.4.2-4~ubuntu.24.04~noble" {
      aarch64 = "dbe11a6f0fe1b5ecd761b4af824b7dd4e2011373c01724ef394dc252c04f500b";
      x86_64 = "15cc3d6c64422ed278f60cb3c9a5df760a3de38055affc335c6ee40c12411b75";
    })
    (dockerDeb "docker-buildx-plugin_0.39.1-1~ubuntu.24.04~noble" {
      aarch64 = "e9d8cb9bf7683a576c6ce4469799af65c78eec195bdc23ca3bc219cb3a83b35a";
      x86_64 = "a9ecd4ab59dbd52f395d07712a840bc7d145c5f8bec4880d5531e0443aeceba5";
    })
    (dockerDeb "docker-ce-cli_29.10.1-1~ubuntu.24.04~noble" {
      aarch64 = "3dc9544194b430269f5781fb760ec11f03d7e3eff84fc3c4ed3a4e09288e68e4";
      x86_64 = "0d5ea2fbce633569e771faa9af8c983721b7403a4096e3c7e9f98287de316574";
    })
    (dockerDeb "docker-ce-rootless-extras_29.10.1-1~ubuntu.24.04~noble" {
      aarch64 = "d9b6cbf6982a8782f856660955f3807f93af6111008df968b28039468c153196";
      x86_64 = "c8b0a629f2736c9503eb1ec5b1455b51988836056a07db9ca5e8ce1f9e90bdb1";
    })
    (dockerDeb "docker-ce_29.10.1-1~ubuntu.24.04~noble" {
      aarch64 = "3e8615647ba388b370b940ce7424044ed7f969ca8cc5f11888475fd5fd55ad41";
      x86_64 = "79d7738aaf80901e4f7670d6307aaf140602838190d95c401e3d81de2e2e3b49";
    })
    (dockerDeb "docker-compose-plugin_5.8.1-1~ubuntu.24.04~noble" {
      aarch64 = "e0c8b0f818e9060241810e3852486393ca906d02386d569956f1fa32ac92e30f";
      x86_64 = "9929835b00e60dadf2e8e7b843c2cd3fc3920cc3ea7148db4d1f15c9287eae10";
    })
    (pkgs.fetchurl (pick {
      aarch64 = {
        url = "http://ports.ubuntu.com/ubuntu-ports/pool/universe/p/pigz/pigz_2.8-1_arm64.deb";
        sha256 = "8d3bce5fd98ea04be1343dab5669c4a0b92422bf1b3c38cb4b0403b44bf66f5d";
      };
      x86_64 = {
        url = "http://archive.ubuntu.com/ubuntu/pool/universe/p/pigz/pigz_2.8-1_amd64.deb";
        sha256 = "9c90b8ada9e9c346b787aa7e827c1f70c4a8933ee322171689f2a0311e3f7b5e";
      };
    }))
  ];

  # Fedora 44 packages from its frozen release repository. Fedora moves a
  # release to archives.fedoraproject.org at end of life.
  fedoraArch = pick {
    aarch64 = "aarch64";
    x86_64 = "x86_64";
  };
  fedoraRpm =
    file: hashes:
    let
      name = if pkgs.lib.hasSuffix ".noarch" file then "${file}.rpm" else "${file}.${fedoraArch}.rpm";
      path = "linux/releases/44/Everything/${fedoraArch}/os/Packages/${builtins.substring 0 1 file}/${name}";
    in
    pkgs.fetchurl {
      inherit name;
      urls = [
        "https://dl.fedoraproject.org/pub/fedora/${path}"
        "https://archives.fedoraproject.org/pub/archive/fedora/${path}"
      ];
      sha256 = if builtins.isString hashes then hashes else pick hashes;
    };
  # git-core has the git command the tests run; git adds Perl tools they
  # don't use.
  fedoraGitRpms = directory "fedora-git-rpms" [
    (fedoraRpm "git-core-2.53.0-1.fc44" {
      aarch64 = "0561eead0d6f3a0edff319347a3381237fa2b6d8591dfbe4cb368749e010236a";
      x86_64 = "b526494b519d4a123c7a2a860070f17dc7d9005c657596990e03ec29547e7e01";
    })
  ];
  fedoraSpiffeRpms = directory "fedora-spiffe-rpms" [
    (fedoraRpm "abseil-cpp-20260107.1-1.fc44" {
      aarch64 = "69599e2779062a0ce333bdb13ccf0d791ae2fb7aaa6233713d4af349b6cb1023";
      x86_64 = "3d4abe07c1e90aea7d20d09be96ba5d056bc81c5a80863e52fdcd7ee747e2c34";
    })
    (fedoraRpm "grpc-data-1.48.4-57.fc44.noarch" "74f8b01f2abf6271ce2d57866da390eea8c9573be715ac6edcd475c3e01d6803")
    (fedoraRpm "libicu-77.1-2.fc44" {
      aarch64 = "9e33a40e9440dd366b5fa588d1c95556c774ae635ee0a556ed8cc92c091de239";
      x86_64 = "ee35c5413aa8300ad9df56626c4c812efdf88736ec9d830f443fbefadb18d2c4";
    })
    (fedoraRpm "python3-cffi-2.0.0-3.fc44" {
      aarch64 = "eee2e08d564c65d6608fcdd49b97e0ca4e48752c77ba58b51e2130ee4dd82481";
      x86_64 = "a4136efc056cfdb435f6dcde65328bc38afa02e5a54cb5f41400ee29a46cb031";
    })
    (fedoraRpm "python3-cryptography-46.0.6-1.fc44" {
      aarch64 = "8501e3ce81a5e8c4d0bb50bd01e002f115fac66e8cf427e297b4c33448137f99";
      x86_64 = "f294ae01fd2fe11acc8103a6ebcb146b37986e93dcbbcab27e49afc18c5b7b29";
    })
    (fedoraRpm "python3-grpcio-1.48.4-57.fc44" {
      aarch64 = "3afed25145b97e27adc96d540c39c462dcf723f7e706bb1e0bdc8a34b72f560d";
      x86_64 = "afa7f44486b12d6fd5f2fb174c6b403791a5cdf24bbab0ef29eb25ae9f3df79d";
    })
    (fedoraRpm "python3-pycparser-2.22-8.fc44.noarch" "797e4b985fa497c7e50467f38c150e9e5ea2a13371731c433bc83ce54f553e86")
    (fedoraRpm "re2-20251105-4.fc44" {
      aarch64 = "4e9f8f63cf9e1023ca1d872f7ead5fdc4bc40ea7c5f980a9c353b6bfc3cfe5ba";
      x86_64 = "553686b1dc8c21c6adddd200e28b5ba5f421f32257ff461c9feb1e5fc223950b";
    })
  ];

  k3sVersion = "1.33.13+k3s2";
  k3sRelease = "https://github.com/k3s-io/k3s/releases/download/v${pkgs.lib.escapeURL k3sVersion}";
  k3sAsset = pick {
    aarch64 = {
      name = "k3s-arm64";
      sha256 = "cf6afb3944f9ecf120fa2837b542479018c08f9ea1d1d181d4a68445e7717a8d";
    };
    x86_64 = {
      name = "k3s";
      sha256 = "1572f0f23bd5a844bd405b71875877aacacc7ab79e279d3d73735654c37c7735";
    };
  };
  k3sAirgapImages = pkgs.fetchurl {
    url = "${k3sRelease}/k3s-airgap-images-${dockerArch}.tar.zst";
    sha256 = pick {
      aarch64 = "47bc05eb1b21f0f76530a927ec5e1c5c2dec457f0190bf423e7be1d49348b5e6";
      x86_64 = "7e59087b6a72e00db45a3bcb4f144114b13eb72dc8947c2b7908a0e1482b42b3";
    };
  };
  k3sBinary = pkgs.fetchurl {
    url = "${k3sRelease}/${k3sAsset.name}";
    inherit (k3sAsset) sha256;
  };
  # The install script from the same release tag (get.k3s.io serves the latest).
  k3sInstaller = pkgs.fetchurl {
    url = "https://raw.githubusercontent.com/k3s-io/k3s/v${pkgs.lib.escapeURL k3sVersion}/install.sh";
    sha256 = "9ca7930c31179d83bc13de20078fd8ad3e1ee00875b31f39a7e524ca4ef7d9de";
  };

  helmVersion = "4.2.0";
  helmArchive = pkgs.fetchurl {
    url = "https://get.helm.sh/helm-v${helmVersion}-linux-${dockerArch}.tar.gz";
    sha256 = pick {
      aarch64 = "1f8de130dfbd04de64978e7b852a7a547be1404956a366608276d2520b678670";
      x86_64 = "97dbeb971be4ac4b27e3839976d9564c0fb35c6f3b1da89dd1e292d236af4096";
    };
  };

  agentSandboxVersion = "0.5.0";
  agentSandboxManifest = pkgs.fetchurl {
    name = "agent-sandbox-v${agentSandboxVersion}-manifest.yaml";
    url = "https://github.com/kubernetes-sigs/agent-sandbox/releases/download/v${agentSandboxVersion}/manifest.yaml";
    sha256 = "ccfe3649de8b33f0ee0ec635e2c7b40e1c468ad9fde6aac7c7379501327d9c4c";
  };

  # Container images, saved with the reference the playbooks run them by.
  image =
    {
      name,
      tag,
      digest,
      hash,
    }:
    pkgs.dockerTools.pullImage {
      imageName = name;
      imageDigest = digest;
      finalImageName = name;
      finalImageTag = tag;
      os = "linux";
      arch = dockerArch;
      hash = pick hash;
    };
in
{
  inherit
    agentSandboxManifest
    cargoNextestArchive
    dockerDebs
    fedoraGitRpms
    fedoraSpiffeRpms
    helmArchive
    k3sAirgapImages
    k3sBinary
    k3sInstaller
    ;
  helmArchiveMember = "linux-${dockerArch}/helm";
  agentSandboxImage = image {
    name = "registry.k8s.io/agent-sandbox/agent-sandbox-controller";
    tag = "v${agentSandboxVersion}";
    digest = "sha256:e99cac42f10cac69cab09a91e59f982c9d525b2933a5f5b7dfd52dae09340aa2";
    hash = {
      aarch64 = "sha256-nj/igp8S+jAsBc3dWUPmnBBn8WRCPXosQXS5vkW0dLk=";
      x86_64 = "sha256-YLdH8IbXWnxqCwpzUmIbRpMioB3Zu9nOKvZUOZjBroM=";
    };
  };
  postgresImage = image {
    name = "mirror.gcr.io/library/postgres";
    tag = "17.10-alpine3.23";
    digest = "sha256:979c4379dd698aba0b890599a6104e082035f98ef31d9b9291ec22f2b13059ca";
    hash = {
      aarch64 = "sha256-XejmDmR6Hd3UGpm6X/irGeUI+roZxcpFSxo4zhhpTWc=";
      x86_64 = "sha256-kyFVyq2gB49RV2UTdujoXhrbMMq0PY7NaYeFv0j5OdM=";
    };
  };
  keycloakImage = image {
    name = "quay.io/keycloak/keycloak";
    tag = "24.0";
    digest = "sha256:f8ade94c1d0ad2f2fa7734a455fee5392764f402c43ca35e9af6bf63a2541dc9";
    hash = {
      aarch64 = "sha256-Fmkj/HYrubOTvavja3zoUWx1qkNO/XPJhK6Rcy74b5Q=";
      x86_64 = "sha256-dUWtdXUREfz3Jf88TplNH8hvoxJ4eJbxjhcJ9yJhg/A=";
    };
  };
  otlpImage = image {
    name = "ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector";
    tag = "0.166.0";
    digest = "sha256:5dfb40297a8da893e4e9b6b98d3ddbdd9082f73611170d6381e355e08b235334";
    hash = {
      aarch64 = "sha256-AoS5RRFoUdwI2f4y5c1M6qcFBzrbx2c7edeaIobbm1k=";
      x86_64 = "sha256-glZA3nfwajR7MmoAqkKTPV+K50BNIdYNHPir7j2kKBg=";
    };
  };
}
