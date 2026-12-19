# SPDX-License-Identifier: Apache-2.0

# Isolated from ubuntu-k3s: configurable HPA tolerance requires Kubernetes
# 1.34 and its feature gate. Chart/image pins make guest installation offline.
{
  pkgs,
  guestInputs,
  layers,
}:
let
  inherit (guestInputs) pick image;
  version = "1.34.3+k3s1";
  release = "https://github.com/k3s-io/k3s/releases/download/v${pkgs.lib.escapeURL version}";
  binary = pick {
    aarch64 = {
      name = "k3s-arm64";
      sha256 = "fa37b06df7ae82b46de6679a8682b6ece2adf531709bed6299086716c1038147";
    };
    x86_64 = {
      name = "k3s";
      sha256 = "f95350e3997165974d1d1406f01aabaf869aed7ca790cc2d83a92a82f26a06c5";
    };
  };
  arch = pick {
    aarch64 = "arm64";
    x86_64 = "amd64";
  };
  k3s = import ./k3s.nix {
    inherit pkgs;
    inherit (layers) mkLayer unit;
    guestInputs = guestInputs // {
      k3sBinary = pkgs.fetchurl {
        url = "${release}/${binary.name}";
        inherit (binary) sha256;
      };
      k3sAirgapImages = pkgs.fetchurl {
        url = "${release}/k3s-airgap-images-${arch}.tar.zst";
        sha256 = pick {
          aarch64 = "b6cb3c06f19859d3a5fba54b305097e89d2a86b5bce9e8360a46b9d2e67da565";
          x86_64 = "b8dff3265568e1be66ab72ac0ded68bd266fa37a32c010f1253dba6547a49ce8";
        };
      };
    };
  };
  kedaChart = pkgs.fetchurl {
    url = "https://kedacore.github.io/charts/keda-2.21.1.tgz";
    sha256 = "76b45621e48e18c9872cdc0c46295e4cbac1236fd379d06bca38ef91d8fb883e";
  };
  prometheusChart = pkgs.fetchurl {
    url = "https://github.com/prometheus-community/helm-charts/releases/download/prometheus-31.2.0/prometheus-31.2.0.tgz";
    sha256 = "63b0eb0c87046faace1e32b00da71317d7e2f4849a5eb0cde0c73c2f2e6b2db7";
  };
  controllerImages = map image [
    {
      name = "ghcr.io/kedacore/keda";
      tag = "2.21.1";
      digest = "sha256:d09d92c0a310e3057a3c54df387b99abf2bf31352218dbe1adcb00e807886488";
      hash = {
        aarch64 = "sha256-NB4k5wZXHki2zt9l15kqkAwzv9l3nNWwROC9tbPndQM=";
        x86_64 = "sha256-CmepOBz17Gy3fCfL1zwKXW1rQNUAnGXjfKZgJDRKJhc=";
      };
    }
    {
      name = "ghcr.io/kedacore/keda-metrics-apiserver";
      tag = "2.21.1";
      digest = "sha256:747e376b3e80dc4f72bf4f7043f47cc4cdb56f34b1aed9531789f474996e1c84";
      hash = {
        aarch64 = "sha256-SHm+XpjZyklZezuWUMsdmtp7SwIaCe2FNhdnJ7dbZwU=";
        x86_64 = "sha256-xTrwrCZUbDu5xZlFPj4GJ9jhofuWcC2vO+DQ9X5p5Sk=";
      };
    }
    {
      name = "ghcr.io/kedacore/keda-admission-webhooks";
      tag = "2.21.1";
      digest = "sha256:5f4b0b0f7831b9f53738be85e99449a1747a5effa970305fe602455ab0f4fcd3";
      hash = {
        aarch64 = "sha256-Kg65AV14SlGrlQa7a9FWpeCQgkM8xJobLbBzwfOiWYs=";
        x86_64 = "sha256-7CZGyEFd6n4TDiu302RlIqjC38RGuckD7mik0erf7+o=";
      };
    }
    {
      name = "quay.io/prometheus/prometheus";
      tag = "v3.17.0";
      digest = "sha256:6f3b8b7ead4fb2d146b89503b5d244ee51dfa58316badee0fabbbca78c141438";
      hash = {
        aarch64 = "sha256-oy9BGkO7cItkW3rrpmZtejUm3eH5Fr6BCn1LUtYnRog=";
        x86_64 = "sha256-ZTmop87D+8QTSjD11kIocevV1jSzo/J8760pdqj4cko=";
      };
    }
    {
      name = "quay.io/prometheus-operator/prometheus-config-reloader";
      tag = "v0.95.2";
      digest = "sha256:cc74ddedad4ab1c49446971f6d51302ad4303d8660a2018af925c7f62c114304";
      hash = {
        aarch64 = "sha256-ZHt30E0GgZY0KZOT4Wr2FLh5G9dDBv7mjIybdrZYZKU=";
        x86_64 = "sha256-QlfH+gOEPFfFKjY41yFr8+Wid+pHSX1gOqUGo1bPQzU=";
      };
    }
    {
      name = "registry.k8s.io/kube-state-metrics/kube-state-metrics";
      tag = "v2.21.0";
      digest = "sha256:f087de8d12aa88c73469aaec9e72371c299bab95ee662144ba7a31ce848b0b47";
      hash = {
        aarch64 = "sha256-SJ/T+Xg+XauH99D3knze3loqyGAcTDWOlMIS3VwcDec=";
        x86_64 = "sha256-7QdWIvy7A+nlIfuRrVLFS6GxEhHDEFTrFXs4ivlfUCM=";
      };
    }
  ];
in
{
  inherit (k3s) baseK3s;
  # Only preload controllers this fixture uses, keeping its inputs disk small.
  images = [
    (builtins.head k3s.k3sImages)
  ]
  ++
    map
      (image: {
        path = "k3s-airgap-images/${image.name}.zst";
        src = image;
        zstd = true;
      })
      (
        [
          guestInputs.agentSandboxImage
          guestInputs.postgresImage
        ]
        ++ controllerImages
      );
  fixtures = layers.mkLayer {
    name = "k3s-autoscaling";
    files = [
      {
        path = "etc/rancher/k3s/config.yaml";
        content = ''
          kube-apiserver-arg:
            - feature-gates=HPAConfigurableTolerance=true
          kube-controller-manager-arg:
            - feature-gates=HPAConfigurableTolerance=true
        '';
      }
      {
        path = "var/lib/openshell/k3s/keda.tgz";
        src = "${kedaChart}";
      }
      {
        path = "var/lib/openshell/k3s/prometheus.tgz";
        src = "${prometheusChart}";
      }
      {
        path = "var/lib/openshell/k3s/prometheus-values.yaml";
        src = "${../../../deploy/helm/dev/prometheus-values.yaml}";
      }
      {
        path = "var/lib/openshell/k3s/autoscaling-metrics.yaml";
        src = "${../../../deploy/kube/manifests/openshell-autoscaling-metrics.yaml}";
      }
    ];
  };
}
