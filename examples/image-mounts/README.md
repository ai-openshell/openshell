# First-Class Image Mounts Demo

Walk through attaching an approved OCI image to a Kubernetes sandbox as a
read-only directory. The demo keeps Alpine 3.21 as the workload image and
reads files from a separate Alpine 3.22 image mounted at /opt/agent-tools.

## Prerequisites

- The openshell CLI is installed and connected to a Kubernetes-backed gateway
  that advertises openshell.compute.image-mounts.
- The Kubernetes cluster supports image volumes. They are stable and enabled by
  default in Kubernetes 1.36 and later.
- The gateway operator has approved the exact image digest below for the
  workspace used by the demo, and the cluster can pull images from
  mirror.gcr.io.
- The user policy permits access to /opt/agent-tools. The demo script creates
  a temporary policy and removes it when it exits.

The gateway operator can add this rule under the Kubernetes driver's
resource_admission configuration. Keep admission enabled:

~~~toml
[openshell.drivers.kubernetes.resource_admission]
enabled = true

[[openshell.drivers.kubernetes.resource_admission.image_mounts]]
workspace = "default"
registry = "mirror.gcr.io"
repository = "library/alpine"
digest = "sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8"
~~~

Change workspace if you run the demo in a different OpenShell workspace. Set
the WORKSPACE environment variable to the same name when you run the demo.
All gateway instances that can receive create requests must have the feature
enabled and the same admission rule. The local setup script configures the
default workspace; update values-local-gateway.yaml if you use another one.

## Start a local demo gateway

From the repository root, run setup.sh. It checks Docker and the Kubernetes
version, installs mise tools, creates or starts the local k3d cluster, builds
and deploys this checkout, applies the image approval rule, then starts the
gateway port-forward. Install mise itself first if it is missing:

~~~shell
curl -fsSL https://mise.run | sh
~~~

The installer places mise at ~/.local/bin/mise; setup.sh checks there if mise
isn't on PATH. New local clusters use K3s 1.36.6 for image-volume support. If
the worktree already has an older cluster, setup exits without deleting it.
Keep it and start a separate cluster on different ports with:

~~~shell
HELM_K3S_CLUSTER_NAME=openshell-image-demo \
  HELM_K3S_LB_HOST_PORT=18080 HELM_K3S_GATEWAY_HOST_PORT=18090 \
  bash examples/image-mounts/setup.sh
~~~

Or, if you are ready to discard the old cluster and its resources, run
`mise run helm:k3s:delete` and rerun setup.sh. On Linux, install k3d separately.
The standalone Docker gateway does not support image mounts. See the
[mise getting started guide](https://mise.jdx.dev/getting-started).

~~~shell
bash examples/image-mounts/setup.sh
~~~

Leave setup.sh running.

## Run

~~~shell
mise exec -- bash examples/image-mounts/demo.sh
~~~

The demo pauses for Enter between steps when run in a terminal. To run it
without prompts or delays:

~~~shell
DEMO_INTERACTIVE=0 DEMO_PAUSE=0 mise exec -- bash examples/image-mounts/demo.sh
~~~

The script creates a uniquely named sandbox and deletes it when the walkthrough
ends. Set WORKSPACE to choose a different workspace, SANDBOX_NAME to choose the
sandbox name (up to 19 characters), or KEEP_SANDBOX=1 to keep the sandbox for
further inspection.

## What the demo shows

1. It starts the sandbox from the digest-pinned Alpine 3.21 workload image.
2. It reads /etc/alpine-release from that image.
3. It reads the Alpine 3.22 release file and BusyBox from the attached image at
   /opt/agent-tools.
4. It tries to create a file in the attached image and checks for the kernel's
   “Read-only file system” error.

The temporary demo policy grants read-write access to the mount path so the last
step proves that the image volume itself rejects writes. Use a read-only policy
grant for workloads that only need to read mounted files. For the complete
feature contract, see [First-Class Image Mounts](../../docs/how-it-works/sandboxes/runtimes.mdx#first-class-image-mounts).
