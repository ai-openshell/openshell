# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# CDI scenarios for the cdi feature suite, built into the feature-cdi layer by
# features/cdi.nix. Each scenario is one device of the `deviceKind` kind,
# selected as `<deviceKind>=<name>`. A scenario declares the host fixtures it
# needs and the CDI edits that reference them; features/cdi.nix creates the
# fixtures and renders the spec.
#
# Fixture `path` is relative to `scenarioDir`. Types:
#   dir     directory
#   file    regular file with `content`
#   fifo    named pipe
# All accept `mode`; files and directories are owned by root.
#
# `expect` records the behavior the CDI feature tests assert for the scenario,
# and is published as scenarios.json for them. It states what the sandbox does
# today; a change that alters that behavior updates the values here. They
# characterize the behavior; they are not a specification.
# Every scenario creates a sandbox that starts, and `checks` lists what the
# workload must observe, where a check is one of
#     {type: exists, path, expect}    whether the path exists (true)
#     {type: contents, path, expect}  the file's contents
#     {type: filetype, path, expect}  `file`, `directory`, `character-device`,
#                                     `block-device`, `socket` or `fifo`
#     {type: read, path, expect}      `ok` or `denied`
#     {type: write, path, expect}     `ok` or `denied`; the file must exist,
#                                     is opened for append and nothing is
#                                     written
#     {type: echo-socket, path, expect}
#                                     `ok` when connecting to the unix socket
#                                     returns what was sent, else `denied`;
#                                     needs perl in the workload image
#     {type: env, name, expect}       value, null when unset
#     {type: non-root, expect}        whether the workload is not uid 0 (true)
#     {type: in-group-of, path, expect}
#                                     whether the workload's groups include
#                                     the group that owns path (true)
# `non-root` and `in-group-of` describe the workload process, not a file's
# owner.
#
# specEdits are applied by every scenario, and commonChecks are checked in
# every scenario, to show that spec and device edits merge. The spec marker is
# mounted under /usr/share, which the sandbox already allows reading, so those
# checks do not depend on grants derived from the CDI spec. The device-node
# scenario uses /dev/tmachine-cdi-null, which features/cdi.nix creates with
# tmpfiles.d, and the unix-socket scenario's echo socket is served by
# features/cdi.nix's echo service.
{ scenarioDir, deviceKind }:
{
  specEdits = {
    env = [
      "TMACHINE_CDI_SCENARIO_SPEC=fixture"
    ];
    mounts = [
      {
        hostPath = "${scenarioDir}/spec-marker";
        containerPath = "/usr/share/tmachine-cdi/common/spec-marker";
        options = [
          "bind"
          "ro"
        ];
      }
    ];
  };
  commonChecks = [
    {
      type = "env";
      name = "TMACHINE_CDI_SCENARIO_SPEC";
      expect = "fixture";
    }
    {
      type = "contents";
      path = "/usr/share/tmachine-cdi/common/spec-marker";
      expect = "tmachine-cdi-spec-marker";
    }
    {
      type = "write";
      path = "/usr/share/tmachine-cdi/common/spec-marker";
      expect = "denied";
    }
  ];
  commonFixtures = [
    {
      path = "spec-marker";
      type = "file";
      content = "tmachine-cdi-spec-marker\n";
      mode = "0644";
    }
  ];
  scenarios = [
    # The mount point is under a directory the sandbox baseline already
    # makes read-only, so nothing needs to be derived for the mount to be
    # readable.
    {
      name = "mount-under-read-only-baseline";
      fixtures = [
        {
          path = "baseline-read-only-file";
          type = "file";
          content = "tmachine-cdi-baseline-read-only-file\n";
          mode = "0644";
        }
      ];
      edits = {
        mounts = [
          {
            hostPath = "${scenarioDir}/baseline-read-only-file";
            containerPath = "/usr/share/tmachine-cdi/baseline-read-only-file";
            options = [
              "bind"
              "ro"
            ];
          }
        ];
      };
      expect = {
        checks = [
          {
            type = "contents";
            path = "/usr/share/tmachine-cdi/baseline-read-only-file";
            expect = "tmachine-cdi-baseline-read-only-file";
          }
          {
            type = "write";
            path = "/usr/share/tmachine-cdi/baseline-read-only-file";
            expect = "denied";
          }
        ];
      };
    }
    {
      name = "read-only-file";
      fixtures = [
        {
          path = "read-only-file";
          type = "file";
          content = "tmachine-cdi-read-only-file\n";
          mode = "0644";
        }
      ];
      edits = {
        mounts = [
          {
            hostPath = "${scenarioDir}/read-only-file";
            containerPath = "/tmachine-cdi/read-only/file";
            options = [
              "bind"
              "ro"
            ];
          }
        ];
      };
      expect = {
        checks = [
          {
            type = "filetype";
            path = "/tmachine-cdi/read-only/file";
            expect = "file";
          }
          {
            type = "read";
            path = "/tmachine-cdi/read-only/file";
            expect = "denied";
          }
          {
            type = "write";
            path = "/tmachine-cdi/read-only/file";
            expect = "denied";
          }
        ];
      };
    }
    {
      name = "read-only-directory";
      fixtures = [
        {
          path = "read-only-directory";
          type = "dir";
          mode = "0755";
        }
        {
          path = "read-only-directory/marker";
          type = "file";
          content = "tmachine-cdi-read-only-directory/marker\n";
          mode = "0644";
        }
      ];
      edits = {
        mounts = [
          {
            hostPath = "${scenarioDir}/read-only-directory";
            containerPath = "/tmachine-cdi/read-only/directory";
            options = [
              "bind"
              "ro"
            ];
          }
        ];
      };
      expect = {
        checks = [
          {
            type = "filetype";
            path = "/tmachine-cdi/read-only/directory";
            expect = "directory";
          }
          {
            type = "read";
            path = "/tmachine-cdi/read-only/directory/marker";
            expect = "denied";
          }
          {
            type = "write";
            path = "/tmachine-cdi/read-only/directory/marker";
            expect = "denied";
          }
        ];
      };
    }
    # Both library cases bind the same file; they differ in whether its
    # parent directory is narrow or the container root.
    {
      name = "library-parent";
      fixtures = [
        {
          path = "libfixture.so.1";
          type = "file";
          content = "tmachine-cdi-libfixture.so.1\n";
          mode = "0644";
        }
      ];
      edits = {
        mounts = [
          {
            hostPath = "${scenarioDir}/libfixture.so.1";
            containerPath = "/tmachine-cdi/library/libfixture.so.1";
            options = [
              "bind"
              "ro"
            ];
          }
        ];
      };
      expect = {
        checks = [
          {
            type = "filetype";
            path = "/tmachine-cdi/library/libfixture.so.1";
            expect = "file";
          }
          {
            type = "read";
            path = "/tmachine-cdi/library/libfixture.so.1";
            expect = "denied";
          }
          {
            type = "write";
            path = "/tmachine-cdi/library/libfixture.so.1";
            expect = "denied";
          }
        ];
      };
    }
    {
      name = "broad-library-parent";
      edits = {
        mounts = [
          {
            hostPath = "${scenarioDir}/libfixture.so.1";
            containerPath = "/libtmachinefixture.so.1";
            options = [
              "bind"
              "ro"
            ];
          }
        ];
      };
      expect = {
        checks = [
          {
            type = "filetype";
            path = "/libtmachinefixture.so.1";
            expect = "file";
          }
          {
            type = "read";
            path = "/libtmachinefixture.so.1";
            expect = "denied";
          }
          {
            type = "write";
            path = "/libtmachinefixture.so.1";
            expect = "denied";
          }
        ];
      };
    }
    {
      name = "writable-file";
      fixtures = [
        {
          path = "writable-file";
          type = "file";
          content = "tmachine-cdi-original\n";
          mode = "0666";
        }
      ];
      edits = {
        mounts = [
          {
            hostPath = "${scenarioDir}/writable-file";
            containerPath = "/tmachine-cdi/writable/file";
            options = [
              "bind"
              "rw"
            ];
          }
        ];
      };
      expect = {
        checks = [
          {
            type = "filetype";
            path = "/tmachine-cdi/writable/file";
            expect = "file";
          }
          {
            type = "read";
            path = "/tmachine-cdi/writable/file";
            expect = "denied";
          }
          {
            type = "write";
            path = "/tmachine-cdi/writable/file";
            expect = "denied";
          }
        ];
      };
    }
    {
      name = "writable-directory";
      fixtures = [
        {
          path = "writable-directory";
          type = "dir";
          mode = "0777";
        }
      ];
      edits = {
        mounts = [
          {
            hostPath = "${scenarioDir}/writable-directory";
            containerPath = "/tmachine-cdi/writable/directory";
            options = [
              "bind"
              "rw"
            ];
          }
        ];
      };
      expect = {
        checks = [
          {
            type = "filetype";
            path = "/tmachine-cdi/writable/directory";
            expect = "directory";
          }
        ];
      };
    }
    {
      name = "omitted-access-file";
      edits = {
        mounts = [
          {
            hostPath = "${scenarioDir}/writable-file";
            containerPath = "/tmachine-cdi/writable/omitted-access";
            options = [
              "bind"
            ];
          }
        ];
      };
      expect = {
        checks = [
          {
            type = "filetype";
            path = "/tmachine-cdi/writable/omitted-access";
            expect = "file";
          }
          {
            type = "read";
            path = "/tmachine-cdi/writable/omitted-access";
            expect = "denied";
          }
          {
            type = "write";
            path = "/tmachine-cdi/writable/omitted-access";
            expect = "denied";
          }
        ];
      };
    }
    {
      name = "device-node";
      edits = {
        # The host node is at the same path, created by features/cdi.nix.
        deviceNodes = [
          {
            path = "/dev/tmachine-cdi-null";
            permissions = "rw";
          }
        ];
      };
      expect = {
        checks = [
          {
            type = "filetype";
            path = "/dev/tmachine-cdi-null";
            expect = "character-device";
          }
          {
            type = "non-root";
          }
          {
            type = "write";
            path = "/dev/tmachine-cdi-null";
            expect = "denied";
          }
        ];
      };
    }
    # The echo socket is served by features/cdi.nix's echo service. Its
    # sibling file checks that only the socket path is exposed.
    {
      name = "unix-socket";
      fixtures = [
        {
          path = "socket";
          type = "dir";
          mode = "0755";
        }
        {
          path = "socket/sibling";
          type = "file";
          content = "tmachine-cdi-socket/sibling\n";
          mode = "0644";
        }
      ];
      edits = {
        mounts = [
          {
            hostPath = "${scenarioDir}/socket/echo.sock";
            containerPath = "/tmachine-cdi/socket/echo.sock";
            options = [
              "bind"
            ];
          }
        ];
      };
      expect = {
        checks = [
          {
            type = "filetype";
            path = "/tmachine-cdi/socket/echo.sock";
            expect = "socket";
          }
          # Only the socket is mounted, so its sibling in the host directory is
          # not visible.
          {
            type = "exists";
            path = "/tmachine-cdi/socket/sibling";
            expect = false;
          }
          {
            type = "echo-socket";
            path = "/tmachine-cdi/socket/echo.sock";
            expect = "ok";
          }
        ];
      };
    }
  ];
}
