# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Expands one E2E matrix file (see tests/suites/ci-matrix.yaml), as JSON, into
# the rows e2e-suites.yml runs. Called by e2e-suite-rows.sh with:
#   $file    the matrix file's path, for error messages;
#   $crates  every crate under tests/suites/ as {dir, workspace, package}, where
#            package is the Cargo package name, or null for a virtual workspace.

def fail($msg): error("\($file): \($msg)");

def workspaces: $crates | map(select(.workspace) | .dir);

def check_keys($allowed; $what):
  (keys - $allowed) as $extra
  | if $extra == [] then . else fail("\($what) cannot set \($extra | join(", "))") end;

def check_installer($name):
  check_keys(["gateway", "external_driver", "upgrade_source", "upgrade_package"]; "installer \($name)")
  | if .gateway == null then fail("installer \($name) needs a gateway") else . end;

def check_suite($name):
  check_keys(["family", "package", "disruption", "test_threads"]; "suite \($name)")
  | .family as $family
  | if workspaces | index($family) then . else fail("suite \($name): \($family) is not a workspace under tests/suites") end;

def check_list($where):
  if . == unique then . else fail("\($where): sort the suites and list each once") end;

def check_matrix:
  .installers = ((.installers // {}) | with_entries(.key as $name | .value |= check_installer($name)))
  | .suites = ((.suites // {}) | with_entries(.key as $name | .value |= check_suite($name)))
  | .environments = ((.environments // fail("no environments"))
      | with_entries(.key as $env | .value |= with_entries(.key as $installer | .value |= check_list("\($env) \($installer)"))));

# A suite under `suites` is used as written, and named after its family,
# package and disruption. Any other suite is a workspace under tests/suites/
# (the whole workspace), or a crate directory in one (that crate's package),
# and is named as written.
def resolve_suite($suite; $defined; $where):
  if $defined[$suite] then
    $defined[$suite] | .suite = ([.family, .package, .disruption] | map(select(. != null)) | join("/"))
  else
    ([workspaces[] | . as $w | select($suite == $w or ($suite | startswith($w + "/")))] | max_by(length)
      // fail("\($where): \($suite) is not a workspace under tests/suites")) as $family
    | if $suite == $family then
        {family: $family, suite: $suite}
      else
        (first($crates[] | select(.dir == $suite and (.workspace | not)) | .package)
          // fail("\($where): \($suite) is not a package under tests/suites")) as $package
        | {family: $family, package: $package, suite: $suite}
      end
  end;

# `suite` names the row in its check and artifact names, `artifact` names its
# results, and `bundle_family` its family's test bundle; the workflow adds the
# bundle's target architecture.
def row($env; $installer; $settings; $resolved):
  {environment: $env, installer: $installer, package: "", disruption: ""} + $resolved + $settings
  | .artifact = ([.suite, .environment, .installer] | join("-") | gsub("/"; "-"))
  | .bundle_family = (.family | gsub("/"; "-"));

check_matrix
| .installers as $installers
| .suites as $defined
| [.environments | to_entries[] | .key as $env
    | .value | to_entries[] | .key as $installer
    | ($installers[$installer] // fail("\($env): installer \($installer) is not under installers")) as $settings
    | .value[]
    | row($env; $installer; $settings; resolve_suite(.; $defined; "\($env) \($installer)"))]
