# SPDX-License-Identifier: Apache-2.0

# Check the tree before evaluating checkout code. Reopen it as a Git flake
# so features see self.rev and friends, and verify the flake we actually use
# in case the checkout changed between the two reads.
root: expected:
let
  git = {
    type = "git";
    url = "file://${root}";
    shallow = !(expected ? revCount);
    submodules = expected.submodules or false;
  }
  // builtins.intersectAttrs { lfs = null; } expected;
  flake = builtins.getFlake (builtins.flakeRefToString git);
  matches = source: removeAttrs source [ "outPath" ] == expected;
in
if matches (builtins.fetchTree git) && matches flake.sourceInfo then
  flake
else
  throw "tmachine: wrapper source mismatch; rebuild from this checkout with flakeSource = self.sourceInfo"
