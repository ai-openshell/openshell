# SPDX-License-Identifier: Apache-2.0

{ muslTarget, ... }: {
  name = "middleware-http-hooks";
  k3s.deployment = {
    values = [ ];
    fixtures = [ "content-guard" ];
    inputs.content_guard_binary = "test-fixtures/${muslTarget}/supervisor-middleware-content-guard";
  };
}
