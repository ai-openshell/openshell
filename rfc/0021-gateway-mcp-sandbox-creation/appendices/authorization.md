# Appendix: Authorization and Audit Details

> This is an appendix to the [RFC](../README.md). Please familiarize yourself with the RFC before reading this.

The RFC's [Authorization and audit](../README.md#authorization-and-audit)
section gives the rules; this page gives the details.

## How `/mcp` reaches the router

The gateway's other HTTP routes do not use the authenticator chain of the gRPC
service. The `/mcp` handler runs that chain. A sandbox session token yields a
sandbox caller. An OIDC bearer token or a user's mTLS client certificate,
which is what `openshell mcp serve` sends, yields a user. An operator
certificate is refused with "MCP is available to users and sandboxes only",
and anonymous callers are refused. On a gateway that allows unauthenticated
users for development, an anonymous caller is the development user.

A user's request names its workspace in the `x-openshell-workspace` header,
which `openshell mcp serve` sends; the gateway refuses a user's request
without it. A sandbox sends no workspace: it always acts in its own, which
the handlers read from its record.

The handler refuses a request that carries an `Origin` header or an
unsupported `MCP-Protocol-Version`, then takes one unit of the `/mcp` rate
limit, and only then authenticates. It reads the body, at most 1 MiB and
within 30 seconds, after the caller is authenticated.

The handler then dispatches the RPC to the gRPC router inside the gateway
process, with that caller and an in-memory marker saying the request came from
`/mcp`. The marker is a typed value in the request's extensions, not a header,
so nothing that arrives over the network can carry it. The caller's
authentication context is preserved, so interceptors see the real caller.

The parent, workspace and child-only checks run in the handlers, on the
request as it arrives after interceptors have run, so an interceptor that
rewrites a request cannot move a child to another parent or workspace.

## Sandbox callers, per method

- `CreateSandbox`: the caller must be a root that was not created with
  `--no-keep` and has no driver configuration. The gateway sets the parent to
  the caller and creates the child in the caller's workspace. The request may
  carry only a name, a workload template and a list of providers. A named
  template must be in the caller's workspace, carry the
  `openshell.ai/agent-usable: "true"` label and have no driver configuration;
  without one, the gateway fills in the image, CPU and memory from the caller.
  Either way the child keeps the caller's runtime class and user namespaces.
  Named providers must be attached to the caller; without any, the gateway
  fills in all of the caller's. The `create_sandbox` tool refuses an empty
  `providers` list. Any other fields in the request are refused.
  A name already used by a sandbox that is not the caller's child is refused
  with `already_exists`. Names share one namespace per workspace, so a create
  can tell a sandbox that a name is taken, but nothing else about that
  sandbox.
- `ListSandboxes`: returns only the caller's children.
- `ListSandboxTemplates`: returns at most 50 templates, only those in the
  caller's workspace with the `openshell.ai/agent-usable: "true"` label and no
  driver configuration, without their environment values, whatever scope or
  selector the request names. `/mcp` calls it to build a sandbox's tool list.
- `ExecSandbox`, `DeleteSandbox`, `GetSandboxLogs`: the target's parent must be
  the caller. Any other name, including the caller's own, a sibling and a
  sandbox that does not exist, reads as "not found", so these calls cannot
  probe names.

## Attribution

A sandbox does not record who created it. RFC 0011 bases access on workspace
membership and leaves attribution to the audit log, so the gateway makes no
access decision from one user's membership: a root creates children whoever
started it, and whether or not that user is still a member.

The audit log answers who a sandbox works for. A user's `CreateSandbox` is
recorded with the user as its actor, and a child an agent creates is recorded
as an MCP tool call with the calling sandbox as its actor. Following a child
to its parent, and the parent to its create event, gives the user.

## Audit events

Every MCP tool call the gateway runs is logged as one OCSF API Activity event.
A request refused before a tool runs leaves no tool-call event: one with an
`Origin` header, an unsupported protocol version or no workspace header, one
over the `/mcp` rate limit, one whose body is too large or too slow, one that
fails authentication, which is logged as an authentication failure, and a call
to an unknown tool. A call whose caller fails authentication partway is also
refused without an event.

- **Actor:** the calling sandbox or user.
- **Outcome:** a refusal by policy or by the request, such as not found or a
  limit, is denied with its code. An internal, unavailable or timed-out call
  is allowed but failed. For an internal, unknown, unavailable or aborted
  gateway error the agent sees only a request id; the error's text goes to
  the gateway log and the event (`error_detail`) under the same id. Other
  refusals keep their message, which is written for agents. A call refused by
  the gateway's rate limit is reported as `rate_limited` and retryable.
- **Arguments:** the target; for `create_sandbox` the template, parent, image,
  providers, the new id and whether the sandbox already existed or the wait
  timed out; for `list` the filter and count; for `logs` the line count; for
  `exec` the working directory, timeout, exit code and whether it timed out.
  An `exec` call's argument list is recorded only when the gateway's
  `capture_exec_command` audit setting is on, as for a gRPC exec, because
  command arguments can hold secrets.
- **Limits:** every field is capped (argument list 1 KiB, working directory
  512 bytes, others 256 bytes) with a cut marker, so an event stays under
  4 KiB. Stdin, environment values, output, log lines and reply bodies are
  never recorded.

The supervisor logs one HTTP Activity event for each request the door
answers, and an OCSF configuration change each time the door opens or closes,
also at startup. The door refuses any `Origin` other than `openshell.local`,
a chunked body, a body without a `Content-Length` and a content type other
than JSON. It forwards only the `accept` and `mcp-protocol-version` headers
and always sends `application/json`.
