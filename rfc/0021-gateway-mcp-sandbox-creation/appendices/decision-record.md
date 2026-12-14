# Appendix: Decision Record

> This is an appendix to the [RFC](../README.md). Please familiarize yourself with the RFC before reading this.

The review of the earlier draft on this pull request and in the design
document led to the following choices. "Proposed by" names where the idea came
from; all were accepted by the author.

| Topic | Decision | Proposed by |
|---|---|---|
| Depth | Only roots create children; one level | drew |
| Sandbox kinds | No agent and tool kinds | review thread |
| Parent link | Read-only `parent` field on the sandbox | drew |
| RPCs | Reuse existing sandbox RPCs; no child-sandbox API | drew, Piotr |
| MCP path | Tools call RPCs through the normal router, so interceptors run | author |
| Callers | Agents in root sandboxes and users on the host (`openshell mcp serve`) | author |
| Enabling | Gateway setting, off by default, also gating `/mcp` and the door in sandboxes; with it off the gateway creates no children and does not sync or count the ones it has; no grants | Piotr |
| Limit | `experimental_max_concurrent_children` per parent, default 100; a slot frees when a delete finishes; an earlier draft had `max_concurrent_children` with a default of 10 | author, team call |
| Policy | Child uses the parent's policy, copied at each commit of a parent revision and kept in sync; an earlier draft copied after the parent loaded a revision and refused a child that was behind | author |
| Child policy changes | Refused, including proposals; narrowing planned for v1 | drew (narrowing) |
| Image and resources | Users: all create options, a deliberate departure from drew's "inherited from the parent"; agents: copy the parent or use a template approved for agents | Piotr (copy), author (templates) |
| Providers | Subset of the parent's, for users and agents; removals reach children | author |
| Results | Idle children and `exec`; long work is started detached through `exec`, and the gateway keeps no job state; an earlier draft had gateway-managed background jobs and a `wait` tool | Piotr |
| Retries | Over MCP, the same name under the same parent returns the existing sandbox with `already_existed` | Piotr |
| Attribution | A sandbox records no creator. Access follows workspace membership and attribution comes from the audit log (RFC 0011); an earlier draft recorded the root's user and rechecked it | Piotr |
| Deleting a parent | Refused while it has children, also while a child's delete is still running; `sandbox delete --all` deletes children first; `--with-children` is future work | author |
| Protocol | 2025 MCP revisions, no sessions, calls under the door's 60 s | Piotr |
| Credential | Existing sandbox session token, attached by the supervisor; no door inside a child | Piotr |
| Host access | `openshell mcp serve` bridge using the CLI login; `/mcp` refuses browser requests | author |
