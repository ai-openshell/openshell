# Appendix: End-to-End Walkthrough

> This is an appendix to the [RFC](../README.md). Please familiarize yourself with the RFC before reading this.

A lead agent creates a worker, hands it a task, follows a policy change and cleans up.

1. **The operator enables the feature.**

   ```toml
   [openshell.gateway]
   experimental_enable_child_sandboxes = true
   experimental_max_concurrent_children = 100
   ```

2. **A user starts a lead.**

   ```shell
   openshell sandbox create --name lead --from pi-agent:local \
     --provider nvidia --policy team.yaml -- pi
   ```

3. **The agent creates a worker.** Pi calls `create_sandbox {name: "worker"}` at
   `http://openshell.local/mcp`. The supervisor attaches `lead`'s token. The
   gateway checks that children are enabled and that `lead` is a root under
   its limit. It creates `worker` with `lead`'s image, CPU, memory and providers
   and a copy of `lead`'s policy, and returns once `worker` is ready.

4. **The agent hands it a task.** The agent starts the task detached with
   `exec`, with its output and exit code in files under `/tmp/jobs/tests`:

   ```text
   exec {name: "worker", command: ["sh", "-c", "mkdir -p /tmp/jobs/tests || exit 1; setsid sh -c 'pi -p \"Write the tests\" > /tmp/jobs/tests/out 2> /tmp/jobs/tests/err; echo $? > /tmp/jobs/tests/exit.tmp; mv /tmp/jobs/tests/exit.tmp /tmp/jobs/tests/exit' < /dev/null > /dev/null 2>&1 &"]}
   ```

   The call returns at once. The agent then calls `exec` with a short loop
   that checks for `/tmp/jobs/tests/exit`, and repeats it until the file
   exists. It reads the exit code from that file and the worker's answer from
   `/tmp/jobs/tests/out`.

5. **The user changes the lead's policy.** `openshell policy set lead ...`
   creates `lead` version 8. The gateway copies it into `worker` and delivers
   it; `worker` applies it within seconds.

6. **The agent cleans up.** `delete {name: "worker"}` starts the worker's
   delete, which finishes in the background and then frees the slot. Later
   the user runs `openshell sandbox delete lead`, which succeeds because
   `lead` has no children left.
