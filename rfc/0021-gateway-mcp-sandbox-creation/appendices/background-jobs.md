# Appendix: Long-Running Work

> This is an appendix to the [RFC](../README.md). Please familiarize yourself with the RFC before reading this.

This appendix describes how a parent runs work longer than one `exec` call in
a child, and how it holds a conversation with a harness over several turns.
The RFC's
[Running work and collecting results](../README.md#running-work-and-collecting-results)
section gives the rules; this page gives the details.

The gateway has no job tool and keeps no job state. `exec` waits at most 45
seconds, so the caller starts longer work detached inside the child and
checks on it with later `exec` calls.

## The steps

1. **Start.** Run the command in its own session with `setsid`, with its
   input from `/dev/null` and its stdout and stderr in files. When the
   command ends, write its exit code to a temporary file and rename it, so
   the exit file always holds a complete code. The starting `exec` returns at
   once while the command keeps running.
2. **Wait.** Run a short loop with `exec` that checks for the exit file, at
   most 25 seconds per call, and repeat it until the file exists.
3. **Read.** Read the output files with `tail` or `grep`. Each `exec` reply
   keeps the first and last 16 KiB of each output stream.
4. **Clean up.** Delete the child when its work is done. Deleting it stops
   everything in it.

```text
exec {name: "reviewer", command: ["sh", "-c", "mkdir -p /tmp/jobs/review || exit 1; setsid sh -c 'claude -p \"Review the diff\" > /tmp/jobs/review/out 2> /tmp/jobs/review/err; echo $? > /tmp/jobs/review/exit.tmp; mv /tmp/jobs/review/exit.tmp /tmp/jobs/review/exit' < /dev/null > /dev/null 2>&1 &"]}
→ exit 0
exec {name: "reviewer", command: ["sh", "-c", "for i in $(seq 25); do [ -f /tmp/jobs/review/exit ] && break; sleep 1; done; cat /tmp/jobs/review/exit 2>/dev/null || echo running"]}
→ running, then 0
exec {name: "reviewer", command: ["tail", "/tmp/jobs/review/out"]}
→ the review
delete {name: "reviewer"}
```

The `exec` tool's description gives the agent a one-line form of the start
step and tells it to read the exit and output files with later `exec` calls.
Weaker models may need the full steps above in their instructions.

## Follow-up turns

A harness saves its conversation to a file inside the child, and a later
process can resume it. Each turn is a new detached command in the same
working directory, with its own folder for output. The parent asks for
structured output, keeps the harness's conversation id from the result, and
passes it to the next turn. OpenShell never reads or stores conversation ids.

```text
exec {name: "worker", workdir: "/sandbox/work",
      command: ["sh", "-c", "mkdir -p /tmp/jobs/plan || exit 1; setsid sh -c 'claude -p --output-format json \"Plan the change\" > /tmp/jobs/plan/out 2> /tmp/jobs/plan/err; echo $? > /tmp/jobs/plan/exit.tmp; mv /tmp/jobs/plan/exit.tmp /tmp/jobs/plan/exit' < /dev/null > /dev/null 2>&1 &"]}
→ exit 0
exec {name: "worker", command: ["sh", "-c", "for i in $(seq 25); do [ -f /tmp/jobs/plan/exit ] && break; sleep 1; done; cat /tmp/jobs/plan/exit 2>/dev/null || echo running"]}
→ 0
exec {name: "worker", command: ["cat", "/tmp/jobs/plan/out"]}
→ {"session_id": "...", "result": "the plan", ...}
exec {name: "worker", workdir: "/sandbox/work",
      command: ["sh", "-c", "mkdir -p /tmp/jobs/offline || exit 1; setsid sh -c 'claude -p --resume <session_id> --output-format json \"Make it work offline\" > /tmp/jobs/offline/out 2> /tmp/jobs/offline/err; echo $? > /tmp/jobs/offline/exit.tmp; mv /tmp/jobs/offline/exit.tmp /tmp/jobs/offline/exit' < /dev/null > /dev/null 2>&1 &"]}
```

The parent uses the id rather than "continue the last conversation", which
would pick the wrong one if a child ever held two. A child cannot ask its
parent anything while a command runs: a child that needs input ends its turn
with the question, and the parent answers in the next turn. An exit code of 0
does not prove the task succeeded, so the parent also checks the harness's
own error fields. An `exec` reply keeps only the first and last 16 KiB of a
stream, so structured output larger than that is cut in the reply and cannot
be parsed whole. The file in the child stays complete, and the parent reads
the fields it needs from it with `tail` or `grep`.

## What the gateway does not do

- **It does not track detached commands.** Nothing stops a second long
  command in the same child. Parallel work uses one child for each piece,
  which keeps tasks from overwriting each other's files and keeps two turns
  of one harness conversation from running at once.
- **It does not report a killed command.** A detached command that is killed
  leaves no exit file, so a caller that waits for the file also checks with
  `ps` that the process is still there.
- **It does not stop a command.** An `exec` that reaches its timeout is
  reported as timed out, but the command can keep running in the child.
  Deleting the child stops everything in it.
- **It does not store output.** Output files can grow inside the child, and
  a command that writes a lot can fill the child's disk. The child writes
  these files, so the parent receives their contents as data from the child,
  not as facts the gateway has checked.

Empty output does not mean the command is stuck: a harness in one-shot JSON
mode may print nothing until its turn ends.

## Requirements

The steps need a POSIX `sh`, `setsid` and the common utilities they call,
such as `mkdir`, `mv`, `cat`, `tail`, `seq` and `sleep`, in the child's image.
They also need a writable `/tmp`. A child takes its filesystem rules from its
parent's policy, so a parent whose policy does not let `/tmp` be written has
children that cannot keep these files. The default policy allows it.

Detached work depends on a process outliving the `exec` that started it. A
native detach option on `ExecSandbox`, handled by the sandbox runtime, can
replace that later.
