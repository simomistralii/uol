# Roadmap: what comes next, and why

Not promises, and not a wish list: the pieces of work that are decided, with the
reason they are next. Anything here is unbuilt until it is pushed, tested and
green, and this page changes when that happens.

## 1. The signing path in C

**What.** A UOL program that takes an opaque key handle, asks the sidecar to
sign, and refuses to export anything, compiled to C and run as a native binary.

**Why this and not maps.** C's reason to exist in this project is the embedded and
hardware path, where the interesting program is a key and a signature, not a
collection. A hardware wallet wants the checking logic in a language that runs on
the device, with the key never leaving its boundary: the program holds a handle it
cannot open, calls `sign`, and gets bytes it can send. That is the one place where
C beats the other targets, and it is the increment that would make the C target
matter outside this repository.

**What has to be true first.** The C target currently refuses a node, a key, an
agent and `mode sign` (`UOL-CODEGEN-001` to `-005`), because it emits no sidecar
client. This increment is therefore about a *host boundary* in the generated code:
a small C interface the caller provides (`uol_sign(handle, digest) -> signature`)
that the generated program calls, so the target compiles the program without
linking anything and the device supplies the signature. Until that interface
exists, `mode sign` stays refused.

**Not now.** The parent asked for it to be recorded as its own piece of work
rather than started mid-stream, and it is.

## 2. Maps in C, and heterogeneous lists

Blocked on a tagged value model, which is a redesign of the C backend's
representation rather than an increment. Recorded in
[`limits.md`](limits.md) as a deliberate boundary of that target, not as debt.

## 3. The first RFC

`docs/changes.md` says a change to the language's surface goes through
[governance](https://github.com/simomistralii/governance) as an RFC before it
lands, and that no RFC has ever been filed. The next language-surface change is
therefore preceded by the first one. Until that process has been exercised once,
the claim that UOL follows it is untested.

## 4. The agent lifecycle

`agent` and `spawn` give a real sandbox, and a run can leave a terminal record
that is written to a file and read back (`--agent-record`, `uol agents`). The
lifecycle the specification describes (`plan`, `act`, `memory`) is built:
an agent keeps a memory (section 99 of `deviations.md`), and `plan` and `act`
let it propose steps that the program decides to run under the agent's mode
and budget (section 127). Agents send each other messages and run together in
rounds, a bounded, deterministic schedule (section 128). What is not: no clock
(a timer is the host's), no concurrency, and nothing resumes a half-finished
agent or a schedule after the process ends. Those are a runtime, and they stay
open in [`limits.md`](limits.md).
