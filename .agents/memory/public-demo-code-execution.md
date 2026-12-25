---
name: Public demo code execution
description: Why visitor Run is off by default in the public Studio deployment
---

Keep execution of visitor or model-written code off in any public deployment unless the user explicitly opts in (`FOUNDRY_PUBLIC_RUN=1`).

**Why:** Foundry-Guard only hooks Python APIs. On 2026-12-25 a guarded script read the parent server's environment through /proc and saw a canary secret. Making the server non-dumpable stops that one path, not others such as ctypes.

**How to apply:** treat guard-based "safe run" claims as advisory. Real public execution needs OS-level isolation with no secrets reachable.
