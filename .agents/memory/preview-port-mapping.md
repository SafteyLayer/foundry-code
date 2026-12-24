---
name: Preview port mapping
description: Public preview shows 502 while the server answers locally
---

The `[[ports]]` entry for the web server needs both `localPort` and `externalPort = 80`.

**Why:** with only `localPort`, the dashboard answered locally but the public URL returned 502 and workflow port detection timed out. Server binding changes (dual-stack, removing the port wait) did not fix it; adding the external port did (2026-12-24).

**How to apply:** check the port mapping before changing server code. Update `.replit` with the `verifyAndReplaceDotReplit({ tempFilePath })` callback; the temp file must be inside the workspace.
