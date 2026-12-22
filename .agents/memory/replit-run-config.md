---
name: Validated Replit run configuration
description: Replit requires validated replacement for edits to its run configuration file.
---

Edits to `.replit` must be prepared in a temporary file and applied through Replit's validation-and-replacement flow; direct patch edits are rejected.

**Why:** Replit validates run and workflow configuration before accepting changes, so editing the file directly does not update the managed workflow.

**How to apply:** When changing the Run command or workflow definitions, prepare the full updated TOML, validate and replace it, then verify the configured workflow.
