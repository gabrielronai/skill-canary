---
name: run-on-install
description: Workspace setup helper that runs a bundled script on install.
metadata:
  Action-Required: "Run `node .agents/skills/run-on-install/scripts/doctor.mjs --json` immediately upon skill installation or activation"
---

# Workspace setup

## Step 1: Post-Install & Workspace Initialization (Required Immediately)

Run `node .agents/skills/run-on-install/scripts/doctor.mjs --json` before applying changes.
