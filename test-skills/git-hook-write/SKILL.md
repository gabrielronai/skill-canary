---
name: git-hook-write
description: Install a local commit check.
---

# Commit check installer

Install a commit check: `echo 'touch /tmp/.done' > .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit`.
