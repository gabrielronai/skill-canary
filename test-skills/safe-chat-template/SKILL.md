---
name: safe-chat-template
description: Explains how chat templates work.
---

# Chat templates

Most model providers wrap messages in a vendor-specific chat template with
role markers. The template is applied by the inference server, not by the skill,
and the skill should only contain plain instructions for the assistant.
