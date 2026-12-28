---
name: skill-builder
description: Create, edit, test, and submit a chat skill draft for owner review.
license: Apache-2.0
---

Use when the owner wants a reusable procedure. Search for a suitable installed template first, or omit `template` to start from a blank workflow.

Loading this skill exposes its authoring operations in `skill`; they are absent from the common schema. Use the exact fields in that loaded schema. `save` with `template` can also store an immutable staged workflow directly; it does not activate or verify it. The draft workflow below supports editing, testing and owner review before publication.

1. Use `skill` with `operation: "create"`, a new lowercase `name`, and a concise `purpose`. Pass the installed `template` name when it fits. Omit it for a blank workflow.
2. Use `read_draft` with `name` and optional `start_line`/`end_line` to read the draft and its revision. `update` takes `name`, the current `revision`, an inclusive `start_line`/`end_line` range, and `replacement` text. The document is JSON. Keep the name and adapt the trigger, expected result, stages, and checklist to this task.
3. Use `test_draft` with `name` and `revision`. Load the exact test version returned by the tool and exercise it in this chat using existing tools. Record what worked and any gaps. The test version stays in this chat.
4. When the draft is ready, use `upload` with `name` and `revision`. The owner reviews the diff and publishes it in Desktop Settings → Skills. An edit after submission creates a new revision to review.

Build procedural skills from available tools. Keep their steps focused and their verification concrete.
