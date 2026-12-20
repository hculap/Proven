---
name: proven-create-app
description: Create a fresh Proven project on a verified installation, launch it over loopback and identify its checked executable.
---

# Start a project

Use an installed, authenticated SDK in a disposable Linux x86-64-v3 environment with AVX2, a private empty cache, a writable parent and only loopback. Keep the SDK and the trust bundle outside the new directory. No model key is needed. A project name is a single unused path component.

```bash
proven new my-api
cd my-api
proven dev
```

Record the startup address and digest. In another terminal in the same environment, request `curl --fail http://127.0.0.1:8080/hello`. Expect HTTP 200 and `{"message":"Hello, world!"}`. Stop the server, run `proven build` and compare the reported file with the publication in the run directory. To launch the resulting service, run the printed ELF path directly.

When a name collides, preserve the existing work and choose a different unused name. For a different service, establish the new project’s intent and review scope using the common procedure at `skills/proven-endpoint/SKILL.md`. A generated project cannot authorize itself. Check all new rules and effects under its own review. Stop on missing authority or a conflicting requirement.
