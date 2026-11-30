# MS OnCall Core execution instructions

## Preservation and isolated checkouts

Apply the workspace initialization rules and the effective Project Preservation
Policy. Read the [isolated workspace guide](docs/isolated-workspace-initialization.md)
before creating a Core clone, replay, or review checkout.

Complete the formal Preservation START before task writes. For every new clone,
the first post-clone phase captures and durably saves the clone's own raw Index
and complete non-Git filesystem evidence. Only then may guarded Git verify
Parent, Tree, branch, and working-tree status. Use the per-task Bootstrap when
the approved source and workspace match its supported layout. A failed,
interrupted, or unprovable original capture requires STOP and retention of the
original evidence.

Review Makefile expansion, generated includes, version stamping, downloads, and
implicit Git before tool preparation. Explicitly admit the expected writes and
every Git invocation before executing a reviewed command. Prefer a separately
verified locked-version download for standalone tools. Finish with both formal
Preservation END and an independent checkout END.
