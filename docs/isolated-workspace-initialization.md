# Isolated workspace initialization

For project-governed tasks, the ordinary procedure below requires explicit Owner
activation. Before then use the effective workspace policy and the
[previous initialization guide](https://github.com/duj4/ms-oncall/blob/0a1ef186374cbdc5e9e4f3fcf6472545971be49a/docs/isolated-workspace-initialization.md).

1. Confirm the source, exact approved base commit and tree, task branch,
   initial status, and task-owned write paths. The formal checkout and its
   parents, other task directories and historical archives need effective
   read-only or inaccessible boundaries.
2. Use an independent Git clone. Avoid shared object stores, reference
   alternates and hard links to protected repositories. A worktree is eligible
   only within a task-owned repository whose Git common directory, refs,
   objects and hooks are isolated from other assets.

   ```sh
   git clone --no-local --branch "$approved_branch" "$approved_source" "$checkout"
   cd "$checkout"
   git switch -c "$task_branch" "$approved_base"
   git show -s --format='%H %T' HEAD
   git status --short
   ```

3. Keep inherited temporary, cache, proxy and TLS settings. Verify approved
   temporary and cache directories with a create, write and delete probe.
   Give each task a private temporary area and writable dependency tree. Reuse
   trusted locked downloads and compatible read-only tool and browser binaries.
   Review and test in the same trusted task installation sequentially when
   appropriate. Install additional lifecycle or browser dependencies only if
   the task calls for them.
4. Use the same non-modifying checks as the corresponding CI jobs. From the
   checkout root and using the repository-pinned Bun:

   ```sh
   bun install --frozen-lockfile --ignore-scripts --backend=copyfile
   bun run lint:eslint
   bun run lint:stylelint
   bun run check
   golangci-lint run --timeout 300s
   ```

   Full-tree ESLint and Stylelint fail on every error or warning. Check the Go
   lint workflow for the pinned version. Obtain independent review, verify
   staged paths, modes and contents and record the final commit and tree before
   publication. Git may update the Index, objects, packs, refs and reflogs in
   the task checkout. Record what actually ran and retain original failures.
5. For authorized database tests, follow the
   [private PostgreSQL smoke guide](private-postgresql-smoke.md). At closure,
   retain the handoff, review, identity and necessary evidence. Clean up only
   approved task-owned resources after checking live consumers. Preserve the
   scene and stop affected work if protected assets or reviewed identities
   change unexpectedly.
