# Core development workspace

Follow the workflow reference in the [Core instructions](../AGENTS.md) through
the workspace `AGENTS.md`. Follow the effective workspace instructions until
the Owner confirms that the direct-development workflow is in effect.

1. In the existing Core checkout, check the branch, status, remote, local
   commits and untracked or ignored paths. Preserve local edits and unique
   unpublished assets. After verifying the remote and confirming a safe
   transition, fetch and fast-forward to the authorized base, then open a task
   branch. With the authorized target and new task branch names set, run

   ```sh
   git fetch origin &&
     git switch --no-overwrite-ignore "$target_branch" &&
     git merge-base --is-ancestor HEAD "origin/$target_branch" &&
     git merge --ff-only --no-overwrite-ignore --no-autostash "origin/$target_branch" &&
     test "$(git rev-parse HEAD)" = "$(git rev-parse "origin/$target_branch")" &&
     git show -s --format='%H %T' HEAD &&
     git switch -c "$task_branch"
   ```

   If existing work or a branch or path conflict prevents a safe transition,
   preserve the current state and report the conflict.
2. Reuse compatible tools and dependencies in the existing checkout. For
   static Node checks, if dependencies are needed, use the Bun version in
   `bun.version` and the locked install command from
   [Node CI](../.github/workflows/main.yml).

   ```sh
   bun install --frozen-lockfile --ignore-scripts --backend=copyfile
   ```

3. Obtain independent review of the complete change per the Project workflow.
   Run applicable non-modifying checks listed in [Core instructions](../AGENTS.md).
   For authorized database tests, follow the
   [private PostgreSQL smoke guide](private-postgresql-smoke.md).
4. Stage the reviewed change, verify the commit and tree, and use native Git
   to push and open an authorized Draft PR. Verify the published identity.
   Retain the necessary handoff and evidence, and clean up authorized
   task-owned temporary resources after their consumers finish.
