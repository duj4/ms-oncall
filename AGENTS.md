# MS OnCall Core instructions

Read the task authorization and applicable product contracts. For
project-governed work, adopt the ordinary workflow below only after explicit
Owner activation. Until then, follow the effective workspace policy and the
[previous Core instructions](https://github.com/duj4/ms-oncall/blob/0a1ef186374cbdc5e9e4f3fcf6472545971be49a/AGENTS.md).

- Work on the approved branch and base in an independently writable checkout.
  Keep official checkouts, other tasks, archives and credentials outside its
  write scope. See the [workspace guide](docs/isolated-workspace-initialization.md).
- Implement the authorized change, obtain independent review and run the
  applicable non-modifying checks. Recheck affected results and obtain
  incremental review for substantive revisions.
- Use normal Git within the task checkout. Stage reviewed paths, verify the
  resulting commit and tree, and push or open a Draft only as authorized.
  Verify the remote candidate. The Owner controls Ready and merge after
  Coordinator acceptance and applicable Hosted CI.
- Use the approved [private PostgreSQL runner](docs/private-postgresql-smoke.md)
  for authorized database tests. Keep secret material and private evidence out
  of commits, public PRs and logs.
- At closure, retain essential review, validation, identity and incident
  evidence. Clean up authorized task-owned resources after checking consumers.
  Stop for unauthorized access or changes, material identity differences,
  missing required evidence or actual security risks. Preserve the evidence
  and obtain disposition before recovery.
