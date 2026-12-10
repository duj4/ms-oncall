# MS OnCall Core instructions

Read the Owner authorization and applicable product contracts through the
workspace `AGENTS.md`. Use the Project Engineering Workflow
(`ENGINEERING_WORKFLOW.md`) identified there as the sole general workflow
once the Owner confirms its effective conditions. Until then, follow the
effective workspace policy.

- Preserve the GoAlert module and import paths, upstream compatibility, tenant
  boundaries and the Core/Gateway data boundary. Keep credentials and private
  evidence out of commits, public PRs and logs.
- For applicable local validation, use the pinned Bun and the same
  non-modifying entry points as [Node CI](.github/workflows/main.yml).
  Run `bun run lint:eslint`, `bun run lint:stylelint` and `bun run check` as
  applicable. Both linters cover the full repository with zero errors or
  warnings. Use the version pinned in [Go lint CI](.github/workflows/golangci-lint.yml)
  and the applicable Go build and test entry points in the [Makefile](Makefile).
- Run authorized database tests through the
  [private PostgreSQL Runner and Harness](docs/private-postgresql-smoke.md).
- Publish reviewed Core changes as a Draft against the authorized base.
  Verify the remote identity. After Coordinator acceptance, the Owner
  controls Ready and Normal Merge. Required Hosted CI must pass before merge.

See the [workspace guide](docs/isolated-workspace-initialization.md) for the
Core checkout and tool entry points.
