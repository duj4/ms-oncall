# Isolated workspace initialization

Use the active Owner authorization and effective Project Preservation Policy
at the canonical Project path, `PRESERVATION_POLICY_V1.md`. The accepted Blob
and Owner activation determine the effective version. This workflow also
applies to isolated Candidate, Review, and Replay clones. An existing checkout
that is being admitted or re-admitted needs its own authorized current window.

## 1. Establish the formal Preservation START

Read the complete task, workspace instructions, and necessary inputs. Freeze the
precise policy scope, protection tiers, covered Git storage, write permissions,
and comparison windows. Use the approved INIT-A/B/C implementation in this order.

1. Capture all required original Index bytes, SHA-256 and metadata using non-Git
   operations. Account for absent indexes, the actual gitdir, worktree, common
   and split storage, and auxiliary index files where applicable.
2. Capture the complete protected file identities, root control directories,
   and applicable mount state under the effective Collector contract.
3. Enable guarded Git and capture required Commit, ordered Parents, Tree, refs,
   worktree and status identities. Verify the Owner-specified formal repository
   baselines and stop if any specified baseline has moved.
4. Complete the formal START before task-owned writes, then persist evidence
   at the authorized location before creating the isolated checkout. Record the
   scope identity, original evidence, guarded command results and timestamp
   using Asia/Shanghai.

## 2. Create the independent clone

Record the approved source, branch, Parent and Tree, and use a new checkout
location. Record the creation command, actual exit code and output, and
destination. The admitted clone command is the workspace creation operation.
Use an independent object store and index. Avoid shared/local objects, reference
alternates, linked worktrees, or a reused destination for this workflow.

Use the Bootstrap from a reviewed location outside the checkout it will create.
The current implementation supports a reviewed, absolute local source and a
separate clone under the approved temporary root. Keep the independent evidence
directory adjacent to the clone. Both destinations must be new. Use complete,
durably saved formal START evidence and run the required temporary-directory,
cache and disposable-workspace preflight first.

```sh
python3 -I -B /path/to/reviewed/devtools/preservation/bootstrap.py \
  --source "$approved_source" --branch "$approved_branch" \
  --parent "$approved_parent" --tree "$approved_tree" \
  --checkout "$task_root/core" --evidence "$task_root/core-start" \
  --formal-start "$task_root/preservation/INIT.json" \
  --collector "$approved_collector"
```

The collector argument points to the approved `preservation_v1.py` full-capture
implementation used by Collector `2.0.1-candidate`. The Bootstrap pins its
SHA-256 and uses its existing Index and filesystem collectors. Supply the
Collector and Bootstrap from independently reviewed inputs. For layouts outside
the supported scope, follow the approved INIT-A/B/C procedure and provide
independent order evidence before continuing.

## 3. Immediately capture the clone's original state

Make non-Git original collection the first post-clone phase. Read its original
Index bytes, SHA-256 and full metadata before the filesystem inventory. Capture
raw HEAD and applicable loose and packed refs, the complete workspace inventory
including Git storage, regular-file content identities, symlink identities and
targets, directory mode and policy-required metadata and timestamps, applicable
mounts, and every other identity the effective policy requires. Preserve the
approved sensitive-content boundary and record its coverage. Atime is outside
the guarantee. Save evidence outside the clone and verify it has persisted.

Before this phase completes, all Git commands are forbidden, including
`rev-parse`, `status`, `diff`, `ls-files`, `log` and `show`. Patch application,
Make, Go build or test commands, code generation, tool installation and other
potentially mutating actions also wait. Later capture cannot replace the
original. If capture fails, is interrupted, or the order cannot be proved,
stop immediately. Preserve the actual output and partial evidence. Keep the
interrupted clone and its records in place with the failure status. A future
authorized attempt starts in a different workspace with a new baseline.

## 4. Verify Git identity through the guard

Use the approved read-only wrapper, with the literal prefix
`GIT_OPTIONAL_LOCKS=0 git --no-optional-locks`, for every Git invocation.
Verify the Owner-specified Parent, Tree and branch, then check working-tree
status and confirm the original Index identity. Confirm the identity of any
approved Patch and its affected files before application.

Within the Bootstrap, the append-only `events.jsonl` records stage transitions
and guarded command results. The clone, collection, persisted file hashes and
`ORIGINAL_PERSISTED` marker must precede `GIT_GATE_OPEN`. Use
`IDENTITY_VERIFIED` as the success record. A STOP record, incomplete log or
missing success marker leaves the checkout closed. Retain the caller's exit
status and stderr even when the evidence directory itself cannot be written.

The program checks the phase of commands it launches, validates the manifest
before opening Git and has no build, Make or arbitrary command stage. The
operator verifies the external formal START and the authority of the supplied
source and identities. Keep other processes, IDE Git integrations, and direct
shell commands away from the new clone during capture. Preventing commands
issued outside the program is a **procedural control**. Writable evidence and
the process's phase checks do not provide OS-level isolation or proof of an
unobserved interval. The approved clone includes Git's own transport and
checkout plumbing. The launcher explicitly guards the local upload-pack
command and disables Git configuration inherited from the environment, system
and user for this local clone flow. Review the source and Git executable.

## 5. Apply the accepted Patch and prepare the tools

Record the expected Patch digest and allowed delta. Apply only after guarded
identity verification. Verify the exact result and each changed file's Blob,
mode and SHA-256. Review every tool or build entry point before it runs. Record
its actual inputs, prerequisites, output paths, allowed mutations, network and
installation behavior, and how its built-in or delegated Git follows the guard.

Read the selected Makefile, recursively included and generated Makefiles, and
the recipes, scripts and generators that could run. Include parse-time
`$(shell ...)` and `$(file ...)`, Makefile regeneration, `.gitrev`, VCS version
stamping, implicit Git, tool bootstrap, downloads and cache writes. A target
name such as `install` or `download` provides no admission evidence. Even
`make -n` can parse instructions and remake included files. Review the files
directly before invoking Make, including dry runs. An unexplained write or an
unguarded Git path keeps the command out of the workflow.

| Path category | Admission |
| --- | --- |
| Formal source | Protect via the fixed formal START/END scope. |
| Tracked generated artifacts | Admit exact outputs and changes before generation. A same-byte rewrite is still a write. |
| Ignored runtime files | Admit exact writes and placement, including `.gitrev` when applicable. Git ignore rules grant no write permission. |
| Temporary build outputs | Use task-owned paths under the approved temporary root. |
| Tool cache | Honor inherited configuration and run the write/delete preflight. Use task-owned paths for standalone downloads and avoid shared-cache cleanup. |

Preserve inherited temporary, cache, proxy and TLS settings. Prefer a locked
standalone tool download with an independently obtained digest, followed by
verified extraction to task-owned outputs. Include Go's VCS stamping and any
tool wrapper in the review. Where a permitted build does not need stamping,
review an explicit `-buildvcs=false` invocation.

### Mailpit 1.29.7 example

Use this example only when the operation needs Mailpit and the checked-out
version lock names 1.29.7. The values below are for Linux amd64. Use the
correct release-asset metadata and independently accepted digest for any other
platform or version.

1. Resolve `axllent/mailpit` tag `v1.29.7` and the exact
   `mailpit-linux-amd64.tar.gz` asset using GitHub Release metadata. The
   verified asset ID was `397560081`, with archive SHA-256
   `2ca8202f34b0ce35cf2144671ea6a0e43470c4a3621873e107dad440fd39f2b2`.
   Download with `gh api -H 'Accept: application/octet-stream' repos/axllent/mailpit/releases/assets/397560081`
   into the task's disposable directory. Save the command's exit status.
2. Check with `sha256sum -c` and `gzip -t` before extraction. The validated
   route keyed a task-owned gettool cache by SHA-256 of
   `https://github.com/axllent/mailpit/releases/download/v1.29.7/mailpit-linux-amd64.tar.gz`
   and placed the checked archive at `<url-sha256>.data`.
3. Invoke a reviewed, separately prepared `devtools/gettool` binary with
   `-c "$task_cache" -t mailpit -v 1.29.7 -o "$task_bin/mailpit"`.
   Check the output SHA-256
   `083515c1f5600e0ae3d036d156561a852f763c24d5c49a39fd72042d893039ba`.
   Keep downloads, extraction, and the binary in task-owned paths. A missing
   or mismatching artifact stops this preparation route.

## 6. Test and close both windows

Run authorized validation only after its environment and write preflight. Keep
the full command, logs and actual exit status. Report PASS, FAIL, deliberate
SKIPPED and blocked NOT RUN accurately. Clean task-owned disposable resources
only after related processes, servers and sessions finish. Preserve the
necessary original evidence and failures.

Collect formal Preservation END with the same frozen scope and governing policy.
Collect an independent checkout END using its own original scope and compare all
change evidence with the admitted delta. Keep the raw comparison and the policy
classification. A Level A event or mandatory STOP ends technical work and keeps
the original evidence available for Coordinator disposition.

## Final checkout verification

After the admission window and all authorized work, finish the validation
processes and confirm that nothing is still writing to the checkout. If one
or more changes are uncommitted, stage the approved files and record the
approved staged Tree before freezing. The working files must match that Tree.
The expected Git identities come from the approved work and review evidence.

Use the versioned Core tool from a reviewed source for Developer, Reviewer,
Replay, and Project checkouts. Pass a fresh evidence directory outside the
checkout and inside the approved task workspace. Keep the Collector pin and
the task's formal Preservation windows in effect.

```sh
python3 -B "$reviewed_core/devtools/preservation/verify_checkout_end.py" freeze \
  --checkout "$checkout" --evidence "$checkout_end" \
  --collector "$approved_collector" --quiesced \
  --ref "$expected_head_ref" --head "$expected_commit" \
  --head-tree "$expected_commit_tree" --staged-tree "$expected_staged_tree"
```

Omit `--staged-tree` when the expected staged Tree equals the committed Tree.
Use a full `refs/heads/...` name for a branch or `HEAD` for a detached checkout.
Use a full independent checkout with a local object store and a current Index.
The verifier expects standard Git checkout file permissions (0644 or 0755),
allows tracked symlinks, and requires an empty untracked and ignored set.

The verifier captures the Index and filesystem before Git, runs its fixed Git
checks with a disposable Index, and saves the actual canonical Index again.
It binds the raw files, metadata, filesystem and command results to a receipt.
Retain the foreground command's exit status and output. It prints a receipt
hash after the last non-Git confirmation, which runs after the proposed seal
is persisted. A HOLD invalidates the proposal and preserves the evidence.

Check the prior seal and live Index at the start of the next INIT-B.

```sh
python3 -B "$reviewed_core/devtools/preservation/verify_checkout_end.py" verify-index \
  --checkout "$checkout" --evidence "$checkout_end" \
  --receipt-sha256 "$validated_receipt_sha256"
```

Use the hash from the successful foreground freeze result. Also collect the
new window's full preservation baseline. Keep the existing END evidence when
a later authorized operation needs a new window.
