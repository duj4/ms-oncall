# Temporary go-smtp v0.25.1 replacement

The root module requires [emersion/go-smtp v0.25.1](https://github.com/emersion/go-smtp/releases/tag/v0.25.1)
and replaces **only that version** with this directory. Include the directory
when preparing modules, building from a clean checkout or staging a container
build. A change to the requirement alone can silently disable the replacement.

## Provenance

- [Tag v0.25.1](https://github.com/emersion/go-smtp/tree/v0.25.1), commit
  `0ed1f057d5110fb8071dcfb7b8d2e72ec05067a6`, tree
  `c2e52c176d6c8f310980092f43a8fbe0e8990ce5`
- [Go checksum database](https://sum.golang.org/lookup/github.com/emersion/go-smtp@v0.25.1)
  module `h1:y6nzefT6PtFeMItFw97GX/ZCkVbh0rqSXG8b3ang8/w=`,
  go.mod `h1:ZtRRkbTyp2XTHCA+BmyTFTrj8xY4I+b4McvHxCU2gsQ=`
- The eight library sources, go.mod, go.sum and [MIT license](LICENSE) come
  from this tag. Only `conn.go` and `server.go` have local edits. The tag
  includes the line limit fix for [GO-2026-7029](https://pkg.go.dev/vuln/GO-2026-7029)
  and the fix for protocol synchronization after a rejected chunk.

## Local changes

In `conn.go`, check that each declared BDAT chunk arrived in full before
signaling a clean end of input. Interrupt the reader on short input, try
to return 451 and close the connection. Bind the session, result and
completion signal to one transfer. Join the reader outside the connection
lock before resetting state, greeting again or upgrading to TLS. In
`server.go`, join the reader before the connection loop reports completion.
The application still owns admission, shutdown deadlines and the lifetime
of the database and logger. Losing a reply leaves the sender uncertain
about delivery.

Track [#332](https://github.com/emersion/go-smtp/issues/332),
[#333](https://github.com/emersion/go-smtp/issues/333) and proposed fixes
[#326](https://github.com/emersion/go-smtp/pull/326) and
[#328](https://github.com/emersion/go-smtp/pull/328). No PR head is used here.

## Verification and removal

Root tests skip nested modules. From the repository root, with `work` set
to a **new, empty temporary directory** outside the repository, run the
upstream tests against both the release and the exact local library.
This example uses jq and leaves the module cache untouched by the edits.

```sh
set -eu
local_src="$PWD/third_party/go-smtp"
go list -mod=readonly -m github.com/emersion/go-smtp
go test -count=1 ./smtpsrv
go test -race -count=1 ./smtpsrv
cd "${work:?}"
mkdir verify
cd verify
go mod init example.test/verify
go mod edit -require=github.com/emersion/go-smtp@v0.25.1
cp "$local_src/go.sum" go.sum
cat >> go.sum <<'SUM'
github.com/emersion/go-smtp v0.25.1 h1:y6nzefT6PtFeMItFw97GX/ZCkVbh0rqSXG8b3ang8/w=
github.com/emersion/go-smtp v0.25.1/go.mod h1:ZtRRkbTyp2XTHCA+BmyTFTrj8xY4I+b4McvHxCU2gsQ=
SUM
go mod download -json github.com/emersion/go-smtp > module.json
jq -e '.Sum == "h1:y6nzefT6PtFeMItFw97GX/ZCkVbh0rqSXG8b3ang8/w=" and
       .GoModSum == "h1:ZtRRkbTyp2XTHCA+BmyTFTrj8xY4I+b4McvHxCU2gsQ="' module.json
src=$(jq -er .Dir module.json)
(cd "$src" && go test -mod=readonly -count=1 ./... && go test -mod=readonly -race -count=1 ./...)
mkdir patched
cp "$local_src"/*.go "$local_src"/go.mod "$local_src"/go.sum "$local_src"/LICENSE patched/
cp "$src"/*_test.go patched/
cp -R "$src/cmd" patched/
for file in "$src"/*.go "$src"/go.mod "$src"/go.sum "$src"/LICENSE; do
    name=$(basename "$file")
    case "$name" in
        conn.go|server.go) diff -u --label "a/$name" --label "b/$name" "$file" "patched/$name" || test "$?" = 1 ;;
        *) cmp "$file" "patched/$name" ;;
    esac
done > local.patch
(cd patched && go test -mod=readonly -count=1 ./... && go test -mod=readonly -race -count=1 ./...)
```

Check that the module listing resolves v0.25.1 to `./third_party/go-smtp`.
Review `local.patch` (47 additions and 16 deletions) against the tag.
It can be reapplied with `git apply` in a fresh writable copy of that release.
Verify the binary with `go version -m`. For inventory and advisory checks,
pair the upstream version and hashes with the actual source diff. The module
hash covers upstream only. A local path in build metadata or a missing
go.sum entry cannot verify these sources.

At each dependency update, first test a released upstream version without
local changes. Repeat the library tests and the application and
[private PostgreSQL regressions](../../docs/private-postgresql-smoke.md)
for DATA, BDAT, incomplete input, reset and reuse, TLS, recipient authority,
persistence and shutdown. Check the build and release artifacts. When the
release passes those gates, remove the exact replace, this copy and any
special staging steps together. Keep the product regressions. Otherwise,
review each remaining change explicitly before updating the pin. Do not
automatically carry the patch forward.
