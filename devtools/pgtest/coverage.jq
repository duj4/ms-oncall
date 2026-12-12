# Read-only comparison. Supplied receipts define the report scope. Preserve
# the exit codes and original logs of both runs as the execution evidence.
def terminal: .Action == "pass" or .Action == "fail" or .Action == "skip";
def key($pkg; $test): $pkg + "/" + $test;

(reduce ($ordinary[] | select(.Test and terminal)) as $e ({};
    ($e.Test | split("/")[0]) as $name |
    key($e.Package; $name) as $key |
    if $e.Test == $name then
        if .[$key].result then error("repeated ordinary result") else .[$key].result = ($e.Action | ascii_upcase) end
    elif $e.Action == "skip" then .[$key].skips += 1
    else . end
)) as $go |
[inputs | . as $r |
    if (.expected_tests | length) == 0 or (.test_command | length) == 0 or
       (.execution == null or .cleanup == null or .status == null) or
       any(.expected_tests[]; . as $case | $r.test_events[$case] == null)
    then error("missing selection, command or result") else . end |
    ("github.com/target/goalert/" + (.test_command[-1] | ltrimstr("./"))) as $pkg |
    .expected_tests[] | select(contains("/") | not) |
    . as $name | key($pkg; $name) as $key |
    ($go[$key] // error("missing ordinary result")) as $ordinaryTest |
    ($ordinaryTest.skips // 0) as $skips |
    ($ordinaryTest.result // error("missing ordinary terminal")) as $result |
    [$key, $result, $skips,
        (if $result == "PASS" and $skips > 0 then "PASS_WITH_SKIPS" else $result end),
        ($r.test_events[$name] // error("missing private result")), $r.execution, $r.cleanup, $r.status]
] |
if length == 0 or length != (unique_by(.[0]) | length) then error("empty or repeated private selection") else . end |
(["test", "ordinary", "skipped_children", "ordinary_coverage", "private_test", "execution", "cleanup", "receipt"], .[]) | @tsv
