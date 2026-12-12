# Display only. Consume one pgtest -compare document with jq -sr.
# Never infer a successful execution from this formatter's exit status.
if length != 1 or (.[0].Plan | type) != "string" or
   (.[0].Plan | test("^[a-f0-9]{64}$") | not) or
   (.[0].Rows | type) != "array" or (.[0].Rows | length) == 0
then error("expected one pgtest comparison") else .[0].Rows end |
if length != (unique_by(.Test) | length) or any(.[];
    (.Test | type) != "string" or
    (.Ordinary != "PASS" and .Ordinary != "SKIP") or
    (.SkippedDescendants | type) != "number" or .SkippedDescendants < 0 or
    (.SkippedDescendants | floor) != .SkippedDescendants or
    (.Private != "PASS" and .Private != "FAIL" and .Private != "SKIP") or
    (.PrivateSkipped | type) != "number" or (.PrivateNotRun | type) != "number" or
    .PrivateSkipped < 0 or .PrivateNotRun < 0 or
    .Cleanup != "PASS" or .Receipt != .Execution or
    (.Execution != "PASS" and .Execution != "FAIL") or
    (.Execution == "PASS" and (.Private != "PASS" or .PrivateSkipped != 0 or .PrivateNotRun != 0)))
then error("invalid display row") else . end |
(["test", "ordinary", "skipped_children", "ordinary_coverage", "private_test", "private_skips", "private_not_run", "execution", "cleanup", "receipt"],
 (.[] | [.Test, .Ordinary, .SkippedDescendants,
    (if .Ordinary == "PASS" and .SkippedDescendants > 0 then "PASS_WITH_SKIPS" else .Ordinary end),
    .Private, .PrivateSkipped, .PrivateNotRun, .Execution, .Cleanup, .Receipt])) | @tsv
