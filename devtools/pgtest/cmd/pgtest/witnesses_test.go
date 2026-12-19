//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMissingObservation(t *testing.T) {
	for _, tc := range []struct {
		suite, root, relative string
		descendants           int
	}{
		{"legacy-smoke", "TestForwardBusinessBranches", "provenance", 13},
		{"legacy-smoke", "TestC9ContactPrivacyMatrix", "builtin-webhook/true/ORG_MEMBER/user-a", 56},
		{"legacy-smoke", "TestSignedAlertPagination", "dateID/organization/cross-home-cursor", 55},
		{"legacy-migration", "TestPostgresUserDeleteHeaderNullTypes", "FIX1-header-operation-null", 63},
		{"personal-key-expiry", "TestPersonalKeyExpiryAdmissionChanges", "final_delivery", 2},
	} {
		t.Run(tc.root, func(t *testing.T) {
			spec := suites[tc.suite]
			leaf := tc.root + "/" + tc.relative
			changes := []string{"complete", "tree", "leaf", "late", "empty", "missing", "wrong-count", "duplicate", "unexpected-child", "skipped", "truncated"}
			if tc.root == "TestForwardBusinessBranches" {
				changes = append(changes, "stale-resources")
			}
			for _, change := range changes {
				t.Run(change, func(t *testing.T) {
					r := resultFixture(t, tc.suite, tc.root)
					require.Len(t, r.ExpectedTests, tc.descendants+1)
					require.Contains(t, r.ExpectedTests, leaf)
					require.NotEmpty(t, expectedObservation(leaf))
					var raw bytes.Buffer
					enc := json.NewEncoder(&raw)
					pkg := packageID(tc.suite)
					event := func(action, name string) {
						require.NoError(t, enc.Encode(testEvent{Action: action, Test: name, Package: pkg}))
					}
					var visit func(string)
					visit = func(n string) {
						event("run", n)
						for _, child := range r.ExpectedTests {
							if spec.parent(child) != n || change == "tree" || child == leaf && (change == "leaf" || change == "late") {
								continue
							}
							visit(child)
						}
						if n == leaf && change == "skipped" {
							event("skip", n)
							return
						}
						if value := expectedObservation(n); value != "" && (n != leaf || change != "missing") {
							attr := testEvent{Action: "attr", Test: n, Package: pkg, Key: "pgtest.checked", Value: value}
							if change == "stale-resources" && n == tc.root+"/resources" {
								attr.Value = "actions=8 schedule=11 key=25 cycles=30 ids=36 snapshots=48 rejected=281"
							}
							if n == leaf {
								switch change {
								case "empty":
									attr.Value = ""
								case "wrong-count":
									attr.Value = "0"
								case "duplicate":
									require.NoError(t, enc.Encode(attr))
								}
							}
							require.NoError(t, enc.Encode(attr))
						}
						if n == tc.root {
							if change == "late" && spec.parent(leaf) != n {
								visit(leaf)
							}
							if change == "unexpected-child" {
								event("run", n+"/extra")
								event("pass", n+"/extra")
							}
						}
						event("pass", n)
					}
					event("start", "")
					visit(tc.root)
					if change == "late" && spec.parent(leaf) == tc.root {
						visit(leaf)
					}
					event("pass", "")
					if change == "truncated" {
						raw.Truncate(raw.Len() - 1)
					}
					err := parseTestResults(raw.Bytes(), pkg, &r)
					require.Equal(t, change == "complete", err == nil)
					require.Equal(t, change == "complete", r.reconcile() == nil)
				})
			}
		})
	}
}

func TestNoUnregisteredBranches(t *testing.T) {
	for _, suite := range coverageSuites {
		r := resultFixture(t, suite, "TestNewLeaf")
		raw := eventsFor(t, suite, "start", "run TestNewLeaf", "run TestNewLeaf/child", "pass TestNewLeaf/child", "pass TestNewLeaf", "pass")
		require.Error(t, parseTestResults(raw, packageID(suite), &r))
		require.Error(t, r.reconcile())
	}
}

func TestCampaignWitnesses(t *testing.T) {
	const suite = "legacy-smoke"
	require.Len(t, campaignNames, 323)
	for _, change := range []string{"complete", "skip", "early", "missing", "extra", "repeat", "reordered", "parallel", "wrong-parent", "no-check", "wrong-count", "wrong-first", "wrong-lower", "no-tail", "early-tail", "truncated", "failed-child", "failed-package", "duplicate-check", "old-check", "stale-fresh"} {
		t.Run(change, func(t *testing.T) {
			r := resultFixture(t, suite, campaignRoot)
			require.Len(t, r.ExpectedTests, 324)
			var raw bytes.Buffer
			e := json.NewEncoder(&raw)
			emit := func(action, name string) {
				event := testEvent{Action: action, Package: packageID(suite), Test: name}
				if action == "attr" {
					event.Key = "pgtest.checked"
					event.Value = expectedObservation(name)
					if change == "stale-fresh" && name == campaignRoot {
						event.Value = "tail=323 fresh=323 prefix=315 schema=equal business=equal"
					}
				}
				require.NoError(t, e.Encode(event))
			}
			emit("start", "")
			emit("run", campaignRoot)
			if change == "early-tail" {
				emit("attr", campaignRoot)
			}
			for i, label := range campaignNames {
				if change == "early" && i == 322 {
					break
				}
				name := campaignRoot + "/" + label
				require.Equal(t, campaignRoot, suites[suite].parent(name))
				if i == 10 {
					switch change {
					case "missing":
						continue
					case "extra":
						emit("run", name+"/extra")
						emit("pass", name+"/extra")
					case "repeat":
						emit("run", name)
						emit("attr", name)
						emit("pass", name)
					case "wrong-parent":
						name = campaignRoot + "/init/" + label
					case "reordered":
						name = campaignRoot + "/" + campaignNames[i+1]
					}
				} else if i == 11 && change == "reordered" {
					name = campaignRoot + "/" + campaignNames[10]
				}
				emit("run", name)
				if i == 10 && change == "parallel" {
					emit("pause", name)
					emit("cont", name)
				}
				if i == 10 && change == "skip" {
					emit("skip", name)
					continue
				}
				if i == 10 && change == "failed-child" {
					emit("fail", name)
					continue
				}
				if i == 10 && change == "duplicate-check" {
					emit("attr", name)
				}
				if i == 10 && change == "old-check" {
					require.NoError(t, e.Encode(testEvent{Action: "attr", Test: name, Package: packageID(suite), Key: "pgtest.checked", Value: "prefix=11 step=1 repeat=0 rejected=lower unchanged=2"}))
				} else if i == 0 && change == "wrong-first" || i == 10 && change == "wrong-lower" {
					refusal := "unknown"
					if i == 0 {
						refusal = "lower"
					}
					wrong := fmt.Sprintf("prefix=%d step=1 repeat=0 rejected=%s unchanged=2 differential=checked", i+1, refusal)
					require.NoError(t, e.Encode(testEvent{Action: "attr", Test: name, Package: packageID(suite), Key: "pgtest.checked", Value: wrong}))
				} else if i == 10 && change == "wrong-count" {
					require.NoError(t, e.Encode(testEvent{Action: "attr", Test: name, Package: packageID(suite), Key: "pgtest.checked", Value: "prefix=0"}))
				} else if i != 10 || change != "no-check" {
					emit("attr", name)
				}
				emit("pass", name)
			}
			if change != "no-tail" && change != "early-tail" {
				emit("attr", campaignRoot)
			}
			emit("pass", campaignRoot)
			if change == "failed-package" {
				emit("fail", "")
			} else if change != "truncated" {
				emit("pass", "")
			}
			err := parseTestResults(raw.Bytes(), packageID(suite), &r)
			require.Equal(t, change == "complete", err == nil)
			require.Equal(t, change == "complete", r.reconcile() == nil)
		})
	}
}
