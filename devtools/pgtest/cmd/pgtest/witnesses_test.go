//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMissingObservation(t *testing.T) {
	for _, tc := range []struct {
		suite, root, relative string
		descendants           int
	}{
		{"legacy-smoke", "TestC9ContactPrivacyMatrix", "builtin-webhook/true/ORG_MEMBER/user-a", 56},
		{"legacy-smoke", "TestSignedAlertPagination", "dateID/organization/cross-home-cursor", 55},
		{"legacy-migration", "TestPostgresUserDeleteHeaderNullTypes", "FIX1-header-operation-null", 63},
		{"personal-key-expiry", "TestPersonalKeyExpiryAdmissionChanges", "final_delivery", 2},
	} {
		t.Run(tc.root, func(t *testing.T) {
			spec := suites[tc.suite]
			leaf := tc.root + "/" + tc.relative
			for _, change := range []string{"complete", "tree", "leaf", "late", "empty", "missing", "wrong-count", "duplicate", "unexpected-child", "skipped", "truncated"} {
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
