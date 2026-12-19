//go:build unix

package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/target/goalert/migrate"
)

const campaignRoot = "TestFullMigrationCampaign"

var campaignNames = migrate.Names()

func (s *suiteSpec) requireCampaign() {
	s.requireCases(campaignRoot, campaignNames)
	s.requireCases("TestForwardBusinessBranches", strings.Fields("early resources events sessions key-refusal retired-key retired-config operations controls convert execution provenance lock"))
}

func (s *suiteSpec) requirePrivacy() {
	const actors = "user-a c9-peer user-other 00000000-0000-0000-0000-000000000002"
	var labels []string
	for _, mode := range strings.Fields("builtin-smtp-email/false builtin-smtp-email/true builtin-twilio-sms/false builtin-twilio-sms/true builtin-twilio-voice/false builtin-twilio-voice/true builtin-webhook/true") {
		labels = append(labels, pairs(mode, strings.Join(pairs("ORG_MEMBER ORG_ADMIN", actors), " "))...)
	}
	s.requireCases("TestC9ContactPrivacyMatrix", labels)
}

func (s *suiteSpec) requirePagination() {
	const top = "TestSignedAlertPagination"
	names := strings.Fields
	s.requireCases(top, names("dateID dateIDReverse statusID"), names("page-size-1 page-size-2 page-size-4 page-size-6 after-final"))
	s.requireBelow(top, top+"/statusID", names("empty-and-single"))
	for _, sort := range names("dateID dateIDReverse") {
		s.requireBelow(top, top+"/"+sort, names("organization"), names("admin-a pa-a member-b admin-b cross-home-cursor"))
		s.requireBelow(top, top+"/"+sort, names("filters"), names("search-summary search-service-name service foreign-service status created-before not-created-before omit closed-before not-closed-before single-by-id"))
	}
}

func (s *suiteSpec) requireHeaders() {
	names := strings.Fields
	labels := names("FIX1-N09-assignment-absent-version FIX1-N09-assignment-absent-role FIX1-N09-assignment-present-null-version " +
		"FIX1-N09-assignment-present-null-role FIX1-N09-assignment-present-null-org FIX1-N10-manifest-null FIX1-N10-manifest-string FIX1-N10-ref-null FIX1-N10-ref-object")
	for _, scope := range names("user org") {
		for _, value := range names("null missing number boolean array object enum") {
			labels = append(labels, "FIX1-"+scope+"-"+value)
		}
	}
	for _, key := range names("version user_id row_version target_org_resolution") {
		labels = append(labels, "FIX1-before-"+key+"-null")
	}
	for _, key := range names("operation schema_version record_kind authority_source authority_role organization_role outcome reason_code provenance deletion_mechanism cause occurred_at") {
		for _, value := range names("null missing type") {
			labels = append(labels, "FIX1-header-"+key+"-"+value)
		}
	}
	s.requireCases("TestPostgresUserDeleteHeaderNullTypes", labels)
}

// These observations are emitted by testing.T.Attr after the checks.
// A passing closure alone cannot distinguish a lost inner loop.
func expectedObservation(test string) string {
	if test == "TestForwardLegacyRoots" {
		return "phone=21 cycles=55 alerts=101 subjects=115 sessions=200 dedup=248 channels=256 roots=280 rejected=281"
	}
	if test == campaignRoot {
		return fmt.Sprintf("tail=%d fresh=%d repeat=0 prefix=315 schema=equal business=equal", len(campaignNames), len(campaignNames))
	}
	root, label, child := strings.Cut(test, "/")
	if !child {
		return ""
	}
	switch root {
	case "TestForwardBusinessBranches":
		switch label {
		case "resources":
			return "native=7 actions=8 schedule=11 key=25 cycles=30 ids=36 snapshots=48 created=66 rejected=281"
		case "early":
			return "role=2 rollback=3 contacts=3 country=21 timestamps=45 tail=323"
		case "events":
			return "status=282 rotations=283 queues=285 cycles=287 guard=289 retirement=319 tail=323"
		case "sessions":
			return "identity=304 cutoff=311 legacy=1 current=1 tail=323"
		case "key-refusal":
			return "history=310 rejected=312 unchanged=311"
		case "retired-key", "retired-config":
			return "rejected=318 unchanged=317"
		case "operations":
			return "key=318 repeat=9 closed=1 namespaced=1 tail=323"
		case "convert", "execution", "provenance":
			return "fault=" + label + " rolled-back=317 prefix=316 tail=323 fresh=equal"
		case "lock":
			return "lock=cancelled prefix=316 tail=323 fresh=equal"
		case "controls":
			return "typed=20 catalog=3 ledger=11"
		}
	case campaignRoot:
		if i := slices.Index(campaignNames, label); i >= 0 {
			refusal := "lower"
			if i == 0 {
				refusal = "unknown"
			}
			return fmt.Sprintf("prefix=%d step=1 repeat=0 rejected=%s unchanged=2 differential=checked", i+1, refusal)
		}
	case "TestPersonalKeyExpiryAdmissionChanges":
		if label == "final_delivery" {
			return "jobs=11 sent=4 expired=5 deleted=2 read=4"
		}
	case "TestC9ContactPrivacyMatrix":
		if strings.HasPrefix(label, "builtin-twilio-") {
			return "queries=2 predicates=3"
		}
		return "queries=2 predicates=2"
	case "TestPostgresUserDeleteHeaderNullTypes":
		return "rejected=true durable=0"
	case "TestSignedAlertPagination":
		_, branch, _ := strings.Cut(label, "/")
		switch branch {
		case "", "filters", "organization":
			return ""
		case "after-final":
			return "final=6 tail=0"
		case "empty-and-single":
			return "empty=0 single=1"
		case "organization/cross-home-cursor":
			return "rejected=2"
		}
		if filter, ok := strings.CutPrefix(branch, "filters/"); ok {
			count := map[string]int{"search-summary": 4, "search-service-name": 3, "service": 3, "foreign-service": 0, "status": 3, "created-before": 2, "not-created-before": 4, "omit": 4, "closed-before": 2, "not-closed-before": 2, "single-by-id": 1}
			return fmt.Sprintf("alerts=%d", count[filter])
		}
		return "alerts=6"
	}
	return ""
}
