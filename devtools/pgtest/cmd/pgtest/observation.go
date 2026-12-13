//go:build unix

package main

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Capture the admitted cluster before starting Go. This separate file
// permits an external collector to check the live server, socket and tool
// invocation. It detects mix-ups, not coordinated rewriting of evidence.
type admissionRecord struct {
	Plan, SystemID, Marker, Work, Socket, Suite, Selection string
	Databases, Command                                     []string
	Admitted                                               int64
}

func (r *receipt) admission() admissionRecord {
	return admissionRecord{r.Plan, r.SystemID, r.ClusterMarker, r.WorkDirectory, r.Socket, r.Suite, r.Selection, r.InitialDatabases, r.TestCommand, r.Admitted}
}

func checkAdmission(file string, r *receipt) bool {
	var record admissionRecord
	_, err := canonicalFile(file, &record)
	return err == nil && reflect.DeepEqual(record, r.admission())
}

type runTimes struct {
	Admitted    int64
	GoStart     int64
	GoEnd       int64
	Inventoried int64
	Stopped     int64
	Released    int64
}

var workName = regexp.MustCompile("^pgtest-[0-9]+$")

func (r *receipt) validInstance() bool {
	root, err := filepath.EvalSymlinks(os.TempDir())
	work := r.WorkDirectory
	return err == nil && filepath.IsAbs(work) && filepath.Clean(work) == work && filepath.Dir(work) == root && workName.MatchString(filepath.Base(work)) &&
		r.Socket == filepath.Join(work, "s", ".s.PGSQL.5432") && len(r.Socket) < 104 &&
		slices.Equal(r.InitialDatabases, []string{"postgres", "template0", "template1"}) &&
		r.Admitted > 0 && r.Admitted <= r.GoStart && r.GoStart < r.GoEnd
}

func (r *receipt) validRelease() bool {
	return r.GoEnd <= r.Inventoried && r.Inventoried <= r.Stopped && r.Stopped <= r.Released
}

func (r *receipt) containsEvents(raw []byte) bool {
	scan := bufio.NewScanner(bytes.NewReader(raw))
	scan.Buffer(nil, 4<<20)
	previous := r.GoStart
	for scan.Scan() {
		e, ok := decodeTestEvent(scan.Bytes())
		stamp, err := time.Parse(time.RFC3339Nano, e.Time)
		if !ok || err != nil || stamp.UnixNano() < previous || stamp.UnixNano() > r.GoEnd {
			return false
		}
		previous = stamp.UnixNano()
	}
	return scan.Err() == nil
}

// Product-disabled fixtures can be accounted for as skipped. They never
// contribute a PASS, either for the skipped node or for its receipt.
func disabledCase(suite, test string) bool {
	if suite != "legacy-smoke" {
		return false
	}
	switch test {
	case "TestCalendarSubscription", "TestCalendarSubscriptionJSON", "TestGraphQLCalendarSubscriptions",
		"TestSystemLimits/calendar_subscriptions_per_user",
		"TestGraphQLServiceLabelOrganizationReads", "TestGraphQLServiceLabelOrganizationWrites", "TestGraphQLServiceLabels",
		"TestServiceLabelForeignLockRejection", "TestServiceLabelStoreTransactionScope", "TestServiceLabelValidationPrecedence", "TestServiceLabelAuthorityAndCreationPolicy":
		return true
	}
	return false
}

func newInstance(r receipt, used map[string]bool) bool {
	for _, value := range []string{r.SystemID, r.ClusterMarker, r.WorkDirectory, r.Socket} {
		if used[value] {
			return false
		}
		used[value] = true
	}
	return true
}

func observationPath(receiptPath string) string {
	return strings.TrimSuffix(receiptPath, ".json") + ".instance"
}
