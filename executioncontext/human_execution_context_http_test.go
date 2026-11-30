package executioncontext

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/target/goalert/organization"
)

func TestExecutionContextContextTransportUsesDefensiveCopies(t *testing.T) {
	fixture := newHumanExecutionContextFixture(t)
	value, err := fixture.constructor(t).Construct(fixture.ctx)
	if err != nil {
		t.Fatal(err)
	}
	base := context.Background()
	if got := WithExecutionContext(base, ExecutionContext{}); got != base || ExecutionContextFromContext(got) != nil {
		t.Fatal("invalid ExecutionContext was installed")
	}
	if WithExecutionContext(nil, value) != nil || ExecutionContextFromContext(nil) != nil { //nolint:staticcheck // SA1012: intentional nil Context verifies fail-closed behavior.
		t.Fatal("nil context exposed or installed ExecutionContext")
	}
	ctx := WithExecutionContext(base, value)
	first := ExecutionContextFromContext(ctx)
	if first == nil || !first.Valid() {
		t.Fatal("valid ExecutionContext was not returned")
	}
	first.valid = false
	second := ExecutionContextFromContext(ctx)
	if second == nil || !second.Valid() {
		t.Fatal("returned copy mutated stored ExecutionContext")
	}
}

func TestHumanExecutionContextHTTPComposition(t *testing.T) {
	t.Run("valid current authority installed", func(t *testing.T) {
		fixture := newHumanExecutionContextFixture(t)
		var delivered *ExecutionContext
		handler := fixture.constructor(t).WrapHandler(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
			delivered = ExecutionContextFromContext(req.Context())
		}))
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil).WithContext(fixture.ctx))
		if delivered == nil || !delivered.Valid() {
			t.Fatal("valid request did not receive ExecutionContext")
		}
		if id, present := delivered.EffectiveOrganizationID(); !present || id != fixture.orgID {
			t.Fatalf("delivered Organization = (%s, %t)", id, present)
		}
	})

	t.Run("missing Requester continues without authority", func(t *testing.T) {
		fixture := newHumanExecutionContextFixture(t)
		var delivered *ExecutionContext
		handler := fixture.constructor(t).WrapHandler(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
			delivered = ExecutionContextFromContext(req.Context())
		}))
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
		if delivered != nil || fixture.reader.calls != 0 {
			t.Fatalf("unauthenticated request received authority or caused reads: %#v", delivered)
		}
	})

	t.Run("failed reconstruction shadows inherited authority", func(t *testing.T) {
		fixture := newHumanExecutionContextFixture(t)
		prior, err := fixture.constructor(t).Construct(fixture.ctx)
		if err != nil {
			t.Fatal(err)
		}
		fixture.reader.value = nil
		fixture.reader.err = organization.ErrNotFound
		ctx := WithExecutionContext(fixture.ctx, prior)
		var delivered *ExecutionContext
		var missing bool
		handler := fixture.constructor(t).WrapHandler(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
			delivered = ExecutionContextFromContext(req.Context())
			missing = HumanAuthorityMissing(req.Context())
		}))
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx))
		if delivered != nil {
			t.Fatalf("failed reconstruction reused inherited authority: %#v", delivered)
		}
		if !missing {
			t.Fatal("missing organization was not distinguished from a failed authority lookup")
		}
	})

	t.Run("lookup failure conveys no authority evidence", func(t *testing.T) {
		fixture := newHumanExecutionContextFixture(t)
		fixture.reader.err = errors.New("test authority query failure")
		handler := fixture.constructor(t).WrapHandler(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
			if ExecutionContextFromContext(req.Context()) != nil || HumanAuthorityMissing(req.Context()) {
				t.Error("lookup failure conveyed authority evidence")
			}
		}))
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil).WithContext(fixture.ctx))
	})

	t.Run("current observation replaces stale inherited Organization", func(t *testing.T) {
		fixture := newHumanExecutionContextFixture(t)
		prior, err := fixture.constructor(t).Construct(fixture.ctx)
		if err != nil {
			t.Fatal(err)
		}
		currentID := uuid.MustParse("037159a2-0061-4570-976d-9313352c70f5")
		fixture.reader.value.OrganizationID = currentID
		ctx := WithExecutionContext(fixture.ctx, prior)
		var delivered *ExecutionContext
		handler := fixture.constructor(t).WrapHandler(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
			delivered = ExecutionContextFromContext(req.Context())
		}))
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx))
		if delivered == nil {
			t.Fatal("current admission did not replace inherited ExecutionContext")
		}
		if id, present := delivered.EffectiveOrganizationID(); !present || id != currentID {
			t.Fatalf("delivered Organization = (%s, %t), want current %s", id, present, currentID)
		}
	})
}
