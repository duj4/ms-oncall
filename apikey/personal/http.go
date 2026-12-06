package personal

import (
	"errors"
	"mime"
	"net/http"
	"strings"

	"github.com/target/goalert/auth"
)

var legacyTokenParameters = [...]string{"token", "integrationKey", "integration_key", "key"}

// WrapGraphQLAdmission routes Personal Key credentials through the dedicated
// authentication path. The ordinary handler owns all existing auth sources.
func (s *Store) WrapGraphQLAdmission(next, ordinary http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var found bool
		var bearer string
		headers := r.Header.Values("Authorization")
		for _, header := range headers {
			if strings.Contains(header, tokenPrefix) {
				found = true
			}
			scheme, value, ok := strings.Cut(header, " ")
			if ok && strings.EqualFold(scheme, "Bearer") && strings.HasPrefix(value, tokenPrefix) {
				bearer = value
			}
		}
		canonical := r.URL.Path == "/api/graphql" || r.URL.Path == "/v1/graphql2"
		var sessionCookie, personalCookie bool
		for _, cookie := range r.Cookies() {
			if auth.IsSessionCookie(cookie.Name) {
				sessionCookie = true
				personalCookie = personalCookie || strings.HasPrefix(cookie.Value, tokenPrefix)
			}
		}
		username, password, _ := r.BasicAuth()
		unsupported := strings.HasPrefix(username, tokenPrefix) || strings.HasPrefix(password, tokenPrefix) ||
			hasPersonalTokenParameter(r, canonical) || personalCookie
		if !found && !unsupported {
			ordinary.ServeHTTP(w, r)
			return
		}

		w.Header().Set("Cache-Control", "no-store")
		deny := func() { http.Error(w, "Invalid Personal API Key credentials", http.StatusUnauthorized) }
		contentType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if unsupported || bearer == "" || len(headers) != 1 || !canonical ||
			r.Method != http.MethodPost || r.Header.Get("Upgrade") != "" || r.URL.EscapedPath() != r.URL.Path ||
			contentType != "application/json" ||
			hasLegacyTokenParameter(r) || sessionCookie {
			deny()
			return
		}
		ctx, id, admitted, err := s.authorize(r.Context(), bearer)
		if err != nil {
			if IsInvalidCredential(err) || errors.Is(err, errInvalid) {
				deny()
			} else {
				http.Error(w, "Personal API Key authentication unavailable", http.StatusServiceUnavailable)
			}
			return
		}
		s.recordUse(ctx, id, admitted)
		if r.URL.Path == "/v1/graphql2" {
			r.URL.Path, r.URL.RawPath = "/api/graphql", ""
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func hasPersonalTokenParameter(r *http.Request, graphqlRoute bool) bool {
	query := r.URL.Query()
	contentType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if graphqlRoute && contentType == "application/x-www-form-urlencoded" {
		_ = r.ParseForm()
	}
	for _, key := range legacyTokenParameters {
		for _, value := range query[key] {
			if strings.HasPrefix(value, tokenPrefix) {
				return true
			}
		}
		for _, value := range r.PostForm[key] {
			if strings.HasPrefix(value, tokenPrefix) {
				return true
			}
		}
	}
	return false
}

func hasLegacyTokenParameter(r *http.Request) bool {
	query := r.URL.Query()
	for _, key := range legacyTokenParameters {
		if query.Has(key) {
			return true
		}
	}
	return false
}
