//go:build conformance

// Package conformancefake stands in for the GitHub REST API with exactly what
// orchivio-conformance needs: one App installation, one repo with one open
// orchivio/ pull request and, on request, one comment on it. It is built only
// with -tags conformance.
package conformancefake

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	AppID             = 1
	Repo              = "acme/app"
	WebhookSecret     = "conformance-webhook-secret"
	installationID    = 4242
	installationToken = "conformance-installation-token"
	commentID         = 9001
	prNumber          = "1"
)

// Fake is the running stand-in; URL is the API base URL and PrivateKey the
// App key (PEM) the adapter signs its JWTs with.
type Fake struct {
	*httptest.Server
	PrivateKey string
	mu         sync.Mutex
	commentAt  time.Time // zero until the first pull request read creates the one event
}

// Start serves the fake on a local port until Close.
func Start() *Fake {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err) // the system's randomness failed: nothing to test against
	}
	f := &Fake{PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /app", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]string{"slug": "orchivio-conformance"})
	})
	mux.HandleFunc("POST /app/installations/{id}/access_tokens", f.accessToken)
	repo := http.NewServeMux()
	repo.HandleFunc("GET /repos/"+Repo+"/pulls", func(w http.ResponseWriter, _ *http.Request) { reply(w, []any{f.pull()}) })
	repo.HandleFunc("GET /repos/"+Repo+"/pulls/"+prNumber, func(w http.ResponseWriter, _ *http.Request) { reply(w, f.pull()) })
	repo.HandleFunc("GET /repos/"+Repo+"/issues/comments", func(w http.ResponseWriter, _ *http.Request) { reply(w, []any{f.comment()}) })
	repo.HandleFunc("GET /repos/"+Repo+"/pulls/comments", func(w http.ResponseWriter, _ *http.Request) { reply(w, []any{}) })
	repo.HandleFunc("GET /repos/"+Repo+"/pulls/"+prNumber+"/reviews", func(w http.ResponseWriter, _ *http.Request) { reply(w, []any{}) })
	mux.Handle("/repos/", installationAuth(repo))
	f.Server = httptest.NewServer(f.locked(mux))
	return f
}

// Credential is the stored installation of the App on account acme.
func (f *Fake) Credential() []byte {
	data, _ := json.Marshal(map[string]any{"installationId": installationID, "account": "acme"})
	return data
}

// Webhook returns an issue_comment webhook for the pull request, signed with WebhookSecret.
func (f *Fake) Webhook() (secret string, body []byte, headers map[string]string) {
	body, _ = json.Marshal(map[string]any{"action": "created",
		"installation": map[string]any{"id": installationID}, "repository": map[string]string{"full_name": Repo},
		"issue":   map[string]any{"number": 1, "pull_request": map[string]any{}},
		"comment": comment(time.Now())})
	mac := hmac.New(sha256.New, []byte(WebhookSecret))
	mac.Write(body)
	return WebhookSecret, body, map[string]string{"x-github-event": "issue_comment", "x-hub-signature-256": "sha256=" + hex.EncodeToString(mac.Sum(nil))}
}

func (f *Fake) locked(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		next.ServeHTTP(w, r)
	})
}

// installationAuth admits repo reads only with the minted installation token.
func installationAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+installationToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func reply(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }

// accessToken mints the installation token; a repo other than Repo is 422, as on GitHub.
// ponytail: the App JWT is not verified; the fake only checks one is sent.
func (f *Fake) accessToken(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.PathValue("id") != strconv.Itoa(installationID) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	var body struct{ Repositories []string }
	_ = json.NewDecoder(r.Body).Decode(&body)
	_, name, _ := strings.Cut(Repo, "/")
	if slices.ContainsFunc(body.Repositories, func(repo string) bool { return repo != name }) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		return
	}
	w.WriteHeader(http.StatusCreated)
	reply(w, map[string]any{"token": installationToken, "expires_at": time.Now().Add(time.Hour)})
}

// eventAt is when the one comment was written: at the first read, a second
// ahead, so it is newer than any cursor the adapter set before asking.
func (f *Fake) eventAt() time.Time {
	if f.commentAt.IsZero() {
		f.commentAt = time.Now().Add(time.Second)
	}
	return f.commentAt
}

func (f *Fake) pull() map[string]any {
	head := map[string]any{"ref": "orchivio/ORC-1", "repo": map[string]string{"full_name": Repo}}
	return map[string]any{"html_url": "https://github.invalid/" + Repo + "/pull/1", "number": 1, "state": "open",
		"updated_at": f.eventAt(), "head": head}
}

func (f *Fake) comment() map[string]any { return comment(f.eventAt()) }

func comment(updated time.Time) map[string]any {
	return map[string]any{"id": commentID, "body": "conformance comment", "updated_at": updated,
		"user":      map[string]any{"id": 42, "login": "human", "type": "User"},
		"issue_url": "https://api.github.invalid/repos/" + Repo + "/issues/" + prNumber}
}
