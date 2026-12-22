package github

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

// hookPull is a pull_request object as webhooks carry it.
func hookPull(ref, headRepo, state string) string {
	return `{"number":5,"state":"` + state + `","html_url":"https://github.com/acme/a/pull/5","head":{"ref":"` + ref + `","repo":{"full_name":"` + headRepo + `"}}}`
}

func reviewCommentHook(pr, user string) []byte {
	return []byte(`{"action":"created","installation":{"id":77},"repository":{"full_name":"acme/a"},"pull_request":` + pr +
		`,"comment":{"id":2,"body":"rename this @orchivio","user":` + user + `}}`)
}

// webhookStub records PR fetches and the body of each token mint.
type webhookStub struct {
	pullFetches atomic.Int32
	mu          sync.Mutex
	mintBodies  []string
}

func webhookApp(t *testing.T) *App {
	app, _ := webhookAppStub(t)
	return app
}

func webhookAppStub(t *testing.T) (*App, *webhookStub) {
	stub := &webhookStub{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /app/installations/77/access_tokens", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		stub.mu.Lock()
		stub.mintBodies = append(stub.mintBodies, string(b))
		stub.mu.Unlock()
		io.WriteString(w, `{"token":"ghs_read","expires_at":"2026-01-02T04:04:05Z"}`)
	})
	mux.HandleFunc("GET /app", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"slug":"orchivio"}`) })
	mux.HandleFunc("GET /repos/acme/a/pulls/5", func(w http.ResponseWriter, r *http.Request) {
		stub.pullFetches.Add(1)
		if r.Header.Get("Authorization") != "Bearer ghs_read" {
			t.Errorf("bad auth %q", r.Header.Get("Authorization"))
		}
		io.WriteString(w, hookPull("orchivio/x", "acme/a", "open"))
	})
	app, _ := newTestApp(t, mux)
	return app, stub
}

func TestGitHubWebhookReturnsInstallationID(t *testing.T) {
	app := webhookApp(t)
	id, got, err := app.WebhookEvents(context.Background(), "pull_request_review_comment", reviewCommentHook(hookPull("orchivio/x", "acme/a", "open"), alice), nil)
	want := []ReviewEvent{{ID: "rc:2", Repo: "acme/a", Branch: "orchivio/x", PRURL: "https://github.com/acme/a/pull/5", ActorID: 11, Login: "alice", Body: "rename this @orchivio", MentionsBot: true, Updated: fixedNow}}
	if err != nil || id != 77 || !slices.Equal(got, want) {
		t.Fatalf("id=%d err=%v\ngot  %+v\nwant %+v", id, err, got, want)
	}

	issueHook := []byte(`{"action":"created","installation":{"id":77},"repository":{"full_name":"acme/a"},"issue":{"number":5,"pull_request":{}},"comment":{"id":1,"body":"fix","user":` + alice + `}}`)
	_, got, err = app.WebhookEvents(context.Background(), "issue_comment", issueHook, nil)
	if err != nil || len(got) != 1 || got[0].ID != "ic:1" || got[0].Branch != "orchivio/x" || got[0].PRURL != "https://github.com/acme/a/pull/5" {
		t.Fatalf("issue_comment: %+v err=%v", got, err)
	}

	reviewHook := []byte(`{"action":"submitted","installation":{"id":77},"repository":{"full_name":"acme/a"},"pull_request":` + hookPull("orchivio/x", "acme/a", "open") +
		`,"review":{"id":3,"body":"looks off","state":"changes_requested","user":` + alice + `}}`)
	_, got, err = app.WebhookEvents(context.Background(), "pull_request_review", reviewHook, nil)
	if err != nil || len(got) != 1 || got[0].ID != "rv:3" || got[0].Body != "looks off" {
		t.Fatalf("review: %+v err=%v", got, err)
	}
}

func TestGitHubWebhookSkipsForkAndOwn(t *testing.T) {
	app := webhookApp(t)
	cases := map[string]struct {
		event string
		body  []byte
	}{
		"fork":           {"pull_request_review_comment", reviewCommentHook(hookPull("orchivio/x", "mallory/a", "open"), alice)},
		"own":            {"pull_request_review_comment", reviewCommentHook(hookPull("orchivio/x", "acme/a", "open"), botUser)},
		"foreign branch": {"pull_request_review_comment", reviewCommentHook(hookPull("feature/x", "acme/a", "open"), alice)},
		"closed":         {"pull_request_review_comment", reviewCommentHook(hookPull("orchivio/x", "acme/a", "closed"), alice)},
		"plain issue":    {"issue_comment", []byte(`{"action":"created","installation":{"id":77},"repository":{"full_name":"acme/a"},"issue":{"number":5},"comment":{"id":1,"body":"x","user":` + alice + `}}`)},
		"empty review": {"pull_request_review", []byte(`{"action":"submitted","installation":{"id":77},"repository":{"full_name":"acme/a"},"pull_request":` +
			hookPull("orchivio/x", "acme/a", "open") + `,"review":{"id":3,"body":"","state":"approved","user":` + alice + `}}`)},
		"other event": {"push", []byte(`{"installation":{"id":77}}`)},
	}
	for name, c := range cases {
		id, got, err := app.WebhookEvents(context.Background(), c.event, c.body, nil)
		if err != nil || id != 77 || len(got) != 0 {
			t.Errorf("%s: id=%d got=%+v err=%v", name, id, got, err)
		}
	}
}

func issueCommentHook(user string) []byte {
	return []byte(`{"action":"created","installation":{"id":77},"repository":{"full_name":"acme/a"},"issue":{"number":5,"pull_request":{}},"comment":{"id":1,"body":"fix","user":` + user + `}}`)
}

func TestGitHubWebhookOwnIssueCommentSkipsPullFetch(t *testing.T) {
	app, stub := webhookAppStub(t)
	_, got, err := app.WebhookEvents(context.Background(), "issue_comment", issueCommentHook(botUser), nil)
	if err != nil || len(got) != 0 || stub.pullFetches.Load() != 0 || len(stub.mintBodies) != 0 {
		t.Fatalf("got=%+v err=%v fetches=%d mints=%v", got, err, stub.pullFetches.Load(), stub.mintBodies)
	}
}

func TestGitHubWebhookPullTokenIsRepoScoped(t *testing.T) {
	app, stub := webhookAppStub(t)
	if _, got, err := app.WebhookEvents(context.Background(), "issue_comment", issueCommentHook(alice), nil); err != nil || len(got) != 1 {
		t.Fatalf("got=%+v err=%v", got, err)
	}
	var mint struct {
		Repositories []string          `json:"repositories"`
		Permissions  map[string]string `json:"permissions"`
	}
	if len(stub.mintBodies) != 1 || json.Unmarshal([]byte(stub.mintBodies[0]), &mint) != nil ||
		!slices.Equal(mint.Repositories, []string{"a"}) || mint.Permissions["pull_requests"] != "read" {
		t.Fatalf("mints=%v", stub.mintBodies)
	}
}

func issueCommentHookNoInstallation(user string) []byte {
	return []byte(`{"action":"created","repository":{"full_name":"acme/a"},"issue":{"number":5,"pull_request":{}},"comment":{"id":1,"body":"fix","user":` + user + `}}`)
}

func TestGitHubWebhookNoInstallationUsesCredential(t *testing.T) {
	app, stub := webhookAppStub(t)
	installs := []Installation{{ID: 5, Account: "other"}, {ID: 77, Account: "Acme"}}
	id, got, err := app.WebhookEvents(context.Background(), "issue_comment", issueCommentHookNoInstallation(alice), installs)
	if err != nil || id != 0 || len(got) != 1 || stub.pullFetches.Load() != 1 {
		t.Fatalf("id=%d got=%+v err=%v", id, got, err)
	}
}

func TestGitHubWebhookNoInstallationNoCredential(t *testing.T) {
	app, _ := webhookAppStub(t)
	_, _, err := app.WebhookEvents(context.Background(), "issue_comment", issueCommentHookNoInstallation(alice), nil)
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("err = %v", err)
	}
}

func TestGitHubWebhookForeignInstallationIgnoredOnConnectionPath(t *testing.T) {
	app, stub := webhookAppStub(t) // only installation 77 can mint a token
	body := []byte(`{"action":"created","installation":{"id":999},"repository":{"full_name":"acme/a"},"issue":{"number":5,"pull_request":{}},"comment":{"id":1,"body":"fix","user":` + alice + `}}`)
	id, got, err := app.WebhookEvents(context.Background(), "issue_comment", body, []Installation{{ID: 77, Account: "acme"}})
	if err != nil || id != 0 || len(got) != 1 || len(stub.mintBodies) != 1 {
		t.Fatalf("id=%d got=%+v err=%v mints=%v", id, got, err, stub.mintBodies)
	}
}
