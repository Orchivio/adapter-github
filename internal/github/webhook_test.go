package github

import (
	"context"
	"io"
	"net/http"
	"slices"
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

func webhookApp(t *testing.T) *App {
	mux := http.NewServeMux()
	tokenRoutes(mux)
	mux.HandleFunc("GET /repos/acme/a/pulls/5", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ghs_read" {
			t.Errorf("bad auth %q", r.Header.Get("Authorization"))
		}
		io.WriteString(w, hookPull("orchivio/x", "acme/a", "open"))
	})
	app, _ := newTestApp(t, mux)
	return app
}

func TestGitHubWebhookReturnsInstallationID(t *testing.T) {
	app := webhookApp(t)
	id, got, err := app.WebhookEvents(context.Background(), "pull_request_review_comment", reviewCommentHook(hookPull("orchivio/x", "acme/a", "open"), alice))
	want := []ReviewEvent{{ID: "rc:2", Repo: "acme/a", Branch: "orchivio/x", PRURL: "https://github.com/acme/a/pull/5", ActorID: 11, Login: "alice", Body: "rename this @orchivio", MentionsBot: true, Updated: fixedNow}}
	if err != nil || id != 77 || !slices.Equal(got, want) {
		t.Fatalf("id=%d err=%v\ngot  %+v\nwant %+v", id, err, got, want)
	}

	issueHook := []byte(`{"action":"created","installation":{"id":77},"repository":{"full_name":"acme/a"},"issue":{"number":5,"pull_request":{}},"comment":{"id":1,"body":"fix","user":` + alice + `}}`)
	_, got, err = app.WebhookEvents(context.Background(), "issue_comment", issueHook)
	if err != nil || len(got) != 1 || got[0].ID != "ic:1" || got[0].Branch != "orchivio/x" || got[0].PRURL != "https://github.com/acme/a/pull/5" {
		t.Fatalf("issue_comment: %+v err=%v", got, err)
	}

	reviewHook := []byte(`{"action":"submitted","installation":{"id":77},"repository":{"full_name":"acme/a"},"pull_request":` + hookPull("orchivio/x", "acme/a", "open") +
		`,"review":{"id":3,"body":"looks off","state":"changes_requested","user":` + alice + `}}`)
	_, got, err = app.WebhookEvents(context.Background(), "pull_request_review", reviewHook)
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
		id, got, err := app.WebhookEvents(context.Background(), c.event, c.body)
		if err != nil || id != 77 || len(got) != 0 {
			t.Errorf("%s: id=%d got=%+v err=%v", name, id, got, err)
		}
	}
}
