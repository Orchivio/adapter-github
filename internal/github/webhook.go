package github

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

const signaturePrefix = "sha256="

// ValidSignature checks X-Hub-Signature-256 ("sha256=<hex HMAC-SHA256 of body>") in constant time.
func ValidSignature(secret, header string, body []byte) bool {
	hexSig, ok := strings.CutPrefix(header, signaturePrefix)
	got, err := hex.DecodeString(hexSig)
	if secret == "" || !ok || err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hmac.Equal(got, mac.Sum(nil))
}

type hookPayload struct {
	Action       string `json:"action"`
	Installation struct {
		ID int64 `json:"id"`
	} `json:"installation"`
	Repository struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
	Issue struct {
		Number      int64     `json:"number"`
		PullRequest *struct{} `json:"pull_request"` // set when the issue is a PR
	} `json:"issue"`
	PullRequest *ghPull   `json:"pull_request"`
	Comment     ghComment `json:"comment"`
	Review      ghReview  `json:"review"`
}

// WebhookEvents turns a verified App webhook into the ReviewEvents polling would emit for
// it (same ids, same filters: open orchivio/ PR in the repo itself, not the App's own,
// reviews only submitted with text) and returns the installation id it belongs to.
// Other events and actions yield no events. Org/repo webhooks carry no installation: for those
// the installation covering the repo's owner is taken from installs (the connection's credentials).
// A non-empty installs marks the per-connection path, where the payload's installation id is ignored.
func (a *App) WebhookEvents(ctx context.Context, event string, body []byte, installs []Installation) (int64, []ReviewEvent, error) {
	var p hookPayload
	if err := json.Unmarshal(body, &p); err != nil {
		return 0, nil, fmt.Errorf("%w: webhook body is not JSON", ErrInvalidInput)
	}
	id, repo := p.Installation.ID, p.Repository.FullName
	connection := len(installs) > 0 // per-connection path: the payload's installation id is attacker-controlled, never trusted
	if connection {
		id = 0
	}
	var prefix string
	var cid int64
	var user ghUser
	var text string
	issueComment := false
	switch {
	case event == "issue_comment" && p.Action == "created" && p.Issue.PullRequest != nil:
		prefix, cid, user, text, issueComment = "ic:", p.Comment.ID, p.Comment.User, p.Comment.Body, true
	case event == "pull_request_review_comment" && p.Action == "created":
		prefix, cid, user, text = "rc:", p.Comment.ID, p.Comment.User, p.Comment.Body
	case event == "pull_request_review" && p.Action == "submitted" && !strings.EqualFold(p.Review.State, reviewPending) && p.Review.Body != "":
		prefix, cid, user, text = "rv:", p.Review.ID, p.Review.User, p.Review.Body
	default:
		return id, nil, nil
	}
	b := a.newBotMatcher(ctx)
	if b.mention == nil {
		return id, nil, errors.New("GitHub API: app slug unavailable")
	}
	if b.isOwn(user) { // before any PR fetch: our own comments cost no API call
		return id, nil, nil
	}
	if issueComment {
		installation := id
		if connection || id == 0 {
			var err error
			if installation, err = installationFor(installs, repo); err != nil {
				return id, nil, err
			}
		}
		pr, err := a.webhookPull(ctx, installation, repo, p.Issue.Number)
		if err != nil {
			return id, nil, err
		}
		p.PullRequest = &pr
	}
	if p.PullRequest == nil || p.PullRequest.State != "open" || !tracked(*p.PullRequest, repo) {
		return id, nil, nil
	}
	return id, []ReviewEvent{b.event(prefix, cid, repo, *p.PullRequest, user, text, a.now())}, nil
}

// installationFor picks the installation owning repo for a webhook that names none.
func installationFor(installs []Installation, repo string) (int64, error) {
	owner, _, _ := strings.Cut(repo, "/")
	if picked := pick(installs, owner); len(picked) > 0 {
		return picked[0].ID, nil
	}
	return 0, fmt.Errorf("%w: webhook names no installation and no credential covers %q", ErrInvalidInput, repo)
}

// webhookPull reads the PR an issue_comment belongs to (its payload lacks the head branch)
// with a read-only token scoped to that one repo.
func (a *App) webhookPull(ctx context.Context, installation int64, repo string, number int64) (ghPull, error) {
	_, names, err := parseRepos([]string{repo})
	if err != nil {
		return ghPull{}, err
	}
	tok, _, err := a.accessToken(ctx, installation, map[string]any{"repositories": names, "permissions": reviewPerms})
	if err != nil {
		return ghPull{}, err
	}
	var pr ghPull
	err = a.do(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/pulls/%d", repo, number), tok, nil, &pr)
	return pr, err
}
