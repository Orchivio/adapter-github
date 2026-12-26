//go:build conformance

package conformancefake

import (
	"context"
	"testing"
	"time"

	pb "github.com/orchivio/orchestrator/contract/gen/orchivio/plugin/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/orchivio/adapter-github/internal/github"
	"github.com/orchivio/adapter-github/internal/server"
)

func newAdapter(t *testing.T, fake *Fake) *server.Server {
	t.Helper()
	key, err := github.ParsePrivateKey(fake.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	app := github.NewApp(github.Config{APIURL: fake.URL, AppID: AppID, Key: key, Now: time.Now})
	srv := server.New(app, "https://github.invalid")
	srv.WebhookSecret = WebhookSecret
	return srv
}

func TestConformanceFakeServesRepo(t *testing.T) {
	fake := Start()
	t.Cleanup(fake.Close)

	creds, err := newAdapter(t, fake).IssueRepoCredentials(context.Background(), &pb.IssueRepoCredentialsRequest{
		Repos: []string{Repo}, Credentials: []*pb.Credential{{Data: fake.Credential()}}})

	if err != nil || creds.GetTokens()[Repo].GetToken() != installationToken {
		t.Fatalf("IssueRepoCredentials(%s) = %v, %v", Repo, creds, err)
	}
}

func TestConformanceFakeRejectsUnknownRepo(t *testing.T) {
	fake := Start()
	t.Cleanup(fake.Close)

	_, err := newAdapter(t, fake).IssueRepoCredentials(context.Background(), &pb.IssueRepoCredentialsRequest{
		Repos: []string{"acme/other"}, Credentials: []*pb.Credential{{Data: fake.Credential()}}})

	if status.Code(err) != codes.NotFound {
		t.Fatalf("err = %v, want NotFound", err)
	}
}

func TestConformanceFakeSignsWebhook(t *testing.T) {
	fake := Start()
	t.Cleanup(fake.Close)
	secret, body, headers := fake.Webhook()
	appBody, appHeaders := fake.AppWebhook()
	adapter := newAdapter(t, fake)

	app, appErr := adapter.HandleWebhook(context.Background(), &pb.HandleWebhookRequest{Body: appBody, Headers: appHeaders})
	if appErr != nil || app.GetExternalId() == "" {
		t.Fatalf("app-wide HandleWebhook = %v, %v", app, appErr)
	}
	resp, err := adapter.HandleWebhook(context.Background(), &pb.HandleWebhookRequest{Body: body, Headers: headers, Secret: secret, Credential: &pb.Credential{Data: fake.Credential()}})

	if err != nil || len(resp.GetEvents()) != 1 || resp.GetEvents()[0].GetExternalId() != "rc:9001" {
		t.Fatalf("HandleWebhook = %v, %v", resp, err)
	}
}
