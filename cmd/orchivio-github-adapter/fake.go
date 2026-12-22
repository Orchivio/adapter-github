//go:build conformance

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"

	"github.com/orchivio/adapter-github/internal/conformancefake"
)

// init runs only in a build with -tags conformance and ORCHIVIO_CONFORMANCE_FAKE=1:
// it points the adapter at an in-process GitHub fake and prints the
// orchivio-conformance target (-target-file) as one JSON line on stdout.
// The published binary is built without the tag and holds no fake.
func init() {
	if os.Getenv("ORCHIVIO_CONFORMANCE_FAKE") != "1" {
		return
	}
	fake := conformancefake.Start()
	for name, value := range map[string]string{
		"GITHUB_API_URL":                    fake.URL,
		"GITHUB_APP_ID":                     strconv.Itoa(conformancefake.AppID),
		"GITHUB_APP_PRIVATE_KEY_REF":        "env://GITHUB_CONFORMANCE_PRIVATE_KEY",
		"GITHUB_CONFORMANCE_PRIVATE_KEY":    fake.PrivateKey,
		"GITHUB_CLIENT_ID":                  "conformance",
		"GITHUB_CLIENT_SECRET_REF":          "env://GITHUB_CONFORMANCE_CLIENT_SECRET",
		"GITHUB_CONFORMANCE_CLIENT_SECRET":  "conformance",
		"GITHUB_WEBHOOK_SECRET_REF":         "env://GITHUB_CONFORMANCE_WEBHOOK_SECRET",
		"GITHUB_CONFORMANCE_WEBHOOK_SECRET": conformancefake.WebhookSecret,
	} {
		_ = os.Setenv(name, value)
	}
	secret, body, headers := fake.Webhook()
	appBody, appHeaders := fake.AppWebhook()
	line, _ := json.Marshal(map[string]any{"addr": env("ORCHIVIO_GRPC_ADDR", defaultAddr), "kind": "codehost",
		"credential": fake.Credential(), "repo": conformancefake.Repo, "expectEvent": true,
		"webhookSecret": secret, "webhookBody": body, "webhookHeaders": headers,
		"appWebhookBody": appBody, "appWebhookHeaders": appHeaders})
	fmt.Println(string(line))
}
