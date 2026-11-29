package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testAzureApp    = "11111111-1111-1111-1111-111111111111"
	testAzureTenant = "22222222-2222-2222-2222-222222222222"
	testAzureSub    = "33333333-3333-3333-3333-333333333333"
)

// fakeAzure stands in for the sign-in, Resource Manager and Graph endpoints.
func fakeAzure(t *testing.T, consented bool, subscriptions []string) *azureAccess {
	t.Helper()
	mux := http.NewServeMux()
	var base string
	mux.HandleFunc("POST /"+testAzureTenant+"/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("client_id") != testAzureApp || r.Form.Get("client_secret") != "app-s3cret" {
			t.Errorf("token request did not carry the application's credentials: %v", r.Form)
		}
		if !consented {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"unauthorized_client","error_description":"AADSTS700016: Application was not found in the directory.\nTrace ID: abc"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok-for-" + r.Form.Get("scope")})
	})
	mux.HandleFunc("GET /subscriptions", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-for-"+base+"/.default" {
			t.Errorf("unexpected token on the subscriptions call: %q", r.Header.Get("Authorization"))
		}
		var value []map[string]string
		for _, id := range subscriptions {
			value = append(value, map[string]string{"subscriptionId": id, "displayName": "prod", "state": "Enabled"})
		}
		// A link to another host must not be followed with the token.
		_ = json.NewEncoder(w).Encode(map[string]any{"value": value, "nextLink": "https://elsewhere.example/subscriptions"})
	})
	mux.HandleFunc("GET /v1.0/organization", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"value":[{"displayName":"Acme"}]}`))
	})
	mux.HandleFunc("GET /v1.0/", func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "servicePrincipals(appId='"+testAzureApp+"')") {
			w.WriteHeader(404)
			return
		}
		_, _ = w.Write([]byte(`{"id":"99999999-9999-9999-9999-999999999999"}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	base = srv.URL
	return &azureAccess{clientID: testAzureApp, secret: "app-s3cret", http: srv.Client(), loginBase: base, armBase: base, graphBase: base}
}

func TestAzureAccessDisabledWithoutConfig(t *testing.T) {
	a := &azureAccess{clientID: testAzureApp}
	if a.enabled() {
		t.Fatal("no secret: must be off")
	}
	if err := a.checkRun(context.Background(), azureRunReq{TenantID: testAzureTenant}); err == nil {
		t.Fatal("a run must be refused when Azure access is not configured")
	}
}

func TestAzureVerify(t *testing.T) {
	a := fakeAzure(t, true, []string{testAzureSub})
	info, err := a.verify(context.Background(), testAzureTenant)
	if err != nil {
		t.Fatal(err)
	}
	if info.TenantName != "Acme" || info.GraphError != "" || len(info.Subscriptions) != 1 || info.Subscriptions[0].ID != testAzureSub {
		t.Fatalf("info = %+v", info)
	}
	if len(info.RoleCommands) != 2 || !strings.Contains(info.RoleCommands[0], "--assignee-object-id 99999999-9999-9999-9999-999999999999") ||
		!strings.Contains(info.RoleCommands[0], `--role "Reader"`) || !strings.Contains(info.RoleCommands[1], `--role "Security Reader"`) ||
		!strings.HasSuffix(info.RoleCommands[0], "/providers/Microsoft.Management/managementGroups/"+testAzureTenant) {
		t.Fatalf("role commands = %v", info.RoleCommands)
	}
	if got := a.consentURL(testAzureTenant); !strings.HasSuffix(got, "/"+testAzureTenant+"/adminconsent?client_id="+testAzureApp) {
		t.Fatalf("consent URL = %s", got)
	}
}

func TestAzureVerifyWithoutConsent(t *testing.T) {
	a := fakeAzure(t, false, nil)
	_, err := a.verify(context.Background(), testAzureTenant)
	if err == nil || !strings.Contains(err.Error(), "AADSTS700016") || strings.Contains(err.Error(), "Trace ID") {
		t.Fatalf("err = %v", err)
	}
}

func TestAzureCheckRunNeedsARoleOnEverySubscription(t *testing.T) {
	a := fakeAzure(t, true, []string{testAzureSub})
	req := azureRunReq{TenantID: testAzureTenant, Subscriptions: []string{testAzureSub}}
	if err := a.checkRun(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	req.Subscriptions = append(req.Subscriptions, "44444444-4444-4444-4444-444444444444")
	if err := a.checkRun(context.Background(), req); err == nil || !strings.Contains(err.Error(), "no role on subscription 44444444") {
		t.Fatalf("err = %v", err)
	}
}

func TestAzureRunReqValidate(t *testing.T) {
	good := azureRunReq{TenantID: " " + strings.ToUpper(testAzureTenant), Subscriptions: []string{testAzureSub}}
	if err := good.validate(); err != nil || good.TenantID != testAzureTenant {
		t.Fatalf("err=%v tenant=%q", err, good.TenantID)
	}
	for _, bad := range []azureRunReq{
		{Subscriptions: []string{testAzureSub}},
		{TenantID: testAzureTenant},
		{TenantID: testAzureTenant, Subscriptions: []string{"prod --exec"}},
		{TenantID: testAzureTenant, Subscriptions: []string{testAzureSub, testAzureSub}},
		{TenantID: testAzureTenant, Subscriptions: []string{testAzureSub}, Checks: []string{"kubernetes"}},
	} {
		if err := bad.validate(); err == nil {
			t.Errorf("%+v must be rejected", bad)
		}
	}
}

func TestAzureRunFollowsTheAreasAsked(t *testing.T) {
	steps := azureSteps(azureRunReq{TenantID: testAzureTenant, Subscriptions: []string{testAzureSub}, Checks: []string{checkIdentity}})("/out", "/home")
	if len(steps) != 1 || steps[0].name != "azurehound" {
		t.Fatalf("identity only: %+v", steps)
	}
}

func TestAzureRunWritesLogsAndKeepsTheSecretOut(t *testing.T) {
	t.Setenv("AZURE_CLIENT_SECRET", "ambient")
	dir := filepath.Join(t.TempDir(), "azure")
	req := azureRunReq{TenantID: testAzureTenant, Subscriptions: []string{testAzureSub}}
	var events []string
	var homes []string
	var calls [][]string
	tool := func(fail bool) func(context.Context, []string, ...string) (string, error) {
		return func(_ context.Context, env []string, args ...string) (string, error) {
			calls = append(calls, args)
			joined := strings.Join(env, "\n")
			if !strings.Contains(joined, "AZURE_CLIENT_SECRET=app-s3cret") || strings.Contains(joined, "AZURE_CLIENT_SECRET=ambient") ||
				!strings.Contains(joined, "AZURE_TENANT_ID="+testAzureTenant) || !strings.Contains(joined, "AZURE_CLIENT_ID="+testAzureApp) {
				t.Errorf("tool environment is wrong")
			}
			for _, kv := range env {
				if home, ok := strings.CutPrefix(kv, "HOME="); ok {
					homes = append(homes, home)
					b, err := os.ReadFile(filepath.Join(home, "azurehound.json"))
					if err != nil || !strings.Contains(string(b), `"tenant":"`+testAzureTenant+`"`) || !strings.Contains(string(b), `"subscriptionId":["`+testAzureSub+`"]`) {
						t.Errorf("no AzureHound config during the run: %v %s", err, b)
					}
				}
			}
			if fail {
				return "boom app-s3cret", errors.New("exit status 1")
			}
			return "ok app-s3cret", nil
		}
	}
	p := &azureRunner{
		dir: dir, req: req, app: &azureAccess{clientID: testAzureApp, secret: "app-s3cret"},
		emit: func(s string, _ bool) { events = append(events, s) },
		steps: func(out, home string) []azureStep {
			real := azureSteps(req)(out, home)
			return []azureStep{{name: real[0].name, tool: tool(true), args: real[0].args}, {name: real[1].name, tool: tool(false), args: real[1].args}}
		},
	}
	p.all(context.Background())

	if len(calls) != 2 || strings.Join(calls[0][:4], " ") != "azure --sp-env-auth --subscription-ids "+testAzureSub || calls[1][0] != "list" {
		t.Fatalf("calls = %v", calls)
	}
	for _, c := range calls {
		if strings.Contains(strings.Join(c, " "), "app-s3cret") {
			t.Errorf("the secret is on a command line: %v", c)
		}
	}
	for _, home := range homes {
		if strings.HasPrefix(home, dir) {
			t.Errorf("tool home %s is inside the task directory, where agents read", home)
		}
		if _, err := os.Stat(home); !os.IsNotExist(err) {
			t.Errorf("tool home %s, which holds the secret, was not removed", home)
		}
	}
	logs, _ := filepath.Glob(filepath.Join(dir, testAzureTenant, "*.log"))
	if len(logs) != 2 {
		t.Fatalf("logs = %v", logs)
	}
	for _, l := range logs {
		if b, _ := os.ReadFile(l); strings.Contains(string(b), "app-s3cret") {
			t.Errorf("%s contains the secret", filepath.Base(l))
		}
	}
	if !strings.Contains(events[len(events)-1], "Azure run finished: 1 of 2 steps failed") {
		t.Fatalf("events = %v", events)
	}

	got, err := pacuProgress(dir)
	if err != nil {
		t.Fatal(err)
	}
	accounts := got["accounts"].([]pacuAccountProgress)
	if len(accounts) != 1 || accounts[0].Account != testAzureTenant || !accounts[0].Done || accounts[0].Failed != 1 ||
		accounts[0].Steps != 2 || got["steps_per_account"].(int) != 2 {
		t.Fatalf("progress = %+v", got)
	}
}

func TestGoalGateAcceptsAzureTenant(t *testing.T) {
	goal := "Perform an AUTHORIZED, read-only Azure cloud security assessment of tenant " + testAzureTenant + ", subscription(s): " + testAzureSub + "."
	if err := goalGateCheck(goal); err != nil {
		t.Fatal(err)
	}
	if err := goalGateCheck(strings.Repeat("review ", 20) + "the posture of the Azure tenant from a read-only position"); err == nil {
		t.Fatal("a goal with no tenant ID must be refused")
	}
}
