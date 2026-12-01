package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type pacuFake struct {
	mu      sync.Mutex
	calls   [][]string
	homes   map[string]bool
	output  func(args []string) (string, error)
	account string
	events  []string
	errors  int
}

func newPacuFake(t *testing.T) (*pacuFake, *pacuRunner) {
	f := &pacuFake{homes: map[string]bool{}, account: "111111111111"}
	p := &pacuRunner{
		dir:     filepath.Join(t.TempDir(), "pacu"),
		session: "bartex-7",
		req:     pacuRunReq{Regions: []string{"eu-west-2", "us-east-1"}, Accounts: []string{"111111111111"}},
		run: func(_ context.Context, env []string, args ...string) (string, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.calls = append(f.calls, args)
			for _, kv := range env {
				if home, ok := strings.CutPrefix(kv, "HOME="); ok {
					f.homes[home] = true
					// The profile must exist while Pacu runs.
					if _, err := os.Stat(filepath.Join(home, ".aws", "credentials")); err != nil {
						t.Errorf("no credentials file during the run: %v", err)
					}
				}
				if strings.HasPrefix(kv, "AWS_ACCESS_KEY_ID=") || strings.HasPrefix(kv, "AWS_SECRET_ACCESS_KEY=") {
					t.Errorf("ambient AWS keys leaked into Pacu's environment: %s", kv)
				}
			}
			if f.output != nil {
				return f.output(args)
			}
			return "ok", nil
		},
		identify: func(context.Context, pacuKeys) (string, error) { return f.account, nil },
		emit: func(summary string, isErr bool) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.events = append(f.events, summary)
			if isErr {
				f.errors++
			}
		},
	}
	return f, p
}

var testPacuKeys = []pacuKeys{{accessKeyID: "ASIATEST", secret: "s3cr3t-value", token: "tok3n-value"}}

func moduleOf(args []string) string {
	for i, a := range args {
		if a == "--module-name" && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func TestPacuRunSequenceAndCleanup(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "ambient")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "ambient")
	f, p := newPacuFake(t)
	f.output = func(args []string) (string, error) {
		return "key dump s3cr3t-value tok3n-value", nil
	}
	p.all(context.Background(), testPacuKeys)

	if len(f.calls) != len(pacuModules)+2 {
		t.Fatalf("ran %d commands, want session + %d modules + data export", len(f.calls), len(pacuModules))
	}
	setup := strings.Join(f.calls[0], " ")
	if setup != "-q --new-session bartex-7 --import-keys bartex --set-regions eu-west-2 us-east-1" {
		t.Fatalf("session setup = %q", setup)
	}
	if moduleOf(f.calls[1]) != "iam__detect_honeytokens" {
		t.Fatalf("the honeytoken check must run first, got %v", f.calls[1])
	}
	for _, c := range f.calls[1 : len(f.calls)-1] {
		m := moduleOf(c)
		if !strings.Contains(m, "__enum") && m != "iam__detect_honeytokens" && m != "iam__privesc_scan" {
			t.Errorf("module %q is not a read-only enumeration or analysis module", m)
		}
		if m == "iam__privesc_scan" && !strings.Contains(strings.Join(c, " "), "--scan-only") {
			t.Errorf("iam__privesc_scan must always run with --scan-only: %v", c)
		}
	}
	for home := range f.homes {
		if strings.HasPrefix(home, p.dir) {
			t.Errorf("Pacu home %s is inside the task directory, where agents read", home)
		}
		if _, err := os.Stat(home); !os.IsNotExist(err) {
			t.Errorf("Pacu home %s, which holds the keys, was not removed", home)
		}
	}
	out := filepath.Join(p.dir, "111111111111")
	logs, _ := filepath.Glob(filepath.Join(out, "*.log"))
	if len(logs) != len(f.calls) {
		t.Fatalf("%d logs in the account directory, want %d", len(logs), len(f.calls))
	}
	for _, l := range logs {
		b, _ := os.ReadFile(l)
		if strings.Contains(string(b), "s3cr3t-value") || strings.Contains(string(b), "tok3n-value") {
			t.Errorf("%s contains a secret", filepath.Base(l))
		}
	}
	if f.errors != 0 {
		t.Fatalf("unexpected errors: %v", f.events)
	}
}

func TestPacuRunStopsOnHoneytoken(t *testing.T) {
	f, p := newPacuFake(t)
	identified := false
	p.identify = func(context.Context, pacuKeys) (string, error) { identified = true; return f.account, nil }
	f.output = func(args []string) (string, error) {
		if moduleOf(args) == "iam__detect_honeytokens" {
			return "WARNING: Keys are confirmed honeytoken keys from Canarytokens.org! Do not use them!", nil
		}
		return "ok", nil
	}
	p.all(context.Background(), testPacuKeys)
	if len(f.calls) != 2 || identified {
		t.Fatalf("after a honeytoken nothing else may be called: %d commands, identified=%v", len(f.calls), identified)
	}
	if f.errors != 1 {
		t.Fatalf("events = %v", f.events)
	}
}

func TestPacuRunStopsOnOutOfScopeAccount(t *testing.T) {
	f, p := newPacuFake(t)
	f.account = "999999999999"
	p.all(context.Background(), testPacuKeys)
	if len(f.calls) != 2 {
		t.Fatalf("keys for an out-of-scope account ran %d commands, want only setup and the honeytoken check", len(f.calls))
	}
	if f.errors != 1 || !strings.Contains(strings.Join(f.events, "\n"), "999999999999, which is not in scope") {
		t.Fatalf("events = %v", f.events)
	}
}

func TestPacuRunContinuesPastAFailedModule(t *testing.T) {
	f, p := newPacuFake(t)
	f.output = func(args []string) (string, error) {
		if moduleOf(args) == "ec2__enum" {
			return "boom", errors.New("exit status 1")
		}
		return "ok", nil
	}
	p.all(context.Background(), testPacuKeys)
	if len(f.calls) != len(pacuModules)+2 {
		t.Fatalf("a failed module must not stop the run: %d commands", len(f.calls))
	}
	if !strings.Contains(f.events[len(f.events)-1], "111111111111: run finished: 1 of ") {
		t.Fatalf("the summary must count the failure: %q", f.events[len(f.events)-1])
	}
}

func TestPacuKeysFromCredentials(t *testing.T) {
	keys := pacuKeysFrom([]taskCredentialReq{
		{Domain: "example.com", Username: "u", Password: "p"},
		{Domain: "aws", Username: "AKIA1", Password: "s1", Note: "AWS read-only, scoped; accounts=111111111111"},
		{Domain: "aws", Username: "ASIA2", Password: "s2", Note: "AWS read-only, role x; accounts=1; expires=2026-01-01T00:00:00Z; aws_session_token=tok"},
	})
	if len(keys) != 2 || keys[0].token != "" || keys[1].token != "tok" || keys[1].accessKeyID != "ASIA2" {
		t.Fatalf("keys = %+v", keys)
	}
}

func TestPacuRunReqValidate(t *testing.T) {
	good := pacuRunReq{Regions: []string{"eu-west-2"}, Accounts: []string{"111111111111"}}
	if err := good.validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []pacuRunReq{
		{Accounts: good.Accounts},
		{Regions: good.Regions},
		{Regions: []string{"eu-west-2 --exec"}, Accounts: good.Accounts},
		{Regions: good.Regions, Accounts: []string{"1234"}},
	} {
		if err := bad.validate(); err == nil {
			t.Errorf("%+v must be rejected", bad)
		}
	}
}

func TestPacuRunAssessesEveryCredential(t *testing.T) {
	f, p := newPacuFake(t)
	p.req.Accounts = []string{"111111111111", "222222222222"}
	p.identify = func(_ context.Context, k pacuKeys) (string, error) { return k.accessKeyID, nil }
	keys := []pacuKeys{{accessKeyID: "111111111111", secret: "a"}, {accessKeyID: "222222222222", secret: "b"}, {accessKeyID: "333333333333", secret: "c"}}
	p.all(context.Background(), keys)
	for _, account := range p.req.Accounts {
		if logs, _ := filepath.Glob(filepath.Join(p.dir, account, "*.log")); len(logs) != len(pacuModules)+2 {
			t.Errorf("account %s has %d logs, want %d", account, len(logs), len(pacuModules)+2)
		}
	}
	if f.errors != 1 || !strings.Contains(strings.Join(f.events, "\n"), "333333333333, which is not in scope") {
		t.Fatalf("only the out-of-scope credential may fail: %v", f.events)
	}
}

// An account with no IAM users must still get its roles analysed, and the
// users-only step must be skipped rather than fail.
func TestPacuRunSkipsUserStepWithoutUsers(t *testing.T) {
	f, p := newPacuFake(t)
	f.output = func(args []string) (string, error) {
		if moduleOf(args) == "iam__enum_users_roles_policies_groups" {
			return "  0 Users Enumerated\n  26 Roles Enumerated", nil
		}
		return "ok", nil
	}
	p.all(context.Background(), testPacuKeys)
	var ranRoles, ranUsers bool
	for _, c := range f.calls {
		joined := strings.Join(c, " ")
		ranRoles = ranRoles || strings.Contains(joined, "--all-roles")
		ranUsers = ranUsers || strings.Contains(joined, "--all-users")
	}
	if !ranRoles || ranUsers {
		t.Fatalf("roles ran=%v, users ran=%v; want roles only", ranRoles, ranUsers)
	}
	if f.errors != 0 || !strings.Contains(strings.Join(f.events, "\n"), "no IAM users to analyse; roles are analysed separately") {
		t.Fatalf("events = %v", f.events)
	}
}

// Pacu exits 0 when a module gives up; the output decides.
func TestPacuRunDetectsFailureInOutput(t *testing.T) {
	f, p := newPacuFake(t)
	f.output = func(args []string) (string, error) {
		if moduleOf(args) == "rds__enum" {
			return "[rds__enum] FAILURE\n  SUB-MODULE EXECUTION FAILED", nil
		}
		return "ok", nil
	}
	p.all(context.Background(), testPacuKeys)
	if f.errors != 2 || !strings.Contains(f.events[len(f.events)-1], "run finished: 1 of ") {
		t.Fatalf("a failure in the output must count: %v", f.events)
	}

	got, err := pacuProgress(p.dir)
	if err != nil {
		t.Fatal(err)
	}
	accounts := got["accounts"].([]pacuAccountProgress)
	if len(accounts) != 1 || accounts[0].Account != "111111111111" || accounts[0].Failed != 1 || !accounts[0].Done ||
		accounts[0].Steps != len(pacuModules)+2 || got["finished_at"].(*time.Time) == nil {
		t.Fatalf("progress = %+v", got)
	}
	if _, err := pacuProgress(t.TempDir()); err == nil {
		t.Fatal("a directory with no run must report none")
	}
}

// With Prowler on, it runs once per account after Pacu's modules and before the
// data export, from the same profile, and counts as a step.
func TestPacuRunAddsProwlerStep(t *testing.T) {
	f, p := newPacuFake(t)
	var prowled [][]string
	steps := awsSteps(pacuRunReq{Checks: []string{checkPosture}})
	if len(steps) != 1 || steps[0].name != "prowler" || steps[0].needs != "prowler" {
		t.Fatalf("posture steps = %+v", steps)
	}
	steps[0].tool = func(_ context.Context, env []string, args ...string) (string, error) {
		prowled = append(prowled, args)
		if !strings.Contains(strings.Join(env, "\n"), "AWS_SHARED_CREDENTIALS_FILE=") {
			t.Errorf("Prowler must read the run's own profile")
		}
		return "report key s3cr3t-value", nil
	}
	p.after = []awsStep{steps[0].awsStep}
	p.all(context.Background(), testPacuKeys)

	out := filepath.Join(p.dir, "111111111111")
	want := "aws --profile bartex --region eu-west-2 us-east-1 --output-formats json-ocsf csv html --output-directory " +
		filepath.Join(out, "prowler") + " --ignore-exit-code-3 --no-banner"
	if len(prowled) != 1 || strings.Join(prowled[0], " ") != want {
		t.Fatalf("prowler calls = %v", prowled)
	}
	b, err := os.ReadFile(filepath.Join(out, "17-prowler.log"))
	if err != nil || strings.Contains(string(b), "s3cr3t-value") {
		t.Fatalf("prowler log: %v %s", err, b)
	}
	if _, err := os.Stat(filepath.Join(out, "18-data.log")); err != nil {
		t.Fatalf("the data export must stay last: %v", err)
	}
	got, err := pacuProgress(p.dir)
	if err != nil {
		t.Fatal(err)
	}
	accounts := got["accounts"].([]pacuAccountProgress)
	if got["steps_per_account"].(int) != len(pacuModules)+3 || !accounts[0].Done || accounts[0].Steps != len(pacuModules)+3 {
		t.Fatalf("progress = %+v", got)
	}
	if f.errors != 0 {
		t.Fatalf("events = %v", f.events)
	}
}

// The areas a request names decide which Pacu modules and which other tools run.
func TestAWSRunFollowsTheAreasAsked(t *testing.T) {
	names := func(req pacuRunReq) (mods, steps []string) {
		for _, m := range req.modules() {
			mods = append(mods, m.name)
		}
		for _, s := range awsSteps(req) {
			steps = append(steps, s.name)
		}
		return
	}
	mods, steps := names(pacuRunReq{})
	if len(mods) != len(pacuModules) || strings.Join(steps, " ") != "access-analyzer cloudfox kubernetes prowler" {
		t.Fatalf("no areas named must mean all: %v %v", mods, steps)
	}
	mods, steps = names(pacuRunReq{Checks: []string{checkPosture}})
	if strings.Join(mods, " ") != "iam__detect_honeytokens aws__enum_account" || strings.Join(steps, " ") != "prowler" {
		t.Fatalf("posture only: %v %v", mods, steps)
	}
	mods, steps = names(pacuRunReq{Checks: []string{checkResources}})
	if slices.Contains(mods, "iam__privesc_scan") || !slices.Contains(mods, "ec2__enum") || strings.Join(steps, " ") != "cloudfox" {
		t.Fatalf("resources only: %v %v", mods, steps)
	}
	bad := pacuRunReq{Regions: []string{"eu-west-2"}, Accounts: []string{"111111111111"}, Checks: []string{"everything"}}
	if err := bad.validate(); err == nil {
		t.Fatal("an unknown area must be refused")
	}
	if got := strings.Join(cloudFoxAWSArgs("/out"), " "); got != "aws --profile bartex --outdir /out -y -v 1 all-checks" {
		t.Fatalf("cloudfox args = %s", got)
	}
}

func stubAWSCLI(t *testing.T, answer func(args []string) (string, error)) {
	t.Helper()
	old := awsCLI
	awsCLI = func(_ context.Context, _ []string, args ...string) (string, error) { return answer(args) }
	t.Cleanup(func() { awsCLI = old })
}

func TestAccessAnalyzerSavesActiveFindings(t *testing.T) {
	stubAWSCLI(t, func(args []string) (string, error) {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "list-analyzers --region eu-west-2"):
			return `{"analyzers":[{"arn":"arn:a","name":"org","type":"ORGANIZATION","status":"ACTIVE"},{"arn":"arn:b","name":"old","type":"ACCOUNT","status":"FAILED"}]}`, nil
		case strings.Contains(joined, "list-analyzers"):
			return `{"analyzers":[]}`, nil
		case strings.Contains(joined, "list-findings-v2 --analyzer-arn arn:a"):
			return `{"findings":[{"id":"1"},{"id":"2"}]}`, nil
		}
		return "unexpected call", errors.New("exit status 1")
	})
	dir := filepath.Join(t.TempDir(), "access-analyzer")
	log, err := execAccessAnalyzer(context.Background(), nil, dir, "eu-west-2", "us-east-1")
	if err != nil || !strings.Contains(log, "analyzer org (ORGANIZATION): 2 active finding(s)") || !strings.Contains(log, "old (ACCOUNT) is FAILED") {
		t.Fatalf("err=%v log=%s", err, log)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "eu-west-2-org.json")); err != nil || !strings.Contains(string(b), `"id":"2"`) {
		t.Fatalf("findings file: %v %s", err, b)
	}
}

func TestAccessAnalyzerSaysWhenThereIsNone(t *testing.T) {
	stubAWSCLI(t, func([]string) (string, error) { return `{"analyzers":[]}`, nil })
	log, err := execAccessAnalyzer(context.Background(), nil, t.TempDir(), "eu-west-2")
	if err != nil || !strings.Contains(log, "No active IAM Access Analyzer") {
		t.Fatalf("err=%v log=%s", err, log)
	}
	stubAWSCLI(t, func([]string) (string, error) {
		return "An error occurred (AccessDeniedException)", errors.New("exit status 254")
	})
	if _, err := execAccessAnalyzer(context.Background(), nil, t.TempDir(), "eu-west-2"); err == nil {
		t.Fatal("an analyzer that cannot be read is a failed step, not an absent one")
	}
}

func TestEKSChecksRunPerClusterAndReportRefusals(t *testing.T) {
	home := t.TempDir()
	env := []string{"HOME=" + home}
	stubAWSCLI(t, func(args []string) (string, error) {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "list-clusters --region eu-west-2"):
			return `{"clusters":["keep","locked"]}`, nil
		case strings.Contains(joined, "list-clusters"):
			return `{"clusters":[]}`, nil
		case strings.Contains(joined, "update-kubeconfig"):
			if !strings.Contains(joined, "--profile bartex --kubeconfig "+filepath.Join(home, "kube")) {
				t.Errorf("kubeconfig must use the run's profile and home: %s", joined)
			}
			return "Added new context", nil
		}
		return "unexpected call", errors.New("exit status 1")
	})
	old := prowlerForEKS
	t.Cleanup(func() { prowlerForEKS = old })
	var scanned []string
	prowlerForEKS = func(_ context.Context, _ []string, args ...string) (string, error) {
		scanned = append(scanned, strings.Join(args, " "))
		if strings.Contains(args[2], "locked") {
			return "kubernetes.client.exceptions.ApiException: (401) Reason: Unauthorized", nil
		}
		return "done", nil
	}
	dir := filepath.Join(t.TempDir(), "kubernetes")
	log, err := execEKSChecks(context.Background(), env, dir, "eu-west-2", "us-east-1")
	if len(scanned) != 2 || !strings.HasPrefix(scanned[0], "kubernetes --kubeconfig-file "+filepath.Join(home, "kube", "eu-west-2-keep")+" --output-formats") ||
		!strings.Contains(scanned[0], "--output-directory "+filepath.Join(dir, "eu-west-2-keep")) {
		t.Fatalf("scans = %v", scanned)
	}
	if err == nil || !strings.Contains(log, "eu-west-2-locked: not assessed") || !strings.Contains(log, "AmazonEKSViewPolicy") || strings.Contains(log, "eu-west-2-keep: not assessed") {
		t.Fatalf("err=%v log=%s", err, log)
	}

	stubAWSCLI(t, func([]string) (string, error) { return `{"clusters":[]}`, nil })
	if log, err := execEKSChecks(context.Background(), env, dir, "eu-west-2"); err != nil || !strings.Contains(log, "No EKS clusters") {
		t.Fatalf("err=%v log=%s", err, log)
	}
}
