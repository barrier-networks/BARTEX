package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/barrier-networks/bartex/db"
)

// Server-side Pacu run for the Cloud Assessment page.
//
// The read-only Pacu assessment is a fixed sequence of modules, so it needs no
// planner or worker: the server runs it once per AWS credential of the task and
// writes the raw output under <data>/tasks/<id>/cloud-recon/pacu/<account>/.
// It works with no LLM configured. When one is, the agents triage that output
// instead of driving Pacu themselves.
//
// Only enumeration and analysis modules are listed here. Every prompt Pacu
// raises is answered "n", so a module can neither install a dependency nor
// start anything this list does not name.

const (
	pacuStepTimeout = 30 * time.Minute
	// Under the 12-hour life of the role's keys.
	pacuRunTimeout = 11 * time.Hour
	// Accounts assessed at once. Each has its own Pacu home and session.
	pacuParallel = 3
	pacuProfile  = "bartex"
)

// pacuModule is one step: a module name and its arguments. Arguments are split
// on spaces by Pacu, so none may contain one.
type pacuModule struct {
	name string
	args func(regions []string) string
}

var pacuModules = []pacuModule{
	// First, so a canary key is caught before any other call is made with it.
	{name: "iam__detect_honeytokens"},
	{name: "aws__enum_account"},
	{name: "iam__enum_users_roles_policies_groups"},
	{name: "iam__enum_permissions"},
	{name: "iam__enum_permissions", args: func([]string) string { return "--all-users --all-roles" }},
	{name: "ec2__enum", args: func(r []string) string { return "--regions " + strings.Join(r, ",") }},
	// --scan-only reports privilege-escalation paths and never exercises one.
	{name: "iam__privesc_scan", args: func([]string) string { return "--scan-only" }},
	{name: "iam__privesc_scan", args: func([]string) string { return "--offline --scan-only" }},
}

type pacuRunReq struct {
	Regions  []string `json:"regions"`
	Accounts []string `json:"accounts"`
}

func (r *pacuRunReq) validate() error {
	if len(r.Regions) == 0 {
		return errors.New("pacu_run needs at least one region")
	}
	for _, region := range r.Regions {
		if !awsRegionRe.MatchString(region) {
			return fmt.Errorf("pacu_run: invalid region %q", region)
		}
	}
	if len(r.Accounts) == 0 {
		return errors.New("pacu_run needs the in-scope AWS account IDs")
	}
	for _, account := range r.Accounts {
		if !awsAccountIDRe.MatchString(account) {
			return fmt.Errorf("pacu_run: invalid AWS account ID %q", account)
		}
	}
	return nil
}

type pacuKeys struct{ accessKeyID, secret, token string }

// pacuKeysFrom picks the AWS credentials out of a task's declared credentials.
// A temporary key's session token travels in the note (aws_session_token=...).
func pacuKeysFrom(creds []taskCredentialReq) []pacuKeys {
	var out []pacuKeys
	for _, c := range creds {
		if c.Domain != "aws" || c.Username == "" || c.Password == "" {
			continue
		}
		k := pacuKeys{accessKeyID: c.Username, secret: c.Password}
		for _, part := range strings.Split(c.Note, ";") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(part), "aws_session_token="); ok {
				k.token = v
			}
		}
		out = append(out, k)
	}
	return out
}

func (k pacuKeys) scrub(s string) string {
	s = strings.ReplaceAll(s, k.secret, "[redacted]")
	if k.token != "" {
		s = strings.ReplaceAll(s, k.token, "[redacted]")
	}
	return s
}

type pacuRunner struct {
	dir      string // <data>/tasks/<id>/cloud-recon/pacu
	session  string
	req      pacuRunReq
	run      func(ctx context.Context, env []string, args ...string) (string, error)
	identify func(ctx context.Context, k pacuKeys) (string, error)
	emit     func(summary string, isErr bool)
}

func execPacu(ctx context.Context, env []string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, pacuStepTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "pacu", args...)
	cmd.Env = env
	cmd.Stdin = strings.NewReader(strings.Repeat("n\n", 64))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func stsAccount(ctx context.Context, k pacuKeys) (string, error) {
	client := sts.New(sts.Options{
		Region:      "us-east-1",
		Credentials: credentials.NewStaticCredentialsProvider(k.accessKeyID, k.secret, k.token),
	})
	out, err := client.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", err
	}
	return aws.ToString(out.Account), nil
}

// pacuEnv gives Pacu a home of its own, so its session database and the keys it
// stores there live in one directory that is deleted after the run, and drops
// any AWS_* variable so only the profile written there is used.
func pacuEnv(home string) []string {
	env := []string{
		"HOME=" + home,
		"XDG_DATA_HOME=" + filepath.Join(home, ".local", "share"),
		"AWS_SHARED_CREDENTIALS_FILE=" + filepath.Join(home, ".aws", "credentials"),
		"AWS_CONFIG_FILE=" + filepath.Join(home, ".aws", "config"),
	}
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if name == "HOME" || name == "XDG_DATA_HOME" || strings.HasPrefix(name, "AWS_") {
			continue
		}
		env = append(env, kv)
	}
	return env
}

func (p *pacuRunner) all(ctx context.Context, keys []pacuKeys) {
	if err := os.MkdirAll(p.dir, 0o700); err != nil {
		p.emit("Pacu run could not start: "+err.Error(), true)
		return
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, pacuParallel)
	for i, k := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			if ctx.Err() != nil {
				p.emit(fmt.Sprintf("Pacu run for credential %d of %d not started: %v", i+1, len(keys), context.Cause(ctx)), true)
				return
			}
			if err := p.one(ctx, i, k); err != nil {
				p.emit(fmt.Sprintf("Pacu run for credential %d of %d stopped: %v", i+1, len(keys), err), true)
			}
		}()
	}
	wg.Wait()
}

func (p *pacuRunner) one(ctx context.Context, n int, k pacuKeys) error {
	home, err := os.MkdirTemp(p.dir, ".home-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(home) // holds the keys: Pacu's database and the profile below
	out := filepath.Join(p.dir, fmt.Sprintf("credential-%d", n+1))
	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}
	awsDir := filepath.Join(home, ".aws")
	if err := os.MkdirAll(awsDir, 0o700); err != nil {
		return err
	}
	profile := fmt.Sprintf("[%s]\naws_access_key_id = %s\naws_secret_access_key = %s\n", pacuProfile, k.accessKeyID, k.secret)
	if k.token != "" {
		profile += "aws_session_token = " + k.token + "\n"
	}
	if err := os.WriteFile(filepath.Join(awsDir, "credentials"), []byte(profile), 0o600); err != nil {
		return err
	}
	env := pacuEnv(home)

	step := 0
	run := func(label string, args ...string) (string, error) {
		step++
		res, err := p.run(ctx, env, args...)
		res = k.scrub(res)
		if err != nil {
			res += "\n[bartex] " + err.Error() + "\n"
		}
		name := fmt.Sprintf("%02d-%s.log", step, strings.NewReplacer(" ", "_", "/", "_").Replace(label))
		if werr := os.WriteFile(filepath.Join(out, name), []byte(res), 0o600); werr != nil {
			return res, werr
		}
		return res, err
	}

	setup := append([]string{"-q", "--new-session", p.session, "--import-keys", pacuProfile, "--set-regions"}, p.req.Regions...)
	if _, err := run("session", setup...); err != nil {
		return fmt.Errorf("could not create the Pacu session: %w", err)
	}

	failed := 0
	who := "" // "<account>: " once the keys' account is known; runs overlap, so each line names its account
	for i, m := range pacuModules {
		args := []string{"-q", "--session", p.session, "--module-name", m.name, "--exec"}
		label := m.name
		if m.args != nil {
			a := m.args(p.req.Regions)
			args = append(args, "--module-args="+a)
			label += " " + a
		}
		res, err := run(label, args...)
		if i == 0 {
			// Stop before any further call: a canary key alerts its owner on use.
			if strings.Contains(strings.ToLower(res), "confirmed honeytoken") {
				return errors.New("the keys are honeytokens; nothing else was called with them")
			}
			// Only now is it safe to ask AWS whose keys these are.
			account, ierr := p.identify(ctx, k)
			if ierr != nil {
				return fmt.Errorf("could not confirm the keys' account: %w", ierr)
			}
			if !slices.Contains(p.req.Accounts, account) {
				return fmt.Errorf("the keys belong to account %s, which is not in scope", account)
			}
			named := filepath.Join(p.dir, account)
			if rerr := os.Rename(out, named); rerr == nil {
				out = named
			}
			p.emit(fmt.Sprintf("Pacu: keys confirmed for account %s; running %d read-only modules", account, len(pacuModules)-1), false)
			who = account + ": "
		}
		if err != nil {
			failed++
			p.emit(fmt.Sprintf("Pacu %s%s failed: %v", who, label, err), true)
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			continue
		}
		p.emit("Pacu "+who+label+" finished", false)
	}

	if _, err := run("data", "-q", "--session", p.session, "--data", "all"); err != nil {
		p.emit("Pacu "+who+"data export failed: "+err.Error(), true)
	}
	// Module results Pacu writes to disk (confirmed permissions, privesc scan).
	downloads := filepath.Join(home, ".local", "share", "pacu", p.session, "downloads")
	if _, err := os.Stat(downloads); err == nil {
		if err := os.CopyFS(filepath.Join(out, "downloads"), os.DirFS(downloads)); err != nil {
			p.emit("Pacu "+who+"downloads could not be copied: "+err.Error(), true)
		}
	}
	p.emit(fmt.Sprintf("Pacu %srun finished: %d of %d modules failed; output in %s", who, failed, len(pacuModules), out), failed > 0)
	return nil
}

// startPacuRun runs the assessment in the background. It is called after the
// task and its credentials are stored.
func (s *Server) startPacuRun(t *Task, req pacuRunReq, keys []pacuKeys) {
	emit := func(summary string, isErr bool) {
		log.Printf("[pacu] task %s: %s", t.ID, summary)
		s.engine.emitActivity(t, db.Activity{Worker: "pacu", Kind: "text", Summary: summary, IsError: isErr})
	}
	if len(keys) == 0 {
		emit("Pacu run skipped: the task has no AWS credentials", true)
		return
	}
	if _, err := exec.LookPath("pacu"); err != nil {
		emit("Pacu run skipped: pacu is not installed on this instance", true)
		return
	}
	p := &pacuRunner{
		dir:      filepath.Join(s.m.dir, "tasks", t.ID, "cloud-recon", "pacu"),
		session:  "bartex-" + t.ID,
		req:      req,
		run:      execPacu,
		identify: stsAccount,
		emit:     emit,
	}
	go func() {
		ctx, cancel := context.WithTimeout(s.ctx, pacuRunTimeout)
		defer cancel()
		emit(fmt.Sprintf("Pacu run started for %d credential(s), regions %s", len(keys), strings.Join(req.Regions, ", ")), false)
		p.all(ctx, keys)
	}()
}
