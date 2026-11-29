package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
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
// It works with no LLM configured. The task's planner and workers start only
// once the run has ended, so they triage complete output instead of driving
// Pacu themselves or reading a directory that is still being filled.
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
	// needsUsers marks a step Pacu fails in an account that has no IAM users: it
	// treats an empty user list as data it has not fetched yet.
	needsUsers bool
	// area is the assessment area the step belongs to (checkIdentity or
	// checkResources). Empty means it always runs: the run depends on it.
	area string
}

// The areas an AWS run can cover. A request that names none gets all of them.
const (
	checkIdentity   = "identity"   // who can do what: IAM, Identity Center, privilege paths, access from outside the account
	checkResources  = "resources"  // what is running and reachable: workloads, endpoints, secrets left in configuration
	checkPosture    = "posture"    // configuration against the benchmarks: Prowler
	checkKubernetes = "kubernetes" // inside each EKS cluster
)

var awsChecks = []string{checkIdentity, checkResources, checkPosture, checkKubernetes}

func pacuRegions(r []string) string { return "--regions " + strings.Join(r, ",") }

var pacuModules = []pacuModule{
	// First, so a canary key is caught before any other call is made with it.
	{name: "iam__detect_honeytokens"},
	{name: "aws__enum_account"},
	{name: "iam__enum_users_roles_policies_groups", area: checkIdentity},
	{name: "iam__enum_permissions", area: checkIdentity},
	// Roles and users separately, so an account with no IAM users still gets its roles analysed.
	{name: "iam__enum_permissions", args: func([]string) string { return "--all-roles" }, area: checkIdentity},
	{name: "iam__enum_permissions", args: func([]string) string { return "--all-users" }, needsUsers: true, area: checkIdentity},
	{name: "ec2__enum", args: pacuRegions, area: checkResources},
	{name: "rds__enum", args: pacuRegions, area: checkResources},
	{name: "ecs__enum", args: pacuRegions, area: checkResources},
	{name: "eks__enum", args: pacuRegions, area: checkResources},
	{name: "route53__enum", area: checkResources},
	// Which of CloudTrail, GuardDuty, Config and the other detection services are on.
	{name: "detection__enum_services", area: checkResources},
	// Who is assigned which permission set in which account. The instance lives in one
	// home region that may not be among the task's, so look everywhere. Only the
	// management or a delegated administrator account has one; elsewhere it finds none.
	{name: "identitycenter__enum", args: func([]string) string { return "--all-regions" }, area: checkIdentity},
	// --scan-only reports privilege-escalation paths and never exercises one.
	{name: "iam__privesc_scan", args: func([]string) string { return "--scan-only" }, area: checkIdentity},
	{name: "iam__privesc_scan", args: func([]string) string { return "--offline --scan-only" }, area: checkIdentity},
}

var pacuUsersRe = regexp.MustCompile(`(\d+) Users Enumerated`)

// pacuFailure reports why a module's output means it failed. Pacu exits 0 when a
// module gives up, so the exit status alone says nothing.
func pacuFailure(out string) string {
	for _, marker := range []string{"EXECUTION FAILED", "Pre-req module not run", "Traceback (most recent call last)"} {
		if strings.Contains(out, marker) {
			return "Pacu reported: " + marker
		}
	}
	return ""
}

// pacuRunState is written to run.json in the run's directory. With the per-step
// logs it is all the progress view needs, so progress survives a restart.
type pacuRunState struct {
	StartedAt   time.Time  `json:"started_at"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	Credentials int        `json:"credentials"`
	Modules     int        `json:"modules"`
	Regions     []string   `json:"regions"`
	// Steps is the number of logs a finished account has, and LastStep the name of
	// the last one. A run written before these existed has session setup, the
	// modules and the data export.
	Steps    int    `json:"steps,omitempty"`
	LastStep string `json:"last_step,omitempty"`
}

func (p *pacuRunner) writeState(st pacuRunState) {
	b, _ := json.Marshal(st)
	_ = os.WriteFile(filepath.Join(p.dir, "run.json"), b, 0o600)
}

type pacuRunReq struct {
	Regions  []string `json:"regions"`
	Accounts []string `json:"accounts"`
	// Checks names the areas to assess (awsChecks). Empty means all of them.
	Checks []string `json:"checks,omitempty"`
}

func (r *pacuRunReq) has(check string) bool {
	return len(r.Checks) == 0 || slices.Contains(r.Checks, check)
}

// modules are the Pacu steps the request's areas call for.
func (r *pacuRunReq) modules() []pacuModule {
	var out []pacuModule
	for _, m := range pacuModules {
		if m.area == "" || r.has(m.area) {
			out = append(out, m)
		}
	}
	return out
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
	for _, check := range r.Checks {
		if !slices.Contains(awsChecks, check) {
			return fmt.Errorf("pacu_run: unknown check %q", check)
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
	dir     string // <data>/tasks/<id>/cloud-recon/pacu
	session string
	req     pacuRunReq
	run     func(ctx context.Context, env []string, args ...string) (string, error)
	// modules are the Pacu steps to run; nil means the request's (req.modules).
	modules []pacuModule
	// after are the other tools, run once per account after Pacu's modules.
	after    []awsStep
	identify func(ctx context.Context, k pacuKeys) (string, error)
	emit     func(summary string, isErr bool)
}

// awsStep is a tool other than Pacu that runs with the account's keys. args gets
// the account's output directory.
type awsStep struct {
	name string
	tool func(ctx context.Context, env []string, args ...string) (string, error)
	args func(out string, regions []string) []string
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
	if p.modules == nil {
		p.modules = p.req.modules()
	}
	st := pacuRunState{StartedAt: time.Now().UTC(), Credentials: len(keys), Modules: len(p.modules), Regions: p.req.Regions,
		Steps: len(p.modules) + len(p.after) + 2, LastStep: "data"}
	p.writeState(st)
	defer func() {
		now := time.Now().UTC()
		st.FinishedAt = &now
		p.writeState(st)
	}()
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
	// Outside the task directory: agents read that directory, and this holds the keys.
	home, err := os.MkdirTemp("", "bartex-pacu-")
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
	runWith := func(tool func(context.Context, []string, ...string) (string, error), label string, args ...string) (string, error) {
		step++
		res, err := tool(ctx, env, args...)
		res = k.scrub(res)
		if err == nil {
			if why := pacuFailure(res); why != "" {
				err = errors.New(why)
			}
		}
		if err != nil {
			// pacuProgress counts this marker.
			res += "\n[bartex] FAILED: " + err.Error() + "\n"
		}
		name := fmt.Sprintf("%02d-%s.log", step, strings.NewReplacer(" ", "_", "/", "_").Replace(label))
		if werr := os.WriteFile(filepath.Join(out, name), []byte(res), 0o600); werr != nil {
			return res, werr
		}
		return res, err
	}
	run := func(label string, args ...string) (string, error) { return runWith(p.run, label, args...) }

	setup := append([]string{"-q", "--new-session", p.session, "--import-keys", pacuProfile, "--set-regions"}, p.req.Regions...)
	if _, err := run("session", setup...); err != nil {
		return fmt.Errorf("could not create the Pacu session: %w", err)
	}

	failed := 0
	who := ""   // "<account>: " once the keys' account is known; runs overlap, so each line names its account
	users := -1 // IAM users in the account, once enumerated
	for i, m := range p.modules {
		if m.needsUsers && users == 0 {
			p.emit("Pacu "+who+m.name+" "+m.args(p.req.Regions)+": no IAM users to analyse; roles are analysed separately", false)
			continue
		}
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
			p.emit(fmt.Sprintf("Pacu: keys confirmed for account %s; running %d read-only modules", account, len(p.modules)-1), false)
			who = account + ": "
		}
		if found := pacuUsersRe.FindStringSubmatch(res); found != nil && m.name == "iam__enum_users_roles_policies_groups" {
			users, _ = strconv.Atoi(found[1])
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

	for _, s := range p.after {
		// What a tool writes goes beside the logs; the step's own log is its console output.
		if _, err := runWith(s.tool, s.name, s.args(out, p.req.Regions)...); err != nil {
			failed++
			p.emit(fmt.Sprintf("%s %sfailed: %v", s.name, who, err), true)
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			continue
		}
		p.emit(s.name+" "+who+"finished", false)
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
	steps := len(p.modules) + len(p.after)
	p.emit(fmt.Sprintf("Pacu %srun finished: %d of %d steps failed; output in %s", who, failed, steps, out), failed > 0)
	return nil
}

// startPacuRun runs the assessment in the background, then calls launch, which
// starts the task's planner and workers. It is called after the task and its
// credentials are stored. launch runs exactly once, also when the run is skipped.
func (s *Server) startPacuRun(t *Task, req pacuRunReq, keys []pacuKeys, launch func()) {
	emit := func(summary string, isErr bool) {
		log.Printf("[pacu] task %s: %s", t.ID, summary)
		s.engine.emitActivity(t, db.Activity{Worker: "pacu", Kind: "text", Summary: summary, IsError: isErr})
	}
	if len(keys) == 0 {
		emit("Pacu run skipped: the task has no AWS credentials", true)
		launch()
		return
	}
	if _, err := exec.LookPath("pacu"); err != nil {
		emit("Pacu run skipped: pacu is not installed on this instance", true)
		launch()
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
	for _, step := range awsSteps(req) {
		if _, err := exec.LookPath(step.needs); err != nil {
			emit(step.name+" step skipped: "+step.needs+" is not installed on this instance", true)
			continue
		}
		p.after = append(p.after, step.awsStep)
	}
	go func() {
		ctx, cancel := context.WithTimeout(s.ctx, pacuRunTimeout)
		defer cancel()
		// The agents start whatever happens to the run, a panic included.
		defer launch()
		emit(fmt.Sprintf("Pacu run started for %d credential(s), regions %s; the task's agents start when it ends",
			len(keys), strings.Join(req.Regions, ", ")), false)
		p.all(ctx, keys)
		emit("Pacu run ended; starting the task's agents", false)
	}()
}

type pacuAccountProgress struct {
	Account  string `json:"account"` // "credential-N" until the keys' account is confirmed
	Steps    int    `json:"steps"`
	Failed   int    `json:"failed"`
	LastStep string `json:"last_step"`
	Done     bool   `json:"done"`
}

// pacuProgress reads a run's state from its directory: run.json plus one log per
// finished step in each account's directory.
func pacuProgress(dir string) (map[string]any, error) {
	b, err := os.ReadFile(filepath.Join(dir, "run.json"))
	if err != nil {
		return nil, err
	}
	var st pacuRunState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, err
	}
	if st.Steps == 0 {
		st.Steps, st.LastStep = st.Modules+2, "data"
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	accounts := []pacuAccountProgress{}
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		a := pacuAccountProgress{Account: e.Name()}
		logs, _ := filepath.Glob(filepath.Join(dir, e.Name(), "[0-9][0-9]-*.log"))
		slices.Sort(logs)
		for _, l := range logs {
			a.Steps++
			a.LastStep = strings.TrimSuffix(filepath.Base(l)[3:], ".log")
			if body, err := os.ReadFile(l); err == nil && strings.Contains(string(body), "[bartex] FAILED: ") {
				a.Failed++
			}
		}
		a.Done = a.LastStep == st.LastStep
		accounts = append(accounts, a)
	}
	return map[string]any{
		"started_at": st.StartedAt, "finished_at": st.FinishedAt, "credentials": st.Credentials,
		"steps_per_account": st.Steps, "regions": st.Regions, "accounts": accounts,
	}, nil
}

// GET /api/tasks/{id}/pacu
// Progress of the task's server-side Pacu run; 404 when it has none.
func (s *Server) taskPacuProgress(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	out, err := pacuProgress(filepath.Join(s.m.dir, "tasks", t.ID, "cloud-recon", "pacu"))
	if err != nil {
		writeErr(w, 404, "this task has no server-side Pacu run")
		return
	}
	writeJSON(w, 200, out)
}
