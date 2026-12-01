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
	"slices"
	"strings"
	"time"

	"github.com/barrier-networks/bartex/db"
)

// Server-side Azure assessment for the Cloud Assessment page.
//
// Like the Pacu run (pacu_run.go), this is a fixed sequence that needs no
// planner or worker, so the server runs it and the task's agents start when it
// ends. Both tools authenticate as this instance's application in the customer
// tenant (azure_access.go) and only read:
//
//	prowler azure    posture checks across the named subscriptions and Entra ID
//	azurehound list  the directory and role-assignment graph: users, groups,
//	                 applications, service principals, directory roles and Azure
//	                 role assignments, for privileged-access path analysis
//
// Output goes under <data>/tasks/<id>/cloud-recon/azure/<tenant>/. The
// application's secret is given to the tools through a home directory outside
// the task directory, deleted after the run, and is scrubbed from every log.

const (
	azureRunTimeout   = 8 * time.Hour
	prowlerTimeout    = 4 * time.Hour
	azureHoundTimeout = 2 * time.Hour
)

type azureRunReq struct {
	TenantID      string   `json:"tenant_id"`
	Subscriptions []string `json:"subscriptions"`
	// Checks names the areas to assess: posture (Prowler) and identity
	// (AzureHound). Empty means both.
	Checks []string `json:"checks,omitempty"`
}

var azureChecks = []string{checkPosture, checkIdentity}

func (r *azureRunReq) has(check string) bool {
	return len(r.Checks) == 0 || slices.Contains(r.Checks, check)
}

func (r *azureRunReq) validate() error {
	r.TenantID = strings.ToLower(strings.TrimSpace(r.TenantID))
	if !azureGUIDRe.MatchString(r.TenantID) {
		return errors.New("azure_run needs the tenant ID (a GUID)")
	}
	for _, check := range r.Checks {
		if !slices.Contains(azureChecks, check) {
			return fmt.Errorf("azure_run: unknown check %q", check)
		}
	}
	if len(r.Subscriptions) == 0 {
		return errors.New("azure_run needs at least one subscription ID")
	}
	if len(r.Subscriptions) > maxAzureSubscriptions {
		return fmt.Errorf("at most %d Azure subscriptions per task", maxAzureSubscriptions)
	}
	seen := map[string]bool{}
	for i, raw := range r.Subscriptions {
		id := strings.ToLower(strings.TrimSpace(raw))
		if !azureGUIDRe.MatchString(id) || seen[id] {
			return fmt.Errorf("azure_run: invalid or duplicate subscription ID %q", raw)
		}
		seen[id] = true
		r.Subscriptions[i] = id
	}
	return nil
}

// prowlerOutputArgs are shared by every Prowler run: machine-readable findings
// for the agents, a CSV and an HTML report for people, and exit status 0 when
// checks fail, since failed checks are the result and not an error.
func prowlerOutputArgs(dir string) []string {
	return []string{"--output-formats", "json-ocsf", "csv", "html", "--output-directory", dir, "--ignore-exit-code-3", "--no-banner"}
}

// prowlerAWSArgs uses the profile the Pacu run writes for the account's keys.
func prowlerAWSArgs(regions []string, dir string) []string {
	args := append([]string{"aws", "--profile", pacuProfile, "--region"}, regions...)
	return append(args, prowlerOutputArgs(dir)...)
}

func prowlerAzureArgs(subscriptions []string, dir string) []string {
	args := append([]string{"azure", "--sp-env-auth", "--subscription-ids"}, subscriptions...)
	return append(args, prowlerOutputArgs(dir)...)
}

func execTool(name string, timeout time.Duration) func(context.Context, []string, ...string) (string, error) {
	return func(ctx context.Context, env []string, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
}

var (
	execProwler    = execTool("prowler", prowlerTimeout)
	execAzureHound = execTool("azurehound", azureHoundTimeout)
)

type azureStep struct {
	name string
	tool func(ctx context.Context, env []string, args ...string) (string, error)
	args []string
}

type azureRunner struct {
	dir   string // <data>/tasks/<id>/cloud-recon/azure
	req   azureRunReq
	app   *azureAccess
	steps func(out, home string) []azureStep
	emit  func(summary string, isErr bool)
}

// azureSteps is the run. AzureHound takes its credentials from a config file, so
// the secret is never on a command line.
func azureSteps(req azureRunReq) func(out, home string) []azureStep {
	return func(out, home string) []azureStep {
		var steps []azureStep
		if req.has(checkPosture) {
			steps = append(steps, azureStep{name: "prowler", tool: execProwler, args: prowlerAzureArgs(req.Subscriptions, filepath.Join(out, "prowler"))})
		}
		if req.has(checkIdentity) {
			steps = append(steps, azureStep{name: "azurehound", tool: execAzureHound, args: []string{
				"list", "--config", filepath.Join(home, "azurehound.json"), "--output", filepath.Join(out, "azurehound.json"),
			}})
		}
		return steps
	}
}

// env gives the tools a home of their own and this instance's application
// credentials, and drops every AZURE_* variable the server itself may hold.
func (p *azureRunner) env(home string) []string {
	env := []string{
		"HOME=" + home,
		"AZURE_CLIENT_ID=" + p.app.clientID,
		"AZURE_TENANT_ID=" + p.req.TenantID,
		"AZURE_CLIENT_SECRET=" + p.app.secret,
	}
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if name == "HOME" || strings.HasPrefix(name, "AZURE_") || strings.HasPrefix(name, "AWS_") {
			continue
		}
		env = append(env, kv)
	}
	return env
}

func (p *azureRunner) all(ctx context.Context) {
	out := filepath.Join(p.dir, p.req.TenantID)
	if err := os.MkdirAll(out, 0o700); err != nil {
		p.emit("Azure run could not start: "+err.Error(), true)
		return
	}
	// Outside the task directory: agents read that directory, and this holds the secret.
	home, err := os.MkdirTemp("", "bartex-azure-")
	if err != nil {
		p.emit("Azure run could not start: "+err.Error(), true)
		return
	}
	defer os.RemoveAll(home)
	// The subscription filter keeps the collection to the subscriptions in scope.
	conf, _ := json.Marshal(map[string]any{
		"app": p.app.clientID, "secret": p.app.secret, "tenant": p.req.TenantID, "subscriptionId": p.req.Subscriptions,
	})
	if err := os.WriteFile(filepath.Join(home, "azurehound.json"), conf, 0o600); err != nil {
		p.emit("Azure run could not start: "+err.Error(), true)
		return
	}
	steps := p.steps(out, home)
	st := pacuRunState{StartedAt: time.Now().UTC(), Credentials: 1, Steps: len(steps), LastStep: steps[len(steps)-1].name}
	write := func() {
		b, _ := json.Marshal(st)
		_ = os.WriteFile(filepath.Join(p.dir, "run.json"), b, 0o600)
	}
	write()
	defer func() {
		now := time.Now().UTC()
		st.FinishedAt = &now
		write()
	}()

	env := p.env(home)
	failed := 0
	for i, step := range steps {
		res, err := step.tool(ctx, env, step.args...)
		res = strings.ReplaceAll(res, p.app.secret, "[redacted]")
		if err == nil && strings.Contains(res, "Traceback (most recent call last)") {
			err = errors.New("the tool crashed")
		}
		if err != nil {
			// pacuProgress counts this marker.
			res += "\n[bartex] FAILED: " + err.Error() + "\n"
		}
		_ = os.WriteFile(filepath.Join(out, fmt.Sprintf("%02d-%s.log", i+1, step.name)), []byte(res), 0o600)
		if err != nil {
			failed++
			p.emit(fmt.Sprintf("Azure %s failed: %v", step.name, err), true)
			if ctx.Err() != nil {
				return
			}
			continue
		}
		p.emit("Azure "+step.name+" finished", false)
	}
	p.emit(fmt.Sprintf("Azure run finished: %d of %d steps failed; output in %s", failed, len(steps), out), failed > 0)
}

// startAzureRun runs the assessment in the background, then calls launch, which
// starts the task's planner and workers. launch runs exactly once.
func (s *Server) startAzureRun(t *Task, req azureRunReq, launch func()) {
	emit := func(summary string, isErr bool) {
		log.Printf("[azure] task %s: %s", t.ID, summary)
		s.engine.emitActivity(t, db.Activity{Worker: "azure", Kind: "text", Summary: summary, IsError: isErr})
	}
	for _, tool := range []string{"prowler", "azurehound"} {
		if _, err := exec.LookPath(tool); err != nil {
			emit("Azure run skipped: "+tool+" is not installed on this instance", true)
			launch()
			return
		}
	}
	p := &azureRunner{
		dir: filepath.Join(s.m.dir, "tasks", t.ID, "cloud-recon", "azure"),
		req: req, app: azureAssessment, steps: azureSteps(req), emit: emit,
	}
	go func() {
		ctx, cancel := context.WithTimeout(s.ctx, azureRunTimeout)
		defer cancel()
		// The agents start whatever happens to the run, a panic included.
		defer launch()
		emit(fmt.Sprintf("Azure run started for tenant %s, %d subscription(s); the task's agents start when it ends",
			req.TenantID, len(req.Subscriptions)), false)
		p.all(ctx)
		emit("Azure run ended; starting the task's agents", false)
	}()
}

// GET /api/tasks/{id}/azure
// Progress of the task's server-side Azure run; 404 when it has none.
func (s *Server) taskAzureProgress(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	out, err := pacuProgress(filepath.Join(s.m.dir, "tasks", t.ID, "cloud-recon", "azure"))
	if err != nil {
		writeErr(w, 404, "this task has no server-side Azure run")
		return
	}
	writeJSON(w, 200, out)
}
