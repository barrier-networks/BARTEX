package server

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/barrier-networks/bartex/db"
	"github.com/barrier-networks/bartex/report"
)

// The client report of a cloud assessment.
//
// A task that had a server-side cloud run (pacu_run.go, azure_run.go) gets the
// Barrier-branded report framed as a cloud assessment: its methodology lists the
// tools the run actually completed and what they ran against, read from the
// run's own directory. When the task ends the report is also written to
// <data>/tasks/<id>/report/, as HTML and, where a browser is installed, PDF.

// cloudTools maps a step's log name to the tool it belongs to and what the tool
// is for. A step whose name is not here is one of Pacu's modules.
var cloudTools = map[string][2]string{
	"prowler":         {"Prowler", "Configuration checked against the CIS and other benchmarks"},
	"cloudfox":        {"CloudFox", "Reachable endpoints, role trusts and secrets left in configuration"},
	"access-analyzer": {"AWS IAM Access Analyzer", "Resources AWS reports as shared outside the account"},
	"kubernetes":      {"Prowler for Kubernetes", "Configuration inside each EKS cluster"},
	"azurehound":      {"AzureHound", "Directory objects and role assignments, for privileged-access paths"},
}

const pacuToolName = "Pacu"

// cloudReportMeta describes the task's server-side cloud runs for the report.
// ok is false when the task had none.
func cloudReportMeta(taskDir string) (meta report.ClientReportMeta, ok bool) {
	var scope []string
	var start, end time.Time
	for _, run := range []struct{ dir, noun string }{{"pacu", "AWS account"}, {"azure", "Azure tenant"}} {
		dir := filepath.Join(taskDir, "cloud-recon", run.dir)
		b, err := os.ReadFile(filepath.Join(dir, "run.json"))
		if err != nil {
			continue
		}
		var st pacuRunState
		if json.Unmarshal(b, &st) != nil {
			continue
		}
		ok = true
		if start.IsZero() || st.StartedAt.Before(start) {
			start = st.StartedAt
		}
		if st.FinishedAt != nil && st.FinishedAt.After(end) {
			end = *st.FinishedAt
		}
		// Which targets each tool finished against, a failed step left out.
		ran := map[string][]string{}
		var targets []string
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), "credential-") {
				continue
			}
			targets = append(targets, e.Name())
			logs, _ := filepath.Glob(filepath.Join(dir, e.Name(), "[0-9][0-9]-*.log"))
			for _, l := range logs {
				step := strings.TrimSuffix(filepath.Base(l)[3:], ".log")
				tool := pacuToolName
				if known, isTool := cloudTools[step]; isTool {
					tool = known[0]
				} else if run.dir != "pacu" || step == "session" || step == "data" {
					continue
				}
				if body, err := os.ReadFile(l); err != nil || strings.Contains(string(body), "[bartex] FAILED: ") {
					continue
				}
				if !slices.Contains(ran[tool], e.Name()) {
					ran[tool] = append(ran[tool], e.Name())
				}
			}
		}
		if len(targets) == 0 {
			continue
		}
		noun := run.noun
		if len(targets) > 1 {
			noun += "s"
		}
		line := noun + " " + strings.Join(targets, ", ")
		if len(st.Regions) > 0 {
			line += " in " + strings.Join(st.Regions, ", ")
		}
		scope = append(scope, line)
		if on := ran[pacuToolName]; len(on) > 0 {
			meta.Tools = append(meta.Tools, report.ReportTool{Name: pacuToolName,
				Purpose: "Identities, permissions, workloads and detection services listed; privilege-escalation paths analysed", Scope: strings.Join(on, ", ")})
		}
		for _, step := range []string{"access-analyzer", "cloudfox", "kubernetes", "azurehound", "prowler"} {
			if on := ran[cloudTools[step][0]]; len(on) > 0 {
				meta.Tools = append(meta.Tools, report.ReportTool{Name: cloudTools[step][0], Purpose: cloudTools[step][1], Scope: strings.Join(on, ", ")})
			}
		}
	}
	if !ok {
		return meta, false
	}
	meta.Kind = report.KindCloud
	meta.ScopeSummary = strings.Join(scope, "; ")
	const day = "2 January 2006"
	if !start.IsZero() {
		meta.PeriodStart = start.Format(day)
	}
	if end.IsZero() {
		end = time.Now().UTC()
	}
	if got := end.Format(day); got != meta.PeriodStart {
		meta.PeriodEnd = got
	}
	return meta, true
}

// taskCloudReportMeta fills what the caller left empty from the task's cloud run.
func (s *Server) taskCloudReportMeta(id string, asked report.ClientReportMeta) report.ClientReportMeta {
	cloud, ok := cloudReportMeta(filepath.Join(s.m.dir, "tasks", id))
	if !ok {
		return asked
	}
	asked.Kind, asked.Tools = cloud.Kind, cloud.Tools
	if asked.ScopeSummary == "" {
		asked.ScopeSummary = cloud.ScopeSummary
	}
	if asked.PeriodStart == "" && asked.PeriodEnd == "" {
		asked.PeriodStart, asked.PeriodEnd = cloud.PeriodStart, cloud.PeriodEnd
	}
	if asked.EngagementName == "" {
		if t, found := s.m.Task(id); found {
			asked.EngagementName = t.Name
		}
	}
	return asked
}

// writeCloudReport writes the client report of a finished cloud assessment into
// the task's directory. Tasks without a server-side cloud run are left alone:
// their report is made on request.
func (s *Server) writeCloudReport(id string) {
	dir := filepath.Join(s.m.dir, "tasks", id)
	if _, ok := cloudReportMeta(dir); !ok {
		return
	}
	fail := func(err error) { log.Printf("[report] task %s: client report not written: %v", id, err) }
	fs, err := s.taskReportFindings(id)
	if err != nil {
		fail(err)
		return
	}
	html, err := report.ClientReportHTML(fs, s.taskCloudReportMeta(id, report.ClientReportMeta{}), time.Now())
	if err != nil {
		fail(err)
		return
	}
	out := filepath.Join(dir, "report")
	if err := os.MkdirAll(out, 0o700); err != nil {
		fail(err)
		return
	}
	if err := os.WriteFile(filepath.Join(out, "cloud-assessment-report.html"), []byte(html), 0o600); err != nil {
		fail(err)
		return
	}
	summary := "Client report written to report/cloud-assessment-report.html"
	ctx, cancel := context.WithTimeout(s.ctx, 2*time.Minute)
	defer cancel()
	if pdf, err := report.RenderPDF(ctx, []byte(html)); err == nil {
		if werr := os.WriteFile(filepath.Join(out, "cloud-assessment-report.pdf"), pdf, 0o600); werr == nil {
			summary += " and .pdf"
		}
	}
	log.Printf("[report] task %s: %s", id, summary)
	if t, found := s.m.Task(id); found {
		s.engine.emitActivity(t, db.Activity{Worker: "report", Kind: "text", Summary: summary + "; download it from the task's Report tab"})
	}
}
