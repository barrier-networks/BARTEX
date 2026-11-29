package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCloudReportMetaListsWhatRan(t *testing.T) {
	task := t.TempDir()
	if _, ok := cloudReportMeta(task); ok {
		t.Fatal("a task with no cloud run is not a cloud report")
	}
	account := filepath.Join(task, "cloud-recon", "pacu", "111111111111")
	if err := os.MkdirAll(account, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(task, "cloud-recon", "pacu", "run.json"),
		`{"started_at":"2026-11-29T17:33:45Z","finished_at":"2026-11-29T17:51:36Z","regions":["eu-west-2"]}`)
	write(filepath.Join(account, "01-session.log"), "ok")
	write(filepath.Join(account, "02-iam__detect_honeytokens.log"), "ok")
	write(filepath.Join(account, "03-cloudfox.log"), "boom\n[bartex] FAILED: exit status 1\n")
	write(filepath.Join(account, "04-prowler.log"), "ok")
	write(filepath.Join(account, "05-data.log"), "ok")

	meta, ok := cloudReportMeta(task)
	if !ok || meta.Kind != "cloud security assessment" || meta.ScopeSummary != "AWS account 111111111111 in eu-west-2" ||
		meta.PeriodStart != "29 November 2026" || meta.PeriodEnd != "" {
		t.Fatalf("meta = %+v", meta)
	}
	var names []string
	for _, tool := range meta.Tools {
		names = append(names, tool.Name+"@"+tool.Scope)
	}
	// CloudFox failed, so the report must not say it ran.
	if strings.Join(names, " ") != "Pacu@111111111111 Prowler@111111111111" {
		t.Fatalf("tools = %v", names)
	}
}
