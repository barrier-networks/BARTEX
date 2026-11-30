package report

import (
	"strings"
	"testing"
	"time"

	"github.com/barrier-networks/bartex/db"
)

func TestClientReportHTML(t *testing.T) {
	fs := []*db.DBFinding{
		{ID: 1, Name: "SQL injection in /login", Severity: "critical", Status: "open",
			Summary: "Unauthenticated SQL injection.", Evidence: "payload: ' OR 1=1 --",
			VerificationStatus: "verified", PoELevel: 3,
			TrafficBindings: []db.FindingTrafficBinding{
				{Role: "proof", Snapshot: db.TrafficEvidenceSnapshot{Method: "POST", URL: "https://app.example.com/login", Status: 200}},
			}},
		{ID: 2, Name: "Verbose error messages", Severity: "low", Status: "open", Summary: "Stack traces leak."},
	}
	meta := ClientReportMeta{Client: "Acme plc", EngagementName: "Acme Web App Q4", Reference: "ROE-2026-014",
		ScopeSummary: "app.example.com", PeriodStart: "1 Nov 2026", PeriodEnd: "14 Nov 2026"}

	html, err := ClientReportHTML(fs, meta, time.Date(2026, 11, 18, 9, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("ClientReportHTML: %v", err)
	}
	for _, want := range []string{
		"CONFIDENTIAL",     // default classification
		"Acme plc",         // client
		"Acme Web App Q4",  // engagement
		"ROE-2026-014",     // authorisation reference
		"Barrier Networks", // brand (logo aria-label)
		"SQL injection in /login",
		"sev-critical",                      // severity pill class
		"9.1",                               // indicative CVSS for critical
		"9.1*", "Derived from the severity", // labelled as derived
		"payload: &#39; OR 1=1",         // evidence, HTML-escaped
		"https://app.example.com/login", // captured traffic
		"NIST SP 800-115",               // methodology reference
	} {
		if !strings.Contains(html, want) {
			t.Errorf("report HTML missing %q", want)
		}
	}
	// Most-severe first: the critical finding appears before the low one.
	if strings.Index(html, "SQL injection") > strings.Index(html, "Verbose error") {
		t.Errorf("findings not ordered most-severe first")
	}
}

func TestClientReportHTMLEmpty(t *testing.T) {
	html, err := ClientReportHTML(nil, ClientReportMeta{Client: "Acme"}, time.Now())
	if err != nil {
		t.Fatalf("ClientReportHTML empty: %v", err)
	}
	if !strings.Contains(html, "No findings were recorded") {
		t.Errorf("empty report missing no-findings note")
	}
}

// Each finding says how it was found, how to reproduce it and how to fix it. The
// fields given with the finding win; a written report's sections fill the gaps.
func TestClientReportFoundReproduceFix(t *testing.T) {
	written := "## Overview\n\nA bucket is public.\n\n## Reproduction steps\n\n1. From the written report\n\n```\n## not a heading\n```\n\n## Remediation\n\nBlock public access.\n"
	fs := []*db.DBFinding{
		{ID: 1, Name: "Public bucket", Severity: "high", Summary: "Anyone can list it.",
			Discovery: "Prowler check s3_bucket_public_access failed.", Reproduction: "```sh\naws s3 ls s3://example --no-sign-request\n```",
			Evidence: "$ aws s3 ls s3://example --no-sign-request\n2026-11-01 report.csv",
			Report:   written},
		{ID: 2, Name: "No MFA", Severity: "medium", Report: written},
		{ID: 3, Name: "Bare", Severity: "low"},
	}
	meta := ClientReportMeta{Client: "Acme", Kind: KindCloud, ScopeSummary: "AWS account 111111111111",
		Tools: []string{"Pacu", "Prowler"}}
	html, err := ClientReportHTML(fs, meta, time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Cloud Security Assessment Report", "authorised cloud security assessment",
		"How it was found", "How to reproduce", "How to fix",
		"Prowler check s3_bucket_public_access failed.",
		// The field, not the written report's steps, in a code block without its fences.
		"<pre><code>aws s3 ls s3://example --no-sign-request</code></pre>",
		"<pre><code>$ aws s3 ls s3://example --no-sign-request\n2026-11-01 report.csv</code></pre>",
		"1. From the written report", // finding 2 falls back to the written report
		"## not a heading",           // a fenced line does not end the section
		"Block public access.",
		"Not recorded.",
		"Tools: Pacu, Prowler.", "CIS Benchmarks",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("report HTML missing %q", want)
		}
	}
	if strings.Contains(html, "```") || strings.Contains(html, "<th>Tool</th>") {
		t.Errorf("fences must not be printed, and the tools are named, not tabulated")
	}
	if strings.Contains(html, "OWASP Testing Guide") || strings.Contains(html, "—") {
		t.Errorf("a cloud report must not carry the penetration-test methodology, and no em dashes")
	}
	if got := reportSection(written, "remediation"); got != "Block public access." {
		t.Errorf("section = %q", got)
	}
}
