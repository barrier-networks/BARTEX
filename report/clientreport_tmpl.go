package report

import "html/template"

// clientReportTmpl is the Barrier-branded client report: a standalone HTML
// document laid out for A4, printed to PDF as it stands.
//
// The look follows the brand file (Barrier Brand Refinement): colours are its
// variables, type is Calibri at its print scale (overline 8pt, headline 38pt,
// subheading 19pt, intro 12pt light, body 10pt), the cover is Deep with the
// white logo, and the oval motif sits cropped at the cover's outer edge, clear
// of the copy. Status colours carry a label and are never used alone.
var clientReportTmpl = template.Must(template.New("clientReport").Parse(clientReportHTML))

const clientReportHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Meta.Client}}: {{.Meta.Title}}</title>
<style>
  :root {
    --deep: #03122b; --cobalt: #0a45a3; --cobalt-600: #083883; --cobalt-200: #b5cbea;
    --cobalt-100: #dde8f7; --cobalt-50: #f0f4fb; --glow: #38baf5;
    --n-50: #f5f6f8; --n-100: #e9ecf0; --n-300: #b8bfca; --n-400: #8a95a7; --n-500: #596a83; --n-700: #31445f;
    --error: #a73030; --error-surface: #f6eaea; --warning: #855400; --warning-surface: #fff3d6;
  }
  @page { size: A4; margin: 18mm 17mm 20mm; }
  @page :first { margin: 0; }
  * { box-sizing: border-box; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  body { margin: 0; color: var(--deep); background: #fff;
    font-family: "Calibri", "Carlito", "Segoe UI", Arial, sans-serif; font-size: 10pt; line-height: 1.5; }
  code, pre, .mono { font-family: "Consolas", "Cascadia Mono", "DejaVu Sans Mono", "Courier New", monospace; }
  p { margin: 0 0 8pt; }
  a { color: var(--cobalt); }
  .overline { font-size: 8pt; line-height: 12pt; text-transform: uppercase; letter-spacing: .05em; color: var(--cobalt); }

  .cover { position: relative; overflow: hidden; background: var(--deep); color: #fff;
    width: 210mm; height: 297mm; padding: 26mm 24mm; display: flex; flex-direction: column;
    break-after: page; }
  .cover .logo { height: 15mm; width: auto; display: block; margin-left: -2mm; }
  .cover .motif { position: absolute; right: 0; top: 0; height: 100%; width: 80mm; }
  .cover .copy { position: relative; margin-top: 62mm; max-width: 118mm; }
  .cover .overline { color: #fff; }
  .cover h1 { font-size: 38pt; line-height: 1.2; font-weight: 700; margin: 6pt 0 12pt; }
  .cover .intro { font-size: 12pt; line-height: 18pt; font-weight: 300; }
  .cover dl { position: relative; margin: auto 0 0; max-width: 118mm; display: grid;
    grid-template-columns: max-content 1fr; gap: 3pt 14pt; font-size: 10pt; }
  .cover dt { font-size: 8pt; line-height: 15pt; text-transform: uppercase; letter-spacing: .05em; color: var(--n-300); }
  .cover dd { margin: 0; }

  .page { width: 210mm; margin: 0 auto; padding: 14mm 17mm; }
  section { border-top: 1px solid var(--cobalt-200); padding-top: 10pt; margin-top: 22pt; }
  h2 { font-size: 19pt; line-height: 1.2; font-weight: 700; margin: 2pt 0 10pt; break-after: avoid; }
  table { width: 100%; border-collapse: collapse; margin: 6pt 0 10pt; background: #fff; }
  th, td { text-align: left; padding: 5pt 8pt; border-bottom: 1px solid var(--n-100); vertical-align: top; }
  th { background: var(--n-50); font-size: 8pt; font-weight: 400; text-transform: uppercase;
    letter-spacing: .05em; color: var(--n-700); }
  .sev { display: inline-block; padding: 1pt 7pt; font-size: 8pt; line-height: 12pt; font-weight: 700;
    text-transform: uppercase; letter-spacing: .05em; border: 1px solid transparent; white-space: nowrap; }
  .sev-critical { background: var(--error); color: #fff; }
  .sev-high { background: var(--error-surface); color: var(--error); border-color: var(--error); }
  .sev-medium { background: var(--warning-surface); color: var(--warning); border-color: var(--warning); }
  .sev-low { background: var(--cobalt-50); color: var(--cobalt); border-color: var(--cobalt-200); }
  .sev-info { background: var(--n-50); color: var(--n-700); border-color: var(--n-300); }
  .counts { display: flex; gap: 6pt; margin: 10pt 0 4pt; }
  .count { flex: 1; background: var(--n-50); padding: 8pt 10pt; }
  .count .n { font-size: 19pt; line-height: 1.2; font-weight: 700; }
  .finding { background: #fff; border: 1px solid var(--n-100); margin: 12pt 0; }
  .finding .head { display: flex; align-items: baseline; gap: 8pt; padding: 8pt 12pt; background: var(--n-50);
    break-after: avoid; }
  .finding .head .title { flex: 1; font-size: 12pt; line-height: 18pt; font-weight: 700; }
  .finding .body { padding: 8pt 12pt 10pt; }
  .finding .facts { color: var(--n-500); font-size: 8pt; line-height: 12pt; margin-bottom: 8pt; }
  .finding h3 { font-size: 8pt; line-height: 12pt; font-weight: 400; text-transform: uppercase; letter-spacing: .05em;
    color: var(--cobalt); margin: 10pt 0 2pt; break-after: avoid; }
  .text { white-space: pre-wrap; overflow-wrap: anywhere; margin: 0 0 4pt; }
  pre { margin: 2pt 0 4pt; padding: 7pt 9pt; background: var(--n-50); border-left: 2px solid var(--cobalt);
    font-size: 8pt; line-height: 12pt; white-space: pre-wrap; overflow-wrap: anywhere; break-inside: avoid; }
  pre code { font-size: inherit; }
  .muted { color: var(--n-500); }
  footer { margin-top: 26pt; border-top: 1px solid var(--n-100); padding-top: 6pt; color: var(--n-500);
    font-size: 8pt; line-height: 12pt; display: flex; justify-content: space-between; }
  @media print { .page { width: auto; padding: 0; } section:first-child { margin-top: 0; } }
  @media screen { body { background: var(--n-50); } .cover { margin: 0 auto; } .page { background: #fff; } }
</style>
</head>
<body>

<div class="cover">
  <svg class="motif" viewBox="0 0 80 297" preserveAspectRatio="xMaxYMid slice" aria-hidden="true" xmlns="http://www.w3.org/2000/svg">
    <defs><linearGradient id="oval" x1="0" x2="1" y1="0" y2="0">
      <stop offset="0" stop-color="#0a45a3"/><stop offset="1" stop-color="#083883"/></linearGradient></defs>
    <ellipse cx="96" cy="262" rx="78" ry="150" fill="url(#oval)"/>
    <ellipse cx="118" cy="-8" rx="100" ry="118" fill="none" stroke="#8a95a7" stroke-width=".3"/>
    <ellipse cx="124" cy="-12" rx="100" ry="118" fill="none" stroke="#8a95a7" stroke-width=".3"/>
  </svg>
  <svg class="logo" viewBox="0 0 320 76.2728" role="img" aria-label="Barrier Networks" fill="none" xmlns="http://www.w3.org/2000/svg">
      <path d="M70.8906 46.8841H85.1472L80.3495 32.8744C79.7409 31.0841 78.8458 28.6235 78.0211 25.8145C77.2671 28.6587 76.4072 31.1502 75.6928 32.945L70.8906 46.8841ZM104.418 66.4456H95.0338C92.9216 66.4456 91.559 65.3917 91.021 63.8836L87.943 54.9627H68.0993L65.0213 63.8836C64.5539 65.1844 63.0854 66.4456 61.079 66.4456H51.6246L71.8255 15.2753H84.2168L104.418 66.4456Z" fill="#fff"/>
      <path d="M122.678 39.3347H127.551C134.139 39.3347 136.719 35.8245 136.719 31.3266C136.719 26.8331 133.817 24.1608 127.551 24.1608H122.678V39.3347ZM122.678 47.5191V66.4456H110.574V15.2753H127.551C142.663 15.2753 148.537 21.7399 148.537 30.4491C148.537 37.0152 144.815 42.4964 138.046 45.0232C139.656 45.8302 141.124 46.9547 142.165 48.6392L153.264 66.4456H142.306C140.264 66.4456 138.831 65.7092 137.936 64.1966L129.271 49.3447C128.517 48.0439 127.622 47.5191 125.756 47.5191H122.678Z" fill="#fff"/>
      <path d="M170.607 39.3347H175.48C182.068 39.3347 184.648 35.8245 184.648 31.3266C184.648 26.8331 181.746 24.1608 175.48 24.1608H170.607V39.3347ZM170.607 47.5191V66.4456H158.503V15.2753H175.48C190.592 15.2753 196.466 21.7399 196.466 30.4491C196.466 37.0152 192.74 42.4964 185.975 45.0232C187.585 45.8302 189.053 46.9547 190.094 48.6392L201.193 66.4456H190.235C188.193 66.4456 186.76 65.7092 185.865 64.1966L177.196 49.3447C176.446 48.0439 175.551 47.5191 173.685 47.5191H170.607Z" fill="#fff"/>
      <path d="M219.683 66.4456H207.504V15.2797H219.683V66.4456Z" fill="#fff"/>
      <path d="M261.606 15.2753V24.4078H240.188V36.3493H256.593V45.129H240.188V57.3175H261.606V66.4456H228.009V15.2753H261.606Z" fill="#fff"/>
      <path d="M280.881 39.3347H285.75C292.342 39.3347 294.922 35.8245 294.922 31.3266C294.922 26.8331 292.02 24.1608 285.75 24.1608H280.881V39.3347ZM280.881 47.5191V66.4456H268.772V15.2753H285.75C300.866 15.2753 306.74 21.7399 306.74 30.4491C306.74 37.0152 303.014 42.4964 296.245 45.0232C297.859 45.8302 299.327 46.9547 300.363 48.6392L311.467 66.4456H300.509C298.467 66.4456 297.034 65.7092 296.139 64.1966L287.469 49.3447C286.715 48.0439 285.82 47.5191 283.959 47.5191H280.881Z" fill="#fff"/>
      <path d="M10.5392 38.8848C10.5392 38.8848 10.2658 66.3397 10.2658 66.9394C10.2658 67.5436 10.6892 67.9404 11.2668 67.9404H34.1797C41.4161 67.9404 50.5574 63.7777 50.5574 52.3124C50.5574 40.8427 41.8791 38.2234 41.1118 38.2234C40.3489 38.2234 40.3489 37.4561 41.1118 37.4561C41.8791 37.4561 47.034 34.2414 47.034 26.2289C47.034 18.2121 39.1759 14.0758 36.777 14.9974C39.5287 14.6402 40.856 16.5364 41.0104 18.1106C41.2661 20.6639 39.3259 22.7541 26.0041 26.2289C12.5677 29.7258 10.5392 36.6006 10.5392 38.8848Z" fill="#fff"/>
      <path d="M11.2006 28.1649C11.2006 28.1649 9.4147 26.8905 9.4147 22.8556C9.4147 15.8133 19.5218 16.3733 19.5218 9.89102C19.5218 6.57492 15.6412 8.1536 16.3556 9.84252C15.7647 8.46228 17.63 7.11731 20.1347 7.13495C23.1951 7.16141 25.4925 9.7896 25.4925 12.9558C25.4925 21.6826 7.88452 19.5924 11.2006 28.1649Z" fill="#fff"/>
    </svg>
  <div class="copy">
    <div class="overline">{{.Meta.Classification}}</div>
    <h1>{{.Meta.Title}}</h1>
    <div class="intro">{{.Meta.Client}}{{if .Meta.EngagementName}}<br>{{.Meta.EngagementName}}{{end}}</div>
  </div>
  <dl>
    {{if or .Meta.PeriodStart .Meta.PeriodEnd}}<dt>Assessed</dt><dd>{{.Meta.PeriodStart}}{{if .Meta.PeriodEnd}} to {{.Meta.PeriodEnd}}{{end}}</dd>{{end}}
    {{if .Meta.ScopeSummary}}<dt>Scope</dt><dd>{{.Meta.ScopeSummary}}</dd>{{end}}
    {{if .Meta.Reference}}<dt>Authorisation</dt><dd>{{.Meta.Reference}}</dd>{{end}}
    <dt>Prepared by</dt><dd>{{.Meta.Author}}</dd>
    <dt>Issued</dt><dd>{{.GeneratedAt}}</dd>
  </dl>
</div>

<div class="page">

  <section>
    <div class="overline">01 / Summary</div>
    <h2>Executive summary</h2>
    <p>{{.Meta.Author}} carried out an authorised {{.Meta.Kind}} for {{.Meta.Client}} and recorded
      <b>{{.Total}}</b> finding{{if ne .Total 1}}s{{end}}.
      {{if eq .HighestSeverity "critical"}}Critical issues need urgent remediation.
      {{else if eq .HighestSeverity "high"}}High-severity issues should be remediated promptly.
      {{else if eq .HighestSeverity "medium"}}The issues are of moderate severity and should be scheduled for remediation.
      {{else if eq .HighestSeverity "low"}}Only low-severity issues were found.
      {{else if eq .HighestSeverity "info"}}Only informational observations were recorded.
      {{end}}</p>
    <div class="counts">
      {{range .SeverityCounts}}<div class="count"><div class="n">{{.Count}}</div><span class="sev sev-{{.Class}}">{{.Severity}}</span></div>{{end}}
    </div>
  </section>

  <section>
    <div class="overline">02 / Approach</div>
    <h2>Scope and method</h2>
    {{if eq .Meta.Kind "cloud security assessment"}}
    <p>The assessment was read-only{{if .Meta.ScopeSummary}} and covered {{.Meta.ScopeSummary}}{{end}}.
      Nothing was created, changed or deleted. Each finding was confirmed against the environment before it was
      reported. Checks follow the CIS Benchmarks for the provider.</p>
    {{if .Meta.Tools}}<p class="muted">Tools: {{range $i, $t := .Meta.Tools}}{{if $i}}, {{end}}{{$t}}{{end}}.</p>{{end}}
    {{else}}
    <p>Testing covered only the authorised scope{{if .Meta.ScopeSummary}} ({{.Meta.ScopeSummary}}){{end}}, within the
      agreed testing window and rules of engagement. The method follows the OWASP Testing Guide and NIST SP 800-115.
      Access-control findings were proven against a second account or role before being reported.</p>
    {{end}}
  </section>

  <section>
    <div class="overline">03 / Findings</div>
    <h2>Findings</h2>
    {{if .Findings}}
    <table>
      <tr><th>#</th><th>Finding</th><th>Severity</th><th>CVSS</th><th>Status</th></tr>
      {{range .Findings}}
      <tr>
        <td>{{.Index}}</td>
        <td>{{.Title}}</td>
        <td><span class="sev sev-{{.SeverityClass}}">{{.Severity}}</span></td>
        <td>{{.CVSSScore}}{{if .CVSSIndicative}}*{{end}}</td>
        <td>{{.Status}}</td>
      </tr>
      {{end}}
    </table>
    <p class="muted">CVSS v3.1 base score. * Derived from the severity; no vector was assigned.</p>
    {{else}}<p class="muted">No findings were recorded.</p>{{end}}

    {{range .Findings}}
    <div class="finding">
      <div class="head">
        <span class="overline">{{.Index}}</span>
        <span class="title">{{.Title}}</span>
        <span class="sev sev-{{.SeverityClass}}">{{.Severity}}</span>
      </div>
      <div class="body">
        <div class="facts">CVSS v3.1 {{.CVSSScore}} ({{.CVSSSeverity}}){{if .CVSSVector}} <span class="mono">{{.CVSSVector}}</span>{{end}}
          &middot; Status: {{.Status}} &middot; Verification: {{.Verification}}{{if gt .PoE 0}} &middot; Proof level {{.PoE}}{{end}}</div>
        {{if .Summary}}<h3>The finding</h3><div class="text">{{.Summary}}</div>{{end}}
        <h3>How it was found</h3>
        {{if .Discovery}}<div class="text">{{.Discovery}}</div>{{else}}<p class="muted">Not recorded.</p>{{end}}
        <h3>How to reproduce</h3>
        {{if .Reproduction}}<pre><code>{{.Reproduction}}</code></pre>{{else}}<p class="muted">Not recorded.</p>{{end}}
        <h3>How to fix</h3>
        {{if .Remediation}}<div class="text">{{.Remediation}}</div>{{else}}<p class="muted">Not recorded.</p>{{end}}
        {{if .Evidence}}<h3>Evidence</h3><pre><code>{{.Evidence}}</code></pre>{{end}}
        {{if .Traffic}}
        <h3>Captured traffic</h3>
        <table>
          <tr><th>Role</th><th>Method</th><th>URL</th><th>Status</th></tr>
          {{range .Traffic}}<tr><td>{{.Role}}</td><td>{{.Method}}</td><td class="mono">{{.URL}}</td><td>{{.Status}}</td></tr>{{end}}
        </table>
        {{end}}
        {{if .Counterevidence}}<h3>What did not work</h3><div class="text muted">{{.Counterevidence}}</div>{{end}}
        {{if .VerificationNote}}<h3>Verification note</h3><div class="text muted">{{.VerificationNote}}</div>{{end}}
      </div>
    </div>
    {{end}}
  </section>

  <footer>
    <span>{{.Meta.Classification}} &middot; {{.Meta.Client}}</span>
    <span>{{.Meta.Author}} &middot; {{.GeneratedAt}}</span>
  </footer>

</div>
</body>
</html>`
