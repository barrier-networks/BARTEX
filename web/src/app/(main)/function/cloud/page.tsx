"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import { CloudIcon, ExternalLinkIcon, KeyRoundIcon, ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { AzureAssessment } from "@/components/azure-assessment";
import { CopyButton } from "@/components/copy-button";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { REPORT_FIELDS_LINE } from "@/lib/cloud-goal";
import type { TaskCredentialInput } from "@/lib/types";

// The Cloud Assessment page launches a read-only assessment of AWS or of Azure
// (components/azure-assessment.tsx). The rest of this file is the AWS launcher.
//
// The AWS launcher creates a read-only AWS assessment task, wired to
// the cloud-recon skill and Pacu (headless, read-only). Scoped keys are stored as
// a task credential (sealed at rest); account IDs and regions go into the goal so
// the agent enumerates only within the named scope.
// The regions every AWS account has enabled by default; opt-in regions are left out.
const AWS_REGIONS = [
  "us-east-1",
  "us-east-2",
  "us-west-1",
  "us-west-2",
  "ca-central-1",
  "sa-east-1",
  "eu-west-1",
  "eu-west-2",
  "eu-west-3",
  "eu-central-1",
  "eu-north-1",
  "ap-south-1",
  "ap-northeast-1",
  "ap-northeast-2",
  "ap-northeast-3",
  "ap-southeast-1",
  "ap-southeast-2",
];

// What a credentialed AWS assessment can cover. The keys are the server's (pacu_run.go);
// ran is what the goal tells the agents the server did and where the output is.
const AWS_CHECKS = [
  {
    key: "identity",
    label: "Identity and access",
    hint: "IAM, Identity Center, privilege-escalation paths, and what AWS reports as shared outside the account. Pacu and IAM Access Analyzer.",
    ran: "Pacu's IAM and Identity Center enumeration and privilege-escalation path analysis (one log per step), and the account's own IAM Access Analyzer findings (access-analyzer folder, one JSON file per analyzer)",
  },
  {
    key: "resources",
    label: "Workloads and exposure",
    hint: "What is running and reachable, role trusts, and secrets left in configuration. Pacu and CloudFox. CloudFox reads every region enabled in the account.",
    ran: "Pacu's workload, DNS and detection-service enumeration (one log per step), and CloudFox all-checks (cloudfox folder: tables and loot files)",
  },
  {
    key: "posture",
    label: "Configuration posture",
    hint: "Settings checked against the CIS and other benchmarks. Prowler. About 10 minutes for a large account.",
    ran: "Prowler's posture checks (prowler folder: json-ocsf, csv, html)",
  },
  {
    key: "kubernetes",
    label: "Kubernetes (EKS)",
    hint: "Checks inside each EKS cluster. Each cluster must give the assessment role a read-only access entry and be reachable from this instance.",
    ran: "Prowler's Kubernetes checks inside each EKS cluster (kubernetes folder, one folder per cluster)",
  },
];

export default function CloudAssessmentPage() {
  const router = useRouter();

  const [name, setName] = React.useState("");
  const [accounts, setAccounts] = React.useState("");
  const [regions, setRegions] = React.useState<string[]>(["us-east-1"]);
  const [credentialed, setCredentialed] = React.useState(true);
  const [serverPacu, setServerPacu] = React.useState(true);
  const [checks, setChecks] = React.useState<string[]>(AWS_CHECKS.map((c) => c.key));
  const [external, setExternal] = React.useState(true);
  const [provider, setProvider] = React.useState<"aws" | "azure">("aws");
  const [accessKeyId, setAccessKeyId] = React.useState("");
  const [secretKey, setSecretKey] = React.useState("");
  const [sessionToken, setSessionToken] = React.useState("");
  const [submitting, setSubmitting] = React.useState(false);
  const [setupScript, setSetupScript] = React.useState("");
  // Role access: the server assumes a role the customer creates from a Launch Stack link.
  // Only offered when the instance has its own AWS identity configured.
  const [roleAccess, setRoleAccess] = React.useState(false);
  const [useRole, setUseRole] = React.useState(false);
  const [launchUrls, setLaunchUrls] = React.useState<Record<string, string>>({});
  const [verified, setVerified] = React.useState<Record<string, string>>({});
  // Whole organization: accounts listed through the management account's role. Their roles
  // come from a StackSet, so verify and launch pass the management account along.
  const [orgMgmt, setOrgMgmt] = React.useState("");
  const [org, setOrg] = React.useState<{
    management: string;
    accounts: { id: string; name: string }[];
    launchUrl: string;
  } | null>(null);
  const [orgBusy, setOrgBusy] = React.useState(false);
  const [orgError, setOrgError] = React.useState("");

  const validAccounts = parseList(accounts).filter((id) => /^\d{12}$/.test(id));
  const accountKey = validAccounts.join(",");
  const firstRegion = regions[0] ?? "";

  React.useEffect(() => {
    api
      .awsAccess()
      .then((r) => {
        setRoleAccess(r.enabled === true);
        setUseRole(r.enabled === true);
      })
      .catch(() => setRoleAccess(false));
  }, []);

  // Links are fetched ahead of the click: the external ID in each is issued by the server.
  React.useEffect(() => {
    if (!roleAccess) return;
    let cancelled = false;
    for (const id of accountKey.split(",").filter(Boolean)) {
      api
        .awsAccess(id, firstRegion)
        .then((r) => {
          const url = r.launch_url;
          if (!cancelled && url) setLaunchUrls((prev) => ({ ...prev, [id]: url }));
        })
        .catch(() => undefined);
    }
    return () => {
      cancelled = true;
    };
  }, [roleAccess, accountKey, firstRegion]);

  async function verify(id: string) {
    setVerified((prev) => ({ ...prev, [id]: "checking" }));
    try {
      await api.verifyAwsAccess(id, org?.management);
      setVerified((prev) => ({ ...prev, [id]: "ok" }));
    } catch (e) {
      setVerified((prev) => ({ ...prev, [id]: String(e) }));
    }
  }

  async function findOrg() {
    setOrgBusy(true);
    setOrgError("");
    try {
      const r = await api.awsOrg(orgMgmt.trim(), firstRegion);
      setOrg({ management: r.management_account, accounts: r.accounts ?? [], launchUrl: r.launch_url });
    } catch (e) {
      setOrg(null);
      setOrgError(String(e));
    } finally {
      setOrgBusy(false);
    }
  }

  // The account list above stays the single source of scope; ticking an account edits it.
  function toggleAccount(id: string, on: boolean) {
    const ids = parseList(accounts).filter((x) => x !== id);
    if (on) ids.push(id);
    setAccounts(ids.join("\n"));
  }

  // Loaded up front so the copy buttons can write to the clipboard inside the click.
  React.useEffect(() => {
    fetch("/aws-assessment-access.sh")
      .then((r) => (r.ok ? r.text() : ""))
      .then(setSetupScript)
      .catch(() => setSetupScript(""));
  }, []);

  function parseList(s: string): string[] {
    return s
      .split(/[\n,]/)
      .map((x) => x.trim())
      .filter(Boolean);
  }

  // setupCommand wraps the setup script as one pasteable command. With exactly one
  // in-scope account, the script refuses to run against any other account.
  function setupCommand(action: "create" | "delete"): string {
    if (!setupScript) return "";
    const ids = parseList(accounts);
    const account = ids.length === 1 && /^\d{12}$/.test(ids[0]) ? ` --account ${ids[0]}` : "";
    return `bash -s -- ${action}${account} <<'BARTEX_SETUP'\n${setupScript.trimEnd()}\nBARTEX_SETUP\n`;
  }

  function buildGoal(accountIds: string[], regionList: string[]): string {
    const scope = accountIds.join(", ");
    const regionLine = regionList.join(", ");
    const lines = [
      `Perform an AUTHORIZED, read-only AWS cloud security assessment of account(s): ${scope}. Regions: ${regionLine}.`,
      "",
    ];
    if (external) {
      lines.push(
        "External / anonymous: enumerate publicly exposed resources for the in-scope accounts (S3 buckets, public services, exposed endpoints) and confirm each exposure anonymously before reporting it.",
      );
    }
    if (credentialed && serverPacu) {
      const ran = AWS_CHECKS.filter((c) => checks.includes(c.key)).map((c) => `- ${c.ran}`);
      lines.push(
        "Credentialed read: before this task's agents started, the server ran these read-only, with this task's credentials (domain=aws):",
        ...ran,
        "The run has finished. Its output is in the task directory under cloud-recon/pacu (../cloud-recon/pacu from an intent's working directory), one folder per account ID. Do not run these tools again. Triage that output: confirm each issue against the account, rank it, and review by hand only what the tools do not cover. A step whose log ends with a line starting [bartex] FAILED did not complete: say so, and do not treat that area as clean.",
      );
    } else if (credentialed) {
      lines.push(
        "Credentialed read: using the scoped read-only keys in this task's credentials (domain=aws), run a CSPM-style posture review across IAM, network, logging, encryption and public-access settings, and drive Pacu headlessly for read-only enumeration (whoami / enum modules) and IAM privilege-escalation PATH ANALYSIS only (iam__privesc_scan — no changes).",
      );
    }
    lines.push(
      "",
      REPORT_FIELDS_LINE,
      "",
      "Read-only always: never Put/Create/Delete/Update/Attach, never AssumeRole into another account, never exfiltrate data, and enumerate only within the named account IDs. Report confirmed public exposure and high-risk misconfigurations with evidence.",
    );
    return lines.join("\n");
  }

  async function launch() {
    const accountIds = parseList(accounts);
    // In the order of AWS_REGIONS, whatever order they were ticked in.
    const regionList = AWS_REGIONS.filter((r) => regions.includes(r));
    if (regionList.length === 0) {
      toast.error("Select at least one region");
      return;
    }

    // The server refuses a goal that names no target, and the account IDs are the target.
    if (accountIds.length === 0 || accountIds.length !== validAccounts.length) {
      toast.error("Enter the 12-digit ID of every in-scope AWS account");
      return;
    }
    if (!external && !credentialed) {
      toast.error("Choose something to assess: external exposure, a credentialed read, or both");
      return;
    }
    if (credentialed && serverPacu && checks.length === 0) {
      toast.error("Choose at least one area for the credentialed read");
      return;
    }
    const viaRole = credentialed && useRole;
    if (credentialed && !viaRole && (!accessKeyId.trim() || !secretKey.trim())) {
      toast.error("Credentialed assessment needs an access key ID and secret access key");
      return;
    }

    const credentials: TaskCredentialInput[] = [];
    if (credentialed && !viaRole) {
      const noteParts = ["AWS read-only, scoped"];
      if (accountIds.length) noteParts.push(`accounts=${accountIds.join(" ")}`);
      if (regionList.length) noteParts.push(`regions=${regionList.join(" ")}`);
      if (sessionToken.trim()) noteParts.push(`aws_session_token=${sessionToken.trim()}`);
      credentials.push({
        domain: "aws",
        username: accessKeyId.trim(),
        password: secretKey.trim(),
        note: noteParts.join("; "),
      });
    }

    const assessmentName = name.trim() || `AWS cloud assessment${accountIds.length ? ` — ${accountIds[0]}` : ""}`;
    setSubmitting(true);
    try {
      const task = await api.createTask({
        name: assessmentName,
        description: `Read-only AWS cloud assessment of account(s): ${accountIds.join(", ") || "operator-authorized account"}`,
        goal: buildGoal(accountIds, regionList),
        credentials,
        awsRoleAccounts: viaRole ? accountIds : [],
        awsOrgManagement: viaRole ? org?.management : undefined,
        pacuRun:
          credentialed && serverPacu
            ? {
                regions: regionList,
                accounts: accountIds,
                checks: AWS_CHECKS.map((c) => c.key).filter((k) => checks.includes(k)),
              }
            : undefined,
      });
      toast.success("Cloud assessment task created");
      router.push(`/function/tasks/detail?id=${encodeURIComponent(task.id)}`);
    } catch (e) {
      toast.error(`Failed to create task: ${String(e)}`);
    } finally {
      setSubmitting(false);
    }
  }

  const header = (
    <>
      <div>
        <h1 className="flex items-center gap-2 text-xl font-semibold">
          <CloudIcon className="size-5" /> Cloud Assessment
        </h1>
        <p className="text-sm text-muted-foreground">
          Launch an authorized, read-only assessment of AWS or Azure. External exposure is enumerated anonymously; with
          read-only access the server also runs the posture and privilege-path tools itself, and the task's agents
          triage what they find.
        </p>
      </div>
      <div className="flex gap-2">
        <Button size="sm" variant={provider === "aws" ? "default" : "outline"} onClick={() => setProvider("aws")}>
          AWS
        </Button>
        <Button size="sm" variant={provider === "azure" ? "default" : "outline"} onClick={() => setProvider("azure")}>
          Azure
        </Button>
      </div>
    </>
  );

  if (provider === "azure") {
    return (
      <div className="mx-auto flex w-full max-w-2xl flex-col gap-4 p-4">
        {header}
        <AzureAssessment />
      </div>
    );
  }

  return (
    <div className="mx-auto flex w-full max-w-2xl flex-col gap-4 p-4">
      {header}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Scope</CardTitle>
          <CardDescription>Only the named accounts are assessed. Keep this exact.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <div className="grid gap-2">
            <Label>Assessment name</Label>
            <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme AWS — prod" />
          </div>
          <div className="grid gap-2">
            <Label>In-scope AWS account IDs (one per line or comma-separated)</Label>
            <Textarea
              className="font-mono text-xs"
              rows={3}
              value={accounts}
              onChange={(e) => setAccounts(e.target.value)}
              placeholder={"123456789012\n210987654321"}
            />
          </div>
          <div className="grid gap-2">
            <div className="flex items-center justify-between">
              <Label>Regions</Label>
              <div className="flex gap-1">
                <Button size="sm" variant="ghost" onClick={() => setRegions(AWS_REGIONS)}>
                  All
                </Button>
                <Button size="sm" variant="ghost" onClick={() => setRegions([])}>
                  None
                </Button>
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
              {AWS_REGIONS.map((r) => (
                <Label key={r} className="font-mono font-normal text-xs">
                  <Checkbox
                    checked={regions.includes(r)}
                    onCheckedChange={(on) =>
                      setRegions((prev) => (on === true ? [...prev, r] : prev.filter((x) => x !== r)))
                    }
                  />
                  {r}
                </Label>
              ))}
            </div>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <KeyRoundIcon className="size-4" /> Credentialed read
          </CardTitle>
          <CardDescription>Read-only access for the tools below. Leave off for external-only.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <div className="flex items-center justify-between rounded-md border p-3">
            <div className="space-y-0.5">
              <Label>Use scoped read-only credentials</Label>
              <p className="text-xs text-muted-foreground">Off = external / anonymous enumeration only.</p>
            </div>
            <Switch checked={credentialed} onCheckedChange={setCredentialed} />
          </div>
          <div className="flex items-center justify-between rounded-md border p-3">
            <div className="space-y-0.5">
              <Label>External exposure</Label>
              <p className="text-xs text-muted-foreground">
                Agents look for publicly exposed resources without credentials and confirm each one anonymously.
              </p>
            </div>
            <Switch checked={external} onCheckedChange={setExternal} />
          </div>
          {credentialed ? (
            <div className="flex items-center justify-between rounded-md border p-3">
              <div className="space-y-0.5">
                <Label>Run the tools on the server</Label>
                <p className="text-xs text-muted-foreground">
                  Runs the read-only tools directly, with no agent or LLM, and agents triage the output. Off = an agent
                  drives Pacu.
                </p>
              </div>
              <Switch checked={serverPacu} onCheckedChange={setServerPacu} />
            </div>
          ) : null}
          {credentialed && serverPacu ? (
            <div className="space-y-3 rounded-md border p-3">
              <div className="flex items-center justify-between">
                <Label>What to assess</Label>
                <div className="flex gap-1">
                  <Button size="sm" variant="ghost" onClick={() => setChecks(AWS_CHECKS.map((c) => c.key))}>
                    All
                  </Button>
                  <Button size="sm" variant="ghost" onClick={() => setChecks([])}>
                    None
                  </Button>
                </div>
              </div>
              {AWS_CHECKS.map((c) => (
                <div key={c.key} className="flex items-start gap-2">
                  <Checkbox
                    id={`check-${c.key}`}
                    className="mt-0.5"
                    checked={checks.includes(c.key)}
                    onCheckedChange={(on) =>
                      setChecks((prev) => (on === true ? [...prev, c.key] : prev.filter((x) => x !== c.key)))
                    }
                  />
                  <div className="space-y-0.5">
                    <Label htmlFor={`check-${c.key}`}>{c.label}</Label>
                    <p className="text-xs text-muted-foreground">{c.hint}</p>
                  </div>
                </div>
              ))}
            </div>
          ) : null}
          {credentialed && roleAccess ? (
            <div className="flex gap-2">
              <Button size="sm" variant={useRole ? "default" : "outline"} onClick={() => setUseRole(true)}>
                One-click role
              </Button>
              <Button size="sm" variant={useRole ? "outline" : "default"} onClick={() => setUseRole(false)}>
                Access keys
              </Button>
            </div>
          ) : null}
          {credentialed && useRole ? (
            <div className="space-y-3">
              <p className="text-xs text-muted-foreground">
                For each account: sign in to it in the AWS console, open Launch Stack and create the stack. It adds a
                read-only role that only this BARTEX instance can assume. Delete the stack to remove the access.
              </p>
              <div className="space-y-2 rounded-md border p-3">
                <Label>Whole organization</Label>
                <p className="text-xs text-muted-foreground">
                  Create the role in the management account first: enter its ID in the scope above and use Launch Stack.
                  Then find the organization's accounts here, launch the StackSet to add the role to every member
                  account, and tick the accounts to assess (up to 50 per task).
                </p>
                <div className="flex gap-2">
                  <Input
                    className="font-mono text-xs"
                    value={orgMgmt}
                    onChange={(e) => setOrgMgmt(e.target.value)}
                    placeholder="Management account ID"
                  />
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={orgBusy || !/^\d{12}$/.test(orgMgmt.trim())}
                    onClick={() => void findOrg()}
                  >
                    {orgBusy ? "Finding…" : "Find accounts"}
                  </Button>
                </div>
                {orgError ? <p className="break-words text-xs text-destructive">{orgError}</p> : null}
                {org ? (
                  <>
                    <div className="flex flex-wrap items-center gap-2">
                      <Button asChild size="sm" variant="outline">
                        <a href={org.launchUrl} target="_blank" rel="noreferrer">
                          <ExternalLinkIcon /> Launch StackSet
                        </a>
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => setAccounts(org.accounts.map((a) => a.id).join("\n"))}
                      >
                        All
                      </Button>
                      <Button size="sm" variant="ghost" onClick={() => setAccounts("")}>
                        None
                      </Button>
                      <span className="text-xs text-muted-foreground">{org.accounts.length} active accounts</span>
                    </div>
                    <div className="grid gap-2 sm:grid-cols-2">
                      {org.accounts.map((a) => (
                        <Label key={a.id} className="font-normal text-xs">
                          <Checkbox
                            checked={validAccounts.includes(a.id)}
                            onCheckedChange={(on) => toggleAccount(a.id, on === true)}
                          />
                          <span className="font-mono">{a.id}</span>
                          <span className="truncate text-muted-foreground">{a.name}</span>
                        </Label>
                      ))}
                    </div>
                  </>
                ) : null}
              </div>
              {validAccounts.length === 0 ? (
                <p className="text-xs text-muted-foreground">Enter the in-scope account IDs above.</p>
              ) : null}
              {validAccounts.map((id) => (
                <div key={id} className="flex flex-wrap items-center gap-2 rounded-md border p-3">
                  <code className="text-xs">{id}</code>
                  {launchUrls[id] ? (
                    <Button asChild size="sm" variant="outline">
                      <a href={launchUrls[id]} target="_blank" rel="noreferrer">
                        <ExternalLinkIcon /> Launch Stack
                      </a>
                    </Button>
                  ) : null}
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={verified[id] === "checking"}
                    onClick={() => void verify(id)}
                  >
                    {verified[id] === "checking" ? "Checking…" : "Verify"}
                  </Button>
                  {verified[id] === "ok" ? (
                    <span className="flex items-center gap-1 text-xs">
                      <ShieldCheckIcon className="size-3.5" /> Role works
                    </span>
                  ) : null}
                  {verified[id] && verified[id] !== "ok" && verified[id] !== "checking" ? (
                    <span className="w-full break-words text-xs text-destructive">{verified[id]}</span>
                  ) : null}
                </div>
              ))}
            </div>
          ) : null}
          {credentialed && !useRole ? (
            <>
              <div className="space-y-2 rounded-md border p-3">
                <Label>No keys yet?</Label>
                <p className="text-xs text-muted-foreground">
                  Copy the setup command and paste it into AWS CloudShell in the account to assess. It creates a
                  read-only IAM user that expires after 7 days and prints the keys to enter below. Run the removal
                  command when the assessment is done.
                </p>
                <div className="flex flex-wrap gap-2">
                  <CopyButton
                    text={setupCommand("create")}
                    label="Copy setup command"
                    successMessage="Setup command copied"
                  />
                  <Button asChild size="sm" variant="outline">
                    <a href="https://console.aws.amazon.com/cloudshell/home" target="_blank" rel="noreferrer">
                      <ExternalLinkIcon /> Open CloudShell
                    </a>
                  </Button>
                  <CopyButton
                    text={setupCommand("delete")}
                    label="Copy removal command"
                    successMessage="Removal command copied"
                    variant="ghost"
                  />
                </div>
              </div>
              <div className="grid gap-2">
                <Label>Access key ID</Label>
                <Input
                  value={accessKeyId}
                  onChange={(e) => setAccessKeyId(e.target.value)}
                  placeholder="AKIA…"
                  autoComplete="off"
                />
              </div>
              <div className="grid gap-2">
                <Label>Secret access key</Label>
                <Input
                  type="password"
                  value={secretKey}
                  onChange={(e) => setSecretKey(e.target.value)}
                  placeholder="••••••••"
                  autoComplete="off"
                />
              </div>
              <div className="grid gap-2">
                <Label>Session token (optional)</Label>
                <Textarea
                  className="font-mono text-xs"
                  rows={2}
                  value={sessionToken}
                  onChange={(e) => setSessionToken(e.target.value)}
                  placeholder="For temporary STS credentials"
                />
              </div>
              <p className="flex items-start gap-1.5 text-xs text-muted-foreground">
                <ShieldCheckIcon className="mt-0.5 size-3.5 shrink-0" />
                Use keys scoped to read-only (e.g. the AWS managed <code>SecurityAudit</code> /{" "}
                <code>ViewOnlyAccess</code>
                policies). The assessment never writes, deletes, or assumes roles into other accounts.
              </p>
            </>
          ) : null}
        </CardContent>
      </Card>

      <div className="flex justify-end gap-2">
        <Button onClick={() => void launch()} disabled={submitting}>
          {submitting ? "Creating…" : "Launch assessment"}
        </Button>
      </div>
    </div>
  );
}
