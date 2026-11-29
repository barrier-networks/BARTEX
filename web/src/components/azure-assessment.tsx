"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import { ExternalLinkIcon, KeyRoundIcon, ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import type { AzureTenantAccess } from "@/lib/types";

const GUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

// AzureAssessment launches a read-only Azure assessment. This instance signs in to the
// customer tenant as its own application, so there is nothing secret to enter: the
// customer grants consent, assigns two reader roles, and the server runs the tools.
export function AzureAssessment() {
  const router = useRouter();
  const [enabled, setEnabled] = React.useState<boolean | null>(null);
  const [name, setName] = React.useState("");
  const [tenant, setTenant] = React.useState("");
  const [consentUrl, setConsentUrl] = React.useState("");
  const [access, setAccess] = React.useState<AzureTenantAccess | null>(null);
  const [selected, setSelected] = React.useState<string[]>([]);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  const [submitting, setSubmitting] = React.useState(false);

  const tenantId = tenant.trim().toLowerCase();
  const tenantOk = GUID.test(tenantId);

  React.useEffect(() => {
    api
      .azureAccess()
      .then((r) => setEnabled(r.enabled === true))
      .catch(() => setEnabled(false));
  }, []);

  // A change of tenant drops what was verified for the previous one.
  React.useEffect(() => {
    setAccess(null);
    setSelected([]);
    setError("");
    setConsentUrl("");
    if (!enabled || !tenantOk) return;
    let cancelled = false;
    api
      .azureAccess(tenantId)
      .then((r) => {
        if (!cancelled) setConsentUrl(r.consent_url ?? "");
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [enabled, tenantOk, tenantId]);

  async function verify() {
    setBusy(true);
    setError("");
    try {
      const r = await api.verifyAzureAccess(tenantId);
      setAccess(r);
      setSelected((r.subscriptions ?? []).map((s) => s.id));
    } catch (e) {
      setAccess(null);
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function launch() {
    if (!access || selected.length === 0) {
      toast.error("Verify access and select at least one subscription");
      return;
    }
    const goal = [
      `Perform an AUTHORIZED, read-only Azure cloud security assessment of tenant ${tenantId}, subscription(s): ${selected.join(", ")}.`,
      "",
      "1) External / anonymous: enumerate publicly exposed resources for the tenant (storage accounts and containers, app services, exposed endpoints) and confirm each exposure anonymously before reporting it.",
      "2) Credentialed read: before this task's agents started, the server ran Prowler's Azure and Entra ID posture checks and AzureHound's collection of the directory and role assignments, as this instance's read-only application. The run has finished. Its output is in the task directory under cloud-recon/azure (../cloud-recon/azure from an intent's working directory), in a folder named after the tenant ID: prowler/ holds the findings (json-ocsf, csv, html) and azurehound.json the directory graph. This task has no Azure credentials and must not ask for any. Triage that output: confirm and rank the failed checks, and work out privileged-access paths from the role assignments, application owners and service principal permissions.",
      "",
      "Read-only always: never create, change or delete anything, never exfiltrate data, and stay within the named tenant and subscriptions. Report confirmed public exposure and high-risk misconfigurations with evidence.",
    ].join("\n");
    setSubmitting(true);
    try {
      const task = await api.createTask({
        name: name.trim() || `Azure cloud assessment — ${access.tenant_name || tenantId}`,
        description: `Read-only Azure cloud assessment of tenant ${tenantId}`,
        goal,
        azureRun: { tenantId, subscriptions: selected },
      });
      toast.success("Cloud assessment task created");
      router.push(`/function/tasks/detail?id=${encodeURIComponent(task.id)}`);
    } catch (e) {
      toast.error(`Failed to create task: ${String(e)}`);
    } finally {
      setSubmitting(false);
    }
  }

  if (enabled === false) {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Azure access is not configured</CardTitle>
          <CardDescription>
            Set BARTEX_AZURE_CLIENT_ID and BARTEX_AZURE_CLIENT_SECRET on this instance. The script
            scripts/azure-assessment-app.sh creates the application they belong to.
          </CardDescription>
        </CardHeader>
      </Card>
    );
  }

  const subscriptions = access?.subscriptions ?? [];
  return (
    <>
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Scope</CardTitle>
          <CardDescription>Only the named tenant and the ticked subscriptions are assessed.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <div className="grid gap-2">
            <Label>Assessment name</Label>
            <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme Azure — prod" />
          </div>
          <div className="grid gap-2">
            <Label>Tenant ID</Label>
            <Input
              className="font-mono text-xs"
              value={tenant}
              onChange={(e) => setTenant(e.target.value)}
              placeholder="00000000-0000-0000-0000-000000000000"
            />
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <KeyRoundIcon className="size-4" /> Access
          </CardTitle>
          <CardDescription>
            Read-only, and nothing secret changes hands. Removing the BARTEX enterprise application from the tenant
            removes the access.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3 text-xs">
          <div className="space-y-2 rounded-md border p-3">
            <Label>1. Grant consent</Label>
            <p className="text-muted-foreground">
              A Global Administrator of the tenant opens this link and accepts. It adds this BARTEX instance to the
              tenant with permission to read the directory and its policies.
            </p>
            <Button asChild={Boolean(consentUrl)} size="sm" variant="outline" disabled={!consentUrl}>
              {consentUrl ? (
                <a href={consentUrl} target="_blank" rel="noreferrer">
                  <ExternalLinkIcon /> Grant consent
                </a>
              ) : (
                <span>Enter the tenant ID first</span>
              )}
            </Button>
          </div>
          <div className="space-y-2 rounded-md border p-3">
            <Label>2. Check access and assign the reader roles</Label>
            <p className="text-muted-foreground">
              Verify shows the two commands that give BARTEX the Reader and Security Reader roles on the tenant root
              management group, which covers every subscription. Run them in Azure Cloud Shell, then verify again to
              list the subscriptions.
            </p>
            <Button size="sm" variant="outline" disabled={busy || !tenantOk} onClick={() => void verify()}>
              {busy ? "Checking…" : "Verify"}
            </Button>
            {error ? <p className="break-words text-destructive">{error}</p> : null}
            {access ? (
              <>
                <p className="flex items-center gap-1">
                  <ShieldCheckIcon className="size-3.5" /> Signed in to {access.tenant_name || access.tenant_id}
                </p>
                {access.graph_error ? <p className="break-words text-destructive">{access.graph_error}</p> : null}
                {(access.role_commands ?? []).length > 0 ? (
                  <div className="flex flex-wrap gap-2">
                    <CopyButton
                      text={`${(access.role_commands ?? []).join("\n")}\n`}
                      label="Copy role commands"
                      successMessage="Role commands copied"
                    />
                    <Button asChild size="sm" variant="outline">
                      <a href="https://shell.azure.com" target="_blank" rel="noreferrer">
                        <ExternalLinkIcon /> Open Cloud Shell
                      </a>
                    </Button>
                  </div>
                ) : null}
              </>
            ) : null}
          </div>
          {access ? (
            <div className="space-y-2 rounded-md border p-3">
              <div className="flex flex-wrap items-center gap-2">
                <Label>3. Subscriptions to assess</Label>
                <Button size="sm" variant="ghost" onClick={() => setSelected(subscriptions.map((s) => s.id))}>
                  All
                </Button>
                <Button size="sm" variant="ghost" onClick={() => setSelected([])}>
                  None
                </Button>
              </div>
              {subscriptions.length === 0 ? (
                <p className="text-muted-foreground">
                  No subscriptions visible yet. Assign the reader roles, wait a minute and verify again.
                </p>
              ) : null}
              <div className="grid gap-2">
                {subscriptions.map((s) => (
                  <Label key={s.id} className="font-normal text-xs">
                    <Checkbox
                      checked={selected.includes(s.id)}
                      onCheckedChange={(on) =>
                        setSelected((prev) => (on === true ? [...prev, s.id] : prev.filter((x) => x !== s.id)))
                      }
                    />
                    <span className="font-mono">{s.id}</span>
                    <span className="truncate text-muted-foreground">{s.name}</span>
                  </Label>
                ))}
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>

      <div className="flex justify-end gap-2">
        <Button onClick={() => void launch()} disabled={submitting || !access || selected.length === 0}>
          {submitting ? "Creating…" : "Launch assessment"}
        </Button>
      </div>
    </>
  );
}
