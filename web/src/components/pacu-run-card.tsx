"use client";

import * as React from "react";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { PacuRunProgress } from "@/lib/types";

// PacuRunCard shows one of the task's server-side cloud runs, Pacu for AWS or the Azure
// run: how many accounts (or the tenant) are done and, for each, the step it is on and
// how many steps failed. It renders nothing for a task that has no such run, and stops
// polling once the run has finished.
export function PacuRunCard({ taskId, kind = "pacu" }: { taskId: string; kind?: "pacu" | "azure" }) {
  const azure = kind === "azure";
  const [run, setRun] = React.useState<PacuRunProgress | null>(null);
  const finished = Boolean(run?.finished_at);

  React.useEffect(() => {
    if (finished) return;
    const load = () => (azure ? api.taskAzureRun(taskId) : api.taskPacuRun(taskId)).then(setRun).catch(() => undefined); // 404: no such run for this task
    void load();
    return setVisibleInterval(load, 5000);
  }, [taskId, finished, azure]);

  if (!run) return null;

  const accounts = run.accounts ?? [];
  const done = accounts.filter((a) => a.done).length;
  const failed = accounts.reduce((n, a) => n + a.failed, 0);
  const steps = accounts.reduce((n, a) => n + (a.done ? run.steps_per_account : a.steps), 0);
  const pct = Math.round((100 * steps) / Math.max(1, run.credentials * run.steps_per_account));
  // A credential that stops early (out of scope, honeytoken) never reaches "done".
  const stopped = finished ? run.credentials - done : 0;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{azure ? "Azure run" : "Pacu run"}</CardTitle>
        <CardDescription>
          {finished ? "Finished" : "Running"}: {done} of {run.credentials} {azure ? "tenants" : "accounts"} done
          {failed > 0 ? `, ${failed} failed steps` : ""}
          {stopped > 0 ? `, ${stopped} stopped early` : ""}. Output is in the task's cloud-recon/
          {kind} folder.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <Progress value={finished ? 100 : pct} />
        <div className="grid gap-x-6 gap-y-1 text-xs sm:grid-cols-2">
          {accounts.map((a) => (
            <div key={a.account} className="flex items-center justify-between gap-2">
              <code>{a.account}</code>
              <span className={a.failed > 0 ? "text-destructive" : "text-muted-foreground"}>
                {a.done ? "done" : `step ${a.steps} of ${run.steps_per_account}: ${a.last_step || "starting"}`}
                {a.failed > 0 ? ` (${a.failed} failed)` : ""}
              </span>
            </div>
          ))}
          {!finished && accounts.length < run.credentials ? (
            <div className="text-muted-foreground">{run.credentials - accounts.length} waiting to start</div>
          ) : null}
        </div>
      </CardContent>
    </Card>
  );
}
