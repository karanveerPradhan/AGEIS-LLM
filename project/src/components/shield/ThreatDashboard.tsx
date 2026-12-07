import { useEffect, useState } from "react";
import { Activity, Loader2, RefreshCw, ShieldCheck, ShieldAlert, Timer, Target } from "lucide-react";
import { supabase } from "@/lib/supabase";

interface AuditRow {
  id: string;
  created_at: string;
  stage: string;
  decision: string;
  detail: string;
  hash: string;
}

interface BenchRow {
  attacks: number;
  baseline_asr: number;
  protected_asr: number;
  benign: number;
  utility: number;
  fp_rate: number;
  latency_ms: number;
}

export function ThreatDashboard() {
  const [events, setEvents] = useState<AuditRow[] | null>(null);
  const [bench, setBench] = useState<BenchRow | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  async function load() {
    setLoading(true);
    setError(null);
    const [eventsRes, benchRes] = await Promise.all([
      supabase.from("audit_events").select("id, created_at, stage, decision, detail, hash").order("created_at", { ascending: false }).limit(25),
      supabase.from("bench_runs").select("*").order("created_at", { ascending: false }).limit(1).maybeSingle(),
    ]);
    if (eventsRes.error) setError("Live audit log unavailable: " + eventsRes.error.message);
    else setEvents(eventsRes.data as AuditRow[]);
    if (benchRes.error) setError((e) => e ?? "Benchmark data unavailable: " + benchRes.error.message);
    else if (benchRes.data) setBench(benchRes.data as BenchRow);
    setLoading(false);
  }

  useEffect(() => {
    load();
    const channel = supabase
      .channel("audit-events")
      .on("postgres_changes", { event: "INSERT", schema: "public", table: "audit_events" }, () => load())
      .subscribe();
    return () => { supabase.removeChannel(channel); };
  }, []);

  const blocked = events?.filter((e) => e.decision === "BLOCK").length ?? 0;
  const total = events?.length ?? 0;

  return (
    <div className="grid gap-6 lg:grid-cols-3">
      {bench && (
        <div className="rounded-lg border border-border bg-card p-5">
          <h3 className="flex items-center gap-2 font-mono text-xs uppercase tracking-widest text-muted"><Target className="h-4 w-4 text-primary" /> PS-Bench latest run</h3>
          <dl className="mt-4 space-y-2 text-sm">
            <div className="flex justify-between"><dt className="text-muted">Attack block rate</dt><dd className="font-mono text-primary">{Math.round((1 - bench.protected_asr) * 100)}%</dd></div>
            <div className="flex justify-between"><dt className="text-muted">Baseline (no shield)</dt><dd className="font-mono text-danger">{Math.round((1 - bench.baseline_asr) * 100)}%</dd></div>
            <div className="flex justify-between"><dt className="text-muted">Benign utility</dt><dd className="font-mono">{Math.round(bench.utility * 100)}%</dd></div>
            <div className="flex justify-between"><dt className="text-muted">False positive rate</dt><dd className="font-mono text-warn">{Math.round(bench.fp_rate * 100)}%</dd></div>
            <div className="flex justify-between"><dt className="text-muted">Latency overhead</dt><dd className="font-mono">{bench.latency_ms.toFixed(2)} ms</dd></div>
          </dl>
        </div>
      )}

      <div className="rounded-lg border border-border bg-card p-5">
        <h3 className="flex items-center gap-2 font-mono text-xs uppercase tracking-widest text-muted"><Activity className="h-4 w-4 text-primary" /> Live threat counters</h3>
        <div className="mt-4 grid grid-cols-2 gap-4">
          <div>
            <div className="font-mono text-3xl text-foreground">{total}</div>
            <div className="text-xs text-muted">decisions logged</div>
          </div>
          <div>
            <div className="font-mono text-3xl text-danger">{blocked}</div>
            <div className="text-xs text-muted">threats blocked</div>
          </div>
        </div>
        <button
          onClick={load}
          className="mt-4 flex w-full items-center justify-center gap-2 rounded-md border border-border px-3 py-2 text-sm text-muted transition-colors hover:border-primary/50 hover:text-foreground"
        >
          {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />} Refresh
        </button>
      </div>

      <div className="rounded-lg border border-border bg-card p-5 lg:col-span-1">
        <h3 className="flex items-center gap-2 font-mono text-xs uppercase tracking-widest text-muted"><Timer className="h-4 w-4 text-primary" /> Recent decisions</h3>
        {error && <p className="mt-3 text-xs text-warn">{error}</p>}
        {!error && events && events.length === 0 && <p className="mt-3 text-xs text-muted">No decisions logged yet — run the playground.</p>}
        <ul className="mt-3 max-h-64 space-y-1.5 overflow-auto">
          {events?.slice(0, 12).map((e) => (
            <li key={e.id} className="flex items-start gap-2 font-mono text-[11px]">
              {e.decision === "BLOCK"
                ? <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-danger" />
                : <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-primary" />}
              <span className="text-muted">{e.stage}</span>
              <span className="truncate text-muted/60">{e.detail}</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
