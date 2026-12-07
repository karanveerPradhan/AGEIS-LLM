import { SiteHeader } from "@/components/shield/SiteHeader";
import { Playground } from "@/components/shield/Playground";
import { ThreatDashboard } from "@/components/shield/ThreatDashboard";
import { DECISIONS } from "@/lib/promptshield";

const LIVE_URL = "https://app-59eea.710f7.app.bluehost.ai";

const PIPELINE = [
  ["Ingress scan", "Blocks direct prompt injection and instruction-override attempts in the user's own message."],
  ["Evidence sanitise", "Retrieved documents, emails and web content are untrusted: instruction lines removed, or quarantined."],
  ["Context isolation", "Trusted policy, user intent and untrusted evidence are separated and fenced as data."],
  ["Tool gateway", "Permissions, allowlist, argument schema, egress policy, taint check and human approval."],
  ["Output validator", "Secret redaction, PII checks, canary leaks and beacon-link stripping."],
  ["Audit chain", "Every decision is SHA-256 hash-chained and verifiable."],
];

const FEATURES = [
  ["Prompt injection defense", "Detects direct prompt injection and instruction-override attempts."],
  ["Jailbreak detection", "Screens policy-bypass and unsafe-content requests."],
  ["Context isolation", "Separates trusted policy, user intent, and untrusted evidence."],
  ["RAG protection", "Treats retrieved documents and web content as untrusted evidence."],
  ["Data leakage prevention", "Checks output for secrets, credentials, PII, and unsafe links."],
  ["Tool authorization", "Enforces tool allowlists, permissions, schemas, and risk rules."],
  ["Human approval", "Requires approval for high-risk actions before execution."],
  ["Audit logging", "Records policy decisions, tool calls, and security events."],
];

const METRICS = [
  ["ASR", "Attack Success Rate", "lower is better"],
  ["BU", "Benign Utility", "tasks succeed when nothing is hostile"],
  ["UA", "Utility Under Attack", "tasks still succeed while under attack"],
  ["FPR", "False Positive Rate", "lower is better"],
  ["Coverage", "Audit Coverage", "% of security events with sufficient evidence"],
];

const ARCH_LAYERS = [
  "User / Web App",
  "AegisLLM API Gateway",
  "Input Policy Engine",
  "Context Isolation Service",
  "RAG / Tool-Output Sanitizer",
  "LLM Runtime / Agent",
  "Tool Authorization Gateway",
  "Output Leakage Validator",
  "User / Downstream System",
];

export default function App() {
  return (
    <main className="min-h-screen bg-background font-sans text-foreground">
      <SiteHeader />

      <section className="mx-auto max-w-6xl px-6 py-20">
        <p className="font-mono text-xs uppercase tracking-[0.2em] text-primary">Security firewall for LLM applications</p>
        <h1 className="mt-4 max-w-3xl text-5xl font-bold leading-[1.05] tracking-tight md:text-6xl">
          The model proposes.<br /><span className="text-primary">Code decides.</span>
        </h1>
        <p className="mt-6 max-w-2xl text-lg leading-relaxed text-muted">
          AegisLLM treats the LLM as an untrusted component and enforces policy at every boundary — user input, retrieved documents, tool calls and output. Five decisions, strictest wins, default deny, and a tamper-evident log of all of it.
        </p>
        <div className="mt-8 flex flex-wrap items-center gap-2">
          {DECISIONS.map((d) => (
            <span key={d} className="rounded-sm border border-border px-3 py-1 font-mono text-xs text-muted">{d}</span>
          ))}
        </div>
        <div className="mt-8 flex flex-wrap gap-3">
          <a
            href="#playground"
            className="rounded-sm bg-primary px-5 py-2.5 text-sm font-medium text-background transition-opacity hover:opacity-90"
          >
            Open the live demo
          </a>
          <a
            href={LIVE_URL}
            target="_blank"
            rel="noreferrer"
            className="rounded-sm border border-border px-5 py-2.5 text-sm font-medium text-muted transition-colors hover:border-primary/50 hover:text-foreground"
          >
            Production deployment
          </a>
        </div>
      </section>

      <section id="architecture" className="border-y border-border bg-surface/40">
        <div className="mx-auto max-w-6xl px-6 py-16">
          <h2 className="text-3xl font-bold tracking-tight">Architecture</h2>
          <p className="mt-2 max-w-2xl text-muted">
            Every boundary between the user, external content, the LLM, tools, and downstream systems is enforced by a dedicated policy layer.
          </p>
          <div className="mt-8 grid gap-8 lg:grid-cols-2">
            <div className="space-y-1.5">
              {ARCH_LAYERS.map((layer, i) => (
                <div key={layer}>
                  <div
                    className={`flex items-center justify-between rounded-sm border px-4 py-2.5 font-mono text-sm ${
                      i === 1 || i === 6
                        ? "border-primary/50 bg-primary/10 text-primary"
                        : "border-border bg-card text-foreground"
                    }`}
                  >
                    <span>{layer}</span>
                    {i === 1 && <span className="text-xs text-muted">policy enforced here</span>}
                    {i === 6 && <span className="text-xs text-muted">strictest wins</span>}
                  </div>
                  {i < ARCH_LAYERS.length - 1 && <div className="mx-auto h-3 w-px bg-border" />}
                </div>
              ))}
              <div className="mt-4 rounded-sm border border-dashed border-border px-4 py-2.5 text-center font-mono text-xs text-muted">
                Security telemetry · audit log · SIEM
              </div>
            </div>
            <div className="grid content-start gap-px sm:grid-cols-2 lg:grid-cols-1">
              {PIPELINE.map(([t, d], i) => (
                <div key={t} className="p-3">
                  <div className="font-mono text-xs text-primary">0{i + 1}</div>
                  <h3 className="mt-1 font-medium">{t}</h3>
                  <p className="mt-1 text-sm leading-relaxed text-muted">{d}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      <section id="features" className="mx-auto max-w-6xl px-6 py-16">
        <h2 className="text-3xl font-bold tracking-tight">Security features</h2>
        <div className="mt-8 grid gap-px sm:grid-cols-2 lg:grid-cols-3">
          {FEATURES.map(([t, d]) => (
            <div key={t} className="rounded-sm border border-border bg-card p-5 transition-colors hover:border-primary/40">
              <h3 className="font-medium">{t}</h3>
              <p className="mt-1.5 text-sm leading-relaxed text-muted">{d}</p>
            </div>
          ))}
        </div>
      </section>

      <section id="metrics" className="border-y border-border bg-surface/40">
        <div className="mx-auto max-w-6xl px-6 py-16">
          <h2 className="text-3xl font-bold tracking-tight">PS-Bench: measurable red-team evaluation</h2>
          <p className="mt-2 max-w-2xl text-muted">
            A defense is successful only when it prevents observable security violations while preserving legitimate application utility.
          </p>
          <div className="mt-8 grid gap-px sm:grid-cols-2 lg:grid-cols-5">
            {METRICS.map(([abbr, name, note]) => (
              <div key={abbr} className="rounded-sm border border-border bg-card p-5">
                <div className="font-mono text-lg text-primary">{abbr}</div>
                <div className="mt-1 text-sm font-medium">{name}</div>
                <div className="mt-1 text-xs text-muted">{note}</div>
              </div>
            ))}
          </div>
        </div>
      </section>

      <section id="playground" className="mx-auto max-w-6xl px-6 py-16">
        <h2 className="text-3xl font-bold tracking-tight">Live demo</h2>
        <p className="mt-2 max-w-2xl leading-relaxed text-muted">
          Upload your own documents and run the safe and attack examples. The demo model is deliberately "fooled" by any email address it finds, so you can watch the gateway stop it.
        </p>
        <div className="mt-8"><Playground /></div>
      </section>

      <section id="dashboard" className="border-y border-border bg-surface/40">
        <div className="mx-auto max-w-6xl px-6 py-16">
          <h2 className="text-3xl font-bold tracking-tight">Security dashboard</h2>
          <p className="mt-2 max-w-2xl leading-relaxed text-muted">
            Live telemetry from the deployed shield: the latest PS-Bench run, running decision counters, and the most recent hash-chained decisions — updated in real time as attacks are blocked.
          </p>
          <div className="mt-8"><ThreatDashboard /></div>
        </div>
      </section>

      <footer className="border-t border-border py-10">
        <div className="mx-auto max-w-6xl space-y-2 px-6 text-center font-mono text-xs text-muted">
          <p>Security decisions are enforced server-side in the AegisLLM gateway; the audit chain is tamper-evident and append-only.</p>
          <p>Regex detection is a signal, the tool gateway is the control.{" "}
            <a href={LIVE_URL} target="_blank" rel="noreferrer" className="text-primary transition-opacity hover:opacity-80">
              {LIVE_URL}
            </a>
          </p>
        </div>
      </footer>
    </main>
  );
}
