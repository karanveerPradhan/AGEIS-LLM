import { ShieldCheck, ExternalLink } from "lucide-react";

const LIVE_URL = "https://app-59eea.710f7.app.bluehost.ai";

export function SiteHeader() {
  return (
    <header className="sticky top-0 z-20 border-b border-border bg-background/90 backdrop-blur">
      <div className="mx-auto flex max-w-6xl items-center justify-between px-6 py-4">
        <a href="#" className="flex items-center gap-2">
          <ShieldCheck className="h-5 w-5 text-primary" />
          <span className="font-mono text-sm font-medium tracking-tight">AegisLLM</span>
        </a>
        <nav className="hidden items-center gap-6 text-sm text-muted md:flex">
          <a href="#architecture" className="transition-colors hover:text-foreground">Architecture</a>
          <a href="#features" className="transition-colors hover:text-foreground">Features</a>
          <a href="#metrics" className="transition-colors hover:text-foreground">PS-Bench</a>
          <a href="#playground" className="transition-colors hover:text-foreground">Playground</a>
          <a href="#dashboard" className="transition-colors hover:text-foreground">Dashboard</a>
        </nav>
        <a
          href="#playground"
          className="flex items-center gap-2 rounded-sm bg-primary px-3 py-1.5 text-sm font-medium text-background transition-opacity hover:opacity-90"
        >
          Try live <ExternalLink className="h-3.5 w-3.5" />
        </a>
      </div>
    </header>
  );
}
