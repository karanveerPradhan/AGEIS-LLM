/*
# Add bench_runs table for PS-Bench summary rows

1. New Tables
   - `bench_runs`
     - `id` (uuid, primary key, default gen_random_uuid())
     - `created_at` (timestamptz, default now())
     - `attacks` (integer, not null) — number of red-team attack cases
     - `baseline_asr` (real, not null) — attack success rate without the shield
     - `protected_asr` (real, not null) — attack success rate with the shield
     - `benign` (integer, not null) — number of benign cases
     - `utility` (real, not null) — benign utility under protection
     - `fp_rate` (real, not null) — false positive rate
     - `latency_ms` (real, not null) — mean added latency per request
2. Security
   - Enable RLS on `bench_runs`.
   - Grant SELECT to `anon` and `authenticated` (single-tenant demo, no sign-in screen).
   - SELECT policy allows everyone to read the latest benchmark numbers; no writes are granted so results are immutable from the client.
3. Notes
   - Rows are inserted only by server-side tooling (service role), keeping the published benchmark tamper-evident from the browser.
*/

CREATE TABLE IF NOT EXISTS bench_runs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  attacks integer NOT NULL,
  baseline_asr real NOT NULL,
  protected_asr real NOT NULL,
  benign integer NOT NULL,
  utility real NOT NULL,
  fp_rate real NOT NULL,
  latency_ms real NOT NULL
);

ALTER TABLE bench_runs ENABLE ROW LEVEL SECURITY;

GRANT SELECT ON bench_runs TO anon, authenticated;

DROP POLICY IF EXISTS "bench_runs_select" ON bench_runs;
CREATE POLICY "bench_runs_select"
ON bench_runs FOR SELECT
TO anon, authenticated
USING (true);
