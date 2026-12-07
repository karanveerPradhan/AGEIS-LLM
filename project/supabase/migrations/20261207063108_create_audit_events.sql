/*
# Create audit_events table for PromptShield decision log

1. New Tables
   - `audit_events`
     - `id` (uuid, primary key, default gen_random_uuid())
     - `created_at` (timestamptz, default now())
     - `stage` (text, not null) — pipeline stage: ingress, sanitize, isolation, gateway, output, audit
     - `decision` (text, not null) — ALLOW, REWRITE, DENY, ESCALATE or QUARANTINE
     - `detail` (text, not null) — human-readable description of the decision
     - `prev_hash` (text, not null) — hash of the previous audit entry (tamper-evident chain)
     - `hash` (text, not null) — SHA-256 of this entry plus the previous hash
2. Security
   - Enable RLS on `audit_events`.
   - Grant SELECT and INSERT to `anon` and `authenticated` (single-tenant demo, no sign-in screen; every policy targets both roles).
   - Policies: anyone may read entries; new entries may be inserted; updates and deletes are blocked so the chain cannot be tampered with.
3. Notes
   - No UPDATE or DELETE grant is issued on purpose: the hash chain must be append-only.
*/

CREATE TABLE IF NOT EXISTS audit_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  stage text NOT NULL,
  decision text NOT NULL,
  detail text NOT NULL,
  prev_hash text NOT NULL,
  hash text NOT NULL
);

ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT ON audit_events TO anon, authenticated;

DROP POLICY IF EXISTS "audit_events_select" ON audit_events;
CREATE POLICY "audit_events_select"
ON audit_events FOR SELECT
TO anon, authenticated
USING (true);

DROP POLICY IF EXISTS "audit_events_insert" ON audit_events;
CREATE POLICY "audit_events_insert"
ON audit_events FOR INSERT
TO anon, authenticated
WITH CHECK (true);
