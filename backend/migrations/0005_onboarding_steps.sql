-- Explicit per-user onboarding step status ("done" or "skipped"). A step with no
-- row falls back to what the real data says (verified email, channels, brand).
CREATE TABLE IF NOT EXISTS onboarding_steps (
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  step text NOT NULL CHECK (step IN ('verify','connect','brand')),
  status text NOT NULL CHECK (status IN ('done','skipped')),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, user_id, step)
);
