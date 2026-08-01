// Litmus dashboard configuration.
//
// SECURITY: this file ships to the browser, so everything in it is public. Only
// ever put the client-side key here:
//
//   Supabase -> Project Settings -> API Keys -> "Publishable key"
//     sb_publishable_...     <- this one, safe to publish
//   (older projects: the "Legacy anon, service_role API keys" tab -> anon key)
//
// NEVER put a Secret key (sb_secret_...) or a legacy service_role key here.
// Those bypass Row Level Security and belong only in the agent's .env.
//
// The publishable key is safe to publish because it carries the same low
// privileges as the anon role, and schema.sql grants anon SELECT and nothing
// else. RLS is what protects the data, not the secrecy of this key.

export const SUPABASE_URL = "https://gvcyqxcgtifocdnqthsv.supabase.co"; // verify under Settings -> Data API

export const SUPABASE_ANON_KEY = "sb_publishable_Z7QEDEeUI8jNxk83AqfSxQ_GY6AaTBl";

// Optional: show only one run. null shows every run.
// Can also be set per-visit with ?run=ctf-run-001 in the URL.
export const RUN_ID = null;

// How many recent verdicts to load on page open.
export const FEED_LIMIT = 50;
