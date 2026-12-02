-- The feed sync RPC builds its JSON result from this singleton row.
-- Without it, sync returns null even when article upserts succeed.
-- Preserve any existing fetched_at value when this migration is reapplied.
insert into public.cg_news_feed_state (singleton)
values (true)
on conflict (singleton) do nothing;
