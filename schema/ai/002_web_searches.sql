-- ai 002: requests that used the web-search server tool report how many searches ran
-- (usage.server_tool_use.web_search_requests). Each is billed apart from tokens, so it is
-- counted and budgeted apart too (features.ai.budget.web_searches).
ALTER TABLE ai.requests ADD COLUMN IF NOT EXISTS web_searches integer NOT NULL DEFAULT 0;
