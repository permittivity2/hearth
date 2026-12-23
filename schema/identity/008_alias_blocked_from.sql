-- identity 008: where a block came from. A blocked masked address is a paused alias row (004); these
-- columns say when it was paused and through what -- blocked_via: block_link (the click-to-block link
-- in a message), page (the account page), cli (hearth account alias disable) -- and, for a link, the
-- link's token (mail.block_links.token as text, no reference: the link's row goes after 90 days, the
-- block stays), so the link's page can say "blocked <when> from this message's link" on a second visit.
-- NULL on a row paused before this migration, on an imported one, and on an enabled row (unblocking
-- clears them).
ALTER TABLE identity.aliases
    ADD COLUMN blocked_at   timestamptz,
    ADD COLUMN blocked_via  text,
    ADD COLUMN blocked_link text;
