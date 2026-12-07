-- identity 003: the sign-in throttle counts recent login.failed events by address
-- and client; give it an index to look them up by event and time.
CREATE INDEX audit_event_at_idx ON identity.audit (event, at DESC);
