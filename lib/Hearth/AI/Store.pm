package Hearth::AI::Store;
use v5.36;

# The accounting table ai.requests (schema/ai/): what the AI service writes for every call and
# reads for its budgets and its usage page. One handle, checked before use by the daemon.
# No prompt or answer text is ever stored.

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { return $self->{dbh} }

sub ping ($self) { my ($one) = $self->dbh->selectrow_array('SELECT 1'); return $one ? 1 : 0 }

# (requests, web_searches) the client has used since midnight (every row counts, a refused one too)
sub today ($self, $client) {
    my ($n, $s) = $self->dbh->selectrow_array(
        q{SELECT count(*), coalesce(sum(web_searches), 0) FROM ai.requests WHERE client = ? AND created_at >= date_trunc('day', now())}, undef, $client);
    return (($n // 0) + 0, ($s // 0) + 0);
}

# one accounting row; %a: client consent account model model_used status error latency_ms input_tokens output_tokens
# cache_read_tokens cache_write_tokens max_tokens web_searches
use constant COLUMNS => qw(client consent account model model_used status error latency_ms input_tokens output_tokens cache_read_tokens cache_write_tokens max_tokens web_searches);
sub record ($self, %a) {
    $a{error} = substr($a{error}, 0, 500) if defined $a{error};
    $a{web_searches} = ($a{web_searches} // 0) + 0;
    my @c = COLUMNS;
    $self->dbh->do('INSERT INTO ai.requests (' . join(', ', @c) . ') VALUES (' . join(', ', ('?') x @c) . ')', undef, @a{@c});
    return 1;
}

# per client and day over the last $days days
sub usage ($self, $days) {
    return $self->dbh->selectall_arrayref(
        q{SELECT client, date_trunc('day', created_at)::date::text AS day, count(*)::int AS requests,
                 (count(*) FILTER (WHERE status = 200))::int AS ok,
                 (count(*) FILTER (WHERE status = 429))::int AS refused,
                 coalesce(sum(input_tokens), 0)::bigint AS input_tokens, coalesce(sum(output_tokens), 0)::bigint AS output_tokens,
                 coalesce(sum(cache_read_tokens), 0)::bigint AS cache_read_tokens, coalesce(sum(cache_write_tokens), 0)::bigint AS cache_write_tokens,
                 coalesce(sum(web_searches), 0)::int AS web_searches,
                 coalesce(avg(latency_ms), 0)::int AS avg_latency_ms
            FROM ai.requests WHERE created_at >= date_trunc('day', now()) - (?::int - 1) * interval '1 day'
           GROUP BY client, day ORDER BY day DESC, client},
        { Slice => {} }, $days);
}

# per client over the last $days days (days = 1: today)
sub totals ($self, $days) {
    return $self->dbh->selectall_arrayref(
        q{SELECT client, count(*)::int AS requests,
                 (count(*) FILTER (WHERE status = 200))::int AS ok,
                 (count(*) FILTER (WHERE status = 429))::int AS refused,
                 coalesce(sum(input_tokens), 0)::bigint AS input_tokens, coalesce(sum(output_tokens), 0)::bigint AS output_tokens,
                 coalesce(sum(cache_read_tokens), 0)::bigint AS cache_read_tokens, coalesce(sum(cache_write_tokens), 0)::bigint AS cache_write_tokens,
                 coalesce(sum(web_searches), 0)::int AS web_searches
            FROM ai.requests WHERE created_at >= date_trunc('day', now()) - (?::int - 1) * interval '1 day'
           GROUP BY client ORDER BY client},
        { Slice => {} }, $days);
}

# requests the budget refused since midnight
sub refused_today ($self) {
    my ($n) = $self->dbh->selectrow_array(q{SELECT count(*) FROM ai.requests WHERE error IN ('daily budget', 'daily search budget') AND created_at >= date_trunc('day', now())});
    return ($n // 0) + 0;
}

1;
