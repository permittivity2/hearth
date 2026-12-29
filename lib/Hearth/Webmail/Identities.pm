package Hearth::Webmail::Identities;
use v5.36;
use JSON::PP ();
use Hearth::DB::Client ();
use Hearth::Util ();

# The person's identities -- the From lines the webmail offers, each with its name, organization, reply-to, Bcc and
# signature -- as Roundcube keeps them (its `identities` table in the `roundcube` database), read and changed for the
# API's mail-identity-* abilities and the account page's "Your identities" (docs/webmail.md "Your identities, over the
# API and on the account page"). One code path for both: Hearth::API::Identities and the login daemon call the methods
# here, so the page, an app and Roundcube's own Settings > Identities always show the same rows.
#
#   my $w = Hearth::Webmail::Identities->for_app($app);        # the app's handle on the roundcube database (or dies, a sentence)
#   $w->list($email, q => 'shop', limit => 100, offset => 0)    { items => [ row ], total, offset, limit, next, default, synced }
#   $w->get($email, $id)                                       a row (dies 404)
#   $w->create($email, \%fields)                               the new row
#   $w->update($email, $id, \%fields)                          the row afterwards
#   $w->remove($email, $id)                                    1 (Roundcube's own delete: del = 1)
#   Hearth::Webmail::Identities::fields($body, create => 1)    the fields of a body or a form, checked (dies 400)
#   Hearth::Webmail::Identities::failure($@)                   (status, sentence) of an error here
#
# A row: { id, email, name, organization, reply_to, bcc, signature, html_signature, default, made_by (hearth | you), changed }.
#
# How it reaches Roundcube's rows. Through the suite's own database role (the hearth role, db.password -- every node has
# it), connected to the database `roundcube` of the same cluster: `hearth apply` on a webmail node that reaches the
# superuser grants that role what this needs there (Hearth::Webmail::identities_prepare: CONNECT, SELECT/INSERT/UPDATE on
# users and identities, SELECT/INSERT/DELETE on hearth_identities, the two sequences). No webmail secret travels. A suite
# without the webmail has no `roundcube` database: every call answers 404 in words.
#
# The rules, the same as the sign-in's sync (hearth_sync_identities, docs/webmail.md "Identities filled in by Hearth"):
#   * list() runs the sync first, as a sign-in would, so every address the account may write from has its row;
#   * an identity's address is one the account may write from -- the caller checks that (Hearth::Identity::Store::
#     address_kind, the rule the submission port enforces); here: never two live rows of one address;
#   * a name, a signature, a reply-to, a Bcc are the person's: the sync never writes them, this module only when asked;
#   * a removed identity stays removed: its row is tagged in hearth_identities (made, if Hearth had not made it), so the
#     sync never makes it again; the default identity is not removed (another is made the default first);
#   * an account that never opened the webmail has no Roundcube user yet: one is made for it, under the mail server
#     Roundcube itself would file it under at the first sign-in (users.mail_host: the bare host of its imap_host) -- the
#     suite's configured one (mail_host below), else the server the webmail's users signed in to last, else the mail
#     server the API opens (hint below); refused with 409, in words, only when none of the three is known;
#   * made_by: 'hearth' for the rows nobody typed -- the ones the sync made (tagged in hearth_identities) and the account's
#     own address, which Roundcube makes by itself at the first sign-in; 'you' for the rows the person added.

use constant MAX_TEXT      => 128;        # Roundcube's columns: varchar(128)
use constant MAX_SIGNATURE => 20000;
use constant MAX_LIMIT     => 500;
my $ADDR = qr/^[^\s@<>,;"]+@[^\s@<>,;"]+\.[^\s@<>,;"]+$/;

# mail_host => the host Roundcube files its users under (roundcube_host of the config), hint => a code ref giving the mail
# server the API opens (the last resort for a suite whose webmail nobody opened yet)
sub new ($class, %o) { return bless { rc => $o{rc}, store => $o{store}, mail_host => $o{mail_host}, hint => $o{hint} }, $class }

# the host Roundcube files a user under (users.mail_host), as the webmail's config makes it: features.webmail.mail_host (the
# bare host: Roundcube drops the scheme and the port of imap_host), else -- the webmail on this node with the mail feature
# here -- the mail pool's vip or localhost; undef when the config here says nothing of it
sub roundcube_host ($cfg) {
    my ($w, $m) = map { ref($cfg->{features}{$_}) eq 'HASH' ? $cfg->{features}{$_} : {} } qw(webmail mail);
    my $str = sub ($v) { return (defined $v && !ref $v && $v =~ /\S/) ? lc($v =~ s/^\s+|\s+$//gr) : undef };
    if (defined(my $h = $str->($w->{mail_host}))) { $h =~ s{^[a-z]+://}{}; $h =~ s{:\d+/?$}{}; return $h }
    return undef unless Hearth::Util::bool($w->{enabled}) && Hearth::Util::bool($m->{enabled});
    my $vip = $str->($m->{vip});
    return (defined $vip && Hearth::Util::valid_ipv4($vip)) ? $vip : 'localhost';
}
sub rc ($self) { return $self->{rc} }
sub store ($self, @set) { if (@set) { $self->{store} = $set[0]; return $self } return $self->{store} }

sub fail ($status, $msg) { die { status => $status, error => $msg } }
# an error of this module, or any other, as (status, the sentence)
sub failure ($e) {
    return ($e->{status} // 500, $e->{error} // 'something went wrong') if ref $e eq 'HASH';
    return (500, Hearth::Util::errmsg($e));
}

# The handle for an app (the API daemon, the login daemon): made on first use, checked before each, with the app's identity
# store beside it. $app->{webmail_identities} set by hand (a test) is used as it is. Dies with { status, error } in words:
# 404 for a suite without the webmail, 503 when the database cannot be reached or the role was not granted.
sub for_app ($class, $app, @set) {
    if (@set) { $app->{webmail_identities} = $set[0]; $app->{webmail_identities_pinned} = 1; return $app }
    my $w = $app->{webmail_identities};
    if ($w && ($app->{webmail_identities_pinned} || eval { $w->rc->ping })) {
        $w->store($app->can('identity') ? $app->identity : $app->store) unless $app->{webmail_identities_pinned};
        return $w;
    }
    my $rc = eval { Hearth::DB::Client->connect($app->hearth, dbname => 'roundcube') } or connect_failure($@);
    my $hint = $app->can('relay') ? sub { require Hearth::API::Mail; my $m = Hearth::API::Mail::settings_of($app); return $m ? $m->{host} : undef } : undef;
    return $app->{webmail_identities} = $class->new(rc => $rc, store => ($app->can('identity') ? $app->identity : $app->store), mail_host => roundcube_host($app->hearth), hint => $hint);
}

# a failed connection to the roundcube database, in words: dies { status, error }
sub connect_failure ($e) {
    $e = Hearth::Util::errmsg($e);
    fail(404, 'This suite has no webmail: the identities are the webmail\'s (its From lines, names and signatures).') if $e =~ /database "?roundcube"? does not exist/;
    fail(503, 'The webmail\'s identities cannot be reached from here: run sudo hearth apply on a webmail node (it lets the suite\'s database role reach them).') if $e =~ /permission denied|not permitted|no pg_hba/i;
    fail(503, "The webmail's database did not answer: $e");
}

# ---- what is there --------------------------------------------------------------------------------------------------

sub _regclass ($self, $name) { my ($ok) = $self->{rc}->selectrow_array('SELECT to_regclass(?) IS NOT NULL', undef, $name); return $ok ? 1 : 0 }
sub ready ($self) {
    my $ok = eval { $self->_regclass('public.identities') && $self->_regclass('public.users') };
    fail(503, 'The webmail\'s identities cannot be read from here: run sudo hearth apply on a webmail node (it lets the suite\'s database role reach them).') if $@ && Hearth::Util::errmsg($@) =~ /permission denied/i;
    fail(404, 'The webmail has not made its tables yet (sudo hearth apply on a webmail node).') unless $ok;
    return 1;
}
sub tags ($self) { return $self->{tags} //= $self->_regclass('public.hearth_identities') }
sub has_sync ($self) { my ($n) = $self->{rc}->selectrow_array("SELECT count(*) FROM pg_proc WHERE proname = 'hearth_sync_identities'"); return $n ? 1 : 0 }

# the account's Roundcube user: the row Roundcube signs into (the one used last), or undef
sub user_row ($self, $email) {
    return $self->{rc}->selectrow_hashref('SELECT user_id, mail_host FROM users WHERE lower(username) = lower(?) ORDER BY last_login DESC NULLS LAST, user_id LIMIT 1', undef, $email);
}
# ...made when there is none, under the mail server Roundcube will look it up by at the first sign-in (it finds this row then:
# the same username and mail server): the suite's configured one, else the one the webmail's users signed in to last, else
# the mail server the API opens
sub ensure_user ($self, $email) {
    $self->ready;
    my $u = $self->user_row($email);
    return $u->{user_id} if $u;
    my $host = $self->{mail_host};
    ($host) = $self->{rc}->selectrow_array("SELECT mail_host FROM users WHERE mail_host <> '' ORDER BY last_login DESC NULLS LAST, user_id DESC LIMIT 1") unless defined $host && length $host;
    if (!(defined $host && length $host) && $self->{hint}) {
        my $h = eval { $self->{hint}->() };
        $host = (defined $h && $h =~ /^127\./) ? 'localhost' : $h;
    }
    fail(409, 'No mail server is known for the webmail here (features.webmail.mail_host is not set, nobody has opened the webmail, and the fleet names no mail node): open the webmail once, then come back.') unless defined $host && length $host;
    my ($id) = $self->{rc}->selectrow_array('INSERT INTO users (username, mail_host, created) VALUES (?, ?, now()) ON CONFLICT (username, mail_host) DO NOTHING RETURNING user_id', undef, lc $email, lc $host);
    return $id // $self->user_row($email)->{user_id};
}

# the rows the sign-in's sync takes for an account: [ { address, name, default } ] from identity.from_addresses in the suite's
# database (only the ones with an identity address); Hearth::Webmail::identity_rows is this
sub sync_rows ($dbh, $email) {
    my $rows = $dbh->selectall_arrayref('SELECT identity, name, is_default FROM identity.from_addresses(?)', { Slice => {} }, $email);
    return [ map { { address => $_->{identity}, name => $_->{name} // '', default => ($_->{is_default} ? JSON::PP::true : JSON::PP::false) } } grep { defined $_->{identity} } @$rows ];
}
# the sign-in's sync, for one account (what Roundcube's plugin does at each sign-in): how many rows were added or dropped
sub sync ($self, $email) {
    return 0 unless $self->has_sync && $self->{store};
    my $rows = sync_rows($self->{store}->dbh, lc $email);
    return 0 unless @$rows;
    my ($n) = $self->{rc}->selectrow_array('SELECT hearth_sync_identities(?, ?::jsonb)', undef, lc $email, JSON::PP->new->canonical->encode($rows));
    return $n // 0;
}

# ---- the rows ------------------------------------------------------------------------------------------------------

sub _cols ($self) {
    return q{i.identity_id, i.email, i.name, i.organization, i."reply-to" AS reply_to, i.bcc, i.signature, i.html_signature, i.standard,
             to_char(i.changed AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS changed, }
         . ($self->tags ? '(SELECT count(*) FROM hearth_identities h WHERE h.identity_id = i.identity_id) > 0' : 'false') . ' AS tagged'
         . ', lower(i.email) = (SELECT lower(u.username) FROM users u WHERE u.user_id = i.user_id) AS own';
}
sub row_json ($r) {
    return { id => $r->{identity_id} + 0, email => $r->{email}, name => $r->{name} // '', organization => $r->{organization} // '', reply_to => $r->{reply_to} // '',
             bcc => $r->{bcc} // '', signature => $r->{signature} // '', html_signature => ($r->{html_signature} ? JSON::PP::true : JSON::PP::false),
             default => ($r->{standard} ? JSON::PP::true : JSON::PP::false), made_by => (($r->{tagged} || $r->{own}) ? 'hearth' : 'you'), changed => $r->{changed} };
}
sub _like ($q) { return '%' . (lc($q) =~ s/([\\%_])/\\$1/gr) . '%' }

sub list ($self, $email, %o) {
    my $uid = $self->ensure_user($email);
    my $synced = eval { $self->sync($email) };
    my $sync_error = defined $synced ? undef : Hearth::Util::errmsg($@);
    my $q = $o{q} // ''; $q =~ s/^\s+|\s+$//g;
    my $limit = ($o{limit} // '') =~ /^\d+$/ ? $o{limit} + 0 : 100; $limit = MAX_LIMIT if $limit > MAX_LIMIT; $limit = 1 if $limit < 1;
    my $offset = ($o{offset} // '') =~ /^\d+$/ ? $o{offset} + 0 : 0;
    my ($where, @bind) = ('i.user_id = ? AND i.del = 0', $uid);
    if (length $q) { $where .= q{ AND (lower(i.email) LIKE ? ESCAPE '\\' OR lower(i.name) LIKE ? ESCAPE '\\')}; push @bind, (_like($q)) x 2 }
    my ($total) = $self->{rc}->selectrow_array("SELECT count(*) FROM identities i WHERE $where", undef, @bind);
    my $rows = $self->{rc}->selectall_arrayref('SELECT ' . $self->_cols . " FROM identities i WHERE $where ORDER BY i.standard DESC, lower(i.email), i.identity_id LIMIT ? OFFSET ?", { Slice => {} }, @bind, $limit, $offset);
    my ($default) = $self->{rc}->selectrow_array('SELECT email FROM identities WHERE user_id = ? AND del = 0 AND standard = 1 ORDER BY identity_id LIMIT 1', undef, $uid);
    return { items => [ map { row_json($_) } @$rows ], total => $total + 0, offset => $offset, limit => $limit, next => ($offset + $limit < $total ? $offset + $limit : undef),
             default => $default, synced => $synced // 0, (defined $sync_error ? (sync_error => $sync_error) : ()) };
}

sub _get ($self, $uid, $id) {
    fail(404, 'No such identity.') unless defined $id && $id =~ /^\d{1,10}$/;
    my $r = $self->{rc}->selectrow_hashref('SELECT ' . $self->_cols . ' FROM identities i WHERE i.identity_id = ? AND i.user_id = ? AND i.del = 0', undef, $id, $uid);
    fail(404, 'No such identity.') unless $r;
    return $r;
}
sub get ($self, $email, $id) { return row_json($self->_get($self->ensure_user($email), $id)) }

sub _live_of ($self, $uid, $address, $not = 0) {
    my ($n) = $self->{rc}->selectrow_array('SELECT count(*) FROM identities WHERE user_id = ? AND del = 0 AND lower(email) = lower(?) AND identity_id <> ?', undef, $uid, $address, $not);
    return $n ? 1 : 0;
}
sub _make_default ($self, $uid, $id) {
    $self->{rc}->do('UPDATE identities SET standard = CASE WHEN identity_id = ? THEN 1 ELSE 0 END, changed = now() WHERE user_id = ? AND del = 0 AND (standard = 1 OR identity_id = ?)', undef, $id, $uid, $id);
}

# a new identity (the address already checked by the caller as one the account may write from)
sub create ($self, $email, $f) {
    my $uid = $self->ensure_user($email);
    eval { $self->sync($email) };                       # the default row first, as a sign-in would make it
    fail(400, 'email is required: the address the identity writes from') unless defined $f->{email} && length $f->{email};
    fail(409, "You have an identity for $f->{email} already: change that one.") if $self->_live_of($uid, $f->{email});
    my ($id) = $self->{rc}->selectrow_array(q{INSERT INTO identities (user_id, changed, del, standard, name, organization, email, "reply-to", bcc, signature, html_signature)
                                              VALUES (?, now(), 0, 0, ?, ?, ?, ?, ?, ?, ?) RETURNING identity_id}, undef,
        $uid, $f->{name} // '', $f->{organization} // '', $f->{email}, $f->{reply_to} // '', $f->{bcc} // '', $f->{signature} // '', $f->{html_signature} ? 1 : 0);
    my ($has_default) = $self->{rc}->selectrow_array('SELECT count(*) FROM identities WHERE user_id = ? AND del = 0 AND standard = 1', undef, $uid);
    $self->_make_default($uid, $id) if $f->{default} || !$has_default;
    return row_json($self->_get($uid, $id));
}

# a change: the fields given are set, the rest stay
sub update ($self, $email, $id, $f) {
    my $uid = $self->ensure_user($email);
    my $r = $self->_get($uid, $id);
    fail(409, "You have an identity for $f->{email} already.") if defined $f->{email} && lc $f->{email} ne lc $r->{email} && $self->_live_of($uid, $f->{email}, $id);
    fail(400, 'This is your default identity: make another one the default instead.') if exists $f->{default} && !$f->{default} && $r->{standard};
    my %col = (email => 'email', name => 'name', organization => 'organization', reply_to => '"reply-to"', bcc => 'bcc', signature => 'signature', html_signature => 'html_signature');
    my (@set, @bind);
    for my $k (grep { exists $f->{$_} } sort keys %col) { push @set, "$col{$k} = ?"; push @bind, ($k eq 'html_signature' ? ($f->{$k} ? 1 : 0) : $f->{$k} // '') }
    $self->{rc}->do('UPDATE identities SET ' . join(', ', @set, 'changed = now()') . ' WHERE identity_id = ? AND user_id = ?', undef, @bind, $id, $uid) if @set;
    $self->_make_default($uid, $id) if $f->{default} && !$r->{standard};
    return row_json($self->_get($uid, $id));
}

# Roundcube's own delete (del = 1), the row tagged so the sync never makes it again; never the default
sub remove ($self, $email, $id) {
    my $uid = $self->ensure_user($email);
    my $r = $self->_get($uid, $id);
    fail(409, 'This is your default identity: make another one the default first, then remove this one.') if $r->{standard};
    $self->{rc}->do('UPDATE identities SET del = 1, changed = now() WHERE identity_id = ? AND user_id = ?', undef, $id, $uid);
    $self->{rc}->do('INSERT INTO hearth_identities (identity_id, user_id, address) VALUES (?, ?, lower(?)) ON CONFLICT (identity_id) DO NOTHING', undef, $id, $uid, $r->{email}) if $self->tags;
    return 1;
}

# ---- the fields ----------------------------------------------------------------------------------------------------

sub _truthy ($v) { return 0 unless defined $v; return $v ? 1 : 0 if ref $v; return $v =~ /^\s*(?:1|true|yes|on)\s*$/i ? 1 : 0 }
sub _addresses ($v) { return grep { length } map { s/^\s+|\s+$//gr } split /,/, $v }

# The fields of a JSON body or a form, checked: email (lower-cased), name, organization, reply_to, bcc (an address, several
# with commas, or empty), signature, html_signature, default. A key that is not given is not in the answer (an update keeps
# it). create => 1: email is required. Dies { status 400, error } with the sentence.
sub fields ($b, %o) {
    fail(400, 'the body must be a JSON object') unless ref $b eq 'HASH';
    my %f;
    for my $k (qw(email name organization reply_to bcc signature)) {
        next unless exists $b->{$k};
        my $v = $b->{$k};
        fail(400, "$k is text") if ref $v;
        $v //= '';
        if ($k eq 'signature') { $v =~ s/\r\n?/\n/g; $v =~ s/\s+\z//; fail(400, 'the signature is ' . MAX_SIGNATURE . ' characters at most') if length $v > MAX_SIGNATURE }
        else { $v =~ s/\s+/ /g; $v =~ s/^ | $//g; fail(400, "$k is " . MAX_TEXT . ' characters at most') if length $v > MAX_TEXT }
        $f{$k} = $v;
    }
    if (exists $f{email}) {
        $f{email} = lc $f{email};
        fail(400, 'email is an address, like shop@you.example.com') unless $f{email} =~ $ADDR;
    }
    fail(400, 'email is required: the address the identity writes from') if $o{create} && !length($f{email} // '');
    for my $k (qw(reply_to bcc)) {
        next unless exists $f{$k} && length $f{$k};
        my @a = _addresses($f{$k});
        fail(400, "$k is an address (several with commas), or empty") if !@a || grep { !/$ADDR/ } @a;
        $f{$k} = join ', ', @a;
    }
    $f{html_signature} = _truthy($b->{html_signature}) if exists $b->{html_signature};
    $f{default} = _truthy($b->{default}) if exists $b->{default};
    return \%f;
}

1;
