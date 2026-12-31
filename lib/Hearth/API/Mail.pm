package Hearth::API::Mail;
use v5.36;
use Hearth::API::Abilities ();
use Hearth::API::Account ();
use Hearth::Mail::Client ();
use Hearth::Mail::Addresses ();
use Hearth::Util qw(valid_ipv4 bool errmsg);
use JSON::PP ();
use Encode ();
use MIME::Base64 ();
use Mojo::Util ();
use Mojo::Asset::Memory ();
use Digest::SHA ();

# The mailbox through the API (docs/api.md, "Mail"): not a relay to another daemon but the mail servers themselves,
# asked as the person -- IMAP over TLS on 993 for the folders, the messages, the flags and the moves, submission on
# 587 for a message out -- the way Roundcube and the search daemon do it. The API signs in with XOAUTH2 and a token
# it mints for the call: a two-minute access token of its own OAuth client (hearth-api) in identity.oauth_tokens, bound
# to no session (so it can never be taken for an API token: Hearth::Identity::Store::api_token_resolve wants a session
# for an access token), which Dovecot and Postfix check by asking the login service (/oauth/introspect), and which is
# deleted when the call is answered, whatever happened. Nothing of the mail is kept on this node.
#
# The records are Hearth::API::Abilities' (mail(): the contract, and the reference); register($app) binds each to the
# handler here named after its id. Every one is for a signed-in account: GETs take a read token, the rest a write token.
#
#   GET    /api/v1/mail/mailboxes                      mailboxes        the folders with counts and roles (inbox, sent, trash ...)
#   GET    /api/v1/mail/messages?mailbox=&limit=&before=&q=   mail-list   the headers, newest first by UID; q = the server's search
#   GET    /api/v1/mail/changes?since=&mailboxes=      mail-changes     what came since a cursor of an earlier answer, per mailbox, with the counts (a phone's poll)
#   GET    /api/v1/mail/messages/:uid?mailbox=&seen=1  mail-read        headers, the text (plain, else html stripped), the attachments' list; seen=1 marks it read too;
#                                                                       delivered_to / original_to (the Delivered-To / X-Original-To lines) and reply_from (the
#                                                                       masked address a reply goes out from by default, as the reply identity recorded it)
#   GET    /api/v1/mail/messages/:uid/attachments/:n   mail-attachment  the bytes, with their type and name
#   GET    /api/v1/mail/messages/:uid/raw?format=      mail-raw         the message as stored (message/rfc822, Range served); format=b64: base64 in JSON
#   GET    /api/v1/mail/messages/:uid/parts/:id        mail-part        one MIME part's decoded bytes by its section number (mail-read's parts); charset=utf-8, download=1
#   GET    /api/v1/mail/messages/:uid/headers          mail-headers     the header section alone (BODY.PEEK[HEADER]): headers, headers_list
#   GET    /api/v1/mail/identities                     mail-identities  the addresses the account may write from (own, the own-domain pattern, aliases, catch-all domains): no mail server asked
#   GET    /api/v1/mail/recipients?q=&limit=&kinds=  mail-recipients  the people to offer in a To/Cc/Bcc box: contacts (relayed) + the Sent folder's recipients, ranked (Hearth::API::Recipients)
#   POST   /api/v1/mail/send                           mail-send        {to[], cc[], bcc[], subject, text, from?, in_reply_to?, attachments: [{drive_id}]} -> 202; from must
#                                                                       be the account's (Hearth::Identity::Store::address_kind: the rule Postfix enforces); or
#                                                                       multipart/form-data with the same fields, `file` parts and `drive_id` fields -- the files
#                                                                       attached, a drive file fetched through the relay as the person (send_body, drive_attachment);
#                                                                       or {draft_uid} alone: the stored draft sent as it is, then deleted (send_draft).
#                                                                       from_chosen (default: true when from is given) keeps the From: a reply From the own
#                                                                       address carries X-Hearth-From-Chosen to submission, so the reply-identity milter
#                                                                       leaves it (docs/mail.md "A From the person chose"; the milter strips the header)
#   GET    /api/v1/mail/drafts?limit=&before=          mail-drafts      the Drafts folder's rows (uid, subject, to, cc, bcc, date, size, has_attachments)
#   POST   /api/v1/mail/drafts                         mail-draft-save  the text fields of mail-send, all optional, uid? -> { uid }: APPEND with \Draft, the old uid deleted
#   DELETE /api/v1/mail/drafts/:uid                    mail-draft-delete  gone for good (a draft is no mail to keep in the Trash)
#   POST   /api/v1/mail/messages/:uid/move             mail-move        {mailbox, to}
#   POST   /api/v1/mail/messages/:uid/flags            mail-flag        {seen, flagged, answered}
#   DELETE /api/v1/mail/messages/:uid?mailbox=         mail-delete      to the Trash; from the Trash, gone (audited)
#   GET    /api/v1/mail/usage                          mail-usage       the quota live from the server, the counts, and the realm's own numbers
#
# Where the mail is (settings): features.api.mail_host, else features.search.mail_host, else features.webmail.mail_host
# (a webmail node knows the mail server), else -- when the mail feature runs on this node -- its vip or the loopback,
# else what the fleet overview says (Hearth::API::Relay->overview: the row a master keeps in the realm's database, else
# a master's file) -- the mail vip a mail node reports holding, else any mail node's address -- kept for a minute between
# reads. So the API on a login node finds the mail pool by itself, with nothing set by hand. The certificate is verified
# against the Hearth CA with the system store beside it (as Roundcube's connection) under features.api.mail_name for
# IMAP (imap.<base_domain> for an address, the host name otherwise) and smtp.<base_domain> for submission. No host known:
# every mail ability answers 503 and `hearth doctor` says so.

use constant OAUTH_CLIENT  => 'hearth-api';
# every byte answer of a message's part or source: never sniffed into something else, never a page that runs (the API's origin)
use constant PART_CSP       => "default-src 'none'; sandbox";
use constant TOKEN_SECONDS => 120;
use constant TIMEOUT       => 20;
use constant MAX_RECIPIENTS => 100;
use constant FLEET_SECONDS  => 60;      # how long the mail server the fleet overview gave is kept before the overview is read again
use constant CHOSEN_HEADER  => 'X-Hearth-From-Chosen';    # Hearth::Mail::BlockLink::CHOSEN_HEADER: the From was the person's choice
use constant NO_MAIL_SERVER => 'no mail server is known to this node: the fleet overview names no mail node, and features.api.mail_host is not set';

sub register ($class, $app) {
    $app->ability(%$_, handler => Hearth::API::Abilities::handler_of(__PACKAGE__, $_->{id})) for Hearth::API::Abilities::mail();
    return 1;
}

# ---- where the mail is --------------------------------------------------------------------------------------------
# { host, name, smtp_name, ca_file, ca_path }, or undef when nothing names a mail server. $cfg is the loaded config;
# overview => a code ref that gives the fleet overview, asked only when the config names nothing and its answer kept
# FLEET_SECONDS (fleet_mail_host); now => the clock, for a test.
sub settings ($cfg, %o) {
    my $bd = $cfg->{base_domain} // '';
    my ($api, $search, $webmail, $mail) = map { ref $cfg->{features}{$_} eq 'HASH' ? $cfg->{features}{$_} : {} } qw(api search webmail mail);
    my $str = sub ($v) { return (defined $v && !ref $v && $v =~ /\S/) ? lc($v =~ s/^\s+|\s+$//gr) : undef };
    my $host = $str->($api->{mail_host}) // $str->($search->{mail_host}) // $str->($webmail->{mail_host});
    if (!defined $host && bool($mail->{enabled})) {
        my $vip = $str->($mail->{vip});
        $host = defined $vip && valid_ipv4($vip) ? $vip : '127.0.0.1';
    }
    $host //= $str->(fleet_mail_host($o{overview}, $o{now} // time)) if $o{overview};
    return undef unless defined $host;
    my $name = $str->($api->{mail_name}) // (valid_ipv4($host) ? "imap.$bd" : $host);
    my $smtp = $str->($api->{smtp_name}) // (valid_ipv4($host) ? "smtp.$bd" : $host);
    my ($ca) = grep { -f } (($ENV{HEARTH_TLS_DIR} // '/etc/hearth/tls') . '/ca.crt', ($ENV{HEARTH_CA_DIR} // '/etc/hearth/ca') . '/ca.crt');
    return { host => $host, name => $name, smtp_name => $smtp, ca_file => $ca, ca_path => '/etc/ssl/certs' };
}
# the daemon's settings: its config, and the fleet overview the relay reads (Hearth::API::Relay->overview: the row in
# the realm's database, else a master's file) for when the config names no mail server
sub settings_of ($app) { return settings($app->hearth, overview => sub { $app->relay->overview }) }

# the mail server the fleet overview knows (overview_mail_host), read through $get and kept FLEET_SECONDS -- a found
# address and none alike, so a daemon that knows nothing does not ask the database on every call
my %fleet;      # { host, at }
sub fleet_mail_host ($get, $now = time) {
    return $fleet{host} if exists $fleet{at} && $now - $fleet{at} < FLEET_SECONDS;
    my $ov = eval { $get->() };
    %fleet = (host => overview_mail_host($ov), at => $now);
    return $fleet{host};
}
sub forget_fleet () { %fleet = (); return }
# what the overview says of the mail pool. The rows that count are the reachable nodes whose mail feature is on (ok or
# problem: a problem is the doctor's word, Dovecot may well answer). The mail vip one of them holds comes first -- on a
# pool only the holder serves IMAP and submission (docs/mail.md, "The vip"), and the vip stays the pool's address through a
# failover -- then a mail vip reported by any of them while nobody holds it, then the first one's own address. Nothing
# when the overview knows no mail node.
sub overview_mail_host ($ov) {
    my @rows = grep { ref $_ eq 'HASH' && $_->{reachable} && defined $_->{node} && length $_->{node}
                      && ref $_->{features} eq 'HASH' && ref $_->{features}{mail} eq 'HASH' && ($_->{features}{mail}{state} // 'off') =~ /^(?:ok|problem)$/ }
               @{ (ref $ov eq 'HASH' && ref $ov->{nodes} eq 'ARRAY') ? $ov->{nodes} : [] };
    my @vips = grep { ref $_ eq 'HASH' && ($_->{feature} // '') eq 'mail' && defined $_->{address} && valid_ipv4($_->{address}) }
               map { @{ ref $_->{vips} eq 'ARRAY' ? $_->{vips} : [] } } @rows;
    my ($held) = grep { $_->{held} } @vips;
    return $held->{address} if $held;
    return $vips[0]{address} if @vips;
    return @rows ? $rows[0]{node} : undef;
}

# ---- the connection as the person ---------------------------------------------------------------------------------
# the two-minute token: ($raw, $drop) -- $drop deletes it
sub mint ($store, $me) {
    my $raw = Hearth::Util::random_token(48, 'alnum');
    $store->create_oauth_token(token => $raw, kind => 'access', client_id => OAUTH_CLIENT, session_id => undef, account_id => $me->{account_id}, seconds => TOKEN_SECONDS);
    return ($raw, sub { eval { $store->delete_oauth_token($raw) } });
}
# a signed-in IMAP connection, or nothing with the error rendered: ($imap, $done, $token) -- $done logs out and drops the token
sub session ($c) {
    my ($imap, $done, $raw, $status, $words) = open_session($c);
    return $c->api_error($status, $words) unless $imap;
    return ($imap, $done, $raw);     # the token too: the send of a draft signs in to submission with it
}
# the same, rendering nothing: ($imap, $done, $token), or (undef, undef, undef, $status, $words) -- for a handler to which
# the mailbox is a bonus (calendar-suggestions finding the mail a suggestion came from)
sub open_session ($c) {
    my $me = $c->api_current;
    my $app = $c->app;
    my $s = settings_of($app) or return (undef, undef, undef, 503, NO_MAIL_SERVER);
    my ($raw, $drop) = eval { mint($app->identity, $me) };
    return (undef, undef, undef, 500, 'could not make a token for the mailbox: ' . errmsg($@)) unless defined $raw;
    my $imap = $app->mail_client->(%$s, timeout => TIMEOUT);
    unless (eval { $imap->login($me->{email}, $raw); 1 }) {
        my $e = errmsg($@); $drop->(); eval { $imap->logout };
        return (undef, undef, undef, 502, "could not open your mailbox: $e");
    }
    return ($imap, sub { eval { $imap->logout }; $drop->() }, $raw);
}
# where the message with this Message-ID is: { mailbox, uid } in INBOX, else the Archive folder (the newest copy), or undef.
# $imap is a signed-in client; nothing dies out of here.
sub locate ($imap, $message_id, $folders = undef) {
    return undef unless defined $message_id && $message_id =~ /\S/ && $message_id !~ /[\x00-\x1f\x7f]/ && length $message_id <= 500;
    my @folders = $folders ? @$folders : ('INBOX', grep { defined && uc ne 'INBOX' } eval { $imap->special('\\archive') });
    for my $f (@folders) {
        my $uids = eval { $imap->open($f) ? $imap->find('HEADER Message-ID ' . Hearth::Mail::Client::imap_word($message_id)) : [] } // [];
        return { mailbox => Hearth::Mail::Client::utf7_decode($f), uid => $uids->[0] + 0 } if @$uids;
    }
    return undef;
}
# a failure inside a handler: die fail($status, $words) for one the client caused; a plain die is the server's (502)
sub fail ($status, $words) { die { status => $status, error => $words } }
sub mail_error ($c, $e) {
    return $c->api_error($e->{status}, $e->{error}) if ref $e eq 'HASH' && $e->{status};
    my $m = errmsg($e);
    return $c->api_error(404, $m) if $m =~ /^no mailbox named|^no such message/;
    return $c->api_error(502, "the mail server failed: $m");
}
# run $code with the mailbox open as the person, drop the token afterwards, render what it returns ({json}, or {data, type, disposition})
# the address lists as one line, like `to` and `cc` (a string, never a list: the apps decode these as text), null when there are none
sub _addr_line ($l) { return (ref $l eq 'ARRAY' && @$l) ? join(', ', @$l) : undef }

sub with_mailbox ($c, $code) {
    my ($imap, $done) = session($c);
    return unless $imap;
    my $r = eval { $code->($imap) };
    my $err = $@;
    $done->();
    return mail_error($c, $err) if $err || !ref $r;
    if (exists $r->{data}) {
        my $h = $c->res->headers;
        $h->content_type($r->{type} // 'application/octet-stream');
        $h->content_disposition($r->{disposition}) if defined $r->{disposition};
        $h->header($_ => $r->{headers}{$_}) for sort keys %{ $r->{headers} // {} };
        # served as an asset: Mojolicious answers a Range with 206 (a client resumes a big message, or asks for a slice)
        return $c->reply->asset(Mojo::Asset::Memory->new->add_chunk($r->{data})) if $r->{ranges};
        return $c->render(data => $r->{data});
    }
    return $c->render(json => $r->{json}, status => $r->{status} // 200);
}

# ---- what the handlers share --------------------------------------------------------------------------------------
sub jbool ($v) { return $v ? JSON::PP::true : JSON::PP::false }
# the folder named in the query or the body: INBOX when none; on the wire in modified UTF-7
sub folder_param ($c, $b = undef) {
    my $m = $b && exists $b->{mailbox} ? $b->{mailbox} : $c->param('mailbox');
    $m = 'INBOX' unless defined $m && !ref $m && length($m =~ s/^\s+|\s+$//gr);
    fail(400, 'a folder name has no control characters and at most 255 characters') if $m =~ /[\x00-\x1f\x7f]/ || length $m > 255;
    return Hearth::Mail::Client::utf7_encode($m);
}
sub uid_param ($c) { my $u = $c->param('uid') // ''; fail(400, 'the uid is a whole number') unless $u =~ /^[1-9]\d*$/ && $u < 2**32; return $u + 0 }
# the IMAP flags of a message as the API says them
sub flag_set ($flags) {
    my %f = map { lc($_) => 1 } @{ $flags // [] };
    return { seen => jbool($f{'\seen'}), flagged => jbool($f{'\flagged'}), answered => jbool($f{'\answered'}), draft => jbool($f{'\draft'}) };
}
sub iso ($epoch) { return defined $epoch ? Hearth::Util::iso_time($epoch) : undef }
# one row of the list from a summary
sub list_item ($s) {
    my $ct = lc($s->{content_type} // '');
    return { uid => $s->{uid} + 0, from => Hearth::Mail::Client::decode_header($s->{from}), to => Hearth::Mail::Client::decode_header($s->{to}), cc => Hearth::Mail::Client::decode_header($s->{cc}),
             subject => Hearth::Mail::Client::decode_header($s->{subject}), date => iso(Hearth::Mail::Client::parse_date($s->{date}) // Hearth::Mail::Client::parse_date($s->{internal})),
             flags => flag_set($s->{flags}), size => (defined $s->{size} && $s->{size} =~ /^\d+$/ ? $s->{size} + 0 : undef), has_attachments => jbool($ct =~ m{^multipart/(?:mixed|report)} ? 1 : 0),
             from_parsed => addr_one($s->{from}), to_list => addr_rows($s->{to}), cc_list => addr_rows($s->{cc}) };
}
# a header as stored -> [ { name, address } ] (docs/api.md "Names and addresses": the apps parse no header themselves); the
# string fields beside them stay as they were
sub addr_rows ($raw) { my ($i) = Hearth::Mail::Addresses::from_header($raw); return [ map { { name => $_->{name}, address => $_->{address} } } @$i ] }
sub addr_one ($raw) { my $l = addr_rows($raw); return @$l ? $l->[0] : undef }
# a list in the body: a list of strings (each may hold several recipients, as mail clients write them: `Name <a@x>`,
# `"Last, First" <a@x>`, Outlook's `Last, First <a@x>; b@y` ...), one such string, {name, address} objects, or nothing ->
# the { name, address } entries, each address checked hard (Hearth::Mail::Addresses, strict), duplicates once; the first
# piece that will not do answers 400 naming it
sub address_list ($b, $key) {
    my $v = $b->{$key};
    return () unless defined $v;
    my @l = ref $v eq 'ARRAY' ? @$v : ($v);
    fail(400, "$key: every recipient is an address like someone\@example.com, or Name <someone\@example.com>") if grep { !defined || (ref && ref ne 'HASH') } @l;
    my ($items, $problems) = Hearth::Mail::Addresses::parse(\@l, strict => 1);
    fail(400, address_problem($key, $problems->[0])) if @$problems;
    return @$items;
}
# the sentence for a piece the reader refused
sub address_problem ($key, $p) {
    my $piece = $p->{piece} // '';
    return "$key: every recipient is an address like someone\@example.com, or Name <someone\@example.com>" unless length $piece;
    $piece =~ s/[\x00-\x1f\x7f]+/ /g;
    $piece = substr($piece, 0, 100) . '...' if length $piece > 100;
    return "$key: '$piece' is not an address" if ($p->{why} // '') eq 'not an address';
    return "$key: the name given with '$piece' holds control characters" if $p->{why} =~ /control/;
    return "$key: '$piece' is not an address: $p->{why}";
}
sub bare ($l) { return map { $_->{address} } @$l }
# the Trash: the folder flagged \Trash, else one named Trash, made when there is none
sub trash_of ($imap) { return $imap->special('\trash') // $imap->ensure_folder('Trash') }

# ---- the handlers, one per ability, named after the ids ------------------------------------------------------------

sub mailboxes ($c) {
    return with_mailbox($c, sub ($imap) {
        my @items = map { { name => $_->{name}, role => $_->{role}, messages => $_->{messages} + 0, unseen => $_->{unseen} + 0 } } $imap->mailboxes;
        return { json => { items => \@items, total => scalar @items } };
    });
}

sub mail_list ($c) {
    my $limit = Hearth::API::Account::limit_param($c, 50, 200);
    my $before = ($c->param('before') // '') =~ /^\d+$/ ? $c->param('before') + 0 : undef;
    my $q = $c->param('q'); $q = undef unless defined $q && $q =~ /\S/;
    my $unseen = bool($c->param('unseen') // 0);       # only the unread ones (IMAP UNSEEN), paged the same way
    return with_mailbox($c, sub ($imap) {
        my $folder = folder_param($c);
        my $count = $imap->open($folder);
        my $uids = $count ? $imap->uids((defined $before ? (before => $before) : ()), (defined $q ? (q => $q) : ()), ($unseen ? (unseen => 1) : ())) : [];
        my $total = (defined $q || $unseen) ? scalar(@$uids) : $count;
        my @page = @$uids > $limit ? @{$uids}[0 .. $limit - 1] : @$uids;
        my @items = map { list_item($_) } $imap->summaries(@page);
        return { json => { mailbox => Hearth::Mail::Client::utf7_decode($folder), items => \@items, total => $total + 0, next => (@$uids > $limit ? $page[-1] + 0 : undef) } };
    });
}

# ---- what changed since: one call for a phone's poll (docs/api.md "Mail") --------------------------------------------------------
# The cursor is this API's own: per mailbox "uidvalidity:uidnext" as the server said them, in compact JSON, base64url -- a client
# keeps it and sends it back as `since`. A call without one establishes it and reports nothing; with one, every mailbox whose
# uidnext moved on answers the messages from the cursor's uidnext up (oldest first, CHANGES_CAP at a time: `more` says there are
# further ones and the cursor then stands at the last one reported, so the next call goes on from there), and a mailbox whose
# uidvalidity is not the cursor's is reported whole again, the same way.
use constant CHANGES_CAP => 200;
sub cursor_encode ($h) { return MIME::Base64::encode_base64url(JSON::PP->new->canonical->encode($h)) }
# the hash back, or undef for anything this API did not make
sub cursor_decode ($s) {
    return {} unless defined $s && length $s;
    return undef if $s =~ /[^A-Za-z0-9_=+\/-]/;
    (my $t = $s) =~ tr{+/}{-_}; $t =~ s/=+$//;
    my $raw = eval { MIME::Base64::decode_base64url($t) } // return undef;
    my $h = eval { JSON::PP->new->decode($raw) };
    return undef unless ref $h eq 'HASH';
    for (values %$h) { return undef unless defined && !ref && /^\d+:\d+$/ }
    return $h;
}
# one changed message, as the app shows a row: uid, seen, the flags, date, from, subject
sub change_item ($s) { my $i = list_item($s); return { uid => $i->{uid}, seen => $i->{flags}{seen}, flags => $i->{flags}, date => $i->{date}, from => $i->{from}, from_parsed => $i->{from_parsed}, subject => $i->{subject}, size => $i->{size}, has_attachments => $i->{has_attachments} } }
sub mail_changes ($c) {
    my $since = cursor_decode(scalar $c->param('since'));
    return $c->api_error(400, 'since is not a cursor this API made: send back the cursor of an earlier answer, or leave it out to start') unless $since;
    my $named = $c->param('mailboxes');
    my @named = defined $named ? grep { length } map { s/^\s+|\s+$//gr } split /,/, $named : ();
    for (@named) { return $c->api_error(400, 'a folder name has no control characters and at most 255 characters') if /[\x00-\x1f\x7f]/ || length > 255 }
    return with_mailbox($c, sub ($imap) {
        my @boxes;
        if (@named) { @boxes = map { { name => $_, raw => Hearth::Mail::Client::utf7_encode($_) } } @named }
        else {
            # every subscribed mailbox (what a mail client shows); a server that keeps no subscriptions: every mailbox
            my $subs = eval { $imap->subscribed } // [];
            my %sub = map { $_ => 1 } @$subs;
            my @all = $imap->mailboxes;
            @boxes = grep { !%sub || $sub{ $_->{raw} } } @all;
            # INBOX always: a fresh account's server subscribes only the folders it made (Sent, Junk), and the one
            # mailbox a phone's poll is for would be missing
            unshift @boxes, grep { uc $_->{raw} eq 'INBOX' } @all unless grep { uc $_->{raw} eq 'INBOX' } @boxes;
        }
        my (%next, @out);
        for my $b (@boxes) {
            my $st = $imap->status($b->{raw});     # dies "no mailbox named" for a folder the caller named that is not there
            my ($uv, $un) = @$st{qw(uidvalidity uidnext)};
            my (@changed, $more);
            if (defined(my $had = $since->{ $b->{name} })) {
                my ($cv, $cn) = split /:/, $had;
                my $from = $cv == $uv ? $cn : 1;        # another uidvalidity: the mailbox whole again
                if ($cv != $uv || $un > $cn) {
                    $imap->open($b->{raw});
                    my $uids = $imap->uids_from($from, limit => CHANGES_CAP + 1);
                    $more = @$uids > CHANGES_CAP ? 1 : 0;
                    splice @$uids, CHANGES_CAP if $more;
                    @changed = map { change_item($_) } $imap->summaries(@$uids);
                    $un = $uids->[-1] + 1 if $more;     # the cursor stands at the last one reported
                }
            }
            $next{ $b->{name} } = "$uv:$un";
            push @out, { name => $b->{name}, total => $st->{messages}, unseen => $st->{unseen}, uidvalidity => $uv, uidnext => $st->{uidnext}, changed => \@changed, more => jbool($more) };
        }
        return { json => { cursor => cursor_encode(\%next), mailboxes => \@out } };
    });
}

sub mail_read ($c) {
    # seen=1: the message is marked read in the same call (what opening it in a mail client does) -- a write, so a read token may not
    my $mark = bool($c->param('seen') // 0);
    return $c->api_error(403, 'this token may only read: seen=1 marks the message read, which takes a write token') if $mark && Hearth::API::App::scope_rank($c->api_current->{scope} // 'write') < Hearth::API::App::scope_rank('write');
    my $full = bool($c->param('parts') // 1);       # parts=0: without headers, headers_list and parts (a smaller answer)
    return with_mailbox($c, sub ($imap) {
        my $folder = folder_param($c);
        my $uid = uid_param($c);
        $mark ? $imap->select($folder) : $imap->open($folder);
        my $raw = $imap->message($uid);
        my $m = Hearth::Mail::Client::parse_message($raw);
        my ($html, $cut) = html_capped($m->{html});
        my ($from_addr) = Hearth::Mail::Client::addresses_of($m->{from});
        my $reply_from = reply_from($c, $m->{message_id});
        my %hr = Hearth::Mail::Client::parse_headers(Hearth::Mail::Client::header_section($raw));
        my $flags = $imap->flags($uid);
        if ($mark && !grep { lc($_) eq '\\seen' } @{ $flags // [] }) { $imap->set_flags($uid, add => ['\\Seen']); $flags = $imap->flags($uid) }
        return { json => { uid => $uid, mailbox => Hearth::Mail::Client::utf7_decode($folder), from => $m->{from}, from_address => $from_addr, to => $m->{to}, cc => $m->{cc}, reply_to => $m->{reply_to},
                           subject => $m->{subject}, date => iso($m->{date_epoch}), message_id => $m->{message_id}, in_reply_to => $m->{in_reply_to}, flags => flag_set($flags),
                           size => $m->{size}, text => $m->{text}, text_from => $m->{text_from}, attachments => attachments_json($m->{attachments}),
                           html => $html, html_truncated => jbool($cut),
                           delivered_to => _addr_line($m->{delivered_to}), original_to => _addr_line($m->{original_to}), reply_from => $reply_from,
                           from_parsed => addr_one($hr{from}), to_list => addr_rows($hr{to}), cc_list => addr_rows($hr{cc}), reply_to_list => addr_rows($hr{'reply-to'}),
                           ($full ? full_fields($raw, $m) : ()) } };
    });
}
# what mail-read adds for the whole message (all new fields; parts=0 leaves them out): `headers` -- the header section as
# received, folding kept, LF line ends, UTF-8 where the bytes are; `headers_list` -- [{name, value}] in order, unfolded and
# decoded; `parts` -- every MIME part with its IMAP section number (mail-part serves one by it)
sub full_fields ($raw, $m) {
    my $hdr = Hearth::Mail::Client::header_section($raw);
    return (headers => Hearth::Mail::Client::headers_text($hdr), headers_list => Hearth::Mail::Client::headers_list($hdr), parts => parts_json($m->{mime}));
}
sub parts_json ($mime) {
    return [ map { my $r = $_; +{ (map { $_ => $r->{$_} } qw(id parent type charset encoding disposition filename content_id role)),
                                 size => (defined $r->{size} ? $r->{size} + 0 : undef), attachment => (defined $r->{attachment} ? $r->{attachment} + 0 : undef),
                                 inline => jbool($r->{inline}), alternative => jbool($r->{alternative}) } } @{ $mime // [] } ];
}

# the message's HTML as mail-read gives it: (undef, 0) when it has none; past HTML_MAX characters cut there (a tag left half
# open at the cut dropped) and the second value 1. Only ever the text/html leaf parse_message found -- no other part.
use constant HTML_MAX => 1_048_576;
sub html_capped ($h, $max = HTML_MAX) {
    return (undef, 0) unless defined $h;
    $h =~ s/\r\n/\n/g;
    return ($h, 0) if length $h <= $max;
    my $cut = substr($h, 0, $max);
    $cut =~ s/<[^>]*\z//;
    return ($cut, 1);
}
# the attachments' rows as mail-read answers them: index, name, type, size, content_id (null when none), inline (a boolean)
sub attachments_json ($list) {
    return [ map { +{ index => $_->{index} + 0, name => $_->{name}, type => $_->{type}, size => $_->{size} + 0, content_id => $_->{content_id}, inline => jbool($_->{inline}) } } @{ $list // [] } ];
}

# The address a reply to this message goes out from by default: the masked address it came to, as the reply identity
# recorded it on arrival (mail.reply_identity: first on To, else Cc, else the envelope -- so a Bcc to an alias counts),
# while that address is still the account's and not blocked; undef when nothing is recorded (the own address, then), the
# record is past its days, or the realm's database cannot say. The same answer the milter's rewrite would give.
sub reply_from ($c, $message_id) {
    my $me = $c->api_current;
    return undef unless defined $message_id && defined $me->{account_id};
    my $r = eval {
        require Hearth::Mail::BlockLink::Store;
        my $id = Hearth::Mail::BlockLink::Store::message_id_of($message_id) // return undef;
        my $ident = $c->app->identity;
        my $st = Hearth::Mail::BlockLink::Store->new(dbh => $ident->dbh // return undef);
        return undef unless $st->reply_table_ok;
        my $addr = $st->reply_address($me->{account_id}, $id) // return undef;
        my $k = $ident->address_kind($me->{account_id}, $addr, Hearth::API::Account::mail_domains($c->app)) // return undef;
        return undef if $k->{kind} eq 'primary' || $st->paused($addr);
        $addr;
    };
    return $r;
}

sub mail_attachment ($c) {
    return with_mailbox($c, sub ($imap) {
        my $folder = folder_param($c);
        my $uid = uid_param($c);
        my $n = $c->param('n') // '';
        fail(400, 'the attachment index is a whole number from 1') unless $n =~ /^[1-9]\d*$/;
        $imap->open($folder);
        my $m = Hearth::Mail::Client::parse_message($imap->message($uid));
        my $a = $m->{attachments}[ $n - 1 ] or fail(404, "the message has no attachment $n" . (@{ $m->{attachments} } ? ' (it has ' . scalar(@{ $m->{attachments} }) . ')' : ''));
        my $part = $m->{parts}[ $n - 1 ];
        (my $plain = $a->{name}) =~ s/[\x00-\x1f\x7f"\\\/]/_/g;
        my $ascii = $plain =~ s/[^\x20-\x7e]/_/gr;
        my $disp = qq{attachment; filename="$ascii"} . ($plain ne $ascii ? "; filename*=UTF-8''" . Mojo::Util::url_escape(Encode::encode('UTF-8', $plain)) : '');
        return { data => $part->body, type => $a->{type}, disposition => $disp, headers => { 'X-Content-Type-Options' => 'nosniff', 'Content-Security-Policy' => PART_CSP } };
    });
}

# ---- the whole message: as stored (mail-raw), one MIME part (mail-part), the header section (mail-headers) -----------------
# The caps: features.api.mail_raw_max_mb (64) for mail-raw and mail-part -- the size the server keeps (RFC822.SIZE) is asked
# before the bytes, so a message over it is refused without being read -- and features.api.mail_raw_mcp_max_kb (512) for a
# call through the MCP server (Hearth::API::MCP sets X-Hearth-MCP on the request it dispatches), which gets base64 in JSON
# whatever `format` says: a tool carries no bytes, and an AI client's context is no place for a big message.
use constant RAW_MAX_MB     => 64;
use constant RAW_MCP_MAX_KB => 512;
# the types a part may be served inline as (a viewer shows them, nothing in them runs); every other type goes as an attachment
my $INLINE_SAFE = qr{^(?:image/(?:png|jpeg|gif|webp|bmp|avif|heic|heif)|audio/[\w.+-]+|video/[\w.+-]+|application/pdf|text/plain)$};
my %EXT = ('text/plain' => 'txt', 'text/html' => 'html', 'text/calendar' => 'ics', 'text/vcard' => 'vcf', 'text/x-vcard' => 'vcf', 'text/csv' => 'csv', 'message/rfc822' => 'eml',
           'image/png' => 'png', 'image/jpeg' => 'jpg', 'image/gif' => 'gif', 'image/webp' => 'webp', 'image/svg+xml' => 'svg', 'application/pdf' => 'pdf', 'application/zip' => 'zip');

sub via_mcp ($c) { return ($c->req->headers->header('X-Hearth-MCP') // '') eq '1' ? 1 : 0 }
sub raw_cap ($c) {
    my $f = $c->app->hearth->{features}{api} // {};
    if (via_mcp($c)) { my $kb = $f->{mail_raw_mcp_max_kb}; return ((defined $kb && !ref $kb && $kb =~ /^[1-9]\d*$/) ? $kb : RAW_MCP_MAX_KB) * 1024 }
    my $mb = $f->{mail_raw_max_mb};
    return ((defined $mb && !ref $mb && $mb =~ /^[1-9]\d*$/) ? $mb : RAW_MAX_MB) * 1048576;
}
sub human_cap ($bytes) { return $bytes >= 1048576 ? int($bytes / 1048576) . ' MB' : int($bytes / 1024) . ' KB' }
# the message's bytes under the cap: the size asked first (a server that does not say it: the bytes, then the check)
sub capped_message ($c, $imap, $uid) {
    my $cap = raw_cap($c);
    my $size = $imap->can('size') ? $imap->size($uid) : undef;
    fail(404, 'no such message') if $imap->can('size') && !defined $size;
    my $over = sub ($n) { fail(413, "the message is $n bytes, more than the " . human_cap($cap) . (via_mcp($c) ? ' an AI client may take (features.api.mail_raw_mcp_max_kb): the API itself gives it, with mail-raw' : ' this realm serves at once (features.api.mail_raw_max_mb)')) };
    $over->($size) if defined $size && $size > $cap;
    my $raw = $imap->message($uid);
    $over->(length $raw) if length $raw > $cap;
    return $raw;
}
# a Content-Disposition: the name in ASCII (anything else, and the characters a file name cannot hold, as _) and the real one in filename*
sub disposition ($kind, $name) {
    (my $plain = $name) =~ s/[\x00-\x1f\x7f"\\\/:*?<>|]/_/g;
    my $ascii = $plain =~ s/[^\x20-\x7e]/_/gr;
    return qq{$kind; filename="$ascii"} . ($plain ne $ascii ? "; filename*=UTF-8''" . Mojo::Util::url_escape(Encode::encode('UTF-8', $plain)) : '');
}
# the .eml's name: the subject (its first 80 characters, trimmed), else message-<uid>
sub eml_name ($raw, $uid) {
    my %h = Hearth::Mail::Client::parse_headers(Hearth::Mail::Client::header_section($raw));
    my $s = Hearth::Mail::Client::decode_header(defined $h{subject} ? Hearth::Mail::Client::to_chars($h{subject}) : undef) // '';
    $s =~ s/[\x00-\x1f\x7f]+/ /g; $s =~ s/^[\s.]+|\s+$//g; $s = substr($s, 0, 80) =~ s/\s+$//r;
    return (length $s ? $s : "message-$uid") . '.eml';
}

sub mail_raw ($c) {
    my $format = lc($c->param('format') // 'raw');
    return $c->api_error(400, 'format is raw (the bytes, the default) or b64 (base64 in JSON)') unless $format =~ /^(?:raw|b64|base64)$/;
    $format = 'b64' if via_mcp($c);         # a tool carries no bytes
    return with_mailbox($c, sub ($imap) {
        my $folder = folder_param($c);
        my $uid = uid_param($c);
        $imap->open($folder);                # read-only: BODY.PEEK[], \Seen stays as it was
        my $raw = capped_message($c, $imap, $uid);
        if ($format ne 'raw') {
            return { json => { uid => $uid, mailbox => Hearth::Mail::Client::utf7_decode($folder), size => length($raw), content_type => 'message/rfc822', filename => eml_name($raw, $uid),
                               sha256 => Digest::SHA::sha256_hex($raw), encoding => 'base64', data => MIME::Base64::encode_base64($raw, '') } };
        }
        return { data => $raw, type => 'message/rfc822', disposition => disposition('attachment', eml_name($raw, $uid)), ranges => 1,
                 headers => { 'X-Content-Type-Options' => 'nosniff', 'Content-Security-Policy' => PART_CSP, 'Cache-Control' => 'private, no-store', 'X-Hearth-Sha256' => Digest::SHA::sha256_hex($raw) } };
    });
}

sub mail_part ($c) {
    my $id = $c->param('id') // '';
    return $c->api_error(400, 'the part id is its section number from mail-read\'s parts, like 1 or 1.2') unless $id =~ /^[1-9]\d{0,3}(?:\.[1-9]\d{0,3}){0,15}$/;
    my $download = bool($c->param('download') // 0);
    my $utf8 = lc($c->param('charset') // '');
    return $c->api_error(400, 'charset is utf-8 (the text converted) or left out (the bytes as the part carries them)') if length $utf8 && $utf8 !~ /^utf-?8$/;
    return with_mailbox($c, sub ($imap) {
        my $folder = folder_param($c);
        my $uid = uid_param($c);
        $imap->open($folder);
        my $m = Hearth::Mail::Client::parse_message(capped_message($c, $imap, $uid));
        my ($row) = grep { $_->{id} eq $id } @{ $m->{mime} };
        fail(404, "the message has no part $id (mail-read's parts lists them)") unless $row;
        fail(400, "part $id is a $row->{type} container: ask for one of its parts (" . join(', ', map { $_->{id} } grep { ($_->{parent} // '') eq $id } @{ $m->{mime} }) . ')') if $row->{role} eq 'multipart';
        my $p = $m->{part_by_id}{$id};
        my $body = $p->body // '';
        my $type = $row->{type};
        my $ctype = $type;
        if ($type =~ m{^text/} && length $utf8) {
            my $enc = defined $row->{charset} ? Encode::find_encoding($row->{charset}) : undef;
            my $chars = $enc ? eval { $enc->decode(my $copy = $body) } // Hearth::Mail::Client::to_chars($body) : Hearth::Mail::Client::to_chars($body);
            $body = Encode::encode('UTF-8', $chars);
            $ctype = "$type; charset=utf-8";
        }
        elsif (defined $row->{charset} && $type =~ m{^text/}) { $ctype = "$type; charset=$row->{charset}" }
        my $name = $row->{filename} // ("part-$id." . ($EXT{$type} // ($type =~ m{^text/} ? 'txt' : 'bin')));
        my $kind = (!$download && $type =~ $INLINE_SAFE) ? 'inline' : 'attachment';
        return { data => $body, type => $ctype, disposition => disposition($kind, $name), ranges => 1,
                 headers => { 'X-Content-Type-Options' => 'nosniff', 'Content-Security-Policy' => PART_CSP, 'Cache-Control' => 'private, no-store' } };
    });
}

sub mail_headers ($c) {
    return with_mailbox($c, sub ($imap) {
        my $folder = folder_param($c);
        my $uid = uid_param($c);
        $imap->open($folder);
        my $hdr = $imap->can('header_block') ? $imap->header_block($uid) : Hearth::Mail::Client::header_section($imap->message($uid));
        $hdr = Hearth::Mail::Client::header_section($hdr);       # the empty line after it left out
        return { json => { uid => $uid, mailbox => Hearth::Mail::Client::utf7_decode($folder), headers => Hearth::Mail::Client::headers_text($hdr), headers_list => Hearth::Mail::Client::headers_list($hdr) } };
    });
}

# ---- sending: the body's two shapes, the attachments, the caps ----------------------------------------------------------
# the biggest message the mail feature's Postfix takes (message_size_limit, Hearth::Mail): the attachments must fit under it
# once base64 encodes them (4/3 and the line ends: 36 MB of files make a 50 MB message)
use constant MAX_MESSAGE_BYTES => 50 * 1048576;
use constant MAX_ATTACHMENTS   => 50;
# the request body as the send reads it: a JSON object (as every other ability), or multipart/form-data -- the same text
# fields, `file` parts (each one an attachment: the part's filename and content type), repeated `drive_id` fields -- or an
# ordinary form. A list field (to, cc, bcc, drive_id) in a form is the field repeated, or one value with commas; `attachments`
# is a JSON list of {"drive_id": ...} in either shape. Answers { fields => {...}, uploads => [ Mojo::Upload ... ] }, or undef
# with the 400 rendered.
sub send_body ($c) {
    my $req = $c->req;
    my $ct = $req->headers->content_type // '';
    if ($req->content->is_multipart || $ct =~ m{^application/x-www-form-urlencoded}) {
        my %f;
        # the recipients as they came, each field whole (the address reader splits them, and knows Outlook's "Last, First <a@x>")
        for my $k (qw(to cc bcc)) { my @v = grep { defined && length } @{ $req->every_param($k) }; $f{$k} = \@v if @v }
        { my @v = map { split /\s*,\s*/ } grep { defined && length } @{ $req->every_param('drive_id') }; $f{drive_id} = \@v if @v }
        for my $k (qw(subject text from from_chosen in_reply_to attachments draft_uid uid)) { my $v = $req->param($k); $f{$k} = $v if defined $v }
        return { fields => \%f, uploads => [ grep { defined $_->filename && length $_->filename } @{ $req->every_upload('file') } ] };
    }
    my $b = Hearth::API::Account::body($c) // return undef;
    return { fields => $b, uploads => [] };
}
# the drive ids named: drive_id (a list, one value, or a form's repeats) and attachments ([ {drive_id}, ... ], as JSON text in a form)
sub drive_ids ($f) {
    my @ids;
    my $att = $f->{attachments};
    $att = eval { JSON::PP->new->decode($att) } if defined $att && !ref $att && $att =~ /^\s*\[/;
    fail(400, 'attachments is a list of {"drive_id": <id>}') if defined $att && ref $att ne 'ARRAY';
    for my $a (@{ $att // [] }) { fail(400, 'attachments is a list of {"drive_id": <id>}') unless ref $a eq 'HASH' && defined $a->{drive_id}; push @ids, $a->{drive_id} }
    push @ids, (ref $f->{drive_id} eq 'ARRAY' ? @{ $f->{drive_id} } : $f->{drive_id}) if defined $f->{drive_id};
    for (@ids) { fail(400, "drive_id: '" . (ref $_ ? '?' : $_) . "' is not the id of a file in your drive") unless !ref $_ && /^\d{1,18}$/ }
    return @ids;
}
# a file of the drive by its id, as the drive serves it to the person (Hearth::API::Relay::fetch of /i/<id>, with the caller's
# token): { name, type, body }; fail with the drive's word when it has no such file, with the relay's when no node answers
sub drive_attachment ($c, $id, $room) {
    my $r = eval { $c->app->relay->fetch($c, feature => 'drive', path => "/i/$id", max_bytes => $room + 1) };
    if (!$r) { my $e = errmsg($@); fail(503, $e) if $e =~ /^no node runs/; fail(502, "the drive did not answer for the file $id: $e") }
    fail(413, "the file $id is too big to attach: the attachments may add up to " . int(room_for(0) / 1048576) . ' MB') if $r->{too_big};
    if ($r->{code} == 404) { fail(404, "no file with the id $id in your drive") }
    if ($r->{code} != 200) { my $j = eval { JSON::PP->new->decode($r->{body}) }; fail($r->{code} =~ /^(?:400|403|404|503)$/ ? $r->{code} : 502, "the drive answered $r->{code} for the file $id" . (ref $j eq 'HASH' && defined $j->{error} ? ": $j->{error}" : '')) }
    my $h = $r->{headers};
    my $disp = $h->content_disposition // '';
    my $name = $disp =~ /filename\*=UTF-8''([^;\s]+)/i ? Encode::decode('UTF-8', Mojo::Util::url_unescape($1)) : $disp =~ /filename="((?:[^"\\]|\\.)*)"/ ? $1 =~ s/\\(.)/$1/gr : "file-$id";
    (my $type = $h->content_type // 'application/octet-stream') =~ s/\s*;.*$//;
    return { name => $name, type => $type, body => $r->{body}, drive_id => $id + 0 };
}
# how many bytes of attachments still fit beside $so_far (the text and the headers set aside): the base64 line form is 78 bytes for 57
sub encoded_size ($bytes) { return int(($bytes + 56) / 57) * 78 + 400 }
sub room_for ($so_far) { my $room = int((MAX_MESSAGE_BYTES - 4096 - $so_far) * 57 / 78); return $room > 0 ? $room : 0 }

# the text fields of a message (mail-send's, and a draft's): { to => [..], cc, bcc, from, subject, text, irt }; dies fail() on a field
# that will not do. need_to => 1: at least one recipient (a draft may have none yet)
sub text_fields ($me, $b, %o) {
    my %m;
    # the entries ({ name, address }) for the header lines, the bare addresses for the envelope and the answer's to/cc/bcc
    for my $k (qw(to cc bcc)) { $m{"${k}_list"} = [ address_list($b, $k) ]; $m{$k} = [ bare($m{"${k}_list"}) ] }
    fail(400, 'to: at least one recipient') if $o{need_to} && !@{ $m{to} };
    fail(400, 'at most ' . MAX_RECIPIENTS . ' recipients in all') if @{ $m{to} } + @{ $m{cc} } + @{ $m{bcc} } > MAX_RECIPIENTS;
    for my $k (qw(subject text from in_reply_to)) { fail(400, "$k is a string") if defined $b->{$k} && ref $b->{$k} }
    my $subject = $b->{subject} // ''; $subject =~ s/[\r\n]+/ /g; $subject =~ s/^\s+|\s+$//g;
    fail(400, 'the subject is at most 500 characters') if length $subject > 500;
    $m{subject} = $subject;
    $m{text} = $b->{text} // '';
    fail(400, 'the text is at most 5 MB') if length $m{text} > 5 * 1024 * 1024;
    # from: an address, or `Name <address>` (the name then goes on the From line instead of the account's)
    my $f = $b->{from};
    if (defined $f && $f =~ /\S/) {
        my ($fi, $fp) = Hearth::Mail::Addresses::parse($f, strict => 1);
        fail(400, address_problem('from', $fp->[0])) if @$fp;
        fail(400, 'from: one address, one of yours') if @$fi != 1;
        $m{from} = lc $fi->[0]{address};
        $m{from_name} = $fi->[0]{name};
    }
    else { $m{from} = lc $me->{email} }
    my $irt = $b->{in_reply_to}; $irt = undef unless defined $irt && $irt =~ /\S/;
    if (defined $irt) { $irt =~ s/^\s+|\s+$//g; $irt = "<$irt>" unless $irt =~ /^<.*>$/; fail(400, 'in_reply_to is one Message-ID like <id@host>') if $irt =~ /[\s<>]/ && $irt !~ /^<[^\s<>]+>$/ }
    $m{irt} = $irt;
    $m{chosen} = from_chosen($b);
    return \%m;
}
# Was the From the person's choice? from_chosen when given (true/false, a JSON boolean or a form's word), else true when the
# request names a from at all -- the apps send the From the picker shows, and a person who left it alone left it on what the
# app chose; an app that only defaulted it sends from_chosen: false (or no from) and the realm's reply identity decides.
sub from_chosen ($b) {
    my $v = $b->{from_chosen};
    return (defined $b->{from} && !ref $b->{from} && $b->{from} =~ /\S/) ? 1 : 0 unless defined $v;
    return $v ? 1 : 0 if JSON::PP::is_bool($v);
    fail(400, 'from_chosen is true or false') if ref $v;
    return 1 if $v =~ /^\s*(?:1|true|yes|on)\s*$/i;
    return 0 if $v =~ /^\s*(?:0|false|no|off|)\s*$/i;
    fail(400, 'from_chosen is true or false');
}
# the marker goes on only where it changes something: a reply, From the account's own address (the one From the milter rewrites)
sub wants_mark ($me, $from, $chosen, $reply) { return ($chosen && $reply && lc($from // '') eq lc($me->{email} // '')) ? 1 : 0 }
# the message as submission gets it with the marker on top (the copy in Sent stays without it)
sub mark_chosen ($raw) { my $nl = $raw =~ /\r\n/ ? "\r\n" : "\n"; return CHOSEN_HEADER . ": yes$nl$raw" }
# the sender: one of the account's own addresses, by the rule Postfix enforces at the submission port (a blocked one is still the
# account's) -- undef when it is, else the sentence of the refusal
sub not_own_sender ($c, $me, $from) {
    my $app = $c->app;
    return undef if eval { $app->identity->address_kind($me->{account_id}, $from, Hearth::API::Account::mail_domains($app)) };
    return "'$from' is not one of your addresses: you may send only from " . Hearth::Identity::Account::from_words(from_rows($c, $me)) . ' (mail-identities lists them)';
}
# the addresses the account may write from (Hearth::Identity::Account::from_addresses), with its display name as the store has it
sub from_rows ($c, $me) {
    my $app = $c->app;
    my $acct = eval { $app->identity->find($me->{email}) } // {};
    return Hearth::Identity::Account::from_addresses($app->identity, { account_id => $me->{account_id}, email => $me->{email}, display_name => $acct->{display_name} // $me->{display_name} },
                                                     Hearth::API::Account::mail_domains($app));
}
# mail-identities: the list, from the realm's accounts (no mail server asked)
sub mail_identities ($c) {
    my $me = $c->api_current;
    my @rows = from_rows($c, $me);
    my ($pattern) = map { $_->{address} } grep { $_->{kind} eq 'own-domain-pattern' } @rows;
    my @items = map { { address => $_->{address}, kind => $_->{kind}, name => $_->{name}, default => ($_->{default} ? JSON::PP::true : JSON::PP::false), note => $_->{note}, identity => $_->{identity} } } @rows;
    return $c->render(json => { default => lc $me->{email}, own_domain => $pattern, items => \@items, total => scalar @items, rule => 'you may send from ' . Hearth::Identity::Account::from_words(@rows) });
}
# mail-recipients: the people a compose box offers, from the contacts and the Sent folder (Hearth::API::Recipients)
sub mail_recipients ($c) { require Hearth::API::Recipients; return Hearth::API::Recipients::handle($c) }
# BEGIN pim-contacts-identities: the person's identities as the webmail keeps them (Hearth::API::Identities)
sub mail_identity_list ($c)   { require Hearth::API::Identities; return Hearth::API::Identities::list($c) }
sub mail_identity ($c)        { require Hearth::API::Identities; return Hearth::API::Identities::get($c) }
sub mail_identity_create ($c) { require Hearth::API::Identities; return Hearth::API::Identities::create($c) }
sub mail_identity_update ($c) { require Hearth::API::Identities; return Hearth::API::Identities::update($c) }
sub mail_identity_delete ($c) { require Hearth::API::Identities; return Hearth::API::Identities::remove($c) }
# END pim-contacts-identities
# the From of a message: the address, with the account's display name
# the From of a message: the address, with the name the request gave, else the account's display name
sub from_of ($c, $me, $from, $name = undef) {
    return { address => $from, name => $name } if defined $name && length $name;
    my $acct = eval { $c->app->identity->find($me->{email}) } // {};
    return { address => $from, name => ($acct->{display_name} // $me->{display_name}) };
}
# the envelope's recipients: every one once, whatever the case
sub envelope (@l) { my %seen; return grep { !$seen{ lc $_ }++ } @l }
# the entries as the answers give them
sub entries ($l) { return [ map { { name => $_->{name}, address => $_->{address} } } @{ $l // [] } ] }
# a message out over submission as the person and its copy in Sent: { queued, saved_to }, or dies fail() with the status a refusal
# earns. $client is signed in to IMAP already when signed_in => 1 (a draft was read through it), else signed in here for the copy.
sub deliver ($client, $me, $tok, $from, $rcpts, $raw, %o) {
    my $out = $o{mark} ? mark_chosen($raw) : $raw;
    my $sent = eval { $client->send(email => $me->{email}, token => $tok, from => $from, to => $rcpts, message => $out) };
    unless ($sent) {
        my $err = errmsg($@);
        fail(400, $err) if $err =~ /refused (?:a recipient|the sender)/;
        fail(413, "the message is too big for the mail server: $err") if $err =~ /size exceeds|5\.3\.4/;
        fail(502, "the message was not sent: $err");
    }
    # a copy in Sent, as a mail client keeps one -- best effort: the message is on its way whatever happens here
    my $saved = eval { $client->login($me->{email}, $tok) unless $o{signed_in}; my $f = $client->special('\\sent') // $client->ensure_folder('Sent'); $client->append($f, $raw, '\\Seen'); Hearth::Mail::Client::utf7_decode($f) };
    return { queued => $sent->{queued}, saved_to => $saved };
}

sub mail_send ($c) {
    my $me = $c->api_current;
    my $app = $c->app;
    my $in = send_body($c) // return;
    my $b = $in->{fields};
    return send_draft($c, $in) if exists $b->{draft_uid};
    my ($m, @att);
    eval {
        $m = text_fields($me, $b, need_to => 1);
        # the attachments: the file parts as they came, then the drive's files by id, each counted against the message the mail server takes
        my @ids = drive_ids($b);
        fail(400, 'at most ' . MAX_ATTACHMENTS . ' attachments') if @{ $in->{uploads} } + @ids > MAX_ATTACHMENTS;
        my $used = length Encode::encode('UTF-8', $m->{text});
        my $count = sub ($bytes, $what) {
            fail(413, "$what is too big: the attachments may add up to " . int(room_for(0) / 1048576) . ' MB in one message (the mail server takes ' . int(MAX_MESSAGE_BYTES / 1048576) . ' MB once they are encoded)') if $bytes > room_for($used);
            $used += encoded_size($bytes);
        };
        for my $u (@{ $in->{uploads} }) {
            (my $name = $u->filename) =~ s{.*[/\\]}{};
            $count->($u->size, "the file $name");
            push @att, { name => $name, type => (($u->headers->content_type // '') =~ s/\s*;.*$//r || 'application/octet-stream'), body => $u->slurp };
        }
        for my $id (@ids) {
            my $a = drive_attachment($c, $id, room_for($used));
            $count->(length $a->{body}, "the file $id ($a->{name})");
            push @att, $a;
        }
        1;
    } or return mail_error($c, $@);
    my ($from, @to, @cc, @bcc) = ($m->{from});
    @to = @{ $m->{to} }; @cc = @{ $m->{cc} }; @bcc = @{ $m->{bcc} };
    if (defined(my $no = not_own_sender($c, $me, $from))) { return $c->api_error(400, $no) }
    my ($raw_msg, $mid) = Hearth::Mail::Client::compose(from => from_of($c, $me, $from, $m->{from_name}), to => $m->{to_list}, cc => $m->{cc_list}, subject => $m->{subject}, text => $m->{text}, in_reply_to => $m->{irt}, references => $m->{irt},
                                                        (@att ? (attachments => \@att) : ()));
    my $s = settings_of($app) or return $c->api_error(503, NO_MAIL_SERVER);
    my ($tok, $drop) = eval { mint($app->identity, $me) };
    return $c->api_error(500, 'could not make a token for the mail server: ' . errmsg($@)) unless defined $tok;
    my $client = $app->mail_client->(%$s, timeout => TIMEOUT);
    my $mark = wants_mark($me, $from, $m->{chosen}, defined $m->{irt});
    my $r = eval { deliver($client, $me, $tok, $from, [ envelope(@to, @cc, @bcc) ], $raw_msg, mark => $mark) };
    my $err = $@;
    eval { $client->logout };
    $drop->();
    return mail_error($c, $err) unless $r;
    $c->audit('mail.sent', from => $from, recipients => scalar(@to) + scalar(@cc) + scalar(@bcc), message_id => $mid, (@att ? (attachments => scalar @att) : ()));
    return $c->render(json => { message_id => $mid, from => $from, from_chosen => jbool($m->{chosen}), to => \@to, cc => \@cc, bcc => \@bcc, queued => $r->{queued}, saved_to => $r->{saved_to},
                                to_list => entries($m->{to_list}), cc_list => entries($m->{cc_list}), bcc_list => entries($m->{bcc_list}),
                                attachments => [ map { { name => $_->{name}, type => $_->{type}, size => length($_->{body}), (defined $_->{drive_id} ? (drive_id => $_->{drive_id}) : ()) } } @att ], size => length $raw_msg }, status => 202);
}

# ---- drafts: the Drafts folder over IMAP, as webmail keeps them (docs/api.md "Mail") ---------------------------------------
# The folder is the one with the special-use flag \Drafts, else one named Drafts, made (and subscribed) when there is none. A draft
# is a whole message with the \Draft flag; IMAP edits nothing in place, so a save with the uid of an earlier draft APPENDs the new
# one and then deletes the old -- the answer carries the new uid. A draft holds the Bcc line (a sent message never does); the send
# of a draft (mail-send with draft_uid) reads the stored message, sets a new Date and Message-ID and the From line as a send does,
# takes the Bcc line out into the envelope, sends it as it is otherwise (its own MIME parts too: a draft webmail saved with files
# goes with them), and deletes the draft.
sub drafts_of ($imap) { return $imap->special('\drafts') // $imap->ensure_folder('Drafts') }
sub draft_uid_of ($v) { return (defined $v && !ref $v && $v =~ /^\s*([1-9]\d{0,9})\s*$/ && $1 < 2**32) ? $1 + 0 : undef }
# the uid a draft got: APPENDUID when the server says it, else found by its Message-ID
sub appended_uid ($imap, $folder, $uid, $mid) {
    return $uid if defined $uid;
    $imap->open($folder);
    my $found = $imap->find('HEADER Message-ID ' . Hearth::Mail::Client::imap_word($mid));
    return @$found ? $found->[0] + 0 : undef;
}
sub draft_item ($s) {
    my $i = list_item($s);
    return { uid => $i->{uid}, subject => $i->{subject}, to => $i->{to}, cc => $i->{cc}, bcc => Hearth::Mail::Client::decode_header($s->{bcc}), date => $i->{date}, size => $i->{size}, has_attachments => $i->{has_attachments},
             to_list => $i->{to_list}, cc_list => $i->{cc_list}, bcc_list => addr_rows($s->{bcc}) };
}

sub mail_drafts ($c) {
    my $limit = Hearth::API::Account::limit_param($c, 50, 200);
    my $before = ($c->param('before') // '') =~ /^\d+$/ ? $c->param('before') + 0 : undef;
    return with_mailbox($c, sub ($imap) {
        my $folder = drafts_of($imap);
        my $count = $imap->open($folder);
        my $uids = $count ? $imap->uids(defined $before ? (before => $before) : ()) : [];
        my @page = @$uids > $limit ? @{$uids}[0 .. $limit - 1] : @$uids;
        my @items = map { draft_item($_) } $imap->summaries(@page);
        return { json => { mailbox => Hearth::Mail::Client::utf7_decode($folder), items => \@items, total => $count + 0, next => (@$uids > $limit ? $page[-1] + 0 : undef) } };
    });
}

sub mail_draft_save ($c) {
    my $me = $c->api_current;
    my $in = send_body($c) // return;
    return $c->api_error(400, 'a draft holds text only in this version: save it without files, and attach them when you send (mail-send with file parts or drive_id)') if @{ $in->{uploads} } || drive_ids_given($in->{fields});
    my $b = $in->{fields};
    my $m = eval { text_fields($me, $b) } or return mail_error($c, $@);
    my $old;
    if (exists $b->{uid}) { $old = draft_uid_of($b->{uid}) // return $c->api_error(400, 'uid is the whole number of a draft to replace (from mail-drafts)') }
    if (defined(my $no = not_own_sender($c, $me, $m->{from}))) { return $c->api_error(400, $no) }
    my ($raw, $mid) = Hearth::Mail::Client::compose(from => from_of($c, $me, $m->{from}, $m->{from_name}), to => $m->{to_list}, cc => $m->{cc_list}, bcc => $m->{bcc_list}, subject => $m->{subject}, text => $m->{text},
                                                    in_reply_to => $m->{irt}, references => $m->{irt}, ($m->{chosen} ? (headers => [ CHOSEN_HEADER, 'yes' ]) : ()));
    return with_mailbox($c, sub ($imap) {
        my $folder = drafts_of($imap);
        if (defined $old) { $imap->select($folder); fail(404, "no draft with the uid $old") unless $imap->flags($old) }
        my $uid = appended_uid($imap, $folder, $imap->append($folder, $raw, '\\Draft', '\\Seen'), $mid);
        if (defined $old) { $imap->select($folder); $imap->destroy($old) }
        return { json => { uid => $uid, mailbox => Hearth::Mail::Client::utf7_decode($folder), replaced => (defined $old ? $old : undef), message_id => $mid, from_chosen => jbool($m->{chosen}), size => length $raw } };
    });
}

sub mail_draft_delete ($c) {
    return with_mailbox($c, sub ($imap) {
        my $uid = uid_param($c);
        my $folder = drafts_of($imap);
        $imap->select($folder);
        fail(404, "no draft with the uid $uid") unless $imap->flags($uid);
        $imap->destroy($uid);
        return { json => { uid => $uid, mailbox => Hearth::Mail::Client::utf7_decode($folder), deleted => JSON::PP::true } };
    });
}
# a body that names drive files (drive_id, attachments)
sub drive_ids_given ($f) { return (defined $f->{drive_id} || defined $f->{attachments}) ? 1 : 0 }

# mail-send with draft_uid: the stored draft goes out as it is and is deleted
sub send_draft ($c, $in) {
    my $me = $c->api_current;
    my $app = $c->app;
    my $b = $in->{fields};
    my $uid = draft_uid_of($b->{draft_uid}) // return $c->api_error(400, 'draft_uid is the whole number of a draft (from mail-drafts)');
    my @other = grep { exists $b->{$_} } qw(to cc bcc subject text from in_reply_to attachments drive_id);
    push @other, 'file' if @{ $in->{uploads} };
    return $c->api_error(400, 'draft_uid sends the draft as it is saved: give it alone (no ' . join(', ', @other) . '), or send the fields of a message without it') if @other;
    my ($imap, $done, $tok) = session($c);
    return unless $imap;
    my $r = eval {
        my $folder = drafts_of($imap);
        $imap->select($folder);
        fail(404, "no draft with the uid $uid") unless $imap->flags($uid);
        my $msg = draft_message($imap->message($uid));
        my $from = $msg->{from} // lc $me->{email};
        if (defined(my $no = not_own_sender($c, $me, $from))) { fail(400, "the draft's sender will not do: $no") }
        fail(400, 'the draft has no recipients: save it with to first') unless @{ $msg->{rcpts} };
        fail(400, 'at most ' . MAX_RECIPIENTS . ' recipients in all') if @{ $msg->{rcpts} } > MAX_RECIPIENTS;
        my $host = ($from =~ /@(.+)$/)[0];
        # chosen: from_chosen beside draft_uid, else what the draft was saved with (its X-Hearth-From-Chosen line)
        my $chosen = exists $b->{from_chosen} ? from_chosen($b) : Hearth::Mail::Client::chosen_line(scalar $msg->{mime}->header_raw(CHOSEN_HEADER));
        my $reply = (grep { defined && /\S/ } map { scalar $msg->{mime}->header_raw($_) } qw(In-Reply-To References)) ? 1 : 0;
        my ($raw, $mid) = restamp($msg->{mime}, from => from_of($c, $me, $from), host => $host);
        my $d = deliver($imap, $me, $tok, $from, $msg->{rcpts}, $raw, signed_in => 1, mark => wants_mark($me, $from, $chosen, $reply));
        $d->{chosen} = $chosen;
        # the draft goes once the message is on its way; a draft that cannot be deleted stays, and the answer says so
        my $gone = eval { $imap->select($folder); $imap->destroy($uid); 1 } ? 1 : 0;
        +{ %$d, from => $from, mid => $mid, raw => $raw, to => $msg->{to}, cc => $msg->{cc}, bcc => $msg->{bcc}, lists => $msg->{lists}, gone => $gone };
    };
    my $err = $@;
    $done->();
    return mail_error($c, $err) unless $r;
    $c->audit('mail.sent', from => $r->{from}, recipients => scalar(@{ $r->{to} }) + scalar(@{ $r->{cc} }) + scalar(@{ $r->{bcc} }), message_id => $r->{mid}, draft => 1);
    return $c->render(json => { message_id => $r->{mid}, from => $r->{from}, from_chosen => jbool($r->{chosen}), to => $r->{to}, cc => $r->{cc}, bcc => $r->{bcc}, queued => $r->{queued}, saved_to => $r->{saved_to}, attachments => [],
                                (map { ("${_}_list" => $r->{lists}{$_}) } qw(to cc bcc)),
                                size => length $r->{raw}, draft_uid => $uid, draft_deleted => jbool($r->{gone}) }, status => 202);
}
# a stored draft read for sending: { mime (Email::MIME), from (the address), to, cc, bcc (address lists), rcpts (every one, once) }
sub draft_message ($raw) {
    require Email::MIME;
    my $mime = Email::MIME->new($raw);
    my %l = map { $_ => [ Hearth::Mail::Client::addresses_of(scalar $mime->header_raw(ucfirst $_)) ] } qw(to cc bcc);
    my ($from) = Hearth::Mail::Client::addresses_of(scalar $mime->header_raw('From'));
    my %seen;
    my %lists = map { $_ => addr_rows(scalar $mime->header_raw(ucfirst $_)) } qw(to cc bcc);
    return { mime => $mime, from => $from, %l, lists => \%lists, rcpts => [ grep { !$seen{$_}++ } map { @{ $l{$_} } } qw(to cc bcc) ] };
}
# the draft as it goes out: a new Date and Message-ID, the From line the send sets, no Bcc line; ($raw, $message_id)
sub restamp ($mime, %o) {
    require Email::MessageID; require Email::Date::Format;
    my $mid = Email::MessageID->new(host => $o{host} // 'localhost')->in_brackets;
    $mime->header_raw_set('Bcc');
    $mime->header_raw_set(CHOSEN_HEADER);        # the draft's marker: deliver puts it back on for submission where it counts, never in Sent
    $mime->header_raw_set('Date' => Email::Date::Format::email_date($o{now} // time));
    $mime->header_raw_set('Message-ID' => $mid);
    $mime->header_raw_set('From' => Hearth::Mail::Addresses::header([ $o{from} ]));
    return ($mime->as_string, $mid);
}

sub mail_move ($c) {
    my $b = Hearth::API::Account::body($c) // return;
    return with_mailbox($c, sub ($imap) {
        my $folder = folder_param($c, $b);
        my $uid = uid_param($c);
        my $to = $b->{to};
        fail(400, 'to: the folder to move the message to') unless defined $to && !ref $to && length($to =~ s/^\s+|\s+$//gr);
        fail(400, 'a folder name has no control characters and at most 255 characters') if $to =~ /[\x00-\x1f\x7f]/ || length $to > 255;
        my $dest = Hearth::Mail::Client::utf7_encode($to =~ s/^\s+|\s+$//gr);
        fail(400, 'the message is in that folder already') if lc $dest eq lc $folder;
        $imap->select($folder);
        fail(404, 'no such message') unless $imap->flags($uid);
        my $new = $imap->move($uid, $dest);
        return { json => { uid => $uid, mailbox => Hearth::Mail::Client::utf7_decode($folder), to => Hearth::Mail::Client::utf7_decode($dest), new_uid => $new } };
    });
}

my %FLAG = (seen => '\Seen', flagged => '\Flagged', answered => '\Answered');
sub mail_flag ($c) {
    my $b = Hearth::API::Account::body($c) // return;
    return with_mailbox($c, sub ($imap) {
        my $folder = folder_param($c, $b);
        my $uid = uid_param($c);
        my (@add, @remove);
        for my $k (sort keys %FLAG) { next unless exists $b->{$k}; if (bool($b->{$k})) { push @add, $FLAG{$k} } else { push @remove, $FLAG{$k} } }
        fail(400, 'nothing to change: give seen, flagged or answered as true or false') unless @add || @remove;
        $imap->select($folder);
        fail(404, 'no such message') unless $imap->flags($uid);
        $imap->set_flags($uid, add => \@add, remove => \@remove);
        return { json => { uid => $uid, mailbox => Hearth::Mail::Client::utf7_decode($folder), flags => flag_set($imap->flags($uid)) } };
    });
}

sub mail_delete ($c) {
    return with_mailbox($c, sub ($imap) {
        my $folder = folder_param($c);
        my $uid = uid_param($c);
        my $trash = trash_of($imap);
        $imap->select($folder);
        fail(404, 'no such message') unless $imap->flags($uid);
        my $name = Hearth::Mail::Client::utf7_decode($folder);
        if (lc $folder eq lc $trash) {
            $imap->destroy($uid);
            $c->audit('mail.deleted', mailbox => $name, uid => $uid);
            return { json => { uid => $uid, mailbox => $name, trashed => JSON::PP::false, to => undef, new_uid => undef, deleted => JSON::PP::true } };
        }
        my $new = $imap->move($uid, $trash);
        return { json => { uid => $uid, mailbox => $name, trashed => JSON::PP::true, to => Hearth::Mail::Client::utf7_decode($trash), new_uid => $new, deleted => JSON::PP::false } };
    });
}

sub mail_usage ($c) {
    my $me = $c->api_current;
    my %suite = Hearth::API::Account::limits_and_usage($c->app, $me->{account_id});
    return with_mailbox($c, sub ($imap) {
        my @boxes = $imap->mailboxes;
        my ($n, $u) = (0, 0);
        for (@boxes) { $n += $_->{messages}; $u += $_->{unseen} }
        my $q = $imap->quota;
        my $pct = ($q && $q->{limit_bytes}) ? int(100 * $q->{bytes} / $q->{limit_bytes} + 0.5) : undef;
        return { json => { bytes => ($q ? $q->{bytes} : undef), limit_bytes => ($q ? $q->{limit_bytes} : undef), percent => $pct, messages => $n, unseen => $u, mailboxes => scalar @boxes, %suite } };
    });
}

1;
