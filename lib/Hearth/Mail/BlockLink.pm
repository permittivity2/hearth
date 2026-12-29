package Hearth::Mail::BlockLink;
use v5.36;
use Hearth;
use Hearth::Config;
use Hearth::DB::Client;
use Hearth::Mail::BlockLink::Store;
use Hearth::Calendar::MailExtract ();
use Hearth::Calendar::MailLinks ();
use Hearth::Util qw(bool spew_atomic);

# The click-to-block link: a milter (hearth-mail-blocklink.service, user hearth-mail,
# inet:127.0.0.1:8893) that puts one link into every inbound message addressed to an
# alias, a catch-all or the own domain of a suite account. The link opens the login service's
# /block/<token> page, where the signed-in recipient pauses the alias the message came
# to -- from any mail client, not only webmail. features.mail.block_link says how the
# link travels: `header` (List-Unsubscribe), `body` (a short footer in every text part),
# `both`; `off` (the default) and this daemon is not even running. The footer also carries the
# "Reply from the alias" line when the message came to a masked address of the one account it
# is for (reply_alias below), so the reader knows a reply keeps that address as its sender.
#
# The reply identity (features.mail.reply_identity, on whenever this milter runs) is what makes
# that line true. Inbound, for every account a message came to through a masked address, the
# milter records (account, Message-ID) -> the address it came to (mail.reply_identity, the same
# choice as the line: first on To, else Cc, else the envelope). On submission -- an authenticated
# client, the `{auth_authen}` macro set; never on port 25 -- a reply whose In-Reply-To (else the
# last References id) names a message recorded for THAT account, sent From the account's own
# address, leaves From the recorded address instead: the From header (display name kept, a
# Reply-To or Sender naming the own address too) and the envelope sender (chgfrom). A From the
# client already set to a masked address is left alone; so is everything else about the message.
# The rewrite is a DEFAULT: a submission carrying `X-Hearth-From-Chosen: yes` (the API sets it when the person picked
# the From -- docs/mail.md "A From the person chose") keeps its From. The milter removes that header from every message
# it sees, submitted or inbound, so it never reaches a mailbox; on port 25 it never means anything.
# Postfix puts this milter FIRST on the submission service, so opendkim signs the rewritten From.
#
# What it never does: block anything itself (the page does, on a POST by the signed-in
# owner -- a link in a mail is quoted into replies, so it is no credential, and link
# prescanners GET every URL they see), put a link into mail an authenticated client submits
# (outbound mail gets no link), log a token, an address or a body, or hold mail up: every
# callback fails open -- an error is logged and the message goes through untouched.
#
# The same daemon carries the calendar's mail links (features.mail.calendar_links, docs/calendar.md "Mail links"):
# for a recipient whose account switched "Add this to your calendar" on (calendar.account_settings, in the suite's
# database -- read behind a to_regclass guard, mail nodes need not run the calendar), the message gets ONE row in
# calendar.mail_links (a 64-hex token, the consenting account ids, Message-ID, Subject, From, Date and a text
# excerpt: the only part of the mail ever kept, for ttl_days), an X-Hearth-Calendar header with the link, and a line
# `Add this to your calendar: <link>` in the footer next to the block-link line. No AI here: the milter only records;
# the calendar's runner (hearth calendar propose-links) and the person's click do the rest. A signed message gets the
# header and the row, never a body rewrite. The calendar half works with block_link off too.
#
# Postfix puts this milter last in smtpd_milters for inbound mail, after opendkim and rspamd, so
# inbound DKIM verification sees the untouched body. One message has one body for every
# recipient, so a message to two accounts gets one link; the page shows each visitor
# only their own addresses.

sub new ($class, %o) {
    my $self = bless {
        config  => $o{config},        # a Hearth::Config, or a loaded hash (tests)
        connect => $o{connect},       # sub ($cfg) -> dbh (tests); default Hearth::DB::Client
        log     => $o{log} // sub (@l) { warn map { "$_\n" } @l },
        now     => $o{now},
        max_body => $o{max_body} // 16 * 1024 * 1024,   # above this the footer is skipped (the header still goes)
        listen  => $o{listen},
        continue => 100,              # Sendmail::PMilter's SMFIS_CONTINUE; run() reads the real constant
    }, $class;
    $self->{dbh} = $o{dbh} if $o{dbh};
    return $self;
}

sub log ($self, @l) { $self->{log}->(@l) }

# ---- the settings, re-read for every SMTP connection so a config change needs no restart ----

sub settings ($self) {
    my $cfg = ref $self->{config} eq 'HASH' ? $self->{config} : ($self->{config} //= Hearth::Config->new)->load;
    my $m = ref $cfg->{features}{mail} eq 'HASH' ? $cfg->{features}{mail} : {};
    my $bd = lc($cfg->{base_domain} // 'localhost');
    my $url = $m->{block_link_url} // "https://login.$bd";
    $url =~ s{/+$}{};
    my $mode = lc($m->{block_link} // 'off');
    my $cal = calendar_settings($m, $bd);
    return { mode => $mode, url => $url, base_domain => $bd, cfg => $cfg, cal => $cal, reply => reply_on($m, $mode, $cal) };
}
sub mode_on ($mode) { return $mode =~ /^(header|body|both)$/ ? 1 : 0 }
# features.mail.reply_identity: on whenever the milter runs (the block link in any mode, or the calendar links), unless set false
sub reply_on ($m, $mode, $cal) { return ((mode_on($mode) || $cal) && !(ref $m eq 'HASH' && exists $m->{reply_identity} && !bool($m->{reply_identity}))) ? 1 : 0 }
# features.mail.calendar_links: off (unset, false), true, or { url, ttl_days, excerpt_chars, enabled }; undef when off, else the
# settings with their defaults (the link points at calendar.<base_domain>, lives 30 days, keeps 16000 characters of text)
sub calendar_settings ($m, $bd) {
    my $c = ref $m eq 'HASH' ? $m->{calendar_links} : undef;
    return undef unless defined $c && (ref $c eq 'HASH' ? !(exists $c->{enabled} && !bool($c->{enabled})) : bool($c));
    $c = {} unless ref $c eq 'HASH';
    my $url = $c->{url} // "https://calendar.$bd";
    $url =~ s{/+$}{};
    my $int = sub ($v, $d, $lo, $hi) { return (defined $v && $v =~ /^\d+$/ && $v >= $lo && $v <= $hi) ? $v + 0 : $d };
    return { url => $url, ttl_days => $int->($c->{ttl_days}, 30, 1, 365), excerpt_chars => $int->($c->{excerpt_chars}, 16000, 0, 100000) };
}

# one handle per process, remade after a fork or a lost connection
sub dbh ($self) {
    if (my $h = $self->{dbh}) {
        return $h if ($self->{dbh_pid} // $$) == $$ && (!$h->can('ping') || eval { $h->ping });
        delete $self->{dbh};
    }
    my $cfg = $self->settings->{cfg};
    $self->{dbh_pid} = $$;
    return $self->{dbh} = $self->{connect} ? $self->{connect}->($cfg) : Hearth::DB::Client->connect($cfg);
}
sub store ($self) { return Hearth::Mail::BlockLink::Store->new(dbh => $self->dbh) }

# ---- resolution: the recipient as Postfix delivers it ------------------------------------
# The exact address first (an enabled alias, or an account's own address: Postfix's
# user@domain lookup), then the domain: an explicit catch-all (@domain), else the account
# whose own domain it is (shop@ann.example.com is ann's: Hearth::Mail's alias map, same
# order). Postfix refuses a paused alias before this milter hears of it, so one never gets here.
sub resolve ($self, $address) {
    my $r = $self->resolve_any($address) or return undef;
    return $r->{kind} eq 'primary' ? $r : $self->_unless_opted_out($r);
}
# the same, whether or not the account asked for no block link: the calendar's switch is its own
sub resolve_any ($self, $address) {
    my $addr = lc($address // '');
    $addr =~ s/^<|>$//g;
    return undef unless $addr =~ /^[^\s@]+@([^\s@]+)$/;
    my $domain = $1;
    my $dbh = $self->dbh;
    my ($id) = $dbh->selectrow_array('SELECT l.account_id FROM identity.aliases l JOIN identity.accounts a USING (account_id) WHERE lower(l.address) = ? AND l.enabled AND a.status = \'active\'', undef, $addr);
    return { address => $addr, account_id => $id + 0, kind => 'alias' } if defined $id;
    ($id) = $dbh->selectrow_array('SELECT account_id FROM identity.accounts WHERE lower(email) = ? AND status = \'active\'', undef, $addr);
    return { address => $addr, account_id => $id + 0, kind => 'primary' } if defined $id;
    ($id) = $dbh->selectrow_array('SELECT l.account_id FROM identity.aliases l JOIN identity.accounts a USING (account_id) WHERE lower(l.address) = ? AND l.enabled AND a.status = \'active\'', undef, "\@$domain");
    return { address => $addr, account_id => $id + 0, kind => 'catchall' } if defined $id;
    ($id) = $dbh->selectrow_array('SELECT account_id FROM identity.accounts WHERE replace(lower(email), \'@\', \'.\') = ? AND status = \'active\'', undef, $domain);
    return { address => $addr, account_id => $id + 0, kind => 'domain' } if defined $id;
    return undef;
}
# an account that asked for no link (the account page) is left out of the message's recipients,
# so its address never shows on the page either; the table missing (an older schema) means nobody did
sub _unless_opted_out ($self, $r) { return $self->store->opted_out($r->{account_id}) ? undef : $r }

# does this set of recipients earn a link? (an alias, a catch-all hit or an address at an account's
# own domain among them; a message to primary addresses only has nothing to block)
sub wants_link ($recipients) { return (grep { $_->{kind} ne 'primary' } @{ $recipients // [] }) ? 1 : 0 }

# ---- what goes into the message -----------------------------------------------------

sub link_url ($url, $token) { return "$url/block/$token" }
sub header_value ($link) { return "<$link>" }

my $TEXT = 'This message was sent to one of your addresses. To block that address:';
# "Reply from the alias": the line under a message that came to a masked address, so the reader knows a reply
# keeps that address as its sender (reply_rewrite below does it for a reply From the account's own address; a
# client that sends as the masked address needs no help). It names the masked address only, never the account's
# own one -- the thing a masked address hides, and footers get forwarded.
sub reply_line ($alias) { return "Reply from the alias: a reply to this message goes out from $alias." }
# Among ONE account's recipients ([ { address, account_id, kind } ], all the same account), the address the message was
# addressed to: the first of them on the To line, else the first on Cc, else the first envelope recipient (Bcc, a list).
# $meta carries the message's To and Cc headers (lowercased names), as `header` kept them. Returns { address, kind, via }.
sub _winner ($rcpts, $meta) {
    my %mine = map { lc($_->{address}) => $_ } @$rcpts;
    for my $h (qw(to cc)) {
        for my $addr (map { lc } ($meta->{$h} // '') =~ /([^\s<>,;"'()\[\]]+@[^\s<>,;"'()\[\]]+)/g) {
            $addr =~ s/\.+$//;
            return { %{ $mine{$addr} }, via => $h } if $mine{$addr};
        }
    }
    return { %{ $rcpts->[0] }, via => 'envelope' };
}
# Which masked address the footer line names, or undef. A milter edits ONE body for every recipient of the transaction,
# so the line is written only when the recipients are all one account's -- with two accounts it would have to name
# both, and one person's alias is nobody else's business. The account's own address winning means no line (a reply
# from it changes nothing).
sub reply_alias ($rcpts, $meta = {}) {
    my @r = grep { ref $_ eq 'HASH' && defined $_->{address} } @{ $rcpts // [] };
    my %acct = map { ($_->{account_id} // '') => 1 } @r;
    return undef unless keys %acct == 1;
    my $w = _winner(\@r, $meta);
    return ($w->{kind} // '') eq 'primary' ? undef : $w->{address};
}
# What the reply identity records: for EVERY account the message came to (two accounts get a row each -- a row is
# private, unlike the footer line), its winner, unless that is the account's own address. [ { account_id, address, via } ]
sub reply_choices ($rcpts, $meta = {}) {
    my (%by, @order);
    for my $r (grep { ref $_ eq 'HASH' && defined $_->{address} && defined $_->{account_id} } @{ $rcpts // [] }) {
        push @order, $r->{account_id} unless $by{ $r->{account_id} };
        push @{ $by{ $r->{account_id} } }, $r;
    }
    my @out;
    for my $id (@order) {
        my $w = _winner($by{$id}, $meta);
        next if ($w->{kind} // '') eq 'primary';
        push @out, { account_id => $id, address => $w->{address}, via => $w->{via} };
    }
    return @out;
}
# could anything be recorded? (a masked address among the recipients; decided before the headers are in)
sub reply_possible ($rcpts) { return wants_link($rcpts) }

# ---- the reply's headers --------------------------------------------------------------------
# A Message-ID or In-Reply-To value -> the bare id between the angle brackets (the first, if several), or a bare
# left@right token when the client wrote no brackets. Whitespace dropped, CASE KEPT (RFC 5322 ids compare byte for
# byte); capped at one header line (998) so a pathological header never becomes a huge key. undef when there is none.
sub message_id ($raw) { return Hearth::Mail::BlockLink::Store::message_id_of($raw) }
# the LAST id in a References header is the direct parent (RFC 5322 3.6.4); used when a client sent References but no In-Reply-To
sub last_reference ($raw) {
    return undef unless defined $raw;
    my @ids = $raw =~ /<\s*([^<>\s]+)\s*>/g;
    return @ids ? $ids[-1] : undef;
}
# The one address in a single-mailbox header (From, Reply-To, Sender), lowercased, or undef: two mailboxes, a group,
# anything this cannot read with certainty -- the caller then leaves the header alone.
sub single_address ($raw) {
    return undef unless defined $raw;
    (my $v = $raw) =~ s/\r?\n[ \t]+/ /g;
    $v =~ s/^\s+|\s+$//g;
    return lc $1 if $v =~ /\A(?:"(?:[^"\\]|\\.)*"|[^<>",;]*)?\s*<\s*([^\s<>,;"]+\@[^\s<>,;"]+)\s*>\z/;
    return lc $1 if $v =~ /\A([^\s<>,;"()]+\@[^\s<>,;"()]+)\z/;
    return undef;
}
# The header with its address swapped from $old to $new, the display name kept byte for byte (an encoded word must not
# be re-quoted): "Name <old>" -> "Name <new>", a bare "old" -> "new". A display name that names the old address is
# dropped -- "ann@example.com <masked>" would hand out what the masked address hides. undef when the header is not
# exactly one mailbox at $old.
sub rewrite_address ($raw, $old, $new) {
    return undef unless defined $raw && defined $old && defined $new;
    return undef unless (single_address($raw) // '') eq lc $old;
    (my $v = $raw) =~ s/\r?\n[ \t]+/ /g;
    $v =~ s/^\s+|\s+$//g;
    if ($v =~ /\A(.*?)<\s*\Q$old\E\s*>\z/is) {
        my $name = $1;
        return $new if index(lc $name, lc $old) >= 0;
        return "$name<$new>";
    }
    return lc($v) eq lc($old) ? $new : undef;
}

# The footer is a list of lines: the reply line (a masked address the message came to), the block line (when the
# message earns a block link) and the calendar line (when a consenting recipient is on it). Any may be undef.
sub footer_text ($link, $cal = undef, $reply = undef) {
    return "\n\n-- \n" . join("\n", (defined $reply ? reply_line($reply) : ()), (defined $link ? ($TEXT, $link) : ()), (defined $cal ? "Add this to your calendar: $cal" : ())) . "\n";
}
sub _esc ($t) { return $t =~ s/&/&amp;/gr =~ s/</&lt;/gr =~ s/>/&gt;/gr =~ s/"/&quot;/gr }
sub footer_html ($link, $cal = undef, $reply = undef) {
    my @l = ((defined $reply ? _esc(reply_line($reply)) : ()),
             (defined $link ? 'This message was sent to one of your addresses. <a href="' . _esc($link) . '">To block that address</a>' : ()),
             (defined $cal ? '<a href="' . _esc($cal) . '">Add this to your calendar</a>' : ()));
    return qq{<div style="margin-top:1em;padding-top:.6em;border-top:1px solid #ccc;font-size:12px;color:#777;font-family:sans-serif">} . join('<br>', @l) . '</div>';
}

# a signed or encrypted message keeps its body: a footer inside the signed part breaks
# the signature, outside it is the first thing a careful reader distrusts
sub is_protected ($content_type) {
    my $ct = lc($content_type // '');
    return $ct =~ m{^\s*(?:multipart/(?:signed|encrypted)|application/(?:x-)?pkcs7-(?:mime|signature)|application/pgp-(?:encrypted|signature))} ? 1 : 0;
}

# The body with the footer in every text/plain and text/html leaf, for replacebody (CRLF),
# or undef when nothing was touched: a protected message, an attachment-only one, a body
# Email::MIME cannot make sense of. $headers is the message's MIME headers as text
# (Content-Type, Content-Transfer-Encoding at least); each leaf is decoded and
# re-encoded in its own transfer encoding, the boundaries stay.
sub inject_footer ($headers, $body, $link, $cal = undef, $reply = undef) {
    require Email::MIME;
    my $hdr = $headers // '';
    $hdr =~ s/\r\n/\n/g;
    $hdr .= "\n" if length $hdr && $hdr !~ /\n\z/;
    $hdr = "Content-Type: text/plain\n" unless $hdr =~ /\S/;       # no MIME headers at all: RFC 2045's default (and Email::Simple needs a header)
    my ($ct) = $hdr =~ /^Content-Type:\s*([^\n]*(?:\n[ \t][^\n]*)*)/mi;
    return undef if is_protected($ct);
    # work in LF: a quoted-printable encoder turns a CR into =0D, which would double every line end once CRLF comes back
    my $msg = Email::MIME->new($hdr . "\n" . ($body =~ s/\r\n/\n/gr));
    my ($text, $html) = (footer_text($link, $cal, $reply), footer_html($link, $cal, $reply));
    my $touched = 0;
    $msg->walk_parts(sub ($part) {
        return if $part->subparts;
        my $pct = lc($part->content_type // 'text/plain');
        if ($pct =~ m{^\s*text/plain\b}) {
            my $b = $part->body;
            return if $b =~ /^-----BEGIN PGP (?:SIGNED )?MESSAGE-----/m;     # inline PGP: leave it whole
            $part->body_set($b . $text);
            $touched = 1;
        }
        elsif ($pct =~ m{^\s*text/html\b}) {
            my $b = $part->body;
            $b =~ s{</body\s*>}{$html$&}i or $b .= $html;
            $part->body_set($b);
            $touched = 1;
        }
    });
    return undef unless $touched;
    my $out = $msg->as_string;
    $out =~ s/\A.*?\r?\n\r?\n//s;          # the message keeps its own top headers
    $out =~ s/\A(?:\r?\n)+// unless $body =~ /\A\r?\n/;   # Email::MIME opens a rebuilt multipart with a blank line the original did not have
    $out =~ s/\r?\n/\r\n/g;
    return $out;
}

# ---- the milter callbacks -----------------------------------------------------------------
# One hash of closures over $self; every one of them fails open.

my @KEEP = qw(content-type content-transfer-encoding mime-version);
my @META = qw(message-id subject from date to cc); # what the calendar's row records of the message, To/Cc for the reply line, Message-ID for the reply identity (the first of each)
my @REPLY = qw(from reply-to sender in-reply-to references);   # what a submitted message's rewrite reads (the first of each)

# The marker of a chosen From: on an authenticated submission, `yes` keeps the From the client wrote (the reply identity
# is a default, not an override). Only the account itself can set it (the {auth_authen} login), and all it can do is
# keep the account's own choice of its own addresses -- Postfix's sender maps still decide what it may send from. The
# milter deletes every copy of the header from every message it sees (submitted, inbound, a client's own), so it never
# reaches a mailbox and one arriving from outside means nothing.
use constant CHOSEN_HEADER => 'X-Hearth-From-Chosen';
sub chosen_value ($v) { return (defined $v && $v =~ /^\s*(?:yes|true|1)\s*$/i) ? 1 : 0 }

# the calendar half of a message: a row, the header value (the link), and the excerpt kept. Own eval at the call: a calendar that
# cannot be written costs the message its calendar link, never its block link or its delivery.
sub cal_link ($self, $priv) {
    my $cal = $priv->{cal};
    my $m = $priv->{meta};
    my $excerpt = $priv->{too_big} ? '' : Hearth::Calendar::MailExtract::text_excerpt($priv->{headers}, $priv->{body}, $cal->{excerpt_chars});
    my $dec = sub ($v) { my $t = $v // ''; $t =~ s/\s+/ /g; $t =~ s/^\s+|\s+$//g; return eval { require Encode; Encode::decode('MIME-Header', $t) } // $t };
    my $token = $self->cal_store->create(accounts => $priv->{cal_accounts}, ttl_days => $cal->{ttl_days}, excerpt => $excerpt,
        message_id => substr($dec->($m->{'message-id'}), 0, 500), subject => substr($dec->($m->{subject}), 0, 500), sender => substr($dec->($m->{from}), 0, 500), sent_at => substr($dec->($m->{date}), 0, 100));
    return "$cal->{url}/app/m/$token";
}
sub cal_store ($self) { return Hearth::Calendar::MailLinks->new(dbh => $self->dbh) }

# the reply identity's inbound half: a row per account the message came to through a masked address; returns how many
sub record_replies ($self, $priv) {
    my $mid = message_id($priv->{meta}{'message-id'}) // return 0;
    my @c = reply_choices($priv->{all}, $priv->{meta}) or return 0;
    return 0 unless $self->store->reply_table_ok;      # an older schema: nothing to record into (hearth apply migrates)
    my $n = 0;
    $n += $self->store->record_reply($_->{account_id}, $mid, $_->{address}, $_->{via}) for @c;
    return $n;
}

# The reply identity's submission half: a reply by the authenticated account From its own address to a message that came
# to one of its masked addresses leaves From that address. Returns the account id when it rewrote, else undef (and why,
# for the log). Everything it checks again at this moment: the login is an account's own address, the record is THIS
# account's, the recorded address still resolves to the account and is not paused (a blocked address takes no mail, so
# nothing leaves from it either), the From header is one mailbox at the own address.
sub reply_rewrite ($self, $ctx, $priv) {
    my $login = $priv->{submission};
    my $h = $priv->{hdr};
    return (undef, 'the sender chose this From') if $priv->{chosen};
    my $from = single_address($h->{from}) // return (undef, 'From is not one plain mailbox');
    return (undef, 'From is not the own address') unless $from eq $login;    # the client chose a sender of its own (an identity): left alone
    my $parent = message_id($h->{'in-reply-to'}) // last_reference($h->{references}) // return (undef, 'not a reply');
    my $acct = $self->resolve_any($login);
    return (undef, 'the login is not an account\'s own address') unless $acct && $acct->{kind} eq 'primary';
    my $alias = $self->store->reply_address($acct->{account_id}, $parent) // return (undef, 'the original is not recorded for this account');
    return (undef, 'the recorded address is the own address') if $alias eq $login;
    my $r = $self->resolve_any($alias);
    return (undef, 'the recorded address is no longer the account\'s') unless $r && $r->{account_id} == $acct->{account_id} && $r->{kind} ne 'primary';
    return (undef, 'the recorded address is blocked') if $self->store->paused($alias);
    my $new = rewrite_address($h->{from}, $login, $alias) // return (undef, 'From could not be rewritten');
    $ctx->chgheader('From', 1, $new);
    for my $n (qw(reply-to sender)) {               # a Reply-To or Sender naming the own address would hand out what the masked address hides
        next unless defined $h->{$n} && (single_address($h->{$n}) // '') eq $login;
        my $v = rewrite_address($h->{$n}, $login, $alias) // next;
        $ctx->chgheader($n eq 'reply-to' ? 'Reply-To' : 'Sender', 1, $v);
    }
    my $env = eval { $ctx->chgfrom("<$alias>"); 1 } ? 1 : 0;    # the envelope too (Return-Path), where the MTA allows it (Postfix does; milter protocol 6)
    return ($acct->{account_id}, $r->{kind}, $env);
}

sub callbacks ($self) {
    my $cont = sub { $self->{continue} };
    # a message earns a block link (an alias, a catch-all hit or an own-domain address among its recipients), a calendar link,
    # or a reply-identity record; a submitted message is decided at end-of-message
    my $decide = sub ($priv) {
        return if $priv->{submission};
        $priv->{skip} //= 'no alias' unless ($priv->{block_on} && wants_link($priv->{rcpts})) || @{ $priv->{cal_accounts} } || ($priv->{reply} && reply_possible($priv->{all}));
    };
    my $guard = sub ($what, $code) {
        my $rc = eval { $code->(); 1 };
        $self->log("$what: " . ($@ =~ s/\s+$//r) . ' -- the message goes through untouched') unless $rc;
        return $cont->();
    };
    return {
        connect => sub ($ctx, @) { $ctx->setpriv({}); $cont->() },
        envfrom => sub ($ctx, @) {
            $guard->('envfrom', sub {
                my $s = $self->settings;
                my $block_on = mode_on($s->{mode}) ? 1 : 0;
                my $priv = { mode => $s->{mode}, block_on => $block_on, url => $s->{url}, cal => $s->{cal}, reply => $s->{reply}, cal_accounts => [], cal_seen => {}, meta => {},
                             rcpts => [], seen => {}, all => [], all_seen => {}, headers => '', body => '', body_len => 0 };
                $priv->{keep} = ($s->{cal} || $s->{mode} =~ /^(?:body|both)$/) ? 1 : 0;         # does anything need the headers and the body kept?
                my $auth = eval { $ctx->getsymval('{auth_authen}') };
                my $daemon = eval { $ctx->getsymval('{daemon_name}') } // '';
                if (defined $auth && length $auth) {
                    # an authenticated client (submission) is one of ours sending out: no link; the reply identity may change its sender
                    $priv = { submission => lc $auth, hdr => {} };
                    $priv->{skip} = 'authenticated' unless $s->{reply};
                }
                elsif ($daemon eq 'ORIGINATING') { $priv->{skip} = 'submission' }
                else { $priv->{skip} = 'off' unless $block_on || $s->{cal} }
                $ctx->setpriv($priv);
            });
        },
        envrcpt => sub ($ctx, @args) {
            my $priv = $ctx->getpriv or return $cont->();
            return $cont->() if $priv->{skip} || $priv->{submission};
            $guard->('envrcpt', sub {
                my $r = $self->resolve_any($args[0]) or return;
                push @{ $priv->{all} }, $r if $priv->{reply} && !$priv->{all_seen}{ $r->{address} }++;
                if ($priv->{block_on}) {
                    my $b = $r->{kind} eq 'primary' ? $r : $self->_unless_opted_out($r);
                    push @{ $priv->{rcpts} }, $b if $b && !$priv->{seen}{ $b->{address} }++;
                }
                if ($priv->{cal} && !$priv->{cal_seen}{ $r->{account_id} }++) {
                    my $ok = eval { $priv->{cal_ok} //= $self->cal_store->tables_ok };
                    $self->log("calendar links: $@" =~ s/\s+$//r) if !defined $ok && $@;
                    push @{ $priv->{cal_accounts} }, $r->{account_id} if $ok && $self->cal_store->enabled_among($r->{account_id});
                }
            });
        },
        header => sub ($ctx, $name, $value) {
            my $priv = $ctx->getpriv or return $cont->();
            my $n = lc($name // '');
            if ($n eq lc CHOSEN_HEADER) {        # counted whatever else happens: every copy is deleted at end-of-message
                $priv->{chosen_n}++;
                $priv->{chosen} = 1 if $priv->{submission} && chosen_value($value);
                return $cont->();
            }
            return $cont->() if $priv->{skip};
            if ($priv->{submission}) { $priv->{hdr}{$n} //= $value if grep { $n eq $_ } @REPLY; return $cont->() }
            return $cont->() unless $priv->{keep} || $priv->{reply};
            if ($priv->{keep} && grep { $n eq $_ } @KEEP) { $priv->{headers} .= "$name: $value\n" }
            $priv->{meta}{$n} //= $value if grep { $n eq $_ } @META;
            $cont->();
        },
        # every RCPT is in: a message that earns nothing gets nothing, and its headers and body need not be kept
        # (guarded like the rest: a connection whose envfrom failed carries an empty priv)
        data => sub ($ctx) { my $priv = $ctx->getpriv or return $cont->(); return $cont->() if $priv->{skip}; $guard->('data', sub { $decide->($priv) }) },
        eoh  => sub ($ctx) { my $priv = $ctx->getpriv or return $cont->(); return $cont->() if $priv->{skip}; $guard->('eoh',  sub { $decide->($priv) }) },
        body => sub ($ctx, $chunk, $len = undef) {
            my $priv = $ctx->getpriv or return $cont->();
            return $cont->() if $priv->{skip} || !$priv->{keep};
            $priv->{body_len} += length $chunk;
            if ($priv->{body_len} > $self->{max_body}) { $priv->{body} = ''; $priv->{too_big} = 1 }
            else { $priv->{body} .= $chunk }
            $cont->();
        },
        eom => sub ($ctx) {
            my $priv = $ctx->getpriv or return $cont->();
            if (my $n = $priv->{chosen_n}) {     # the marker never travels on: deleted last to first (a header's index is 1-based)
                $guard->('eom', sub { $ctx->chgheader(CHOSEN_HEADER, $_, '') for reverse 1 .. $n });
            }
            if ($priv->{skip}) { $ctx->setpriv({}); return $cont->() }
            if ($priv->{submission}) {
                $guard->('eom', sub {
                    my ($id, $kind, $env) = $self->reply_rewrite($ctx, $priv);
                    $self->log("reply identity: a reply by account $id goes out from the masked address ($kind) the original came to -- From" . ($env ? ' and the envelope sender' : ' (the envelope sender could not be changed)') . ' rewritten') if defined $id;
                    $self->log('reply identity: the sender chose its From -- left as written') if !defined $id && $priv->{chosen} && defined($priv->{hdr}{'in-reply-to'} // $priv->{hdr}{references});
                });
                $ctx->setpriv({});
                return $cont->();
            }
            $guard->('eom', sub {
                my ($link, $cal_url);
                my $block = $priv->{block_on} && wants_link($priv->{rcpts});
                if ($block) {
                    my $token = $self->store->create($priv->{rcpts});
                    $link = link_url($priv->{url}, $token);
                    $ctx->addheader('List-Unsubscribe', header_value($link)) if $priv->{mode} ne 'body';
                }
                if (@{ $priv->{cal_accounts} }) {
                    $cal_url = eval { $self->cal_link($priv) };
                    if (defined $cal_url) { $ctx->addheader('X-Hearth-Calendar', $cal_url) }
                    else { $self->log('calendar link: ' . ($@ =~ s/\s+$//r) . ' -- no calendar link on this message') }
                }
                my $footer = 'no';
                my $blink = ($block && $priv->{mode} ne 'header') ? $link : undef;       # a header-only block link has no footer line
                # the reply line rides with the block footer: the same modes, and an opted-out account's addresses are not among the
                # recipients, so its footer opt-out covers both lines; with the reply identity off the line would be untrue, so none
                my $reply = (defined $blink && $priv->{reply}) ? reply_alias($priv->{rcpts}, $priv->{meta}) : undef;
                if ((defined $blink || defined $cal_url) && !$priv->{too_big}) {
                    my $new = inject_footer($priv->{headers}, $priv->{body}, $blink, $cal_url, $reply);
                    if (defined $new) {
                        for (my $at = 0; $at < length $new; $at += 65535) { $ctx->replacebody(substr($new, $at, 65535)) }   # a milter packet carries 64 KiB
                        $footer = 'yes';
                    }
                }
                # the reply identity's record, whatever the mode and the opt-out: a reply goes out from the address the message came to
                my $recorded = 0;
                if ($priv->{reply}) {
                    $recorded = eval { $self->record_replies($priv) } // do { $self->log('reply identity: ' . ($@ =~ s/\s+$//r) . ' -- nothing recorded for this message'); 0 };
                }
                my $rec = $recorded ? ", reply identity for $recorded account" . ($recorded == 1 ? '' : 's') : '';
                my %k; $k{ $_->{kind} }++ for @{ $priv->{rcpts} };
                my $cals = defined $cal_url ? scalar @{ $priv->{cal_accounts} } : 0;
                if ($block) {
                    $self->log(sprintf('link added: %d recipient%s (%s), header %s, footer %s%s%s%s', scalar @{ $priv->{rcpts} }, @{ $priv->{rcpts} } == 1 ? '' : 's',
                                       join(', ', map { "$k{$_} $_" } sort keys %k), $priv->{mode} ne 'body' ? 'yes' : 'no', $priv->{too_big} ? 'no (body too big)' : $footer,
                                       ($footer eq 'yes' && defined $reply) ? ' with the reply line' : '',
                                       $cals ? ", calendar link for $cals account" . ($cals == 1 ? '' : 's') : '', $rec));
                }
                elsif ($cals) { $self->log("calendar link for $cals account" . ($cals == 1 ? '' : 's') . ", footer " . ($priv->{too_big} ? 'no (body too big)' : $footer) . $rec) }
                elsif ($recorded) { $self->log("reply identity recorded for $recorded account" . ($recorded == 1 ? '' : 's')) }
            });
            $ctx->setpriv({});
            $cont->();
        },
        abort => sub ($ctx) { $ctx->setpriv({}); $cont->() },
        close => sub ($ctx) { $ctx->setpriv(undef); $cont->() },
    };
}

# ---- the daemon ---------------------------------------------------------------------------

sub listen ($self) { return $self->{listen} // 'inet:8893@127.0.0.1' }
sub version_file { return ($ENV{RUNTIME_DIRECTORY} // '/run/hearth-mail-blocklink') . '/version' }

sub run ($self, @argv) {
    while (@argv) {
        my $a = shift @argv;
        if ($a =~ /^(?:-l|--listen)(?:=(.+))?$/) { $self->{listen} = $1 // shift @argv }
        else { die "usage: hearth-mail-blocklink [--listen inet:8893\@127.0.0.1]\n" }
    }
    require Sendmail::PMilter;
    $self->{continue} = Sendmail::PMilter::SMFIS_CONTINUE();
    my $s = $self->settings;
    $self->log("hearth-mail-blocklink $Hearth::VERSION: block_link $s->{mode}, links at $s->{url}/block/..." . ($s->{cal} ? ", calendar links at $s->{cal}{url}/app/m/..., $s->{cal}{ttl_days} days" : '')
               . ', reply identity ' . ($s->{reply} ? 'on' : 'off') . ', listening on ' . $self->listen);
    # the version this process runs, for `hearth apply` to restart one left over from an older hearthd
    eval { spew_atomic(version_file(), "$Hearth::VERSION\n") } or $self->log('cannot write ' . version_file() . ': ' . ($@ =~ s/\s+$//r));
    my $milter = Sendmail::PMilter->new;
    $milter->setconn($self->listen) or die 'cannot listen on ' . $self->listen . ": $!\n";
    # add a header and replace the body (the links), change a header (the reply identity) and, where this PMilter knows the
    # flag, the envelope sender too; an older Sendmail::PMilter has no SMFIF_CHGFROM -- then the From alone is rewritten and the
    # start line says so (naming the constant outright killed the daemon at start on such a system: a restart loop)
    my $chgfrom = Sendmail::PMilter->can('SMFIF_CHGFROM') ? Sendmail::PMilter::SMFIF_CHGFROM() : 0;
    $self->log('this Sendmail::PMilter cannot change the envelope sender: a reply from a masked address keeps its Return-Path (the From is rewritten)') unless $chgfrom;
    $milter->register('hearth-mail-blocklink', $self->callbacks,
                      Sendmail::PMilter::SMFIF_ADDHDRS() | Sendmail::PMilter::SMFIF_CHGBODY() | Sendmail::PMilter::SMFIF_CHGHDRS() | $chgfrom);
    $milter->main(20);      # postfork: a child per SMTP connection, at most 20 at once
    return 0;
}

1;
