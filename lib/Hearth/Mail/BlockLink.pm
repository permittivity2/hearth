package Hearth::Mail::BlockLink;
use v5.36;
use Hearth;
use Hearth::Config;
use Hearth::DB::Client;
use Hearth::Mail::BlockLink::Store;
use Hearth::Util qw(bool spew_atomic);

# The click-to-block link: a milter (hearth-mail-blocklink.service, user hearth-mail,
# inet:127.0.0.1:8893) that puts one link into every inbound message addressed to an
# alias, a catch-all or the own domain of a suite account. The link opens the login service's
# /block/<token> page, where the signed-in recipient pauses the alias the message came
# to -- from any mail client, not only webmail. features.mail.block_link says how the
# link travels: `header` (List-Unsubscribe), `body` (a short footer in every text part),
# `both`; `off` (the default) and this daemon is not even running.
#
# What it never does: block anything itself (the page does, on a POST by the signed-in
# owner -- a link in a mail is quoted into replies, so it is no credential, and link
# prescanners GET every URL they see), touch mail an authenticated client submits
# (outbound mail gets no link), log a token or a body, or hold mail up: every callback
# fails open -- an error is logged and the message goes through untouched.
#
# Postfix puts this milter last in smtpd_milters, after opendkim and rspamd, so inbound
# DKIM verification sees the untouched body. One message has one body for every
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
    return { mode => lc($m->{block_link} // 'off'), url => $url, base_domain => $bd, cfg => $cfg };
}
sub mode_on ($mode) { return $mode =~ /^(header|body|both)$/ ? 1 : 0 }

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
    my $addr = lc($address // '');
    $addr =~ s/^<|>$//g;
    return undef unless $addr =~ /^[^\s@]+@([^\s@]+)$/;
    my $domain = $1;
    my $dbh = $self->dbh;
    my ($id) = $dbh->selectrow_array('SELECT l.account_id FROM identity.aliases l JOIN identity.accounts a USING (account_id) WHERE lower(l.address) = ? AND l.enabled AND a.status = \'active\'', undef, $addr);
    return $self->_unless_opted_out({ address => $addr, account_id => $id + 0, kind => 'alias' }) if defined $id;
    ($id) = $dbh->selectrow_array('SELECT account_id FROM identity.accounts WHERE lower(email) = ? AND status = \'active\'', undef, $addr);
    return { address => $addr, account_id => $id + 0, kind => 'primary' } if defined $id;
    ($id) = $dbh->selectrow_array('SELECT l.account_id FROM identity.aliases l JOIN identity.accounts a USING (account_id) WHERE lower(l.address) = ? AND l.enabled AND a.status = \'active\'', undef, "\@$domain");
    return $self->_unless_opted_out({ address => $addr, account_id => $id + 0, kind => 'catchall' }) if defined $id;
    ($id) = $dbh->selectrow_array('SELECT account_id FROM identity.accounts WHERE replace(lower(email), \'@\', \'.\') = ? AND status = \'active\'', undef, $domain);
    return $self->_unless_opted_out({ address => $addr, account_id => $id + 0, kind => 'domain' }) if defined $id;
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
sub footer_text ($link) { return "\n\n-- \n$TEXT\n$link\n" }
sub footer_html ($link) {
    my $esc = $link =~ s/&/&amp;/gr =~ s/</&lt;/gr =~ s/>/&gt;/gr =~ s/"/&quot;/gr;
    return qq{<div style="margin-top:1em;padding-top:.6em;border-top:1px solid #ccc;font-size:12px;color:#777;font-family:sans-serif">}
         . qq{This message was sent to one of your addresses. <a href="$esc">To block that address</a></div>};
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
sub inject_footer ($headers, $body, $link) {
    require Email::MIME;
    my $hdr = $headers // '';
    $hdr =~ s/\r\n/\n/g;
    $hdr .= "\n" if length $hdr && $hdr !~ /\n\z/;
    $hdr = "Content-Type: text/plain\n" unless $hdr =~ /\S/;       # no MIME headers at all: RFC 2045's default (and Email::Simple needs a header)
    my ($ct) = $hdr =~ /^Content-Type:\s*([^\n]*(?:\n[ \t][^\n]*)*)/mi;
    return undef if is_protected($ct);
    # work in LF: a quoted-printable encoder turns a CR into =0D, which would double every line end once CRLF comes back
    my $msg = Email::MIME->new($hdr . "\n" . ($body =~ s/\r\n/\n/gr));
    my ($text, $html) = (footer_text($link), footer_html($link));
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

sub callbacks ($self) {
    my $cont = sub { $self->{continue} };
    my $decide = sub ($priv) { $priv->{skip} //= 'no alias' unless wants_link($priv->{rcpts}) };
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
                my $priv = { mode => $s->{mode}, url => $s->{url}, rcpts => [], seen => {}, headers => '', body => '', body_len => 0 };
                # an authenticated client (submission) is one of ours sending out: no link
                my $auth = eval { $ctx->getsymval('{auth_authen}') };
                my $daemon = eval { $ctx->getsymval('{daemon_name}') } // '';
                $priv->{skip} = 'authenticated' if defined $auth && length $auth;
                $priv->{skip} //= 'submission' if $daemon eq 'ORIGINATING';
                $priv->{skip} //= 'off' unless mode_on($s->{mode});
                $ctx->setpriv($priv);
            });
        },
        envrcpt => sub ($ctx, @args) {
            my $priv = $ctx->getpriv or return $cont->();
            return $cont->() if $priv->{skip};
            $guard->('envrcpt', sub {
                my $r = $self->resolve($args[0]) or return;
                push @{ $priv->{rcpts} }, $r unless $priv->{seen}{ $r->{address} }++;
            });
        },
        header => sub ($ctx, $name, $value) {
            my $priv = $ctx->getpriv or return $cont->();
            return $cont->() if $priv->{skip} || $priv->{mode} eq 'header' || !grep { lc($name // '') eq $_ } @KEEP;
            $priv->{headers} .= "$name: $value\n";
            $cont->();
        },
        # every RCPT is in: a message to primary addresses only gets nothing, and its headers and body need not be kept
        # (guarded like the rest: a connection whose envfrom failed carries an empty priv)
        data => sub ($ctx) { my $priv = $ctx->getpriv or return $cont->(); return $cont->() if $priv->{skip}; $guard->('data', sub { $decide->($priv) }) },
        eoh  => sub ($ctx) { my $priv = $ctx->getpriv or return $cont->(); return $cont->() if $priv->{skip}; $guard->('eoh',  sub { $decide->($priv) }) },
        body => sub ($ctx, $chunk, $len = undef) {
            my $priv = $ctx->getpriv or return $cont->();
            return $cont->() if $priv->{skip} || $priv->{mode} eq 'header';
            $priv->{body_len} += length $chunk;
            if ($priv->{body_len} > $self->{max_body}) { $priv->{body} = ''; $priv->{too_big} = 1 }
            else { $priv->{body} .= $chunk }
            $cont->();
        },
        eom => sub ($ctx) {
            my $priv = $ctx->getpriv or return $cont->();
            return $cont->() if $priv->{skip};
            $guard->('eom', sub {
                my $token = $self->store->create($priv->{rcpts});
                my $link = link_url($priv->{url}, $token);
                $ctx->addheader('List-Unsubscribe', header_value($link)) if $priv->{mode} ne 'body';
                my $footer = 'no';
                if ($priv->{mode} ne 'header' && !$priv->{too_big}) {
                    my $new = inject_footer($priv->{headers}, $priv->{body}, $link);
                    if (defined $new) {
                        for (my $at = 0; $at < length $new; $at += 65535) { $ctx->replacebody(substr($new, $at, 65535)) }   # a milter packet carries 64 KiB
                        $footer = 'yes';
                    }
                }
                my %k; $k{ $_->{kind} }++ for @{ $priv->{rcpts} };
                $self->log(sprintf('link added: %d recipient%s (%s), header %s, footer %s', scalar @{ $priv->{rcpts} }, @{ $priv->{rcpts} } == 1 ? '' : 's',
                                   join(', ', map { "$k{$_} $_" } sort keys %k), $priv->{mode} ne 'body' ? 'yes' : 'no', $priv->{too_big} ? 'no (body too big)' : $footer));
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
    $self->log("hearth-mail-blocklink $Hearth::VERSION: block_link $s->{mode}, links at $s->{url}/block/..., listening on " . $self->listen);
    # the version this process runs, for `hearth apply` to restart one left over from an older hearthd
    eval { spew_atomic(version_file(), "$Hearth::VERSION\n") } or $self->log('cannot write ' . version_file() . ': ' . ($@ =~ s/\s+$//r));
    my $milter = Sendmail::PMilter->new;
    $milter->setconn($self->listen) or die 'cannot listen on ' . $self->listen . ": $!\n";
    $milter->register('hearth-mail-blocklink', $self->callbacks, Sendmail::PMilter::SMFIF_ADDHDRS() | Sendmail::PMilter::SMFIF_CHGBODY());
    $milter->main(20);      # postfork: a child per SMTP connection, at most 20 at once
    return 0;
}

1;
