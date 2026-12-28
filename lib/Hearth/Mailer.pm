package Hearth::Mailer;
use v5.36;
use POSIX qw(strftime);
use MIME::Base64 qw(encode_base64);
use Hearth::Util qw(bool);

# One message to the suite's own Postfix over SMTP: 127.0.0.1:25 on a node that runs the
# mail feature, else the mail host's port 25 (features.login.smtp overrides). A suite
# account is a local recipient there, so no relaying and no credentials are involved.
# Not sendmail(1): the login daemon runs with NoNewPrivileges, where Postfix's setgid
# sendmail cannot queue anything. `transport` is injectable (tests).
#
# A message is plain text (utf-8, 8bit). With `attachments => [ { name, type, data, cid, inline } ]` it is
# multipart/mixed: the text first, then each attachment base64-encoded with its Content-Type, a
# Content-Disposition (inline when asked, attachment otherwise) naming the file, and a Content-ID when one is
# given -- the welcome mail's QR (Hearth::Login::Connect::welcome_parts); the text names the file.

sub new ($class, %o) {
    return bless { host => $o{host} // '127.0.0.1', port => $o{port} // 25, from => $o{from} // 'noreply@localhost',
                   transport => $o{transport}, timeout => $o{timeout} // 10 }, $class;
}

# the mailer for a suite, from its effective config
sub for_suite ($class, $cfg, %o) {
    my $bd    = $cfg->{base_domain} // 'localhost';
    my $login = ref $cfg->{features}{login} eq 'HASH' ? $cfg->{features}{login} : {};
    my $mail  = ref $cfg->{features}{mail}  eq 'HASH' ? $cfg->{features}{mail}  : {};
    my $hp = $login->{smtp} // (bool($mail->{enabled}) ? '127.0.0.1:25' : ($mail->{hostname} // "mail.$bd") . ':25');
    my ($host, $port) = $hp =~ /^(.+):(\d+)$/ ? ($1, $2) : ($hp, 25);
    return $class->new(host => $host, port => $port, from => $login->{mail_from} // "noreply\@$bd", %o);
}

sub where ($self) { return "$self->{host}:$self->{port}" }
sub from  ($self) { return $self->{from} }

sub message ($self, %m) {
    my $now  = $m{now} // time;
    my $date = strftime('%a, %d %b %Y %H:%M:%S %z', localtime $now);
    my @c = ('a' .. 'z', 0 .. 9);
    my $id = sprintf('<%d.%d.%s@%s>', $now, $$, join('', map { $c[ int rand @c ] } 1 .. 12), $self->{from} =~ s/.*@//r);
    my $body = $m{body} // ''; $body =~ s/\r?\n/\r\n/g;
    my @head = ("From: $self->{from}", "To: $m{to}", (defined $m{reply_to} && $m{reply_to} =~ /^[^\s@<>]+@[^\s@<>]+$/ ? ("Reply-To: $m{reply_to}") : ()), "Subject: $m{subject}", "Date: $date", "Message-ID: $id", 'MIME-Version: 1.0');
    my @att = grep { ref $_ eq 'HASH' && defined $_->{data} } @{ ref $m{attachments} eq 'ARRAY' ? $m{attachments} : [] };
    return join("\r\n", @head, 'Content-Type: text/plain; charset=utf-8', 'Content-Transfer-Encoding: 8bit', 'Auto-Submitted: auto-generated', '', $body) unless @att;
    my $b = '=_hearth_' . join('', map { $c[ int rand @c ] } 1 .. 24);
    my @parts = (join("\r\n", "--$b", 'Content-Type: text/plain; charset=utf-8', 'Content-Transfer-Encoding: 8bit', '', $body));
    for my $a (@att) {
        my $name = ($a->{name} // 'file') =~ s/[^A-Za-z0-9._-]+/_/gr;
        my $b64 = encode_base64($a->{data}, ''); $b64 =~ s/(.{76})/$1\r\n/g; $b64 =~ s/\r\n\z//;
        push @parts, join("\r\n", "--$b", 'Content-Type: ' . ($a->{type} // 'application/octet-stream') . "; name=\"$name\"", 'Content-Transfer-Encoding: base64',
                                    'Content-Disposition: ' . ($a->{inline} ? 'inline' : 'attachment') . "; filename=\"$name\"", (defined $a->{cid} ? ("Content-ID: <$a->{cid}>") : ()), '', $b64);
    }
    return join("\r\n", @head, "Content-Type: multipart/mixed; boundary=\"$b\"", 'Auto-Submitted: auto-generated', '', 'This is a multi-part message in MIME format.', @parts, "--$b--", '');
}

# send(to => ..., subject => ..., body => ..., reply_to => ...): 1, or dies with the reason
sub send ($self, %m) {
    die "mailer: '" . ($m{to} // '') . "' is not an address\n" unless ($m{to} // '') =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    my $msg = $self->message(%m);
    return $self->{transport}->($self->{from}, $m{to}, $msg) if $self->{transport};
    require Net::SMTP;
    my $smtp = Net::SMTP->new($self->{host}, Port => $self->{port}, Timeout => $self->{timeout})
        or die 'cannot reach the mail server at ' . $self->where . "\n";
    my $ok  = $smtp->mail($self->{from}) && $smtp->to($m{to}) && $smtp->data($msg);
    my $why = $ok ? '' : ($smtp->message // ''); $why =~ s/\s+$//;
    $smtp->quit;
    die 'the mail server at ' . $self->where . ' refused the message' . (length $why ? ": $why" : '') . "\n" unless $ok;
    return 1;
}

1;
