package Hearth::Calendar::Post;
use v5.36;
use Hearth::Util qw(valid_ipv4 random_token errmsg);

# The calendar's way to the mail server, as the person: an invitation goes out over submission (587, STARTTLS, XOAUTH2)
# from the organizer's own address, and the reply runner reads the organizer's INBOX over IMAP (993) for the guests'
# answers -- the way the API's mail abilities and the search daemon do it (Hearth::Mail::Client), with a two-minute access
# token of the calendar's own OAuth client (hearth-calendar) in identity.oauth_tokens, deleted as soon as the call is done.
# Postfix checks the sender against the account and counts the message against the account's mail-out limit like any
# other (docs/invites.md "Mail out while limited"): an invitation is ordinary mail of the person's.
#
# Where the mail server is: features.calendar.mail_host (an address or a name the certificate carries; mail_name/smtp_name
# beside it as for the API), else what the API would use (Hearth::API::Mail::settings: features.api/search/webmail.mail_host,
# the mail feature on this node, else the fleet overview's mail vip).
#
#   my $p = Hearth::Calendar::Post->new(cfg => $loaded, identity => $store, overview => sub { ... }, client => sub (%s) { ... });
#   $p->settings                                       { host, name, smtp_name, ca_file, ca_path } or undef
#   $p->send(account => { account_id, email }, from => ..., to => [..], message => $raw)   { queued } or dies with words
#   my ($imap, $done) = $p->imap($account)            a signed-in Hearth::Mail::Client; $done->() logs out and drops the token

use constant OAUTH_CLIENT  => 'hearth-calendar';
use constant TOKEN_SECONDS => 120;
use constant TIMEOUT       => 15;
use constant NO_MAIL_SERVER => 'no mail server is known to this calendar node (features.calendar.mail_host, or a mail node in the fleet overview)';

sub new ($class, %o) { return bless { %o }, $class }

sub settings ($self) {
    my $cfg = $self->{cfg} // {};
    my $bd = $cfg->{base_domain} // '';
    my $f = ref $cfg->{features}{calendar} eq 'HASH' ? $cfg->{features}{calendar} : {};
    my $str = sub ($v) { return (defined $v && !ref $v && $v =~ /\S/) ? lc($v =~ s/^\s+|\s+$//gr) : undef };
    if (defined(my $host = $str->($f->{mail_host}))) {
        my ($ca) = grep { -f } (($ENV{HEARTH_TLS_DIR} // '/etc/hearth/tls') . '/ca.crt', ($ENV{HEARTH_CA_DIR} // '/etc/hearth/ca') . '/ca.crt');
        return { host => $host, name => ($str->($f->{mail_name}) // (valid_ipv4($host) ? "imap.$bd" : $host)), smtp_name => ($str->($f->{smtp_name}) // (valid_ipv4($host) ? "smtp.$bd" : $host)),
                 ca_file => $ca, ca_path => '/etc/ssl/certs' };
    }
    require Hearth::API::Mail;
    return Hearth::API::Mail::settings($cfg, ($self->{overview} ? (overview => $self->{overview}) : ()));
}
sub client ($self, %s) { return $self->{client} ? $self->{client}->(%s) : do { require Hearth::Mail::Client; Hearth::Mail::Client->new(%s) } }

# the OAuth client the tokens belong to (identity.oauth_tokens has a foreign key to it): made when missing, its secret random
# and kept by nobody -- only Hearth writes its tokens
sub ensure_client ($self) {
    my $id = $self->{identity};
    return 1 if $self->{client_ok};
    return 0 unless $id->oauth_table_ok;
    $id->set_oauth_client(client_id => OAUTH_CLIENT, name => 'Hearth calendar', secret => random_token(48), redirect_uri => 'https://calendar.invalid/') unless $id->oauth_client(OAUTH_CLIENT);
    return $self->{client_ok} = 1;
}
sub mint ($self, $account) {
    $self->ensure_client or die "the identity schema has no OAuth tables here\n";
    my $raw = random_token(48, 'alnum');
    my $id = $self->{identity};
    $id->create_oauth_token(token => $raw, kind => 'access', client_id => OAUTH_CLIENT, session_id => undef, account_id => $account->{account_id}, seconds => TOKEN_SECONDS);
    return ($raw, sub { eval { $id->delete_oauth_token($raw) } });
}
sub send ($self, %m) {
    my $s = $self->settings or die NO_MAIL_SERVER . "\n";
    my ($tok, $drop) = $self->mint($m{account});
    my $client = $self->client(%$s, timeout => TIMEOUT);
    my $r = eval { $client->send(email => $m{account}{email}, token => $tok, from => $m{from} // $m{account}{email}, to => $m{to}, message => $m{message}) };
    my $err = $@;
    eval { $client->logout };
    $drop->();
    die $err unless $r;
    return $r;
}
sub imap ($self, $account) {
    my $s = $self->settings or die NO_MAIL_SERVER . "\n";
    my ($tok, $drop) = $self->mint($account);
    my $imap = $self->client(%$s, timeout => TIMEOUT);
    unless (eval { $imap->login($account->{email}, $tok); 1 }) { my $e = $@; $drop->(); eval { $imap->logout }; die $e }
    return ($imap, sub { eval { $imap->logout }; $drop->() });
}

1;
