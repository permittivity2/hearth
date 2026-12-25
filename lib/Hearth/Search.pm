package Hearth::Search;
use v5.36;
use parent 'Hearth::Daemon';
use Hearth::DB::Client;
use Hearth::DB::Schema;
use Hearth::Identity::Store;
use Hearth::Util qw(table);

# Feature module `search`: one box for everything of yours -- notes, files,
# calendar, contacts, mail -- at search.<base_domain>, behind the login. The daemon
# (Hearth::Search::App behind /usr/bin/hearth-search) asks each app live on the
# person's own behalf; nothing is indexed or copied (Hearth::Search::Sources).
# Mail is asked over IMAP as the person (XOAUTH2, a short-lived token the daemon
# mints for the signed-in session under the OAuth client `hearth-search`, which
# prepare registers): features.search.mail_host, by default the mail feature's vip.
#
# Everything is a question to another app over the loopback or the network, as the person:
# files go to the drive daemon (GET /api/find, features.drive.listen) because it owns the
# folders -- a shared (NFS, manage-gids) root cannot be read through this user's groups.
#
#   features:
#     search:
#       enabled: true
#       listen: http://127.0.0.1:8084   # where the daemon listens (loopback; nginx proxies to it)
#       mail_host: 10.0.0.241          # the mail server (default: features.mail.vip when mail runs here; none = no mail source)
#       mail_name: imap.example.com     # the name its certificate carries (default imap.<base_domain> for an address)
#       webmail_url: https://webmail.example.com   # where a mail hit links (default https://webmail.<base_domain>)
#       mail_body_max: 5000             # folders with more messages are searched by headers only (while mail_fts is false)
#       mail_fts: true                  # the mail server has a full-text index (features.mail.fts): search the text of every folder; false keeps the cap above
#
# Ask mode (docs/search.md) keeps its consents and the day's count in the suite's database:
# schema/search/*.sql, applied before the daemon starts and again on every apply.
#
#   features:
#     search:
#       ai: { enabled: true, model: claude-opus-5-5, gate_model: claude-haiku-5-5, per_account_per_day: 100 }
#
#   hearth search status | url
#   hearth search probe <email> <words>   ask every source as that account: counts and errors, never the hits

sub init ($self, %o) { $self->SUPER::init(%o); $self->{connect} = $o{connect}; $self->{sources} = $o{sources}; $self->{migrate} = $o{migrate} }
sub default_port   ($self) { return 8084 }
sub site_auth      ($self) { return 1 }

sub verbs ($self) {
    return (
        $self->SUPER::verbs,
        { name => 'probe', args => '<email> <words>', summary => 'ask every source as that account: how many answers, which source failed (never the answers)', code => 'cmd_probe', root => 1, read => 1 },
    );
}

sub dbh ($self) {
    return $self->{dbh} //= $self->{connect} ? $self->{connect}->($self->config->load) : Hearth::DB::Client->connect($self->config->load);
}
sub identity ($self) { return $self->{identity} //= Hearth::Identity::Store->new(dbh => $self->dbh) }

# where the mail is (Hearth::Search::Sources::mail_settings), or undef: no mail source here
sub mail ($self) { require Hearth::Search::Sources; return Hearth::Search::Sources::mail_settings($self->config->load) }

# which apps are here to be asked
sub sources_here ($self) {
    my $cfg = $self->config->load;
    my @s;
    push @s, 'notes' if eval { my ($ok) = $self->dbh->selectrow_array("SELECT to_regclass('notes.notes') IS NOT NULL"); $ok };
    push @s, 'files' if $self->config->is_enabled('drive');
    push @s, 'calendar', 'contacts' if $self->config->is_enabled('calendar');
    push @s, 'mail' if $self->mail;
    return @s;
}

sub migrate ($self) {
    return $self->{migrate}->($self) if $self->{migrate};
    my $schema = Hearth::DB::Schema->new(dbh => $self->dbh, cfg => $self->config->load);
    if ($self->dry_run) { my @p = $schema->pending('search'); return @p ? ('would migrate search to ' . sprintf('%03d', $p[-1]{version})) : () }
    $schema->ensure;
    my @d = $schema->apply('search');
    return @d ? ('migrated search to ' . sprintf('%03d', $d[-1]{version})) : ();
}
sub prepare ($self) {
    my @changed = $self->SUPER::prepare;
    my @m = eval { $self->migrate };       # no database yet: reconcile tries again, after the units
    $self->{migrated} = 1 unless $@;
    push @changed, @m;
    push @changed, eval { $self->register_client };
    return @changed;
}
# the OAuth client the mail tokens belong to (identity.oauth_clients): made when mail is searched here and
# the identity schema has the OAuth tables; never overwritten (the daemon makes it itself if this was missed)
sub register_client ($self) {
    return () unless $self->mail;
    my $id = $self->identity;
    return () unless $id->oauth_table_ok && !$id->oauth_client('hearth-search');
    return ('would register the OAuth client hearth-search (mail search)') if $self->dry_run;
    require Hearth::Search::Sources;
    Hearth::Search::Sources::ensure_oauth_client($id, redirect_uri => 'https://search.' . $self->config->load->{base_domain} . '/');
    return ('registered the OAuth client hearth-search with the login service (mail search)');
}
sub reconcile ($self) { return ((delete $self->{migrated} ? () : $self->migrate), $self->SUPER::reconcile) }

sub check ($self) {
    my $r = $self->SUPER::check;
    my $ai = $self->fcfg->{ai};
    if (ref $ai eq 'HASH') {
        push @{ $r->{problems} }, 'features.search.ai.per_account_per_day must be a whole number' if defined $ai->{per_account_per_day} && $ai->{per_account_per_day} !~ /^\d+$/;
    }
    my $sf = $self->fcfg;
    my $name_ok = sub ($v) { return Hearth::Util::valid_hostname($v) || Hearth::Util::valid_ipv4($v) };
    push @{ $r->{problems} }, "features.search.mail_host '$sf->{mail_host}' is not an IPv4 address or a host name" if defined $sf->{mail_host} && (ref $sf->{mail_host} || !$name_ok->($sf->{mail_host}));
    push @{ $r->{problems} }, "features.search.mail_name '$sf->{mail_name}' is not a host name" if defined $sf->{mail_name} && (ref $sf->{mail_name} || !Hearth::Util::valid_hostname($sf->{mail_name}));
    push @{ $r->{problems} }, "features.search.webmail_url '$sf->{webmail_url}' must be an http(s) address" if defined $sf->{webmail_url} && (ref $sf->{webmail_url} || $sf->{webmail_url} !~ m{^https?://[^\s/]+[^\s]*$});
    push @{ $r->{problems} }, 'features.search.mail_body_max must be a whole number' if defined $sf->{mail_body_max} && (ref $sf->{mail_body_max} || $sf->{mail_body_max} !~ /^\d+$/);
    push @{ $r->{problems} }, 'features.search.mail_fts must be true or false' if defined $sf->{mail_fts} && (ref $sf->{mail_fts} || $sf->{mail_fts} !~ /^(?:1|0|true|false|yes|no|on|off)$/i);
    my @s = eval { $self->sources_here };
    push @{ $r->{notes} }, 'nothing to search here yet: enable notes, drive or calendar' unless @s;
    return $r;
}

# forget: the consents and counts are the database's
sub data ($self) { return ({ what => 'the Ask consents and daily counts (schema search)', db => 1 }) }

sub status_text ($self) {
    my $t = $self->SUPER::status_text;
    my @s = eval { $self->sources_here };
    my $m = eval { $self->mail };
    return @s ? "$t; asks " . join(', ', map { $_ eq 'mail' && $m ? "mail ($m->{host})" : $_ } @s) : $t;
}

# the sources as the daemon would build them, for probe (a fake in tests)
sub sources ($self) {
    return $self->{sources} if $self->{sources};
    require Hearth::Search::Sources;
    my $cfg = $self->config->load;
    my $drive = $self->config->feature('drive');
    my $cal = $self->config->feature('calendar');
    my @here = $self->sources_here;
    return Hearth::Search::Sources->new(
        mail => $self->mail,
        dbh => ((grep { $_ eq 'notes' } @here) ? $self->dbh : undef),
        drive_url => ($self->config->is_enabled('drive') ? ($drive->{listen} // 'http://127.0.0.1:8083') =~ s{/+$}{}r : undef),
        radicale => ($self->config->is_enabled('calendar') ? ($cal->{listen} // 'http://127.0.0.1:5232') =~ s{/+$}{}r : undef),
    );
}

sub cmd_probe ($self, @args) {
    $self->getopts(\@args);
    my ($email, @words) = @args;
    die "usage: hearth search probe <email> <words>\n" unless defined $email && @words;
    my $a = $self->identity->find($email) or die "no account $email\n";
    my $q = join ' ', @words;
    my $src = $self->sources;
    # mail is not asked from here: no one is signed in on the command line, and a token is for a session -- it only connects
    # nor is files when the drive daemon does it: that too is a connectivity check
    my $url = $src->can('drive_url') ? $src->drive_url : undef;
    my $remote = sub ($k) { return $k eq 'mail' || ($k eq 'files' && $url) };
    my @ask = grep { !$remote->($_) } $src->kinds;
    my @all = $src->kinds; my $skip = @ask < @all;
    my $r = $skip ? (@ask ? $src->all($a, $q, @ask) : {}) : $src->all($a, $q);
    my @rows = map { [ $_, ($r->{$_}{error} ? 'FAILED' : $r->{$_}{total}), $r->{$_}{error} // '' ] } grep { exists $r->{$_} } qw(notes files calendar contacts);
    if ($src->has('mail')) {
        my $p = eval { $src->mail_probe };
        my $e = $@; $e =~ s/\s+at \S+ line \d+\.?\s*$//; $e =~ s/\s+/ /g;
        $r->{mail} = { total => 0, error => ($p ? undef : ($e || 'no answer')) };
        push @rows, [ 'mail', ($p ? $p : 'FAILED'), ($p ? '' : ($e || 'no answer')) ];
    }
    if ($src->has('files') && $url) {
        my $p = eval { $src->files_probe };
        my $e = $@; $e =~ s/\s+at \S+ line \d+\.?\s*$//; $e =~ s/\s+/ /g;
        $r->{files} = { total => 0, error => ($p ? undef : ($e || 'no answer')) };
        push @rows, [ 'files', ($p ? $p : 'FAILED'), ($p ? '' : ($e || 'no answer')) ];
    }
    if ($self->opt('json')) { $self->json({ map { $_ => { total => $r->{$_}{total}, error => $r->{$_}{error} } } keys %$r }); return (grep { $_->[1] eq 'FAILED' } @rows) ? 1 : 0 }
    return $self->say("nothing to search here yet (enable notes, drive, calendar or set features.search.mail_host)") // 1 unless @rows;
    $self->say(table([ 'SOURCE', 'ANSWERS', 'ERROR' ], @rows));
    return (grep { $_->[1] eq 'FAILED' } @rows) ? 1 : 0;
}

1;
