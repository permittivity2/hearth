package Hearth::Antispam;
use v5.36;
use parent 'Hearth::Module';
use File::Path qw(make_path);
use Hearth::Util qw(run_cmd table slurp spew_atomic errmsg bool);
use Hearth::Exporters ();

# Feature module `antispam`: rspamd in front of the mail feature's Postfix (a
# milter on 127.0.0.1:11332), with Redis for its statistics, greylisting and
# Bayes; spam is marked (X-Spam-Status: Yes, X-Spamd-Result) and Dovecot files it
# into Junk on delivery (a Sieve rule), outright junk is rejected at SMTP time.
# opendkim keeps signing (rspamd's own signer stays off). Everything listens on
# localhost only; rspamd's controller trusts localhost, so `rspamc` works as root.
#
#   features:
#     antispam:
#       enabled: true
#       spam_score: 6          # mark (add headers, file into Junk) from this score
#       reject_score: 15       # reject at SMTP time from this score
#       greylist: false        # greylist first-contact senders (delays their first mail a few minutes)
#       autolearn: true        # Bayes learns from clear spam and clear ham on its own
#
# The mail feature renders the milter and the Dovecot/Sieve bits from this module's
# postfix_milters() and dovecot_conf_extra() hooks.

sub rspamd_dir  ($self) { return $self->{rspamd_dir} // $ENV{HEARTH_RSPAMD_DIR} // '/etc/rspamd' }
sub sieve_dir   ($self) { return $self->{sieve_dir} // $ENV{HEARTH_SIEVE_DIR} // '/etc/dovecot/sieve' }
sub redis_dir   ($self) { return $self->{redis_dir} // $ENV{HEARTH_REDIS_DIR} // '/var/lib/redis' }
sub rspamd_var  ($self) { return $self->{rspamd_var} // $ENV{HEARTH_RSPAMD_VAR} // '/var/lib/rspamd' }
sub runner      ($self) { return $self->{runner} // \&run_cmd }

sub init ($self, %o) { $self->{$_} = $o{$_} for grep { exists $o{$_} } qw(runner rspamd_dir sieve_dir redis_dir rspamd_var mail) }

sub verbs ($self) {
    return (
        { name => 'status', args => '[--json]', summary => 'is rspamd answering; messages scanned, spam, ham, learned', code => 'cmd_status', read => 1 },
        { name => 'test',   summary => 'scan the GTUBE test string: it must come back as spam', code => 'cmd_test', root => 1, read => 1 },
        { name => 'learn',  args => 'spam|ham < message', summary => 'teach Bayes from a message on standard input', code => 'cmd_learn', root => 1 },
    );
}

# ---- config -----------------------------------------------------------------------------

sub spam_score   ($self) { return $self->fcfg->{spam_score} // 6 }
sub reject_score ($self) { return $self->fcfg->{reject_score} // 15 }
sub greylist     ($self) { return bool($self->fcfg->{greylist} // 0) }
sub autolearn    ($self) { return bool($self->fcfg->{autolearn} // 1) }

sub check ($self) {
    my (@problems, @notes);
    for my $k (qw(spam_score reject_score)) { push @problems, "$k must be a number" unless $self->$k =~ /^-?\d+(\.\d+)?$/ }
    push @problems, 'reject_score must be above spam_score' if !@problems && $self->reject_score <= $self->spam_score;
    push @notes, 'greylisting is on: a sender\'s first mail waits a few minutes' if $self->greylist;
    push @problems, 'rspamd is not answering on 127.0.0.1:11334 (hearth logs antispam)' unless $self->stats;
    return Hearth::Exporters::merge_check($self, { problems => \@problems, notes => \@notes });
}

# ---- what the mail feature renders for us -------------------------------------------

sub postfix_milters ($self) { return 'inet:127.0.0.1:11332' }
sub firewall_ports ($self) { return () }      # rspamd and redis listen on the loopback only

sub sieve_script ($self) { return $self->sieve_dir . '/hearth-before.sieve' }

# Dovecot: run our Sieve script before the user's on delivery (LMTP), and have a Junk
# folder everyone sees -- in the syntax of the Dovecot installed here
sub dovecot_conf_extra ($self, $is24) {
    my $script = $self->sieve_script;
    return $is24 ? <<"EOT" : <<"EOT";
protocol lmtp {
  mail_plugins {
    sieve = yes
  }
}
sieve_script hearth_before {
  type = before
  path = $script
}
namespace inbox {
  mailbox Junk {
    auto = subscribe
    special_use = \\Junk
  }
}
EOT
protocol lmtp {
  mail_plugins = \$mail_plugins sieve
}
plugin {
  sieve_before = $script
}
namespace inbox {
  mailbox Junk {
    auto = subscribe
    special_use = \\Junk
  }
}
EOT
}

sub sieve_text ($self) {
    return <<'EOT';
# Managed by hearth (antispam feature) -- do not edit. Runs before every user's own Sieve script.
require ["fileinto", "mailbox"];
if header :matches "X-Spam-Status" "Yes*" {
    fileinto :create "Junk";
    stop;
}
EOT
}

# ---- rspamd's local.d --------------------------------------------------------------------

sub rspamd_files ($self) {
    my $grey = $self->greylist ? 'true' : 'false';
    my $auto = $self->autolearn ? 'true' : 'false';
    my %f = (
        'worker-proxy.inc'      => "bind_socket = \"127.0.0.1:11332\";\nmilter = yes;\ntimeout = 120s;\nupstream \"local\" {\n  default = yes;\n  self_scan = yes;\n}\n",
        'worker-normal.inc'     => "bind_socket = \"127.0.0.1:11333\";\n",
        'worker-controller.inc' => $self->controller_text,
        'redis.conf'            => "servers = \"127.0.0.1:6379\";\n",
        'classifier-bayes.conf' => "backend = \"redis\";\nautolearn = $auto;\nnew_schema = true;\nexpire = 8640000;\n",
        # headers on every scanned message, also from loopback and private addresses (a relay node
        # of the fleet): the Junk rule needs X-Spam-Status wherever the mail came in
        'milter_headers.conf'   => "use = [\"x-spamd-result\", \"x-spam-level\", \"x-spam-status\", \"authentication-results\"];\nskip_local = false;\nskip_authenticated = true;\n",
        'dkim_signing.conf'     => "enabled = false;   # opendkim signs (mail feature)\n",
        'greylist.conf'         => "enabled = $grey;\n",
        'actions.conf'          => "reject = " . $self->reject_score . ";\nadd_header = " . $self->spam_score . ";\ngreylist = " . ($self->spam_score - 2) . ";\n",
    );
    return \%f;
}

# The controller: the loopback, trusted without a password (rspamc as root). With metrics wanted it
# listens on every address and trusts the metrics node too, which reads /metrics from it (docs/
# metrics-exposed.md); the firewall opens 11334 to that node alone. One bind line: the loopback and the
# wildcard on one port would collide.
sub controller_port { return 11334 }
sub controller_text ($self) {
    my $on = Hearth::Exporters::on($self);
    my $node = $on ? Hearth::Exporters::node($self) : undef;
    return 'bind_socket = "' . ($on ? '*' : '127.0.0.1') . ':' . controller_port() . "\";\nsecure_ip = \"127.0.0.1\";\nsecure_ip = \"::1\";\n" . (defined $node ? "secure_ip = \"$node\";   # the metrics node reads /metrics\n" : '');
}

sub prepare ($self) {
    my @changed;
    my $dir = $self->rspamd_dir . '/local.d';
    my $files = $self->rspamd_files;
    for my $name (sort keys %$files) {
        my $path = "$dir/$name";
        my $text = "# Managed by hearth (antispam feature) -- do not edit; change features.antispam and run `hearth apply`.\n$files->{$name}";
        my $existed = -f $path;
        next if $existed && slurp($path) eq $text;
        unless ($self->dry_run) { make_path($dir); spew_atomic($path, $text, 0644) }
        push @changed, ($existed ? 'updated' : 'wrote') . " $path";
        $self->{rspamd_changed} = 1;
    }
    if ($self->{rspamd_changed} && !$self->dry_run && -x '/usr/bin/rspamadm') {
        my ($rc, $out, $err) = $self->runner->('rspamadm', 'configtest');
        die "rspamd rejects the configuration: " . errmsg($err || $out) . "\n" if $rc != 0;
    }
    # the Sieve rule Dovecot runs on delivery
    my $script = $self->sieve_script;
    if (!-f $script || slurp($script) ne $self->sieve_text) {
        unless ($self->dry_run) {
            make_path($self->sieve_dir);
            spew_atomic($script, $self->sieve_text, 0644);
            my ($rc, $out, $err) = $self->runner->('sievec', $script);
            die "sievec rejects $script: " . errmsg($err || $out) . "\n" if $rc != 0;
        }
        push @changed, "wrote $script";
    }
    # the mail feature renders the milter and the Dovecot bits: have it look again
    if (my $mail = $self->mail_module) {
        my @c = eval { $mail->rerender };
        push @changed, $@ ? 'mail: ' . errmsg($@) : (map { "mail: $_" } @c);
    }
    return @changed;
}

# ---- forget: hearth's local.d files and the Sieve rule go; what rspamd learned is data -----------

sub forget ($self) {
    my @changed;
    my $dir = $self->rspamd_dir . '/local.d';
    for my $name (sort keys %{ $self->rspamd_files }) {
        my $p = "$dir/$name";
        next unless -f $p && slurp($p) =~ /^# Managed by hearth \(antispam feature\)/m;
        unlink $p unless $self->dry_run;
        push @changed, "removed $p";
    }
    my $script = $self->sieve_script;
    for my $f ($script, $script =~ s/\.sieve$/.svbin/r) {
        next unless -e $f;
        unlink $f unless $self->dry_run;
        push @changed, "removed $f";
    }
    return @changed;
}

sub data ($self) {
    return ((-d $self->redis_dir ? { what => "what rspamd learned (Bayes, greylist) in Redis", path => $self->redis_dir } : ()),
            (-d $self->rspamd_var ? { what => "rspamd's own state", path => $self->rspamd_var } : ()));
}

sub mail_module ($self) {
    return $self->{mail} if $self->{mail};
    my $cli = $self->cli or return undef;
    return undef unless $cli->config->is_enabled('mail') && $cli->features->exists('mail');
    return eval { $cli->module('mail') };
}

sub reconcile ($self) {
    my @changed;
    if ($self->{rspamd_changed} && !$self->dry_run) {
        my ($arc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', 'rspamd.service');
        if ($arc == 0) { $self->_run('systemctl', '--no-ask-password', 'restart', '--', 'rspamd.service'); push @changed, 'restarted rspamd' . ($self->wait_up ? '' : ' (not answering yet)') }
    }
    return @changed;
}

# rspamd loads its rules before it listens: give it up to 30 s (HEARTH_RSPAMD_WAIT) to answer
sub wait_up ($self) {
    my $deadline = time + ($ENV{HEARTH_RSPAMD_WAIT} // 30);
    while (1) {
        return 1 if $self->stats;
        return 0 if time >= $deadline;
        select(undef, undef, undef, 0.5);
    }
}

# ---- status -----------------------------------------------------------------------------

# rspamc stat, parsed: { scanned, spam, ham, learned } or undef when rspamd does not answer
sub stats ($self) {
    my ($rc, $out) = $self->runner->('rspamc', '-h', '127.0.0.1:11334', 'stat');
    return undef if $rc != 0 || $out !~ /Messages scanned:\s*(\d+)/;
    my %s = (scanned => $1 + 0);
    $s{spam}    = $out =~ /Messages with action reject:\s*(\d+)/ ? $1 + 0 : 0;
    $s{marked}  = $out =~ /Messages with action add header:\s*(\d+)/ ? $1 + 0 : 0;
    $s{ham}     = $out =~ /Messages with action no action:\s*(\d+)/ ? $1 + 0 : 0;
    $s{learned} = $out =~ /Messages learned:\s*(\d+)/ ? $1 + 0 : 0;
    return \%s;
}

sub status_text ($self) {
    my $s = $self->stats or return 'rspamd not answering';
    return sprintf('%d scanned, %d rejected, %d marked', $s->{scanned}, $s->{spam}, $s->{marked});
}

sub cmd_status ($self, @args) {
    die "usage: hearth antispam status [--json]\n" if grep { $_ ne '--json' } @args;
    my $s = $self->stats;
    my $data = { answering => ($s ? JSON::PP::true : JSON::PP::false), spam_score => $self->spam_score, reject_score => $self->reject_score, greylist => ($self->greylist ? JSON::PP::true : JSON::PP::false), %{ $s // {} } };
    if ($self->opt('json') || grep { $_ eq '--json' } @args) { $self->json($data); return $s ? 0 : 1 }
    $self->say('antispam: rspamd ' . ($s ? 'answering on 127.0.0.1:11332 (milter) and :11334 (controller)' : 'NOT answering'),
               '  scores:      mark from ' . $self->spam_score . ', reject from ' . $self->reject_score . ($self->greylist ? ', greylisting on' : ''));
    $self->say("  scanned:     $s->{scanned}", "  rejected:    $s->{spam}", "  marked:      $s->{marked} (filed into Junk on delivery)", "  clean:       $s->{ham}", "  learned:     $s->{learned}") if $s;
    return $s ? 0 : 1;
}

# GTUBE: the string every scanner must call spam
sub cmd_test ($self, @args) {
    die "usage: hearth antispam test\n" if @args;
    my $msg = "From: test\@example.invalid\nTo: postmaster\@example.invalid\nSubject: hearth antispam test\n\nXJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X\n";
    my ($rc, $out, $err) = $self->runner->('rspamc', '-h', '127.0.0.1:11333', 'symbols', { stdin => $msg });
    die "rspamc failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    my ($action) = $out =~ /^Action:\s*(.*)$/m;
    my ($score)  = $out =~ /^Score:\s*([\d.-]+)/m;
    $self->say('GTUBE scanned: action "' . ($action // '?') . '", score ' . ($score // '?'));
    return (defined $action && $action eq 'reject') ? 0 : 1;
}

sub cmd_learn ($self, @args) {
    my $what = shift @args;
    die "usage: hearth antispam learn spam|ham < message\n" unless defined $what && $what =~ /^(spam|ham)$/ && !@args;
    local $/; my $msg = <STDIN>;
    die "no message on standard input\n" unless defined $msg && length $msg;
    my ($rc, $out, $err) = $self->runner->('rspamc', '-h', '127.0.0.1:11334', "learn_$what", { stdin => $msg });
    die "rspamc learn_$what failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    $self->say("learned as $what: " . ($out =~ /success\s*=\s*true/ ? 'ok' : ($out =~ /error\s*=\s*"?([^"\n]+)/ ? $1 : 'done')));
    return 0;
}

sub _run ($self, @cmd) {
    my ($rc, $out, $err) = $self->runner->(@cmd);
    die "$cmd[0] failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    return $out;
}

1;
