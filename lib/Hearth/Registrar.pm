package Hearth::Registrar;
use v5.36;
use parent 'Hearth::Module';
use YAML::XS ();
use JSON::PP ();
use Hearth::Util qw(table write_secret valid_domain valid_hostname valid_ipv4 bool slurp errmsg);
use Hearth::Registrar::Provider;

# Feature module `registrar`: your domains at their registrars, through one
# provider interface (types: namecheap, porkbun, and fake for tests). Pure CLI, no daemon.
#
# Config (features.registrar, in hearth.conf or in the drop-in that
# `hearth registrar provider add` writes):
#
#   providers:
#     main:                              # a name you choose; several may coexist
#       type: namecheap
#       api_user: <login>
#       api_key_file: /etc/hearth/secrets/registrar-main.key   # root, 0600
#       client_ip: 203.0.113.5           # the IPv4 whitelisted at the registrar
#       sandbox: false
#     other:
#       type: porkbun
#       api_key_file: /etc/hearth/secrets/registrar-other.key  # root, 0600: two lines (API key, secret API key)
#   domains:                             # pin a domain to an account; only needed
#     example.org: main                  # when several accounts are configured
#
# Secrets: the API key (porkbun: the key and the secret, one per line) is in its
# own root-only file, read when a call is made, never printed and never taken
# from the command line (`provider add` reads it from stdin).

sub secrets_dir { return $ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets' }

sub init ($self, %o) { $self->{http} = $o{http} }    # injectable HTTP for tests

my $ADD = 'add <name> --type namecheap|porkbun|fake [--user <login> --client-ip <ipv4> [--sandbox]] [--state-file <path>] [--key-file <path>]';

sub verbs ($self) {
    return (
        { name => 'providers', summary => 'the configured registrar accounts (reads config only)', code => 'cmd_providers', read => 1 },
        { name => 'provider', args => $ADD, summary => 'add an account; the API key is read from stdin, never from the command line (namecheap: --user and --client-ip, one line; porkbun: neither, two lines -- the API key, then the secret API key)', code => 'cmd_provider', root => 1 },
        { name => 'provider', args => 'remove <name>', summary => 'forget an account and its key file', code => 'cmd_provider', root => 1 },
        { name => 'provider', args => 'check [<name>]', summary => 'prove the credentials with one cheap API call per account', code => 'cmd_provider', root => 1, read => 1 },
        { name => 'domains', args => '[--provider <name>]', summary => 'every domain at every account (live)', code => 'cmd_domains', root => 1, read => 1 },
        { name => 'domain', args => 'map <domain> <provider>', summary => 'pin a domain to an account (needed with several accounts)', code => 'cmd_domain', root => 1 },
        { name => 'domain', args => 'unmap <domain>', summary => 'remove the pin', code => 'cmd_domain', root => 1 },
        { name => 'info', args => '<domain>', summary => 'registration details and nameservers', code => 'cmd_info', root => 1, read => 1 },
        { name => 'ns', args => '<domain>', summary => 'the nameservers the registry hands out', code => 'cmd_ns', root => 1, read => 1 },
        { name => 'ns', args => '<domain> set <ns1> <ns2> [<ns3>...]', summary => 'use these nameservers', code => 'cmd_ns', root => 1 },
        { name => 'ns', args => '<domain> default', summary => "back to the registrar's own DNS", code => 'cmd_ns', root => 1 },
        { name => 'glue', args => '<domain> <host>', summary => 'a glue record: a nameserver host under the domain (ns1 = ns1.<domain>) and its IP', code => 'cmd_glue', root => 1, read => 1 },
        { name => 'glue', args => '<domain> <host> set <ipv4>', summary => 'create or update it (Namecheap takes IPv4 only; Porkbun IPv4 or IPv6)', code => 'cmd_glue', root => 1 },
        { name => 'glue', args => '<domain> <host> delete', summary => 'remove it', code => 'cmd_glue', root => 1 },
        { name => 'contacts', args => '<domain> [--yaml]', summary => 'registrant, admin, tech and billing contacts', code => 'cmd_contacts', root => 1, read => 1 },
        { name => 'contacts', args => '<domain> set <file.yml>', summary => 'replace all four from a file (start from `contacts <domain> --yaml`)', code => 'cmd_contacts', root => 1 },
        { name => 'search', args => '<name> [<name>...]', summary => 'availability check', code => 'cmd_search', root => 1, read => 1 },
        { name => 'buy', args => '<domain>', summary => 'see hearth domains buy (the guarded purchase: dry run first, a ceiling, the price typed again)', code => 'cmd_buy', root => 1 },
    );
}

# ---- config views --------------------------------------------------------------

sub providers_cfg ($self) { my $p = $self->fcfg->{providers}; return ref $p eq 'HASH' ? $p : {} }
sub domain_map    ($self) { my $d = $self->fcfg->{domains};   return ref $d eq 'HASH' ? $d : {} }
sub provider_names ($self) { my @n = sort keys %{ $self->providers_cfg }; return @n }   # an array: a count in scalar context

sub provider ($self, $name) {
    my $cfg = $self->providers_cfg->{$name}
        or die "registrar: no account named '$name' (hearth registrar providers)\n";
    return $self->{prov}{$name} //= Hearth::Registrar::Provider->create($name, $cfg, http => $self->{http});
}

sub domains_of ($self, $name) { return @{ $self->{domains}{$name} //= [ $self->provider($name)->domains ] } }

# Which account holds this domain: --provider, the pin in the config, the only
# account there is, or whichever account lists it.
sub provider_for ($self, $domain, $explicit = undef) {
    die "registrar: '" . ($domain // '') . "' is not a domain name\n" unless valid_domain($domain // '');
    return $self->provider($explicit) if defined $explicit;
    if (my $p = $self->domain_map->{$domain}) { return $self->provider($p) }
    my @names = $self->provider_names;
    die "registrar: no accounts configured yet (sudo hearth registrar provider $ADD)\n" unless @names;
    return $self->provider($names[0]) if @names == 1;
    for my $n (@names) {
        my %have = map { $_->{name} => 1 } $self->domains_of($n);
        return $self->provider($n) if $have{$domain};
    }
    die "registrar: $domain is at none of the configured accounts (" . join(', ', @names)
      . "); pin it with `hearth registrar domain map $domain <provider>` or pass --provider\n";
}

sub check ($self) {
    my (@problems, @notes);
    my $f = $self->fcfg;
    push @problems, 'providers must be a mapping: name -> account settings' if defined $f->{providers} && ref $f->{providers} ne 'HASH';
    my %prov = %{ $self->providers_cfg };
    for my $n (sort keys %prov) {
        push @problems, "account name '$n' must be lower-case letters, digits and dashes" unless $n =~ /^[a-z][a-z0-9-]*$/;
        push @problems, Hearth::Registrar::Provider->validate($n, $prov{$n});
    }
    push @problems, 'domains must be a mapping: domain -> account name' if defined $f->{domains} && ref $f->{domains} ne 'HASH';
    my $map = $self->domain_map;
    for my $d (sort keys %$map) {
        push @problems, "'$d' under domains is not a domain name" unless valid_domain($d);
        my $to = $map->{$d};
        push @problems, "domain $d is pinned to an unknown account '" . (ref $to ? '?' : $to // '') . "'" unless defined $to && !ref $to && $prov{$to};
    }
    push @notes, "no registrar accounts yet: sudo hearth registrar provider $ADD" unless %prov;
    return { problems => \@problems, notes => \@notes };
}

sub status_text ($self) {
    my $np = scalar $self->provider_names;
    my $nd = scalar keys %{ $self->domain_map };
    return sprintf '%d account%s, %d domain%s pinned', $np, ($np == 1 ? '' : 's'), $nd, ($nd == 1 ? '' : 's');
}

# ---- verbs ---------------------------------------------------------------------

sub cmd_providers ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth registrar providers [--json]\n" if @args;
    my %prov = %{ $self->providers_cfg };
    my $map = $self->domain_map;
    my @rows;
    for my $n (sort keys %prov) {
        my $c = ref $prov{$n} eq 'HASH' ? $prov{$n} : {};
        push @rows, {
            name => $n, type => $c->{type} // '?', user => $c->{api_user} // '-', client_ip => $c->{client_ip} // '-',
            api => (bool($c->{sandbox}) ? 'sandbox' : 'production'), key_file => $c->{api_key_file} // $c->{state_file} // '-',
            problems => [ Hearth::Registrar::Provider->validate($n, $prov{$n}) ],
            domains => [ sort grep { ($map->{$_} // '') eq $n } keys %$map ],
        };
    }
    if ($self->opt('json')) { $self->json(\@rows); return (grep { @{ $_->{problems} } } @rows) ? 1 : 0 }
    unless (@rows) {
        $self->say("no registrar accounts configured; add one with:", "  sudo hearth registrar provider $ADD");
        return 0;
    }
    $self->say(table([ 'PROVIDER', 'TYPE', 'USER', 'CLIENT IP', 'API', 'KEY FILE', 'PINNED' ],
        map { [ $_->{name}, $_->{type}, $_->{user}, $_->{client_ip}, $_->{api}, $_->{key_file} . (@{ $_->{problems} } ? ' (!)' : ''), scalar @{ $_->{domains} } ] } @rows));
    for my $r (@rows) { $self->say_err("warning: $_") for @{ $r->{problems} } }
    return (grep { @{ $_->{problems} } } @rows) ? 1 : 0;
}

sub cmd_provider ($self, $action = '', @args) {
    return $self->provider_add(@args)    if $action eq 'add';
    return $self->provider_remove(@args) if $action eq 'remove';
    return $self->provider_check(@args)  if $action eq 'check';
    die "usage: hearth registrar provider add|remove|check ...  (hearth registrar help)\n";
}

# forget: the API keys hearth wrote are data (a --key-file of the admin's is theirs, never touched)
sub data ($self) {
    my $p = $self->providers_cfg;
    return map { { what => "the API key of account $_", path => $p->{$_}{api_key_file} } }
        grep { ref $p->{$_} eq 'HASH' && ($p->{$_}{api_key_file} // '') eq secrets_dir() . "/registrar-$_.key" && -f $p->{$_}{api_key_file} } sort keys %$p;
}

sub provider_add ($self, @args) {
    my $o = $self->getopts(\@args, 'type=s', 'user=s', 'client-ip=s', 'sandbox', 'key-file=s', 'username=s', 'state-file=s');
    my $name = shift @args;
    die "usage: hearth registrar provider $ADD\n" if !defined $name || @args;
    my $plan = $self->plan_account($name, $o);
    if ($self->dry_run) { $self->say("registrar: would add account $name ($plan->{desc})" . (defined $plan->{key_file} ? " with its key in $plan->{key_file}" : '')); return 0 }
    my $key;
    my $lines = $plan->{lines};
    if ($lines && !defined $o->{'key-file'}) {
        $key = join "\n", map { $self->read_secret_stdin($lines == 1 ? "API key for $name" : ($_ == 1 ? "API key for $name (line 1 of 2)" : "secret API key for $name (line 2 of 2)")) } 1 .. $lines;
    }
    my $r = $self->write_account($name, $plan, $key);
    $self->say("registrar: account $name added ($plan->{desc})", (defined $plan->{key_file} ? ("  key:    $plan->{key_file}") : ()), "  config: $r->{path}",
               "  next:   sudo hearth registrar provider check $name");
    return 0;
}

# The two halves of adding an account, shared by `provider add` (the key from stdin) and the fleet request
# domains.registrar-add (the admin ability registrar-add: the key sealed in the request, opened on the node that holds the
# domains vip). plan_account checks everything that can be checked before a key is read and answers
# { name, type, impl, cfg, desc, key_file, lines }; write_account writes the key file (0600, root) and then the config
# drop-in, and answers { path }. Both die with the sentence. $o holds the add options as the command line names them
# (type, user, client-ip, sandbox, username, state-file, key-file).
# a login at a registrar (--user, --username): a short plain word, since it is written into the config
use constant LOGIN_RE => qr/^[\w.\@+-]{1,128}$/a;
sub plan_account ($self, $name, $o) {
    die "usage: hearth registrar provider add: the name '$name' must be lower-case letters, digits and dashes\n" unless $name =~ /^[a-z][a-z0-9-]*$/;
    for my $k (qw(user username)) { die "usage: hearth registrar provider add: --$k is letters, digits and . _ \@ + - (1 to 128 of them)\n" if defined $o->{$k} && $o->{$k} !~ LOGIN_RE }
    my $type = $o->{type} // 'namecheap';
    my $impl = Hearth::Registrar::Provider->class_of($type)
        or die "usage: hearth registrar provider add: unknown type '$type' (one of: " . join(', ', Hearth::Registrar::Provider->types) . ")\n";
    my $spec = $impl->add_spec;
    my @no = grep { defined $o->{$_} } @{ $spec->{refuse} // [] };
    die "usage: hearth registrar provider add: type $type takes no " . join(', ', map { "--$_" } @no)
      . ($type eq 'porkbun' ? ' (the API key and the secret API key come on stdin, two lines; the IP allowlist lives at the registrar)' : '') . "\n" if @no;
    my ($tcfg, $desc) = $spec->{cfg}->($o);
    die "registrar: an account named '$name' already exists (hearth registrar provider remove $name first)\n" if $self->providers_cfg->{$name};
    my $lines = $spec->{secret_lines} // 1;
    my $key_file = $o->{'key-file'};
    die "registrar: --key-file $key_file does not exist\n" if defined $key_file && !-f $key_file;
    $key_file //= secrets_dir() . "/registrar-$name.key" if $lines;
    my %cfg = (type => $type, %$tcfg, (defined $key_file ? (api_key_file => $key_file) : ()));
    return { name => $name, type => $type, impl => $impl, cfg => \%cfg, desc => $desc, key_file => $key_file, lines => $lines, own_key_file => (defined $o->{'key-file'} ? 0 : 1) };
}
sub write_account ($self, $name, $plan, $key) {
    my $impl = $plan->{impl};
    if ($plan->{lines} && $plan->{own_key_file}) {
        die "registrar: no key was given for $name\n" unless defined $key && length $key;
        my @l = grep { length } map { s/^\s+|\s+$//gr } split /\r?\n/, $key;
        die "registrar: the key for $name must be $plan->{lines} line" . ($plan->{lines} == 1 ? '' : 's') . " -- nothing written\n" unless @l == $plan->{lines};
        $key = join "\n", @l;
        if ($impl->can('key_problems')) { my @p = $impl->can('key_problems')->($key); die "registrar: what came on stdin is not a $plan->{type} key: " . join('; ', @p) . " -- nothing written\n" if @p }
    }
    write_secret($plan->{key_file}, $key) if defined $key && $plan->{own_key_file} && $plan->{lines};
    my $path = $self->config->update_feature('registrar', sub ($f) {
        $f->{providers} = {} unless ref $f->{providers} eq 'HASH';
        $f->{providers}{$name} = $plan->{cfg};
    });
    $self->{fcfg}{providers}{$name} = $plan->{cfg} if ref $self->{fcfg} eq 'HASH' && (ref $self->{fcfg}{providers} eq 'HASH' || !defined $self->{fcfg}{providers});   # this process sees it too
    return { path => $path };
}

sub provider_remove ($self, @args) {
    $self->getopts(\@args);
    my $name = shift @args;
    die "usage: hearth registrar provider remove <name>\n" if !defined $name || @args;
    my $c = $self->providers_cfg->{$name} or die "registrar: no account named '$name'\n";
    my @pinned = sort grep { ($self->domain_map->{$_} // '') eq $name } keys %{ $self->domain_map };
    my $key_file = ref $c eq 'HASH' ? $c->{api_key_file} : undef;
    my $ours = defined $key_file && $key_file eq secrets_dir() . "/registrar-$name.key";
    if ($self->dry_run) {
        $self->say("registrar: would remove account $name" . (@pinned ? " and unpin @pinned" : '') . ($ours ? " and delete $key_file" : ''));
        return 0;
    }
    my $path = $self->config->update_feature('registrar', sub ($f) {
        delete $f->{providers}{$name} if ref $f->{providers} eq 'HASH';
        if (ref $f->{domains} eq 'HASH') { delete $f->{domains}{$_} for @pinned }
    });
    if ($ours && -e $key_file) { unlink $key_file or $self->say_err("warning: could not delete $key_file: $!") }
    $self->say("registrar: account $name removed ($path)" . (@pinned ? "; unpinned @pinned" : '') . ($ours ? "; deleted $key_file" : ''));
    return 0;
}

sub provider_check ($self, @args) {
    $self->getopts(\@args);
    my @names = @args ? @args : $self->provider_names;
    die "registrar: no accounts configured yet (sudo hearth registrar provider $ADD)\n" unless @names;
    my $bad = 0;
    for my $n (@names) {
        my @p = exists $self->providers_cfg->{$n} ? Hearth::Registrar::Provider->validate($n, $self->providers_cfg->{$n}) : ("no account named '$n'");
        if (@p) { $self->say("$n: NOT OK -- $_") for @p; $bad++; next }
        my $r = eval { $self->provider($n)->verify };
        if ($r) { $self->say("$n: ok ($r->{domains} domain" . ($r->{domains} == 1 ? '' : 's') . ")") }
        else    { $self->say("$n: FAILED -- " . errmsg($@)); $bad++ }
    }
    return $bad ? 1 : 0;
}

sub cmd_domains ($self, @args) {
    my $o = $self->getopts(\@args, 'provider=s');
    die "usage: hearth registrar domains [--provider <name>] [--json]\n" if @args;
    my @names = defined $o->{provider} ? ($o->{provider}) : $self->provider_names;
    die "registrar: no accounts configured yet (sudo hearth registrar provider $ADD)\n" unless @names;
    my $map = $self->domain_map;
    my (@rows, @errors);
    for my $n (@names) {
        my @d = eval { $self->domains_of($n) };
        if ($@) { push @errors, errmsg($@); next }   # the message names the account already
        push @rows, map { { %$_, pinned => (($map->{ $_->{name} } // '') eq $n ? 1 : 0) } } @d;
    }
    @rows = sort { $a->{name} cmp $b->{name} } @rows;
    if ($self->opt('json')) { $self->json({ domains => \@rows, errors => \@errors }); return @errors ? 1 : 0 }
    $self->say(table([ 'DOMAIN', 'PROVIDER', 'EXPIRES', 'AUTO-RENEW', 'LOCKED', 'DNS', 'PINNED' ],
        map { [ $_->{name}, $_->{provider}, ($_->{expires} // '?') . ($_->{expired} ? ' EXPIRED' : ''), _yn($_->{auto_renew}),
                _yn($_->{locked}), (defined $_->{our_dns} ? ($_->{our_dns} ? 'registrar' : 'custom') : '?'), ($_->{pinned} ? 'yes' : '') ] } @rows)) if @rows;
    $self->say('no domains at ' . join(', ', @names)) unless @rows || @errors;
    $self->say_err("error: $_") for @errors;
    return @errors ? 1 : 0;
}

sub cmd_domain ($self, $action = '', @args) {
    $self->getopts(\@args);
    if ($action eq 'map') {
        my ($domain, $prov) = @args;
        die "usage: hearth registrar domain map <domain> <provider>\n" unless defined $domain && defined $prov && @args == 2;
        die "registrar: '$domain' is not a domain name\n" unless valid_domain($domain);
        die "registrar: no account named '$prov' (hearth registrar providers)\n" unless $self->providers_cfg->{$prov};
        if ($self->dry_run) { $self->say("registrar: would pin $domain to $prov"); return 0 }
        my $path = $self->config->update_feature('registrar', sub ($f) { $f->{domains} = {} unless ref $f->{domains} eq 'HASH'; $f->{domains}{$domain} = $prov });
        $self->say("registrar: $domain pinned to $prov ($path)");
        return 0;
    }
    if ($action eq 'unmap') {
        my ($domain) = @args;
        die "usage: hearth registrar domain unmap <domain>\n" unless defined $domain && @args == 1;
        die "registrar: $domain is not pinned\n" unless exists $self->domain_map->{$domain};
        if ($self->dry_run) { $self->say("registrar: would unpin $domain"); return 0 }
        my $path = $self->config->update_feature('registrar', sub ($f) { delete $f->{domains}{$domain} if ref $f->{domains} eq 'HASH' });
        $self->say("registrar: $domain unpinned ($path)");
        return 0;
    }
    die "usage: hearth registrar domain map <domain> <provider> | unmap <domain>\n";
}

sub cmd_info ($self, @args) {
    my $o = $self->getopts(\@args, 'provider=s');
    my $domain = shift @args;
    die "usage: hearth registrar info <domain> [--provider <name>] [--json]\n" if !defined $domain || @args;
    my $i = $self->provider_for($domain, $o->{provider})->info($domain);
    if ($self->opt('json')) { $self->json($i); return 0 }
    $self->say("$i->{name} at $i->{provider}",
        sprintf('  status: %s · created %s · expires %s%s', $i->{status} // '?', $i->{created} // '?', $i->{expires} // '?',
                (defined $i->{years} && $i->{years} =~ /^\d+$/ && $i->{years} > 0) ? " ($i->{years} yr)" : ''),   # Namecheap says 0 for most
        sprintf('  dns: %s%s', $i->{dns}{provider_type} // '?', @{ $i->{dns}{nameservers} } ? ' -- ' . join(' ', @{ $i->{dns}{nameservers} }) : ''),
        sprintf('  whois privacy: %s · modifiable: %s', _yn($i->{whois_guard}), _yn($i->{can_modify})));
    return 0;
}

sub cmd_ns ($self, @args) {
    my $o = $self->getopts(\@args, 'provider=s');
    my ($domain, $action, @rest) = @args;
    my $usage = "usage: hearth registrar ns <domain> [set <ns1> <ns2> [<ns3>...] | default] [--provider <name>]\n";
    die $usage unless defined $domain;
    my $p = $self->provider_for($domain, $o->{provider});
    if (!defined $action) {
        my $r = $p->nameservers($domain);
        if ($self->opt('json')) { $self->json($r); return 0 }
        $self->say("$domain nameservers (" . ($r->{our_dns} ? "the registrar's DNS" : 'custom') . '):', map { "  $_" } @{ $r->{nameservers} });
        return 0;
    }
    if ($action eq 'set') {
        die $usage unless @rest >= 2;
        if ($self->dry_run) { $self->say("registrar: would set $domain nameservers to @rest"); return 0 }
        $p->set_nameservers($domain, @rest);
        $self->say("$domain: nameservers set to @rest (registries take a while to propagate)");
        return 0;
    }
    if ($action eq 'default') {
        die $usage if @rest;
        if ($self->dry_run) { $self->say("registrar: would put $domain back on the registrar's own DNS"); return 0 }
        $p->set_default_nameservers($domain);
        $self->say("$domain: back on the registrar's own DNS");
        return 0;
    }
    die $usage;
}

sub cmd_glue ($self, @args) {
    my $o = $self->getopts(\@args, 'provider=s');
    my ($domain, $host, $action, @rest) = @args;
    my $usage = "usage: hearth registrar glue <domain> <host> [set <ipv4> | delete] [--provider <name>]\n";
    die $usage unless defined $domain && defined $host;
    $host = lc $host; $host .= ".$domain" if $host !~ /\./;       # ns1 means ns1.<domain>
    my $p = $self->provider_for($domain, $o->{provider});
    if (!defined $action) {
        my $g = $p->glue($domain, $host);
        if ($self->opt('json')) { $self->json($g); return 0 }
        $self->say("$g->{host} -> " . ($g->{ip} // '?') . (@{ $g->{statuses} } ? '  (' . join(', ', @{ $g->{statuses} }) . ')' : ''));
        return 0;
    }
    if ($action eq 'set') {
        my ($ip) = @rest;
        die $usage unless defined $ip && @rest == 1;
        if ($self->dry_run) { $self->say("registrar: would point glue record $host at $ip"); return 0 }
        my $r = $p->glue_set($domain, $host, $ip);
        $self->say($r->{action} eq 'unchanged' ? "$host already points at $ip"
                 : $r->{action} eq 'updated'   ? "$host: glue updated $r->{old_ip} -> $ip"
                 :                               "$host: glue record created -> $ip");
        return 0;
    }
    if ($action eq 'delete') {
        die $usage if @rest;
        if ($self->dry_run) { $self->say("registrar: would delete glue record $host"); return 0 }
        $p->glue_delete($domain, $host);
        $self->say("$host: glue record deleted");
        return 0;
    }
    die $usage;
}

my @ROLES = qw(registrant admin tech billing);

sub cmd_contacts ($self, @args) {
    my $o = $self->getopts(\@args, 'provider=s', 'yaml');
    my ($domain, $action, @rest) = @args;
    my $usage = "usage: hearth registrar contacts <domain> [set <file.yml>] [--yaml|--json] [--provider <name>]\n";
    die $usage unless defined $domain;
    my $p = $self->provider_for($domain, $o->{provider});
    if (!defined $action) {
        my $c = $p->contacts($domain);
        if ($self->opt('json')) { $self->json($c); return 0 }
        if ($o->{yaml}) {
            local $YAML::XS::Boolean = 'JSON::PP';
            print { $self->{cli}{out} } "# $domain contacts -- edit, then: sudo hearth registrar contacts $domain set <this file>\n" . YAML::XS::Dump($c);
            return 0;
        }
        for my $role (@ROLES) {
            my $r = $c->{$role} or next;
            $self->say("$role:", map { sprintf '  %-13s %s', $_, $r->{$_} } sort keys %$r);
        }
        return 0;
    }
    if ($action eq 'set') {
        my ($file) = @rest;
        die $usage unless defined $file && @rest == 1;
        my $doc = eval { local $YAML::XS::Boolean = 'JSON::PP'; YAML::XS::Load(slurp($file)) };
        die "registrar: cannot read contacts from $file: " . ($@ =~ s/\s+$//r) . "\n" if $@;
        die "registrar: $file must hold a mapping of registrant/admin/tech/billing -> fields\n" unless ref $doc eq 'HASH';
        if ($self->dry_run) { $self->say("registrar: would replace the contacts of $domain from $file"); return 0 }
        $p->set_contacts($domain, $doc);
        $self->say("$domain: contacts updated");
        return 0;
    }
    die $usage;
}

sub cmd_search ($self, @args) {
    my $o = $self->getopts(\@args, 'provider=s');
    die "usage: hearth registrar search <name> [<name>...] [--provider <name>]\n" unless @args;
    my @names = $self->provider_names;
    die "registrar: no accounts configured yet (sudo hearth registrar provider $ADD)\n" unless @names;
    my $p = $self->provider($o->{provider} // $names[0]);
    my @r = $p->check_available(map { lc } @args);
    if ($self->opt('json')) { $self->json(\@r); return 0 }
    $self->say(table([ 'DOMAIN', 'AVAILABLE', 'PREMIUM', 'NOTE' ],
        map { [ $_->{domain}, _yn($_->{available}), _yn($_->{premium}) . ($_->{premium} && $_->{price} ? " ($_->{price})" : ''), $_->{error} // '' ] } @r));
    return 0;
}

sub cmd_buy ($self, @args) {
    die "registrar: a purchase is made with `sudo hearth domains buy <domain> --registrar <account>` (a dry run first, then --confirm <domain> --cost <usd>;"
      . " features.domains.buy.max_usd must allow it; on the domains vip holder); `hearth registrar search` checks availability\n";
}

sub _yn ($v) { return defined $v ? ($v ? 'yes' : 'no') : '?' }

1;
