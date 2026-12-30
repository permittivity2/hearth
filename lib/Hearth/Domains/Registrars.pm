package Hearth::Domains::Registrars;
use v5.36;
use JSON::PP ();
use Hearth::Registrar::Provider ();
use Hearth::Domains::Policy ();
use Hearth::Domains::Buy ();

# The registrar accounts as the administrator sees them (docs/domains.md "Registrar accounts"): what the API's
# registrars abilities and `hearth domains registrars` answer. The accounts themselves live on the domains nodes
# (features.registrar.providers and a root-only key file each), so a login or API node knows them from the domains
# nodes' facts (Hearth::Domains::admin_facts, written every minute: name, type, the settings that are no secret, whether
# the key file is there, the config's problems, the capabilities); the rules -- cap, allow, deny, the default -- are the
# realm's database's (Hearth::Domains::Policy). Never a key, never a key file's content.
#
#   types()                       -> [ { type, secret_lines, secret_what, fields => [...], capabilities => {...} } ]
#   accounts($facts)              -> { name => { name, type, can_buy, nodes => [...], holder => node|undef, settings, key_file,
#                                     problems, capabilities } }  (merged over the domains nodes; the vip holder's first)
#   candidates($accounts)         -> the names that register by API (the candidates for the default registrar)
#   view($dbh, $cfg, facts => , config => )  -> { default, default_from, items => [ item ], types => [ type names ] }
#   item($dbh, $cfg, $name, $account, default => , candidates => , config => ) -> one account as the API answers it

sub types () {
    return [ map { my $t = $_; my $f = Hearth::Registrar::Provider->add_fields($t);
                   { type => $t, secret_lines => $f->{secret_lines} + 0, secret_what => $f->{secret_what}, fields => $f->{fields},
                     capabilities => _caps(Hearth::Registrar::Provider->capabilities($t)) } } Hearth::Registrar::Provider->types ];
}
sub _caps ($c) { return { map { ($_ => ($c->{$_} ? JSON::PP::true : JSON::PP::false)) } keys %{ $c // {} } } }
sub _true ($v) { return (ref $v && JSON::PP::is_bool($v)) ? ($v ? 1 : 0) : ($v ? 1 : 0) }

sub accounts ($facts) {
    my %a;
    my @rows = grep { ($_->{feature} // '') eq 'domains' && ref $_->{facts} eq 'HASH' && ref $_->{facts}{registrars} eq 'ARRAY' } @{ $facts // [] };
    # the vip holder's word first (it is the node that writes to the registrar), then the others by name
    @rows = sort { (_true($b->{facts}{holder}) <=> _true($a->{facts}{holder})) || (($a->{node} // '') cmp ($b->{node} // '')) } @rows;
    for my $row (@rows) {
        for my $r (grep { ref $_ eq 'HASH' && Hearth::Domains::Policy::valid_name($_->{name}) } @{ $row->{facts}{registrars} }) {
            my $e = $a{ $r->{name} } //= { name => $r->{name}, type => $r->{type}, nodes => [], holder => undef,
                                           settings => (ref $r->{settings} eq 'HASH' ? $r->{settings} : {}), key_file => $r->{key_file}, problems => (ref $r->{problems} eq 'ARRAY' ? $r->{problems} : []),
                                           can_buy => (exists $r->{can_buy} ? _true($r->{can_buy}) : (($r->{type} // '') =~ /^(?:porkbun|fake)$/ ? 1 : 0)) };
            push @{ $e->{nodes} }, $row->{node} if defined $row->{node};
            $e->{holder} //= $row->{node} if _true($row->{facts}{holder});
        }
    }
    return \%a;
}
sub candidates ($accounts) { return [ sort grep { $accounts->{$_}{can_buy} } keys %$accounts ] }

sub item ($dbh, $cfg, $name, $acct, %o) {
    my $type = $acct ? $acct->{type} : undef;
    my $caps = defined $type ? Hearth::Registrar::Provider->capabilities($type) : undef;
    my $pol = Hearth::Domains::Policy::row($dbh, $name) // {};
    my $rules = Hearth::Domains::Policy::rules_view($dbh, $name);
    return {
        name => $name, type => $type, known => ($acct ? JSON::PP::true : JSON::PP::false), nodes => ($acct ? $acct->{nodes} : []), holder => ($acct ? $acct->{holder} : undef),
        settings => ($acct ? $acct->{settings} : {}), key_file => ($acct && defined $acct->{key_file} ? (_true($acct->{key_file}) ? JSON::PP::true : JSON::PP::false) : undef),
        problems => ($acct ? $acct->{problems} : []), capabilities => ($caps ? _caps($caps) : undef),
        can_buy => (($acct && $acct->{can_buy}) ? JSON::PP::true : JSON::PP::false),
        default => ((defined $o{default} && $o{default} eq $name) ? JSON::PP::true : JSON::PP::false),
        cap => Hearth::Domains::Policy::cap_view($dbh, $cfg, $name, default => $o{default}, config => $o{config}),
        allow => $rules->{allow}, deny => $rules->{deny}, rules_from => $rules->{from},
        verified => (defined $pol->{verified_at} ? { at => $pol->{verified_at}, ok => ($pol->{verified_ok} ? JSON::PP::true : JSON::PP::false), words => $pol->{verified_words}, node => $pol->{verified_node} } : undef),
    };
}

sub view ($dbh, $cfg, %o) {
    my $acc = accounts($o{facts});
    my ($def, $from) = Hearth::Domains::Policy::default_registrar($dbh, candidates => candidates($acc));
    my $config = $o{config} // Hearth::Domains::Buy::config_from_facts($o{facts}, $cfg);
    my %names = map { $_ => 1 } keys %$acc, keys %{ Hearth::Domains::Policy::rows($dbh) };
    $names{$def} = 1 if defined $def;
    return { default => $def, default_from => $from, stored => (Hearth::Domains::Policy::table_ok($dbh) ? JSON::PP::true : JSON::PP::false),
             items => [ map { item($dbh, $cfg, $_, $acc->{$_}, default => $def, config => $config) } sort keys %names ],
             types => [ Hearth::Registrar::Provider->types ] };
}

# the item in a few lines for a person (the CLI)
sub lines ($i) {
    my @l = ("$i->{name}: " . ($i->{type} // 'no node holds it') . ($i->{default} ? ' (the default for buying)' : '') . (@{ $i->{nodes} } ? ' on ' . join(', ', @{ $i->{nodes} }) : ''));
    my %s = %{ $i->{settings} // {} };
    push @l, '  settings: ' . join(', ', map { "$_ $s{$_}" } sort keys %s) if %s;
    push @l, '  key file: ' . ($i->{key_file} ? 'there' : 'MISSING') if defined $i->{key_file};
    push @l, map { "  problem: $_" } @{ $i->{problems} // [] };
    if (my $c = $i->{capabilities}) { push @l, '  can: ' . (join(', ', grep { $c->{$_} } sort keys %$c) || 'nothing'); push @l, '  cannot: ' . join(', ', grep { !$c->{$_} } sort keys %$c) }
    my $cap = $i->{cap};
    push @l, "  cap: $cap->{words}" . ($cap->{from} eq 'registrar' ? '' : $cap->{from} eq 'default' ? '' : " (from the $cap->{from}'s older guard)") . "; spent \$$cap->{spent_usd} in the window" . (defined $cap->{left_usd} ? ", \$$cap->{left_usd} left" : '');
    push @l, '  allow: ' . Hearth::Domains::Policy::who_words($i->{allow}) . ($i->{rules_from}{allow} eq 'default' ? ' (the default)' : '') . ' -- administrators always may';
    push @l, '  deny: ' . Hearth::Domains::Policy::who_words($i->{deny}) . ($i->{rules_from}{deny} eq 'default' ? ' (the default)' : '') . ' -- deny wins over allow';
    push @l, "  verified: $i->{verified}{at} on " . ($i->{verified}{node} || '?') . ' -- ' . ($i->{verified}{ok} ? 'ok' : 'FAILED') . (length($i->{verified}{words} // '') ? ": $i->{verified}{words}" : '') if $i->{verified};
    return @l;
}

1;
