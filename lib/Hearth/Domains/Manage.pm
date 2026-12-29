package Hearth::Domains::Manage;
use v5.36;
use JSON::PP ();
use POSIX ();
use Hearth::Util ();
use Hearth::Domains::Store;

# What an administrator does to the realm's domains (docs/domains.md, stage 2 and 3): add one, assign it to an account
# or to nobody, point its nameservers at the realm or back at the registrar, remove it -- the one implementation the API
# (Hearth::API::Admin), the admin page (Hearth::Login::Domains) and `hearth domains` (Hearth::Domains) share. Nothing here
# talks to a registrar: every registrar write is left `pending` on the row and made by a node that holds the registrar
# account (Hearth::Domains::advance, from the fleet request domains.set-glue or the minute's follow), so the API and the
# page never hold a registrar key.
#
# A context ($x) carries what the caller has:
#   { store => Hearth::Domains::Store, identity => Hearth::Identity::Store, requests => Hearth::Fleet::Requests | undef,
#     cfg => the hearth config, facts => [ fleet facts rows ], by => 'ann@example.com' | 'root on node-a', by_id => account id | undef,
#     via => 'api' | 'page' | 'cli', registrars => [ names ] (optional: the registrar accounts the caller knows of; else the facts') }
#
#   plan_add($x, domain => , registrar => , owner => )   { domain, registrar, owner, account_id, steps => [ words ], problems => [] }  (no write)
#   add($x, same)                                          { domain, request_id, said, steps }      dies with words when refused
#   assign($x, $domain, $owner | undef)                    { domain, from, to, said }
#   set_glue($x, $domain, $to, confirm => $typed)          { domain, to, request_id, said }
#   remove($x, $domain, confirm => , force => , restore_registrar_dns => )   { domain, aliases, request_id, said }
#   owner_of($x, $text)                                    the account for an address or an id (dies), undef for none/''
#
# Every change writes an audit row (identity.audit: domain.added, domain.assigned, domain.glue, domain.removing) with the
# domain and who; the node that makes the registrar write records domain.glue-set, the checker domain.removed.

use constant REQUEST_KIND => 'domains.set-glue';

sub _now_iso () { return POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime) }
sub _bd ($x) { return lc($x->{cfg}{base_domain} // '') }
sub _list ($v) { return ref $v eq 'ARRAY' ? @$v : defined $v && length $v ? ($v) : () }

# the registrar accounts a node of the realm holds, from the domains feature's facts (and what the caller adds)
sub registrar_names ($x) {
    my %n = map { $_ => 1 } @{ $x->{registrars} // [] };
    for my $row (grep { ($_->{feature} // '') eq 'domains' } @{ $x->{facts} // [] }) {
        $n{ $_->{name} } = 1 for grep { ref $_ eq 'HASH' && defined $_->{name} } @{ ($row->{facts} // {})->{registrars} // [] };
    }
    return sort keys %n;
}

# the realm's nameservers as the delegation should name them (the dns block here, else the dns nodes' facts)
sub nameservers ($x) { require Hearth::Domains::Check; return @{ Hearth::Domains::Check::expected_for(cfg => $x->{cfg}, facts => $x->{facts})->{nameservers} } }

# the domains the config serves (features.mail.domains, features.dns.zones) -- a domain there is the config's, not the API's
sub config_domains ($x) {
    my $f = ref $x->{cfg}{features} eq 'HASH' ? $x->{cfg}{features} : {};
    my @d = (_bd($x));
    push @d, _list(ref $f->{mail} eq 'HASH' ? $f->{mail}{domains} : undef);
    push @d, map { ref $_ eq 'HASH' ? $_->{name} : $_ } _list(ref $f->{dns} eq 'HASH' ? $f->{dns}{zones} : undef);
    my %s; return grep { length && !$s{$_}++ } map { lc } @d;
}

sub owner_of ($x, $text) {
    return undef if !defined $text || $text eq '' || lc $text eq 'none';
    my $a = $text =~ /^\d+$/ ? $x->{identity}->get($text + 0) : $x->{identity}->find(lc $text);
    die "domains: no such account: $text\n" unless $a && ($a->{status} // '') ne 'deleted';
    return $a;
}

sub _audit ($x, $event, %d) {
    my $id = $x->{by_id};
    eval { $x->{identity}->_audit($id, $event, { %d, by => $x->{by}, via => $x->{via} // 'cli' }); 1 };
}
sub _queue ($x, %args) {
    return undef if $x->{no_request};          # the caller makes the write itself (hearth domains on the node that holds the account)
    my $rq = $x->{requests} or return undef;
    my $id = eval { $rq->add(kind => REQUEST_KIND, args => { %args }, target => undef, asked_by => $x->{by} // 'cli') };
    _audit($x, 'request.added', request_id => $id + 0, kind => REQUEST_KIND, domain => $args{domain}) if defined $id;
    return $id;
}

# ---- add --------------------------------------------------------------------------------------------------------------

# what is wrong with a new domain, in words (empty: fine)
sub refusals ($x, $d) {
    my $bd = _bd($x);
    return ("'$d' is not a domain name") unless Hearth::Util::valid_domain($d) && $d =~ /\./;
    return ("$d is the realm's own domain") if $d eq $bd;
    return ("$d is under the realm's own domain $bd: a name there belongs to an account (its own domain) or to the realm") if $d =~ /\.\Q$bd\E$/;
    my @p;
    my $row = $x->{store}->get($d);
    push @p, "$d is one of the realm's domains already (its state: $row->{state})" if $row;
    push @p, "$d is in the config already (features.mail.domains or features.dns.zones): sudo hearth domains import records it" if !$row && grep { $_ eq $d } config_domains($x);
    for my $o ($x->{store}->list) {
        next if $o->{domain} eq $d;
        push @p, "$d is under $o->{domain}, a domain of the realm: a name there belongs to an account's own domain" if $d =~ /\.\Q$o->{domain}\E$/;
        push @p, "$o->{domain}, a domain of the realm, is under $d: remove it first" if $o->{domain} =~ /\.\Q$d\E$/ && !$o->{base};
    }
    return @p;
}

# the registrar account of a new domain: the one named ('none' or '' = by hand: Hearth makes no registrar call for it), else
# the only one the realm holds, else a refusal naming them
sub registrar_for ($x, $name) {
    my @have = registrar_names($x);
    if (defined $name && length $name) {
        return '' if lc $name eq 'none';
        die "domains: no registrar account named '$name' in the realm (" . (@have ? 'there is ' . join(', ', @have) : 'none is configured: hearth registrar provider add on the node with the domains feature') . "; 'none' moves the nameservers by hand)\n"
            unless grep { $_ eq $name } @have;
        return $name;
    }
    return $have[0] if @have == 1;
    die "domains: which registrar account? " . (@have ? 'the realm holds ' . join(', ', @have) . ': name one' : 'none is configured on a node with the domains feature') . " (or 'none': the nameservers are moved at the registrar by hand)\n";
}

# the certificate bundle the domain would join (the packing of Hearth::Certificates::Suite), or undef without realm bundles
sub bundle_for ($x, $d) {
    my $dbh = $x->{store}->dbh;
    my ($ok) = eval { $dbh->selectrow_array("SELECT to_regclass('certificates.bundle_domains') IS NOT NULL") };
    return undef unless $ok;
    # the realm's certificates are in bundles (scope suite) once an issuer made the realm bundle (suite): none, no bundle to name
    my ($n) = eval { $dbh->selectrow_array('SELECT count(*) FROM certificates.bundles') };
    return undef unless $n;
    my $rows = eval { $dbh->selectall_arrayref('SELECT domain, bundle FROM certificates.bundle_domains', { Slice => {} }) } // [];
    require Hearth::Certificates::Suite;
    my $f = ref $x->{cfg}{features} eq 'HASH' && ref $x->{cfg}{features}{certificates} eq 'HASH' ? $x->{cfg}{features}{certificates} : {};
    my $size = ($f->{bundle_domains} // '') =~ /^[1-9]\d*$/ ? $f->{bundle_domains} + 0 : 40;
    return Hearth::Certificates::Suite::pack_domains($rows, [$d], $size)->{$d};
}

sub plan_add ($x, %o) {
    my $d = lc(($o{domain} // '') =~ s/^\s+|\s+$|\.$//gr);
    my @p = refusals($x, $d);
    my ($reg, $owner);
    if (!@p) {
        $reg = eval { registrar_for($x, $o{registrar}) }; push @p, Hearth::Util::errmsg($@) =~ s/^domains: //r if $@;
        $owner = eval { owner_of($x, $o{owner}) }; push @p, Hearth::Util::errmsg($@) =~ s/^domains: //r if $@;
    }
    my @ns = nameservers($x);
    my $bundle = @p ? undef : bundle_for($x, $d);
    my @steps = (
        "check the registrar: " . (!defined $reg ? '-' : length $reg ? "the account \"$reg\" holds $d, it has not expired and may be changed (a read, by the node that holds the account)" : 'none: no registrar call is made, the nameservers are moved at the registrar by hand'),
        "make the row $d (state added), " . ($owner ? "owner $owner->{email} with the catch-all \@$d to that account" : 'no owner: mail to it is refused at RCPT until it is assigned'),
        "serve the zone $d on the realm's nameservers within a minute: SOA, NS " . join(' ', @ns) . ', MX, SPF, DMARC, CAA where Let\'s Encrypt signs, mail.' . $d,
        "take mail for $d on every mail node within a minute (Postfix's domains), with a DKIM key made once and shared by the mail nodes, its record published in the zone",
        defined $bundle ? "put $d and *.$d in the certificate bundle $bundle (at its next order, within features.certificates.batch_minutes)" : "certificates: no realm bundles in this realm's database (the certificates feature's scope suite covers new domains by itself)",
        "wait until the realm's nameservers answer for $d (SOA at each of " . join(', ', @ns) . ')',
        length($reg // '') ? "then the one registrar write: set the nameservers of $d to " . join(', ', @ns) . " at \"$reg\" (Namecheap: domains.dns.setCustom) -- skipped when they are already those; state glue-pending"
                           : "then state glue-pending: set the nameservers of $d to " . join(', ', @ns) . ' at the registrar by hand',
        "the checker (every 5 minutes) asks the public resolvers until both name the realm's nameservers: state active, a mail to the administrators",
    );
    return { domain => $d, registrar => $reg, owner => ($owner ? $owner->{email} : undef), account_id => ($owner ? $owner->{account_id} + 0 : undef), nameservers => \@ns, bundle => $bundle, steps => \@steps, problems => \@p };
}

sub add ($x, %o) {
    $x->{store}->need_022;
    my $plan = plan_add($x, %o);
    die 'domains: ' . join('; ', @{ $plan->{problems} }) . "\n" if @{ $plan->{problems} };
    my $d = $plan->{domain};
    my $dbh = $x->{store}->dbh;
    my $pending = { action => 'set-glue', to => 'suite', by => $x->{by}, at => _now_iso() };
    my $begun = $dbh->{AutoCommit} ? $dbh->begin_work : 0;
    my $ok = eval {
        $x->{store}->add(domain => $d, registrar => $plan->{registrar}, account_id => $plan->{account_id}, state => 'added', added_by => $x->{by} // '', serves => [ Hearth::Domains::Store::SERVES_ALL ], pending => $pending, delegate => 'suite');
        _catchall($x, $d, $plan->{account_id});
        $dbh->commit if $begun;
        1;
    };
    unless ($ok) { my $e = $@; eval { $dbh->rollback } if $begun; die $e }
    _audit($x, 'domain.added', domain => $d, registrar => $plan->{registrar}, owner => $plan->{owner});
    my $rid = length $plan->{registrar} ? _queue($x, domain => $d, to => 'suite') : undef;
    if (defined $rid) { $pending->{request_id} = $rid + 0; $x->{store}->set_pending($d, $pending) }
    my $said = "$d is added: the realm serves its zone and takes its mail within a minute. "
             . (length $plan->{registrar} ? "Once the realm's nameservers answer for it, the node that holds the registrar account \"$plan->{registrar}\" points its nameservers here" . (defined $rid ? " (request $rid)" : $x->{requests} ? '' : ' (no request queue in this realm: the node does it at its next minute)') . '; the public resolvers are then asked every 5 minutes until both agree.'
                                          : 'Set its nameservers to ' . join(', ', @{ $plan->{nameservers} }) . ' at the registrar by hand; the public resolvers are then asked every 5 minutes until both agree.');
    return { domain => $d, request_id => $rid, said => $said, steps => $plan->{steps}, registrar => $plan->{registrar}, owner => $plan->{owner} };
}

# the catch-all @<domain>: every row of it goes, and one to the owner comes (undef: none -- mail to it is refused at RCPT)
sub _catchall ($x, $d, $account_id) {
    my $dbh = $x->{store}->dbh;
    $dbh->do('DELETE FROM identity.aliases WHERE lower(address) = ?', undef, '@' . $d);
    $dbh->do('INSERT INTO identity.aliases (address, account_id) VALUES (?, ?)', undef, '@' . $d, $account_id) if defined $account_id;
    return 1;
}

# ---- assign ---------------------------------------------------------------------------------------------------------------

sub _get ($x, $domain) {
    my $d = lc($domain // '');
    my $row = Hearth::Util::valid_domain($d) ? $x->{store}->get($d) : undef;
    die "domains: $d is not one of the realm's domains\n" unless $row;
    return $row;
}

sub assign ($x, $domain, $owner) {
    my $row = _get($x, $domain);
    my $d = $row->{domain};
    die "domains: $d is the realm's own domain: it belongs to no account\n" if $row->{base};
    die "domains: $d is being removed\n" if $row->{state} eq 'removing';
    my $a = owner_of($x, $owner);
    my $dbh = $x->{store}->dbh;
    my $begun = $dbh->{AutoCommit} ? $dbh->begin_work : 0;
    my $ok = eval { $x->{store}->set_owner($d, $a ? $a->{account_id} : undef); _catchall($x, $d, $a ? $a->{account_id} : undef); $dbh->commit if $begun; 1 };
    unless ($ok) { my $e = $@; eval { $dbh->rollback } if $begun; die $e }
    my ($from, $to) = ($row->{owner}, $a ? $a->{email} : undef);
    _audit($x, 'domain.assigned', domain => $d, from => $from, to => $to);
    my $said = $a ? "$d belongs to $to now: mail to any address at it goes to that account (the catch-all \@$d)."
                  : "$d belongs to no user now: its catch-all is gone, and mail to an address at it is refused when it is sent (\"Nobody receives mail at $d here\").";
    return { domain => $d, from => $from, to => $to, said => $said };
}

# ---- set glue ---------------------------------------------------------------------------------------------------------------

sub _confirm ($d, $typed, $what) {
    my $t = lc($typed // ''); $t =~ s/^\s+|\s+$//g;
    die "domains: type the domain's name, $d, to confirm $what\n" unless $t eq $d;
}

sub set_glue ($x, $domain, $to, %o) {
    $x->{store}->need_022;
    my $row = _get($x, $domain);
    my $d = $row->{domain};
    die "domains: to is 'suite' (the realm's nameservers) or 'registrar' (the registrar's own DNS)\n" unless ($to // '') =~ /^(?:suite|registrar)$/;
    die "domains: $d is the realm's own domain: its glue records (ns1/ns2 at their addresses) are changed with hearth registrar glue, by hand\n" if $row->{base};
    die "domains: $d is being removed\n" if $row->{state} eq 'removing' && $to eq 'suite';
    die "domains: no registrar account is recorded for $d: Hearth makes no registrar call for it -- change its nameservers at the registrar by hand\n" unless length($row->{registrar} // '');
    _confirm($d, $o{confirm}, $to eq 'suite' ? "pointing its nameservers at the realm" : "handing its DNS back to the registrar");
    my $pending = { action => 'set-glue', to => $to, by => $x->{by}, at => _now_iso() };
    $x->{store}->set_delegate($d, $to);
    $x->{store}->set_pending($d, $pending);
    _audit($x, 'domain.glue', domain => $d, to => $to, registrar => $row->{registrar});
    my $rid = _queue($x, domain => $d, to => $to);
    if (defined $rid) { $pending->{request_id} = $rid + 0; $x->{store}->set_pending($d, $pending) }
    my $said = $to eq 'suite'
        ? "$d: the registrar account \"$row->{registrar}\" is asked to name the realm's nameservers (" . join(', ', nameservers($x)) . ') once they answer for it' . (defined $rid ? " (request $rid)" : '') . '; then the public resolvers are watched until both agree.'
        : "$d: the registrar account \"$row->{registrar}\" is asked to use its own DNS again" . (defined $rid ? " (request $rid)" : '') . '. The realm still serves the zone and the mail; the world stops asking the realm once the resolvers follow.';
    return { domain => $d, to => $to, request_id => $rid, said => $said };
}

# ---- remove ---------------------------------------------------------------------------------------------------------------

sub remove ($x, $domain, %o) {
    $x->{store}->need_022;
    my $row = _get($x, $domain);
    my $d = $row->{domain};
    die "domains: $d is the realm's own domain: it cannot be removed\n" if $row->{base};
    die "domains: $d is being removed already\n" if $row->{state} eq 'removing';
    _confirm($d, $o{confirm}, 'the removal');
    my @acc = $x->{store}->accounts_at($d);
    die "domains: $d cannot be removed while " . (@acc == 1 ? 'an account has its own address' : scalar(@acc) . ' accounts have their own address') . ' at it: ' . join(', ', @acc) . " -- give them another address or delete them first\n" if @acc;
    die "domains: config domains stay with the config: $d is in features.mail.domains or features.dns.zones -- take it out there (and run hearth apply) instead\n" if grep { $_ eq $d } config_domains($x);
    my $restore = $o{restore_registrar_dns} ? 1 : 0;
    die "domains: no registrar account is recorded for $d, so its DNS cannot be handed back from here: leave restore_registrar_dns off and change it at the registrar by hand\n" if $restore && !length($row->{registrar} // '');
    my $force = $o{force} ? 1 : 0;
    my $dbh = $x->{store}->dbh;
    my @aliases = $x->{store}->aliases_at($d);
    my $removal = { by => $x->{by}, at => _now_iso(), force => ($force ? JSON::PP::true : JSON::PP::false), restore_registrar_dns => ($restore ? JSON::PP::true : JSON::PP::false), aliases => [ map { $_->{address} } @aliases ] };
    my $begun = $dbh->{AutoCommit} ? $dbh->begin_work : 0;
    my $ok = eval {
        $dbh->do(q{DELETE FROM identity.aliases WHERE lower(address) LIKE '%@' || ?}, undef, $d);
        $x->{store}->start_removal($d, $removal);
        if ($restore) { $x->{store}->set_delegate($d, 'registrar'); $x->{store}->set_pending($d, { action => 'set-glue', to => 'registrar', by => $x->{by}, at => _now_iso() }) }
        else { $x->{store}->set_pending($d, undef) }
        $dbh->commit if $begun;
        1;
    };
    unless ($ok) { my $e = $@; eval { $dbh->rollback } if $begun; die $e }
    _audit($x, 'domain.removing', domain => $d, force => $force, restore_registrar_dns => $restore, aliases => $removal->{aliases}, owner => $row->{owner});
    my $rid = $restore ? _queue($x, domain => $d, to => 'registrar') : undef;
    if (defined $rid) { $x->{store}->set_pending($d, { action => 'set-glue', to => 'registrar', by => $x->{by}, at => _now_iso(), request_id => $rid + 0 }) }
    my @s = ("$d is being removed: mail to it is refused from the next minute on" . (@aliases ? ' (' . scalar(@aliases) . ' address' . (@aliases == 1 ? '' : 'es') . ' at it removed: ' . join(', ', map { $_->{address} } @aliases) . ')' : '') . '; mailboxes stay, they belong to accounts.');
    push @s, $restore ? "The registrar account \"$row->{registrar}\" is asked to use its own DNS again" . (defined $rid ? " (request $rid)" : '') . '.'
                      : 'The registrar is left alone: it still names the realm\'s nameservers until someone changes that there (remove with restore_registrar_dns to hand the DNS back to the registrar).';
    push @s, $force ? 'The zone is dropped from the realm\'s nameservers at the next check (forced), the DKIM keys are archived on the mail nodes, and the domain leaves its certificate bundle at the next renewal.'
                    : 'The zone stays on the realm\'s nameservers until the public resolvers no longer send the world here, then it is dropped and the row deleted; the DKIM keys are archived on the mail nodes, and the domain leaves its certificate bundle at the next renewal.';
    return { domain => $d, aliases => $removal->{aliases}, request_id => $rid, force => $force, restore_registrar_dns => $restore, said => join(' ', @s) };
}

1;
