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
#   set_glue($x, $domain, $to, confirm => $typed, id => $uuid)   { domain, to, request_id, said }
#   remove($x, $domain, confirm => , id => , force => , restore_registrar_dns => )   { domain, aliases, request_id, said, keep_until }
#   (confirm is the domain's name typed again, id its uuid (identity 025): both must be the row's -- _confirm)
#   restore($x, $domain)                                   { domain, state, aliases, said }   (a removal undone, within keep_days)
#   plan_remove($x, $domain)                               { domain, row, accounts, aliases, config, expired, no_registrar, words => [ ... ] }  (no write)
#   owner_of($x, $text)                                    the account for an address or an id (dies), undef for none/''
#
# Every change writes an audit row (identity.audit: domain.added, domain.assigned, domain.glue, domain.removing,
# domain.restored) with the domain and who; the node that makes the registrar write records domain.glue-set, the checker
# domain.removed (the zone gone, the tombstone kept) and domain.purged (the tombstone's time over, the row deleted).
#
# A removal is a tombstone (identity 023; docs/domains.md "Removing"): the row stays in 'removing', then 'removed', and
# subtracts the domain from every list the config makes -- so a domain a node's config names can be removed here too, and
# put back with restore within keep_days (features.domains.keep_days, 14).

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

# the type of a registrar account (namecheap, porkbun, fake), from the caller or the domains feature's facts; undef unknown
sub registrar_type ($x, $name) {
    return undef unless defined $name && length $name;
    return $x->{registrar_types}{$name} if ref $x->{registrar_types} eq 'HASH' && defined $x->{registrar_types}{$name};
    for my $row (grep { ($_->{feature} // '') eq 'domains' } @{ $x->{facts} // [] }) {
        for my $r (grep { ref $_ eq 'HASH' && ($_->{name} // '') eq $name } @{ ($row->{facts} // {})->{registrars} // [] }) { return $r->{type} if defined $r->{type} && length $r->{type} }
    }
    return undef;
}
# the registrar's own name for the nameserver write, in words for the plan (nothing for a type it does not know)
my %NS_CALL = (namecheap => 'Namecheap: domains.dns.setCustom', porkbun => 'Porkbun: domain/updateNs');
sub ns_call_words ($x, $name) { my $t = registrar_type($x, $name); return defined $t && $NS_CALL{$t} ? " ($NS_CALL{$t})" : '' }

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

# the domains the realm's configs name, as far as this caller can see: its own config, and what the mail and dns nodes
# report in their facts (config_domains, config_zones; hearthd with identity 023) -- { domain => [ 'mail', 'dns' ] }
sub config_named ($x) {
    my %n;
    my $f = ref $x->{cfg}{features} eq 'HASH' ? $x->{cfg}{features} : {};
    $n{ lc $_ }{mail} = 1 for grep { length } _list(ref $f->{mail} eq 'HASH' ? $f->{mail}{domains} : undef);
    $n{ lc $_ }{dns} = 1 for grep { defined && length } map { ref $_ eq 'HASH' ? $_->{name} : $_ } _list(ref $f->{dns} eq 'HASH' ? $f->{dns}{zones} : undef);
    for my $row (@{ $x->{facts} // [] }) {
        my $fx = ref $row->{facts} eq 'HASH' ? $row->{facts} : {};
        # a node before identity 023 reports no config_* lists: what it serves stands in (a mail node's DKIM domains, a dns
        # node's zones) -- the case of a config domain whose row an older release deleted (0.122.0 removed the row of a
        # config domain and left every config naming it: nothing was removed)
        if (($row->{feature} // '') eq 'mail') { $n{ lc $_ }{mail} = 1 for grep { defined && !ref } (ref $fx->{config_domains} eq 'ARRAY' ? @{ $fx->{config_domains} } : map { ref $_ eq 'HASH' ? $_->{domain} : () } @{ $fx->{dkim} // [] }) }
        if (($row->{feature} // '') eq 'dns')  { $n{ lc $_ }{dns} = 1 for grep { defined && !ref } (ref $fx->{config_zones} eq 'ARRAY' ? @{ $fx->{config_zones} } : @{ $fx->{zones} // [] }) }
    }
    delete $n{ _bd($x) };
    return { map { my $d = $_; ($d => [ grep { $n{$d}{$_} } qw(mail dns) ]) } keys %n };
}
# the nodes whose config still names a domain (from their facts), for the words: [ 'hearth-pmail81 (mail)', ... ]
sub config_nodes ($x, $d) {
    my @n;
    for my $row (@{ $x->{facts} // [] }) {
        my $fx = ref $row->{facts} eq 'HASH' ? $row->{facts} : {};
        my $k = ($row->{feature} // '') eq 'mail' ? 'config_domains' : ($row->{feature} // '') eq 'dns' ? 'config_zones' : next;
        my @l = ref $fx->{$k} eq 'ARRAY' ? @{ $fx->{$k} } : $k eq 'config_zones' ? @{ $fx->{zones} // [] } : map { ref $_ eq 'HASH' ? $_->{domain} : () } @{ $fx->{dkim} // [] };
        push @n, "$row->{node} ($row->{feature})" if grep { defined && !ref && lc($_) eq $d } @l;
    }
    return @n;
}
# how long a removal can be undone: features.domains.keep_days (14)
sub keep_days ($x) {
    my $f = ref $x->{cfg}{features} eq 'HASH' && ref $x->{cfg}{features}{domains} eq 'HASH' ? $x->{cfg}{features}{domains} : {};
    my $v = $f->{keep_days};
    return defined $v && !ref $v && $v =~ /^\d+$/ ? $v + 0 : 14;
}
# is the domain's registration out of good standing at its registrar's last word (expired, or a status that says so)
sub registration_expired ($row) {
    return 1 if defined $row->{reg_days_left} && $row->{reg_days_left} < 0;
    return 1 if ($row->{reg_status} // '') =~ /expired|redemption|pending ?delete|hold|suspend/i;
    return 0;
}
sub registration_bad ($row) { return registration_expired($row) || (defined $row->{reg_ok} && !$row->{reg_ok}) ? 1 : 0 }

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
    # a removed one (its tombstone) may be added again: it comes back as a new domain (restore undoes the removal itself)
    my $gone = $row && Hearth::Domains::Store::gone_state($row->{state});
    push @p, "$d is one of the realm's domains already (its state: $row->{state})" if $row && !$gone;
    push @p, "$d is in the config already (features.mail.domains or features.dns.zones): sudo hearth domains import records it" if !$row && grep { $_ eq $d } config_domains($x);
    for my $o ($x->{store}->list) {
        next if $o->{domain} eq $d || Hearth::Domains::Store::gone_state($o->{state});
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
    my $old = $x->{store}->get($d);
    my @steps = (
        ($old && Hearth::Domains::Store::gone_state($old->{state}) ? ("take $d back: it was removed ($old->{state}); it comes back as a new domain (the addresses it had are not made again: restore does that, within its time)") : ()),
        "check the registrar: " . (!defined $reg ? '-' : length $reg ? "the account \"$reg\" holds $d, it has not expired and may be changed (a read, by the node that holds the account)" : 'none: no registrar call is made at all (TEST: no registrar of the realm holds it); the nameservers are moved at the registrar by hand, if ever'),
        "make the row $d (state added), " . ($owner ? "owner $owner->{email} with the catch-all \@$d to that account" : 'no owner: mail to it is refused at RCPT until it is assigned'),
        "serve the zone $d on the realm's nameservers within a minute: SOA, NS " . join(' ', @ns) . ', MX, SPF, DMARC, CAA where Let\'s Encrypt signs, mail.' . $d,
        "take mail for $d on every mail node within a minute (Postfix's domains), with a DKIM key made once and shared by the mail nodes, its record published in the zone",
        defined $bundle ? "put $d and *.$d in the certificate bundle $bundle once it is active (the public resolvers send it to the realm: only then can Let's Encrypt validate it), at the bundle's next order" : "certificates: no realm bundles in this realm's database (the certificates feature's scope suite covers new domains by itself, once they are active)",
        "wait until the realm's nameservers answer for $d (SOA at each of " . join(', ', @ns) . ')',
        length($reg // '') ? "then the one registrar write: set the nameservers of $d to " . join(', ', @ns) . " at \"$reg\"" . ns_call_words($x, $reg) . ' -- skipped when they are already those; state glue-pending'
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
    my $none = defined $o{registrar} && lc $o{registrar} eq 'none' ? 1 : 0;
    $x->{store}->need_023 if $none;
    my $pending = { action => 'set-glue', to => 'suite', by => $x->{by}, at => _now_iso() };
    my $old = $x->{store}->get($d);
    my $begun = $dbh->{AutoCommit} ? $dbh->begin_work : 0;
    my $ok = eval {
        $x->{store}->delete($d) if $old && Hearth::Domains::Store::gone_state($old->{state});      # a tombstone: the domain comes back new
        $x->{store}->add(domain => $d, registrar => $plan->{registrar}, account_id => $plan->{account_id}, state => 'added', added_by => $x->{by} // '', serves => [ Hearth::Domains::Store::SERVES_ALL ], pending => $pending, delegate => 'suite', no_registrar => $none);
        _catchall($x, $d, $plan->{account_id});
        $dbh->commit if $begun;
        1;
    };
    unless ($ok) { my $e = $@; eval { $dbh->rollback } if $begun; die $e }
    _audit($x, 'domain.added', domain => $d, registrar => $plan->{registrar}, owner => $plan->{owner}, ($none ? (no_registrar => 1) : ()), ($old ? (was => $old->{state}) : ()));
    my $rid = length $plan->{registrar} ? _queue($x, domain => $d, to => 'suite') : undef;
    if (defined $rid) { $pending->{request_id} = $rid + 0; $x->{store}->set_pending($d, $pending) }
    my $said = "$d is added: the realm serves its zone and takes its mail within a minute. "
             . (length $plan->{registrar} ? "Once the realm's nameservers answer for it, the node that holds the registrar account \"$plan->{registrar}\" points its nameservers here" . (defined $rid ? " (request $rid)" : $x->{requests} ? '' : ' (no request queue in this realm: the node does it at its next minute)') . '; the public resolvers are then asked every 5 minutes until both agree.'
                                          : 'No registrar is asked (TEST: no registrar). Set its nameservers to ' . join(', ', @{ $plan->{nameservers} }) . ' at the registrar by hand if it is ever to be live; the public resolvers are asked every 5 minutes, and it goes into a certificate bundle only once both agree.');
    $said = "It was removed before ($old->{state}); it is back as a new domain. $said" if $old;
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
    die "domains: $d is " . ($row->{state} eq 'removed' ? 'removed' : 'being removed') . ": restore it first\n" if Hearth::Domains::Store::gone_state($row->{state});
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

# a change that cannot be taken back is confirmed with BOTH the domain's name and its id (identity 025: the uuid domains ls,
# status and the admin page show), and both must be the row's. The id is never given back in a refusal: it is read where
# the domain is shown, so a name typed from memory or a script pointed at the wrong realm does nothing.
sub _confirm ($x, $row, $typed, $id, $what) {
    my $d = $row->{domain};
    my $t = lc($typed // ''); $t =~ s/^\s+|\s+$//g;
    die "domains: type the domain's name, $d, to confirm $what\n" unless $t eq $d;
    $x->{store}->need_025;
    my $where = "hearth domains status $d, hearth-cli admin domains status $d, or the domain's page on the admin page";
    die "domains: give ${d}'s id as well to confirm $what (--id <uuid>; the id is in $where)\n" unless defined $id && length($id =~ s/\s+//gr);
    die "domains: that id is not ${d}'s: nothing was changed (its id is in $where)\n" unless Hearth::Domains::Store::same_id($row, $id);
    return 1;
}

sub set_glue ($x, $domain, $to, %o) {
    $x->{store}->need_022;
    my $row = _get($x, $domain);
    my $d = $row->{domain};
    die "domains: to is 'suite' (the realm's nameservers) or 'registrar' (the registrar's own DNS)\n" unless ($to // '') =~ /^(?:suite|registrar)$/;
    die "domains: $d is the realm's own domain: its glue records (ns1/ns2 at their addresses) are changed with hearth registrar glue, by hand\n" if $row->{base};
    die "domains: $d is " . ($row->{state} eq 'removed' ? 'removed' : 'being removed') . ": restore it first\n" if Hearth::Domains::Store::gone_state($row->{state}) && $to eq 'suite';
    die "domains: $d was added with no registrar (TEST): Hearth makes no registrar call for it -- change its nameservers at the registrar by hand\n" if $row->{no_registrar};
    die "domains: no registrar account is recorded for $d: Hearth makes no registrar call for it -- change its nameservers at the registrar by hand\n" unless length($row->{registrar} // '');
    die "domains: " . registration_words($row) . " -- a registrar takes no change to such a domain; nothing is asked of it\n" if $to eq 'registrar' && registration_bad($row);
    _confirm($x, $row, $o{confirm}, $o{id}, $to eq 'suite' ? "pointing its nameservers at the realm" : "handing its DNS back to the registrar");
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

# the registration's state in words, for a refusal or a removal's answer
sub registration_words ($row) {
    my $d = $row->{domain};
    return "the registration of $d expired on $row->{reg_expires} at the registrar" . (length($row->{registrar} // '') ? " account \"$row->{registrar}\"" : '') if defined $row->{reg_days_left} && $row->{reg_days_left} < 0 && defined $row->{reg_expires};
    return "the registrar says $d is not in good standing (status " . ($row->{reg_status} // 'unknown') . (defined $row->{reg_error} && length $row->{reg_error} ? "; $row->{reg_error}" : '') . ')';
}

# the row of a domain to remove: the table's, or -- a domain only a config names, never imported -- a row made for it now
# (serving what the config says), so its tombstone can say it is removed
sub _row_for_removal ($x, $d, %o) {
    my $row = Hearth::Util::valid_domain($d) ? $x->{store}->get($d) : undef;
    return $row if $row;
    my $named = config_named($x)->{$d};
    die "domains: $d is not one of the realm's domains\n" unless $named;
    return { domain => $d, state => 'active', registrar => '', serves => $named, config_only => 1, base => 0 } if $o{plan};
    $x->{store}->add(domain => $d, registrar => '', state => 'active', added_by => ($x->{by} // '') . ' (recorded at its removal)', serves => [ @$named ]);
    return $x->{store}->get($d);
}

# what removing a domain would do, in words (the page shows them before the button; the API's answer says the same)
sub plan_remove ($x, $domain) {
    my $d = lc($domain // '');
    my $row = _row_for_removal($x, $d, plan => 1);
    my @acc = $row->{config_only} ? () : $x->{store}->accounts_at($d);
    my @aliases = $x->{store}->aliases_at($d);
    my @nodes = config_nodes($x, $d);
    my $named = config_named($x)->{$d};
    my $expired = registration_expired($row);
    my @w;
    push @w, "$d cannot be removed while " . (@acc == 1 ? 'an account has its own address' : scalar(@acc) . ' accounts have their own address') . ' at it: ' . join(', ', @acc) . '. Give them another address or delete them first.' if @acc;
    push @w, "Mail to $d is refused from the next minute on (\"$d was removed from this realm\")" . (@aliases ? '; its ' . scalar(@aliases) . ' address' . (@aliases == 1 ? '' : 'es') . ' (' . join(', ', map { $_->{address} } @aliases) . ') go' : '') . '. Mailboxes stay: they belong to accounts.';
    push @w, "Its DKIM keys are archived on the mail nodes, and it leaves its certificate bundle at the bundle's next renewal (the certificate in use keeps its name until then; nothing is revoked).";
    push @w, "Its zone stays on the realm's nameservers until the public resolvers no longer send the world here (or at the next check, forced); then the row stays as a tombstone, state removed.";
    push @w, "It can be restored for " . keep_days($x) . " days (everything comes back: the mail, the zone, the DKIM keys, the addresses); after that the checker deletes the row once no node's config names it.";
    push @w, "A config names it (" . join(' and ', map { $_ eq 'mail' ? 'features.mail.domains' : 'features.dns.zones' } @$named) . (@nodes ? ' on ' . join(', ', @nodes) : '') . "): the tombstone overrules the config -- every node leaves it out -- and hearth domains import does not bring it back. Take it out of the config at leisure." if $named && @$named;
    if ($row->{no_registrar}) { push @w, "It was added with no registrar (TEST): no registrar is asked; only the realm's side is removed." }
    elsif ($expired) { push @w, ucfirst(registration_words($row)) . ": only the realm's side is removed; no registrar is asked, and its DNS cannot be handed back to the registrar." }
    elsif (!length($row->{registrar} // '')) { push @w, "No registrar account is recorded for it: no registrar is asked; only the realm's side is removed." }
    else { push @w, "The registrar account \"$row->{registrar}\" is left alone unless you ask to hand its DNS back to the registrar." }
    push @w, "It is not recorded yet (only a config names it), so it has no id to confirm the removal with: sudo hearth domains import records it first." if $row->{config_only};
    return { domain => $d, uuid => $row->{uuid}, row => $row, accounts => \@acc, aliases => [ map { $_->{address} } @aliases ], config => $named // [], config_nodes => \@nodes, expired => $expired, no_registrar => ($row->{no_registrar} ? 1 : 0), words => \@w };
}

sub remove ($x, $domain, %o) {
    $x->{store}->need_022;
    $x->{store}->need_023;      # without the tombstone a removal could not hold against a config that names the domain: never a false success
    my $d = lc($domain // '');
    my $known = Hearth::Util::valid_domain($d) ? $x->{store}->get($d) : undef;
    die "domains: $d is the realm's own domain: it cannot be removed\n" if $d eq _bd($x) || ($known && $known->{base});
    die "domains: $d is " . ($known->{state} eq 'removed' ? 'removed already' : 'being removed already') . "\n" if $known && Hearth::Domains::Store::gone_state($known->{state});
    die "domains: $d is not one of the realm's domains\n" unless $known || config_named($x)->{$d};
    # a domain only a config names has no row yet, so no id to confirm with: recording it first gives it one
    die "domains: $d is named by the config but not recorded yet, so it has no id to confirm the removal with: sudo hearth domains import records it (with its id), then remove it\n" unless $known;
    _confirm($x, $known, $o{confirm}, $o{id}, 'the removal');
    my @acc = $x->{store}->accounts_at($d);
    die "domains: $d cannot be removed while " . (@acc == 1 ? 'an account has its own address' : scalar(@acc) . ' accounts have their own address') . ' at it: ' . join(', ', @acc) . " -- give them another address or delete them first\n" if @acc;
    my $restore = $o{restore_registrar_dns} ? 1 : 0;
    if ($restore && $known) {
        die "domains: $d was added with no registrar (TEST): there is no registrar to hand its DNS back to -- leave restore_registrar_dns off\n" if $known->{no_registrar};
        die "domains: no registrar account is recorded for $d, so its DNS cannot be handed back from here: leave restore_registrar_dns off and change it at the registrar by hand\n" unless length($known->{registrar} // '');
        die "domains: " . registration_words($known) . ": its DNS cannot be handed back -- a registrar takes no change to a domain that is not in good standing (an expired one sits on the registrar's own parking nameservers already). Leave restore_registrar_dns off: only the realm's side is removed, with no registrar call\n" if registration_bad($known);
    }
    elsif ($restore) { die "domains: no registrar account is recorded for $d, so its DNS cannot be handed back from here: leave restore_registrar_dns off and change it at the registrar by hand\n" }
    my $force = $o{force} ? 1 : 0;
    my $dbh = $x->{store}->dbh;
    my $days = keep_days($x);
    my $begun = $dbh->{AutoCommit} ? $dbh->begin_work : 0;
    my ($row, @aliases, $removal);
    my $ok = eval {
        $row = _row_for_removal($x, $d);
        @aliases = $x->{store}->aliases_at($d);
        $removal = { by => $x->{by}, at => _now_iso(), force => ($force ? JSON::PP::true : JSON::PP::false), restore_registrar_dns => ($restore ? JSON::PP::true : JSON::PP::false),
                     aliases => [ map { $_->{address} } @aliases ],
                     # what restore puts back: the rows as they were, the state, the owner
                     alias_rows => [ map { { address => $_->{address}, email => $_->{email}, forward_to => $_->{forward_to}, enabled => ($_->{enabled} ? JSON::PP::true : JSON::PP::false) } } @aliases ],
                     prev_state => $row->{state}, owner => $row->{owner}, keep_days => $days,
                     registration_expired => (registration_expired($row) ? JSON::PP::true : JSON::PP::false), config_only => ($row->{added_by} // '') =~ /recorded at its removal/ ? JSON::PP::true : JSON::PP::false };
        $dbh->do(q{DELETE FROM identity.aliases WHERE lower(address) LIKE '%@' || ?}, undef, $d);
        $x->{store}->start_removal($d, $removal);
        $x->{store}->set_keep_until($d, $days);
        if ($restore) { $x->{store}->set_delegate($d, 'registrar'); $x->{store}->set_pending($d, { action => 'set-glue', to => 'registrar', by => $x->{by}, at => _now_iso() }) }
        else { $x->{store}->set_pending($d, undef) }
        $dbh->commit if $begun;
        1;
    };
    unless ($ok) { my $e = $@; eval { $dbh->rollback } if $begun; die $e }
    my $named = config_named($x)->{$d};
    _audit($x, 'domain.removing', domain => $d, force => $force, restore_registrar_dns => $restore, aliases => $removal->{aliases}, owner => $row->{owner}, keep_days => $days,
           (registration_expired($row) ? (registration => 'expired') : ()), ($named && @$named ? (config => $named) : ()));
    my $rid = $restore ? _queue($x, domain => $d, to => 'registrar') : undef;
    if (defined $rid) { $x->{store}->set_pending($d, { action => 'set-glue', to => 'registrar', by => $x->{by}, at => _now_iso(), request_id => $rid + 0 }) }
    my $now = $x->{store}->get($d);
    my @s = ("$d is being removed: mail to it is refused from the next minute on (\"$d was removed from this realm\")" . (@aliases ? ' (' . scalar(@aliases) . ' address' . (@aliases == 1 ? '' : 'es') . ' at it removed: ' . join(', ', map { $_->{address} } @aliases) . ')' : '') . '; mailboxes stay, they belong to accounts.');
    if ($restore) { push @s, "The registrar account \"$row->{registrar}\" is asked to use its own DNS again" . (defined $rid ? " (request $rid)" : '') . '.' }
    elsif ($row->{no_registrar}) { push @s, "It was added with no registrar (TEST): no registrar is asked; only the realm's side is removed." }
    elsif (registration_expired($row)) { push @s, ucfirst(registration_words($row)) . ": only the realm's side is removed, and no registrar is asked." }
    elsif (!length($row->{registrar} // '')) { push @s, 'No registrar account is recorded for it: no registrar is asked; only the realm\'s side is removed (its nameservers at the registrar are whatever they are there).' }
    else { push @s, 'The registrar is left alone: it still names the realm\'s nameservers until someone changes that there (remove with restore_registrar_dns to hand the DNS back to the registrar).' }
    push @s, $force ? 'The zone is dropped from the realm\'s nameservers at the next check (forced), the DKIM keys are archived on the mail nodes, and the domain leaves its certificate bundle at the next renewal.'
                    : 'The zone stays on the realm\'s nameservers until the public resolvers no longer send the world here, then it is dropped; the DKIM keys are archived on the mail nodes, and the domain leaves its certificate bundle at the next renewal.';
    push @s, "A config names it (" . join(' and ', map { $_ eq 'mail' ? 'features.mail.domains' : 'features.dns.zones' } @$named) . '): the removal overrules it on every node, and hearth domains import does not bring it back; take it out of the config at leisure.' if $named && @$named;
    my $until = defined $now->{keep_epoch} ? POSIX::strftime('%Y-%m-%d %H:%M UTC', gmtime $now->{keep_epoch}) : "$days days from now";
    push @s, "It can be restored until $until (hearth domains restore, or Restore on the admin page).";
    return { domain => $d, aliases => $removal->{aliases}, request_id => $rid, force => $force, restore_registrar_dns => $restore, keep_until => $until, keep_days => $days, said => join(' ', @s) };
}

# ---- restore: a removal undone --------------------------------------------------------------------------------------------

sub restore ($x, $domain, %o) {
    $x->{store}->need_023;
    my $row = _get($x, $domain);
    my $d = $row->{domain};
    die "domains: $d is not removed (its state: $row->{state}): nothing to restore\n" unless Hearth::Domains::Store::gone_state($row->{state});
    my $now = $o{now} // time;
    die "domains: the time to restore $d ran out on " . POSIX::strftime('%Y-%m-%d', gmtime $row->{keep_epoch}) . ": hearth domains add $d brings it back as a new domain\n"
        if defined $row->{keep_epoch} && $row->{keep_epoch} < $now && !$o{late};
    my $rm = $row->{removal} // {};
    my $to = $rm->{prev_state} // 'active';
    $to = 'active' unless grep { $_ eq $to } qw(added glue-pending active);
    my $dbh = $x->{store}->dbh;
    my (@back, @skipped);
    my $pend = $row->{pending};
    my $begun = $dbh->{AutoCommit} ? $dbh->begin_work : 0;
    my $ok = eval {
        $x->{store}->restore_row($d, $to);
        for my $a (@{ $rm->{alias_rows} // [] }) {
            my ($acc) = $dbh->selectrow_array(q{SELECT account_id FROM identity.accounts WHERE lower(email) = lower(?) AND status <> 'deleted'}, undef, $a->{email} // '');
            my ($taken) = $dbh->selectrow_array('SELECT 1 FROM identity.aliases WHERE lower(address) = lower(?)', undef, $a->{address});
            if (!defined $acc || $taken) { push @skipped, $a->{address} . (!defined $acc ? " (its account $a->{email} is gone)" : ' (the address is in use again)'); next }
            $dbh->do('INSERT INTO identity.aliases (address, account_id, forward_to, enabled) VALUES (?, ?, ?, ?)', undef, $a->{address}, $acc, $a->{forward_to}, ($a->{enabled} ? 1 : 0));
            push @back, $a->{address};
        }
        # the removal asked the registrar to take the DNS back and that has not happened: it is called off
        if ($pend && ($pend->{to} // '') eq 'registrar' && !$pend->{done}) { $x->{store}->set_pending($d, undef); $x->{store}->set_delegate($d, 'suite') }
        $dbh->commit if $begun;
        1;
    };
    unless ($ok) { my $e = $@; eval { $dbh->rollback } if $begun; die $e }
    _audit($x, 'domain.restored', domain => $d, state => $to, from => $row->{state}, aliases => \@back, (@skipped ? (skipped => \@skipped) : ()));
    my $after = $x->{store}->get($d);
    my @s = ("$d is restored: it is $to again. From the next minute the mail nodes take its mail and bring its DKIM keys back from the archive, and the dns nodes serve its zone" . ($row->{state} eq 'removed' ? ' again (written anew: it had been dropped)' : '') . '.');
    push @s, scalar(@back) . ' address' . (@back == 1 ? '' : 'es') . ' at it made again: ' . join(', ', @back) . '.' if @back;
    push @s, 'Not made again: ' . join(', ', @skipped) . '.' if @skipped;
    push @s, $to eq 'active' ? 'It goes back into its certificate bundle at the bundle\'s next order.' : 'It goes into a certificate bundle once it is active.';
    push @s, 'Its DNS was handed back to the registrar at the removal: set glue to the realm to point it here again.' if ($after->{delegate} // 'suite') eq 'registrar';
    push @s, 'The registrar write the removal had queued (its DNS back to the registrar) is called off.' if $pend && ($pend->{to} // '') eq 'registrar' && ($after->{delegate} // '') eq 'suite';
    return { domain => $d, state => $to, aliases => \@back, skipped => \@skipped, said => join(' ', @s) };
}

1;
