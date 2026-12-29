package Hearth::Login::App::Controller::Domains;
# the login's controller lives in Hearth::Login::App (Hearth::Login::App::Controller::Main): this one extends it
BEGIN { require Hearth::Login::App unless Hearth::Login::App::Controller::Main->can('new') }
use Mojo::Base 'Hearth::Login::App::Controller::Main', -signatures;
use Mojo::Util ();
use Hearth::Util ();
use Hearth::Domains::Check ();
use Hearth::Domains::Store ();

# The admin page's Domains (docs/domains.md, docs/login.md "The admin page"): every domain of the suite with its owner,
# registrar, state, expiry and the glue per public resolver; one domain's status in words; Check now.
#
#   GET  /admin/domains                 the table (?state= one state)
#   GET  /admin/domains/show?domain=    one domain: the status in plain words, the resolvers' answers, the registrar's
#   POST /admin/domains/check           domain [, back]: the resolvers asked now from this node and the answer recorded;
#                                       the registrar's half queued as the fleet request domains.check (a node with the
#                                       domains feature and the registrar account takes it within a minute)
#
# Read from the suite's database (identity.domains) on the login's own handle; the page never holds a registrar key.

use constant NO_TABLE => 'The domains table is not in the suite\'s database yet: it comes with schema identity 021 (hearth apply on an identity node after the upgrade), then sudo hearth domains import on a node with the domains feature.';

sub domains_store ($c) { return $c->app->domains }

sub admin_domains ($c, %o) {
    my $st = $c->domains_store;
    my $state = $c->param('state');
    $state = undef unless defined $state && grep { $_ eq $state } Hearth::Domains::Store::STATES();
    my @rows = $st ? eval { $st->list(defined $state ? (state => $state) : ()) } : ();
    my $now = time;
    my @items = map { { %$_, w => Hearth::Domains::Check::words($_, now => $now) } } @rows;
    my %n; $n{ $_->{w}{level} }++ for @items;
    my @res = sort keys %{ { map { %{ ref $_->{glue} eq 'HASH' ? $_->{glue}{resolvers} // {} : {} } } @rows } };
    @res = (Hearth::Domains::Check::RESOLVERS) unless @res;
    return $c->admin_render('admin_domains', active => 'domains', table_ok => ($st ? 1 : 0), items => \@items, counts => \%n, state => $state, resolvers => \@res, now => $now, %o);
}

sub admin_domain ($c) {
    my $st = $c->domains_store or return $c->admin_domains(error => NO_TABLE);
    my $d = lc($c->param('domain') // '');
    my $row = Hearth::Util::valid_domain($d) ? eval { $st->get($d) } : undef;
    return $c->admin_domains(error => "No such domain: $d is not one of the suite's domains.", status => 404) unless $row;
    my $now = time;
    my $rq = $c->app->requests;
    my @reqs = $rq ? grep { ($_->{args}{domain} // '') eq $d } eval { $rq->list(limit => 50, kind => 'domains.check') } : ();
    return $c->admin_render('admin_domain', active => 'domains', r => $row, w => Hearth::Domains::Check::words($row, now => $now), now => $now, reqs => [ @reqs[0 .. ($#reqs < 4 ? $#reqs : 4)] ]);
}

# where Check now goes back to: the table, or the domain's own page
sub _back ($c, $d) { my $b = $c->param('back') // ''; return $b eq 'show' ? '/admin/domains/show?domain=' . Mojo::Util::url_escape($d) : '/admin/domains' }

sub admin_domain_check ($c) {
    my $st = $c->domains_store or return $c->admin_domains(error => NO_TABLE);
    my $d = lc($c->param('domain') // '');
    my $row = Hearth::Util::valid_domain($d) ? eval { $st->get($d) } : undef;
    return $c->admin_domains(error => 'Which domain? That is not one of the suite\'s domains.') unless $row;
    my $app = $c->app;
    my $exp = Hearth::Domains::Check::expected_for(cfg => $app->hearth, facts => [ $c->facts ]);
    my $r = $app->hearth->{features}{domains};
    my $res = ref $r eq 'HASH' && ref $r->{resolvers} eq 'ARRAY' && @{ $r->{resolvers} } ? $r->{resolvers} : [ Hearth::Domains::Check::RESOLVERS ];
    my $g = Hearth::Domains::Check::glue($d, $exp, probe => $app->{domains_probe}, resolvers => $res);
    my $to = eval { Hearth::Domains::Check::record_glue($st, $row, $g, $exp) } // $row->{state};
    my @said = ($g->{ok} ? "$d: both resolvers send it to the suite's nameservers." : "$d: the resolvers do not agree with the suite yet" . (@{ $g->{problems} } ? ' -- ' . $g->{problems}[0] : '') . '.');
    push @said, "It is $to now." if $to ne $row->{state};
    if (length($row->{registrar} // '')) {
        my $rq = $app->requests;
        my $id = $rq ? eval { $rq->add(kind => 'domains.check', args => { domain => $d }, target => undef, asked_by => $c->current->{email}) } : undef;
        push @said, defined $id ? "The registrar is asked by a node with the domains feature within a minute (request $id)." : 'The registrar could not be asked: ' . ($rq ? 'the request was not queued.' : 'the request queue is not set up on this suite.');
    }
    $c->flash(notice => join(' ', @said));
    return $c->redirect_to($c->_back($d));
}

1;

__DATA__

@@ admin_domains.html.ep
%# Domains: every domain of the suite -- owner, registrar, state, expiry, the glue per resolver -- and Check now per row
% layout 'hearth', title => 'Domains', app_name => 'Admin', menu_email => $s->{email};
% my %pill = (ok => 'pill--ok', note => 'pill--warn', waiting => 'pill--warn', problem => 'pill--error', unknown => '');
<div class="wide">
<h1>Domains</h1>
%= include 'admin_banners'
% if (!$table_ok) {
<p class="banner banner--info"><%= Hearth::Login::App::Controller::Domains::NO_TABLE %></p>
% } else {
<p class="lead">The domains the suite serves: who each belongs to, at which registrar account, and whether the world finds it. The nameservers are checked at the public resolvers <%= join(' and ', @$resolvers) %> every 5 minutes while a domain waits for its delegation and every hour once it is live; the registrar is asked at most once an hour. Check now asks the resolvers at once and the registrar within a minute.</p>
<form method="get" action="/admin/domains" class="search-row" role="search">
  <select class="form-select" name="state" aria-label="Which state">
    <option value="">every state</option>
%   for my $x (Hearth::Domains::Store::STATES()) {
    <option value="<%= $x %>"<%= ($state // '') eq $x ? ' selected' : '' %>><%= $x %></option>
%   }
  </select>
  <button type="submit" class="btn">Show</button>
  <span class="text-muted"><%= scalar @$items %> domain<%= @$items == 1 ? '' : 's' %><% for my $l (qw(problem waiting note ok)) { next unless $counts->{$l}; %> · <%= $counts->{$l} %> <%= $l %><% } %></span>
</form>
<section class="panel" id="domains"><div class="panel__body">
%   if (!@$items) {
<p class="text-muted">No domains recorded<%= defined $state ? " in the state $state" : '' %>. <code>sudo hearth domains import</code> on a node with the domains feature makes the rows for the domains the suite serves.</p>
%   } else {
<div class="table-wrap"><table class="table table--compact"><thead><tr><th>Domain</th><th>Owner</th><th>Registrar</th><th>State</th><th>Expires</th>
%     for my $res (@$resolvers) {
<th>Glue <%= $res %></th>
%     }
<th>Says</th><th></th></tr></thead><tbody>
%     for my $r (@$items) {
%       my $w = $r->{w};
<tr class="domain domain--<%= $w->{level} %>">
<td><a href="/admin/domains/show?domain=<%= Mojo::Util::url_escape($r->{domain}) %>"><strong><%= $r->{domain} %></strong></a></td>
<td><% if ($r->{base}) { %><span class="text-muted">the suite</span><% } elsif (defined $r->{owner}) { %><a href="/admin/accounts/show?email=<%= Mojo::Util::url_escape($r->{owner}) %>"><%= $r->{owner} %></a><% } else { %><span class="text-muted">no user</span><% } %></td>
<td><%= length($r->{registrar} // '') ? $r->{registrar} : '–' %></td>
<td><%= $r->{state} %></td>
<td><% if (defined $r->{reg_expires}) { %><%= $r->{reg_expires} %><small class="sub"><%= defined $r->{reg_days_left} ? ($r->{reg_days_left} < 0 ? 'expired' : "$r->{reg_days_left} days left") : '' %><%= defined $r->{reg_auto_renew} ? ($r->{reg_auto_renew} ? ', auto-renew' : ', no auto-renew') : '' %></small><% } else { %>–<% } %></td>
%       for my $res (@$resolvers) {
%         my $x = ref $r->{glue} eq 'HASH' ? $r->{glue}{resolvers}{$res} : undef;
<td><% if ($x) { %><span class="pill <%= $x->{ok} ? 'pill--ok' : 'pill--error' %>"><%= $x->{ok} ? 'ok' : 'no' %></span><small class="sub"><%= Hearth::Domains::Check::ago($x->{at}, $now) %></small><% } else { %><span class="text-muted">not checked</span><% } %></td>
%       }
<td><span class="pill <%= $pill{ $w->{level} } %>"><%= $w->{headline} %></span></td>
<td><form method="post" action="/admin/domains/check"><input type="hidden" name="domain" value="<%= $r->{domain} %>"><button type="submit" class="btn btn-sm">Check now</button></form></td>
</tr>
%     }
</tbody></table></div>
%   }
</div></section>
% }
</div>

@@ admin_domain.html.ep
%# One domain: its status in plain words, what each resolver said, the registrar's word, the recent Check now requests
% layout 'hearth', title => $r->{domain}, app_name => 'Admin', menu_email => $s->{email};
% my %pill = (ok => 'pill--ok', note => 'pill--warn', waiting => 'pill--warn', problem => 'pill--error', unknown => '');
<div class="wide">
<p><a href="/admin/domains">&larr; Domains</a></p>
<h1><%= $r->{domain} %> <span class="pill <%= $pill{ $w->{level} } %>"><%= $w->{headline} %></span></h1>
%= include 'admin_banners'
<section class="panel" id="words"><div class="panel__head"><h2 class="panel__title">In plain words</h2>
<form method="post" action="/admin/domains/check"><input type="hidden" name="domain" value="<%= $r->{domain} %>"><input type="hidden" name="back" value="show"><button type="submit" class="btn btn-primary btn-sm">Check now</button></form></div>
<div class="panel__body">
% for my $l (@{ $w->{lines} }) {
%   if ($l =~ /^  (.*)$/) {
<p class="text-muted" style="margin-left:1.5rem"><%= $1 %></p>
%   } else {
<p><%= $l %></p>
%   }
% }
% for my $p (@{ $w->{problems} }) {
<p class="banner banner--error"><%= $p =~ s/^domain \S+: //r %></p>
% }
% for my $n (@{ $w->{notes} }) {
<p class="banner banner--info"><%= $n =~ s/^domain \S+: //r %></p>
% }
</div></section>
<section class="panel" id="glue"><div class="panel__head"><h2 class="panel__title">The nameservers, as the public resolvers see them</h2></div><div class="panel__body">
% my $exp = ref $r->{expected} eq 'HASH' ? $r->{expected} : {};
% if (@{ $exp->{nameservers} // [] }) {
<p>The suite's nameservers: <% for my $h (@{ $exp->{nameservers} }) { %><code><%= $h %></code><%= @{ $exp->{addresses}{$h} // [] } ? ' at ' . join(', ', @{ $exp->{addresses}{$h} }) : '' %> <% } %></p>
% }
% my $g = ref $r->{glue} eq 'HASH' ? $r->{glue}{resolvers} // {} : {};
% if (!%$g) {
<p class="text-muted">Not checked yet.</p>
% } else {
<div class="table-wrap"><table class="table table--compact"><thead><tr><th>Resolver</th><th></th><th>Nameservers it names</th><th>Their addresses</th><th>Checked</th></tr></thead><tbody>
%   for my $res (sort keys %$g) {
%     my $x = $g->{$res};
<tr><td><%= $res %></td><td><span class="pill <%= $x->{ok} ? 'pill--ok' : 'pill--error' %>"><%= $x->{ok} ? 'ok' : 'no' %></span></td>
<td><% if (defined $x->{error}) { %><%= $x->{error} %><% } else { %><%= join(', ', @{ $x->{ns} // [] }) || 'none' %><% } %></td>
<td><% for my $h (sort keys %{ $x->{a} // {} }) { %><div><code><%= $h %></code> <%= join(', ', @{ $x->{a}{$h} // [] }) || 'no address' %></div><% } %></td>
<td><%= when_text($x->{at}) %><small class="sub"><%= Hearth::Domains::Check::ago($x->{at}, $now) %></small></td></tr>
%   }
</tbody></table></div>
% }
</div></section>
% if (@$reqs) {
<section class="panel" id="requests"><div class="panel__head"><h2 class="panel__title">Recent checks at the registrar</h2><a class="btn btn-sm" href="/admin/requests">Requests</a></div><div class="panel__body">
<div class="table-wrap"><table class="table table--compact"><thead><tr><th>Asked</th><th>By</th><th>State</th><th>Node</th><th>Result</th></tr></thead><tbody>
%   for my $q (@$reqs) {
<tr><td><%= when_text($q->{asked_at}) %></td><td><%= $q->{asked_by} %></td><td><span class="state--<%= $q->{state} %>"><%= $q->{state} %></span></td><td><%= $q->{node} // '–' %></td><td><% if (defined $q->{result} && length $q->{result}) { %><div class="result"><%= $q->{result} %></div><% } else { %>–<% } %></td></tr>
%   }
</tbody></table></div>
</div></section>
% }
</div>
