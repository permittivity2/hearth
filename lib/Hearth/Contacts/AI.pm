package Hearth::Contacts::AI;
use v5.36;
use JSON::PP ();
use Digest::SHA qw(sha256_hex);
use Hearth::Contacts::VCard qw(normal_phone normal_email);

# The contacts' AI, behind Merge & fix's third tier (Hearth::Contacts::App, docs/contacts.md "Merge & fix"): the cards of
# an address book in, the pairs that may be one person out (find_pairs), with the model's verdict on the pairs the rules
# (Hearth::Contacts::Duplicates) found already; and for one pair the merged card the model would make (suggest), shown and
# never applied by itself. Every call goes through Hearth::AI::Client (`fleet.ai`, docs/ai.md) -- this module holds no key
# and never talks to Anthropic itself.
#
# Called only after the person agreed to the notice (Hearth::Contacts::AI::Consent) and pressed the button; the tag of that
# consent travels with every call, so the service records which words the call was made under. The app checks the
# consent and the not-duplicates memory; this module builds the requests and reads the answers, so a test hands it a
# fake client.
#
# What is sent of a card: its name, nickname, email addresses, phone numbers, company and birthday -- what the notice says.
# Never the notes, the postal addresses, the photo, the labels or the websites. The cards go in batches of `batch` (120)
# sorted by name, so cards that look alike share a batch; `max_cards` (600) caps a call's worth, `truncated` says when
# the book was bigger. The model's answer is data: ids it was shown, a number between 0 and 1, a sentence cut short.
#
#   my $ai = Hearth::Contacts::AI->new(client => $client, model => 'claude-sonnet-5-5');
#   my $r = $ai->find_pairs(cards => [ { uid, name, nickname, emails => [...], tels => [...], org, birthday } ],
#                           known => [ { a => $uid, b => $uid, why => '...' } ], account_key => $account_id);
#       -> { ok => 1, pairs => [ { a, b, confidence, why } ], verdicts => [ { a, b, verdict => same|different|unsure, why } ],
#            considered => N, truncated => 0|1, batches => N }   or { ok => 0, error => 'one plain line' }
#   my $s = $ai->suggest(a => $card, b => $card, account_key => $account_id);
#       -> { ok => 1, suggestion => { name, nickname, emails => [...], tels => [...], org, birthday, why } }
#   find_pairs_p / suggest_p: the promise forms, for a request handler that must not block the daemon
#
# The request hash is handed to the client as it is: the client encodes it ONCE, canonically (sorted keys), so the system
# prompt -- the cached prefix -- is the same bytes on every call.

sub new ($class, %o) {
    return bless {
        client => $o{client}, log => $o{log},
        model => $o{model} // 'claude-sonnet-5-5', max_tokens => $o{max_tokens} // 2048,
        batch => _clamp($o{batch} // 120, 10, 300), max_cards => _clamp($o{max_cards} // 600, 10, 3000),
    }, $class;
}
sub client ($self) { return $self->{client} }
sub model ($self) { return $self->{model} }
sub configured ($self) { return ($self->{client} && eval { $self->{client}->configured }) ? 1 : 0 }
sub _clamp ($n, $lo, $hi) { $n = $lo unless defined $n && $n =~ /^\d+$/; return $n < $lo ? $lo : $n > $hi ? $hi : $n + 0 }

# ---- is it set up here, and if not, why ------------------------------------------------------------------------------------
# What the contacts' AI needs on the node that serves the page, in sentences an administrator acts on: the tier is on unless
# features.contacts.ai.enabled says false; the realm's AI service must be known (fleet.ai, or the ai feature on this node);
# the realm's token (/etc/hearth/secrets/ai.token) must be here and readable by the daemon (0640 root:hearth -- the daemon
# runs as hearth-contacts in group hearth). Run as root (the doctor, `hearth contacts ai`), "readable" means by that group.
#   my $d = Hearth::Contacts::AI::diagnose(cfg => $cfg, client => $client);
#   -> { enabled, configured, model, nodes => [ urls ], token => readable|missing|unreadable, token_file, why => [ ... ], fix => [ ... ],
#        token_loose => 'readable by everyone (mode 0644)' }   # only when the token can be read by more than root and the hearth group
sub diagnose (%o) {
    my $cfg = $o{cfg} // {};
    my $f = ref $cfg->{features} eq 'HASH' ? $cfg->{features} : {};
    my $ai = ref $f->{contacts} eq 'HASH' && ref $f->{contacts}{ai} eq 'HASH' ? $f->{contacts}{ai} : {};
    my $enabled = (defined $ai->{enabled} && "$ai->{enabled}" =~ /^(?:false|no|off|0)$/i) ? 0 : 1;
    my $client = $o{client} // eval { require Hearth::AI::Client; Hearth::AI::Client->new(cfg => $cfg) };
    my @nodes = $client ? (eval { $client->nodes }) : ();
    my $file = ($client && $client->can('secrets_dir') ? $client->secrets_dir : '/etc/hearth/secrets') . '/ai.token';
    my ($token, $loose);
    if ($o{token_state}) { $token = $o{token_state}; $loose = $o{token_loose} }
    elsif (!-e $file) { $token = ($client && defined eval { $client->{token} }) ? 'readable' : 'missing' }
    elsif ($> == 0) {
        my @st = stat $file;
        my $gid = getgrnam('hearth');
        my $by_group = @st && defined $gid && $st[5] == $gid && ($st[2] & 040);
        my $by_world = @st && ($st[2] & 04);
        $token = ($by_group || $by_world) ? 'readable' : 'unreadable';
        $loose = token_loose($st[2], $st[5], $gid) if @st;
    }
    else { $token = ($client && defined eval { $client->token }) ? 'readable' : 'unreadable' }
    my (@why, @fix);
    if (!$enabled) { push @why, 'features.contacts.ai.enabled is false on this node' }
    else {
        unless (@nodes) {
            push @why, 'this node knows no AI service: fleet.ai is not set and the ai feature is not enabled here';
            push @fix, 'list the nodes that run the ai feature in fleet.ai (their fleet addresses), in a drop-in such as /etc/hearth/config.d/contacts-ai.yml, then sudo hearth apply';
        }
        if ($token eq 'missing') {
            push @why, "there is no AI token on this node ($file)";
            push @fix, 'bring the realm\'s secrets from a node that runs the ai feature: sudo hearth export there, sudo hearth import here';
        }
        elsif ($token eq 'unreadable') {
            push @why, "the contacts daemon cannot read the AI token ($file must be 0640 root:hearth)";
            push @fix, "sudo chown root:hearth $file && sudo chmod 0640 $file";
        }
    }
    my $model = defined $ai->{model} && $ai->{model} =~ /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/ ? $ai->{model} : 'claude-sonnet-5-5';
    return { enabled => $enabled, configured => ($enabled && @nodes && $token eq 'readable' ? 1 : 0), model => $model, nodes => \@nodes, token => $token, token_file => $file,
             (defined $loose ? (token_loose => $loose) : ()), why => \@why, fix => \@fix };
}

# the token file's mode and group -> a sentence when it is readable by more than root and the hearth group (the realm's key to
# a paid service lies open: the doctor's problem), else undef
#   token_loose(0100644, $gid_hearth, $gid_hearth) -> 'readable by everyone (mode 0644)'
sub token_loose ($mode, $gid, $hearth_gid) {
    return sprintf('readable by everyone (mode %04o)', $mode & 07777) if $mode & 04;
    return sprintf('readable by the group %s, not hearth (mode %04o)', (scalar getgrgid($gid)) // $gid, $mode & 07777) if ($mode & 040) && $gid != 0 && (!defined $hearth_gid || $gid != $hearth_gid);     # root's own group is root
    return sprintf('writable by others than root (mode %04o)', $mode & 07777) if $mode & 022;
    return undef;
}
sub canonical_json ($req) { return JSON::PP->new->canonical(1)->utf8(1)->encode($req) }

my $PAIRS_SYSTEM = <<'PROMPT';
You look at the contacts of one person's address book, one per line as "id | name | nickname | emails | phones | company | birthday", and say which entries are probably the SAME PERSON saved twice (or a person and their second card). Answer with a single JSON object and nothing else: {"pairs": [{"a": N, "b": M, "confidence": 0.0-1.0, "why": "one short sentence"}], "verdicts": [{"a": N, "b": M, "verdict": "same" | "different" | "unsure", "why": "one short sentence"}]}.
"pairs" are the pairs YOU find that are not under "Already found": the same person under a misspelt or shortened name, a maiden and a married name with the same address or number, an initial against a name, a name written in another script or order, a typo in an email or a number. Give each pair once, with a and b the ids shown, confidence how sure you are (1.0 only when an email or a phone matches apart from a typo; a bare shared first name is 0.1 and not worth listing) and why in plain words a person understands ("Jon and Jonathan share the work email's domain and the same number").
"verdicts" cover exactly the pairs listed under "Already found by rules", in the order given: "same" when they are one person, "different" when they are clearly two people (two first names at one family address, a shared office number, a father and a son), "unsure" otherwise, each with a short reason.
Rules: never list a company or a shop as a person's duplicate; never list two people who merely share a last name or a company; use only the ids shown; when nothing looks like a duplicate, "pairs" is []. Answer with the JSON object only.
PROMPT

my $SUGGEST_SYSTEM = <<'PROMPT';
You merge two contact cards that are one person into one. You get card A and card B, each with a name, a nickname, email addresses, phone numbers, a company and a birthday. Answer with a single JSON object and nothing else: {"name": "...", "nickname": "..." or null, "emails": [...], "tels": [...], "org": "..." or null, "birthday": "YYYY-MM-DD" or "--MM-DD" or null, "why": "one or two short sentences"}.
Rules: the name is the fuller, better-spelt one (a full first name over an initial or a short form; keep a title or a suffix only when one card has it); keep every distinct email address and phone number from both cards, the one that looks preferred first, but leave out an address or a number that is plainly a typo of another (say so in why); the company is the one named more completely, the birthday the one with a year when only one has it; never invent a value that is on neither card; never change a value's spelling except to drop a plain duplicate. "why" says, in plain words, what you kept from which card and what you left out.
PROMPT

# ---- shared plumbing --------------------------------------------------------------------------------------------------
sub _str ($v, $max) { return (defined $v && !ref $v && length $v) ? substr($v =~ s/\s+/ /gr =~ s/^\s+|\s+$//gr, 0, $max) : undef }
sub _req ($model, $max_tokens, $system, $user) {
    return { model => $model, max_tokens => $max_tokens + 0,
             system => [ { type => 'text', text => $system, cache_control => { type => 'ephemeral' } } ],
             messages => [ { role => 'user', content => $user } ] };
}
# opaque, stable per account, never the account itself
sub _account ($key) { return (defined $key && length $key) ? sha256_hex("hearth-contacts-ai:$key") : undef }
sub _tag ($kind) { require Hearth::Contacts::AI::Consent; return Hearth::Contacts::AI::Consent::tag($kind) }
sub _call ($self, $req, $kind, $account_key) { return $self->{client}->messages($req, client => 'contacts', consent => _tag($kind), account => _account($account_key)) }
sub _call_p ($self, $req, $kind, $account_key) { return $self->{client}->messages_p($req, client => 'contacts', consent => _tag($kind), account => _account($account_key)) }
sub _line ($e) { $e = "$e"; $e =~ s/\s+/ /g; $e =~ s/\s*at \S+ line \d+\.?\s*$//; $e =~ s/^\s+|\s+$//g; return substr($e, 0, 200) }
sub _unreachable ($e) { my $m = _line($e); return { ok => 0, error => length $m ? "the AI service could not be reached: $m" : 'the AI service could not be reached' } }
my $NOT_USABLE = 'the AI answer was not usable';
my $NOT_CONFIGURED = 'the AI is not set up on this server';

# the service's answer: a non-200 is a plain line (its own errors are strings or Anthropic's objects)
sub _service_error ($self, $res) {
    return { ok => 0, error => 'the AI service gave no answer' } unless ref $res eq 'HASH';
    return undef if ($res->{status} // 0) == 200;
    my $body = ref $res->{json} eq 'HASH' ? $res->{json} : {};
    my $e = $body->{error};
    my $msg = ref $e eq 'HASH' ? ($e->{message} // $e->{type} // '') : (defined $e && !ref $e ? $e : '');
    $self->{log}->warn('contacts ai: the service answered ' . ($res->{status} // '?') . " $msg") if $self->{log};
    return { ok => 0, error => ($res->{status} // 0) == 429 ? 'the AI budget for today is used up' : 'the AI service answered with an error' };
}
sub _text_of ($res) {
    my $body = ref $res->{json} eq 'HASH' ? $res->{json} : {};
    return join '', map { $_->{text} // '' } grep { ref $_ eq 'HASH' && ($_->{type} // '') eq 'text' } @{ ref $body->{content} eq 'ARRAY' ? $body->{content} : [] };
}
sub _json_object ($text) {
    my ($json) = $text =~ /(\{.*\})/s;
    my $p = $json ? eval { JSON::PP->new->decode($json) } : undef;
    return ref $p eq 'HASH' ? $p : undef;
}
sub _num01 ($v) { return undef unless defined $v && !ref $v && $v =~ /^\s*(\d+(?:\.\d+)?|\.\d+)\s*$/; my $n = $1 + 0; return $n < 0 ? 0 : $n > 1 ? 1 : $n }

# ---- the cards as the model sees them ---------------------------------------------------------------------------------------
# a card's line: only the fields the notice names, each cut short; a list joined with commas
sub _card_line ($id, $c) {
    my $list = sub ($l, $max) { return join ', ', grep { defined } map { _str($_, 80) } @{ ref $l eq 'ARRAY' ? $l : [] }[ 0 .. ($#{ ref $l eq 'ARRAY' ? $l : [] } < $max - 1 ? $#{ ref $l eq 'ARRAY' ? $l : [] } : $max - 1) ] };
    return join ' | ', $id, _str($c->{name}, 120) // '', _str($c->{nickname}, 60) // '', $list->($c->{emails}, 6), $list->($c->{tels}, 6), _str($c->{org}, 100) // '', _str($c->{birthday}, 10) // '';
}
sub _clean_cards ($cards) {
    my (@out, %seen);
    for my $c (@{ $cards // [] }) {
        next unless ref $c eq 'HASH' && defined $c->{uid} && length $c->{uid} && !$seen{ $c->{uid} }++;
        push @out, $c;
    }
    return @out;
}
# the batches: cards sorted by their folded name (alike ones together), max_cards of them, `batch` per call
sub batches ($self, $cards) {
    require Hearth::Contacts::Duplicates;
    my @c = sort { (Hearth::Contacts::Duplicates::fold($a->{name}) // '') cmp (Hearth::Contacts::Duplicates::fold($b->{name}) // '') || $a->{uid} cmp $b->{uid} } _clean_cards($cards);
    my $truncated = @c > $self->{max_cards} ? 1 : 0;
    @c = @c[ 0 .. $self->{max_cards} - 1 ] if $truncated;
    my @b;
    push @b, [ splice @c, 0, $self->{batch} ] while @c;
    return (\@b, $truncated);
}
# one batch's request: the lines with ids 1..n, the known pairs of this batch for verdicts; returns ($req, \%uid_of_id, \@known_here)
sub _pairs_request ($self, $batch, $known) {
    my (%id_of, %uid_of, @lines);
    for my $i (0 .. $#$batch) { my $c = $batch->[$i]; $id_of{ $c->{uid} } = $i + 1; $uid_of{ $i + 1 } = $c->{uid}; push @lines, _card_line($i + 1, $c) }
    my @here = grep { ref $_ eq 'HASH' && $id_of{ $_->{a} // '' } && $id_of{ $_->{b} // '' } } @{ $known // [] };
    my $user = "Contacts (id | name | nickname | emails | phones | company | birthday):\n" . join("\n", @lines) . "\n\n"
             . (@here ? "Already found by rules (give a verdict for each):\n" . join("\n", map { "$id_of{ $_->{a} } & $id_of{ $_->{b} }: " . (_str($_->{why}, 200) // 'alike') } @here) . "\n" : "Already found by rules: none.\n");
    return (_req($self->{model}, $self->{max_tokens}, $PAIRS_SYSTEM, $user), \%uid_of, [ map { { a => $_->{a}, b => $_->{b} } } @here ]);
}
# the answer of one batch: pairs of ids it was shown (as uids), once each, a number for the confidence; a pair the rules knew is a verdict
sub _parse_pairs ($self, $res, $uid_of, $known_here) {
    my $err = $self->_service_error($res);
    return $err if $err;
    my $p = _json_object(_text_of($res)) or return { ok => 0, error => $NOT_USABLE };
    return { ok => 0, error => $NOT_USABLE } unless ref $p->{pairs} eq 'ARRAY' || ref $p->{verdicts} eq 'ARRAY';
    my %known = map { join("\0", sort $_->{a}, $_->{b}) => 1 } @$known_here;
    my (%seen, @pairs, @verdicts);
    for my $m (@{ ref $p->{pairs} eq 'ARRAY' ? $p->{pairs} : [] }) {
        next unless ref $m eq 'HASH' && defined $m->{a} && defined $m->{b} && !ref $m->{a} && !ref $m->{b} && $m->{a} =~ /\A\d+\z/ && $m->{b} =~ /\A\d+\z/;
        my ($a, $b) = ($uid_of->{ $m->{a} }, $uid_of->{ $m->{b} });
        next unless defined $a && defined $b && $a ne $b;
        my $k = join "\0", sort $a, $b;
        next if $seen{$k}++;
        my $conf = _num01($m->{confidence}) // 0.5;
        my $why = _str($m->{why}, 160) // '';
        if ($known{$k}) { push @verdicts, { a => $a, b => $b, verdict => 'same', why => $why }; next }    # the rules had it: the model agrees
        push @pairs, { a => $a, b => $b, confidence => $conf, why => $why };
    }
    my %have_verdict = map { join("\0", sort $_->{a}, $_->{b}) => 1 } @verdicts;
    for my $v (@{ ref $p->{verdicts} eq 'ARRAY' ? $p->{verdicts} : [] }) {
        next unless ref $v eq 'HASH' && defined $v->{a} && defined $v->{b} && !ref $v->{a} && !ref $v->{b} && $v->{a} =~ /\A\d+\z/ && $v->{b} =~ /\A\d+\z/;
        my ($a, $b) = ($uid_of->{ $v->{a} }, $uid_of->{ $v->{b} });
        next unless defined $a && defined $b && $a ne $b;
        my $k = join "\0", sort $a, $b;
        next unless $known{$k} && !$have_verdict{$k}++;
        my $verdict = lc($v->{verdict} // '') =~ /^(same|different|unsure)$/ ? $1 : 'unsure';
        push @verdicts, { a => $a, b => $b, verdict => $verdict, why => _str($v->{why}, 160) // '' };
    }
    return { ok => 1, pairs => \@pairs, verdicts => \@verdicts, model => $res->{json}{model}, usage => $res->{json}{usage} };
}
sub _merge_batches ($results, $considered, $truncated) {
    my (%seen, @pairs, @verdicts);
    for my $r (@$results) {
        push @pairs, grep { !$seen{ join("\0", sort $_->{a}, $_->{b}) }++ } @{ $r->{pairs} };
        push @verdicts, grep { !$seen{ 'v' . join("\0", sort $_->{a}, $_->{b}) }++ } @{ $r->{verdicts} };
    }
    @pairs = sort { $b->{confidence} <=> $a->{confidence} || $a->{a} cmp $b->{a} || $a->{b} cmp $b->{b} } @pairs;
    return { ok => 1, pairs => \@pairs, verdicts => \@verdicts, considered => $considered, truncated => $truncated, batches => scalar @$results };
}

# find_pairs(%args) -> { ok => 1, pairs, verdicts, considered, truncated, batches } or { ok => 0, error }
#   cards => [ { uid, name, nickname, emails, tels, org, birthday } ], known => [ { a, b, why } ] (the rules' pairs), account_key
sub find_pairs ($self, %a) {
    return { ok => 0, error => $NOT_CONFIGURED } unless $self->configured;
    my ($batches, $truncated) = $self->batches($a{cards});
    my $n = 0; $n += @$_ for @$batches;
    return { ok => 1, pairs => [], verdicts => [], considered => $n, truncated => $truncated, batches => 0 } if $n < 2;
    my @results;
    for my $b (@$batches) {
        my ($req, $uid_of, $here) = $self->_pairs_request($b, $a{known});
        my $res = eval { $self->_call($req, 'merge', $a{account_key}) } // return _unreachable($@);
        my $r = $self->_parse_pairs($res, $uid_of, $here);
        return $r unless $r->{ok};
        push @results, $r;
    }
    return _merge_batches(\@results, $n, $truncated);
}
sub find_pairs_p ($self, %a) {
    require Mojo::Promise;
    return Mojo::Promise->resolve({ ok => 0, error => $NOT_CONFIGURED }) unless $self->configured;
    my ($batches, $truncated) = $self->batches($a{cards});
    my $n = 0; $n += @$_ for @$batches;
    return Mojo::Promise->resolve({ ok => 1, pairs => [], verdicts => [], considered => $n, truncated => $truncated, batches => 0 }) if $n < 2;
    my @results;
    my $next; $next = sub ($i) {
        return Mojo::Promise->resolve(_merge_batches(\@results, $n, $truncated)) if $i > $#$batches;
        my ($req, $uid_of, $here) = $self->_pairs_request($batches->[$i], $a{known});
        my $p = eval { $self->_call_p($req, 'merge', $a{account_key}) } or return Mojo::Promise->resolve(_unreachable($@));
        return $p->then(sub ($res) {
            my $r = $self->_parse_pairs($res, $uid_of, $here);
            return $r unless $r->{ok};
            push @results, $r;
            return $next->($i + 1);
        })->catch(sub ($e) { _unreachable($e) });
    };
    my $p = $next->(0);
    return $p->finally(sub { undef $next });
}

# ---- the merged card the model would make ----------------------------------------------------------------------------------
sub _suggest_request ($self, %a) {
    my $user = "Card A:\n" . _card_line('A', $a{a} // {}) . "\nCard B:\n" . _card_line('B', $a{b} // {}) . "\n";
    return _req($self->{model}, 800, $SUGGEST_SYSTEM, $user);
}
# only values that are on one of the two cards: an email or a number the model made up is dropped, a name is text
sub _parse_suggest ($self, $res, %a) {
    my $err = $self->_service_error($res);
    return $err if $err;
    my $p = _json_object(_text_of($res)) or return { ok => 0, error => $NOT_USABLE };
    my $name = _str($p->{name}, 200);
    return { ok => 0, error => $NOT_USABLE } unless defined $name && length $name;
    my @cards = grep { ref $_ eq 'HASH' } ($a{a}, $a{b});
    my (%email, %tel);      # a value's normal form -> the first card's spelling of it
    for my $v (grep { defined && length } map { @{ ref $_->{emails} eq 'ARRAY' ? $_->{emails} : [] } } @cards) { $email{ normal_email($v) } //= $v }
    for my $v (grep { defined && length normal_phone($_) } map { @{ ref $_->{tels} eq 'ARRAY' ? $_->{tels} : [] } } @cards) { $tel{ normal_phone($v) } //= $v }
    my (%seen_e, %seen_t);
    my @emails = grep { !$seen_e{$_}++ } map { $email{ normal_email($_) } } grep { defined && !ref && exists $email{ normal_email($_) } } @{ ref $p->{emails} eq 'ARRAY' ? $p->{emails} : [] };
    my @tels = grep { !$seen_t{$_}++ } map { $tel{ normal_phone($_) } } grep { defined && !ref && exists $tel{ normal_phone($_) } } @{ ref $p->{tels} eq 'ARRAY' ? $p->{tels} : [] };
    my $pick = sub ($key, $value, $max) {
        my $v = _str($value, $max) // return undef;
        my ($hit) = grep { defined && lc(_str($_, $max) // '') eq lc $v } map { $_->{$key} } @cards;
        return $hit;
    };
    return { ok => 1, suggestion => { name => $name, nickname => $pick->('nickname', $p->{nickname}, 60), emails => \@emails, tels => \@tels,
                                      org => $pick->('org', $p->{org}, 100), birthday => $pick->('birthday', $p->{birthday}, 10), why => _str($p->{why}, 300) // '' },
             model => $res->{json}{model}, usage => $res->{json}{usage} };
}
# suggest(%args) -> { ok => 1, suggestion => { name, nickname, emails, tels, org, birthday, why } } or { ok => 0, error }
#   a, b: the two cards as find_pairs takes them; account_key
sub suggest ($self, %a) {
    return { ok => 0, error => $NOT_CONFIGURED } unless $self->configured;
    my $res = eval { $self->_call($self->_suggest_request(%a), 'suggest', $a{account_key}) } // return _unreachable($@);
    return $self->_parse_suggest($res, %a);
}
sub suggest_p ($self, %a) {
    require Mojo::Promise;
    return Mojo::Promise->resolve({ ok => 0, error => $NOT_CONFIGURED }) unless $self->configured;
    my $p = eval { $self->_call_p($self->_suggest_request(%a), 'suggest', $a{account_key}) } or return Mojo::Promise->resolve(_unreachable($@));
    return $p->then(sub ($res) { $self->_parse_suggest($res, %a) })->catch(sub ($e) { _unreachable($e) });
}

1;
