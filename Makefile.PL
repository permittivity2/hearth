use strict;
use warnings;
use ExtUtils::MakeMaker;

WriteMakefile(
    NAME             => 'Hearth',
    VERSION_FROM     => 'lib/Hearth.pm',
    ABSTRACT         => 'One config-gated package for a self-hosted suite',
    AUTHOR           => 'Jeff Gardner <mailmasker-api01@forge.name>',
    LICENSE          => 'agpl_3',
    MIN_PERL_VERSION => '5.036',
    INSTALLDIRS      => 'vendor',
    PREREQ_PM        => { 'YAML::XS' => '0.67', 'JSON::PP' => '0', 'XML::LibXML' => '2.0', 'HTTP::Tiny' => '0.070', 'IO::Socket::SSL' => '1.42', 'DBI' => '1.6', 'DBD::Pg' => '3.0', 'CryptX' => '0.064' },
    TEST_REQUIRES    => { 'Test::More' => '1.3' },
    EXE_FILES        => ['bin/hearth', 'bin/hearth-login', 'bin/hearth-notes', 'bin/hearth-drive', 'bin/hearth-search', 'bin/hearth-mail-blocklink', 'bin/hearth-calendar-web', 'bin/hearth-contacts', 'bin/hearth-fleet', 'bin/hearth-ai', 'bin/hearth-api', 'bin/hearth-webdav', 'bin/hearth-chat'],
    MAN1PODS         => {},                 # the man page is hearth(8), built in debian/rules
    test             => { TESTS => 't/*.t' },
    clean            => { FILES => 'Hearth-* *.deb *.changes *.buildinfo' },
);
