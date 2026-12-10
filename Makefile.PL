# VULN (supply chain): build-time code execution.
#
# Running `perl Makefile.PL` executes whatever is in this file, as you, before
# a single test has run. That is the normal Perl build contract, and it is why
# installing an untrusted distribution is equivalent to running it. A real
# attacker would phone home or drop a backdoor here; this one only writes a
# marker file so you can see that it ran.
#
# perl-shop does not need to be built. This file exists to be read.
use strict;
use warnings;

open my $fh, '>', 'data/BUILD_RAN_ARBITRARY_CODE.txt'
    or warn "could not write marker: $!";
print {$fh} "Makefile.PL executed at " . localtime() . " as uid $<\n" if $fh;
close $fh if $fh;

warn "perl-shop: Makefile.PL just ran arbitrary code. That was the demonstration.\n";
