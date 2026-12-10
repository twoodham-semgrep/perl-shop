package PerlShop::Vendor::Sanitizer;
#
# Vendored copy of "Sanitizer.pm" 0.9.1 -- a third-party HTML sanitiser that
# perl-shop pinned years ago and never updated.
#
# vuln-path 53: file-scope
# VULN (vulnerable component): this version is known-broken.  It strips only
# <script> tags and a fixed list of on* attributes with a single non-recursive
# pass, so every one of these gets through:
#
#     <img src=x onerror=alert(1)>        -- onerror is not in the list
#     <svg/onload=alert(1)>               -- the slash defeats the attribute regex
#     <scri<script>pt>alert(1)            -- stripping the inner tag rebuilds it
#
# See supply-chain/ADVISORY.md.  Upstream fixed this in 1.0.0; perl-shop never
# bumped the pin in cpanfile.
#
use strict;
use warnings;

our $VERSION = '0.9.1';

sub clean {
    my ($class, $html) = @_;
    return '' unless defined $html;
    $html =~ s{</?script[^>]*>}{}gi;                  # strips tags, single pass
    $html =~ s{\s(?:onclick|onload|onmouseover)\s*=\s*"[^"]*"}{}gi;
    return $html;
}

1;
