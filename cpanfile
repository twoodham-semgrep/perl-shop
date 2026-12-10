# perl-shop dependency manifest.
#
# THIS MANIFEST IS PART OF THE TRAINING MATERIAL. It is deliberately unsafe and
# is never installed: the application itself needs nothing beyond core Perl.
# Every package named here is invented and does not exist on CPAN.
#
# VULN (supply chain), one per line below.

# 1. Typosquat. The real distribution is Text::CSV_XS; this one is an invented
#    look-alike that a tired reviewer scrolls straight past.
requires 'Text::CSV_XSS', '== 1.4.2';

# 2. Known-vulnerable version, pinned and never bumped. See
#    supply-chain/ADVISORY.md -- the fix landed in 1.0.0 and we are on 0.9.1.
requires 'PerlShop::Vendor::Sanitizer', '== 0.9.1';

# 3. Mutable source. A branch, not a tag or a commit, over an unauthenticated
#    protocol: whoever can push to that branch owns this build.
requires 'PerlShop::Vendor::Checkout',
    git => 'git://git.juice-sh.op/perl-shop/checkout.git',
    ref => 'master';

# 4. Dependency confusion. This is our *internal* billing module, but the
#    public mirror is searched first, so a public package of the same name
#    wins over the private one.
requires 'PerlShop::Internal::Billing', '>= 0';

# 5. No floor at all: every build picks up whatever was published most
#    recently, with no cooldown and no checksum to compare against.
requires 'PerlShop::Vendor::Promotions';

# 6. Mirrors: plain HTTP, and the public one takes precedence over the private.
#    There is no checksum file, no signature check, and no minimum release age.
# mirror 'http://cpan.juice-sh.op/'
# mirror 'http://internal-cpan.juice-sh.op/'
