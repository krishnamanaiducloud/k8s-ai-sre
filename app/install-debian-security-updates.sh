#!/bin/sh
# Temporary package sources for fixes still missing from the full image's base.
set -eu
. /etc/os-release

updates=/etc/apt/sources.list.d/k8s-ai-security-updates.list
trap 'rm -f "$updates"' EXIT
printf '%s\n' \
    'deb http://deb.debian.org/debian forky main' \
    'deb http://deb.debian.org/debian sid main' > "$updates"

apt-get update
glibc_version=$(apt-cache -o APT::Default-Release=sid policy libc6 | awk '/Candidate:/ { print $2; exit }')
dpkg --compare-versions "$glibc_version" ge 2.43-8
apt-get -o "APT::Default-Release=$VERSION_CODENAME" install -y --no-install-recommends \
    libsqlite3-0/forky "libc6=$glibc_version" "libc-bin=$glibc_version" "libc-gconv-modules-extra=$glibc_version" \
    libssl3t64/sid openssl/sid openssl-provider-legacy/sid \
    util-linux/forky mount/forky bsdutils/forky login/forky \
    libblkid1/forky liblastlog2-2/forky libmount1/forky libsmartcols1/forky libuuid1/forky \
    libacl1/forky tar/forky ncurses-base/forky ncurses-bin/forky libncursesw6/forky libtinfo6/forky \
    libsystemd0/forky libudev1/forky gcc-14-base/forky libgcc-s1/forky libstdc++6/forky perl-base/forky

dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libc6)" ge 2.43-8
dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libssl3t64)" ge 3.6.5-2
python -c 'import sqlite3, ssl; assert sqlite3.sqlite_version_info >= (3, 54, 1); ssl.create_default_context()'
