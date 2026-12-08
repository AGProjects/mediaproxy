#!/bin/sh
# Build mediaproxy Debian packages on the current host.
# Installs build dependencies via sudo, builds unsigned binary packages
# into the parent directory.

set -e

cd "$(dirname "$0")"

sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends devscripts equivs

sudo mk-build-deps -i -r -t "apt-get -y --no-install-recommends" debian/control
rm -f mediaproxy-build-deps_*.buildinfo mediaproxy-build-deps_*.changes

debuild -us -uc -b

ls -1 ../mediaproxy*_$(dpkg-parsechangelog -S Version)_*.deb
