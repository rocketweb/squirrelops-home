#!/bin/sh
set -eu
arch=$(dpkg --print-architecture)
case "$arch" in amd64|arm64) ;; *) exit 2 ;; esac
version=$(/opt/squirrelops/python/bin/python3 -I -c 'import squirrelops_home_sensor as s; print(s.__version__)')-$1
dpkg --validate-version "$version"
mkdir -p pkg/DEBIAN pkg/opt /out
mkdir -p pkg/opt/squirrelops
cp -a /opt/squirrelops/python /opt/squirrelops/signatures pkg/opt/squirrelops/
find pkg/opt -type f -name '*.pyc' -delete
for unit in squirrelops-helper squirrelops-sensor; do
    install -Dm644 "linux/$unit.service" "pkg/lib/systemd/system/$unit.service"
done
install -Dm755 linux/squirrelops pkg/usr/bin/squirrelops
install -Dm644 LICENSE pkg/usr/share/doc/squirrelops-sensor/copyright
install -Dm644 linux/tmpfiles.conf pkg/usr/lib/tmpfiles.d/squirrelops.conf
for script in preinst postinst prerm postrm; do
    install -m755 "linux/$script" pkg/DEBIAN/
done
sed -e "s/@VERSION@/$version/" -e "s/@ARCH@/$arch/" linux/control.in >pkg/DEBIAN/control
dpkg-deb --root-owner-group -Zxz -z3 --build pkg /out/
