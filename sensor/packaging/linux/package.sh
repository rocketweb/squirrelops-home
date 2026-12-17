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
doc=pkg/usr/share/doc/squirrelops-sensor
install -Dm644 LICENSE "$doc/copyright"
install -m644 NOTICE.txt "$doc/NOTICE.txt"
if [ "$1" = 1 ]; then
    case "${SOURCE_COMMIT:-}" in ''|*[!0-9a-f]*) echo "Invalid source commit" >&2; exit 2 ;; esac
    [ "${#SOURCE_COMMIT}" -eq 40 ] || { echo "Invalid source commit length" >&2; exit 2; }
    printf 'Project source (MPL-2.0): https://github.com/rocketweb/squirrelops-home/tree/%s\nFor unpublished builds, obtain this revision from the builder.\n' "$SOURCE_COMMIT" > "$doc/SOURCE.txt"
else
    printf 'Local build. Obtain the corresponding project source from the builder.\n' > "$doc/SOURCE.txt"
fi
install -Dm644 linux/tmpfiles.conf pkg/usr/lib/tmpfiles.d/squirrelops.conf
for script in preinst postinst prerm postrm; do
    install -m755 "linux/$script" pkg/DEBIAN/
done
sed -e "s/@VERSION@/$version/" -e "s/@ARCH@/$arch/" linux/control.in >pkg/DEBIAN/control
dpkg-deb --root-owner-group -Zxz -z3 --build pkg /out/
