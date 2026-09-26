#!/bin/sh
set -eu

mkdir -p /run/ganesha /run/rpcbind /run/dbus /var/lib/nfs/ganesha /export
chmod 0777 /export
# Isolated, disposable test realm: keys are freshly generated at startup.
if [ ! -f /var/lib/krb5kdc/principal ]; then
    kdb5_util create -s -P nfs-disposable-test-realm
    kadmin.local -q 'addprinc -randkey root'
    kadmin.local -q 'ktadd -k /run/client.keytab root'
    kadmin.local -q 'addprinc -randkey nfs/nfs-kerberos.test'
    kadmin.local -q 'ktadd -k /etc/krb5.keytab nfs/nfs-kerberos.test'
fi
krb5kdc -n &
kdc_pid=$!
trap 'kill "$kdc_pid" 2>/dev/null || true' EXIT INT TERM
rpcbind -w
dbus-daemon --system --fork
attempt=0
until kinit -k -t /run/client.keytab root; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 20 ] || exit 1
    sleep 1
done
exec ganesha.nfsd -F -L /dev/stderr -f /etc/ganesha/ganesha.conf
