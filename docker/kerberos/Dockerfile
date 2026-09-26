FROM debian:trixie-slim

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        krb5-kdc krb5-admin-server krb5-user libgssapi-krb5-2 \
        nfs-ganesha nfs-ganesha-vfs rpcbind netbase \
    && rm -rf /var/lib/apt/lists/*

COPY docker/kerberos/krb5.conf /etc/krb5.conf
COPY docker/kerberos/ganesha.conf /etc/ganesha/ganesha.conf
COPY docker/kerberos/entrypoint.sh /usr/local/bin/kerberos-entrypoint
RUN chmod +x /usr/local/bin/kerberos-entrypoint

ENV KRB5CCNAME=FILE:/run/nfs-test.ccache
ENTRYPOINT ["/usr/local/bin/kerberos-entrypoint"]
