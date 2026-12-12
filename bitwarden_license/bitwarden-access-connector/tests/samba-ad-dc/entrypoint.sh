#!/bin/bash
set -euo pipefail

REALM=${REALM:-CORP.EXAMPLE}
DOMAIN=${DOMAIN:-CORP}
DNS_DOMAIN=$(tr '[:upper:]' '[:lower:]' <<<"$REALM")
BASE_DN="DC=${DNS_DOMAIN//./,DC=}"
HOST=$(hostname -s)
FQDN="$HOST.$DNS_DOMAIN"
STATE=/var/lib/samba
CONF=$STATE/smb.conf
TLS=$STATE/private/tls-custom
SAM=(-H "$STATE/private/sam.ldb")
SVC_USER=${SVC_USER:-svc-bitwarden-rotation}
MANAGED_USERS=${MANAGED_USERS:-jdoe-admin svc-splunk}
DISABLED_USER=${DISABLED_USER:-jdoe-disabled}
RESET_PASSWORD_RIGHT=00299570-246d-11d0-a768-00aa006e0529
USER_CLASS=bf967aba-0de6-11d0-a285-00aa003049e2

provision() {
  samba-tool domain provision --realm="$REALM" --domain="$DOMAIN" --server-role=dc \
    --dns-backend=SAMBA_INTERNAL --host-name="$HOST" --adminpass="$ADMIN_PASSWORD" \
    --option="acl_xattr:security_acl_name = user.NTACL"
  mv /etc/samba/smb.conf "$CONF"
}

issue_certificate() {
  mkdir -p "$TLS"
  cd "$TLS"
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -keyout ca.key -out ca.pem \
    -subj "/CN=$DOMAIN Test Root CA" \
    -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign'
  openssl req -newkey rsa:2048 -nodes -keyout key.pem -out dc.csr -subj "/CN=$FQDN"
  printf '%s\n' \
    "subjectAltName=DNS:$FQDN,DNS:$DNS_DOMAIN,DNS:localhost" \
    'extendedKeyUsage=serverAuth' 'basicConstraints=CA:FALSE' \
    'keyUsage=critical,digitalSignature,keyEncipherment' >ext.cnf
  openssl x509 -req -days 825 -in dc.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
    -extfile ext.cnf -out cert.pem
  chmod 0600 key.pem ca.key
  sed -i "/^\[global\]/a \\
\ttls enabled = yes\\
\ttls keyfile = $TLS/key.pem\\
\ttls certfile = $TLS/cert.pem\\
\ttls cafile = $TLS/ca.pem" "$CONF"
}

seed() {
  samba-tool ou create "OU=Service Accounts,$BASE_DN" "${SAM[@]}"
  samba-tool ou create "OU=Managed Accounts,$BASE_DN" "${SAM[@]}"
  samba-tool user create "$SVC_USER" "$SVC_PASSWORD" --use-username-as-cn \
    --userou="OU=Service Accounts" "${SAM[@]}"
  samba-tool user setexpiry "$SVC_USER" --noexpiry "${SAM[@]}"
  for user in $MANAGED_USERS $DISABLED_USER; do
    samba-tool user create "$user" "$MANAGED_PASSWORD" --use-username-as-cn \
      --userou="OU=Managed Accounts" "${SAM[@]}"
    samba-tool user setexpiry "$user" --noexpiry "${SAM[@]}"
  done
  samba-tool user disable "$DISABLED_USER" "${SAM[@]}"
  local sid
  sid=$(samba-tool user show "$SVC_USER" --attributes=objectSid "${SAM[@]}" | awk '/^objectSid:/ {print $2}')
  samba-tool dsacl set --objectdn="OU=Managed Accounts,$BASE_DN" "${SAM[@]}" \
    --sddl="(OA;CIIO;CR;$RESET_PASSWORD_RIGHT;$USER_CLASS;$sid)"
}

reset_passwords() {
  for user in $MANAGED_USERS $DISABLED_USER; do
    samba-tool user setpassword "$user" --newpassword="$MANAGED_PASSWORD" "${SAM[@]}"
    samba-tool user unlock "$user" "${SAM[@]}" 2>/dev/null || true
  done
  # setpassword re-enables the account.
  samba-tool user disable "$DISABLED_USER" "${SAM[@]}"
}

if [ "${1:-}" = reset-passwords ]; then
  reset_passwords
  exit 0
fi

if [ ! -f "$STATE/private/sam.ldb" ]; then
  provision
  issue_certificate
  seed
fi

ln -sf "$CONF" /etc/samba/smb.conf

exec samba --foreground --no-process-group --debug-stdout
