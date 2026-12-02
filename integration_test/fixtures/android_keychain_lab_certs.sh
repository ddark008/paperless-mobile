#!/usr/bin/env bash
# Run in an empty temporary directory. The resulting keys are for the local lab only.

set -euo pipefail
umask 077
openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 7 -subj /CN=Paperless-450-Lab -keyout ca.key -out ca.pem > /dev/null 2>&1
for kind in server wrong client; do
  openssl req -newkey rsa:2048 -sha256 -nodes -subj /CN=$kind -keyout $kind.key -out $kind.csr > /dev/null 2>&1
  case "$kind" in
    server) printf '%s\n' 'subjectAltName=IP:127.0.0.1,IP:10.0.2.2' 'extendedKeyUsage=serverAuth' > cert.ext ;;
    wrong) printf '%s\n' 'subjectAltName=DNS:wrong.invalid' 'extendedKeyUsage=serverAuth' > cert.ext ;;
    client) printf '%s\n' 'extendedKeyUsage=clientAuth' > cert.ext ;;
  esac
  openssl x509 -req -in $kind.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out $kind.pem -days 7 -sha256 -extfile cert.ext > /dev/null 2>&1
done
openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 7 -subj /CN=untrusted -keyout untrusted.key -out untrusted.pem -addext subjectAltName=IP:127.0.0.1 -addext extendedKeyUsage=serverAuth > /dev/null 2>&1
openssl pkcs12 -export -in client.pem -inkey client.key -certfile ca.pem -name paperless-lab -passout pass:fixture450 -out client.pfx
openssl x509 -hash -subject_hash_old -noout -in ca.pem | tail -1 > hash
cp ca.pem "$(cat hash).0"
