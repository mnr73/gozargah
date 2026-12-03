#!/bin/sh
# Lab CA + a server certificate for doh.lab.test (SAN: DNS + the lab IP). Usage: make-certs.sh <outdir>
set -e
D=$1; mkdir -p "$D"; cd "$D"
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 30 -subj "/CN=Gozargah Lab CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr -subj "/CN=doh.lab.test" 2>/dev/null
printf "subjectAltName=DNS:doh.lab.test,IP:198.51.100.5\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n" > ext.cnf
openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out srv.pem -days 30 -extfile ext.cnf 2>/dev/null
# a SECOND, untrusted CA + cert with the same names: the daemon must reject it
openssl req -x509 -newkey rsa:2048 -nodes -keyout evil-ca.key -out evil-ca.pem -days 30 -subj "/CN=Evil CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout evil.key -out evil.csr -subj "/CN=doh.lab.test" 2>/dev/null
openssl x509 -req -in evil.csr -CA evil-ca.pem -CAkey evil-ca.key -CAcreateserial -out evil.pem -days 30 -extfile ext.cnf 2>/dev/null
ls
