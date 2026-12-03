#!/bin/sh
# Remove everything Gozargah installed on the HOST network namespace. Idempotent.
# (Lab runs inside throwaway namespaces and need no cleanup.)
TABLE=gozargah; MARK=0x4741; RT=2380
nft delete table inet $TABLE 2>/dev/null
nft delete table ip $TABLE 2>/dev/null
for fam in "-4" "-6"; do
  while ip $fam rule del fwmark $MARK lookup $RT 2>/dev/null; do :; done
  ip $fam route flush table $RT 2>/dev/null
done
echo "gozargah panic-reset done"
