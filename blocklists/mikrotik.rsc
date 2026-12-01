# BADBOX blocklist, generated from blocklists/domains.txt by tools/gen-blocklists.py. Do not edit.
# RouterOS v7. Removes earlier entries tagged badbox-cleanup, then re-adds them.
:do { /ip dns static remove [find where comment="badbox-cleanup"] } on-error={}
/ip dns static add name=cbphe.com type=A address=0.0.0.0 match-subdomain=yes comment=badbox-cleanup
/ip dns static add name=cbphe.com type=AAAA address=:: match-subdomain=yes comment=badbox-cleanup
/ip dns static add name=cbpheback.com type=A address=0.0.0.0 match-subdomain=yes comment=badbox-cleanup
/ip dns static add name=cbpheback.com type=AAAA address=:: match-subdomain=yes comment=badbox-cleanup
/ip dns static add name=dcylog.com type=A address=0.0.0.0 match-subdomain=yes comment=badbox-cleanup
/ip dns static add name=dcylog.com type=AAAA address=:: match-subdomain=yes comment=badbox-cleanup
/ip dns static add name=flyermobi.com type=A address=0.0.0.0 match-subdomain=yes comment=badbox-cleanup
/ip dns static add name=flyermobi.com type=AAAA address=:: match-subdomain=yes comment=badbox-cleanup
/ip dns static add name=peonyfast.com type=A address=0.0.0.0 match-subdomain=yes comment=badbox-cleanup
/ip dns static add name=peonyfast.com type=AAAA address=:: match-subdomain=yes comment=badbox-cleanup
/ip dns static add name=pro.qazwsxedc.xyz type=A address=0.0.0.0 match-subdomain=yes comment=badbox-cleanup
/ip dns static add name=pro.qazwsxedc.xyz type=AAAA address=:: match-subdomain=yes comment=badbox-cleanup
/ip dns static add name=ycxrl.com type=A address=0.0.0.0 match-subdomain=yes comment=badbox-cleanup
/ip dns static add name=ycxrl.com type=AAAA address=:: match-subdomain=yes comment=badbox-cleanup
