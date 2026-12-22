# 6529 Validator release history

## 0.31.18

Rule Set 19 took effect on the 6529 testnet at slot 110,880 on
22 December 2026 at 00:00 UTC. The client applies the earlier rules
when replaying blocks before that slot. The transition takes effect
even if the activation slot is empty.

The protocol now recognizes 213 combinations of transaction code and
version, up from 123 in Rule Set 18. The 90 additions extend the rules
for identity and delegation, collective decisions, Champions and AI
providers, issuance and exchange of assets, payments and storage.

The release adds 52 network parameters. An operation can have a defined
code and version while a parameter still prevents its use on the testnet.
The daily Total Days Held calculation remains at `tdh-v1.4`.

The protocol remains a draft. The rules can change until they are final.
