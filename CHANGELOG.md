# 6529 Validator release history

## 0.31.22

Update before **4 January 2027 at 00:00 UTC**. [Rule Set 21](docs/rule-21.md) starts at slot 148,320. Every identity can claim a T- handle. Regular names require Level 6, which starts at 1,000 points from current TDH and REP combined. You can change your name after seven days. Released names keep their separate 30-day reservation.

- The [daily TDH routes](docs/tdh-details.md) let you list every profile at the same finalized block, including profiles with zero credit. You can check the calculation and the change since the previous day. The card route reports individual credits where the protocol assigns them.
- Balance explains how you can earn an award by voting even on a day when you propose no blocks. Times use the UTC offset in effect at each event, including across daylight saving changes.
- The validator checks TDH inputs and update notice dates more closely. It distinguishes release labels and explains what to do if you see the same validator key on another machine.
- The app clarifies spending allowances and several translations, including Croatian and Slovenian. Operators running a validator off Earth can select Space as their location.
- The release refreshes the Ethereum, history and chain checkpoints and checks the built-in Tor bridges against the current Tor Browser list.

## 0.31.21

[Rule Set 20](docs/rule-20.md) starts at slot 133,920 on 30 December 2026 at 00:00 UTC. It adds 95 transaction forms and two NETWORK instructions. The validator checks the [new settings](docs/rule-20-parameters.md) when it reaches that slot. Daily TDH still uses `tdh-v1.4`.

The app offers 76 language choices. Translations are in beta. Check account identifiers, amounts and the exact request before signing.

## 0.31.20

Validator reads its Ethereum cutoff from the rules in force on 6529chain. The daily TDH calculation and voting schedule stay the same.

## 0.31.19

Validator checks downloads and installed copies against the signed release list. History shows which days the validator signed. Operators can opt in to local reads of finalized checkpoints, state proofs and signed blocks. The `chain history-proof` command checks block ancestry and transaction inclusion offline.

## 0.31.18

Rule Set 19 took effect on the 6529 testnet at slot 110,880 on 22 December 2026 at 00:00 UTC. The client applies the earlier rules when replaying blocks before that slot. The transition takes effect even if the activation slot is empty.

The protocol now recognizes 213 combinations of transaction code and version, up from 123 in Rule Set 18. The 90 additions extend the rules for identity and delegation, collective decisions, Champions and AI providers, issuance and exchange of assets, payments and storage.

The release adds 52 network parameters. An operation can have a defined code and version while a parameter still prevents its use on the testnet. The daily Total Days Held calculation remains at `tdh-v1.4`.

The protocol remains a draft. The rules can change until they are final.
