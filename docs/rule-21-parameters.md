# Rule Set 21 parameters

Rule Set 21 starts on January 4, 2027 at 00:00 UTC, slot 148,320. It adds one setting and changes three of the [Rule Set 20 settings](rule-20-parameters.md). The [full table](rule-21-parameters.json) lists all 311 settings in force from that slot.

| Key | Name | Bytes | Value | Meaning |
| --- | --- | --- | --- | --- |
| `0x065d` | `handleMinTdh` | 8 | 0 | Neither kind of handle has a separate TDH minimum. |
| `0x065e` | `handleClaimWaitMs` | 8 | 604,800,000 | Wait seven days between claims, including when switching between an ordinary handle and a T- handle. |
| `0x065f` | `handleSeasonDays` | 2 | 0 | Wallet age no longer affects a handle claim. |
| `0x0696` | `handleMinLevel` | 2 | 6 | Ordinary handles require Level 6 or higher. Any identity can claim a T- handle. |

The chain calculates Level from REP and current TDH. The seven-day wait applies to the identity that changes its name. A released name keeps its separate 30-day reservation under `handleCooldownMs` (`0x060a`).

Run `python3 -I -B scripts/rule_parameters.py --check` to verify the schedule through each of Rule Sets 19, 20 and 21 and compare all three tables with the [binary schedule](../crates/chain-node/release/schedule.bin).
