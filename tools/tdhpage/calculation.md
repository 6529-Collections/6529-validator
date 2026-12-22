## 1 One result per day

Choose a UTC date. Every validator needs to answer the same question. Which cards did each account hold at the last Ethereum block before that date began, and for how long?

TDH measures whole days held. A token means one collection and one token ID. The Memes can have many copies of a token. A Gradient or NextGen token represents a single card. The validator first calculates values for each wallet. It then groups wallets into accounts and applies each account’s boost.

These draft rules describe the daily calculation in this release, `tdh-v1.4`. The examples use the parameters in `Registry::v1_0`. A new rule version or registry can change a result. Compare dates, versions and inputs before comparing numbers.

## 2 What the validator needs

A balance today cannot tell you when a copy arrived. The validator needs the transfer history, the timing of the blocks and the rules for grouping wallets.

The registry in `crates/tdh-core/src/registry.rs` identifies The Memes, 6529 Gradients, NextGen, the delegation contract and Manifold Lazy Claim. It also gives the burn addresses, season starts, thresholds and rates for bonuses.

Read block headers, transfer logs, delegation events and the claim limit for each relevant Meme at the cutoff. Use the same Ethereum history throughout. The calculation also needs the source of wallet groups for this date. Section 6 explains the choices.

## 3 Which transfers count

A transaction can move several copies, or pass them through more than one address. The validator checks the original order before it combines any movements.

### 3.1 Locate each log

A block number and a log index identify one log. Ignore removed logs. In a block, the transaction index must hold steady or increase as the log index increases. The same rules apply to an ignored event or an empty transfer batch.

The reader can accept a mixture of raw logs and decoded events. It rejects any position supplied in both forms, even when the raw log would yield no event.

### 3.2 Decode the transfer

The Memes use ERC-1155 single and batch transfers. Gradients and NextGen use ERC-721 transfers. The reader selects the contract, event signature and topic count. A selected transfer must decode correctly. Each address must fit its field. A batch must have equally long arrays of IDs and amounts in the expected encoding. Each amount must fit in an unsigned 64-bit integer.

A decoded batch shares one transaction index, contract, sender and recipient at its log position. A delegation cannot occupy that position too. See `crates/tdh-core/src/decode.rs` and `crates/tdh-core/src/snapshot.rs`.

### 3.3 Replay the order

Sort transfers by block, transaction index, log index and position within a batch, all ascending. Each position in this order must be unique. Transfers with the same block and transaction index must agree on the transaction hash and timestamp.

### 3.4 Recognize mints and burns

A transfer from the zero address to a different address counts as a mint. Even a zero-amount creation event sets the time of first mint. A transfer from zero to itself does neither.

The zero and dead addresses keep their own records and never group with another wallet. The validator never subtracts copies from their stacks. Normally a copy arriving at either address starts there at the transfer time. In the FirstGM burn transaction named in the registry, the validator credits no copies to the zero address. See `vectors/tdh/08-burns.json` and `vectors/tdh/41-firstgm-netting.json`.

## 4 The day and the cutoff block

Use the last block before midnight. A copy earns a day only after a full 86,400 seconds, even if the calendar date changed while you held it.

### 4.1 Name the day

Day zero is 1 January 1970. Multiply the day number by 86,400 to get the boundary in seconds since then. A date supplied as `YYYYMMDD` must be exactly eight ASCII digits and a valid calendar date on or after day zero.

### 4.2 Find the block

Call the last block before the boundary `B` and its timestamp `T`. The immediately following block must have a timestamp at or after the boundary and must be finalized. The validator needs both headers. A later header across a gap cannot establish the cutoff.

Header timestamps must increase strictly with block number. Through block B, no transfer or timed delegation can be later than T. The reader checks the headers for decoded logs against the cutoff. See `crates/tdh-core/src/cycle.rs`.

### 4.3 Count whole days

Subtract the copy’s arrival time from T, divide by 86,400 and discard any remainder. If the last block is 12 seconds before midnight, those 12 seconds earn nothing in this count. See `vectors/tdh/15-cutoff-and-days.json`.

## 5 Editions, rates and seasons

Two copies held for the same number of days can earn different TDH. The daily rate depends on how many copies or cards share an edition or collection.

### 5.1 Decide which tokens count

Read the mints through B. A Meme or Gradient counts once its first mint is at least 86,400 seconds old at T. A NextGen token counts from its first mint. A copy with zero whole days can already help complete a season.

### 5.2 Determine the edition

Start with the sum of minted quantities for the Meme. For FirstGM, Meme #8, subtract 2,588. Use at least zero. If the adjusted number is below 300 and the claim’s `totalMax` is positive, take the larger of the adjusted number and `min(totalMax, 310)`.

For example, 290 minted copies and a claim limit of 500 give an edition of 310. At 300 copies the same limit gives 300. An eligible Meme with an edition of zero has no rate. A held copy with no rate makes the input invalid.

Let `H` be the largest eligible Meme edition, or zero if none qualifies. The daily rate uses the edition for this cutoff across all days held. See `vectors/tdh/11-edition-floors.json` and `vectors/tdh/35-edition-floor-threshold.json`.

### 5.3 Divide H across the copies

For a Meme, divide H by the effective edition. For a Gradient, divide H by the number of distinct Gradient IDs minted through B, with a minimum rate of 1 TDH per day. Count even the Gradients that have yet to reach the age threshold.

For NextGen, take the integer part of the token ID divided by 10,000,000,000. That identifies the collection. Divide H by the number of distinct IDs minted in that collection through B. Section 8.1 gives the rounding rule for all three rates.

### 5.4 Close each season

Season starts in Meme ID order are 1, 48, 87, 119, 152, 181, 213, 246, 279, 311, 343, 375, 407, 439, 477, 516 and 556. Keep the starts no greater than the number of eligible Memes. The last of those seasons stays open.

A closed season ends one ID before the next start. For instance, season 1 covers #1 through #47. Only closed seasons through season 20 can add a season bonus.

## 6 Which wallets belong together

Grouping decides whether a transfer keeps its days and which cards contribute to one boost. The validator uses the grouping for the cutoff when it replays earlier moves.

### 6.1 Select links

The `tdh-v1.4` calculation uses delegation events through B. Keep registrations and revocations with use case 999 for The Memes or all collections. The two wallets must differ. Neither can be a burn address. Process the events in log order after checking their positions and times.

### 6.2 Confirm both directions

For each pair, keep the registration in each direction. Both must exist to confirm the link. A revocation removes the corresponding direction. If the other registration remains, the pair waits for confirmation again.

Registering again from the first side refreshes its timestamp when supplied. The pair keeps its place. A registration from the second side sets the pair’s position and that side’s time, even if that time is missing. A missing time cannot meet a date threshold.

### 6.3 Form each group

Order the confirmed pairs by block number, starting with the newest block. To break a tie, put the lower address first in each pair and compare the pairs in ascending order. Start a group with the first pair whose wallets are both unused.

As you scan the remaining pairs in order, add an unused wallet only if it links both ways to every member. After each addition, start the scan again. When no wallet qualifies or the group reaches four, mark those wallets used and start the next group.

For a fourth wallet, one member of the proposed four must have fresh links with all three others. Both directions of each of those three links must date from 15 October 2026 at 00:00 UTC or later. See `vectors/tdh/91-gate-boundary-second.json`.

### 6.4 Apply the group to every move

Each wallet belongs to at most one group. An ungrouped wallet counts alone. When two wallets join a group, earlier moves between them can now keep their original days. Undoing a link can change the same history in the next calculation.

### 6.5 Name the account

Sort the addresses within a group, write each in lowercase hexadecimal with its `0x` prefix and join them with a hyphen. A wallet on its own uses its address. This gives the same key regardless of the order in which the wallets joined.

### 6.6 Read a fixed set of links or a membership list

The `tdh-v1.5` calculation accepts two other ways of determining groups. With `EventsThrough(F)`, use qualifying links only through block F. Events through B still have to pass the checks on positions and timestamps.

With `Membership`, use the supplied wallet lists. Lists must be nonempty, with addresses in strictly increasing order. The lists themselves must follow ascending order of their first addresses. No wallet can occur twice. Remove burn addresses from groups and count each on its own.

This reader applies no four-wallet limit to supplied membership. The delegation events through B still need valid positions and times. The examples `vectors/tdh-v15/108-events-through-freeze-block.json` and `vectors/tdh-v15/111-membership-five-wallets.json` show the distinction.

## 7 Follow the copies

Two copies of the same card can have different ages. The validator needs to know which copy a wallet sent and whether the recipient belongs to the same account.

### 7.1 Check balances, combine movements and track arrival times

First replay the transfers in their original order to check balances. An ordinary wallet that sends more copies than it has makes the input invalid, even if a later transfer in the same transaction returns them. See `vectors/tdh/44-invalid-underflow-before-netting.json`.

Then combine movements within each transaction, one token at a time. Subtract the copies sent from the copies received at each address, including burn addresses. List net senders and net recipients separately in ascending address order.

Pair the first sender with the first recipient. Move the smaller of the quantity available and the quantity needed. Advance past each address whose balance change is complete and repeat. Put these transfers at the first movement’s position. Zero-amount and self transfers have no effect on the stacks.

For each wallet and token, keep a stack of arrival times. Take the last copies to arrive first. Between wallets in the same group, append those copies in their existing order and keep their earlier timestamps. For a new account, give each copy the transfer time.

Suppose A has copies aged 90 and 10 days. B sends A a copy aged 200 days within the same group. If A sends one copy out, the 200-day copy leaves first. A keeps the 90-day and 10-day copies. See `crates/tdh-core/src/holdings.rs`.

### 7.2 Calculate a wallet’s holdings

For each eligible token, count copies remaining, add their whole days to get `raw`, and count how many copies have at least one whole day. Compute that token’s base TDH for the wallet using section 8.2.

### 7.3 Build the account

A wallet gets a record if it holds any eligible copy or belongs to a group with more than one wallet. For each token in an account, add the wallet balances, raw days, counts of copies at least one day old and rounded bases.

The validator computes a separate boost and final TDH for each record. To get the account’s result, use the combined holdings and the account’s boost. Summing the wallets’ final TDH can give a different answer.

## 8 Calculate the score

Round the base for each token in each wallet. Add those bases within the account. Then apply the account’s boost and round once per token.

### 8.1 Daily rate per copy

`crates/tdh-core/src/arith.rs` reproduces binary64 arithmetic with integers. At each binary64 step, round to the nearest representable value. When exactly halfway, choose the one with an even last bit. A half-up step rounds a nonnegative number to the nearest integer and takes the higher integer at a tie.

Divide H by the denominator in section 5.3 using binary64. Apply the Gradient minimum if needed. Multiply by 100, round to binary64 again and then round half up. The result `rate_c` is the daily rate in hundredths of a TDH. A rate of 12.71 gives `rate_c = 1271`.

### 8.2 Base TDH

For a wallet and token, take the integer part of `(rate_c × raw + 50) / 100`. For example, 10 whole days at 12.71 give a base of 127. Two copies of that token held for five days each in the same wallet give the same base.

### 8.3 Boost

Use millionths for bonuses. Start with 1,000,000. If you hold every eligible Meme, your number of full sets equals the smallest number of copies you hold of any of them. With no eligible Memes, the number of sets is zero.

A full set earns 50,000 per qualifying season. For `k` extra sets, add the sum of the first `k` terms starting at 50,000 and multiplying each term by 0.6529 to get the next one. Round the exact sum half up once. At 33 or more sets the extra bonus stays at 144,051.

Without a full set, check the IDs of each qualifying season. Add 50,000 for each complete season. If season 1 qualifies but you hold only part of it, add 10,000 for #1 through #3 together and 10,000 for #4 when held.

Count distinct eligible Gradients. Each of the first five adds 20,000. Divide the resulting multiplier in millionths by 10,000 and round half up to obtain `beta_c`, the boost in hundredths.

### 8.4 Final TDH per token

Divide `beta_c` by 100 using binary64. Multiply the token’s base by that value, round to binary64 and then round half up. Add the resulting whole numbers for the record.

With a boost of 1.14, a base of 25 gives 28 TDH. The binary64 product is below 28.5. A base of 125 gives 143 TDH because the product rounds to 142.5. See `vectors/tdh/12b-final-ties.json`.

### 8.5 Network totals

Sum the account records once each. The total includes the zero and dead addresses. The validator also computes a separate total excluding those two addresses, plus sums of raw days and base TDH.

### 8.6 Daily rate for an account

For each token, multiply `rate_c` by the number of copies with at least one whole day. Add the products and multiply that sum by `beta_c`. The result is in ten-thousandths of a TDH per day. A new mint, a transfer, a boost change or rounding can make tomorrow’s actual increase different.

### 8.7 Limits

Each transfer amount, absolute net movement, balance and raw day count must be below `2^64`. The record checks cover each token and the total balance and raw days. Rate inputs, each token’s `base × beta_c` and the network’s final TDH must be below `2^53`.

These are exclusive bounds. The validator rejects a calculation outside them. It never clips a value to the maximum.

## 9 Cross-check the result

The validator calculates the same day twice with separate implementations. If the comparison finds a difference, the validator withholds its signature.

Follow the calculations in `crates/tdh-core/src` and `crates/tdh-b/src`. The comparison in `crates/node-compute/src/dual.rs` counts differences and keeps the first 16 in its report. Matching results show agreement for those inputs. A shared input error can still affect both calculations.

## 10 Identify the rules used

A small change to a registry parameter can alter many accounts. A validator needs a way to identify the exact registry and calculation version behind a result.

The registry hash is Keccak-256 of the ABI encoding in `Registry::record_abi`. Its first 32-byte word is Keccak-256 of `6529.TdhRegistry.v1`. The remaining words follow the field order in `crates/tdh-core/src/registry.rs`. A list has an offset in the fixed part and its length and elements in the variable part.

The rule ID hashes three 32-byte words in order. They are Keccak-256 of `6529.TdhRule.v1`, Keccak-256 of the rule version’s UTF-8 bytes, and the registry hash. See `crates/commit/src/tdh.rs` and `vectors/tdh/28-registry-hash.json`.

## 11 Compare two results

Start with the date, cutoff block and rule ID. Then compare the account’s wallets and the first token whose score differs.

For each wallet, compare the order of that token’s transfers, the surviving copies and their whole days. Check the effective edition and daily rate. Compare the rounded wallet bases before applying the boost. Finally, check the season bonuses, extra sets, Gradients and rounding of the final product.

The synthetic examples in `vectors/tdh` and `vectors/tdh-v15` cover calculations and rejected inputs. The two companion directories, `vectors/tdh-no-vector` and `vectors/tdh-v15-no-vector`, exercise errors in the input format. Keep those files as bytes. Reformatting malformed JSON can remove the condition an example checks.
