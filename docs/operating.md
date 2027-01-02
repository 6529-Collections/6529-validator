# Run 6529 Validator

6529 Validator verifies blocks and calculates Total Days Held (TDH) from finalized Ethereum records. A new installation starts as a **Watcher**. You can follow the 6529 testnet and check each day’s result without signing.

A **Signer** also signs daily results, votes on blocks and can propose blocks. You use your wallet to authorize a validator key on the computer that runs the client. The key cannot move your NFTs or funds.

Install `0.31.22` before **4 January 2027 at 00:00 UTC** to keep following the testnet. [Rule Set 21](rule-21.md) starts at slot 148,320. If you miss the change, update and let the validator catch up.

## Choose the release

Get the app from the [official validator downloads](https://6529.io/validator). The release includes the starting records for the chain, known as [genesis](glossary.md#genesis). A [build from this source](development.md) alone can calculate daily TDH and contact other validators. It cannot follow the live chain without those records.

- **Windows 10 or 11.** Open the 64-bit installer. Look for **6529 Collection LLC** as the verified publisher. Stop if the name differs or Windows shows no verified publisher. The installer starts a service that runs whenever the PC is on.
- **macOS.** Drag **6529 Validator** from the disk image to **Applications**. Open the app from there. If macOS cannot verify it, stop and download a fresh copy from the same site. The validator runs while you are logged in and the Mac is awake.

The 6529 logo appears by the clock on Windows or in the Mac menu bar. Choose **Open 6529 Validator** to return to the window. On **Welcome**, choose **How it works** to read about the daily check without making a key.

## Authorize your first key

Use a computer you can keep awake and connected. The validator signs the TDH result once a day and votes on blocks throughout the day. A sleeping computer misses those votes.

### Choose the wallet

Use a wallet in the identity that holds your TDH. If you hold TDH in a single wallet outside an identity, use that wallet. A vault such as a Safe cannot sign this authorization in version `0.31.18`.

If your identity has signing rules, check which wallet they name for validation. With signing rules and two or more wallets, no wallet’s validator counts until the rules name one.

The wallet prompt describes signing daily TDH results. The authorization lists the keys for your identity and each key’s share of its voting weight. It sends no transaction and costs nothing.

Under [Rule Set 19](rule-19.md#whose-votes-count), the testnet can also accept that authorization when your validator joins the roster to propose blocks and vote on them. It gives the key no authority to transfer funds or NFTs.

### Check what other validators can see

Your wallet address, public validator keys, shares and signing record are public. Daily reports identify the Ethereum server or software your validator uses. By default, they also show your continent and whether you run the validator at home or in a data center. In a data center, **Show my country** is also on by default.

If the validator computer is physically in space, choose **Space** under **Settings** → **Your country**. On Earth, choose your country even if you use satellite internet. Choosing Space turns off **Show my country**. Turn it on to share Space in daily reports. The validator never detects Space from your internet address.

In the configuration file, the choice is `country = "SPACE"` under `[location]`. Reports use XS, a user-assigned code with no continent, state or metro area. ISO has not assigned a country to XS. Earlier versions may show XS or no location. Remove the Space setting before returning to an older version.

In **Settings**, check **Daily reports show now**. Turn off **Show my location** to omit your continent and the type of location. If the app says the change applies at the next start, the current report settings remain in effect until then.

### Sign the authorization

**Keep each validator key on one computer.** Never copy the validator's folder to another computer or restore it from a backup. A copy can sign a different vote for a day the key already signed. That can stop your whole identity's votes from counting in daily TDH certificates for at least 30 days.

6529 never starts a DM with you or asks for a seed phrase.

1. On **Welcome**, choose **Set it up · about 3 minutes**.
2. Choose **Make my key**. The validator creates the key on this computer. If you already see a key, check its eight-character code before continuing.
3. Choose **Authorize it**.
4. Choose **Sign in your browser** or **Sign with your phone's wallet**. The browser option opens your default browser.
5. Compare the wallet request with the authorization on your computer. Check who asked, the purpose, the wallet address, each key’s ending and its share. Reject the request if anything differs or if it asks for a transaction. Never enter your wallet's recovery phrase in the validator.
6. Sign the authorization in your wallet. Look for **Authorized** once the app receives the signed message. The validator sends the authorization to other validators.
7. Choose **Go to Today**. Check the date your key starts to count. Until then, the computer remains a Watcher.

A new authorization replaces the whole list. To add a second computer, give it its own key and include both keys in the new list. Each key signs for its own share. If one computer sleeps, the other cannot cover its share.

## Check a day's result

**Today** shows what your validator computed and signed. It also shows how far the network has progressed. **Applied** means a block used the day’s result. **Final** means the chain finalized that block.

Times appear in UTC by default. In **Settings**, under **Appearance**, turn on **Show this computer's time** to see local times beside UTC. The validator uses the offset in effect at each event and at each end of a signing window, even when the clocks change during that window. If the validator stops answering, **Last heard** shows the date and time of its last answer.

1. Choose **See the certificate** when it appears. Check the date and the name of the result before comparing it with another computer’s.
2. Read **Identities that signed**. Each identity counts once, even if several of its keys signed.
3. Open **Details**. If **Your keys** appears, find your key’s code. The words **in it** mean this certificate includes your signature.
4. Read **Signed TDH**. It gives the weight behind the result as a share of the total weight on this certificate’s list.

The ring on **Today** stops changing when the chain applies the result. Your [certificate](glossary.md#certificate) can include later signatures. The two percentages can therefore differ for the same result.

## Check what your validator earned

Your validator can earn by voting without making a block. On **Balance**, **Earned so far** shows settled earnings. **Today so far** is a separate estimate. The chain can settle later than the time shown.

The network sets aside half its [daily award budget](rule-19.md#issuance-and-settlement) for votes and half for blocks. Your share depends on the weight of your recorded votes and the blocks you make. Missed votes and empty slots leave part of the budget unpaid. To earn either share, a key must sign a TDH result for that day. The chain must record the signature before it applies the next day’s result.

Under **Each day**, **Your awards** shows the latest final day available for this wallet. Add **For votes** and **For blocks** to get that day’s award. For example, if votes earned 8 $fake6529 and blocks earned zero, the full award is 8 $fake6529. **Released** shows what finished vesting that day, which can include earlier awards. The ledger lists fees separately.

## When the validator waits

| What you see | What to do |
| --- | --- |
| The validator is checking history. | Leave it running. It waits for its calculation to match the network's record before signing. |
| No other validators connected. | Check your internet connection. The validator keeps trying. At home, Tor can take a few minutes to connect. |
| The computer cannot check its clock. | Let it retry. If it still cannot check after an hour, check your internet connection. |
| The clock is off. | Turn on automatic time in your computer's settings. The validator holds back its signature until the clock agrees. |
| The two TDH programs disagree. | Leave the validator running. It holds back that result and tries again the next day. |
| Another result won agreement. | Choose **See both results**. Different validators can sign different results without any one key signing twice. |
| Your key also signed on another computer. | Stop the validator service on the other computer. Keep it stopped. Read **What to do** on the computer you keep before signing again. |

## Pause or stop

Use the 6529 logo’s menu on the computer you control.

- **Pause signing** suspends this computer's signatures. Check for **Resume signing** in the menu. Pausing leaves your authorization in place.
- **Stop the validator service** stops the validator on this computer. **Quit app** alone leaves the service running.

### If you lose a computer

Change the authorization from a computer you still control. The new list determines which keys count from its effective date.

1. Open **Keys** and choose **Stop a lost computer's key**.
2. Review the replacement list before you sign. **Every key** removes all keys for the identity. **Only a lost computer's key**, when offered, keeps only the key on this computer. If three keys share your authorization, that choice stops both other keys.
3. Check the date the change takes effect. Earlier signatures stay in the record. A copied key can still sign a different vote for a past day.

On a replacement computer, make a new key.

## What the tests cover

The [authorization checks](../crates/node-ui/tools/grant-check.test.mjs) use sample wallet messages. They include a request with a different purpose. The [startup test](../crates/node/src/chain_engine/start.rs) checks the state of a build without genesis. Neither test installs the release or asks a wallet to sign.
