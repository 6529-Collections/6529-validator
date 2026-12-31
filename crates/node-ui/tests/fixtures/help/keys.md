# Key help text for Validator 0.31.21

The interface tests compare these ten answers with the English text in **How keys work**. The wallet section includes the wording shown before the app reads the chain rules. For setup instructions, see the [operating guide](../../../../../docs/operating.md).

## What the key is

The validator makes this key on your computer when you set it up. The key signs your identity's daily TDH result. It can also sign reports on how your validator worked it out and how it compared with 6529.io. It signs two kinds of proof that it is a real validator key, one in your authorization and one for a connected validator that asks. When your validator takes part in the chain, it uses the key to sign blocks and votes.

## How much it matters

The validator key can't move NFTs or spend from your wallet. Keep the key on one computer. If it signs two different TDH results for the same day, the network stops counting your identity's signatures for 30 days. A repeat within two years can cost a year or more. You'll need fresh keys to return.

## Why it lives on your computer

Your validator has to sign while you're away. Your wallet stays separate. It signs an authorization when you set up or change your keys. If you use a separate chain authorization, update it too when you replace the keys that vote on blocks.

## No backup needed

If you lose the key or the computer it's on, install the validator again. It makes a new key, and one signature from your wallet swaps it in for the old one. Never put an old copy of the validator's folder back from any backup, because an old copy can make the key sign a day twice. That includes the signer folder inside it, the key's signing record: never put an older one back over the one in use. Settings › Where it lives shows where the validator's folder is.

On a Mac, the validator keeps its folder out of Time Machine each time it starts, whoever set the folder up. Restoring your Mac from Time Machine is safe once the validator on the old computer is off and stays off. An older backup can still hold the folder, and two computers running one key can sign twice.

## A new computer

On a new computer, install the validator fresh. Its Authorize step asks about your old key. Choose “Keep only this computer's key”.

If a tool moves your files to the new computer, such as Apple's Migration Assistant or a Windows transfer tool, first turn the validator off on the old computer and leave it off. On a Mac, click the 6529 Validator logo in the menu bar and choose Stop the validator service. On Windows, uninstall it in Windows Settings › Apps. Otherwise two computers run one key, which can make the network ignore your identity's signatures. Move the validator's whole folder or none of it. Never copy its keys folder on its own: without its signing record, the key can sign twice.

## How you authorize it

Without signing rules, you can use any wallet in the identity that holds your TDH. With signing rules, use the wallet they name for your validator. A wallet in no identity counts on its own. A vault such as a Safe can't sign this authorization. Your wallet signs one message listing your validator keys and each key's share. Signing this authorization costs no gas and moves nothing. It usually counts from the next day's result and replaces the previous authorization. Until it counts, your computer is a Watcher. It follows the network and checks each day's result without signing. From then on it's a Signer.

Your validator sends the authorization to the validator network. Every validator keeps a copy, so it can check that your keys may sign for your identity. Anyone who runs a validator or reads the network's daily records can see these:

- your wallet address, each key's public code and its share;
- which of your keys signed each day;
- each key's daily report, which names its continent, the kind of place it runs in, such as a home or a data center, and the Ethereum server or node software it used.

None of it holds your IP address or the keys themselves. Your country stays on this computer unless you turn on Show my country. In a data center your address is public, so your reports name the country. Switching off Show my location, in Settings, takes the continent and the kind of place out. Reports travel between validators, including the built-in peers. The validator sends no report to Ethereum.

## How your keys work together

An authorization lists up to 16 keys, one per computer, and you choose each key's share of your identity. The shares add up to 100%. Each key's signature counts only for its own share. If a computer is off, its share isn't counted that day, and the other keys don't sign for it. Never put one key on two computers.

## If someone gets your key

- They could sign the daily result as your identity, for that key's share.
- If the key signs two different TDH results for one day, your identity loses its vote for 30 days. A repeat within two years can cost a year or more. None of the keys in that day's authorization can ever count for your identity again.
- To stop the key, sign a new authorization without it. On the validator's page, open Keys and choose Stop a lost computer's key. The computer with that key becomes a Watcher again.
- A stopped key can't sign any new day. A copy someone kept could still sign a past day a second time, up to two years back. That can exclude your identity once at most, and it never touches your NFTs or funds.
- Its password sits in a file beside it, so the validator starts by itself. Anyone who uses your computer could copy the key. Keep access to the computer private.
- 6529 never asks for your key, and the validator never sends it anywhere.

## If someone gets a wallet in your identity

Without signing rules, a thief with one of your wallets can replace your validator's keys with their own. Then they can make a key sign twice, which stops your identity counting for 30 days or more. With signing rules, a thief can do that only with the wallet whose validator stands for your identity, or with a wallet that can change your rules by itself. Keys another wallet authorizes don't count for it. They can't move the NFTs in your other wallets.

Without signing rules, any wallet in your identity can start a validator and take your validator's place and awards from the next day. With signing rules, your rules choose which wallet's validator stands for your identity. Until you choose, the validator of an identity with one wallet counts, and with two or more wallets none counts. A wallet removed from your identity stops counting for it from the next TDH day.

Your wallets form one identity on the 6529 chain. Without signing rules, any wallet can take itself out, but only your long-standing wallets can add or remove other wallets or set your first signing rules. While the stolen wallet stays in, the thief can move the identity's balance, change its handle and edit it. They can rate others in its name, set and revoke its delegations, and let other keys sign for it. If the stolen wallet is long-standing, they can also start adding or removing wallets or setting signing rules. Such a change waits 7 days unless more than half of your long-standing wallets sign it, and any long-standing wallet can cancel it while it waits. If the stolen wallet is your only long-standing wallet, its changes apply at once. A long-standing wallet can also remove, at once, a wallet added in the past 7 days without more than half of your long-standing wallets signing. A change to a consolidation cannot move a wallet between identities.

With signing rules, remove it on Identity: Remove a wallet. Without them, the validator's page can't remove another wallet yet, so:

- Today, move the NFTs out of the stolen wallet into a wallet the thief doesn't have. The thief can move them too, so be first.
- Take each wallet you keep out of the identity: on the validator's page, open Identity and choose Leave this identity, signed by the wallet that leaves. From Tuesday 1 December, the wallet that leaves pays its fee when the identity has too little left in it, so keep a little in that wallet. Send nothing to the stolen wallet. Before that, each leave's fee comes from the identity's balance: if it's empty, add a little first with Add $fake6529 on the same page, and leave right after, because the thief can take it too.
- Leave today too: if the stolen wallet is your only long-standing wallet, the thief can set signing rules at once that stop your wallets leaving on their own.
- The old identity keeps its handle, its balance and the rest.
- A day after they leave, one of your wallets can start a new identity, and the others can join it.
- Then make a new key on each of your computers, and authorize the new keys from a wallet in your new identity.
- Don't authorize the old keys again: the thief can keep listing them, and a key that two identities list counts for neither.

## 6529 can't sign with your key

The validator makes the key on your computer from random numbers, and 6529 never has a copy. Only a wallet in your identity can authorize a key to sign for it.
