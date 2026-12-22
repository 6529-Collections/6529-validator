# Key help text from version 0.31.18

**The tests preserve older wording. Do not follow these instructions.**

The interface tests compare the ten answers below with the words in
the app. The first answer omits block signatures and votes. The wallet
instructions include advice for older rules. Use the
[operating guide](../../../../../docs/operating.md) to set up a validator.

## What the key is

The validator makes this key on your computer when you set it up. Each
day the key signs your identity's TDH result and two short public
reports, one on how your validator worked the result out and one on its
check against 6529.io. It also signs two kinds of proof that it is a
real validator key, one in your authorization and one for a connected
validator that asks. It signs nothing else, and it isn't your wallet.

## How much it matters

It matters much less than your wallet. It can't move NFTs or funds, and
it can't touch anything in your wallet. If it is misused, the most that
happens is that the network ignores your identity's signatures for 30
days, or a year or more if it has happened before in the past two
years. Your NFTs, TDH and identity are never affected.

## Why it lives on your computer

The validator signs by itself every day, so the key has to be on the
computer where the validator runs. Your wallet stays separate. It signs
once to authorize the key, and again only when you change your keys.

## No backup needed

If you lose the key or the computer it's on, install the validator
again. It makes a new key, and one signature from your wallet swaps it
in for the old one. Never put an old copy of the validator's folder back
from any backup, because an old copy can make the key sign a day twice.
That includes the signer folder inside it, the key's signing record:
never put an older one back over the one in use. Settings › Where it
lives shows where the validator's folder is.

On a Mac, the validator keeps its folder out of Time Machine each time
it starts, whoever set the folder up. Restoring your Mac from Time
Machine is safe once the validator on the old computer is off and stays
off. An older backup can still hold the folder, and two computers
running one key can sign twice.

## A new computer

On a new computer, install the validator fresh. Its Authorize step asks
about your old key. Choose “Keep only this computer's key”.

If a tool moves your files to the new computer, such as Apple's
Migration Assistant or a Windows transfer tool, first turn the validator
off on the old computer and leave it off. On a Mac, click the 6529
Validator logo in the menu bar and choose Stop the validator service. On
Windows, uninstall it in Windows Settings › Apps. Otherwise two computers
run one key, which can make the network ignore your identity's
signatures. Move the validator's whole folder or none of it. Never copy
its keys folder on its own: without its signing record, the key can sign
twice.

## How you authorize it

Use any of the wallets in the identity that holds your TDH. A wallet in
no identity counts on its own: use the one with the most TDH. A vault,
such as a Safe, can't sign in this version. Sign with the ordinary
wallet you use on 6529.io, if it's in the same identity as the vault.
Your wallet signs one message, the authorization, which lists your
validator keys and each key's share. A signed message isn't a
transaction, so it costs no gas and moves nothing. The authorization
usually counts from the next day's result, and it replaces the one
before it.
Until it counts, your computer is a Watcher, which follows the network
and checks each day's result without signing. From then on it's a
Signer.

Your validator sends the authorization to the validator network. Every
validator keeps a copy, so it can check that your keys may sign for your
identity. Anyone who runs a validator or reads the network's daily
records can see these:

- your wallet address, each key's public code and its share;
- which of your keys signed each day;
- each key's daily report, which names its continent, the kind of place
  it runs in, such as a home or a data center, and the Ethereum server
  or node software it used.

None of it holds your IP address or the keys themselves. Your country
stays on this computer unless you turn on Show my country. In a data
center your address is public, so your reports name the country.
Switching off Show my location, in Settings, takes the continent and
the kind of place out. Nothing goes to Ethereum or to the 6529.io
website. It travels between validators, 6529's built-in peers among them.

## How your keys work together

An authorization lists up to 16 keys, one per computer, and you choose
each key's share of your identity. The shares add up to 100%. Each key's
signature counts only for its own share. If a computer is off, its share isn't counted
that day, and the other keys don't sign for it. Never put one key on two
computers.

## If someone gets your key

- They could sign the daily result as your identity, for that key's
  share.
- If the key signs two different results for one day, whoever does it,
  the network ignores your identity's signatures for 30 days, or a year
  or more if it has happened before in the past two years. This key, and
  any key authorized with it, can't sign for your identity again.
- To stop the key, sign a new authorization without it. On the
  validator's page, open Keys and choose Stop a lost computer's key. The
  computer with that key becomes a Watcher again.
- A stopped key can't sign any new day. A copy someone kept could still
  sign a past day a second time, up to two years back. That can exclude
  your identity once at most, and it never touches your NFTs or funds.
- Its password sits in a file beside it, so the validator starts by
  itself. Anyone who uses your computer could copy the key. Only a
  second copy of the key, running somewhere else, can do harm.
- 6529 never asks for your key, and the validator never sends it
  anywhere.

## If someone gets a wallet in your identity

Without signing rules, a thief with one of your wallets can replace your
validator's keys with their own. Then they can make a key sign twice,
which stops your identity counting for 30 days or more. With signing
rules, a thief can do that only with the wallet whose validator stands for
your identity, or with a wallet that can change your rules by itself:
keys another wallet authorizes don't count for it. They can't move the
NFTs in your other wallets.

Without signing rules, any wallet in your identity can start a validator
and take your validator's place and awards from the next day. With
signing rules, your rules choose which wallet's validator stands for your
identity. Until you choose, the validator of an identity with one wallet
counts, and with two or more wallets none counts. A wallet removed from
your identity stops counting for it from the next TDH day.

Your wallets form one identity on the 6529 chain. Without signing rules,
any wallet can take itself out, but only your long-standing wallets can
add or remove other wallets or set your first signing rules. While the
stolen wallet stays in, the thief can move the identity's balance, change
its handle and edit it. They can rate others in its name, set and revoke
its delegations, and let other keys sign for it. If the stolen wallet is
long-standing, they can also start adding or removing wallets or setting
signing rules. Such a change waits 7 days unless more than half of your
long-standing wallets sign it, and any long-standing wallet can cancel it
while it waits. If the stolen wallet is your only long-standing wallet,
its changes apply at once. A long-standing wallet can also remove, at
once, a wallet added in the past 7 days without more than half of your
long-standing wallets signing. A change to a consolidation on 6529.io no
longer moves any wallet.

With signing rules, remove it on Identity: Remove a wallet. Without them,
the validator's page can't remove another wallet yet, so:

- Today, move the NFTs out of the stolen wallet into a wallet the thief
  doesn't have. The thief can move them too, so be first.
- Take each wallet you keep out of the identity: on the validator's
  page, open Identity and choose Leave this identity, signed by the
  wallet that leaves. From Tuesday 1 December, the wallet that leaves pays
  its fee when the identity has too little left in it, so keep a little
  in that wallet. Send nothing to the stolen wallet. Before that, each
  leave's fee comes from the identity's balance: if it's empty, add a
  little first with Add $fake6529 on the same page, and leave right
  after, because the thief can take it too.
- Leave today too: if the stolen wallet is your only long-standing
  wallet, the thief can set signing rules at once that stop your wallets
  leaving on their own.
- The old identity keeps its handle, its balance and the rest.
- A day after they leave, one of your wallets can start a new identity,
  and the others can join it.
- Then make a new key on each of your computers, and authorize the new
  keys from a wallet in your new identity.
- Don't authorize the old keys again: the thief can keep listing them,
  and a key that two identities list counts for neither.

## 6529 can't sign with your key

The validator makes the key on your computer from random numbers, and
6529 never has a copy. Only a wallet in your identity can
authorize a key to sign for it.
