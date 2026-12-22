# Report a security issue

Report a suspected vulnerability to the maintainers in confidence.
Examples include a validator signing a vote without authorization,
accepting an invalid block or exposing personal data. A public issue
or pull request could reveal how to reproduce the problem before a
fix is available.

1. Open **Security** in this repository and choose **Report a vulnerability**.
   If the form is unavailable, keep the details out of public issues
   and pull requests.
2. Give the client version and operating system. For a disagreement
   about a block or a daily result, include the slot or UTC date and
   the rule version.
3. Describe what you expected and what you observed. Use fictional data
   in any example and omit identifying details.

Keep your validator folder, private keys, wallet recovery phrase, access
tokens and unedited logs on your computer. A screenshot can reveal your
wallet address, computer name or location. Check it before you share it.

6529 never starts a DM with you or asks for a seed phrase.

## If another computer has a copy of your key

Stop the validator service on the other computer. **Quit app** alone
leaves the service running. If you no longer control that computer,
see [how to stop a lost computer’s key](docs/operating.md#pause-or-stop).
Replacing an authorization cannot erase a signature that already exists.
A copy of the key can still sign a different vote for a past day.
