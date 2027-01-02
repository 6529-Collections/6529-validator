# Contribute to 6529 Validator

Validators that start from the same state and execute the same block
under the same rules must agree on the resulting state. A useful bug
report identifies the first point where the client’s decision differs
from the expected one.

Give the client version, the UTC date or slot, the input and the result
you expected. Describe what the validator accepted or rejected. For a
calculation, include the smallest example that reproduces the difference.
Use fictional accounts and holdings.

Follow the [security policy](SECURITY.md) for reports about exposed keys,
personal data or a way to disrupt a validator. Keep these details out
of public issues and pull requests.

## Contributing inference

Start with
[`crates/chain-block/tests/block_replay.rs`](crates/chain-block/tests/block_replay.rs).

### Compare replay results at a rule boundary

Choose a documented rule and make a small local example with fictional accounts. Include
a block on each side of the rule change. Ask one agent to derive the expected result
from the rule and another to trace the existing replay test.

Run the example yourself. Record the revision, starting state, slots, applicable rules
and first difference between the predicted and observed results. If the rule is
ambiguous, identify the passage and both interpretations. Keep changes to the rule
separate from the regression test. Use no live validator data.

You can give an AI agent this starting prompt.

> Check whether two runs agree when they replay the same blocks. Identify the relevant
> source and one counterexample to try. Give me a plan, the expected result and what
> remains unverified. Use only public material. Do not post, push or take any live
> action.

Check each suggestion yourself. Share one reproducible example with the revision you
checked and what you ruled out. Combine duplicate findings before submitting a report.
Use [SECURITY.md](SECURITY.md) for sensitive reports.

## Changes to a rule

The [network rules](docs/rule-19.md) are still a draft. Each block
retains the rules in force at its slot. A change to code shared by
several rule sets can affect which historical blocks a new validator
accepts during replay.

- Identify the affected versions and slots. Show the expected decision
  on each side of the activation boundary. Include an empty slot if
  timing matters.
- Add a [test vector](vectors/README.md) that reproduces the difference.
  Explain how you derived the expected result independently of the code
  under test. For Total Days Held (TDH), check both implementations.
- For a field sent to peers, show the encoded bytes. Include an input
  the reader must reject and check how an older peer handles the change.
- Keep the [parameter tables](docs/rule-19-parameters.md), implementation
  and examples in agreement. Editing a table alone cannot activate a rule.

## Open a pull request

1. Create a separate branch from the latest `main`. Limit the changes
   to the problem you describe.
2. [Build the client](docs/development.md) and run the tests that cover
   your change. For changes to wording, follow the
   [6529 Writer guide](https://github.com/6529-Collections/6529-writer/tree/v0.10.2/guide).
   If you changed a page in the app, check its [screen limits](docs/ui-words.md).
3. Sign off each commit under the [Developer Certificate of Origin](https://developercertificate.org/).
   Use Git’s `--signoff` option only for your own contribution.
4. Explain what changed, why and how you checked it. Give the commands
   and results. Identify any checks that still need another operating
   system or a network connection.
5. Resolve review comments and check the results on the latest revision.
   A 6529 maintainer merges through a pull request.

Keep private keys, wallet records, validator folders, service configuration
and unedited logs out of commits, issues and review comments.
