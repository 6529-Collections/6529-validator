## What changed?

Explain the problem and why the change addresses it. Describe the
decision the validator made before the change and the decision it makes
now. For a documentation change, link to the code or example that
supports the new wording.

## Which rules and versions does it affect?

Give the first affected slot. Explain how the validator replays blocks
before that slot and what it does at the boundary. If the change leaves
consensus untouched, explain how you checked that.

## How did you check it?

List the commands you ran, their results and the cases you still need
to check. For a change to a reader, include an accepted input and a
rejected one. Give the reason the reader rejects it.

## What needs a close look?

Describe any effect on existing validators, including upgrades, keys,
stored records and data sent to peers. Say whether the change affects
what a user verifies, signs or sends.

Leave out confidential details. Follow the
[reporting instructions](../SECURITY.md) for a security issue.
