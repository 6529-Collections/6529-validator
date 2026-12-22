# Wave event fixtures

The validator checks the canonical event bodies in
[events.json](interim-v1/events.json) against the recorded frontend and backend
results. The file lists both source revisions under `sources`.

The SHA-256 digest of the complete file is
`c0cb9290e23c162dc2095f6c4cb1db5cd2a962a11f4b2b94a1cb5c7f7bc8d81f`.

The [event tests](../interim_v1_vectors.rs) check the digest and replay
the cases without a connection to either service.
