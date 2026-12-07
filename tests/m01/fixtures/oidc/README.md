# Recorded OIDC responses

What `tests/m01/test_oidc_recorded.py`'s local identity provider (`tests/m01/oidc_idp.py`) replays,
one directory per provider: the discovery document, the key set, the token endpoint's answer and the
claims of the ID token it carries. The shapes and endpoints are the providers' published ones; the
values that would identify a client, a user or a session are not.

**Nothing here is a real credential.**

* No client secret appears in these files. The tests seed one (`fixture-client-secret-…`) into
  the fake vault reader at run time.
* `jwks.json` holds each key's `kid`, `kty`, `alg` and `use` and **no key material**. The local
  identity provider generates a fresh key pair per test run and adds its public numbers, so no
  private key is ever committed and no recorded token can be replayed against anything.
* `token.json`'s `access_token` is a placeholder; its `id_token` is replaced at replay time by a
  token signed with the run's key, carrying the nonce of the attempt under test and a current
  `iat` and `exp`.
* `id_token_claims.json`'s subjects, client ids and tenant ids are made up.
