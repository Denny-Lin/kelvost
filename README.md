![Kelvost. A line runs from initial access to a token. There it splits into four paths, and the red one leads on to privilege escalation and lateral movement.](https://raw.githubusercontent.com/Denny-Lin/kelvost/main/docs/ways.png)

**Find privilege escalation paths from one HashiCorp Vault or OpenBao token.**

You have a foothold and found a token, for example in a CI job, a container or a config file. Vault
shows which rules a token has, but not what they add up to. `kelvost` works out:

- whether the token can get full control of the server, by which steps and with which rights
- which secrets and secret engines it can reach

It does not carry out the steps; you do that yourself. Defenders can use it the same way, to see the blast
radius of a leaked token.

> **First version.** It does not follow everything yet, such as LDAP and Kubernetes logins or
> namespaces, see [what it does not tell you](https://github.com/Denny-Lin/kelvost/blob/main/docs/ways.md#what-it-does-not-tell-you). Use it only on systems that you
> own or are allowed to test.

## Features

- Follows several steps, such as resetting the password of a user who may write policies
- Keeps "no" apart from "not certain": if it could not see something, it says so. OpenBao, and
  Vault before 1.21, hide some rules from a token. There you get "no" only if it may read its own policies
- Only sends requests that read: it creates no credentials and never asks for the value of a secret
- Tried on real Vault and OpenBao servers: a test carries out the steps that it reports, and tries to
  break in where it says "no"
- One Python file without dependencies, and JSON output

If the server has an audit log, the requests appear there. Read
[what it sends](https://github.com/Denny-Lin/kelvost/blob/main/docs/ways.md#what-it-sends) before you run it.

## Example

A helpdesk account that may reset passwords, on a test server:

```
$ kelvost https://127.0.0.1:8380 --ca-cert ca.pem
Token:
userpass-help on 127.0.0.1:8380 (OpenBao 2.7.4)
Policies: default, helpdesk

Full control: NOT CERTAIN
  1. set a new password for the user alice at auth/userpass and log in as this user
       with update on auth/userpass/users/alice/password
       if the login asks for no second factor
       if no group that it is in takes these rights away
  2. change the policy platform-admin, which it has, so that it allows everything
       with update on sys/policies/acl/platform-admin

Secrets it can reach: none that it can see

This is what the given token can do itself. Another token that it can get may reach more.
```

It is not certain because `kelvost` could not check the two `if` lines. On the test server both were true, and
the two steps gave full control.

## Installation

You need Python 3.9 or later.

```
pipx install kelvost
```

Or download the single file [kelvost.py](https://raw.githubusercontent.com/Denny-Lin/kelvost/main/kelvost.py)
and write `python3 kelvost.py` instead of `kelvost`.

## Usage

```
kelvost https://vault.example.com:8200
```

It takes the token from `VAULT_TOKEN` or, if that is not set, from `BAO_TOKEN`. If neither is set, it
asks for it.

If the uses of a token are limited, almost every request costs one. `kelvost` then stops, unless you add
`--spend-uses`. Finding this out takes one use, so a token with a single use is gone afterwards.

The steps that it reports change the server. A new password locks out the real user, and
a changed policy applies to everybody who has it. Agree on such steps first, save the old policy, and put
it back afterwards.

## Documentation

- [Usage](https://github.com/Denny-Lin/kelvost/blob/main/docs/usage.md): all options, how to read the answer, and the JSON output
- [Ways](https://github.com/Denny-Lin/kelvost/blob/main/docs/ways.md): what it looks for, what it sends, and what it does not tell you

## Contributing

Bug reports, results from other versions and pull requests are welcome, see
[CONTRIBUTING.md](https://github.com/Denny-Lin/kelvost/blob/main/CONTRIBUTING.md). Contributors have to agree to a [license agreement](https://github.com/Denny-Lin/kelvost/blob/main/CLA.md) before
their first pull request can be merged.

## License

Copyright (C) 2027 Hungyu Lin and contributors. GPL-3.0-or-later. See [LICENSE](https://github.com/Denny-Lin/kelvost/blob/main/LICENSE).
