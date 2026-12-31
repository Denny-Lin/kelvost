# kelvost

**Show how far one HashiCorp Vault or OpenBao token can reach.**

You got a foothold and found a token, for example in a CI job, a container or a config file. What now?

```
initial access → find a token → [ kelvost: how far does it reach? ] → privilege escalation → secrets → lateral movement
```

`kelvost` belongs to the step after you got the token: enumeration, and finding the way to escalate.
Vault shows which rules a token has, but not what they add up to. `kelvost` works out:

- whether the token can get full control of the server, by which steps and with which rights
- which secrets and secret engines it can reach

It carries nothing out, you do the steps yourself. Defenders can use it the same way, to see the blast
radius of a leaked token.

> **First version.** It does not follow everything yet, see
> [what it does not tell you](https://github.com/Denny-Lin/kelvost/blob/main/docs/ways.md#what-it-does-not-tell-you). Use it only on systems that you
> own or are allowed to test.

## Features

- Follows several steps, such as resetting the password of a user who may write policies
- Keeps "no" apart from "not certain": if it could not see something, it says so
- Only reads: it creates no credentials and never asks for the value of a secret
- Tried on real Vault and OpenBao servers: a test carries out the steps that it reports, and tries to
  break in where it says "no"
- One Python file without dependencies, and JSON output

The audit log of the server records its requests like all others.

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
```

It is not certain because this account may not see whether the two `if` are true. On the test server
they were, and the two steps gave full control.

## Installation

You need Python 3.9 or later. Clone this repository and run `python3 kelvost.py --help`, or install it:

```
pipx install .
kelvost --help
```

## Usage

```
kelvost https://vault.example.com:8200
```

It asks for the token, or takes it from `VAULT_TOKEN` or `BAO_TOKEN`.

## Documentation

- [Usage](https://github.com/Denny-Lin/kelvost/blob/main/docs/usage.md): all options, how to read the answer, and the JSON output
- [Ways](https://github.com/Denny-Lin/kelvost/blob/main/docs/ways.md): what it looks for, what it sends, and what it does not tell you

## Contributing

Bug reports, results from other versions and pull requests are welcome, see
[CONTRIBUTING.md](https://github.com/Denny-Lin/kelvost/blob/main/CONTRIBUTING.md). Contributors have to agree to a [license agreement](https://github.com/Denny-Lin/kelvost/blob/main/CLA.md) before
their first pull request can be merged.

## License

Copyright (C) 2027 Hungyu Lin and contributors. GPL-3.0-or-later. See [LICENSE](https://github.com/Denny-Lin/kelvost/blob/main/LICENSE).
