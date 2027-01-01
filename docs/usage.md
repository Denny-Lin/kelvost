# Using kelvost

What it looks for, what it sends and what it does not tell you are in [ways.md](ways.md).

## Options

```
kelvost ADDRESS [--ca-cert FILE | -k] [--spend-uses] [--json]
```

Without installing it, write `python3 kelvost.py` instead of `kelvost`.

`ADDRESS` is the address of the server, such as `https://vault.example.com:8200`. The token comes
from the environment variable `VAULT_TOKEN` or, if that is not set, `BAO_TOKEN`. If neither is set, `kelvost` asks for it.
It is never an option, because other users of the computer could then see it.

| Option | What it does |
|---|---|
| `--ca-cert FILE` | trusts the certificates in this file |
| `-k`, `--insecure` | accepts any certificate. Then anybody in between can read the token, so use it only in a test network |
| `--spend-uses` | goes on with a token that can be used only a few more times, or that may not look itself up, so that nothing tells if it has a limit. Almost every request costs one use, and the server revokes the token after the last one |
| `--json` | prints the result as JSON |
| `--version` | prints the version of `kelvost` |

## Read the answer

**Full control** means that the token can do everything on the server. It is one of these:

- `YES`: the steps below it lead there, and `kelvost` sees nothing in their way.
- `NOT CERTAIN`: either there are steps, and each `if` below them says what else has to be true. Or it
  found no steps, but there is something that it could not see or does not follow.
- `no`: it sees all rights of the token, and none of them leads there in a way that it knows.

A policy that "allows everything" has all rights, `sudo` too, on `path "*"`. This is not always enough: a
more exact rule in another policy of the token counts before it. Then name that path in your policy, too,
and if that rule has `allowed_parameters`, name the same parameters with `[]`, and also `"*" = []`.

Below each step stand the rights that it takes. A step can be done with another token than the one
before; then it says with which.

**Secrets it can reach** lists the secret engines, and what the given token can do there itself. Another
token that it can get may reach more; run `kelvost` again with that one. For key-value
engines these are the names of the secrets, never their values. If the token may not list
everything, or if a rule allows more than the names tell, the rules stand there too.

**The steps change the server**, although `kelvost` itself does not. A new password locks out the real
user, and a changed policy counts for everybody who has it. Agree on such steps first, save the old
policy, and put it back afterwards. The policies of an entity, and the policies and members of a group, are
lists that the server replaces: send those that are there already, too, except what the step says to
leave out. All members of the group lose what you leave out, until you put it back.

The program ends with 0 if it could give an answer, whatever the answer is, with 1 if not (also if the
address cannot be used), with 2 if the options are wrong, and with 130 after Ctrl+C.

`kelvost` connects directly and does not use the proxy from `HTTPS_PROXY`. It cannot show a client
certificate, so it does not work with a server that asks for one.

## JSON

`--json` prints one object. The most important fields:

| Field | Content |
|---|---|
| `full_control.answer` | `yes`, `not certain` or `no` |
| `full_control.root` | whether it is a root token. Then the list of steps is empty, or `null` if the token has no uses left |
| `full_control.steps` | the steps, or `null` if it found none. Each has `text`, `needs`, `conditions` and `by`, the number of the step whose token does it, with 0 for the given token |
| `full_control.reasons` | why it is not certain, if there are no steps |
| `secrets` | the engines, with `keys` or `uses`, and the `rules` of the token there |
| `sees_all_rules` | whether the token can see all of its own rules |
| `stopped_early` | whether it stopped because there was too much to look at or the token ran out of uses, so that the result is not complete |
| `other_tokens` | whether it can get other tokens, which may reach more secrets |
| `errors`, `notes` | paths that the server answered with an error, and policies that `kelvost` does not understand |
| `lists_may_be_short` | whether the server may have left names out, see [ways.md](ways.md#what-it-does-not-tell-you) |
| `requests` | how many requests were sent |
