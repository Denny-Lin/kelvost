# Contributing to kelvost

Bug reports, results from other versions of Vault and OpenBao and pull requests are welcome.

## Report a problem

Open an issue with the version of the server, the policies of the token and what `kelvost` said.
There is a form for it. Take out addresses, names, tokens and secrets first.

Please send code as a pull request, not in an issue. Only a pull request asks you to sign the
agreement below.

## Send a change

1. For anything bigger than a small fix, open an issue first, so that no work is wasted.
2. Keep it small: Python 3.9 or later, standard library only, one file.
3. `kelvost` must only read. `Server.allowed` lists every request that it may send. Nothing there
   may change the server, create credentials or return the value of a secret.
4. A new way to full control needs proof: add a case to `lab/cases.py`, once with the rights that it
   needs and once with one of them missing, and the step to `execute` in `lab/check.py`.
5. Add a test that fails without your change, and run `python3 -m unittest`.
6. Send only what you wrote yourself. Do not copy code from other projects, even open source
   ones. If you think it is needed, ask in an issue first.

Test only on systems that you own or are allowed to test.

## The lab

`python3 lab/check.py BINARY` starts throwaway servers from a `vault` or `bao` binary, carries out
every way that `kelvost` reports, and tries to break in wherever it says "no". It needs PostgreSQL,
see [lab.yml](.github/workflows/lab.yml), which runs it on GitHub. "WRONG" in the log marks each
answer that does not hold. The run itself always looks green, so it is good only if every job ends
with `=== … cases, 0 wrong`; the page of the run shows these lines, too. If the message of a commit is `Only` and the names of some cases, it tries only
those.

## Contributor License Agreement

Before your first pull request can be merged, you need to agree to the
[Contributor License Agreement](CLA.md). A comment on the pull request will show you how.
You do this once, unless the agreement changes.

In short: you keep your copyright. The public version that your change is merged into is
under the GPL, and that version stays under the GPL. You also allow the owner of the project,
and anyone who takes it over later, to use your change under other terms, including commercial
ones and in versions that are not public, without asking again. The agreement also covers
patents of yours that your change would infringe. This helps to pay for the work on the
project. This is only a summary; the agreement itself is what counts.

If your employer may own what you write, ask them first. If they want to sign themselves, or
if you are under 18, open an issue before you send code.
