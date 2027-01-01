# What kelvost looks for

## Ways to full control

Full control means a root token, or a token that can write a policy with any content and has this
policy. From the given token, `kelvost` follows these ways, also several in a row:

| Way | Rights it takes |
|---|---|
| change a policy that the token has | `update` on `sys/policies/acl/NAME` or `sys/policy/NAME`, on OpenBao from 2.6.1 on also `patch` |
| create a token with any policy | `update` and `sudo` on `auth/token/create` or `auth/token/create-orphan` |
| create a token without a policy that takes rights away | `update` on `auth/token/create` or `auth/token/create-orphan` |
| create a token from a token role | `update` on `auth/token/create/ROLE`, and a role that allows the policy or that it may write |
| add a policy to its own entity, or to a group that it joins | `update` on `identity/entity` or `identity/group` |
| write a user, or set a new password for one, and log in | `create` or `update` below `auth/userpass/users` |
| write an AppRole, or fetch the login of one, and log in | `create`, `update` or `read` below `auth/approle/role` |

The rights are worked out like the server does it: which rule counts if several fit, and which parameters
are allowed. If a limit names values, `kelvost` does not compare them all and says so as a condition. A policy with new content does not lift the rules of the other policies of a token: it has
to name their paths again, and what they forbid stays forbidden. `kelvost` counts this as full control
only if the token can then create another one without them. Otherwise the answer is `not certain`.

Policies, users and AppRoles always have names in lower case. Vault before 2.1.2 and OpenBao before
2.6.3 (for AppRoles before 2.6.5, and 2.7.0 and 2.7.1) compare a name with the rules before they change
it to lower case. There, a name in upper case can escape from a rule that forbids it, and the name of a
policy also with a space beside it. `kelvost` tries this and names it as a condition. Vault from 2.1.2 on
also compares the names of entities and groups in lower case.

The server adds the policy `default` to most new tokens, and its rules can take away what another policy
gives. If that matters, the step says that the token has to be made without it.

`create` on a policy is not enough, because the server never asks for it there.

## What it sends

Only these requests. `Server.allowed` in `kelvost.py` refuses all others. `LIST` is sent as `GET` with
`?list=true`, like the official clients do it.

| Request | For |
|---|---|
| `GET sys/seal-status`, `sys/internal/ui/mounts`, `sys/internal/ui/namespaces` | version, engines and login methods |
| `GET auth/token/lookup-self`, `sys/internal/ui/resultant-acl` | the token and its rules |
| `POST sys/wrapping/lookup` | whether the token is a wrapping token, which `kelvost` leaves alone. It costs no use of the token |
| `POST sys/capabilities-self` | what the token may do on some paths. It is a question, although it is a POST |
| `LIST` and `GET` on `sys/policies/acl`, `auth/token/roles`, `auth/MOUNT/users`, `auth/MOUNT/role` | policies, roles and users |
| `GET identity/entity/id/ID`, `identity/group/id/ID`, `identity/group/name/NAME`, `LIST identity/mfa/login-enforcement` | groups and second factors |
| `GET` on the settings of transit keys and SSH roles | what they can be used for |
| `LIST` in key-value engines, and of the roles or keys in database, PKI, SSH and transit engines | names |

It never reads a secret, and never asks for database accounts, certificates or secret IDs, because
that would create them.

Be aware of this:

- If the server hides its version, the answer is never `no`, because versions differ in how they compare
  paths. If the token cannot read its own entity, the steps over it have a condition.
- If the server has an audit log, it records all requests except the first one, for the version.
  `kelvost` does not hide.
- A run can send many requests, about one for each policy, folder, user and role that the token can
  see, and one for every 100 paths on which it asks for its rights, such as names of secrets.
- It stops after 2000 lists, 2000 reads, 5000 names of secrets in an engine or about two minutes of computing in
  the search for full control, and says so. The time that it waits for the server does not count, but no
  single answer may take longer than two minutes, or be silent for one.
- If the server refuses requests because there are too many (error 429), it waits and tries again, up to
  five times.
- Almost every request costs a use of a token with limited uses. `kelvost` stops with such a token unless
  you add `--spend-uses`, but it takes one use to find out. A token with a single use is gone then.
- For a normal token, the server notes in the audit log that it is no wrapping token.
- The first time that anybody reads a new AppRole, the server itself adds a missing internal field to
  its entry. It does the same when the role is used. This can happen when `kelvost` reads the role, and
  also with an SSH role that an old version of the server wrote.
- If the server counts its clients, the token counts as one.

## What it does not tell you

It was tried on Vault 1.20.4 and 2.2.2, and on OpenBao 2.4.4, 2.6.0, 2.7.1 and 2.7.4.

- **OpenBao, and Vault before 1.21, do not show a token those of its rules that contain a `+`.** The
  answer is then never `no`, unless the token may read all of its own policies.
- It does not follow other login methods (such as LDAP, JWT, Kubernetes and clouds), new login
  methods, plugins, audit devices, `sys/raw` or snapshots. If the token has rights there that could
  matter, the answer is `not certain`.
- OpenBao can leave names out of a list (`pagination_limit` in a policy) and only the policy tells. If
  the token cannot read its policies, `kelvost` does not take a list for complete.
- A user or role that it can log in as may get more rights from its groups. It names this as a reason
  for `not certain`, but does not look these groups up.
- It lists the secrets of the given token only, not those of other tokens that it can get.
- It does not mention the right to read the custom metadata of a secret, or the secret of an OIDC client
  below `identity/oidc/client`.
- It does not follow what new recovery keys lead to. OpenBao gives them to anybody who may write to
  `sys/rotate/recovery/init`, if the server was set up without any. The answer is then `not certain`.
- It does not look into the cubbyhole of the token.
- It does not look into namespaces, and was never tried with Vault Enterprise.
- It does not open secrets. A secret may hold a stronger token or password.
- It knows no security holes of the server.
- It does not tell what the token can do with the systems behind a secret engine, or if a certificate that
  it can issue is good for a login.

## Being considered

Nothing here is promised, and there are no dates:

- check all users and roles of a server at once, not only one token
- follow logins with LDAP and Kubernetes
- look into namespaces
