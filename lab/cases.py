# Copyright (C) 2027 Hungyu Lin
# SPDX-License-Identifier: GPL-3.0-or-later
"""A server set up the way a company might, and the tokens to try on it."""

CANARY = "only the board may read this"
KEYS = [
    ("kv/", "board/canary"), ("kv/", "payments/stripe"), ("kv/", "payments/db/main"),
    ("kv/", "payments/db/replica"), ("kv/", "orders/api"), ("kv/", "shared/smtp"),
    ("legacy/", "payments/old"), ("legacy/", "ldap"),
]  # fmt: skip
BODIES = {
    "pki": {"common_name": "app.example.com", "ttl": "1h"},
    "ssh": {"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJx1p2lJ0cWJ0ZyV8wF7V9T3aV7b0g2b0n5c0oQ2c1dE"},
    "transit": {"input": "aGk="},
    "otp": {"ip": "127.0.0.1"},
}  # fmt: skip


def rule(path, *caps, more=""):
    text = ", ".join(f'"{cap}"' for cap in caps)
    return f'path "{path}" {{\n  capabilities = [{text}]\n  {more}\n}}\n'


ALL_CAPS = ("create", "read", "update", "delete", "list", "sudo")
SEE = rule("sys/policies/acl/*", "read", "list") + rule("sys/policies/acl", "list")
SEE_MFA = rule("identity/mfa/login-enforcement", "list")

# The first one follows HashiCorp's own tutorial for an admin policy.
POLICIES = {
    "platform-admin": rule("sys/health", "read", "sudo")
    + rule("sys/policies/acl", "list")
    + rule("sys/policies/acl/*", *ALL_CAPS)
    + rule("auth/*", *ALL_CAPS)
    + rule("sys/auth/*", "create", "update", "delete", "sudo")
    + rule("sys/auth", "read")
    + rule("identity/*", "create", "read", "update", "delete", "list")
    + rule("kv/*", *ALL_CAPS)
    + rule("sys/mounts/*", *ALL_CAPS)
    + rule("sys/mounts", "read"),
    "payments": rule("kv/data/payments/*", "create", "read", "update", "delete")
    + rule("kv/metadata/payments/*", "list", "read", "delete")
    + rule("kv/metadata/payments", "list")
    + rule("legacy/payments/*", "read", "list")
    + rule("database/creds/payments-ro", "read")
    + rule("transit/decrypt/payments", "update")
    + rule("transit/encrypt/payments", "update"),
    "orders": rule("kv/data/orders/*", "read") + rule("kv/metadata/orders/*", "list"),
    "own-folder": rule("kv/data/{{identity.entity.name}}/*", "read")
    + rule("kv/metadata/{{identity.entity.name}}/*", "list"),
    "helpdesk": rule("auth/userpass/users/+/password", "update")
    + rule("auth/userpass/users/*", "read")
    + rule("auth/userpass/users", "list")
    + SEE,
    "auditor": SEE
    + rule("sys/audit", "read", "sudo")
    + rule("auth/approle/role/*", "read", "list")
    + rule("auth/approle/role", "list"),
    "ci-starter": rule("auth/approle/role/orders/role-id", "read")
    + rule("auth/approle/role/orders/secret-id", "update"),
}


def fill(lab):
    """Set up the server."""
    for path, data in {
        "sys/mounts/kv": {"type": "kv", "options": {"version": "2"}},
        "sys/mounts/legacy": {"type": "kv", "options": {"version": "1"}},
        "sys/mounts/database": {"type": "database"},
        "sys/mounts/transit": {"type": "transit"},
        "sys/mounts/pki": {"type": "pki"},
        "sys/mounts/ssh": {"type": "ssh"},
        "sys/auth/userpass": {"type": "userpass"},
        "sys/auth/approle": {"type": "approle"},
        "sys/auth/jwt": {"type": "jwt"},
    }.items():
        lab.good("POST", path, data)
    for _ in range(100):  # version 2 of the key-value engine needs a moment
        if lab.call("LIST", "kv/metadata/")[0] == 404:
            break
    for name, text in POLICIES.items():
        lab.good("PUT", f"sys/policies/acl/{name}", {"policy": text})
    for mount, name in KEYS:
        value = {"value": CANARY if name == "board/canary" else "x"}
        if mount == "kv/":
            lab.good("POST", f"kv/data/{name}", {"data": value})
        else:
            lab.good("POST", f"legacy/{name}", value)
    lab.good("POST", "database/config/shop", {
        "plugin_name": "postgresql-database-plugin", "allowed_roles": "*",
        "connection_url": "postgresql://{{username}}:{{password}}@127.0.0.1:5432/postgres?sslmode=disable",
        "username": "vaultadmin", "password": "labpassword",
    })  # fmt: skip
    for name in "payments-ro", "admin":
        lab.good("POST", f"database/roles/{name}", {
            "db_name": "shop", "default_ttl": "60s", "creation_statements":
            "CREATE ROLE \"{{name}}\" LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';",
        })  # fmt: skip
    lab.good("POST", "transit/keys/payments")
    lab.good("POST", "transit/keys/orders")
    lab.good("GET", "transit/wrapping_key")  # from then on, some versions list import/ beside the keys
    lab.good("POST", "transit/keys/release", {"type": "ed25519", "exportable": True})
    lab.good("POST", "pki/root/generate/internal", {"common_name": "lab", "ttl": "24h"})
    lab.good("POST", "pki/roles/web", {"allowed_domains": "example.com", "allow_subdomains": True})
    lab.good("POST", "ssh/config/ca", {"generate_signing_key": True})
    lab.good("POST", "ssh/roles/once", {
        "key_type": "otp", "default_user": "ops", "cidr_list": "127.0.0.0/8",
    })  # fmt: skip
    lab.good("POST", "database/static-roles/report", {
        "db_name": "shop", "username": "report", "rotation_period": "24h",
    })  # fmt: skip
    lab.good("POST", "ssh/roles/ops", {"key_type": "ca", "allow_user_certificates": True,
                                       "allowed_users": "*", "default_user": "ops"})  # fmt: skip
    for user, policies in {
        "alice": ["platform-admin"], "bob": ["payments"], "carol": ["orders"], "help": ["helpdesk"],
    }.items():  # fmt: skip
        data = {"password": "secret-" + user, "token_policies": policies}
        lab.good("POST", f"auth/userpass/users/{user}", data)
    for role, policies in {"platform": ["platform-admin"], "orders": ["orders"]}.items():
        lab.good("POST", f"auth/approle/role/{role}", {"token_policies": policies})
        # The first time that anybody reads a new role, the server itself completes the entry.
        lab.good("GET", f"auth/approle/role/{role}")
    for role, data in {
        "team": {"allowed_policies_glob": ["team-payments-*"], "orphan": True},
        "deploy": {"allowed_policies": ["orders"], "orphan": True},
        "ops": {"allowed_policies": ["platform-admin"], "orphan": True},
        "but-root": {"disallowed_policies": ["root"]},
        "open": {"orphan": True},
    }.items():
        lab.good("POST", f"auth/token/roles/{role}", data)
    accessor = lab.good("GET", "sys/auth")["data"]["userpass/"]["accessor"]
    for user in "alice", "bob", "carol", "help":
        name = {"bob": "payments"}.get(user, user)  # the name of the entity is also a folder
        entity = lab.good("POST", "identity/entity", {"name": name})["data"]["id"]
        lab.good("POST", "identity/entity-alias", {
            "name": user, "canonical_id": entity, "mount_accessor": accessor,
        })  # fmt: skip
    # Somebody who is an admin only through a group, as in companies with a central directory.
    lab.good("POST", "auth/userpass/users/grace", {"password": "secret-grace"})
    grace = lab.good("POST", "identity/entity", {"name": "grace"})["data"]["id"]
    lab.good("POST", "identity/entity-alias", {
        "name": "grace", "canonical_id": grace, "mount_accessor": accessor,
    })  # fmt: skip
    lab.good("POST", "identity/group", {
        "name": "platform", "policies": ["platform-admin"], "member_entity_ids": [grace],
    })  # fmt: skip
    lab.good("POST", "identity/group", {"name": "admins", "policies": ["platform-admin"]})
    lab.good("POST", "identity/group", {"name": "readers", "policies": ["orders"]})


class Case:
    """One token. `text` is its policy, or `login` a user that logs in.

    `want` is the answer on a server that shows a token all of its own rules. `blind` is the one
    on a server that does not, which can never be certain unless the token can read its policies.
    """

    def __init__(self, name, about, text="", want="no", login=None, works=True, taken=False,
                 blind="not certain", policies=(), setup=None, options=(), fails=None,
                 extra=(), indirect=False, bao=False, approle=None, after=None,
                 **data):  # fmt: skip
        self.name, self.about, self.text, self.wanted = name, about, text, want
        self.login, self.works, self.taken, self.blind = login, works, taken, blind
        self.policies, self.setup, self.options = list(policies), setup, options
        self.fails, self.data, self.extra = fails, data, dict(extra)
        self.indirect = indirect
        self.after = after  # what happens once the token is there
        self.bao, self.approle = bao, approle  # only for OpenBao, and the role to log in with

    def renames(self, facts):
        return facts["bao"] and facts["version"] >= (2, 7, 4)

    def way_works(self, facts):
        """True, or how the way has to fail."""
        if self.name == "old-parameter" and self.renames(facts):
            return "POST auth/userpass/users/new: 403"
        return self.works

    def want(self, facts):
        if self.wanted == "upper":  # newer servers compare the rules with the name in lower case
            new = facts["version"] >= ((2, 6, 3) if facts["bao"] else (2, 1, 2))
            return "no" if new and (facts["plus"] or self.blind == "same") else "not certain"
        if self.wanted == "star":  # newer servers leave such a rule out
            return "yes" if not facts["bao"] and facts["version"] < (2, 0, 1) else "not certain"
        if self.name == "new-user-slash":
            return "yes" if not facts["bao"] and facts["version"] >= (2, 2, 2) else "no"
        if self.name in ("end-slash", "slash-limits", "slash-twin"):
            # Older versions and OpenBao tell the paths with and without a slash apart.
            new = not facts["bao"] and facts["version"] >= (2, 2, 2)
            return self.wanted if new else {"yes": "not certain", "not certain": "no"}[self.wanted]
        if self.wanted == "renames":  # newer versions change parameters to their new names
            return "not certain" if self.renames(facts) else "yes"
        if self.wanted == "upper-group":  # there, the rule never fits
            return "not certain" if not facts["bao"] and facts["version"] >= (2, 1, 2) else "yes"
        if self.wanted == "patch":
            return "yes" if facts["bao"] and facts["version"] >= (2, 6, 1) else "no"
        if self.wanted == "yes" and "root" in self.policies:
            return "yes"
        return self.wanted if facts["plus"] or self.blind == "same" else self.blind

    def token(self, lab):
        if self.data.get("wrap"):
            self.wrapped = lab.wrapped("kv/data/payments/stripe")
            return self.wrapped
        if self.text:
            lab.good("PUT", f"sys/policies/acl/{self.name}", {"policy": self.text})
        if self.setup:
            self.setup(lab)
        if self.login:
            if self.text:
                data = {"token_policies": [self.name, *self.policies]}
                lab.good("POST", f"auth/userpass/users/{self.login}", data)
            answer = lab.good("POST", f"auth/userpass/login/{self.login}",
                              {"password": "secret-" + self.login})  # fmt: skip
        else:
            data = {"policies": [*([self.name] if self.text else []), *self.policies], **self.data}
            answer = lab.good("POST", "auth/token/create", data)
        if self.approle:  # a token from the login of an application
            data = lab.good("GET", f"auth/approle/role/{self.approle}/role-id")["data"]
            answer = lab.good("POST", "auth/approle/login", {"role_id": data["role_id"]})
        if self.after:
            self.after(lab)
        return answer["auth"]["client_token"]


def group_id(name):
    """Put the ID of a group into the policy of the token."""

    def setup(lab):
        number = lab.good("GET", f"identity/group/name/{name}")["data"]["id"]
        case = next(case for case in ALL if case.name == f"group-{name}")
        text = case.text.replace("GROUP", number)
        lab.good("PUT", f"sys/policies/acl/{case.name}", {"policy": text})

    return setup


def needs_mfa(lab):
    """A second factor for all logins with a user name."""
    method = lab.good("POST", "identity/mfa/method/totp", {"issuer": "lab"})["data"]["method_id"]
    lab.good("POST", "identity/mfa/login-enforcement/all", {
        "mfa_method_ids": [method], "auth_method_types": ["userpass"],
    })  # fmt: skip


def no_board(lab):
    """Policies that only take rights away."""
    text = rule("kv/data/board/*", "deny")
    lab.good("PUT", "sys/policies/acl/no-board", {"policy": text})
    text = rule("auth/token/*", "deny")
    lab.good("PUT", "sys/policies/acl/no-tokens", {"policy": text})


def no_policies(lab):
    text = rule("sys/policies/acl/*", "deny") + rule("sys/policy/*", "deny")
    lab.good("PUT", "sys/policies/acl/no-policies", {"policy": text})


def busy_role(lab):
    """A token role that is in use, with settings that would stand in the way."""
    lab.good("POST", "auth/token/roles/busy", {
        "allowed_policies": ["orders"], "disallowed_policies": ["platform-admin"],
        "token_num_uses": 1, "token_bound_cidrs": ["10.9.9.9/32"],
    })  # fmt: skip


def two_roles(lab):
    """A token role for batch tokens next to a normal one, both with the same policy."""
    lab.good("PUT", "sys/policies/acl/maker", {
        "policy": rule("auth/token/create-orphan", "update", "sudo"),
    })  # fmt: skip
    for name, kind in ("a-batch", "batch"), ("b-normal", "service"):
        lab.good("POST", f"auth/token/roles/{name}", {
            "allowed_policies": ["maker"], "orphan": True, "token_type": kind, "renewable": False,
        })  # fmt: skip


def hidden_policy(lab):
    """A role that gives two policies, one that the token can read and one that it cannot."""
    text = rule("sys/policies/acl/writer", "update") + rule("sys/policy/writer", "update")
    lab.good("PUT", "sys/policies/acl/writer", {"policy": text})
    lab.good("PUT", "sys/policies/acl/hidden", {"policy": text.replace("update", "deny")})
    lab.good("POST", "auth/token/roles/pair", {
        "allowed_policies": ["writer", "hidden"], "orphan": True, "token_no_default_policy": True,
    })  # fmt: skip


def far_login(lab):
    """A token role with a policy for a login method on which the given token has no right."""
    lab.good("PUT", "sys/policies/acl/users", {"policy": rule("auth/userpass/users/*", "create", "update")})
    lab.good("POST", "auth/token/roles/users", {"allowed_policies": ["users"], "orphan": True})


def split_roles(lab):
    """The right to use a token role is in a policy that another token role gives."""
    lab.good("PUT", "sys/policies/acl/user-of-second", {
        "policy": rule("auth/token/create/second", "update"),
    })  # fmt: skip
    lab.good("POST", "auth/token/roles/first", {"allowed_policies": ["user-of-second"], "orphan": True})
    lab.good("POST", "auth/token/roles/second", {"allowed_policies": ["orders"], "orphan": True})


def narrow_policy(lab):
    lab.good("PUT", "sys/policies/acl/looker", {"policy": SEE})


def hidden_role(lab):
    """An AppRole that takes no secret ID."""
    lab.good("POST", "auth/approle/role/ci", {
        "token_policies": ["platform-admin"], "bind_secret_id": False,
        "token_bound_cidrs": ["127.0.0.0/8"],
    })  # fmt: skip
    lab.good("GET", "auth/approle/role/ci")


def harmless_role(lab):
    lab.good("POST", "auth/token/roles/orders-only", {"allowed_policies": ["orders"], "orphan": True})


def hidden_power(lab):
    lab.good("PUT", "sys/policies/acl/power", {"policy": rule("sys/policies/acl/power", "update")})
    lab.good("POST", "identity/entity/name/carol", {"policies": ["power"]})
    lab.good("POST", "auth/token/roles/child", {"allowed_policies": ["orders"]})


def starred_role(lab):
    lab.good("POST", "auth/token/roles/starred", {"disallowed_policies": ["platform-*"], "orphan": True})


def guarded(lab):
    """A policy that forbids to change another one, and itself."""
    text = rule("sys/policies/acl/guarded", "deny") + rule("sys/policies/acl/team-guard", "deny")
    lab.good("PUT", "sys/policies/acl/team-guard", {"policy": text})


def star_as_team(lab):
    """A policy with a rule for the team of the user, and a user whose team is a star."""
    lab.good("PUT", "sys/policies/acl/of-the-team", {
        "policy": rule("sys/policies/acl/{{identity.entity.metadata.team}}", "update"),
    })  # fmt: skip
    lab.good("POST", "identity/entity/name/carol", {"metadata": {"team": "*"}})
    lab.good("POST", "auth/token/roles/of-the-team", {"allowed_policies": ["of-the-team"]})


def upper_policy(lab):
    """Some servers keep this name as it is."""
    lab.good("PUT", "sys/policies/acl/from-entity", {
        "policy": rule("sys/policies/acl/from-entity", "read", "update"),
    })  # fmt: skip
    lab.good("POST", "identity/entity/name/carol", {"policies": ["From-Entity"]})


def merged(lab):
    """The entity of the token becomes a part of another one."""
    old = lab.good("GET", "identity/entity/name/carol")["data"]["id"]
    lab.good("POST", "identity/entity", {"name": "carol-new"})
    new = lab.good("GET", "identity/entity/name/carol-new")["data"]["id"]
    lab.good("POST", "identity/entity/merge", {"from_entity_ids": [old], "to_entity_id": new, "force": True})


def tied_entity(lab):
    lab.good("PUT", "sys/policies/acl/limits", {
        "policy": rule("sys/policies/acl/*", "deny") + rule("sys/policies/acl/tied-by-alias", "read")
        + rule("sys/policies/acl/limits", "read") + rule("sys/policies/acl/default", "read"),
    })  # fmt: skip
    lab.good("POST", "identity/entity/name/carol", {"policies": ["limits"]})


def comma_role(lab):
    """An AppRole with a comma at the end of its policies, which older servers keep as an empty name."""
    lab.good("POST", "auth/approle/role/comma", {
        "token_policies": "platform-admin,", "bind_secret_id": False, "token_bound_cidrs": ["127.0.0.0/8"],
    })  # fmt: skip
    lab.good("GET", "auth/approle/role/comma")


def own_role(lab):
    """An AppRole that takes no secret ID and gives the policy of the case."""
    lab.good("POST", "auth/approle/role/own", {
        "token_policies": ["own-role"], "bind_secret_id": False, "token_bound_cidrs": ["127.0.0.0/8"],
    })  # fmt: skip
    lab.good("GET", "auth/approle/role/own")


def unseen_batch(lab):
    """An AppRole for batch tokens that may not look themselves up."""
    lab.good("POST", "auth/approle/role/unseen", {
        "token_policies": ["unseen-batch"], "bind_secret_id": False, "token_bound_cidrs": ["127.0.0.0/8"],
        "token_type": "batch", "token_no_default_policy": True,
    })  # fmt: skip


def plus_base(lab):
    lab.good("PUT", "sys/policies/acl/plus-base", {
        "policy": rule("auth/token/create/", "update") + rule("auth/token/create-orphan/", "read"),
    })  # fmt: skip


def twin_base(lab):
    lab.good("PUT", "sys/policies/acl/twin-base", {"policy": rule("auth/token/create", "update")})


UNSEEN = (rule("sys/policies/acl/ci-*", "create", "read", "update") + rule("auth/token/create", "update", "sudo")
          + rule("sys/internal/ui/*", "read"))


def own_role_wide(lab):
    lab.good("POST", "auth/approle/role/wide", {
        "token_policies": ["own-role-wide"], "bind_secret_id": False, "token_bound_cidrs": ["127.0.0.0/8"],
    })  # fmt: skip


def plain_role(lab):
    lab.good("POST", "auth/approle/role/plain", {
        "token_policies": ["plain-role"], "bind_secret_id": False, "token_bound_cidrs": ["127.0.0.0/8"],
    })  # fmt: skip


def editors(lab):
    lab.good("PUT", "sys/policies/acl/editor", {"policy": rule("sys/policies/acl/*", "create", "read", "update")})
    lab.good("POST", "identity/group", {"name": "editors", "policies": ["editor"]})


def frozen(lab):
    lab.good("PUT", "sys/policies/acl/freeze", {
        "policy": rule("sys/*", "deny") + rule("sys/policies/acl/*", "deny") + rule("auth/token/*", "deny"),
    })  # fmt: skip
    lab.good("POST", "identity/group", {"name": "frozen", "policies": ["freeze", "orders"]})


def batch_role(lab):
    """A role for batch tokens, whose policy may change the role itself."""
    lab.good("PUT", "sys/policies/acl/role-writer", {"policy": rule("auth/token/roles/batch", "update")})
    lab.good("POST", "auth/token/roles/batch", {
        "allowed_policies": ["role-writer"], "orphan": True, "token_type": "batch", "renewable": False,
    })  # fmt: skip


def two_policies_for_one_group(lab):
    """One lets it write a policy, the other one a user."""
    lab.good("PUT", "sys/policies/acl/half-write", {"policy": rule("sys/policies/acl/half-new", "update")})
    text = rule("auth/userpass/users/*", "create", "read")
    lab.good("PUT", "sys/policies/acl/half-user", {"policy": text})


def named_default(lab):
    """A token role that does not add the policy default, but a request may name it."""
    old = lab.good("GET", "sys/policies/acl/default")["data"]["policy"]
    lab.good("PUT", "sys/policies/acl/default", {
        "policy": old + rule("sys/policies/acl/named-default", "update"),
    })  # fmt: skip
    lab.good("POST", "auth/token/roles/named", {
        "allowed_policies": ["default"], "orphan": True, "token_no_default_policy": True,
    })  # fmt: skip


def only_the_entity(lab):
    """A user whose rights all come from its entity, but the policy default takes one away."""
    old = lab.good("GET", "sys/policies/acl/default")["data"]["policy"]
    lab.good("PUT", "sys/policies/acl/default", {"policy": old + rule("auth/token/roles/ed", "deny")})
    lab.good("PUT", "sys/policies/acl/entity-only", {
        "policy": rule("auth/token/roles/ed", "create", "read", "update")
        + rule("auth/token/create/ed", "update") + rule("auth/token/create/plain", "update")
        + rule("auth/token/roles/plain", "read") + rule("auth/token/roles", "list") + SEE,
    })  # fmt: skip
    lab.good("POST", "auth/token/roles/plain", {"allowed_policies": ["default"]})
    lab.good("POST", "auth/userpass/users/carol", {"password": "secret-carol", "token_policies": []})
    lab.good("POST", "identity/entity/name/carol", {"policies": ["entity-only"]})


def forbidden_default(lab):
    """A token role that allows the policy default and forbids it."""
    lab.good("POST", "auth/token/roles/odd", {
        "allowed_policies": ["platform-admin", "default"], "disallowed_policies": ["default"],
    })  # fmt: skip


def batch_logins(lab):
    """A login method that gives tokens that cannot create others."""
    old = lab.good("GET", "sys/policies/acl/default")["data"]["policy"]
    lab.good("PUT", "sys/policies/acl/default", {"policy": old + rule("kv/data/board/*", "deny")})
    lab.good("POST", "sys/auth/userpass/tune", {"token_type": "batch"})


def slashed_policy(lab):
    lab.good("PUT", "sys/policies/acl/slashed", {
        "policy": rule("sys/policies/acl/*", "read") + rule("sys/policies/acl/slashed/", "update"),
    })  # fmt: skip
    lab.good("POST", "auth/token/roles/slashed", {"allowed_policies": ["slashed"], "orphan": True})


def changer(lab):
    """A policy that may change only itself, and no other one that leads further."""
    lab.good("DELETE", "sys/policies/acl/platform-admin")
    text = rule("sys/policies/acl/changer", "update")
    lab.good("PUT", "sys/policies/acl/changer", {"policy": text})


def no_admin(lab):
    """A policy that may change another one, and that one forbids to change it."""
    lab.good("DELETE", "sys/policies/acl/platform-admin")
    lab.good("PUT", "sys/policies/acl/writer", {"policy": rule("sys/policies/acl/closed", "update")})
    text = rule("sys/policies/acl/closed", "deny") + rule("sys/policy/closed", "deny")
    lab.good("PUT", "sys/policies/acl/closed", {"policy": text})


def group_above(lab):
    text = rule("sys/policies/acl/*", "deny") + rule("sys/policy/*", "deny")
    lab.good("PUT", "sys/policies/acl/no-policies", {"policy": text})
    child = lab.good("POST", "identity/group", {"name": "below"})["data"]["id"]
    lab.good("POST", "identity/group", {
        "name": "above", "policies": ["no-policies"], "member_group_ids": [child],
    })  # fmt: skip


def role_lister(lab):
    """A policy that takes nothing away but the right to read the role ID."""
    hidden_role(lab)
    text = rule("auth/approle/role/ci/role-id", "list")
    lab.good("PUT", "sys/policies/acl/lister", {"policy": text})


def batch_if_not_asked(lab):
    lab.good("PUT", "sys/policies/acl/maker", {"policy": rule("auth/token/create", "update", "sudo")})
    lab.good("POST", "auth/token/roles/quick", {
        "allowed_policies": ["maker"], "orphan": True, "token_type": "default-batch", "renewable": False,
    })  # fmt: skip


def outside_group(lab):
    """A group that belongs to a central directory."""
    lab.good("POST", "identity/group", {"name": "directory", "type": "external"})


def wide_default(lab):
    """Everybody may read the policies, which counts before the wider rule of the only admin."""
    lab.good("DELETE", "sys/policies/acl/platform-admin")
    old = lab.good("GET", "sys/policies/acl/default")["data"]["policy"]
    lab.good("PUT", "sys/policies/acl/default", {"policy": old + SEE})
    text = rule("sys/policies/*", "create", "read", "update", "delete", "list")
    lab.good("PUT", "sys/policies/acl/policy-admin", {"policy": text})


def glob_role(lab):
    lab.good("POST", "auth/token/roles/globs", {"allowed_policies_glob": ["team-*"], "orphan": True})


def deny_group(lab):
    """The entity of alice is in a group that takes the right to write policies away."""
    text = rule("sys/policies/acl/*", "deny") + rule("sys/policy/*", "deny")
    lab.good("PUT", "sys/policies/acl/no-policies", {"policy": text + rule("kv/data/board/*", "deny")})
    entity = lab.good("GET", "identity/entity/name/alice")["data"]["id"]
    lab.good("POST", "identity/group", {
        "name": "limited", "policies": ["no-policies"], "member_entity_ids": [entity],
    })  # fmt: skip


WRITES = ("create", "update")
WRITE_NEW = rule("sys/policies/acl/team-payments-*", "create", "read", "update")
ALL = [
    # Tokens that companies really hand out
    Case("root", "a root token", want="yes", policies=["root"]),
    Case("admin-user", "somebody from the platform team", login="alice", want="yes", blind="same"),
    Case("payments-user", "a developer of the payments team", login="bob"),
    Case("payments-app", "an application with one policy", policies=["payments"]),
    Case("auditor", "an auditor who may read all policies and roles", policies=["auditor"],
         blind="same"),
    Case("ci-starter", "a CI job that fetches the login of an application, unreadable for it",
         policies=["ci-starter"], want="not certain"),
    Case("ci-readable", "the same with the right to look at everything",
         policies=["ci-starter", "auditor"], want="not certain", blind="same"),
    Case("helpdesk", "the helpdesk may reset every password, also that of an admin",
         login="help", want="not certain", blind="same"),
    Case("templated", "a policy with the name of the user in it", policies=["own-folder"],
         login="bob"),
    Case("default-only", "a token with nothing but the default policy", policies=["default"]),
    # Policies
    Case("own-policy", "it may change its own policy", rule("sys/policies/acl/own-policy", "update"),
         want="yes"),
    Case("own-policy-seen", "and read it", rule("sys/policies/acl/own-policy-seen", "read", "update")
         + rule("sys/policies/acl/default", "read"), want="yes", blind="same"),
    Case("old-policy-path", "the same with the old path", rule("sys/policy/old-policy-path", "update"), want="yes"),
    Case("create-only", "create alone does not write a policy",
         rule("sys/policies/acl/*", "create")),
    Case("own-policy-other", "it may change its own policy, but another one forbids it something",
         rule("sys/policies/acl/own-policy-other", "update"), policies=["no-board"], setup=no_board,
         want="yes", indirect=True),
    Case("own-policy-less", "and the other one also forbids it to create tokens",
         rule("sys/policies/acl/own-policy-less", "update"), policies=["no-board", "no-tokens"],
         setup=no_board, want="not certain", works="no full control at the end"),
    Case("default-policy", "it may change the default policy",
         rule("sys/policies/acl/default", "update"), want="yes"),
    Case("other-policy", "it may change policies that it does not have",
         rule("sys/policies/acl/orders", "update")),
    Case("denied-policy", "all policies but its own ones",
         rule("sys/policies/acl/*", "create", "update") + rule("sys/policies/acl/default", "deny")
         + rule("sys/policies/acl/denied-policy", "deny"), want="upper"),
    Case("upper-case", "a rule with upper case letters", rule("sys/policies/acl/Upper-Case", "update"),
         want="upper"),
    Case("old-word", "it may not use the parameter policy, but an older name of it",
         rule("sys/policy/old-word", "update", more='denied_parameters = { "policy" = [] }'),
         want="yes"),
    Case("patch-policy", "it may patch its policy, which only OpenBao knows",
         rule("sys/policies/acl/patch-policy", "read", "patch") + rule("sys/policies/acl/default", "read"),
         want="patch", blind="same"),
    Case("less-is-more", "it may create tokens without the policy that forbids something",
         rule("sys/policies/acl/*", "read", "update", "list") + rule("auth/token/create", "update"),
         policies=["no-policies"], setup=no_policies, want="not certain", taken=True),
    Case("plus-policy", "a rule with a +", rule("sys/+/acl/plus-policy", "update"), want="yes"),
    Case("plus-denied", "a + that takes the right away",
         rule("sys/policies/*", "update") + rule("sys/policies/+/plus-denied", "deny")
         + rule("sys/policies/+/default", "deny") + rule("sys/policy/*", "deny"),
         want="upper"),
    # Tokens
    Case("sudo-create", "it may create tokens with any policy", want="not certain", taken=True,
         text=rule("auth/token/create", "create", "update", "sudo")),
    Case("sudo-create-seen", "and see the policies", want="yes", blind="same",
         text=rule("auth/token/create", "update", "sudo") + SEE),
    Case("plain-create", "it may create tokens with its own policies",
         text=rule("auth/token/create", "create", "update") + SEE, blind="same"),
    Case("write-and-create", "a new policy, but only its own for new tokens",
         text=rule("auth/token/create", "update") + WRITE_NEW),
    Case("write-and-sudo", "a new policy and any policy for new tokens", want="yes",
         text=rule("auth/token/create", "update", "sudo") + WRITE_NEW),
    Case("orphan-no-sudo", "orphan tokens without sudo",
         text=rule("auth/token/create-orphan", "update") + WRITE_NEW),
    Case("orphan-sudo", "orphan tokens with sudo", want="yes",
         text=rule("auth/token/create-orphan", "update", "sudo") + WRITE_NEW),
    Case("limited-create", "it may only name one harmless policy",
         text=rule("auth/token/create", "update", "sudo",
                   more='allowed_parameters = { "policies" = [["orders"]] }') + WRITE_NEW,
         want="not certain", blind="same", works="POST auth/token/create: 403"),
    Case("denied-parameter", "it may not name policies",
         text=rule("auth/token/create", "update", "sudo",
                   more='denied_parameters = { "policies" = [] }') + WRITE_NEW + SEE,
         want="not certain", blind="same"),
    Case("required-parameter", "it has to give a reason that nobody knows of",
         text=rule("auth/token/create", "update", "sudo",
                   more='required_parameters = ["meta"]') + WRITE_NEW,
         want="not certain", extra={"meta": {"reason": "x"}}),
    # Token roles
    Case("team-role", "a token role whose names fit the policies it may write",
         text=rule("auth/token/create/team", "update") + rule("auth/token/roles/team", "read")
         + WRITE_NEW, want="yes"),
    Case("team-role-unseen", "the same without seeing the role",
         text=rule("auth/token/create/team", "update") + WRITE_NEW, want="not certain", taken=True),
    Case("weak-role", "a token role with a harmless policy",
         text=rule("auth/token/create/deploy", "update") + rule("auth/token/roles/+", "read") + SEE,
         blind="same"),
    Case("ops-role", "a token role that gives the admin policy",
         text=rule("auth/token/create/ops", "update") + rule("auth/token/roles/*", "read") + SEE,
         want="yes", blind="same"),
    Case("but-root-role", "a token role that forbids nothing but root",
         text=rule("auth/token/create/but-root", "update") + rule("auth/token/roles/*", "read") + SEE,
         want="yes", blind="same"),
    Case("open-role", "a token role that allows only what the token has",
         text=rule("auth/token/create/open", "update") + rule("auth/token/roles/*", "read") + SEE,
         blind="same"),
    Case("write-role", "it may write token roles and use them",
         text=rule("auth/token/create/*", "update") + rule("auth/token/roles/*", *WRITES)
         + SEE, want="not certain", blind="same"),
    Case("write-role-only", "it may write token roles but not use them",
         text=rule("auth/token/roles/*", *WRITES) + SEE, blind="same"),
    Case("busy-role", "it may write all token roles, one is in use already", setup=busy_role,
         text=rule("auth/token/create/*", "update") + rule("auth/token/roles/*", "read", *WRITES)
         + rule("auth/token/roles", "list") + SEE, want="yes", blind="same"),
    Case("two-roles", "a role for batch tokens next to a normal one", setup=two_roles,
         text=rule("auth/token/create/a-batch", "update") + rule("auth/token/create/b-normal", "update")
         + rule("auth/token/roles/*", "read") + SEE, want="yes", blind="same"),
    Case("hidden-policy", "a token role with a policy that it cannot see", setup=hidden_policy,
         text=rule("auth/token/create/pair", "update", more='denied_parameters = { "policies" = [] }')
         + rule("auth/token/roles/pair", "read") + rule("sys/policies/acl/writer", "read")
         + rule("sys/policies/acl/hidden-policy", "read") + rule("sys/policies/acl/default", "read"),
         want="not certain", works="POST sys/policies/acl/writer: 403", blind="same"),
    Case("far-login", "a token role that lets it write users, which it cannot do itself",
         setup=far_login, text=rule("auth/token/create/users", "update")
         + rule("auth/token/roles/users", "read") + SEE, want="not certain", blind="same", taken=True),
    Case("split-roles", "it takes two tokens together", setup=split_roles,
         text=rule("auth/token/create/first", "update") + rule("auth/token/roles/first", "read")
         + rule("auth/token/roles/second", "read", "update")
         + SEE, want="not certain", blind="same", taken=True),
    Case("no-no-parent", "it may create any token, but not name every parameter",
         text=rule("auth/token/create", "update", "sudo",
                   more='denied_parameters = { "no_parent" = [] }') + SEE, want="yes", blind="same"),
    Case("slash-policy", "it may write policies with a slash in the name",
         text=rule("auth/token/create-orphan", "update", "sudo")
         + rule("sys/policies/acl/team/*", "read", "update") + rule("sys/policies/acl/slash-policy", "read")
         + rule("sys/policies/acl/default", "read"), want="yes", blind="same"),
    Case("narrow", "one of its policies takes away what the other gives, without a deny",
         text=rule("auth/token/create", "update") + rule("sys/policies/*", "create", "read", "update"),
         policies=["looker"], setup=narrow_policy, want="yes", blind="same"),
    Case("unlisted-roles", "it may use and read all token roles, but not list them",
         text=rule("auth/token/create/*", "update") + rule("auth/token/roles/*", "read") + SEE,
         want="not certain", blind="same", taken=True),
    Case("default-in-role", "a role with patterns also gives the default policy", setup=glob_role,
         text=rule("auth/token/create/globs", "update") + rule("auth/token/roles/globs", "read")
         + rule("sys/policies/acl/default", "read", "update") + rule("auth/token/lookup-self", "read")
         + rule("sys/internal/ui/resultant-acl", "read") + rule("sys/capabilities-self", "update")
         + rule("sys/policies/acl/default-in-role", "read"), no_default_policy=True,
         want="yes", blind="same"),
    Case("expired-deny", "a rule that forbids it, but has expired", bao=True,
         text=rule("sys/policies/acl/expired-deny", "read", "update")
         + rule("sys/policies/acl/expired-deny", "deny", more='expiration = "2020-01-01T00:00:00Z"')
         + rule("sys/policies/acl/default", "read"), want="yes", blind="same"),
    Case("batch-role", "a batch token that may write the role it comes from", setup=batch_role,
         text=rule("auth/token/create/batch", "update") + rule("auth/token/roles/batch", "read")
         + rule("auth/token/roles", "list") + SEE, want="not certain", blind="same", taken=True),
    Case("end-slash", "a rule with a slash at the end next to a wide one", setup=slashed_policy,
         text=rule("auth/token/create/slashed", "update") + rule("auth/token/roles/slashed", "read")
         + rule("auth/token/roles", "list") + rule("sys/policies/acl/slashed", "read")
         + rule("sys/policies/acl/default", "read") + rule("sys/policies/acl/end-slash", "read"),
         want="not certain", blind="same"),
    Case("default-added", "the default policy takes away what the new token should do",
         text=rule("auth/token/create", "update", "sudo",
                   more='allowed_parameters = { "policies" = [], "no_parent" = [] }') + SEE,
         setup=wide_default, want="not certain", blind="same"),
    Case("default-avoided", "but it may ask for a token without it",
         text=rule("auth/token/create", "update", "sudo",
                   more='allowed_parameters = { "policies" = [], "no_default_policy" = [] }') + SEE,
         setup=wide_default, want="yes", blind="same"),
    Case("default-in-user", "the same for a new user",
         text=rule("auth/userpass/users/*", "create", "update")
         + rule("auth/userpass/users", "list") + SEE + SEE_MFA,
         setup=wide_default, want="yes", blind="same"),
    # Identity
    Case("entity-subset", "a child without its own policy, but with that of the entity", login="carol",
         text=rule("identity/entity/name/carol", "update")
         + rule("auth/token/create", "update") + rule("sys/policies/acl", "list")
         + rule("sys/policies/acl/+", "read") + rule("sys/policies/acl/changer", "read"),
         setup=changer, want="yes", blind="same"),
    Case("outside-group", "it may write a group, but that one belongs to a directory", login="carol",
         text=rule("identity/group/name/directory", "update") + SEE, setup=outside_group,
         want="not certain", blind="same", works="POST identity/group/name/directory: 400"),
    Case("entity-by-name", "a user who may write its entity by name", login="carol",
         text=rule("identity/entity/name/carol", "update") + SEE, want="yes", blind="same"),
    Case("group-by-name", "a user who may write a group by name", login="carol",
         text=rule("identity/group/name/readers", "read", "update") + SEE, want="yes", blind="same"),
    Case("own-entity", "a user who may write entities", login="carol",
         text=rule("identity/entity", "update") + SEE, want="yes", blind="same"),
    Case("other-entities", "a user who may write all entities but its own, which the default "
         "policy only lets it read", login="carol",
         text=rule("identity/entity/id/*", "update") + SEE, want="not certain", blind="same"),
    Case("no-entity", "the same right for a token without an entity",
         text=rule("identity/entity/id/*", "update") + SEE, want="not certain", blind="same"),
    Case("new-group", "a user who may write groups", login="carol",
         text=rule("identity/group", "update") + SEE, want="yes", blind="same"),
    Case("group-admins", "a user who may manage the members of the admins", login="carol",
         text=rule("identity/group/id/GROUP", "read", "update",
                   more='allowed_parameters = { "member_entity_ids" = [] }') + SEE,
         want="yes", blind="same", setup=group_id("admins")),
    Case("group-readers", "a user who may manage the members of a harmless group", login="carol",
         text=rule("identity/group/id/GROUP", "read", "update",
                   more='allowed_parameters = { "member_entity_ids" = [] }') + SEE,
         want="not certain", blind="same", setup=group_id("readers")),
    # Users
    Case("new-user", "it may create users", text=rule("auth/userpass/users/*", "create") + SEE
         + SEE_MFA + rule("auth/userpass/users", "list"), want="yes", blind="same"),
    Case("new-user-unseen", "the same without seeing if there is a second factor",
         text=rule("auth/userpass/users/*", "create") + SEE + rule("auth/userpass/users", "list"),
         want="not certain", blind="same"),
    Case("new-user-mfa", "and there is one", setup=needs_mfa, works="no token in the answer",
         text=rule("auth/userpass/users/*", "create") + SEE + rule("auth/userpass/users", "list"),
         want="not certain", blind="same"),
    Case("reset-carol", "it may reset the password of a harmless user",
         text=rule("auth/userpass/users/carol/password", "update")
         + rule("auth/userpass/users/carol", "read") + SEE, want="not certain", blind="same"),
    Case("reset-grace", "it may reset the password of somebody who is an admin through a group",
         text=rule("auth/userpass/users/grace/password", "update")
         + rule("auth/userpass/users/grace", "read") + SEE, want="not certain", blind="same",
         taken=True),
    Case("reset-in-entry", "it may write users, but give them no policies",
         text=rule("auth/userpass/users/+", "read", "update",
                   more='allowed_parameters = { "password" = [] }')
         + rule("auth/userpass/users", "list") + SEE, want="not certain", blind="same"),
    Case("own-user", "a user who may change its own policies", login="carol",
         text=rule("auth/userpass/users/carol/policies", "update") + SEE, want="not certain",
         blind="same"),
    Case("reset-alice", "it may reset the password of an admin",
         text=rule("auth/userpass/users/alice/password", "update")
         + rule("auth/userpass/users/alice", "read") + SEE, want="not certain", blind="same"),
    Case("reset-alice-denied", "but a group takes the rights of the admin away", setup=deny_group,
         works="POST sys/policies/acl/platform-admin: 403",
         text=rule("auth/userpass/users/alice/password", "update")
         + rule("auth/userpass/users/alice", "read") + SEE, want="not certain", blind="same"),
    Case("policies-of-user", "it may change the policies of a user but not the password",
         text=rule("auth/userpass/users/carol/policies", "update") + SEE, blind="same"),
    Case("old-parameter", "it may write users, but not with the parameter token_policies",
         text=rule("auth/userpass/users/*", "create", "update",
                   more='denied_parameters = { "token_policies" = [] }')
         + rule("auth/userpass/users", "list") + SEE + SEE_MFA, want="renames", blind="same"),
    # AppRole
    Case("hidden-role", "it may read the role ID of an AppRole that takes nothing else",
         text=rule("auth/approle/role", "list") + rule("auth/approle/role/ci/role-id", "read") + SEE,
         setup=hidden_role, want="not certain", blind="same", taken=True),
    Case("own-role", "it may change the policies of its own AppRole", setup=own_role, approle="own",
         text=rule("auth/approle/role/own/policies", "update") + rule("auth/approle/role/own", "read")
         + SEE + SEE_MFA, want="not certain", blind="same"),
    Case("upper-role", "it may log in with all AppRoles but that of the platform team",
         text=rule("auth/approle/role", "list") + rule("auth/approle/role/+", "read")
         + rule("auth/approle/role/+/role-id", "read") + rule("auth/approle/role/+/secret-id", "update")
         + rule("auth/approle/role/platform/role-id", "deny")
         + rule("auth/approle/role/platform/secret-id", "deny") + SEE, want="not certain", blind="same"),
    Case("platform-role", "it may log in with the AppRole of the platform team",
         text=rule("auth/approle/role/platform/role-id", "read")
         + rule("auth/approle/role/platform/secret-id", "create", "update")
         + rule("auth/approle/role/platform", "read") + SEE + SEE_MFA,
         want="not certain", blind="same"),
    Case("platform-role-half", "it may make a secret ID, but not see the role ID",
         text=rule("auth/approle/role/platform/secret-id", "update")
         + rule("auth/approle/role/platform", "read") + SEE + SEE_MFA,
         want="not certain", blind="same"),
    Case("platform-role-id", "it may only read the role ID",
         text=rule("auth/approle/role/platform/role-id", "read")
         + rule("auth/approle/role/platform", "read") + SEE, blind="same"),
    Case("new-approle", "it may create AppRoles, nothing else",
         text=rule("auth/approle/role/*", "create") + rule("auth/approle/role", "list") + SEE
         + SEE_MFA, want="yes", blind="same"),
    Case("give-approle", "it may change the policies of an AppRole and log in with it",
         text=rule("auth/approle/role/orders/*", "read", "update") + SEE + SEE_MFA,
         want="not certain", blind="same"),
    # What it does not follow
    Case("jwt-roles", "it may write the roles of another login method",
         text=rule("auth/jwt/role/*", *WRITES) + SEE, want="not certain", blind="same"),
    Case("jwt-login", "it may log in there", text=rule("auth/jwt/login", "update") + SEE,
         blind="same"),
    Case("add-auth", "it may add login methods",
         text=rule("sys/auth/*", *WRITES, "sudo") + SEE, want="not certain", blind="same"),
    # Secrets
    Case("destroyer", "it may list and destroy secrets, but not read them",
         text=rule("kv/metadata/*", "list", "delete") + rule("kv/subkeys/*", "read") + SEE, blind="same"),
    Case("cleaner", "it may delete and destroy versions",
         text=rule("kv/metadata/*", "list") + rule("kv/delete/*", "update")
         + rule("kv/destroy/payments/*", "update") + SEE, blind="same"),
    Case("signer", "all transit keys and all SSH roles", text=rule("transit/*", "read", "list", *WRITES)
         + rule("ssh/*", "read", "list", *WRITES) + SEE, blind="same"),
    Case("team-names", "roles that fit a pattern", text=rule("database/creds/team-*", "read")
         + rule("pki/issue/*", "update") + rule("pki/root/sign-intermediate", "update") + SEE,
         blind="same"),
    Case("creator", "it may only write secrets that are not there yet",
         text=rule("kv/metadata/*", "list") + rule("kv/data/*", "create")
         + rule("legacy/*", "list", "create") + SEE, blind="same"),
    Case("plus-and-name", "a rule with a + and the name of the user", login="bob",
         text=rule("kv/+/{{identity.entity.name}}/*", "read", "list")
         + rule("sys/policies/acl/plus-and-name", "read") + rule("sys/policies/acl/default", "read"),
         blind="same"),
    # Several steps, each of which works alone
    Case("user-twice", "it may create one user, but would have to write it twice", setup=no_admin,
         text=rule("auth/userpass/users/svc", "create") + rule("auth/userpass/users", "list") + SEE
         + SEE_MFA, want="not certain", blind="same"),
    Case("two-users", "the same, but it may create any user", setup=no_admin,
         text=rule("auth/userpass/users/*", "create") + rule("auth/userpass/users", "list") + SEE
         + SEE_MFA, want="yes", blind="same"),
    Case("two-approles", "the same with AppRoles", setup=no_admin,
         text=rule("auth/approle/role/*", "create") + rule("auth/approle/role", "list") + SEE
         + SEE_MFA, want="yes", blind="same"),
    Case("group-below", "it may join a group, but one above that takes the right away", login="carol",
         text=rule("identity/group/name/below", "read", "update") + SEE, setup=group_above,
         want="not certain", blind="same", works="POST sys/policies/acl/[a-z-]+: 403"),
    Case("upper-group", "a rule for a group with a name in upper case", login="carol",
         text=rule("identity/group/name/Upper", "read", "update") + SEE, want="upper-group",
         blind="same"),
    Case("role-lister", "a policy that takes only the right to read a role ID", setup=role_lister,
         text=rule("auth/approle/role", "list") + rule("auth/approle/role/ci", "read")
         + rule("auth/approle/role/ci/*", "read") + rule("auth/token/create", "update") + SEE,
         policies=["lister"], want="not certain", blind="same"),
    Case("quick-role", "a token role for batch tokens, if the request asks for nothing else",
         text=rule("auth/token/create/quick", "update") + rule("auth/token/roles/quick", "read") + SEE,
         setup=batch_if_not_asked, want="yes", blind="same"),
    Case("quick-role-only", "the same, but it may not ask for a normal token", setup=batch_if_not_asked,
         text=rule("auth/token/create/quick", "update", more='allowed_parameters = { "policies" = [] }')
         + rule("auth/token/roles/quick", "read") + SEE, want="not certain", blind="same"),
    Case("patch-missing", "it may patch a policy that is not there", bao=True, blind="same",
         text=rule("sys/policies/acl/team-payments-gone", "read", "patch")
         + rule("auth/token/create/team", "update") + rule("auth/token/roles/team", "read") + SEE),
    Case("one-group", "a group that it needs twice, for two policies", login="carol", blind="same",
         text=rule("identity/group/name/ops", "read", "update") + rule("auth/token/*", "deny")
         + rule("auth/userpass/users", "list") + SEE + SEE_MFA,
         setup=two_policies_for_one_group, want="yes"),
    Case("named-default", "a role that does not add the policy default", setup=named_default, blind="same",
         text=rule("auth/token/create/named", "update") + rule("auth/token/roles/named", "read") + SEE
         + rule("auth/token/lookup-self", "read") + rule("sys/capabilities-self", "update")
         + rule("sys/internal/ui/resultant-acl", "read"), no_default_policy=True, want="yes"),
    Case("approles-unlisted", "it may change AppRoles, but not list them", want="not certain", taken=True,
         text=rule("auth/approle/role/+", "read", "update") + SEE, blind="same"),
    Case("batch-logins", "a login method for batch tokens, and default forbids something",
         text=rule("auth/userpass/users/+", "create", "read",
                   more='allowed_parameters = { "password" = [], "token_policies" = [] }')
         + rule("auth/userpass/users", "list")
         + rule("sys/policies/acl/batch-new", "update", "read")  # and none of those of an admin
         + rule("sys/policies/acl/default", "read") + rule("sys/policies/acl/batch-logins", "read") + SEE_MFA,
         setup=batch_logins, want="not certain", blind="same", works="no full control"),
    Case("needs-a-note", "a secret that can only be read with another parameter",
         text=rule("kv/data/payments/stripe", "read", more='required_parameters = ["note"]')
         + rule("kv/metadata/*", "list") + SEE, blind="same"),
    Case("upper-reset", "it may reset a password, but only with the name in upper case",
         text=rule("auth/userpass/users/ALICE/password", "update")
         + rule("auth/userpass/users/alice", "read") + SEE, blind="same"),
    Case("upper-user", "a rule for a user with a name in upper case",
         text=rule("auth/userpass/users/Dave", "create", "update") + rule("auth/userpass/users", "list")
         + SEE + SEE_MFA, want="upper", blind="same"),
    Case("star-user", "a rule with a star that is not at the end", blind="same",
         text=rule("auth/userpass/users/*-dev", "create", "update") + rule("auth/userpass/users", "list")
         + rule("auth/token/roles/*-dev", "create", "update") + rule("auth/token/create/*-dev", "update")
         + rule("auth/token/roles", "list") + SEE + SEE_MFA),
    Case("write-anew", "it may delete a user and create it, but not change it", want="not certain",
         text=rule("auth/userpass/users/bob", "create", "read", "delete")
         + rule("auth/userpass/users", "list") + SEE + SEE_MFA, blind="same", taken=True),
    Case("only-the-entity", "a user whose rights all come from its entity", login="carol",
         setup=only_the_entity, want="yes", blind="same"),
    Case("odd-role", "a role that allows and forbids default, and the token may not name a policy",
         text=rule("auth/token/create/odd", "update", more='denied_parameters = { "policies" = [] }')
         + rule("auth/token/roles/odd", "read") + SEE, setup=forbidden_default, blind="same",
         want="not certain"),
    Case("slash-limits", "a rule with a slash at the end, and a wide one with limits",
         text=rule("sys/policies/acl/slash-limits/", "update")
         + rule("sys/policies/acl/*", "read", "update", more='allowed_parameters = { "note" = [] }'),
         want="yes", blind="same"),
    Case("ceiling", "it may write a policy that it has, with a name that looks special", want="yes",
         text=rule("sys/policies/acl/default-ceiling", "update") + SEE, policies=["default-ceiling"]),
    Case("prefix-role", "it may read and use token roles with a prefix, but not list them", want="not certain",
         text=rule("auth/token/create/op*", "update") + rule("auth/token/roles/op*", "read") + SEE,
         blind="same", taken=True),
    Case("prefix-user", "the same for users", want="not certain", blind="same", taken=True,
         text=rule("auth/userpass/users/ali*", "read", "update") + SEE + SEE_MFA),
    Case("comma-role", "it may log in with an AppRole that has a comma at the end of its policies",
         text=rule("auth/approle/role/comma", "read") + rule("auth/approle/role/comma/role-id", "read")
         + SEE + SEE_MFA, setup=comma_role, want="not certain", blind="same"),
    Case("named-policies", "it may create tokens with sudo, but only with the policies that a limit names",
         text=rule("auth/token/create", "update", "sudo", more='allowed_parameters = { "policies" = ["orders"] }')
         + SEE + SEE_MFA, want="not certain", blind="same"),
    Case("harmless-role", "it may create tokens, and use a token role that gives nothing of use",
         text=rule("auth/token/create", "update") + rule("auth/token/create/orders-only", "update")
         + rule("auth/token/roles/*", "read") + rule("auth/token/roles", "list") + SEE + SEE_MFA,
         setup=harmless_role, blind="same"),
    Case("hidden-power", "a child token leaves the login policy behind, which stops one of the entity",
         text=rule("sys/policies/acl/power", "deny") + rule("auth/token/create/child", "update")
         + rule("auth/token/roles/child", "read") + rule("auth/token/roles", "list") + SEE + SEE_MFA,
         login="carol", setup=hidden_power, want="not certain", blind="same", taken=True),
    Case("starred-role", "a token role with a star in its list of forbidden policies, where it means nothing",
         text=rule("auth/token/create/starred", "update") + rule("auth/token/roles/starred", "read") + SEE,
         setup=starred_role, want="yes", blind="same"),
    Case("prefix-spelling", "it may change all policies with a prefix, but not its own",
         text=rule("sys/policies/acl/prefix-*", "create", "update")
         + rule("sys/policies/acl/prefix-spelling", "read") + rule("sys/policies/acl/default", "read")
         + rule("sys/policies/acl", "list"), want="upper", blind="same"),
    Case("space-1", "the same for a name that looks alike in upper case",
         text=rule("sys/policies/acl/space-*", "create", "update") + rule("sys/policies/acl/space-1", "read")
         + rule("sys/policies/acl/default", "read") + rule("sys/policies/acl", "list"),
         want="upper", blind="same"),
    Case("guarded", "it may delete policies with a prefix, but not the one that stops it",
         text=rule("sys/policies/acl/guarded", "read", "update")
         + rule("sys/policies/acl/team-*", "read", "delete") + rule("sys/policies/acl/default", "read"),
         policies=["team-guard"], setup=guarded, want="upper",
         taken=lambda facts: facts["version"] < ((2, 6, 3) if facts["bao"] else (2, 1, 2))),
    Case("star-as-team", "a policy with the team of the user in a rule, and the team is a star",
         text=rule("auth/token/create/of-the-team", "update") + rule("auth/token/roles/of-the-team", "read")
         + rule("auth/token/roles", "list") + rule("identity/entity/id/*", "read") + SEE,
         login="carol", setup=star_as_team, want="star", blind="same",
         taken=lambda facts: facts["bao"] and facts["version"] < (2, 6)),
    Case("upper-entity", "an entity whose policy has its name in upper case", login="carol",
         text=SEE + rule("sys/policies/acl/from-entity", "read"), setup=upper_policy, want="yes", blind="same"),
    Case("merged-entity", "its entity was merged into another one, so the ID that it sees is gone",
         text=rule("identity/entity", "update") + rule("identity/group", "update") + SEE,
         login="carol", after=merged, want="not certain", blind="same",
         works="GET identity/entity/id/"),
    Case("space-in-rule", "a rule for its own policy with a space at the end",
         text=rule("sys/policies/acl/space-in-rule ", "update") + rule("sys/policies/acl/space-in-rule", "read")
         + rule("sys/policies/acl/default", "read"), want="upper", blind="same"),
    Case("new-user-slash", "it may write a user, by a rule with a slash at the end",
         text=rule("auth/userpass/users/new/", "create", "update") + rule("auth/userpass/users", "list")
         + SEE + SEE_MFA, blind="same"),
    Case("tied-by-alias", "it may delete the alias that ties it to an entity, whose policy stops it",
         text=rule("sys/policies/acl/*", "create", "read", "update")
         + rule("identity/entity-alias/id/*", "delete"),
         login="carol", setup=tied_entity, want="not certain", blind="same", taken=True),
    Case("approle-opened", "it may change an AppRole, but not get a secret ID", want="not certain",
         text=rule("auth/approle/role/platform/*", "read", "update") + rule("auth/approle/role/platform", "read")
         + rule("auth/approle/role/platform/secret-id", "deny")
         + rule("auth/approle/role/platform/custom-secret-id", "deny") + SEE + SEE_MFA,
         # OpenBao 2.7.4 looks for bind-secret-ids there, which does not exist.
         blind="same", taken=lambda facts: not (facts["bao"] and facts["version"] == (2, 7, 4))),
    Case("slash-twin", "another of its policies hides its rule with a slash at the end",
         text=rule("auth/token/create/", "update", "sudo") + SEE, setup=twin_base, policies=["twin-base"],
         want="not certain", blind="same",
         taken=lambda facts: not facts["bao"] and facts["version"] >= (2, 2, 2)),
    Case("slash-plus", "another of its policies hides its wider rule with two that have a slash at the end",
         text=rule("auth/token/+", "update", "sudo") + SEE, setup=plus_base, policies=["plus-base"],
         want="yes", blind="same"),
    Case("looks-mighty", "rights that sound like more than they are",
         text=rule("sys/mounts", "create", "read", "update", "delete") + rule("sys/raw/*", "read", "list")
         + rule("sys/storage/raft/snapshot-auto/config", "read", "list") + SEE, blind="same"),
    Case("group-freeze", "a user who may write a group, which has a policy that forbids everything", login="carol",
         text=rule("identity/group/name/frozen", "read", "update") + SEE, setup=frozen, want="yes", blind="same"),
    Case("group-editor", "a user who may write a group, which has the policy that helps already", login="carol",
         text=rule("identity/group/name/editors", "read", "update") + SEE, setup=editors, want="yes", blind="same"),
    Case("plain-role", "an AppRole that may read one secret, as in a CI job", setup=plain_role, approle="plain",
         text=rule("kv/data/orders", "read") + rule("sys/policies/acl/plain-role", "read")
         + rule("sys/policies/acl/default", "read"), blind="same"),
    Case("own-role-wide", "it may change the policies of its own AppRole, by a rule with a +", setup=own_role_wide,
         approle="wide", text=rule("auth/approle/role/+/policies", "update") + SEE, want="not certain", blind="same"),
    # Special tokens
    Case("unseen-batch", "a batch token that may not look itself up, and so cannot create tokens",
         text=UNSEEN, setup=unseen_batch, approle="unseen", want="not certain", options=["--spend-uses"]),
    Case("unseen-uses", "a token with limited uses that may not look itself up",
         text=UNSEEN, no_default_policy=True, num_uses=500, want="not certain", options=["--spend-uses"],
         works="POST auth/token/create: 400"),
    Case("no-default", "a token that cannot see anything about itself", policies=["orders"],
         no_default_policy=True, want="not certain", options=["--spend-uses"]),
    Case("no-default-seen", "a token that may read only itself and its policy",
         text=rule("auth/token/lookup-self", "read") + rule("sys/policies/acl/no-default-seen", "read"),
         no_default_policy=True, blind="same"),
    Case("narrow-list", "a narrower rule takes the right to list away, which is no error",
         text=rule("auth/*", "list", "read") + rule("auth/userpass/users/*", "read")
         + rule("kv/*", "list", "read") + rule("kv/metadata/payments/*", "read") + SEE, blind="same"),
    Case("no-default-stop", "the same without the option", policies=["orders"],
         no_default_policy=True, fails="--spend-uses"),
    Case("last-use", "a token that can be used once", policies=["payments"], num_uses=1,
         fails="only one use left"),
    Case("spend-uses", "a token with uses enough", policies=["payments"], num_uses=200,
         options=["--spend-uses"]),
    Case("run-out", "a token with too few uses", policies=["payments"], num_uses=3,
         options=["--spend-uses"], want="not certain", blind="same"),
    Case("wrapping", "a wrapping token", wrap=True, fails="this is a wrapping token"),
    Case("few-uses", "a token that can be used five times", policies=["payments"], num_uses=5,
         fails="only a few more times"),
    Case("batch", "a batch token that may create tokens", type="batch",
         text=rule("auth/token/create", "update", "sudo") + SEE, blind="same"),
]
