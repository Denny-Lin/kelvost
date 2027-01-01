# Copyright (C) 2027 Hungyu Lin
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests without a server. Fake gives the answers of one. The lab folder tries real servers."""

import contextlib
import http.server
import io
import itertools
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock

import kelvost


class Fake(kelvost.Server):
    """A server with a few policies, users and roles."""

    def __init__(self, policies, own, reads=None, lists=None, version="2.2.2", plugin="vault"):
        super().__init__("https://vault.test:8200", "token")
        self.texts = policies
        self.whole = kelvost.Rights()
        for name in own:
            self.whole |= kelvost.rights_of(policies[name])[0]
        self.me = {"policies": own, "display_name": "token", "entity_id": "", "type": "service"}
        self.answers = reads or {}
        self.folders = lists or {}
        self.version, self.plugin = version, plugin
        self.asked = []
        self.wrapping = False
        self.mounts = None
        self.seal = {}
        self.short = None  # how many names the server gives in a list

    def ask(self, method, path, body=None):
        if not self.allowed(method, path):
            raise AssertionError(f"{method} {path}")
        self.asked.append((method, path))
        if path == "sys/seal-status":
            return 200, {"sealed": False, "version": self.version, **self.seal}
        if path == "auth/token/lookup-self":
            return 200, self.me
        if path == "sys/internal/ui/namespaces":
            return 404, None
        if path == "sys/internal/ui/mounts":
            plugin = {"running_plugin_version": f"v1+builtin.{self.plugin}"}
            return 200, {
                "secret": self.mounts
                or {"kv/": {"type": "kv", "options": {"version": "2"}, **plugin}},
                "auth": {
                    "token/": {"type": "token"},
                    "userpass/": {"type": "userpass"},
                    "approle/": {"type": "approle", **plugin},
                },
            }
        if path == "sys/internal/ui/resultant-acl":
            exact, wide = {}, {}
            for pattern, rule in self.whole.rules.items():
                shown = {"capabilities": sorted(rule.caps)}
                if self.plugin == "vault":  # it also shows the limits
                    shown["allowed_parameters"] = rule.allowed
                    shown["denied_parameters"] = rule.denied
                    shown["required_parameters"] = sorted(rule.required)
                    shown["min_wrapping_ttl"] = int(bool(rule.wrap))
                if kelvost.is_plus(pattern):
                    if self.plugin == "vault":
                        wide[pattern] = shown
                elif pattern.endswith("*"):
                    wide[pattern[:-1]] = shown
                else:
                    exact[pattern] = shown
            return 200, {"root": False, "exact_paths": exact, "glob_paths": wide}
        if path == "sys/wrapping/lookup":
            return (200, {"creation_path": "x"}) if self.wrapping else (400, None)
        if method == "POST":
            return 200, {one: sorted(self.caps(one)) for one in body["paths"]}
        if ("list" if method == "LIST" else "read") not in self.caps(path):
            return 403, None
        if method == "LIST":
            names = self.texts if path == "sys/policies/acl" else self.folders.get(path)
            return (200, {"keys": list(names)[: self.short]}) if names else (404, None)
        name = path.rpartition("/")[2]
        if path.startswith("sys/policies/acl/") and name in self.texts:
            return 200, {"policy": self.texts[name]}
        return (200, self.answers[path]) if path in self.answers else (404, None)

    def caps(self, path):
        rule, _ = self.whole.find(path)
        return rule.caps if rule else {"deny"}


def rule(path, *caps, more=""):
    return f'path "{path}" {{ capabilities = {list(caps)} {more} }}\n'.replace("'", '"')


SEE = rule("sys/policies/acl/*", "read") + rule("sys/policies/acl", "list")
ADMIN = rule("sys/policies/acl/*", "create", "read", "update")


def ask(text, reads=None, lists=None, **more):
    server = Fake({"mine": text, "admin": ADMIN}, ["mine"], reads, lists, **more)
    return kelvost.examine(server)


def answer(*args, **more):
    return ask(*args, **more)["full_control"]["answer"]


ENTITY = {"identity/entity/id/e1": {"name": "x"}}
SEE_ENTITY = rule("identity/entity/id/e1", "read")


class Patterns(unittest.TestCase):
    def test_which_paths_a_rule_covers(self):
        for pattern, path, wanted in (
            ("a/b", "a/b", True),
            ("a/b", "a/b/c", False),
            ("a/*", "a/b/c", True),
            ("a/*", "a", False),
            ("a/b*", "a/bcd/e", True),
            ("+/b", "a/b", True),
            ("+/b", "a/c/b", False),
            ("a/+/c", "a/b/c", True),
            ("a/+", "a/b/c", False),
            ("a/+/c*", "a/b/cd/e", True),
        ):
            with self.subTest(pattern=pattern, path=path):
                self.assertEqual(kelvost.rule_matches(pattern, path), wanted)
                self.assertEqual(kelvost.matches(pattern, path), wanted)

    def test_the_most_exact_rule_counts(self):
        for text, path, wanted in (
            (rule("a/*", "read") + rule("a/b", "deny"), "a/b", "deny"),
            (rule("a/*", "deny") + rule("a/b/*", "read"), "a/b/c", "read"),
            (rule("a/+/c", "deny") + rule("a/b/*", "read"), "a/b/c", "read"),
            (rule("a/*", "read") + rule("a/+/c", "deny"), "a/b/c", "deny"),
        ):
            with self.subTest(text=text):
                found, _ = kelvost.rights_of(text)[0].find(path)
                self.assertEqual(found.caps, {wanted})

    def test_a_path_that_fits_two_patterns(self):
        one, two = kelvost.tokens("auth/+/role/x*"), kelvost.tokens("auth/approle/*")
        self.assertEqual(kelvost.meet(one, two, "new"), "auth/approle/role/xnew")
        self.assertIsNone(kelvost.meet(one, kelvost.tokens("sys/*"), "new"))

    def test_a_deny_with_another_spelling_is_not_sure(self):
        rights = kelvost.rights_of(rule("a/*", "read") + rule("A/b", "deny"))[0]
        self.assertFalse(rights.find("a/b")[1])
        self.assertTrue(rights.find("a/c")[1])


class Policies(unittest.TestCase):
    def test_hcl_and_json(self):
        for text in (
            '# text\npath "a/*" { capabilities = ["read", "list",] /* x */ }',
            '{"path": {"a/*": {"capabilities": ["read", "list"]}}}',
            '{"path": [{"a/*": {"capabilities": ["read", "list"]}}]}',
            'name = "x"\npath "/a/*" { policy = "read" }',
        ):
            with self.subTest(text=text):
                rights, unknown = kelvost.rights_of(text)
                self.assertEqual(unknown, [])
                self.assertEqual(rights.rules["a/*"].caps, {"read", "list"})

    def test_what_it_does_not_understand(self):
        for text in ('path "a" {', 'path "a" { new = 1 }', 'other "a" {}', 'path "a" = ', "%"):
            with self.subTest(text=text), self.assertRaises(kelvost.Unreadable):
                kelvost.rights_of(text)

    def test_two_rules_for_one_path(self):
        both = kelvost.Rule({"read"}) + kelvost.Rule({"update"})
        self.assertEqual(both.caps, {"read", "update"})
        self.assertTrue((both + kelvost.Rule({"deny"})).denies)

    def test_limits_on_parameters(self):
        for limits, data, wanted in (
            ({"allowed": {"a": []}}, {"a": "x"}, False),
            ({"allowed": {"a": []}}, {"b": "x"}, True),
            ({"allowed": {"a": ["y"]}}, {"a": "x"}, True),
            ({"allowed": {"*": []}}, {"b": "x"}, False),
            ({"denied": {"a": []}}, {"a": "x"}, True),
            ({"denied": {"*": []}}, {"a": "x"}, True),
        ):
            with self.subTest(limits=limits, data=data):
                self.assertIs(kelvost.Rule({"update"}, **limits).refuses(data), wanted)
        text = kelvost.Rule({"update"}, required=["meta"]).refuses({"a": "x"})
        self.assertIn("meta", text)


class Requests(unittest.TestCase):
    def test_nothing_that_changes_or_shows_a_secret(self):
        server = kelvost.Server("https://vault.test:8200", "token")
        server.kv = {"kv/": 2, "old/": 1}
        server.engines = {"kv/": "kv", "old/": "kv", "database/": "database", "pki/": "pki"}
        server.logins = {"approle/": "approle", "userpass/": "userpass"}
        for method, path in (
            ("GET", "kv/data/a"),
            ("GET", "old/a"),
            ("LIST", "old/a"),
            ("GET", "database/creds/a"),
            ("LIST", "database/creds/a"),
            ("POST", "pki/issue/a"),
            ("GET", "auth/approle/role/a/role-id"),
            ("LIST", "auth/approle/role/a/secret-id"),
            ("POST", "auth/approle/role/a/secret-id"),
            ("POST", "auth/token/create"),
            ("PUT", "sys/policies/acl/a"),
            ("DELETE", "sys/policies/acl/a"),
            ("GET", "sys/policies/acl/../../raw/x"),
            ("GET", "sys/raw/x"),
            ("GET", "sys/storage/raft/snapshot"),
        ):
            with self.subTest(method=method, path=path):
                self.assertFalse(server.allowed(method, path))
                if ".." not in path:
                    with self.assertRaises(AssertionError):
                        server.ask(method, path)
        self.assertTrue(server.allowed("LIST", "kv/metadata/a/"))
        self.assertTrue(server.allowed("LIST", "old/a/"))


class FullControl(unittest.TestCase):
    def test_no_rights(self):
        self.assertEqual(answer(rule("kv/data/a", "read")), "no")

    def test_its_own_policy(self):
        self.assertEqual(answer(rule("sys/policies/acl/mine", "update")), "yes")
        self.assertEqual(answer(rule("sys/policies/acl/mine", "create")), "no")
        self.assertEqual(answer(rule("sys/policies/acl/other", "update")), "no")

    def test_a_token_with_another_policy(self):
        create = rule("auth/token/create", "update", "sudo")
        report = ask(create + SEE)["full_control"]
        self.assertEqual(report["answer"], "yes")
        self.assertEqual([step["do"] for step in report["steps"]], ["create_token", "write_policy"])
        self.assertEqual(report["steps"][1]["policy"], "admin")
        self.assertEqual(report["steps"][1]["full_control"], 1)
        self.assertEqual(answer(create), "not certain")
        self.assertEqual(answer(rule("auth/token/create", "update") + SEE), "no")

    def test_a_required_parameter_is_no_barrier(self):
        text = rule("sys/policies/acl/mine", "update", more='required_parameters = ["note"]')
        text += rule("sys/policies/acl/mine", "read")
        self.assertEqual(answer(text), "not certain")

    def test_a_token_role(self):
        use = rule("auth/token/create/ops", "update") + rule("auth/token/roles/ops", "read") + SEE
        role = {"allowed_policies": ["admin"], "orphan": True}
        self.assertEqual(answer(use, {"auth/token/roles/ops": role}), "yes")
        role = {"allowed_policies": ["mine"], "orphan": True}
        self.assertEqual(answer(use, {"auth/token/roles/ops": role}), "no")
        self.assertEqual(answer(rule("auth/token/create/ops", "update") + SEE), "not certain")

    def test_a_server_that_hides_rules(self):
        text = rule("sys/+/acl/mine", "update")
        self.assertEqual(answer(text), "yes")
        report = ask(rule("kv/data/a", "read"), plugin="bao", version="2.7.4")["full_control"]
        self.assertEqual(report["answer"], "not certain")
        self.assertIn("+", report["reasons"][0])

    def test_a_policy_with_a_name_from_the_login(self):
        """A deny that depends on the login turns a yes into a condition."""
        deny = rule("sys/policies/acl/{{identity.entity.name}}", "deny")
        create = rule("auth/token/create-orphan", "update", "sudo") + SEE
        server = Fake({"mine": create, "admin": ADMIN + deny}, ["mine"])
        self.assertEqual(kelvost.examine(server)["full_control"]["answer"], "not certain")

    def test_rights_from_groups_of_another_user(self):
        users = "auth/userpass/users"
        text = rule(users + "/alice/password", "update") + rule(users + "/alice", "read") + SEE
        report = ask(text, {users + "/alice": {"token_policies": []}})["full_control"]
        self.assertEqual(report["answer"], "not certain")
        self.assertIn("groups", report["reasons"][0])

    def test_users_that_it_cannot_list(self):
        text = rule("auth/userpass/users/+", "read", "update", more='allowed_parameters = {"password" = []}')
        self.assertEqual(answer(text), "not certain")

    def test_no_parent_is_not_needed(self):
        for limits in ('denied_parameters = {"no_parent" = []}', 'allowed_parameters = {"policies" = []}'):
            server = Fake({"mine": SEE, "admin": ADMIN}, ["mine"])
            server.texts["mine"] = SEE + rule("auth/token/create", "update", "sudo", more=limits)
            server.whole = kelvost.rights_of(server.texts["mine"])[0]
            with self.subTest(limits=limits):
                self.assertEqual(kelvost.examine(server)["full_control"]["answer"], "yes")

    def test_upper_case_and_a_slash_in_a_rule(self):
        for version, expected in ("1.20.4", "not certain"), ("2.2.2", "no"):
            text = rule("sys/policies/acl/Mine", "update")
            self.assertEqual(answer(text, version=version), expected)
            text = rule("sys/policies/acl/*", "update") + rule("sys/policies/acl/mine", "deny")
            self.assertEqual(answer(text, version=version), expected)
        self.assertNotEqual(answer(rule("sys/policies/acl/mine/", "update")), "no")

    def test_patch_works_only_on_openbao(self):
        text = rule("sys/policies/acl/mine", "patch", "read")
        self.assertEqual(answer(text), "no")
        self.assertEqual(answer(text, plugin="bao", version="2.7.4"), "yes")

    def test_a_child_without_the_policy_that_forbids(self):
        policies = {
            "ops": ADMIN + rule("auth/token/create", "update"),
            "limits": rule("sys/policies/acl/*", "deny"),
        }
        self.assertNotEqual(
            kelvost.examine(Fake(policies, ["ops", "limits"]))["full_control"]["answer"], "no"
        )

    def test_an_existing_role_is_left_alone(self):
        text = rule("auth/token/create/*", "update") + SEE + rule("auth/token/roles", "list")
        text += rule("auth/token/roles/*", "create", "read", "update")
        lists = {"auth/token/roles": ["ci"]}
        role = {"auth/token/roles/ci": {"disallowed_policies": ["admin"], "token_num_uses": 1}}
        step = ask(text, role, lists)["full_control"]["steps"][0]
        self.assertEqual(step["role"], "new")

    def test_a_policy_that_it_cannot_see(self):
        policies = {
            "mine": rule("auth/token/create/ops", "update")
            + rule("auth/token/roles/ops", "read")
            + rule("sys/policies/acl/writer", "read", "update"),
            "writer": rule("kv/x", "read"),
            "hidden": rule("auth/token/create", "deny") + rule("auth/token/create-orphan", "deny"),
        }
        role = {"allowed_policies": ["writer", "hidden"], "orphan": True}
        server = Fake(policies, ["mine"], {"auth/token/roles/ops": role})
        self.assertNotEqual(kelvost.examine(server)["full_control"]["answer"], "no")

    def test_every_report_can_be_printed(self):
        for text in (rule("kv/*", "read", "list"), rule("auth/token/create", "update", "sudo") + SEE):
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                kelvost.show(ask(text, lists={"kv/metadata/": ["a", "b/"], "kv/metadata/b/": ["c"]}))
            self.assertIn("Full control: ", printed.getvalue())
            self.assertNotIn("None", printed.getvalue())


class Secrets(unittest.TestCase):
    def test_names_and_rights(self):
        lists = {"kv/metadata/": ["a", "b/"], "kv/metadata/b/": ["c"]}
        text = rule("kv/metadata/*", "list") + rule("kv/data/b/*", "read", "update")
        engine = ask(text, lists=lists)["secrets"][0]
        self.assertEqual(
            engine["keys"], [{"name": "a", "can": []}, {"name": "b/c", "can": ["read", "change"]}]
        )
        self.assertTrue(engine["all_names"])

    def test_rights_to_destroy(self):
        lists = {"kv/metadata/": ["a"]}
        text = rule("kv/metadata/*", "list", "delete") + rule("kv/subkeys/*", "read")
        engine = ask(text, lists=lists)["secrets"][0]
        self.assertEqual(engine["keys"][0]["can"], ["destroy", "read the field names of"])

    def test_no_invented_names(self):
        engine = self.engine("pki", rule("pki/issue/team-*", "update") + rule("pki/issue/web", "update"))
        self.assertEqual(
            {use["name"] for use in engine["uses"]}, {"any that fits pki/issue/team-*", "web"}
        )

    def test_other_rules_are_shown(self):
        text = rule("pki/issue/web", "update") + rule("pki/root/sign-intermediate", "update")
        engine = self.engine("pki", text)
        self.assertEqual(
            [(one["path"], one["told"]) for one in engine["rules"]],
            [("pki/issue/web", True), ("pki/root/sign-intermediate", False)],
        )

    def test_the_settings_of_a_key_count(self):
        text = rule("transit/export/signing-key/*", "read") + rule("transit/keys/*", "read", "list")
        text += rule("transit/keys", "list")
        for exportable in True, False:
            key = {"exportable": exportable, "supports_signing": True}
            engine = self.engine("transit", text, {"transit/keys/a": key}, {"transit/keys": ["a"]})
            self.assertEqual(len(engine["uses"]), exportable)

    def engine(self, kind, text, reads=None, lists=None):
        server = Fake({"mine": text}, ["mine"], reads, lists)
        server.mounts = {kind + "/": {"type": kind}}
        return kelvost.examine(server)["secrets"][0]


class Reviewed(unittest.TestCase):
    """Wrong answers that somebody found by reading the code."""

    def two(self, one, other, **more):
        server = Fake({"a": one, "b": other}, ["a", "b"], **more)
        return kelvost.examine(server)["full_control"]["answer"]

    def test_a_name_with_a_slash(self):
        text = rule("auth/token/create", "update", "sudo")
        text += rule("sys/policies/acl/team/*", "read", "update")
        text += rule("sys/policies/acl/default", "read") + rule("sys/policies/acl/mine", "read")
        self.assertEqual(answer(text), "yes")

    def test_a_more_exact_rule_takes_away(self):
        wide = rule("auth/token/create", "update") + rule("sys/policies/*", "create", "read", "update")
        self.assertEqual(self.two(wide, rule("sys/policies/acl/*", "read", "list")), "yes")

    def test_token_roles_that_it_cannot_list(self):
        text = rule("auth/token/create/*", "update") + rule("auth/token/roles/*", "read") + SEE
        self.assertEqual(answer(text), "not certain")

    def test_a_role_id_may_be_enough(self):
        text = rule("auth/approle/role", "list") + rule("auth/approle/role/ci/role-id", "read") + SEE
        self.assertEqual(answer(text, lists={"auth/approle/role": ["ci"]}), "not certain")

    def test_expired_rules(self):
        path = "sys/policies/acl/mine"
        for when, expected in ("2020-01-01T00:00:00Z", "yes"), ("2999-01-01T00:00:00Z", "no"):
            text = rule("auth/token/create", "update", "sudo") + rule("sys/policies/acl/*", "read")
            more = rule(path, "update") + rule(path, "deny", more=f'expiration = "{when}"')
            rights, _ = kelvost.rights_of(text + more)
            self.assertEqual(rights.find(path)[0].denies, expected == "no")

    def test_a_name_inside_a_part_of_a_path(self):
        _, unknown = kelvost.rights_of(rule("sys/policies/acl/{{identity.entity.name}}-x", "deny"))
        self.assertEqual([pattern for pattern, _ in unknown], ["sys/policies/acl/*"])

    def test_create_does_not_change(self):
        text = rule("kv/data/*", "create") + rule("kv/metadata/*", "list")
        engine = ask(text, lists={"kv/metadata/": ["a"]})["secrets"][0]
        self.assertEqual(engine["keys"][0]["can"], [])

    def test_a_batch_token_that_may_write_a_role(self):
        text = rule("auth/token/create/ci", "update") + rule("auth/token/roles/ci", "read")
        text += rule("auth/token/roles", "list") + SEE
        role = {"allowed_policies": ["roles"], "orphan": True, "token_type": "batch"}
        policies = {"mine": text, "roles": rule("auth/token/roles/ci", "update"), "admin": ADMIN}
        server = Fake(
            policies, ["mine"], {"auth/token/roles/ci": role}, {"auth/token/roles": ["ci"]}
        )
        self.assertEqual(kelvost.examine(server)["full_control"]["answer"], "not certain")

    def test_its_own_role_without_a_secret_id(self):
        text = rule("auth/approle/role/ci/policies", "update") + rule("auth/approle/role/ci", "read")
        role = {"bind_secret_id": False, "token_policies": ["mine"]}
        server = Fake({"mine": text + SEE, "admin": ADMIN}, ["mine"], {"auth/approle/role/ci": role})
        server.me.update(path="auth/approle/login", meta={"role_name": "ci"})
        result = kelvost.examine(server)["full_control"]
        self.assertEqual(result["answer"], "not certain")
        self.assertIn("it knows the role ID of ci", result["steps"][0]["conditions"])

    def test_a_slash_at_the_end_counts_before_a_pattern(self):
        policies = {
            "mine": rule("auth/token/create", "update", "sudo") + SEE,
            "x": rule("sys/policies/acl/*", "read") + rule("sys/policies/acl/x/", "update"),
        }
        result = kelvost.examine(Fake(policies, ["mine"]))["full_control"]
        self.assertEqual(result["answer"], "not certain")

    def test_a_list_rule_without_the_slash(self):
        text = rule("kv/metadata", "list") + rule("kv/data/*", "read")
        server = Fake({"mine": text}, ["mine"], lists={"kv/metadata/": ["a"]})
        self.assertEqual(kelvost.examine(server)["secrets"][0]["keys"], [{"name": "a", "can": ["read"]}])

    def test_a_right_on_a_name_that_is_not_there(self):
        text = rule("kv/metadata/*", "list") + rule("kv/data/new", "create")
        engine = ask(text, lists={"kv/metadata/": ["a"]})["secrets"][0]
        told = {one["path"]: one["told"] for one in engine["rules"]}
        self.assertEqual(told, {"kv/data/new": False, "kv/metadata/*": True})


class Default(unittest.TestCase):
    """The server adds the policy default to most new tokens."""

    WIDE = rule("sys/policies/*", "create", "read", "update", "delete", "list")

    def answer(self, text, reads=None):
        policies = {"ci": text, "default": SEE, "policy-admin": self.WIDE}
        return kelvost.examine(Fake(policies, ["ci", "default"], reads))["full_control"]

    def test_a_new_token(self):
        text = 'allowed_parameters = { "policies" = [] %s }'
        found = self.answer(rule("auth/token/create", "update", "sudo", more=text % ""))
        self.assertEqual(found["answer"], "not certain")
        more = text % '"no_default_policy" = []'
        found = self.answer(rule("auth/token/create", "update", "sudo", more=more))
        self.assertEqual(found["answer"], "yes")
        self.assertIn("no_default_policy set", found["steps"][0]["text"])

    def test_a_token_role(self):
        reads = {"auth/token/roles/ops": {"allowed_policies": ["policy-admin"], "orphan": True}}
        see = rule("auth/token/roles/*", "read")
        for more, wanted in ("", "yes"), ('allowed_parameters = { "policies" = [] }', "not certain"):
            text = rule("auth/token/create/ops", "update", more=more) + see
            self.assertEqual(self.answer(text, reads)["answer"], wanted)
        reads["auth/token/roles/ops"]["disallowed_policies"] = ["default"]
        self.assertEqual(self.answer(text, reads)["answer"], "yes")

    def test_a_role_that_only_forbids(self):
        """It adds the policy default, also to a token without it. One without any lists does not."""
        text = (
            rule("sys/policies/acl/default", "read", "update")
            + rule("auth/token/create/ops", "update", more='denied_parameters = { "policies" = [] }')
            + rule("auth/token/roles/ops", "read") + SEE
        )  # fmt: skip
        for role, wanted in ({"disallowed_policies": ["x"]}, "yes"), ({}, "not certain"):
            reads = {"auth/token/roles/ops": {"orphan": True, **role}}
            server = Fake({"ci": text, "default": ""}, ["ci"], reads)
            self.assertEqual(kelvost.examine(server)["full_control"]["answer"], wanted)

    def test_a_role_that_forbids_what_the_token_has(self):
        """Without a name in the request, it would give all policies of the token, so it refuses."""
        deny = 'denied_parameters = { "policies" = [] }'
        text = rule("auth/token/create/ops", "update", more=deny) + rule("auth/token/roles/ops", "read")
        for denied, steps in ("x", True), ("default", False):
            role = {"disallowed_policies": [denied], "orphan": True, "token_no_default_policy": True}
            policies = {
                "ci": text + SEE, "limit": rule("sys/policies/acl/limit", "deny"),
                "default": rule("sys/policies/acl/limit", "read"),
            }  # fmt: skip
            server = Fake(policies, ["ci", "default"], {"auth/token/roles/ops": role})
            self.assertEqual(kelvost.examine(server)["other_tokens"], steps)

    def test_a_new_user(self):
        see = rule("auth/userpass/users", "list") + rule("identity/mfa/login-enforcement", "list")
        for more, wanted in (
            ("", "yes"),
            ('allowed_parameters = { "password" = [] "token_policies" = [] }', "not certain"),
        ):
            text = rule("auth/userpass/users/*", "create", "read", "update", more=more) + see
            self.assertEqual(self.answer(text)["answer"], wanted)


class Fourth(unittest.TestCase):
    def test_a_child_has_only_policies_of_the_token_itself(self):
        text = (
            rule("identity/entity/id/*", "read", "update") + rule("auth/token/create", "update") + SEE
        )
        wide = rule("sys/policies/*", "create", "read", "update", "delete", "list")
        server = Fake({"mine": text, "wide": wide}, ["mine"], {"identity/entity/id/e1": {"name": "bob"}})
        server.me["entity_id"] = "e1"
        self.assertEqual(kelvost.examine(server)["full_control"]["answer"], "not certain")

    def test_a_group_that_is_there_already(self):
        path = "identity/group/name/ldap"
        for caps, steps in (("read", "update"), False), (("update",), True):
            reads = {path: {"name": "ldap", "type": "external", "policies": []}}
            server = Fake({"mine": rule(path, *caps) + SEE, "admin": ADMIN}, ["mine"], reads)
            server.me["entity_id"] = "e1"
            found = kelvost.examine(server)["full_control"]
            self.assertEqual(found["answer"], "not certain")
            self.assertEqual(bool(found["steps"]), steps)

    def test_a_plus_and_a_name_that_is_not_known(self):
        text = rule("sys/policies/acl/mine", "read") + rule("kv/+/{{identity.entity.name}}/*", "read")
        for more in {"version": "2.2.2"}, {"version": "2.7.4", "plugin": "bao"}:
            server = Fake({"mine": text}, ["mine"], **more)
            server.whole = kelvost.rights_of(text, {"identity.entity.name": "bob"})[0]
            server.me["entity_id"] = "e1"
            result = kelvost.examine(server)
            if "plugin" in more:
                self.assertFalse(result["sees_all_rules"])
            else:
                self.assertEqual(result["secrets"][0]["rules"][0]["path"], "kv/+/bob/*")

    def test_a_secret_that_somebody_has_to_approve(self):
        text = (
            'path "kv/data/*" { capabilities = ["read"]\n control_group = { factor "ops" { identity '
            '{ group_names = ["ops"] approvals = 1 } } } }\n'
        )
        text += rule("kv/metadata/*", "list") + rule("sys/policies/acl/mine", "read")
        result = ask(text, lists={"kv/metadata/": ["a"]}, version="2.7.4", plugin="bao")
        wanted = [{"name": "a", "can": ["read (if somebody else approves it)"]}]
        self.assertEqual(result["secrets"][0]["keys"], wanted)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            kelvost.show(result)
        self.assertIn("read (if somebody else approves it) 1: a", out.getvalue())

    def test_no_list_of_engines(self):
        server = Fake({"mine": SEE}, ["mine"])
        ask_ = server.ask
        server.ask = lambda method, path, body=None: (
            (403, None) if path == "sys/internal/ui/mounts" else ask_(method, path, body)
        )
        self.assertEqual(kelvost.examine(server)["full_control"]["answer"], "not certain")

    def test_it_stops_when_it_takes_too_long(self):
        old, kelvost.MOST_SECONDS = kelvost.MOST_SECONDS, -1
        self.addCleanup(setattr, kelvost, "MOST_SECONDS", old)
        result = ask(rule("auth/token/create", "update", "sudo") + SEE)
        self.assertEqual(result["full_control"]["answer"], "not certain")
        self.assertTrue(result["stopped_early"])

    def test_addresses_that_cannot_be(self):
        for address in "https://" + "a" * 70 + ".test", "https://a..b", "http://[bad/":
            with self.assertRaises(kelvost.Failure):
                kelvost.Server(address, "token")


class OneAfterTheOther(unittest.TestCase):
    """Steps that each work alone, but not together."""

    KEEP = rule("sys/policies/acl/ops", "deny") + rule("sys/policy/ops", "deny")
    WRITER = rule("sys/policies/acl/ops", "update")
    SEE_USERS = rule("auth/userpass/users", "list") + rule("identity/mfa/login-enforcement", "list")

    def answer(self, text, writer="", reads=None):
        policies = {"mine": text + SEE, "writer": self.WRITER + writer, "ops": self.KEEP}
        server = Fake(policies, ["mine"], reads)
        server.me["entity_id"] = "e1" if reads else ""
        return kelvost.examine(server)["full_control"]

    def test_a_user_is_written_twice(self):
        for caps, wanted in (("create",), "not certain"), (("create", "update"), "yes"):
            found = self.answer(rule("auth/userpass/users/svc", *caps) + self.SEE_USERS)
            self.assertEqual(found["answer"], wanted)
        self.assertEqual([step["needs"][0]["capability"] for step in found["steps"]],
                         ["create", "update", "update"])  # fmt: skip

    def test_another_user_instead(self):
        found = self.answer(rule("auth/userpass/users/*", "create") + self.SEE_USERS)
        self.assertEqual(found["answer"], "yes")
        self.assertEqual([step.get("user") for step in found["steps"]], ["new", None, "kelvost"])
        self.assertIn("the user kelvost at", found["steps"][2]["text"])
        self.assertEqual(found["steps"][2]["needs"][0]["path"], "auth/userpass/users/kelvost")

    def test_an_entity_that_loses_the_right(self):
        path = "identity/entity/id/e1"
        text, reads = rule(path, "read", "update"), {path: {"name": "bob"}}
        self.assertEqual(self.answer(text, reads=reads)["answer"], "yes")
        self.assertEqual(self.answer(text, rule(path, "deny"), reads)["answer"], "not certain")


    def test_a_role_that_a_step_changes(self):
        """The role gives the last policy only before it gets changed, so that token comes first."""
        see = SEE + rule("auth/token/roles/*", "read") + rule("auth/token/roles", "list")
        policies = {
            "mine": rule("auth/token/create/ci", "update") + see,
            "a": rule("auth/token/roles/ci", "update") + rule("auth/token/create/ci", "update"),
            "d": rule("sys/policies/acl/c", "update"), "c": self.KEEP,
        }  # fmt: skip
        reads = {"auth/token/roles/ci": {"allowed_policies": ["a", "c"], "orphan": True}}
        server = Fake(policies, ["mine"], reads, {"auth/token/roles": ["ci"]})
        found = kelvost.examine(server)["full_control"]
        self.assertEqual(found["answer"], "yes")
        does = [(step["do"], step["policy"]) for step in found["steps"]]
        self.assertEqual(does, [
            ("use_token_role", "c"), ("use_token_role", "a"), ("write_token_role", "d"),
            ("write_policy", "c"),
        ])  # fmt: skip
        self.assertEqual(found["steps"][-1]["full_control"], 1)


class Fifth(unittest.TestCase):
    def test_a_group_above(self):
        path = "identity/group/id/g1"
        for more, wanted in ({}, "yes"), ({"parent_group_ids": ["g0"]}, "not certain"):
            reads = {path: {"name": "ops", "type": "internal", "policies": [], **more}, **ENTITY}
            server = Fake(
                {"mine": rule(path, "read", "update") + SEE_ENTITY + SEE, "admin": ADMIN}, ["mine"], reads
            )
            server.me["entity_id"] = "e1"
            self.assertEqual(kelvost.examine(server)["full_control"]["answer"], wanted)

    def test_names_of_groups_in_upper_case(self):
        for version, plugin, name, wanted in (
            ("2.2.2", "vault", "Ops", "not certain"),
            ("2.2.2", "vault", "ops", "yes"),
            ("1.20.4", "vault", "Ops", "yes"),
            ("2.7.4", "bao", "Ops", "yes"),
        ):
            path = "identity/group/name/" + name
            text = rule(path, "read", "update") + SEE_ENTITY + SEE
            server = Fake({"mine": text, "admin": ADMIN}, ["mine"], ENTITY, version=version, plugin=plugin)
            server.me["entity_id"] = "e1"
            self.assertEqual(kelvost.examine(server)["full_control"]["answer"], wanted, (version, name))

    def test_a_policy_that_takes_only_the_right_to_read(self):
        role = "auth/approle/role/x"
        policies = {
            "a": rule(role, "read") + rule(role + "/*", "read") + rule("auth/approle/role", "list")
            + rule("auth/token/create", "update") + SEE,
            "b": rule(role + "/role-id", "list"), "admin": ADMIN,
        }  # fmt: skip
        reads = {role: {"bind_secret_id": False, "token_policies": ["admin"]}}
        server = Fake(policies, ["a", "b"], reads, {"auth/approle/role": ["x"]})
        self.assertEqual(kelvost.examine(server)["full_control"]["answer"], "not certain")

    def test_a_role_that_gives_batch_tokens_if_not_asked(self):
        path = "auth/token/roles/ci"
        policies = {
            "mine": rule("auth/token/create/ci", "update") + rule(path, "read") + SEE,
            "maker": rule("auth/token/create", "update", "sudo"), "admin": ADMIN,
        }  # fmt: skip
        reads = {path: {"allowed_policies": ["maker"], "orphan": True, "token_type": "default-batch"}}
        found = kelvost.examine(Fake(policies, ["mine"], reads))["full_control"]
        self.assertEqual(found["answer"], "yes")
        self.assertIn("type=service", found["steps"][0]["text"])

    def test_two_control_groups(self):
        def group(name):
            return (
                'path "kv/data/x" { capabilities = ["read"]\n control_group = { factor "f" { identity '
                '{ group_names = ["%s"] approvals = 1 } } } }\n' % name
            )

        more = 'denied_parameters = { "no_default_policy" = [] }'
        for other, wanted in ("a", "yes"), ("b", "not certain"):
            policies = {
                "mine": rule("auth/token/create", "update", "sudo", more=more) + SEE,
                "admin": ADMIN + group("a"), "default": group(other),
            }  # fmt: skip
            server = Fake(policies, ["mine"], plugin="bao", version="2.7.1")
            self.assertEqual(kelvost.examine(server)["full_control"]["answer"], wanted)

    def test_a_policy_that_it_cannot_see_may_hide_a_right(self):
        policies = {
            "b": rule("sys/policies/acl/*", "create", "read") + rule("auth/token/create", "update"),
            "see": SEE + rule("sys/policies/acl/b", "list"), "a": rule("sys/policies/+/a", "update"),
        }  # fmt: skip
        server = Fake(policies, ["b", "see", "a"])
        server.me.update(policies=["b", "see"], identity_policies=["a"], entity_id="e1")
        self.assertEqual(kelvost.examine(server)["full_control"]["answer"], "not certain")

    def test_a_policy_that_it_cannot_see_may_forbid_more_tokens(self):
        policies = {
            "a": rule("auth/token/create", "deny") + rule("sys/policies/acl/c", "update"),
            "default": rule("auth/token/create-orphan", "read", more="denied_parameters = { x = [] }")
            + rule("auth/token/create/ci", "update"),
            "see": rule("auth/token/roles/ci", "read"), "c": "",
        }  # fmt: skip
        reads = {"auth/token/roles/ci": {"allowed_policies": ["c"]}}
        server = Fake(policies, ["a", "default", "see"], reads)
        server.me.update(policies=["default", "see"], identity_policies=["a"], entity_id="e1")
        found = kelvost.examine(server)["full_control"]
        self.assertEqual(found["answer"], "not certain")
        self.assertTrue(found["steps"][-1]["conditions"])

    def test_it_says_that_other_tokens_may_reach_more(self):
        path = "auth/token/roles/ci"
        policies = {
            "mine": rule("auth/token/create/ci", "update") + rule(path, "read") + SEE,
            "prod": rule("kv/data/prod/*", "read"),
        }
        server = Fake(policies, ["mine"], {path: {"allowed_policies": ["prod"], "orphan": True}})
        self.assertTrue(kelvost.examine(server)["other_tokens"])
        self.assertFalse(ask(SEE)["other_tokens"])


class Care(unittest.TestCase):
    def test_a_wrapping_token_is_left_alone(self):
        server = Fake({"mine": SEE}, ["mine"])
        server.wrapping = True
        with self.assertRaisesRegex(kelvost.Failure, "wrapping"):
            kelvost.examine(server)
        self.assertNotIn(("GET", "auth/token/lookup-self"), server.asked)

    def test_a_token_that_may_not_look_itself_up(self):
        server = Fake({"mine": SEE}, ["mine"])
        server.me = None
        with self.assertRaisesRegex(kelvost.Failure, "--spend-uses"):
            kelvost.examine(server)
        self.assertEqual(len(server.asked), 3)

    def test_a_shortened_list_on_openbao(self):
        """A list that may have more names never leads to a no."""
        policies = {
            "mine": rule("auth/token/create", "update", "sudo")
            + rule("sys/policies/acl/*", "read")
            + rule("sys/policies/acl", "list", more="pagination_limit = 1"),
            "admin": ADMIN,
        }
        server = Fake(policies, ["mine"], plugin="bao", version="2.7.4")
        server.short = 1
        server.texts = {"mine": policies["mine"], "admin": ADMIN}
        self.assertEqual(kelvost.examine(server)["full_control"]["answer"], "not certain")

    def test_a_hidden_policy_without_sudo(self):
        """It has a more exact rule than the policy default, and that one gives no sudo."""
        policies = {
            "mine": rule("auth/token/create", "create", "update") + rule("sys/policy/new", "update")
            + rule("auth/token/create-orphan", "update"),
            "default": rule("auth/token/*", "update", "sudo") + rule("sys/policies/acl/mine", "deny"),
            "see": SEE,
        }
        steps = kelvost.examine(Fake(policies, ["default", "mine", "see"]))["full_control"]["steps"]
        self.assertEqual(steps[0]["policy"], "default")  # with the other one, it would lose sudo

    def test_patch_came_with_openbao_2_6_1(self):
        text = rule("sys/policies/acl/mine", "patch", "read") + rule("sys/policies/acl/default", "read")
        for version, wanted in ("2.6.0", "no"), ("2.6.1", "yes"):
            self.assertEqual(answer(text, version=version, plugin="bao"), wanted)

    def test_delete_a_policy_that_stops_another_token(self):
        text = rule("auth/userpass/users/bob/password", "update") + rule("auth/userpass/users/bob", "read")
        for stop, wanted in (rule("sys/policies/acl/writer", "deny"), True), (rule("kv/a", "read"), False):
            server = Fake(
                {
                    "mine": text + rule("sys/policies/acl/guard", "read", "delete")
                    + rule("sys/policies/acl/writer", "read"),
                    "writer": rule("sys/policies/acl/writer", "create"), "guard": stop,
                },
                ["mine"], {"auth/userpass/users/bob": {"token_policies": ["writer", "guard"]}},
            )  # fmt: skip
            result = kelvost.examine(server)["full_control"]
            self.assertEqual("another token's policy guard" in str(result["reasons"]), wanted)

    def test_a_patch_needs_a_policy_that_is_there(self):
        text = rule("sys/policies/acl/ops", "read", "patch") + rule("auth/token/create", "update", "sudo")
        text += rule("sys/policies/acl/mine", "read") + rule("sys/policies/acl/default", "read")
        for more, wanted in ({}, "not certain"), ({"ops": ""}, "yes"):
            server = Fake({"mine": text, "default": "", **more}, ["mine"], version="2.7.4", plugin="bao")
            self.assertEqual(kelvost.examine(server)["full_control"]["answer"], wanted)

    def test_the_same_group_twice(self):
        """The second time would replace the policies from the first time."""
        policies = {
            "mine": rule("identity/group/name/ops", "read", "update") + rule("auth/token/*", "deny") + SEE
            + rule("auth/userpass/users", "list") + rule("identity/mfa/login-enforcement", "list"),
            "a": rule("sys/policies/acl/t", "update"), "default": "", "t": "",
            "b": rule("auth/userpass/users/*", "create", "read"),
        }  # fmt: skip
        lists = {"auth/userpass/users": [], "identity/mfa/login-enforcement": []}
        server = Fake(policies, ["mine"], {}, lists)
        server.me.update({"entity_id": "e1", "type": "batch"})
        steps = kelvost.examine(server)["full_control"]["steps"] or []
        self.assertLess([step["do"] for step in steps].count("write_group"), 2)

    def test_a_role_that_does_not_add_default(self):
        """A request that names the policy default still gets it."""
        policies = {
            "mine": rule("auth/token/create/ops", "update", "sudo") + rule("auth/token/roles/ops", "read") + SEE,
            "default": rule("sys/policies/acl/mine", "update"),
        }  # fmt: skip
        for lists in {"disallowed_policies": ["x"]}, {"allowed_policies": ["default"]}, {}:
            role = {"orphan": True, "token_no_default_policy": True, **lists}
            server = Fake(policies, ["mine"], {"auth/token/roles/ops": role})
            self.assertEqual(kelvost.examine(server)["full_control"]["answer"], "yes")

    def test_a_role_for_batch_tokens(self):
        """It only says type=service if the rule lets this parameter through."""
        role = {"allowed_policies": ["admin"], "orphan": True, "token_type": "default-batch"}
        for more, service in ("", True), ('allowed_parameters = { "policies" = [] }', False):
            text = rule("auth/token/create/ops", "update", more=more) + rule("auth/token/roles/ops", "read")
            policies = {"mine": text + SEE, "admin": ADMIN, "default": ""}
            step = kelvost.examine(Fake(policies, ["mine"], {"auth/token/roles/ops": role}))
            step = step["full_control"]["steps"][0]
            self.assertEqual((step["service"], "type=service" in step["text"]), (service, service))

    def test_writing_approles_that_it_cannot_list(self):
        text = rule("auth/approle/role/+", "read", "update") + rule("sys/policies/acl/t", "update") + SEE
        result = kelvost.examine(Fake({"mine": text, "default": "", "t": ""}, ["mine"]))["full_control"]
        self.assertEqual(result["answer"], "not certain")

    def test_a_login_method_for_batch_tokens(self):
        """Its tokens cannot create others, so what the policy default forbids stays forbidden."""
        for kind, tuned, wanted in (
            ("default", "", True), ("default", "batch", False), ("service", "batch", False),
            ("batch", "service", True), ("default", "default-batch", False),
            ("service", "default-batch", True), ("batch", "default-service", False),
        ):  # fmt: skip
            self.assertEqual(kelvost.creates({"token_type": kind}, tuned), wanted, (kind, tuned))

    def test_a_password_for_a_name_in_upper_case(self):
        """Older servers would save it, but not for the user in lower case."""
        text = rule("auth/userpass/users/ALICE/password", "update") + rule("auth/userpass/users/alice", "read")
        policies = {"mine": text + SEE, "admin": ADMIN, "default": ""}
        reads = {"auth/userpass/users/alice": {"token_policies": ["admin"]}}
        result = kelvost.examine(Fake(policies, ["mine"], reads, version="1.21.0"))["full_control"]
        self.assertIsNone(result["steps"])

    def test_a_read_that_requires_a_parameter(self):
        """The server asks for it in a read, too."""
        text = rule("kv/data/a", "read", more='required_parameters = ["note"]') + rule("kv/metadata/*", "list")
        report = kelvost.examine(Fake({"mine": text + SEE}, ["mine"], lists={"kv/metadata/": ["a"]}))
        self.assertIn("note", json.dumps(report["secrets"]))

    def test_an_added_policy_that_forbids(self):
        """One own policy is hidden, and the policy that a step adds takes rights away."""
        policies = {
            "mine": rule("identity/entity/id/e1", "read", "update") + SEE,
            "hidden": rule("sys/policies/acl/hidden", "list"),
            "default": rule("sys/policies/acl/mine", "update") + rule("auth/token/create*", "deny"),
        }
        reads = {"identity/entity/id/e1": {"policies": []}}
        server = Fake(policies, ["mine", "hidden"], reads)
        server.me.update({"entity_id": "e1", "type": "batch"})
        self.assertEqual(kelvost.examine(server)["full_control"]["answer"], "not certain")

    def test_many_roles_and_a_policy_default_that_it_cannot_see(self):
        policies = {f"p{i}": rule(f"kv/data/t{i}/*", "read") for i in range(100)}
        policies["mine"] = rule("auth/approle/role/*", "read", "update")
        policies["mine"] += rule("auth/approle/role", "list") + rule("sys/policies/acl", "list")
        reads = {f"auth/approle/role/r{i}": {"token_policies": [f"p{i}"]} for i in range(100)}
        server = Fake(policies, ["mine"], reads, {"auth/approle/role": [f"r{i}" for i in range(100)]})
        start = time.monotonic()
        kelvost.examine(server)
        self.assertLess(time.monotonic() - start, 30)
        self.assertLess(len(server.asked), 130)  # one for each role, and few for the rights

    def test_a_server_that_closes_after_each_answer(self):
        """The time limit has to hold for every request, and a part of an answer is none."""
        for late, wanted in (True, "did not finish"), (False, "IncompleteRead"):
            listener = socket.create_server(("127.0.0.1", 0))
            self.addCleanup(listener.close)

            def serve(listener=listener, late=late):
                for number in range(2 if late else 3):  # it tries a second time if the link breaks
                    try:
                        link, _ = listener.accept()
                    except OSError:  # the test is over
                        return
                    with link, contextlib.suppress(OSError):
                        link.recv(5000)
                        link.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n")
                        link.sendall(b"Content-Length: %d\r\n\r\n{}" % (500 if number else 2))
                        while number and late:
                            link.sendall(b" ")
                            time.sleep(0.05)

            threading.Thread(target=serve, daemon=True).start()
            server = kelvost.Server(f"http://127.0.0.1:{listener.getsockname()[1]}", "secret")
            with unittest.mock.patch.object(kelvost, "MOST_WAIT", 1):
                server.ask("GET", "sys/seal-status")
                with self.assertRaisesRegex(kelvost.Failure, wanted):
                    server.ask("GET", "sys/seal-status")

    def test_many_roles(self):
        policies = {f"p{i}": rule(f"kv/data/t{i}/*", "read") for i in range(100)}
        policies["mine"] = rule("auth/approle/role/*", "read", "update") + SEE
        policies["mine"] += rule("auth/approle/role", "list")
        reads = {f"auth/approle/role/r{i}": {"token_policies": [f"p{i}"]} for i in range(100)}
        lists = {"auth/approle/role": [f"r{i}" for i in range(100)]}
        start = time.monotonic()
        kelvost.examine(Fake(policies, ["mine"], reads, lists))
        self.assertLess(time.monotonic() - start, 30)

    def test_a_server_that_never_ends(self):
        """One that sends without end, and one that sends a little now and then."""
        for many, wanted in (True, "far too long"), (False, "did not finish"):
            listener = socket.create_server(("127.0.0.1", 0))
            self.addCleanup(listener.close)

            def serve(listener=listener, many=many):
                link, _ = listener.accept()
                with link, contextlib.suppress(OSError):
                    link.recv(5000)
                    link.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                    while True:
                        link.sendall(b"x" * (100000 if many else 1))
                        time.sleep(0 if many else 0.05)

            threading.Thread(target=serve, daemon=True).start()
            server = kelvost.Server(f"http://127.0.0.1:{listener.getsockname()[1]}", "secret")
            with unittest.mock.patch.multiple(kelvost, MOST_WAIT=1, MOST_BYTES=1000000):
                with self.assertRaisesRegex(kelvost.Failure, wanted):
                    server.ask("GET", "sys/seal-status")

    def test_a_folder_that_it_should_be_able_to_list(self):
        server = Fake({"mine": rule("kv/metadata/*", "list")}, ["mine"], lists={"kv/metadata/": ["a/"]})
        ask_ = server.ask
        server.ask = lambda method, path, body=None: (
            (403, None) if path == "kv/metadata/a/" else ask_(method, path, body)
        )
        self.assertEqual(kelvost.examine(server)["errors"], ["kv/metadata/a/"])

    def test_many_policies(self):
        more = {
            f"p{i}": rule(f"kv/data/t{i}/*", "read") + rule("auth/token/create", "update")
            for i in range(300)
        }
        server = Fake({"mine": rule("auth/token/create", "update", "sudo") + SEE, **more}, ["mine"])
        start = time.monotonic()
        self.assertEqual(kelvost.examine(server)["full_control"]["answer"], "no")
        self.assertLess(time.monotonic() - start, 30)



class Names(unittest.TestCase):
    """Rules that never fit a request, and other rare settings."""

    MORE = SEE + rule("identity/mfa/login-enforcement", "list")

    def answer(self, text, reads=None, lists=None, policies=(), me=None, own=("mine",), **more):
        server = Fake({"mine": text + self.MORE, "admin": ADMIN, **dict(policies)}, list(own), reads, lists, **more)
        server.me.update(me or {})
        return kelvost.examine(server)["full_control"]

    def test_a_rule_for_a_user_in_upper_case(self):
        text = rule("auth/userpass/users/Bob", "create", "update") + rule("auth/userpass/users", "list")
        for version, plugin in ("2.2.2", "vault"), ("2.7.4", "bao"):
            self.assertEqual(self.answer(text, version=version, plugin=plugin)["answer"], "no")

    def test_a_star_inside_a_name(self):
        for name in "*-dev", "svc-*-x", "a-", "a b":
            for folder in "auth/userpass/users", "auth/approle/role", "auth/token/roles":
                text = rule(f"{folder}/{name}", "create", "update") + rule(folder, "list")
                text += rule(f"auth/token/create/{name}", "update")
                self.assertEqual(self.answer(text)["answer"], "no", (folder, name))
        text = rule("auth/userpass/users/svc-*", "create") + rule("auth/userpass/users", "list")
        self.assertEqual(self.answer(text)["answer"], "yes")

    def test_delete_and_write_anew(self):
        for path in "auth/userpass/users/bob", "auth/token/roles/bob", "auth/approle/role/bob":
            text = rule(path, "create", "delete", "read") + rule(path.rpartition("/")[0], "list")
            text += rule("auth/token/create/bob", "update")
            result = self.answer(
                text, {path: {"token_policies": ["x"], "allowed_policies": ["x"]}},
                {path.rpartition("/")[0]: ["bob"]},
            )  # fmt: skip
            self.assertEqual(result["answer"], "not certain", path)
            self.assertIn("anew", str(result))

    def test_delete_what_ties_it_to_a_policy(self):
        for name in "group", "entity", "group-alias", "entity-alias", "alias", "persona":
            for limits, wanted in (rule("sys/policies/acl/*", "deny"), "not certain"), ("", "no"):
                text = rule("sys/policies/acl/mine", "read") + rule(f"identity/{name}/id/*", "delete")
                text += rule("sys/policies/acl/limits", "read")
                result = self.answer(
                    text, policies={"limits": limits}, own=("mine", "limits"),
                    me={"policies": ["mine"], "identity_policies": ["limits"], "entity_id": "e1"},
                )  # fmt: skip
                self.assertEqual(result["answer"], wanted, name)

    def test_a_role_that_allows_and_forbids_default(self):
        text = rule("auth/token/create/ops", "update", more='denied_parameters = {"policies" = []}')
        text += rule("auth/token/roles/ops", "read")
        for denied, wanted in (["default"], None), ([], "yes"):
            role = {"allowed_policies": ["admin", "default"], "disallowed_policies": denied}
            result = self.answer(text, {"auth/token/roles/ops": role})
            self.assertEqual(result["answer"] == "yes", wanted == "yes")

    def test_only_policies_of_the_entity(self):
        """A token without any policy of its own still has those of its entity."""
        text = rule("auth/token/roles/ed", "create", "update", "read") + rule("auth/token/create/*", "update")
        text += rule("auth/token/roles/r", "read") + rule("auth/token/roles", "list")
        for allowed, wanted in (["default"], "yes"), (["x"], "not certain"):
            result = self.answer(
                text, {"auth/token/roles/r": {"allowed_policies": allowed}}, {"auth/token/roles": ["r"]},
                {"default": rule("auth/token/roles/ed", "deny"), "x": rule("auth/token/roles/ed", "deny")},
                {"policies": ["default"], "identity_policies": ["mine"], "entity_id": "e1"}, ["default", "mine"],
            )  # fmt: skip
            self.assertEqual(result["answer"], wanted)
            if wanted == "yes":
                self.assertEqual(result["steps"][0]["do"], "use_token_role")

    def test_a_rule_with_a_slash_keeps_the_limits(self):
        """Only one of the two rules counts, and which one depends on the version."""
        path = "sys/policies/acl/mine/"
        note = 'allowed_parameters = {"note" = []}'
        wide = rule("sys/policies/acl/*", "read", "update", more=note)
        for text, versions in (
            (rule("sys/policies/acl/*", "read") + rule(path, "update", more='min_wrapping_ttl = "1h"'), ["2.2.2"]),
            (rule("sys/policies/acl/*", "read") + rule(path, "update", more=note), ["2.2.2"]),
            (wide + rule(path, "update"), ["1.20.4", "2.7.4"]),
        ):
            for version in versions:
                plugin = "bao" if version == "2.7.4" else "vault"
                server = Fake({"mine": text}, ["mine"], version=version, plugin=plugin)
                self.assertNotEqual(kelvost.examine(server)["full_control"]["answer"], "yes", (text, version))

    def test_a_batch_token_that_may_change_its_login(self):
        text = rule("auth/token/create", "update", "sudo")
        for more, wanted in ("", "no"), (rule("sys/mounts/auth/jwt/tune", "update", "sudo"), "not certain"):
            self.assertEqual(self.answer(text + more, me={"type": "batch"})["answer"], wanted)
        more = rule("sys/mounts/*", "update")
        self.assertEqual(self.answer(more)["answer"], "no")

    def test_the_policy_default_ceiling(self):
        """Its name looks special, but it can be written like any other."""
        text = rule("sys/policies/acl/default-ceiling", "update")
        result = self.answer(text, policies={"default-ceiling": ""}, own=("mine", "default-ceiling"))
        self.assertEqual(result["answer"], "yes")

    def test_a_password_where_logins_give_batch_tokens(self):
        text = rule("auth/userpass/users/bob/password", "update") + rule("auth/userpass/users/bob", "read")
        policies = {"admin": ADMIN, "free": rule("auth/token/create", "update", "sudo")}
        reads = {"auth/userpass/users/bob": {"token_policies": ["free"], "token_no_default_policy": True}}
        for kind in "service", "batch":
            server = Fake({"mine": text + self.MORE, **policies}, ["mine"], reads)
            ask_ = server.ask

            def tuned(method, path, body=None, ask_=ask_, kind=kind):
                status, data = ask_(method, path, body)
                if path == "sys/internal/ui/mounts":
                    data["auth"]["userpass/"]["config"] = {"token_type": kind}
                return status, data

            server.ask = tuned
            steps = kelvost.examine(server)["full_control"]["steps"] or []
            self.assertEqual("create_token" in [step["do"] for step in steps], kind == "service")

    def test_new_recovery_keys(self):
        """Without any recovery keys, OpenBao gives new ones to anybody who may ask."""
        for path in "sys/rotate/*", "sys/rotate/recovery/init":
            for seal, wanted in (
                ({"recovery_seal": True, "n": 0}, "not certain"),
                ({"recovery_seal": True, "n": 5}, "no"),
                ({"recovery_seal": False, "n": 5}, "no"),
            ):
                server = Fake({"mine": rule(path, "update") + self.MORE}, ["mine"])
                server.seal = seal
                self.assertEqual(kelvost.examine(server)["full_control"]["answer"], wanted)
        server = Fake({"mine": rule("sys/rotate", "update", "sudo") + self.MORE}, ["mine"])
        server.seal = {"recovery_seal": True, "n": 0}
        self.assertEqual(kelvost.examine(server)["full_control"]["answer"], "no")

    def test_a_limit_that_names_the_policies(self):
        def ask(values):
            limit = f'allowed_parameters = {{ "policies" = {values}, "ttl" = [] }}'
            text = rule("auth/token/create", "update", "sudo", more=limit)
            return self.answer(text, policies={"admin": ADMIN, "app": ""})

        result = ask('["app", "dev"]')
        self.assertEqual((result["answer"], result["steps"]), ("not certain", None))
        self.assertNotIn("several", str(result["reasons"]))
        self.assertIn("admin", str(ask('["app", "admin"]')["steps"]))
        self.assertIn("admin", str(ask('["app", "ad*"]')["steps"]))
        self.assertIn("admin", str(ask("[]")["steps"]))
        # Another path without a limit still counts.
        text = rule("auth/token/create", "update", "sudo", more='allowed_parameters = { "policies" = ["app"] }')
        text += rule("auth/token/create-orphan", "update", "sudo")
        result = self.answer(text, policies={"admin": ADMIN})
        self.assertEqual((result["answer"], result["steps"][0]["needs"][0]["path"]), ("yes", "auth/token/create-orphan"))

    def test_a_harmless_token_role_beside_the_right_to_create_tokens(self):
        text = rule("auth/token/create", "update") + rule("auth/token/create/ci", "update")
        text += rule("auth/token/roles/*", "read") + rule("auth/token/roles", "list")
        reads = {"auth/token/roles/ci": {"allowed_policies": ["app"], "orphan": True}}
        result = self.answer(text, reads, {"auth/token/roles": ["ci"]}, policies={"app": rule("kv/data/a", "read")})
        self.assertEqual((result["answer"], result["reasons"]), ("no", []))

    def test_a_policy_of_the_entity_that_it_cannot_read(self):
        text = rule("sys/policies/acl/power", "deny") + rule("auth/token/create/ci", "update")
        text += rule("auth/token/roles/ci", "read") + rule("auth/token/roles", "list")
        for own, wanted in (text, "not certain"), (text.replace('"deny"', '"read"', 1), "yes"):
            result = self.answer(
                own, {"auth/token/roles/ci": {"allowed_policies": ["x"]}}, {"auth/token/roles": ["ci"]},
                policies={"power": rule("sys/policies/acl/power", "update"), "x": ""}, own=("mine", "power"),
                me={"policies": ["mine"], "identity_policies": ["power"], "entity_id": "e1"},
            )  # fmt: skip
            self.assertEqual(result["answer"], wanted)

    def test_a_list_that_should_work(self):
        """The names are missing then, so the report has to say why."""
        server = Fake({"mine": rule("transit/keys", "list") + rule("transit/sign/*", "update")}, ["mine"])
        server.mounts = {"transit/": {"type": "transit"}}
        ask_ = server.ask
        server.ask = lambda method, path, body=None: (
            (403, None) if path == "transit/keys" else ask_(method, path, body)
        )
        self.assertEqual(kelvost.examine(server)["errors"], ["transit/keys"])

    def test_a_list_that_should_not_work(self):
        """What the rules forbid is no error, and what was never asked is none either."""
        for path in "auth/userpass/users", "sys/internal/ui/resultant-acl":
            text = rule("auth/*", "list", "read") + rule("auth/userpass/users/*", "read") + SEE
            server = Fake({"mine": text}, ["mine"])
            ask_ = server.ask

            def ask(method, place, body=None, path=path, ask_=ask_):
                return (403, None) if place == path else ask_(method, place, body)

            server.ask = ask
            self.assertEqual(kelvost.examine(server)["errors"], [], path)
        server = kelvost.Server("https://vault.test", "t")
        server.uses = 0
        self.assertIsNone(server.names("sys/policies/acl"))
        self.assertIsNone(server.names("sys/./policies"))
        self.assertEqual(server.failed, {})

    def test_which_rules_allow_a_list(self):
        """An error only where each server would have to allow it."""
        for text, wanted in (
            (rule("auth/*", "list") + rule("auth/userpass/+", "deny"), False),
            (rule("auth/*", "list") + rule("auth/userpass/users/*", "read"), False),
            (rule("auth/*", "list") + rule("auth/userpass/users", "read"), False),
            (rule("auth/*", "read") + rule("auth/userpass/users", "list"), True),
            (rule("auth/*", "list"), True),
            (rule("auth/+/users", "list"), True),
            (rule("auth/userpass/users", "list", more='min_wrapping_ttl = "1s"'), False),
        ):
            server = Fake({"mine": text + SEE}, ["mine"])
            ask_ = server.ask
            server.ask = lambda method, path, body=None, ask_=ask_: (
                (403, None) if path == "auth/userpass/users" else ask_(method, path, body)
            )
            self.assertEqual("auth/userpass/users" in kelvost.examine(server)["errors"], wanted, text)

    def test_refused_mounts(self):
        for status, wanted in (403, ["sys/internal/ui/mounts"]), (0, []):
            server = Fake({"mine": SEE}, ["mine"])
            ask_ = server.ask
            server.ask = lambda method, path, body=None, status=status, ask_=ask_: (
                (status, None) if path == "sys/internal/ui/mounts" else ask_(method, path, body)
            )
            self.assertEqual(kelvost.examine(server)["errors"], wanted)

    def test_a_name_with_a_space_at_the_end(self):
        server = Fake({"mine": rule("kv/*", "list", "read")}, ["mine"], lists={"kv/metadata/": ["a "]})
        server.me["policies"] = ["root"]
        ask_ = server.ask

        def ask(method, path, body=None):
            if path == "sys/internal/ui/resultant-acl":
                return 200, {"root": True}
            if method == "POST" and "capabilities" in path:  # the server leaves the space out
                return 200, {one.strip(): ["root"] for one in body["paths"]}
            return ask_(method, path, body)

        server.ask = ask
        keys = kelvost.examine(server)["secrets"][0]["keys"]
        self.assertEqual([(key["name"], "read" in key["can"]) for key in keys], [("a ", True)])

    def test_unlock_a_user(self):
        self.assertEqual(answer(rule("sys/locked-users/+/unlock/+", "update") + SEE), "no")

    def test_a_folder_beside_the_transit_keys(self):
        # Some versions list import/ there, once a key was imported.
        text = rule("transit/keys", "list") + rule("transit/decrypt/*", "update") + rule("transit/keys/*", "read")
        reads = {"transit/keys/a": {"supports_decryption": True}}
        server = Fake({"mine": text}, ["mine"], reads, {"transit/keys": ["import/", "a", ""]})
        server.mounts = {"transit/": {"type": "transit"}}
        uses = [use["name"] for one in kelvost.examine(server)["secrets"] for use in one.get("uses", ())]
        self.assertEqual(uses, ["a"])

    def test_what_makes_it_doubt(self):
        def answer(change):
            server = Fake({"mine": self.MORE}, ["mine"])
            ask_ = server.ask
            server.ask = lambda method, path, body=None: change(server, path) or ask_(method, path, body)
            return kelvost.examine(server)

        self.assertEqual(answer(lambda *_: None)["full_control"]["answer"], "no")

        def fails(server, path):
            if path == "sys/policies/acl/mine":
                server.failed[path] = 502
                return 502, None

        for change in (
            fails,
            lambda _, path: (200, {}) if path == "sys/internal/ui/resultant-acl" else None,
            lambda _, path: (200, {"exact_paths": {}}) if path == "sys/internal/ui/resultant-acl" else None,
            lambda _, path: (404, None) if path == "sys/internal/ui/mounts" else None,
            lambda _, path: (200, {}) if path == "sys/internal/ui/mounts" else None,
            lambda _, path: (200, {"keys": ["team/"]}) if path == "sys/internal/ui/namespaces" else None,
        ):
            self.assertEqual(answer(change)["full_control"]["answer"], "not certain")
        for status, wanted in (400, "not certain"), (403, "not certain"), (404, "no"):
            report = answer(lambda _, path: (status, None) if path == "sys/internal/ui/namespaces" else None)
            self.assertEqual(report["full_control"]["answer"], wanted)
        with self.assertRaisesRegex(kelvost.Failure, "sealed"):
            answer(lambda _, path: (200, {"sealed": True}) if path == "sys/seal-status" else None)
        with self.assertRaisesRegex(kelvost.Failure, "a few more times"):
            answer(lambda _, path: (200, {"num_uses": 9}) if path == "auth/token/lookup-self" else None)

    def test_a_star_in_the_list_of_forbidden_policies(self):
        # Only a letter there. The list with patterns is another one.
        text = rule("auth/token/create/ci", "update") + rule("auth/token/roles/ci", "read")
        for data, wanted in (
            ({"disallowed_policies": ["adm*"]}, "yes"),
            ({"disallowed_policies": [" Admin"]}, "no"),
            ({"disallowed_policies_glob": ["adm*"]}, "no"),
        ):
            result = self.answer(text, {"auth/token/roles/ci": {**data, "orphan": True}})
            self.assertEqual(result["answer"], wanted, data)

    def test_upper_case_behind_a_prefix(self):
        text = rule("sys/policies/acl/team-*", "update") + rule("sys/policies/acl/team-ops", "read")
        for version, wanted in ("1.20.4", "not certain"), ("2.2.2", "no"):
            result = self.answer(
                text, policies={"team-ops": ""}, own=("mine", "team-ops"), version=version
            )
            self.assertEqual(result["answer"], wanted)
        self.assertEqual(result["steps"], None)

    def test_an_entity_that_was_merged(self):
        """The server still shows the old ID then, but does not take it in a request."""
        seen = rule("identity/entity/id/e1", "read")
        for text in rule("identity/entity", "update"), rule("identity/group", "update"):
            for more, reads, wanted in (
                (seen, {"identity/entity/id/e1": {"name": "x"}}, "yes"),
                (seen, {}, "not certain"),
                ("", {}, "not certain"),
            ):
                found = self.answer(text + more, reads, me={"entity_id": "e1"})
                self.assertEqual(found["answer"], wanted, text)
            self.assertIn("merged", str(found["steps"]))

    def test_a_limit_of_zero(self):
        text = rule("auth/token/create/ops", "update") + rule("auth/token/roles/ops", "read") + SEE
        path = "sys/policies/acl/ops"
        for more, wanted in (
            ('min_wrapping_ttl = "0s"', "yes"), ("max_wrapping_ttl = 0", "yes"), ("expiration = 4000000000", "not certain"),
            ('min_wrapping_ttl = "10s"', "not certain"),
        ):  # fmt: skip
            server = Fake(
                {"mine": text, "ops": rule(path, "update", more=more)}, ["mine"],
                {"auth/token/roles/ops": {"allowed_policies": ["ops"]}},
            )  # fmt: skip
            self.assertEqual(kelvost.examine(server)["full_control"]["answer"], wanted, more)
        self.assertIn("4000000000", str(kelvost.rights_of(rule("a", "read", more="expiration = 4000000000"))[0].rules["a"].extra))
        self.assertEqual([kelvost.not_zero(one) for one in ("0", "0h0m", "1h0m", 5, None)], [False, False, True, True, False])

    def test_a_rule_with_a_space_at_the_end(self):
        """Newer servers never use such a rule, older ones do if the request has the space, too."""
        for version, plugin, wanted in (
            ("2.1.1", "vault", "not certain"), ("2.2.2", "vault", "no"), ("2.7.4", "bao", "no"),
        ):  # fmt: skip
            for text in (
                rule("sys/policies/acl/mine ", "update") + SEE,
                rule("sys/policies/acl/team ", "update") + rule("auth/token/create", "update", "sudo") + SEE,
            ):
                server = Fake({"mine": text}, ["mine"], version=version, plugin=plugin)
                found = kelvost.examine(server)["full_control"]
                self.assertEqual(found["answer"], wanted, (version, text))

    def test_delete_with_a_space(self):
        text = rule("sys/policies/acl/mine", "update") + rule("sys/policies/acl/+", "read", "delete")
        guard = rule("sys/policies/acl/mine", "deny") + rule("sys/policies/acl/1", "deny")
        found = self.answer(text, policies={"1": guard}, own=("mine", "1"), version="2.1.1")
        self.assertIn("delete its policy 1", str(found["reasons"]))

    def test_a_hidden_version(self):
        self.assertEqual(self.answer("", version="2.2.2")["answer"], "no")
        self.assertEqual(self.answer("", version="")["answer"], "not certain")

    def test_uses_are_left_for_the_steps(self):
        server = Fake({"mine": rule("sys/policies/acl/mine", "update", "read") + rule("kv/*", "list")}, ["mine"])
        ask_ = server.ask

        def ask(method, path, body=None):
            if path not in ("sys/seal-status", "sys/wrapping/lookup") and server.uses is not None:
                if server.uses <= server.kept:
                    server.cut = True
                    return 0, None
                server.uses -= 1
            return ask_(method, path, body)

        server.ask = ask
        server.folders = {"kv/metadata/": [f"{n}/" for n in range(50)]}
        server.me["num_uses"] = 20
        report = kelvost.examine(server, True)
        self.assertIn("2 uses of the given token are enough", str(report["full_control"]["steps"][0]["conditions"]))
        self.assertEqual(server.uses, 2)  # one to write the policy, one to use it
        self.assertIn("(it has 2 left)", str(report["full_control"]["steps"][0]["conditions"]))

    def test_a_root_token_with_few_uses(self):
        for left, wanted in (3, "yes"), (0, "not certain"):
            server = Fake({"root": ""}, ["root"])
            server.me["num_uses"] = 9
            ask_ = server.ask

            def ask(method, path, body=None):
                if path == "sys/internal/ui/resultant-acl":
                    return 200, {"root": True}
                if server.uses is not None:
                    server.uses = left
                return ask_(method, path, body)

            server.ask = ask
            report = kelvost.examine(server, True)
            self.assertEqual(report["full_control"]["answer"], wanted)
            self.assertIn("has left: 3" if left else "no uses left", str(report))

    def test_few_uses_of_a_token_that_may_not_look_itself_up(self):
        mine = rule("sys/policies/acl/ci-*", "create", "read", "update") + SEE
        mine += rule("auth/userpass/users/*", "create", "update") + rule("auth/userpass/users", "list")
        server = Fake({"mine": mine}, ["mine"])
        ask_ = server.ask
        server.ask = lambda method, path, body=None: (
            (403, None) if path == "auth/token/lookup-self" else ask_(method, path, body)
        )
        found = kelvost.examine(server, True)["full_control"]
        self.assertEqual(found["answer"], "not certain")
        self.assertIn("has enough uses left", str(found["steps"][0]["conditions"]))

    def test_more_uses_than_it_has(self):
        server = Fake({"mine": rule("sys/policies/acl/mine", "update", "create", "read")}, ["mine"])
        server.me["num_uses"] = 1
        found = kelvost.examine(server, True)["full_control"]
        self.assertIn("the steps need 2 uses, and it has 1 left", str(found["steps"][0]["conditions"]))

    def test_a_hidden_version_and_a_group_in_upper_case(self):
        text = rule("identity/group/name/Ops", "read", "update") + SEE_ENTITY
        group = {"identity/group/name/Ops": {"id": "g", "name": "Ops", "type": "internal", "policies": []}}
        for version, wanted in ("2.1.1", "yes"), ("2.2.2", "not certain"), ("", "not certain"):
            found = self.answer(text, {**group, **ENTITY}, policies={"admin": ADMIN}, version=version,
                                me={"entity_id": "e1"})  # fmt: skip
            self.assertEqual(found["answer"], wanted, version)

    def test_strange_numbers_in_a_policy(self):
        self.assertFalse(kelvost.not_zero("0h0m0s"))
        self.assertTrue(kelvost.not_zero("0" * 60 + "1s"))  # and it does not take for ever
        rights, _ = kelvost.rights_of('path "a" { capabilities = ["read"] expiration = 0 }')
        self.assertFalse(rights.rules)
        with self.assertRaises(kelvost.Unreadable):
            kelvost.rights_of('path "a" { capabilities = ["read"] comment = ' + "9" * 5000 + " }")

    def test_a_token_that_may_not_look_itself_up(self):
        """It may be a batch token or have a limit on its uses, and then it cannot create tokens."""
        text = rule("sys/policies/acl/ci-*", "create", "read", "update") + SEE
        text += rule("auth/token/create", "update", "sudo")
        for token, seen, wanted, steps in (
            ("hvs.x", True, "yes", 2), ("hvs.x", False, "not certain", 2),
            ("hvb.x", False, "not certain", 0), ("b.x", False, "not certain", 0),
        ):  # fmt: skip
            server = Fake({"mine": text}, ["mine"])
            server.token = token
            ask_ = server.ask

            def ask(method, path, body=None):
                if path == "auth/token/lookup-self" and not seen:
                    return 403, None
                return ask_(method, path, body)

            server.ask = ask
            found = kelvost.examine(server, True)["full_control"]
            self.assertEqual((found["answer"], len(found["steps"] or ())), (wanted, steps), token)
            self.assertEqual("no limit on its uses" in str(found["steps"]), steps > 0 and not seen)

    def test_a_rule_that_hides_one_with_a_slash(self):
        for path, more in ("auth/token/create", ""), ("sys/policies/acl/team", rule("auth/token/create", "update")):
            maker = rule(path + "/", "update", "sudo") + more
            hides = rule(path, "read" if more else "update")
            for version, plugin, wanted in (
                ("2.2.2", "vault", "not certain"), ("1.20.4", "vault", "no"), ("2.7.4", "bao", "no"),
            ):  # fmt: skip
                server = Fake(
                    {"mine": maker + SEE, "base": hides, "team": "", "admin": ADMIN}, ["mine", "base", "team"],
                    version=version, plugin=plugin,
                )  # fmt: skip
                self.assertEqual(kelvost.examine(server)["full_control"]["answer"], wanted, (path, version))

    def test_a_wide_rule_hidden_by_one_with_a_slash(self):
        """The server looks for both forms of an exact rule before it looks at a + or *."""
        hides = rule("auth/token/create/", "update") + rule("auth/token/create-orphan/", "read")
        for version, plugin, steps in ("2.2.2", "vault", 3), ("1.20.4", "vault", 2), ("2.7.4", "bao", 2):
            server = Fake(
                {"mine": rule("auth/token/+", "update", "sudo") + SEE, "base": hides, "admin": ADMIN},
                ["mine", "base"], version=version, plugin=plugin,
            )  # fmt: skip
            found = kelvost.examine(server)["full_control"]
            self.assertEqual((found["answer"], len(found["steps"])), ("yes", steps), version)

    def test_a_policy_with_a_slash_that_it_cannot_read(self):
        """The policy default may take a right away, by either form of the path."""
        mine = rule("auth/token/create/r", "update", more='allowed_parameters = { "policies" = [] }')
        mine += rule("auth/token/roles/r", "read") + rule("auth/token/roles", "list") + rule("sys/policies/acl", "list")
        mine += "".join(rule("sys/policies/acl/" + name, "read") for name in ("mine", "maker", "admin"))
        for end in "", "/":
            hides = rule("auth/token/create" + end, "read") + rule("auth/token/create-orphan" + end, "read")
            server = Fake(
                {"mine": mine, "maker": rule("auth/token/*", "update", "sudo"), "default": hides, "admin": ADMIN},
                ["mine", "default"], {"auth/token/roles/r": {"allowed_policies": ["maker"], "orphan": True}},
                {"auth/token/roles": ["r"]},
            )  # fmt: skip
            self.assertEqual(kelvost.examine(server)["full_control"]["answer"], "not certain", end)

    def test_rules_that_overlap(self):
        for one, two, newer, older in (
            ("auth/token/+", "auth/token/create/", True, False), ("a/b", "a/b/", True, False),
            ("a/+/", "a/b", True, False), ("a/*", "a/b", True, True), ("a/b", "a/c", False, False),
        ):  # fmt: skip
            for either, wanted in (True, newer), (False, older):
                with unittest.mock.patch.object(kelvost.Rights, "either_slash", either):
                    self.assertEqual((kelvost.overlap(one, two), kelvost.overlap(two, one)), (wanted, wanted))

    def test_rights_that_sound_like_more_than_they_are(self):
        for text, wanted in (
            (rule("sys/mounts", "create", "update"), ""), (rule("sys/raw/*", "read"), ""),
            (rule("sys/storage/raft/snapshot-auto/config", "read"), ""),
            (rule("+/+/+/+/+/sys/auth", "read"), ""), (rule("sys/raw/*", "read", "sudo"), "data of the whole server"),
            (rule("sys/storage/raft/snapshot", "read"), "a copy of all data, encrypted"),
            (rule("identity/oidc/token/a", "read"), "a signed token"),
        ):
            found = self.answer(text)
            self.assertEqual(found["answer"], "not certain" if wanted else "no", text)
            self.assertIn(wanted, str(found["reasons"]))

    def test_what_it_says_if_it_cannot_see_names(self):
        role = "auth/approle/role/"
        for text, wanted in (
            (rule("auth/token/create", "update", "sudo"), "create a token with the policy NAME (auth/token/create)"),
            (rule(role + "+/role-id", "read"), "the role ID of an AppRole at auth/approle"),
            (rule(role + "dev/secret-id", "update"), "(if it knows the role ID of dev), but not see its rights"),
        ):
            server = Fake({"mine": text}, ["mine"])
            reasons = kelvost.examine(server)["full_control"]["reasons"]
            self.assertIn(wanted, str(reasons))
            self.assertNotIn("kelvost at", str(reasons))

    def test_a_group_that_has_policies(self):
        """The server replaces the whole list, so the step says what has to stay in it."""
        path = "identity/group/id/g1"
        group = {"name": "ops", "type": "internal", "policies": ["b"]}
        found = self.answer(
            rule(path, "read", "update") + SEE_ENTITY, {path: group, **ENTITY}, me={"entity_id": "e1"},
            policies={"b": ""},
        )  # fmt: skip
        self.assertIn("to its policies (send b again, which it has)", found["steps"][0]["text"])
        group["policies"] = ["b", "Freeze"]
        found = self.answer(
            rule(path, "read", "update") + SEE_ENTITY, {path: group, **ENTITY}, me={"entity_id": "e1"},
            policies={"b": "", "freeze": rule("sys/*", "deny")},
        )  # fmt: skip
        self.assertEqual((found["answer"], found["steps"][0]["keep"]), ("yes", ["b"]))
        self.assertIn("(send b again, which it has, and leave out freeze", found["steps"][0]["text"])

    def test_a_group_that_has_the_policy_already(self):
        path = "identity/group/id/g1"
        group = {"name": "ops", "type": "internal", "policies": ["editor"]}
        policies = {
            "mine": rule(path, "read", "update") + SEE_ENTITY + SEE,
            "editor": rule("sys/policies/acl/*", "create", "update"),
        }
        server = Fake(policies, ["mine"], {path: group, **ENTITY})
        server.me["entity_id"] = "e1"
        found = kelvost.examine(server)["full_control"]
        self.assertEqual((found["answer"], found["steps"][0]["policy"]), ("yes", "editor"))
        self.assertNotIn("leave out", found["steps"][0]["text"])

    def test_which_policies_of_a_group_are_harmless(self):
        for text, wanted in (
            ("", True), (rule("kv/data/a", "read"), True), (rule("auth/token/lookup-self", "read"), True),
            (rule("kv/data/a", "deny"), False), (rule("sys/policies/acl/a", "read"), False),
            (rule("+/policies/acl/a", "read"), False), ("nonsense {", False),
            (rule("kv/data/a", "update", more='denied_parameters = { "a" = [] }'), False),
            (rule("sys/policies/acl/{{identity.entity.metadata.team}}-*", "read"), False),
        ):
            path = "identity/group/id/g1"
            group = {"name": "ops", "type": "internal", "policies": ["b"]}
            found = self.answer(
                rule(path, "read", "update") + SEE_ENTITY, {path: group, **ENTITY}, me={"entity_id": "e1"},
                policies={"b": text},
            )  # fmt: skip
            self.assertEqual(found["steps"][0]["keep"], ["b"] if wanted else [], text)

    def test_an_ordinary_role(self):
        """Its own login gives nothing new, so it is no reason against a "no"."""
        for path, meta in ("auth/approle/login", {"role_name": "dev"}), ("auth/userpass/login/bob", {}):
            server = Fake({"mine": rule("kv/data/x", "read")}, ["mine"])
            server.me.update(path=path, meta=meta)
            self.assertEqual(kelvost.examine(server)["full_control"]["answer"], "no", path)

    def test_its_own_role_without_a_list(self):
        for name in "dev", "+":
            server = Fake(
                {"mine": rule(f"auth/approle/role/{name}/policies", "update") + SEE, "admin": ADMIN}, ["mine"],
            )  # fmt: skip
            server.me.update(path="auth/approle/login", meta={"role_name": "dev"})
            found = kelvost.examine(server)["full_control"]
            self.assertEqual(found["answer"], "not certain", name)
            self.assertIn("give the AppRole dev", found["steps"][0]["text"])

    def test_rights_with_a_slash_at_the_end(self):
        for path in "sys/storage/raft/snapshot/", "identity/oidc/token/a/":
            for version, wanted in ("2.2.2", "not certain"), ("1.20.4", "no"):
                server = Fake({"mine": rule(path, "read") + SEE}, ["mine"], version=version)
                self.assertEqual(kelvost.examine(server)["full_control"]["answer"], wanted, (path, version))

    def test_what_it_says_about_its_own_user(self):
        server = Fake({"mine": rule("auth/userpass/users/bob/password", "update")}, ["mine"])
        server.me["path"] = "auth/userpass/login/bob"
        self.assertIn("log in as its own user bob", str(kelvost.examine(server)["full_control"]["reasons"]))

    def test_names_that_a_role_allows(self):
        text = rule("auth/token/create/ops", "update") + rule("auth/token/roles/ops", "read")
        server = Fake({"mine": text}, ["mine"], {"auth/token/roles/ops": {"allowed_policies_glob": ["team-*"]}})
        self.assertIn("names that the role allows", str(kelvost.examine(server)["full_control"]["reasons"]))

    def test_nobody_deletes_the_policy_default(self):
        server = Fake({"mine": rule("sys/policies/acl/default", "delete") + SEE, "default": ""}, ["mine", "default"])
        self.assertEqual(kelvost.examine(server)["full_control"]["answer"], "no")

    def test_many_users_in_one_line(self):
        users = "auth/userpass/users"
        text = rule(users + "/+/password", "update") + rule(users + "/*", "read") + rule(users, "list")
        names = [f"u{n}" for n in range(9)]
        found = self.answer(text, {f"{users}/{name}": {"token_policies": []} for name in names}, {users: names})
        about = [one for one in found["reasons"] if "whose groups" in one]
        self.assertEqual(about, [
            "it can log in as the user u0, the user u1, the user u2 and 6 more at auth/userpass, "
            "whose groups may give it more",
        ])  # fmt: skip

    def test_a_group_with_a_policy_in_upper_case(self):
        path = "identity/group/id/g1"
        text = rule(path, "read", "update", more='denied_parameters = { "policies" = [] }') + SEE_ENTITY
        group = {"name": "g1", "type": "internal", "policies": ["Ops"]}
        ops = rule("sys/policies/acl/ops", "update")
        found = self.answer(text, {path: group, **ENTITY}, policies={"ops": ops}, me={"entity_id": "e1"})
        self.assertEqual(found["answer"], "yes")

    def test_an_entry_twice(self):
        """Servers treat this in different ways, so it says that it does not understand the policy."""
        text = rule("auth/token/create/ops", "update") + rule("auth/token/roles/ops", "read") + SEE
        for entry in (
            'path "sys/policies/acl/*" { capabilities = ["update"] capabilities = ["read"] }',
            'path "sys/policies/acl/*" { capabilities = ["deny"] capabilities = ["update"] }',
            '{"path": {"sys/policies/acl/*": {"capabilities": ["update"]}, "sys/policies/acl/*": {}}}',
        ):
            server = Fake(
                {"mine": text, "ops": entry}, ["mine"], {"auth/token/roles/ops": {"allowed_policies": ["ops"]}}
            )
            self.assertEqual(kelvost.examine(server)["full_control"]["answer"], "not certain", entry)
        twice = rule("sys/policies/acl/ops", "update") + rule("sys/policies/acl/ops", "read")
        server = Fake({"mine": text, "ops": twice}, ["mine"], {"auth/token/roles/ops": {"allowed_policies": ["ops"]}})
        self.assertEqual(kelvost.examine(server)["full_control"]["answer"], "yes")

    def test_a_policy_of_the_entity_in_upper_case(self):
        own = {"policies": ["default"], "identity_policies": ["Ops "], "entity_id": "e1"}
        server = Fake({"default": SEE, "ops": rule("sys/policies/acl/ops", "update", "read")}, ["default", "ops"])
        server.me.update(own)
        self.assertEqual(kelvost.examine(server)["full_control"]["answer"], "yes")

    def test_a_name_with_an_at_sign(self):
        """A rule may have one, but no such user or role can be made. If there is one, it counts."""
        for path in "auth/userpass/users/svc@corp", "auth/approle/role/svc@corp", "auth/token/roles/svc@corp":
            text = rule(path, "create", "update", "read") + rule("auth/token/create/svc@corp", "update")
            folder = path.rpartition("/")[0]
            text += rule(folder, "list")
            for plugin, version in ("vault", "2.2.2"), ("bao", "2.7.4"):
                found = self.answer(text, lists={folder: ["bob"]}, plugin=plugin, version=version)
                self.assertEqual(found["answer"], "no", path)
        text = rule("auth/userpass/users/a@b", "create", "update") + rule("auth/userpass/users", "list")
        self.assertEqual(self.answer(text, plugin="bao", version="2.8.0")["answer"], "not certain")
        text = rule("auth/userpass/users/*", "update", "read") + rule("auth/userpass/users", "list")
        reads = {"auth/userpass/users/a@b": {"token_policies": ["admin"]}}
        found = self.answer(text, reads, {"auth/userpass/users": ["a@b"]})
        self.assertIn("a@b", str(found["steps"]))

    def test_a_space_beside_the_name_of_a_policy(self):
        for allowed, name in ("team-*", "team-1"), ("app*", "app"):
            text = rule(f"sys/policies/acl/{allowed}", "update") + rule(f"sys/policies/acl/{name}", "read")
            for version, wanted in ("2.1.1", "not certain"), ("2.1.2", "no"):
                result = self.answer(text, policies={name: ""}, own=("mine", name), version=version)
                self.assertEqual(result["answer"], wanted, (allowed, version))
                if result["steps"]:
                    self.assertIn("space", str(result["steps"][0]["conditions"]))
        text = rule("sys/policies/acl/+", "update") + rule("sys/policies/acl/1*", "read")
        text += rule("sys/policies/acl/mine", "read") + rule("sys/policies/acl/admin", "read")
        result = self.answer(text, policies={"1a": ""}, own=("mine", "1a"), version="2.1.1")
        self.assertNotEqual(result["answer"], "no")
        report = kelvost.examine(Fake(
            {"app": rule("sys/policies/acl/app*", "update") + rule("sys/policies/acl/app", "read")}, ["app"],
            version="2.1.1",
        ))  # fmt: skip
        with contextlib.redirect_stdout(io.StringIO()) as out:
            kelvost.show(report)
        self.assertIn('"sys/policies/acl/app "', out.getvalue())

    def test_delete_a_policy_in_another_spelling(self):
        text = rule("sys/policies/acl/mine", "update") + rule("sys/policies/acl/team-*", "read", "delete")
        for name in "team-guard", "team-1":
            guard = rule("sys/policies/acl/mine", "deny") + rule(f"sys/policies/acl/{name}", "deny")
            for version, wanted in ("2.1.1", "not certain"), ("2.1.2", "no"):
                result = self.answer(text, policies={name: guard}, own=("mine", name), version=version)
                self.assertEqual(result["answer"], wanted, (name, version))

    def test_a_group_in_upper_case(self):
        text = rule("identity/group/name/Admins", "create", "update", "read")
        text += rule("sys/policies/acl/ops-*", "update", "read")
        for version, wanted in ("2.1.1", "yes"), ("2.1.2", "not certain"):
            group = {"id": "g1", "name": "Admins", "type": "internal", "policies": ["ops-a"]}
            server = Fake(
                {"mine": text + SEE_ENTITY + SEE, "ops-a": ""}, ["mine"],
                {"identity/group/name/Admins": group, **ENTITY},
                version=version,
            )  # fmt: skip
            server.me["entity_id"] = "e1"
            self.assertEqual(kelvost.examine(server)["full_control"]["answer"], wanted)

    def test_a_star_as_a_name_from_the_login(self):
        text = rule("auth/token/create/ops", "update") + rule("auth/token/roles/ops", "read") + SEE
        text += rule("identity/entity/id/e1", "read")
        team = rule("sys/policies/acl/{{identity.entity.metadata.team}}", "update")
        for version, name, wanted in (
            ("2.0.0", "*", "yes"), ("2.0.1", "*", "not certain"), ("", "*", "not certain"),
            ("2.0.3", "a/b", "no"), ("2.0.4", "a/b", "not certain"), ("2.0.4", "ab", "no"),
        ):  # fmt: skip
            server = Fake(
                {"mine": text, "team": team}, ["mine"],
                {
                    "auth/token/roles/ops": {"allowed_policies": ["team"]},
                    "identity/entity/id/e1": {"name": "svc", "metadata": {"team": name}},
                },
                version=version,
            )  # fmt: skip
            server.me["entity_id"] = "e1"
            self.assertEqual(kelvost.examine(server)["full_control"]["answer"], wanted, version)

    def test_an_exact_rule_with_a_slash_at_the_end(self):
        text = rule("auth/userpass/users/bob/", "create", "update") + rule("auth/userpass/users", "list")
        for version, wanted in ("2.2.2", "yes"), ("2.2.1", "no"):
            self.assertEqual(self.answer(text, version=version)["answer"], wanted)

    def test_a_prefix_where_names_can_be_read_but_not_listed(self):
        # That there is no user dev-new says nothing about others that begin with dev-.
        for text in (
            rule("auth/userpass/users/dev-*", "read", "update"),
            rule("auth/token/create/ci-*", "update") + rule("auth/token/roles/ci-*", "read"),
            rule("auth/approle/role/dev-*", "read", "update"),
        ):
            result = self.answer(text)
            self.assertEqual(result["answer"], "not certain", text)
            self.assertIn("not see which", str(result["reasons"]))
        text = rule("auth/token/create/ci", "update") + rule("auth/token/roles/ci", "read")
        self.assertEqual(self.answer(text)["answer"], "no")  # this one is really not there

    def test_new_names_come_before_those_that_exist(self):
        text = rule("auth/userpass/users/dev-*", "create", "update", "read") + rule("auth/userpass/users", "list")
        reads = {"auth/userpass/users/dev-al": {"token_policies": ["x"]}}
        result = self.answer(text, reads, {"auth/userpass/users": ["dev-al"]})
        self.assertIn("dev-new", result["steps"][0]["text"])

    def test_an_approle_that_can_do_without_a_secret_id(self):
        role = "auth/approle/role/app"
        text = rule(role + "/*", "read", "update") + rule(role, "read")
        text += rule(role + "/secret-id", "deny") + rule(role + "/custom-secret-id", "deny")
        result = self.answer(text, {role: {"token_policies": ["admin"], "bind_secret_id": True}})
        self.assertEqual(result["answer"], "not certain")

    def test_mounts_that_the_server_hides(self):
        text = rule("k*", "read", "list") + rule("kvx/", "deny") + SEE
        self.assertIn("kvx/", str(kelvost.examine(Fake({"mine": text}, ["mine"]))["notes"]))
        text = rule("k*", "read", "list") + rule("kv/data/a", "deny") + SEE
        self.assertEqual(kelvost.examine(Fake({"mine": text}, ["mine"]))["notes"], [])
        text = rule("auth/ld*", "update") + rule("auth/ldap/", "deny")
        self.assertIn("auth/ldap/", str(self.answer(text)["reasons"]))

    def test_the_steps_name_what_leaves_the_entity(self):
        text = rule("auth/token/create", "update", "sudo") + rule("sys/policies/acl/team", "update")
        for entity in "", "e1":
            result = self.answer(text, me={"entity_id": entity})
            self.assertEqual("no_parent=true" in str(result["steps"]), bool(entity))

    def test_words_for_secrets(self):
        lists = {"kv/metadata/": ["a"], "old/": ["a"]}
        for path, more, wanted in (
            ("old/a", "patch", []),
            ("kv/data/a", "patch", ["change"]),
            ("kv/destroy/a", "update", ["destroy"]),
            ("kv/destroy/a", "no versions", []),
        ):
            limits = 'denied_parameters = {"versions" = []}' if more == "no versions" else ""
            text = rule(path, more.replace("no versions", "update"), more=limits) + rule("kv/metadata/*", "list") + rule("old/", "list") + SEE
            server = Fake({"mine": text}, ["mine"], lists=lists)
            server.mounts = {
                "kv/": {"type": "kv", "options": {"version": "2"}}, "old/": {"type": "kv", "options": {}},
                "plugin/": {"type": "x", "running_plugin_version": "v1+builtin.vault"},
            }  # fmt: skip
            report = kelvost.examine(server)
            engine = next(one for one in report["secrets"] if path.startswith(one["path"]))
            self.assertEqual(engine["keys"][0]["can"], wanted)


class Network(unittest.TestCase):
    """The requests themselves, with a small server on this computer."""

    def serve(self, answers, place="/login", certificate=None):
        """A server that gives these answers one after the other, and what it was asked."""
        asked = []

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                asked.append((self.command, self.path, self.client_address))
                status, text = answers[min(len(asked), len(answers)) - 1]
                self.send_response(status)
                self.send_header("Content-Length", str(len(text)))
                if status == 302:
                    self.send_header("Location", place)
                if status == 429:
                    self.send_header("Retry-After", "0")
                self.end_headers()
                self.wfile.write(text)

            do_POST = do_GET

            def log_message(self, *_):
                pass

        web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        web.daemon_threads = True
        if certificate:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certificate)
            web.socket = context.wrap_socket(web.socket, server_side=True, do_handshake_on_connect=False)
            web.handle_error = lambda *_: None
        threading.Thread(target=web.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(web.server_close)
        self.addCleanup(web.shutdown)
        server = kelvost.Server(f"http://127.0.0.1:{web.server_port}", "secret-token")
        self.addCleanup(lambda: server.link and server.link.close())
        return server, asked

    def test_sent_on_to_another_address(self):
        server, asked = self.serve([(302, b"")], "https://other.example/v1/x")
        with self.assertRaisesRegex(kelvost.Failure, "https://other.example. Use that"):
            server.read("sys/policies/acl/a")
        self.assertEqual(len(asked), 1)

    def test_sealed_in_between(self):
        server, _ = self.serve([(503, b'{"errors": ["Vault is sealed"]}')])
        with self.assertRaisesRegex(kelvost.Failure, "sealed"):
            server.read("sys/policies/acl/a")

    @unittest.skipUnless(shutil.which("openssl"), "needs openssl to make a certificate")
    def test_certificates(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder)
        both, alone = os.path.join(folder, "both.pem"), os.path.join(folder, "alone.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", both, "-out", alone,
             "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
            check=True, capture_output=True,
        )  # fmt: skip
        with open(alone) as one, open(both, "a") as other:
            other.write(one.read())
        good = (200, b'{"request_id": "r", "data": {"policy": "x"}}')
        for host, insecure, ca_cert, wanted in (
            ("localhost", False, alone, None),
            ("localhost", False, None, "not trusted"),
            ("127.0.0.1", False, alone, "for another name"),
            ("127.0.0.1", True, None, None),
        ):
            plain, asked = self.serve([good], certificate=both)
            server = kelvost.Server(f"https://{host}:{plain.port}", "t", insecure, ca_cert)
            if wanted:
                with self.assertRaisesRegex(kelvost.Failure, wanted):
                    server.read("sys/policies/acl/a")
            else:
                self.assertEqual(server.read("sys/policies/acl/a"), {"policy": "x"})
                server.link.close()
            self.assertEqual(len(asked), 0 if wanted else 1)  # the token stays here otherwise

    def test_a_handshake_without_end(self):
        """The server sends a little now and then. One that is silent runs into the timeout of the socket."""
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def serve():
            link, _ = listener.accept()
            with link, contextlib.suppress(OSError):
                link.sendall(b"\x16\x03\x03\x40\x00")  # the start of a long record
                while True:
                    link.sendall(b"\x00")
                    time.sleep(0.05)

        threading.Thread(target=serve, daemon=True).start()
        server = kelvost.Server(f"https://127.0.0.1:{listener.getsockname()[1]}", "t")
        start = time.monotonic()
        with unittest.mock.patch.object(kelvost, "MOST_WAIT", 0.3):
            with self.assertRaisesRegex(kelvost.Failure, "did not finish"):
                server.read("sys/policies/acl/a")
        self.assertLess(time.monotonic() - start, 20)

    def test_namespaces_are_not_looked_at(self):
        for name in "VAULT_NAMESPACE", "BAO_NAMESPACE":
            out = io.StringIO()
            with unittest.mock.patch.dict("os.environ", {"VAULT_TOKEN": "t", name: "team"}), (
                unittest.mock.patch.multiple(kelvost, examine=lambda *_: None, show=lambda report: None)
            ), contextlib.redirect_stderr(out):  # fmt: skip
                kelvost.main(["https://127.0.0.1:1"])
            self.assertIn(name, out.getvalue())

    def test_a_result_that_cannot_be_written(self):
        code = "import kelvost, os; kelvost.main = lambda: print('x' * 99999)\nkelvost._run()"
        try:
            full = open("/dev/full", "w")
        except OSError:
            self.skipTest("only Linux has this file")
        with full:
            run = subprocess.run([sys.executable, "-c", code], stdout=full, stderr=subprocess.PIPE, text=True)
        self.assertEqual(run.returncode, 1)
        self.assertRegex(run.stderr, "^kelvost: cannot write the result: [^\n]*\n$")

    def test_a_list_is_a_get(self):
        server, asked = self.serve([(200, b'{"request_id": "r", "data": {"keys": ["a"]}}')])
        self.assertEqual(server.names("sys/policies/acl"), ("a",))
        self.assertEqual(asked[0][:2], ("GET", "/v1/sys/policies/acl?list=true"))

    def test_too_many_requests(self):
        good = (200, b'{"request_id": "r", "data": {"policy": "x"}}')
        pauses = []
        patch = unittest.mock.patch.object(kelvost.time, "sleep", pauses.append)
        patch.start()
        self.addCleanup(patch.stop)
        server, asked = self.serve([(429, b""), (429, b"slow down"), good])
        self.assertEqual(server.read("sys/policies/acl/a"), {"policy": "x"})
        self.assertEqual(len(asked), 3)
        server, asked = self.serve([(429, b"")])
        with self.assertRaisesRegex(kelvost.Failure, "429"):
            server.read("sys/policies/acl/a")
        self.assertEqual(len(asked), 6)
        # The server says 0 seconds, which must not use up all tries at once.
        self.assertEqual(pauses, [1, 2, 1, 2, 4, 8, 16])

    def test_the_token_stays_out_of_messages_and_of_free_requests(self):
        seen = []
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def serve():
            for answer in b"HTTP/1.1 404 x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", b"secret-token\r\n\r\n":
                link, _ = listener.accept()
                with link:
                    asked = link.recv(5000)
                    while asked.startswith(b"POST") and not asked.endswith(b"}"):
                        more = link.recv(5000)  # Windows drops the answer if something is left unread
                        if not more:
                            break
                        asked += more
                    seen.append(asked)
                    link.sendall(answer)

        threading.Thread(target=serve, daemon=True).start()
        server = kelvost.Server(f"http://127.0.0.1:{listener.getsockname()[1]}", "secret-token")
        server.ask("POST", "sys/wrapping/lookup", {"token": "x"})
        self.assertNotIn(b"X-Vault-Token", seen[0])
        with self.assertRaises(kelvost.Failure) as caught:
            server.ask("GET", "auth/token/lookup-self")
        self.assertIn(b"X-Vault-Token", seen[1])
        self.assertNotIn("secret-token", str(caught.exception))

    def test_a_token_without_uses_left(self):
        server, asked = self.serve([(200, b'{"request_id": "r", "data": {}}')])
        server.uses = 1
        self.assertEqual(server.ask("GET", "auth/token/lookup-self")[0], 200)
        self.assertEqual(server.ask("GET", "auth/token/lookup-self"), (0, None))
        self.assertEqual((len(asked), server.cut), (1, True))

    def test_a_token_that_keeps_uses(self):
        server, asked = self.serve([(200, b'{"request_id": "r", "data": {}}')])
        server.uses, server.kept = 5, 2
        for name in "abcdef":
            server.ask("GET", "sys/policies/acl/" + name)
        self.assertEqual((len(asked), server.uses, server.cut), (3, 2, True))

    def test_the_limits(self):
        for name, ask in ("MOST_READS", "read"), ("MOST_LISTS", "names"):
            server, asked = self.serve([(200, b'{"request_id": "r", "data": {"keys": []}}')])
            server.kv = {"kv/": 1}
            with unittest.mock.patch.object(kelvost, name, 3):
                for number in range(5):
                    getattr(server, ask)(f"sys/policies/acl/{number}" if ask == "read" else f"kv/{number}/")
            self.assertEqual((len(asked), server.cut), (3, True))

    def test_addresses(self):
        for end in "", "/", "/v1", "/v1/", "/ui", "/ui/", "/ui/vault/secrets":
            self.assertEqual(kelvost.Server("https://a.example:8200" + end, "t").base, "")
        self.assertEqual(kelvost.Server("https://a.example/vault/ui/vault", "t").base, "/vault")
        self.assertEqual(kelvost.Server("https://a.example/guide", "t").base, "/guide")

    def test_what_comes_from_the_server_cannot_upset_the_terminal(self):
        lists = {"kv/metadata/": ["a\x1b[2J\nFull control: no", "b\u202e"]}
        report = kelvost.examine(Fake({"mine": rule("kv/metadata/*", "list")}, ["mine"], lists=lists))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            kelvost.show(report)
        self.assertIn("a?[2J?Full control: no", out.getvalue())
        self.assertNotIn("\x1b", out.getvalue())
        self.assertNotIn("\u202e", out.getvalue())

    def test_names_in_addresses_and_redirects(self):
        server, asked = self.serve([(200, b'{"request_id": "r", "data": {"policy": ""}}')])
        server.read("sys/policies/acl/a b?c%d#é")
        self.assertEqual(asked[0][1], "/v1/sys/policies/acl/a%20b%3Fc%25d%23%C3%A9")

    def test_json_and_what_a_mistake_says(self):
        report = {"text": "a"}
        with unittest.mock.patch.object(kelvost, "examine", lambda *_: report), (
            unittest.mock.patch.dict("os.environ", {"VAULT_TOKEN": "t"})
        ), contextlib.redirect_stdout(io.StringIO()) as out:  # fmt: skip
            kelvost.main(["https://vault.example.com", "--json"])
        self.assertEqual(json.loads(out.getvalue()), report)
        with unittest.mock.patch.object(kelvost, "main", side_effect=ValueError("secret-token")):
            with self.assertRaises(SystemExit) as caught:
                kelvost._run()
        self.assertIn("ValueError in line", caught.exception.code)
        self.assertNotIn("secret-token", caught.exception.code)

    def test_ctrl_c_and_warnings(self):
        with unittest.mock.patch.object(kelvost, "main", side_effect=KeyboardInterrupt):
            with self.assertRaises(SystemExit) as caught:
                kelvost._run()
        self.assertEqual(caught.exception.code, 130)
        with unittest.mock.patch.multiple(kelvost, examine=lambda *_: None, show=lambda _: None), (
            unittest.mock.patch.dict("os.environ", {"VAULT_TOKEN": "t", "VAULT_NAMESPACE": "team"})
        ), contextlib.redirect_stderr(io.StringIO()) as out:  # fmt: skip
            kelvost.main(["http://vault.example.com:8200"])
        self.assertIn("unencrypted", out.getvalue())
        self.assertIn("VAULT_NAMESPACE", out.getvalue())

    def test_an_empty_policy_name(self):
        """From a comma at the end of the list. The server shows it, but leaves it out at a login."""
        text = rule("auth/userpass/users/amy", "read") + rule("auth/userpass/users/amy/password", "update") + SEE
        reads = {"auth/userpass/users/amy": {"token_policies": ["admin", ""]}}
        report = kelvost.examine(Fake({"mine": text, "admin": ADMIN}, ["mine"], reads))
        self.assertNotEqual(report["full_control"]["answer"], "no")
        self.assertEqual(kelvost.policies_of({"token_policies": ["", " A"]}), {"a", "default"})

    def test_an_error_page_of_a_proxy(self):
        """It says nothing about what is on the server, so it must not count as "nothing there"."""
        pages = b"<html>no</html>", b'{"message": "no route"}', b'{"errors": [{"code": 1}]}', b"[]", b""
        cases = [*itertools.product((403, 404, 405, 502, 503), pages), (302, b"")]
        cases += [
            (404, b'{"code": 404, "data": null}'), (404, b'{"errors": ["Not Found"]}'),
            (200, b'{"code": 401, "data": {"url": "/login"}}'), (200, b"{}"), (200, b""),
        ]  # fmt: skip
        for status, page in cases:
            server, _ = self.serve([(status, page)])
            self.assertIsNone(server.read("sys/policies/acl/a"))
            self.assertIsNone(server.names("sys/policies/acl"))
            self.assertEqual(set(server.failed), {"sys/policies/acl/a", "sys/policies/acl"})
        server, _ = self.serve([(404, b'{"errors": []}')])
        self.assertIs(server.read("sys/policies/acl/a"), False)
        self.assertEqual(server.failed, {})

    def test_an_error_page_instead_of_the_first_answers(self):
        """Nothing tells then if this is a wrapping token, which the next request would use up."""
        server, asked = self.serve([(200, b'{"sealed": false}'), (502, b"<html>no</html>")])
        with self.assertRaisesRegex(kelvost.Failure, "error 502"):
            kelvost.examine(server)
        self.assertEqual(len(asked), 2)

    def test_a_list_without_names(self):
        server, _ = self.serve([(200, b'{"request_id": "r", "data": {"url": "/login"}}')])
        self.assertIsNone(server.names("sys/policies/acl"))
        self.assertEqual(set(server.failed), {"sys/policies/acl"})

    def test_it_says_that_it_still_works(self):
        """After some seconds, but only on a terminal."""
        for terminal in True, False:
            with unittest.mock.patch.multiple(kelvost, MOST_SILENCE=0.05, show=lambda report: None), (
                unittest.mock.patch.object(kelvost, "examine", lambda *_: time.sleep(0.3))
            ), unittest.mock.patch.dict("os.environ", {"VAULT_TOKEN": "t"}), (
                contextlib.redirect_stderr(io.StringIO())
            ) as out:  # fmt: skip
                out.isatty = lambda terminal=terminal: terminal
                kelvost.main(["http://127.0.0.1:1"])
            self.assertEqual("Still working" in out.getvalue(), terminal)

    def test_a_policy_with_too_many_brackets(self):
        deep = 'allowed_parameters = { "a" = ' + "[" * 5000 + "]" * 5000 + " }"
        report = kelvost.examine(Fake({"mine": SEE, "deep": rule("kv/a", "read", more=deep)}, ["mine"]))
        self.assertIn(report["full_control"]["answer"], ("no", "not certain"))

    def test_a_very_long_number(self):
        server, _ = self.serve([(200, b'{"request_id": "r", "data": %s}' % (b"9" * 400000))])
        with self.assertRaisesRegex(kelvost.Failure, "does not answer like"):
            server.read("sys/policies/acl/a")

    def test_limited_uses_and_connections(self):
        """A lost request would cost a use, so none goes over a connection that may be closed."""
        for uses, connections in ((None, 1), (9, 3)):
            server, asked = self.serve([(200, b'{"request_id": "r", "data": {}}')])
            server.uses = uses
            for name in "abc":
                server.read("sys/policies/acl/" + name)
            self.assertEqual(len({place for _, _, place in asked}), connections)

    def test_certificates_without_an_optional_field(self):
        server = kelvost.Server("https://127.0.0.1", "t")
        self.assertFalse(server.context.verify_flags & ssl.VERIFY_X509_STRICT)
        self.assertTrue(server.context.check_hostname)
        self.assertEqual(server.context.verify_mode, ssl.CERT_REQUIRED)


if __name__ == "__main__":
    unittest.main()
