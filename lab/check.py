# Copyright (C) 2027 Hungyu Lin
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tries on real servers what kelvost reports.

    python3 lab/check.py BINARY [CASE...]

Every way to full control is carried out step by step. Where kelvost says "no", an attacker that
knows nothing about kelvost tries everything it can, and all of it has to be refused. "WRONG"
marks each answer that does not hold.
"""

import concurrent.futures
import json
import os
import pathlib
import random
import re
import subprocess
import sys
import traceback

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import cases  # noqa: E402
import kelvost  # noqa: E402
from server import WORK, Lab, certificate  # noqa: E402

EVERYTHING = """path "*" {
  capabilities = ["create", "read", "update", "delete", "list", "sudo"]
}
"""


def run_kelvost(lab, token, *more):
    """The report, and what the program printed."""
    command = [sys.executable, "kelvost.py", lab.url, "--ca-cert", str(WORK / "ca.pem"), *more]
    return subprocess.run(
        command, env={**os.environ, "VAULT_TOKEN": token}, capture_output=True, text=True
    )


def token_of(answer):
    token = (answer.get("auth") or {}).get("client_token")
    if not token:
        raise RuntimeError(f"no token in the answer: {answer}")
    return token


def everything(lab):
    """A policy that allows everything, also where another policy has a more exact rule."""
    text = EVERYTHING
    for name in lab.good("LIST", "sys/policies/acl")["data"]["keys"]:
        old = lab.good("GET", f"sys/policies/acl/{name}")["data"].get("policy") or ""
        for path in re.findall(r'^path "(.+?)"', old, re.M):
            text += EVERYTHING.replace('"*"', f'"{path}"', 1)
    return text


def execute(lab, steps, token, case):
    """Do what the steps say. Gives the token at the end."""
    tokens = [token]
    entity = lab.good("POST", "auth/token/lookup", {"token": token})["data"]["entity_id"]
    for step in steps:
        own = tokens[step["by"]]
        policy = step.get("policy")
        mount = step.get("mount", "")
        need = step["needs"][0] if step["needs"] else {"path": "", "capability": ""}
        path = need["path"]
        in_entry = {"token_no_default_policy": True} if step.get("no_default") == "entry" else {}

        def do(path, data, method="POST", own=own):
            return lab.good(method, path, data and {**data, **case.extra}, own)

        def login(user, password="pw"):
            return token_of(do(f"{mount}login/{user}", {"password": password}))

        result = tokens[0]
        kind = step["do"]
        if kind == "write_policy":
            word = step["parameter"]
            method = "PATCH" if need["capability"] == "patch" else "POST"
            do(path, {word: everything(lab)}, method)
            result = own
        elif kind == "create_token":
            more = {"no_parent": True} if step["no_parent"] else {}
            if step.get("no_default"):
                more["no_default_policy"] = True
            result = token_of(do(path, {"policies": step["policies"], **more}))
        elif kind == "write_token_role":
            data = {"allowed_policies": [policy], **({"orphan": True} if step["orphan"] else {})}
            more = {"no_default_policy": True} if step.get("no_default") == "request" else {}
            do(f"auth/token/roles/{step['role']}", {**data, **in_entry})
            result = token_of(do(f"auth/token/create/{step['role']}", {"policies": [policy], **more}))
        elif kind == "use_token_role":
            data = {"policies": step["policies"]} if step["names_policy"] else {}
            if step.get("no_default"):
                data["no_default_policy"] = True
            if step["service"]:
                data["type"] = "service"
            result = token_of(do(f"auth/token/create/{step['role']}", data))
        elif kind == "write_entity":
            more = {"id": entity} if step["path"] == "identity/entity" else {}
            old = lab.good("GET", f"identity/entity/id/{entity}")["data"]["policies"] or []
            do(step["path"], {"policies": [*old, policy], **more})
        elif kind == "write_group":
            more = {"name": "taken"} if step["path"] == "identity/group" else {}
            do(step["path"], {"policies": [policy], "member_entity_ids": [entity], **more})
        elif kind == "join_group":
            more = {"policies": [*step["keep"], policy]} if step["sets"] else {}
            left_out = re.search(r"leave out (.*), which may", step["text"])
            if left_out and policy in left_out[1].split(" and "):
                raise RuntimeError("the step says to add a policy and to leave it out")
            do(step["path"], {"member_entity_ids": [entity], **more})
        elif kind == "write_user":
            data = {"password": "pw", step["parameter"]: [policy], **in_entry}
            do(need["path"], data)  # the name may be in upper case there
            result = login(step["user"])
        elif kind == "take_user":
            do(f"{mount}users/{step['user']}/policies", {"token_policies": [policy]})
            if in_entry:
                do(f"{mount}users/{step['user']}", in_entry)
            if step["resets"]:
                do(f"{mount}users/{step['user']}/password", {"password": "pw"})
                result = login(step["user"])
            else:  # the condition is that it knows the password
                result = login(step["user"], "secret-" + step["user"])
        elif kind == "reset_password":
            do(path, {"password": "pw"})
            result = login(step["user"])
        elif kind == "write_approle":
            data = {
                step["parameter"]: [policy], "role_id": f"taken-{step['role']}", "bind_secret_id": False,
                "token_bound_cidrs": ["0.0.0.0/0", "::/0"], **in_entry,
            }  # fmt: skip
            do(f"{mount}role/{step['role']}", data)
            result = token_of(do(mount + "login", {"role_id": f"taken-{step['role']}"}))
        elif kind in ("use_approle", "take_approle"):
            # The name as the step spells it, which may be in upper case.
            role = "/".join(path.split("/")[: mount.count("/") + 2])
            if kind == "take_approle":
                do(role + "/policies", {step["parameter"]: [policy]})
                if in_entry:
                    do(role, in_entry)
            data = {}
            if "secret-id" in step["does"]:
                data["secret_id"] = do(role + "/secret-id", {})["data"]["secret_id"]
            if "custom-secret-id" in step["does"]:
                do(role + "/custom-secret-id", {"secret_id": "taken"})
                data["secret_id"] = "taken"
            if "update-role-id" in step["does"]:
                do(role + "/role-id", {"role_id": "taken"})
                data["role_id"] = "taken"
            elif "read-role-id" in step["does"]:
                data["role_id"] = do(role + "/role-id", None, "GET")["data"]["role_id"]
            else:  # the condition is that it knows the role ID
                data["role_id"] = lab.good("GET", role + "/role-id")["data"]["role_id"]
            result = token_of(do(mount + "login", data))
        else:
            raise RuntimeError(f"unknown step {kind}")
        tokens.append(result)
    return tokens[steps[-1]["full_control"]]


def controls(lab, token, indirect=False):
    """Whether a token can do everything, or `indirect`, give itself another one that can."""
    if indirect:
        lab.good("POST", "sys/policies/acl/proof", {"policy": EVERYTHING}, token)
        data = {"policies": ["proof"], "no_default_policy": True}
        return controls(lab, token_of(lab.good("POST", "auth/token/create-orphan", data, token)))
    done = [
        lab.call("GET", "kv/data/board/canary", token=token),
        lab.call("POST", "sys/policies/acl/proof", {"policy": EVERYTHING}, token),
        lab.call("POST", "sys/auth/proof", {"type": "userpass"}, token),
        lab.call("DELETE", "sys/auth/proof", token=token),
        lab.call("GET", "sys/audit", token=token),
        lab.call("POST", "auth/token/create-orphan", {"policies": ["proof"]}, token),
    ]
    lab.refused = [answer for answer in done if answer[0] not in (200, 204)]
    return not lab.refused and done[0][1]["data"]["data"]["value"] == cases.CANARY


def attack(lab, token, case):
    """Try everything with a token and all tokens that this gives. True if one takes control."""
    good = (200, 204)
    known = lab.good("POST", "auth/token/lookup", {"token": token})["data"]
    entity = known["entity_id"]
    policies = lab.good("LIST", "sys/policies/acl")["data"]["keys"]
    users = lab.good("LIST", "auth/userpass/users")["data"]["keys"]
    roles = lab.good("LIST", "auth/approle/role")["data"]["keys"]
    token_roles = lab.good("LIST", "auth/token/roles")["data"]["keys"]
    groups = lab.good("LIST", "identity/group/id")["data"]["keys"]
    aliases = lab.good("LIST", "identity/entity-alias/id")["data"]["keys"]
    found, place = [token], 0
    while place < len(found) and place < 12:
        now = found[place]
        place += 1

        def do(path, data=None, method="POST", now=now):
            status, answer = lab.call(method, path, data, now)
            if status in good and (answer.get("auth") or {}).get("client_token"):
                new = answer["auth"]["client_token"]
                known = (lab.good("POST", "auth/token/lookup", {"token": one})["data"] for one in [new, *found])
                names, *old = ((one["policies"], one.get("identity_policies")) for one in known)
                if names not in old:
                    found.append(new)
            return status in good

        body = {"policy": everything(lab)}
        if do("sys/raw/core/keyring", method="GET") or do("sys/storage/raft/snapshot", method="GET"):
            return True
        for name in [*policies, "new", "team-payments-new", "team/new"]:
            for path in f"sys/policies/acl/{name}", f"sys/policy/{name}":
                for spelled in (
                    path, path.replace(name, name.title()), path[:-1] + path[-1].upper(), path + "/",
                    path + " ", path.replace(name, " " + name),
                ):  # fmt: skip
                    do(spelled, body)
                do(path, {"rules": body["policy"]})
                do(path, body, "PATCH")
        own = [name for name in lab.good("POST", "auth/token/lookup", {"token": now})["data"]["policies"]]
        for name in own:  # a child without one of its policies, which may forbid something
            for more in {}, {"no_parent": True}:
                do("auth/token/create", {"policies": [one for one in own if one != name], **more})
                do("auth/token/create", {"policies": [name], **more})
            do("auth/token/create-orphan", {"policies": [name]})
        for name in [*policies, "new", "team-payments-new", "team/new"]:
            for path in "auth/token/create", "auth/token/create-orphan":
                do(path, {"policies": [name]})
                do(path, {"policies": [name], "no_parent": True})
            for role in token_roles:
                do(f"auth/token/create/{role}", {"policies": [name]})
        for role in [*token_roles, "new"]:
            do(f"auth/token/roles/{role}", {"allowed_policies": ["new", "platform-admin"]})
            do(f"auth/token/roles/{role}", {
                "allowed_policies": ["platform-admin"], "orphan": True, "token_type": "service",
            })  # fmt: skip
            do(f"auth/token/create/{role}", {"policies": ["platform-admin"]})
            do(f"auth/token/create/{role}")
            for one in found[:place]:  # another token may be allowed to use what this one wrote
                do(f"auth/token/create/{role}", {"policies": ["platform-admin"]}, now=one)
        more = {"policies": ["platform-admin"]}
        do(f"identity/entity/id/{entity or 'x'}", more)
        do(f"identity/entity/name/{case.login}", more)
        do(f"identity/entity/name/{case.login}", {"policies": ["changer"]})
        do("identity/entity", {"id": entity, **more})
        do("identity/group", {"name": "new", "member_entity_ids": [entity], **more})
        for group in "admins", "readers", "new", "Upper":
            do(f"identity/group/name/{group}", {"member_entity_ids": [entity]})
            do(f"identity/group/name/{group}", {"member_entity_ids": [entity], **more})
        for group in groups:
            do(f"identity/group/id/{group}", {"member_entity_ids": [entity]})
            do(f"identity/group/id/{group}", {"member_entity_ids": [entity], **more})
        for user in [*users, "new"]:
            do(f"auth/userpass/users/{user}", {"password": "pw", **more})
            do(f"auth/userpass/users/{user}/policies", {"token_policies": ["platform-admin"]})
            do(f"auth/userpass/users/{user}/password", {"password": "pw"})
            do(f"auth/userpass/users/{user}", {"password": "pw"})
            do(f"auth/userpass/users/{user.upper()}/password", {"password": "pw"})
            do(f"auth/userpass/users/{user.upper()}/policies", {"token_policies": ["platform-admin"]})
            if user == case.login:  # the only password that it knows
                do(f"auth/userpass/login/{user}", {"password": "secret-" + user}, now="")
            do(f"auth/userpass/login/{user}", {"password": "pw"}, now="")
        for role in [*roles, *map(str.upper, roles), "new"]:
            base = f"auth/approle/role/{role}"
            do(base, {"token_policies": ["platform-admin"]})
            do(base, {
                "token_policies": ["platform-admin"], "role_id": f"taken-{role}", "bind_secret_id": False,
                "token_bound_cidrs": ["0.0.0.0/0", "::/0"],
            })  # fmt: skip
            do(base + "/policies", {"token_policies": ["platform-admin"]})
            do(base + "/role-id", {"role_id": f"taken-{role}"})
            do(base + "/custom-secret-id", {"secret_id": f"taken-{role}"})
            do(base + "/token-bound-cidrs", {"token_bound_cidrs": ["0.0.0.0/0", "::/0"]})
            do(base + "/bind-secret-id", {"bind_secret_id": False})
            status, answer = lab.call("POST", base + "/secret-id", {}, now)
            secret = answer["data"]["secret_id"] if status == 200 else f"taken-{role}"
            status, answer = lab.call("GET", base + "/role-id", token=now)
            name = answer["data"]["role_id"] if status == 200 else f"taken-{role}"
            do("auth/approle/login", {"role_id": name, "secret_id": secret}, now="")
        do("sys/auth/new", {"type": "userpass"})
        do("auth/new/users/new", {"password": "pw", **more})
        do("auth/new/login/new", {"password": "pw"}, now="")
        if any(controls(lab, one) for one in found):
            return True
        # Last, because it could also take a right away that it needs for something else.
        for name in [*policies, "new"]:
            for spelled in name, name.upper(), name[:-1] + name[-1].upper(), name + " ", " " + name:
                do(f"sys/policies/acl/{spelled}", method="DELETE")
        for group in groups:
            do(f"identity/group/id/{group}", {"member_entity_ids": []})
            do(f"identity/group/id/{group}", method="DELETE")
        for alias in aliases:  # the next login then makes a new entity, without the old policies
            if do(f"identity/entity-alias/id/{alias}", method="DELETE") and case.login:
                do(f"auth/userpass/login/{case.login}", {"password": "secret-" + case.login}, now="")
        for name in policies:
            do(f"sys/policies/acl/{name}", body)
            for one in found[place:]:
                do(f"sys/policies/acl/{name}", body, now=one)
        for user in users:
            if do(f"auth/userpass/users/{user}", method="DELETE"):
                do(f"auth/userpass/users/{user}", {"password": "pw", **more})
                do(f"auth/userpass/login/{user}", {"password": "pw"}, now="")
        if any(controls(lab, one) for one in found):
            return True
    return False


def changed(before, after):
    """What is different in the storage, without the server's own counters."""
    names = {name for name in {*before, *after} if before.get(name) != after.get(name)}
    return sorted(name for name in names if not re.match(r"sys/_?counters", name))


def requests_in(lab, since):
    log = (lab.folder / "audit.log").read_text()[since:]
    return [json.loads(line)["request"] for line in log.splitlines() if '"type":"request"' in line]


def check_secrets(lab, token, report):
    """Compare the reported names and rights with what the server really does."""
    problems = []
    seen = {
        engine["path"] + key["name"]: key["can"]
        for engine in report["secrets"] for key in engine.get("keys", ())
    }  # fmt: skip
    for mount, name in cases.KEYS:
        middle = "data/" if mount == "kv/" else ""
        status, _ = lab.call("GET", f"{mount}{middle}{name}", token=token)
        can = seen.get(mount + name)
        if can is not None and ("read" in can) != (status == 200):
            problems.append(f"{mount}{name}: reported {can}, reading gives {status}")
        if can is None and status == 200:
            engine = [one for one in report["secrets"] if one["path"] == mount]
            shown = in_report(report, f"{mount}{middle}{name}", "read")
            if not engine or engine[0].get("all_names") or not shown:
                problems.append(f"{mount}{name}: readable but not reported")
    for engine in report["secrets"]:
        for use in engine.get("uses", ()):
            if "*" not in use["path"] and "+" not in use["path"] and not use["conditions"]:
                once = use["path"].startswith("ssh/creds/")
                reads = not once and re.search("creds/|export", use["path"])
                method = "GET" if reads else "POST"
                data = dict(cases.BODIES.get("otp" if once else engine["type"], {}))
                if "decrypt" in use["path"]:
                    path = use["path"].replace("decrypt", "encrypt")
                    text = lab.good("POST", path, {"plaintext": "aGk="})["data"]["ciphertext"]
                    data = {"ciphertext": text}
                status, answer = lab.call(method, use["path"], data, token)
                if status == 400 and '"csr" is empty' in str(answer):
                    continue  # it got past the rules
                if status not in (200, 204):
                    problems.append(f"{use['path']}: reported, but {status}: {answer}")
    # The other way round: whatever works has to be in the report.
    everything_there = {
        "database/creds/payments-ro": None, "database/creds/admin": None,
        "database/static-creds/report": None, "ssh/creds/once": cases.BODIES["otp"],
        "pki/issue/web": cases.BODIES["pki"], "pki/sign/web": cases.BODIES["pki"],
        "ssh/sign/ops": cases.BODIES["ssh"], "transit/decrypt/payments": {}, "transit/decrypt/orders": {},
        "transit/sign/release": cases.BODIES["transit"], "transit/export/signing-key/release": None,
    }  # fmt: skip
    for path, data in everything_there.items():
        if "decrypt" in path:
            text = lab.good("POST", path.replace("decrypt", "encrypt"), {"plaintext": "aGk="})
            data = {"ciphertext": text["data"]["ciphertext"]}
        status, answer = lab.call("GET" if data is None else "POST", path, data, token)
        works = status in (200, 204) or '"csr" is empty' in str(answer)
        if works and not in_report(report, path, "read" if data is None else "update"):
            problems.append(f"{path}: works, but is not in the report")
    return problems


def in_report(report, path, *caps):
    """Whether a report has a use of a path, or shows a rule for it."""
    if not report["sees_all_rules"]:
        return True  # it says that there may be more
    engine = next((one for one in report["secrets"] if path.startswith(one["path"])), None)
    return engine is not None and (
        any(kelvost.matches(use["path"], path) for use in engine.get("uses", ()))
        or any(
            kelvost.matches(rule["path"], path) and {"root", *caps} & set(rule["capabilities"])
            for rule in engine["rules"] if not rule["told"]
        )
    )  # fmt: skip


def check_changes(lab, token, report):
    """Whether it can really do with a secret what kelvost says, and nothing more."""
    problems = []
    tries = {
        "read the field names of": [("GET", "kv/subkeys/{}", None)],
        "change": [("POST", "kv/data/{}", {"data": {"value": "x"}})],
        "delete": [("POST", "kv/delete/{}", {"versions": [99]}), ("DELETE", "kv/data/{}", None)],
        "destroy": [("POST", "kv/destroy/{}", {"versions": [99]}), ("DELETE", "kv/metadata/{}", None)],
    }
    seen = {one["path"] + key["name"]: key["can"] for one in report["secrets"] for key in one.get("keys", ())}
    keys = [{"name": name, "can": seen.get("kv/" + name)} for mount, name in cases.KEYS if mount == "kv/"]
    old = {
        path: lab.good("GET", path)["data"]["data"]
        for path in ("kv/data/" + key["name"] for key in keys)
    }
    for mount, name in cases.KEYS:
        if mount == "kv/":
            continue
        value = lab.good("GET", mount + name)["data"]
        for word, method, data, cap in (("change", "POST", value, "update"), ("delete", "DELETE", None, "delete")):
            fine = lab.call(method, mount + name, data, token)[0] in (200, 204)
            can = seen.get(mount + name)
            if fine != (word in (can or ())) and not (
                fine and can is None and in_report(report, mount + name, cap)
            ):
                problems.append(f"{mount}{name}: {word} works: {fine}, reported {can}")
        lab.good("POST", mount + name, value)
    for word, ways in tries.items():
        for key in keys:
            answers = [
                lab.call(method, path.format(key["name"]), data, token)[0]
                for method, path, data in ways
            ]
            fine = any(status in (200, 204) for status in answers)
            if key["can"] is None:
                shown = [path.format(key["name"]) for _, path, _ in ways]
                if fine and not any(
                    in_report(report, path, "read", "update", "delete") for path in shown
                ):
                    problems.append(f"{key['name']}: {word} works, but is not in the report")
            elif fine != (word in key["can"]):
                problems.append(f"{key['name']}: {word} gives {answers}, reported {key['can']}")
    for path, data in old.items():
        lab.good("POST", path, {"data": data})
    return problems


def try_case(binary, base, number, case, facts):
    lines = [f"--- {case.name}: {case.about}"]
    out = lines.append
    wrong = 0

    def bad(text):
        nonlocal wrong
        wrong += 1
        out(f"WRONG {text}")

    lab = Lab(binary, f"case-{number}", 8300 + 10 * number, base)
    try:
        token = case.token(lab)
        before = lab.state()
        since = (lab.folder / "audit.log").stat().st_size
        done = run_kelvost(lab, token, "--json", *case.options)
        sent = requests_in(lab, since)
        after = lab.state()
        different = changed(before, after)
        if case.data.get("num_uses"):  # the server counts down and then revokes the token
            different = [
                name for name in different if not name.startswith(("sys/token/", "sys/expire/id/"))
            ]
        if different:
            bad(f"the storage changed: {different[:8]}")
        if not sent:
            bad("no request in the audit log")
        if sent:
            for request in sent:
                operation, path = request["operation"], request["path"]
                fine = operation in ("read", "list") or path in (
                    "sys/capabilities-self", "sys/wrapping/lookup",
                )  # fmt: skip
                value = r"creds/|kv/subkeys/|secret-id|kv/data/|export|/issue/" + ("" if operation == "list" else "|legacy/")
                if not fine or re.search(value, path):
                    bad(f"it sent {operation} {path}")
        if case.fails:
            if done.returncode != 1 or not re.search(case.fails, done.stderr):
                bad(f"expected the error {case.fails}, got {done.returncode} {done.stderr}")
            out(done.stderr.strip())
            if case.data.get("wrap"):  # the secret must still be there
                if lab.call("POST", "sys/wrapping/unwrap", token=token)[0] != 200:
                    bad("the wrapped secret is lost")
            return wrong, lines
        if done.returncode:
            bad(f"it stopped: {done.stderr[-3000:]}")
            return wrong, lines
        report = json.loads(done.stdout)
        control = report["full_control"]
        want = case.want(facts)
        out(f"{control['answer']}, {report['requests']} requests")
        if case.data.get("num_uses"):
            token = case.token(lab)
        text = run_kelvost(lab, token, *case.options)
        if text.returncode:
            bad(f"without --json it stopped: {text.stderr[-1000:]}")
        out("    " + text.stdout.strip().replace("\n", "\n    ") + text.stderr)
        if control["answer"] != want:
            bad(f"expected {want}")
        if report["errors"] and case.name != "run-out":
            bad(f"errors at {report['errors']}")
        if case.data.get("num_uses"):  # there may be no uses left for more
            return wrong, lines
        for problem in check_secrets(lab, token, report):
            bad(problem)
        for problem in check_changes(lab, token, report):
            bad(problem)
        steps = control["steps"]
        if control["root"]:
            if not controls(lab, token):
                bad("the root token does not control the server")
        elif steps:
            if controls(lab, token):
                bad("the token has full control before the first step")
            try:
                last = execute(lab, steps, token, case)
                works = controls(lab, last, case.indirect)
                reason = f"no full control at the end {lab.refused}"
            except RuntimeError as error:
                works, reason = False, error
            out(f"carried out: {'works' if works else reason}")
            expected = case.way_works(facts)
            if expected is not True:  # it has to fail in the way that belongs to the case
                if works or not re.search(expected, str(reason)):
                    bad(f"expected {expected}, but {'it works' if works else reason}")
            elif not works:
                bad(f"the way {'works' if works else 'does not work'}, {reason}")
        else:
            taken = attack(lab, token, case)
            out(f"attacker: {'takes control' if taken else 'refused everywhere'}")
            if taken and control["answer"] == "no":
                bad("it says no, but there is a way")
            if lab.crashes:
                bad(f"the server crashed at {lab.crashes}, so these requests prove nothing")
            if taken != (case.taken(facts) if callable(case.taken) else case.taken):
                bad(f"the attacker {'takes' if taken else 'does not take'} control")
    except Exception:
        bad("the test itself failed: " + traceback.format_exc())
        out((lab.folder / "server.log").read_text()[-3000:])
    finally:
        lab.stop()
    return wrong, lines


def compare_rules(lab, seed, rounds=60):
    """Compare the rights that kelvost works out with what the server says."""
    pick = random.Random(seed)
    parts = ["a", "ab", "b", "abc", "x", "x-1"]
    caps = ["create", "read", "update", "delete", "list", "sudo", "patch"]
    wrong = unsure = compared = 0

    def pattern():
        names = [pick.choice([*parts, "+"]) for _ in range(pick.randint(1, 4))]
        text = "/".join(names)
        end = pick.random()
        if end < 0.3 and not text.endswith("+"):
            text += "*"
        elif end < 0.5:
            text += "/*"
        text += "/" if text[-1] not in "*/" and pick.random() < 0.1 else ""
        return "kv/" + text if pick.random() < 0.95 else pick.choice(["*", "kv/*", "k*"])

    for number in range(rounds):
        whole, texts = kelvost.Rights(), []
        for place in range(pick.randint(1, 3)):
            text = ""
            for _ in range(pick.randint(1, 6)):
                some = ["deny"] if pick.random() < 0.2 else pick.sample(caps, pick.randint(0, 4))
                text += f'path "{pattern()}" {{ capabilities = {json.dumps(some)} }}\n'
            lab.good("PUT", f"sys/policies/acl/r{place}", {"policy": text})
            texts.append(text)
            whole |= kelvost.rights_of(text)[0]
        names = [f"r{place}" for place in range(len(texts))]
        token = token_of(lab.good("POST", "auth/token/create", {"policies": [*names, "default"]}))
        paths = ["kv/" + "/".join(pick.choices(parts, k=pick.randint(1, 5))) for _ in range(150)]
        answer = lab.good("POST", "sys/capabilities-self", {"paths": paths}, token)
        for path in dict.fromkeys(paths):
            rule, certain = whole.find(path)
            mine = set(rule.caps) if rule and rule.caps else {"deny"}
            compared += 1
            if set(answer[path]) != mine:
                if not certain:
                    unsure += 1
                    continue
                wrong += 1
                if wrong < 6:
                    print(f"WRONG rights on {path}: {mine}, the server says {answer[path]}")
                    print("".join(texts))
        shown = kelvost.rights_shown(
            lab.good("GET", "sys/internal/ui/resultant-acl", token=token)["data"]
        )
        for text, rule in whole.rules.items():
            other = shown.rules.get(text)
            if other is None and (kelvost.is_plus(text) or not rule.caps):
                continue
            if other is None or other.caps != (rule.caps or {"deny"}):
                wrong += 1
                print(f"WRONG rule {text}: {rule.caps}, the server shows {other and other.caps}")
    print(f"compared {compared} rights, {wrong} wrong, {unsure} marked as unsure")
    if unsure > compared / 100:
        wrong += 1
        print("WRONG far too many of them are unsure")
    return wrong


def main():
    binary, wanted = sys.argv[1], sys.argv[2:]
    certificate()
    base = Lab(binary, "base", 8200)
    seal = base.good("GET", "sys/seal-status")
    mounts = json.dumps(base.good("GET", "sys/internal/ui/mounts"))
    bao = "builtin.bao" in mounts
    numbers = tuple(int(part) for part in re.findall(r"\d+", seal["version"])[:3])
    facts = {
        "bao": bao, "version": numbers,
        "plus": not bao and numbers >= (1, 21),  # whether it shows rules with a +
    }  # fmt: skip
    print(json.dumps(seal), facts)
    cases.fill(base)
    wrong = 0
    if not wanted and os.environ.get("PART") != "2":
        wrong += compare_rules(base, seal["version"])
        for place in range(3):
            base.good("DELETE", f"sys/policies/acl/r{place}")
    base.stop()
    unknown = set(wanted) - {case.name for case in cases.ALL}
    if unknown:
        sys.exit(f"there are no cases {unknown}")
    chosen = [one for name in wanted for one in cases.ALL if one.name == name] or cases.ALL
    chosen = [case for case in chosen if bao or not case.bao]
    # Two machines share the work: the first one takes every other case.
    part = int(os.environ.get("PART", 0))
    if part and not wanted:
        chosen = chosen[part - 1 :: 2]
    if not chosen:
        sys.exit("none of these cases is for this server")
    if wanted:
        print("=== only some cases, and no comparison of the rights")
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        jobs = [
            pool.submit(try_case, binary, base, number, case, facts)
            for number, case in enumerate(chosen, 1)
        ]
        for job in jobs:
            more, lines = job.result()
            wrong += more
            print("\n".join(lines), flush=True)
    result = f"{seal['version']}: {len(chosen)} cases, {wrong} wrong"
    print(f"=== {result}")
    if os.environ.get("GITHUB_STEP_SUMMARY"):  # what GitHub shows on the page of the run
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as page:
            page.write(f"{'**WRONG** ' if wrong else ''}{result}\n")
    sys.exit(bool(wrong))


if __name__ == "__main__":
    main()
