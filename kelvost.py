#!/usr/bin/env python3
# Copyright (C) 2027 Hungyu Lin
# SPDX-License-Identifier: GPL-3.0-or-later
"""Find privilege escalation paths from one HashiCorp Vault or OpenBao token.

It takes a token that you already have and answers two questions: can this token get full
control of the server, and which secrets can it reach. It only reads. It changes nothing on
the server and never asks for the value of a secret.
"""

import argparse
import collections
import contextlib
import copy
import datetime
import errno
import functools
import getpass
import http.client
import itertools
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.parse

__version__ = "0.1.0"

WRITES = ("create", "update", "patch")
NOT_ASSIGNABLE = {"root", "response-wrapping", "control-group"}
MOST_LISTS = 2000  # folders and other lists that it asks for in total
MOST_READS = 2000  # policies, roles and users that it reads in total
MOST_KEYS = 5000  # secrets that it looks at
MOST_TOKENS = 50000  # that it follows
MOST_SECONDS = 120  # of computing in the search, without the time that it waits for the server
MOST_WAIT = 120  # seconds for one answer of the server
MOST_SILENCE = 10  # seconds until it says that it is still working
MOST_PAUSE = 30  # seconds before the next try, if the server gets too many requests
MOST_BYTES = 16 * 1024 * 1024  # in one answer
# What the default policy lets every token do. These rules take away nothing that matters.
ABOUT_ITSELF = (
    "auth/token/lookup-self", "auth/token/renew-self", "auth/token/revoke-self", "sys/capabilities-self",
    "sys/internal/", "sys/renew", "sys/leases/", "sys/wrapping/", "sys/tools/",
    "sys/control-group/request", "identity/oidc/provider/",
)  # fmt: skip
FILL = ("new", "kelvost")  # names for something that does not exist yet

SPELLING = "the server compares the name with the rules before it changes it to lower case"
SPACED = "the server compares the name, with a space beside it, with the rules before it removes the space"
NOT_MERGED = "its entity was not merged into another one since the login"
HIDDEN = "none of its policies has a limit that the server does not show"
UNSEEN = "no policy that it cannot see takes these rights away"
APPROVAL = "somebody else approves it"
APPROVED = " (if somebody else approves it)"
NO_MFA = "the login asks for no second factor"
GROUPS = "no group that it is in takes these rights away"


class Failure(Exception):
    """Something that ends the program with a message."""


class TooLong(Exception):
    """The search took too much computing or memory."""


# ---------------------------------------------------------------- the server


class Server:
    """Sends the few requests that this program needs, and refuses to send any other."""

    def __init__(self, target, token, insecure=False, ca=None):
        if "://" not in target:
            target = "https://" + target
        try:
            parts = urllib.parse.urlsplit(target)
        except ValueError:
            raise Failure("the address must look like https://vault.example.com:8200") from None
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise Failure("the address must look like https://vault.example.com:8200")
        self.secure = parts.scheme == "https"
        self.host = parts.hostname
        if not re.fullmatch(r"[\w.:%-]+", self.host):
            raise Failure("there is something in the address that no host name can have")
        try:
            self.host.encode("idna")
        except UnicodeError:
            raise Failure("the address has a host name that is not valid") from None
        try:
            self.port = parts.port or (443 if self.secure else 80)
        except ValueError:
            raise Failure("the port in the address is not valid") from None
        self.name = parts.netloc.rpartition("@")[2]
        self.base = parts.path.rstrip("/")
        self.base = re.sub("/(v1|ui(/.*)?)$", "", self.base)  # as copied from a browser
        self.base = urllib.parse.quote(self.base, safe="/%")
        self.token = token
        self.context = None
        if self.secure:
            try:
                self.context = ssl.create_default_context(cafile=ca)
            except OSError as error:
                raise Failure(f"cannot use the certificate file {ca}: {error}") from None
            # From Python 3.13 on, this refuses the certificates of many internal authorities, which
            # curl and the clients of the servers accept.
            self.context.verify_flags &= ~ssl.VERIFY_X509_STRICT
            if insecure:
                self.context.check_hostname = False
                self.context.verify_mode = ssl.CERT_NONE
        self.link = None
        self.kv = {}  # path of a mount: 1 or 2
        self.engines = {}  # path of a mount: type
        self.logins = {}  # path of an auth method below auth/: type
        self.tuned = {}  # path of an auth method: the type of the tokens that it gives
        self.sent = 0
        self.lists = 0
        self.reads = 0
        self.uses = None  # how often the token can still be used, None for no limit
        self.refused = set()  # folders that it may not list
        self.failed = {}  # paths that the server answered with an error
        self.sure_lists = False  # whether the server never shortens a list without saying so
        # Whether it changes names to lower case before it checks the rules, also those of AppRoles.
        self.renames = False  # whether it changes parameters to their new names before that
        self.lowers = self.lowers_roles = False
        self.kept = 0  # uses of the token that it leaves for the steps it found
        self.at_names = False  # whether new users may have a name with @, which OpenBao plans
        self.lowers_identity = False  # the same for the names of entities and groups
        self.patches = False  # whether a policy can be changed with "patch"
        self.cut = False  # it stopped asking because of a limit of its own

    def allowed(self, method, path):
        """Whether this request only reads, and gives no secret value and no new credentials."""
        if any(part in (".", "..") for part in path.split("/")) or "//" in path:
            return False
        if method == "POST":
            return path in ("sys/capabilities-self", "sys/wrapping/lookup")
        if method == "GET":
            if path in (
                "sys/seal-status",
                "auth/token/lookup-self",
                "sys/internal/ui/resultant-acl",
                "sys/internal/ui/mounts",
                "sys/internal/ui/namespaces",
            ):
                return True
            if re.fullmatch(
                r"sys/policies/acl/[^/](?s:.*)|auth/token/roles/[^/]+"
                r"|identity/entity/id/[^/]+|identity/group/(id|name)/[^/]+",
                path,
            ):
                return True
            for mount, kind in self.logins.items():
                rest = path[len("auth/" + mount) :]
                if path.startswith("auth/" + mount) and (
                    (kind == "userpass" and re.fullmatch(r"users/[^/]+", rest))
                    or (kind == "approle" and re.fullmatch(r"role/[^/]+", rest))
                ):
                    return True
            for mount, kind in self.engines.items():  # settings, without any key material
                folder = {"transit": "keys/", "ssh": "roles/"}.get(kind)
                if folder and re.fullmatch(re.escape(mount + folder) + "[^/]+", path):
                    return True
            return False
        if method == "LIST":
            if path in ("sys/policies/acl", "auth/token/roles", "identity/mfa/login-enforcement"):
                return True
            for mount, kind in self.logins.items():
                if path == f"auth/{mount}users" and kind == "userpass":
                    return True
                if path == f"auth/{mount}role" and kind == "approle":
                    return True
            for mount, version in self.kv.items():
                if path.startswith(mount + ("metadata/" if version == 2 else "")):
                    return path.endswith("/")
            for mount, kind in self.engines.items():
                if kind in USES and path in {mount + use.names for use in USES[kind]}:
                    return True
        return False

    def compares_lower(self, path):
        kind = next((kind for mount, kind in self.logins.items() if path.startswith("auth/" + mount)), "")
        return self.lowers_roles if kind == "approle" else self.lowers

    def lower_folders(self):
        """Folders whose names the server changes to lower case."""
        yield from ("sys/policies/acl/", "sys/policy/")
        for mount, kind in self.logins.items():
            if kind in ("userpass", "approle"):
                yield f"auth/{mount}{'users' if kind == 'userpass' else 'role'}/"

    def exchange(self, method, address, body, headers):
        """Send a request, and give the answer and its text."""
        if self.uses is not None and self.link:
            # A request that got no answer cannot be sent again, so each one has its own connection.
            self.link.close()
            self.link = None
        for attempt in (1, 2):
            if self.link is None:
                if self.secure:
                    self.link = http.client.HTTPSConnection(
                        self.host, self.port, timeout=60, context=self.context
                    )
                else:
                    self.link = http.client.HTTPConnection(self.host, self.port, timeout=60)
            # If the server closes the connection after an answer, the link stays, but has no socket.
            fresh = self.link.sock is None
            late = threading.Event()
            line = []

            def stop(line=line, late=late):
                """A server that sends a little now and then would never run into a timeout."""
                late.set()
                for sock in line:
                    with contextlib.suppress(OSError):
                        socket.socket.shutdown(sock, socket.SHUT_RDWR)

            clock = threading.Timer(MOST_WAIT, stop)
            clock.daemon = True
            try:
                if fresh:
                    sock = socket.create_connection((self.host, self.port), 60)
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    if self.secure:
                        sock = self.context.wrap_socket(
                            sock, server_hostname=self.host, do_handshake_on_connect=False
                        )
                    self.link.sock = sock
                line.append(self.link.sock)
                clock.start()
                if fresh and self.secure:
                    self.link.sock.do_handshake()
                self.link.request(method, address, body, headers)
                answer = self.link.getresponse()
                text = answer.read(MOST_BYTES + 1)
                if late.is_set():
                    raise TimeoutError
                if len(text) > MOST_BYTES:
                    self.link.close()
                    raise Failure(f"{self.name} sent an answer that is far too long")
                if answer.length:
                    raise http.client.IncompleteRead(b"")
                self.sent += 1
                return answer, text
            except ssl.SSLCertVerificationError as error:
                self.link.close()
                if error.verify_code in (62, 64):  # another host name or another address
                    raise Failure(
                        f"the certificate of {self.name} is for another name: {error.verify_message}\n"
                        "Use the name that is in the certificate. In a test network, -k accepts any."
                    ) from None
                if error.verify_code in (9, 10):  # not valid yet, or no longer
                    raise Failure(
                        f"the certificate of {self.name} is not valid at this time: {error.verify_message}\n"
                        "Look at the clock of this computer. In a test network, -k accepts any."
                    ) from None
                raise Failure(
                    f"the certificate of {self.name} is not trusted: {error.verify_message}\n"
                    "Give the certificate of its authority with --ca-cert. In a test network, "
                    "-k accepts any."
                ) from None
            except (OSError, http.client.HTTPException) as error:
                self.link.close()
                self.link = None
                if late.is_set():
                    raise Failure(f"{self.name} did not finish its answer in {MOST_WAIT} seconds") from None
                # The server may close a connection that was open for a while. A token with
                # limited uses may have lost one already.
                if isinstance(error, ssl.SSLError) and "WRONG_VERSION" in str(error):
                    raise Failure(
                        f"{self.name} does not speak https. If it is a test server without it, write "
                        "http:// in front of the address."
                    ) from None
                if fresh or attempt == 2 or self.uses is not None or isinstance(error, TimeoutError):
                    # An HTTPException can hold what the server sent, and that could be the token.
                    why = type(error).__name__ if isinstance(error, http.client.HTTPException) else error
                    raise Failure(f"no answer from {self.name}: {why or 'closed'}") from None
            finally:
                clock.cancel()
        raise AssertionError("not reached")

    def ask(self, method, path, body=None):
        """The status and the data of the answer. The data is None if there is none."""
        strange = any("\ud800" <= letter <= "\udfff" for letter in path)  # half of a letter
        if strange or "//" in path or any(part in (".", "..") for part in path.split("/")):
            return 0, None  # no server answers such a path, but a rule may have it
        if not self.allowed(method, path):
            raise AssertionError(f"this program must not send {method} {path}")
        headers = {"X-Vault-Token": self.token, "X-Vault-Request": "true"}
        if path in ("sys/seal-status", "sys/wrapping/lookup"):
            del headers["X-Vault-Token"]
        elif self.uses is not None:
            if self.uses <= self.kept:
                self.cut = True
                return 0, None
            self.uses -= 1
        if body is not None:
            body = json.dumps(body)
            headers["Content-Type"] = "application/json"
        address = self.base + "/v1/" + urllib.parse.quote(path, safe="/")
        if method == "LIST":  # like the clients of the servers, because some proxies refuse this method
            method, address = "GET", address + "?list=true"
        for wait in (1, 2, 4, 8, 16, None):
            answer, text = self.exchange(method, address, body, headers)
            if answer.status != 429 or wait is None:
                break
            asked = answer.getheader("Retry-After", "")
            asked = int(asked) if re.fullmatch("[0-9]{1,9}", asked) else 0
            time.sleep(min(max(asked, wait), MOST_PAUSE))  # OpenBao rounds down, often to 0
        if answer.status in (301, 302, 307, 308):
            try:
                place = urllib.parse.urlsplit(answer.getheader("Location", ""))
                other = place.netloc and f"{place.scheme or 'http'}://{place.netloc}"
            except ValueError:
                other = "another address"
            here = f"{'https' if self.secure else 'http'}://{self.name}"
            if not other or other.lower() == here.lower():  # such as the page of a proxy to log in
                self.failed[path] = answer.status
                return 0, None
            raise Failure(f"{self.name} sends requests on to {other}. Use that address instead.")
        try:
            data = json.loads(text, parse_int=short_number) if text else None
        except (ValueError, RecursionError):
            if not self.secure and b"HTTPS server" in text[:1000]:
                raise Failure(f"{self.name} speaks https. Write https:// in front of the address.") from None
            data = None
            if answer.status < 400 or path == "sys/seal-status":
                raise Failure(f"{self.name} does not answer like Vault or OpenBao") from None
        if answer.status == 429:
            raise Failure(f"{self.name} still refuses more requests after some pauses (error 429)")
        if path != "sys/seal-status" and not own_answer(answer.status, data):
            # Not from the server itself, but from something in front of it. So a 404 does not tell
            # that there is nothing.
            self.failed[path] = answer.status
            return 0, None
        if answer.status == 503:
            raise Failure(f"{self.name} is sealed or not ready")
        if answer.status >= 500 and path == "sys/seal-status":
            raise Failure(f"{self.name} answered with error {answer.status}")
        if answer.status >= 500:
            self.failed[path] = answer.status
            return answer.status, None
        if isinstance(data, dict) and isinstance(data.get("data"), dict):
            return answer.status, data["data"]
        return answer.status, data if path == "sys/seal-status" else None

    @functools.lru_cache(maxsize=None)
    def read(self, path):
        """The data at a path, False if there is nothing, or None if it may not be read."""
        if self.reads >= MOST_READS:
            self.cut = True
            return None
        self.reads += 1
        status, data = self.ask("GET", path)
        return data if status == 200 and data is not None else False if status == 404 else None

    @functools.lru_cache(maxsize=None)
    def names(self, path):
        """The names in a folder, or None if it may not be listed."""
        if self.lists >= MOST_LISTS:
            self.cut = True
            return None
        self.lists += 1
        status, data = self.ask("LIST", path)
        if status == 404:
            return ()
        if status == 403:
            self.refused.add(path)
        elif status not in (0, 200):  # with 0 it was not asked, or is noted already
            self.failed[path] = status
        if status != 200 or data is None:
            return None
        keys = data.get("keys")
        if not isinstance(keys, list):
            self.failed[path] = status
            return None
        return tuple(name for name in keys if isinstance(name, str))


def own_answer(status, data):
    """Whether this is how Vault and OpenBao answer, and not something in front of them."""
    if not isinstance(data, dict):
        return False
    if "request_id" in data:
        return status >= 400 or isinstance(data.get("data"), dict)
    errors = data.get("errors")
    if status < 400 or not isinstance(errors, list):
        return False
    return not errors if status == 404 else all(isinstance(error, str) for error in errors)


def short_number(text):
    """Python 3.9 would work on a very long number for hours."""
    if len(text) > 100:
        raise ValueError("this number is too long")
    return int(text)


# ---------------------------------------------------------------- patterns


def tokens(pattern, glob=False):
    """A pattern as letters, "+" for a part without a slash, and "*" for anything.

    In a rule, only a "*" at the end and a "+" that is a whole part are special. In a glob, such
    as the allowed policies of a token role, every "*" is.
    """
    if glob:
        return tuple(("*",) if letter == "*" else letter for letter in pattern)
    end = ()
    if pattern.endswith("*"):
        pattern, end = pattern[:-1], (("*",),)
    result = []
    for part in pattern.split("/"):
        result += [("+",)] if part == "+" else list(part)
        result.append("/")
    return tuple(result[:-1]) + end


def meet(one, two, fill):
    """A text that both patterns match, or None. `fill` stands for what is free in both."""
    seen = set()

    def walk(i, j):
        # An explicit stack, because paths can be longer than Python likes to recurse.
        stack = [(i, j, "")]
        while stack:
            i, j, text = stack.pop()
            if i == len(one) and j == len(two):
                return text
            if (i, j) in seen:
                continue
            seen.add((i, j))
            a = one[i] if i < len(one) else None
            b = two[j] if j < len(two) else None
            free_a, free_b = isinstance(a, tuple), isinstance(b, tuple)
            if free_a and free_b:
                stack += [(i, j + 1, text), (i + 1, j, text), (i + 1, j + 1, text + fill)]
            elif free_a:
                stack.append((i + 1, j, text))
                if b is not None and (b != "/" or a == ("*",)):
                    stack.append((i, j + 1, text + b))
            elif free_b:
                stack.append((i, j + 1, text))
                if a is not None and (a != "/" or b == ("*",)):
                    stack.append((i + 1, j, text + a))
            elif a is not None and a == b:
                stack.append((i + 1, j + 1, text + a))
        return None

    return walk(0, 0)


def matches(pattern, text, glob=False):
    return meet(tokens(pattern, glob), tuple(text), "") is not None


def covers(wide, narrow):
    """Whether every path of the rule `narrow` is also a path of `wide`, which ends with "*"."""
    wide = wide[:-1].split("/")
    if narrow.endswith("*"):
        narrow = narrow[:-1]
    narrow = narrow.split("/")
    if len(narrow) < len(wide):
        return False
    for place, part in enumerate(wide):
        if place == len(wide) - 1:
            return part == "" or (narrow[place] != "+" and narrow[place].startswith(part))
        if part not in ("+", narrow[place]):
            return False
    return True


# ---------------------------------------------------------------- policies


class Unreadable(Exception):
    """A policy that this program does not understand."""


LEXER = re.compile(
    r"""\s+ | \#[^\n]* | //[^\n]* | /\*.*?\*/
    | (?P<text>"(?:\\.|[^"\\\n])*")
    | <<-?(?P<mark>\w+)\n(?P<here>.*?)\n[ \t]*(?P=mark)(?=\n|$)
    | (?P<number>-?\d+(?:\.\d+)?(?![\w.-]))
    | (?P<word>[A-Za-z_][\w.-]*)
    | (?P<sign>[{}\[\]=:,])""",
    re.X | re.S,
)


def lex(text):
    place = 0
    while place < len(text):
        found = LEXER.match(text, place)
        if not found:
            raise Unreadable(f"character {place}")
        place = found.end()
        if found["text"] is not None:
            try:
                yield "text", json.loads(found["text"])
            except ValueError:
                raise Unreadable("a text with an unknown escape") from None
        elif found["mark"] is not None:
            yield "text", found["here"]
        elif found["number"] is not None:
            number = found["number"]
            try:
                yield "number", float(number) if "." in number else short_number(number)
            except ValueError:
                raise Unreadable("a very long number") from None
        elif found["word"] is not None:
            word = found["word"]
            yield ("number", word == "true") if word in ("true", "false") else ("word", word)
        elif found["sign"] is not None:
            yield "sign", found["sign"]
    yield "end", None


def parse(text):
    """The entries of a policy in HCL or JSON, as (key, labels, value)."""
    stream = list(lex(text))
    place = 0

    def peek(sign=None):
        return stream[place] == ("sign", sign) if sign else stream[place][0]

    def take(sign=None):
        nonlocal place
        if sign and not peek(sign):
            raise Unreadable(f"no {sign} where one is needed")
        place += 1
        return stream[place - 1][1]

    def value():
        if peek("{"):
            take()
            return entries("}")
        if peek("["):
            take()
            result = []
            while not peek("]"):
                result.append(value())
                if not peek("]"):
                    take(",")
            take()
            return result
        if peek() in ("text", "number"):
            return take()
        raise Unreadable("a value is missing")

    def entries(end):
        result = []
        while not (peek(end) if end else peek() == "end"):
            if peek() not in ("text", "word"):
                raise Unreadable("a name is missing")
            names = [take()]
            while peek() == "text":
                names.append(take())
            if peek("{"):
                content = value()
            else:
                take(":" if peek(":") else "=")
                content = value()
            result.append((names[0], names[1:], content))
            if peek(","):
                take()
        if end:
            take(end)
        return Entries(result)

    if peek("{"):  # JSON
        take()
        return entries("}")
    return entries(None)


class Entries(list):
    """What stands between { and }."""


def table(entries):
    """Entries as a dict. In HCL, `a { b = 1 }` may also be a list with one block."""
    if isinstance(entries, list) and not isinstance(entries, Entries):
        pairs = [pair for item in entries for pair in table(item).items()]
    elif isinstance(entries, Entries):
        pairs = [(key if not labels else (key, *labels), content) for key, labels, content in entries]
    else:
        raise Unreadable("a block is missing")
    result = dict(pairs)
    if len(result) < len(pairs):  # some servers join the two, and some refuse them
        raise Unreadable("an entry is there twice")
    return result


class Rule:
    """What a policy allows on the paths of one pattern."""

    def __init__(self, caps, allowed=None, denied=None, required=(), wrap=False, extra=None,
                 cut=False, approval=None):  # fmt: skip
        self.cut = cut  # the server leaves names out of a list
        self.approval = approval  # the control group, as text
        self.caps = frozenset(caps)  # without any, it allows nothing, but forbids nothing either
        if "deny" in self.caps:
            self.caps = frozenset({"deny"})
        self.allowed = {str(key).lower(): list(v or ()) for key, v in (allowed or {}).items()}
        self.denied = {str(key).lower(): list(v or ()) for key, v in (denied or {}).items()}
        self.required = {str(name).lower() for name in required or ()}
        self.wrap = wrap  # the answer has to be wrapped
        self.extra = extra  # another condition that the server sets

    @property
    def denies(self):
        return "deny" in self.caps

    def __add__(self, other):
        """Both rules together, the way the server puts together two policies with one path."""
        if self.denies or other.denies:
            return Rule({"deny"})

        def both(one, two):
            result = dict(one)
            for key, values in two.items():
                old = result.get(key)
                free = old == [] or values == []
                result[key] = [] if free else values + (old or [])
            return result

        return Rule(
            self.caps | other.caps,
            both(self.allowed, other.allowed),
            both(self.denied, other.denied),
            self.required | other.required,
            self.wrap or other.wrap,
            self.extra or other.extra,
            self.cut or other.cut,
            self.approval or other.approval,
        )

    def refuses(self, data):
        """Whether the limits of this rule stand in the way of a request: False, True or a text."""
        if data and "*" in self.denied:
            return True
        unsure = False
        for key, value in data.items():
            if key in self.denied:
                if not self.denied[key]:
                    return True
                unsure = True
            if self.allowed and set(self.allowed) != {"*"}:
                if key not in self.allowed:
                    if "*" not in self.allowed:
                        return True
                elif self.allowed[key]:
                    if fits(value, self.allowed[key]) is False:
                        return True
                    unsure = unsure or fits(value, self.allowed[key]) is None
        missing = sorted(self.required - set(data))
        texts = [
            "the limits on its parameters let the values through" if unsure else "",
            f"the request may also name {', '.join(missing)}, which the policy requires" if missing else "",
            self.extra or "",
            "a wrapped answer is enough" if self.wrap else "",
        ]
        return " and ".join(filter(None, texts)) or False


def fits(value, wanted):
    """Whether a value is one of those that a rule names. None if only a try can tell."""
    if value is ANY:
        return None
    if isinstance(value, list) and len(value) == 1 and isinstance(value[0], str):
        # Some versions compare the whole list, others each value in it.
        if [value[0]] in wanted:
            return True
        near = any(isinstance(item, str) and matches(item, value[0], True) for item in wanted)
        return None if near else False
    if isinstance(value, str):
        return any(isinstance(item, str) and matches(item, value, True) for item in wanted)
    return any(item == value and isinstance(item, bool) == isinstance(value, bool) for item in wanted)


TWINS = {"policies": "token_policies", "token_policies": "policies"}  # two names of a parameter
ANY = object()  # a value that the user of the token can choose freely


class Rights:
    """All rules that count for one token."""

    either_slash = False  # whether this server takes a rule with or without a slash at the end for the other

    def __init__(self, complete=True):
        self.rules = {}  # pattern: Rule
        self.vague = set()  # patterns that may be forbidden, depending on the login
        # Pattern: what it gives. Such a rule may come from a policy that it cannot see, and then
        # it takes away what a wider rule gives.
        self.narrow = {}
        self.complete = complete  # whether these are all of them
        self.unfilled = False  # whether a rule is left out, because it has a name that is not known
        self.root = False

    def add(self, pattern, rule):
        old = self.rules.get(pattern)
        self.rules[pattern] = old + rule if old else rule
        if old and old.approval and rule.approval and old.approval != rule.approval:
            self.vague.add("*")  # OpenBao then refuses everything

    def __or__(self, other):
        result = Rights(self.complete and other.complete)
        result.root = self.root or other.root
        result.vague = self.vague | other.vague
        result.narrow = {**self.narrow, **other.narrow}
        result.unfilled = self.unfilled or other.unfilled
        for source in (self, other):
            for pattern, rule in source.rules.items():
                result.add(pattern, rule)
        return result

    @functools.lru_cache(maxsize=20000)
    def may_lack(self, cap, path):
        """Whether a policy that it cannot see may take this right away."""
        return path not in self.rules and any(
            cap not in caps and applies(pattern, path) for pattern, caps in self.narrow.items()
        )

    def upper_denies(self, path):
        """Whether a rule that forbids something fits only without regard to upper and lower case."""
        return any(
            rule.denies and pattern != pattern.lower()
            and meet(tokens(pattern.lower()), tokens(path.lower()), "x")
            for pattern, rule in self.rules.items()
        )  # fmt: skip

    @functools.lru_cache(maxsize=20000)
    def find(self, path):
        """The rule that counts for a path, as the server picks it, and whether that is sure."""
        found = self.rules.get(path) if not path.endswith("*") else None
        best = None
        if found is None:
            for pattern, rule in self.rules.items():
                if any(letter in pattern for letter in "+*") and rule_matches(pattern, path):
                    rank = priority(pattern)
                    if best is None or rank > best:
                        best, found = rank, rule
        # From 2.2.2 on, Vault takes an exact rule with or without a slash at the end for the other. Only
        # that one counts then, with its own limits, and no wider one.
        twin = self.rules.get(path[:-1] if path.endswith("/") else path + "/")
        if twin and path not in self.rules and not path.endswith("*"):
            return twin if self.either_slash or found is None or found.denies else found, False
        if found is None or found.denies:
            return found, True
        # Newer versions also let a deny count for other upper and lower case, and with or
        # without a slash at the end.
        for pattern, rule in self.rules.items():
            if rule.denies and any(
                rule_matches(pattern.lower(), other) for other in (path.lower(), path.lower() + "/")
            ):
                if not rule_matches(pattern, path):
                    return found, False
        return found, not any(applies(pattern, path) for pattern in self.vague)


@functools.lru_cache(maxsize=64)
def in_lower_case(names):
    return frozenset(map(str.lower, names))


def rule_matches(pattern, path):
    if "+" not in pattern:
        return path.startswith(pattern[:-1]) if pattern.endswith("*") else path == pattern
    wide = pattern.endswith("*")
    parts = (pattern[:-1] if wide else pattern).split("/")
    given = path.split("/")
    if len(given) < len(parts) or (not wide and len(given) != len(parts)):
        return False
    for place, part in enumerate(parts):
        if part in ("+", given[place]):
            continue
        if wide and place == len(parts) - 1 and given[place].startswith(part):
            continue
        return False
    return True


def other_form(pattern):
    """An exact rule with the slash at the end that it does not have, or without it."""
    return pattern[:-1] if pattern.endswith("/") else pattern + "/"


def applies(pattern, path):
    """Like rule_matches, but on a server that takes an exact rule also for the other form."""
    return rule_matches(pattern, path) or (
        Rights.either_slash and not pattern.endswith("*") and not is_plus(pattern) and other_form(pattern) == path
    )


def overlap(one, two):
    """Whether there is a path for which both rules may count."""
    forms = [(one, two)]
    if Rights.either_slash:
        for rule, other in (one, two), (two, one):
            if not rule.endswith("*") and not is_plus(rule):
                forms.append((other_form(rule), other))
    return any(meet(tokens(rule), tokens(other), "x") is not None for rule, other in forms)


def priority(pattern):
    """Which of several rules with "+" or "*" wins: the greatest one."""
    wide = pattern.endswith("*")
    text = pattern[:-1] if wide else pattern
    first = pattern.find("+") if is_plus(pattern) else len(text)
    pluses = sum(part == "+" for part in text.split("/")) if is_plus(pattern) else 0
    return first, not wide, -pluses, len(text), text


def is_plus(pattern):
    return pattern == "+" or "/+" in pattern or pattern.startswith("+/")


TEMPLATE = re.compile(r"\{\{\s*(.*?)\s*\}\}")
KNOWN_KEYS = {
    "comment", "policy", "capabilities", "allowed_parameters", "denied_parameters",
    "required_parameters", "min_wrapping_ttl", "max_wrapping_ttl", "mfa_methods",
    "control_group", "subscribe_event_types", "pagination_limit", "expiration",
    "list_scan_response_keys_filter_path",
}  # fmt: skip
OLD_POLICIES = {
    "deny": ["deny"],
    "read": ["read", "list"],
    "write": ["create", "read", "update", "delete", "list"],
    "sudo": ["create", "read", "update", "delete", "list", "sudo"],
}


def not_zero(value):
    """Whether a number or a time such as "0s" is a limit at all."""
    return bool(value) and not re.fullmatch(r"0[0a-z]*", str(value))


def expired(when):
    """Whether a rule of OpenBao with this expiration no longer counts."""
    try:
        if re.fullmatch(r"\d+", str(when)):
            left = int(when) - time.time()
        else:
            text = re.sub(r"\.\d+", "", str(when)).upper().replace("Z", "+00:00")
            left = datetime.datetime.fromisoformat(text).timestamp() - time.time()
    except (ValueError, OverflowError):
        raise Unreadable(f"the time {when}") from None
    if abs(left) < 24 * 3600:
        raise Unreadable(f"a rule that ends about now, at {when}")  # the clocks may differ
    return left < 0


def rights_of(text, entity=None):
    """The rights in the text of a policy, and the patterns with a name that is not known."""
    rights = Rights()
    unknown = []
    for key, labels, content in parse(text):
        if key == "name":
            continue
        if key != "path":
            raise Unreadable(f"unknown entry {key}")
        if labels:
            paths = [(labels[0], content)]
        else:
            paths = [
                (name, block)
                for part in ([content] if isinstance(content, Entries) else content)
                for name, block in table(part).items()
            ]
        for path, block in paths:
            block = table(block)
            if not isinstance(path, str) or set(block) - KNOWN_KEYS:
                raise Unreadable(f"unknown entry in {path}")
            caps = list(block.get("capabilities") or ())
            caps += OLD_POLICIES[block["policy"]] if block.get("policy") else []
            extra = None
            if block.get("control_group") or block.get("mfa_methods"):
                extra = APPROVAL
            if block.get("expiration") not in (None, ""):
                if expired(block["expiration"]):
                    continue  # the server leaves it out
                extra = f"it is not later than {block['expiration']}"
            rule = Rule(
                caps,
                table(block["allowed_parameters"]) if "allowed_parameters" in block else None,
                table(block["denied_parameters"]) if "denied_parameters" in block else None,
                block.get("required_parameters"),
                not_zero(block.get("min_wrapping_ttl")) or not_zero(block.get("max_wrapping_ttl")),
                extra,
                bool(not_zero(block.get("pagination_limit")) or block.get("list_scan_response_keys_filter_path")),
                repr(block["control_group"]) if block.get("control_group") else None,
            )
            path = path[1:] if path.startswith("/") else path
            filled = TEMPLATE.sub(lambda m: (entity or {}).get(m[1], m[0]), path)
            if TEMPLATE.search(filled):
                # The name may hold anything, also a slash.
                unknown.append((filled[: TEMPLATE.search(filled).start()] + "*", rule))
            else:
                rights.add(filled, rule)
    return rights, unknown


def rights_shown(data):
    """The rights that the server shows a token about itself."""
    rights = Rights()
    rights.root = bool(data.get("root"))
    for key, wide in ("exact_paths", False), ("glob_paths", True):
        for path, info in table_of(data.get(key)).items():
            info = table_of(info)
            pattern = path + "*" if wide and not is_plus(path) else path
            rights.add(
                pattern,
                Rule(
                    info.get("capabilities") or (),
                    info.get("allowed_parameters"),
                    info.get("denied_parameters"),
                    info.get("required_parameters"),
                    not_zero(info.get("min_wrapping_ttl")) or not_zero(info.get("max_wrapping_ttl")),
                ),
            )
    return rights


# ---------------------------------------------------------------- one identity


Need = collections.namedtuple("Need", "cap path")


class Step:
    def __init__(self, do, text, needs, conditions=(), **details):
        self.do = do
        self.text = text
        self.needs = tuple(needs)
        self.conditions = tuple(dict.fromkeys(conditions))
        self.details = details

    def entry(self):
        """The path of the user or role that it is about, or None."""
        mount = self.details.get("mount")
        if "user" in self.details:
            return f"{mount}users/{self.details['user']}"
        if "role" in self.details:
            return f"{mount}role/{self.details['role']}" if mount else (
                f"auth/token/roles/{self.details['role']}"
            )
        return None

    def as_dict(self):
        return {
            "do": self.do,
            "text": self.text,
            "needs": [{"capability": need.cap, "path": need.path} for need in self.needs],
            "conditions": list(self.conditions),
            **self.details,
        }


OWN = ("write_entity", "write_group", "join_group")  # steps that change the given token itself


class Holder:
    """A token: the one that was given, or one that it can get."""

    def __init__(
        self, rights, policies, parent=None, step=None, entity=None, creates=True, direct=None,
        added=(),
    ):  # fmt: skip
        self.rights = rights
        self.policies = frozenset(policies)
        # Those of the token itself, without those of its entity.
        self.direct = self.policies if direct is None else frozenset(direct)
        self.added = frozenset(added)  # what the steps so far gave to its entity
        self.parent = parent  # the token that it comes from
        self.step = step  # and how
        self.entity = entity  # whether the entity of the given token counts for it
        self.creates = creates  # whether it may create other tokens
        self.own = parent is None
        self.asked = {}  # what the server says about a path, only for the given token
        # Whether it may be able to write a policy.
        self.writes = not rights.complete or rights.root or any(
            rule.caps & set(WRITES)
            and any(meet(tokens(p.lower()), tokens(top), "x") for top in ("sys/policies/acl/*", "sys/policy/*"))
            for p, rule in rights.rules.items()
        )  # fmt: skip

    def chain(self):
        """All tokens from the given one, without it, to this one."""
        return () if self.own else self.parent.chain() + (self,)


class Several:
    """All tokens that it can get, to see whether they could do something only together."""

    own = False
    entity = True
    creates = True
    policies = direct = added = frozenset()

    def __init__(self, members):
        self.members = members
        self.rights = Rights()
        for member in members:
            self.rights.complete = self.rights.complete and member.rights.complete
            for pattern, rule in member.rights.rules.items():
                if not rule.denies and rule.caps:
                    old = self.rights.rules.get(pattern)
                    self.rights.rules[pattern] = Rule(rule.caps | (old.caps if old else set()))

    def chain(self):
        return ()


class Choice:
    """Which policies a way can give."""

    def __init__(self, fixed=None, allowed=None, globs=(), denied=(), denied_globs=(), subset=False):
        self.subset = subset  # also several of the allowed ones at once
        self.fixed = None if fixed is None else frozenset(fixed)
        self.allowed = allowed  # None if any name will do
        self.globs = tuple(globs)
        # In the first list, a * is only a letter.
        self.denied = tuple(name.strip().lower() for name in denied)
        self.denied_globs = tuple(denied_globs)
        self.added = False  # whether default is only allowed because the server adds it

    def key(self):
        """The same for two choices that take the same names."""
        some = (one if one is None else frozenset(one) for one in (self.fixed, self.allowed))
        return *some, self.globs, self.denied, self.denied_globs, self.subset, self.added

    def takes(self, name):
        if name in NOT_ASSIGNABLE:
            return False
        if self.fixed is not None:
            return name in self.fixed
        if self.forbids(name):
            return False
        if self.allowed is None:
            return True
        return name in self.allowed or any(matches(glob, name, True) for glob in self.globs)

    def forbids(self, name):
        return name in self.denied or any(matches(glob, name, True) for glob in self.denied_globs)

    def patterns(self):
        """Patterns, as tokens, that every name it takes fits."""
        if self.fixed is not None or self.allowed is not None:
            exact = self.fixed if self.fixed is not None else self.allowed
            return [tuple(name) for name in sorted(exact)] + [tokens(glob, True) for glob in self.globs]
        return [(("*",),)]


# base: "clean" for a token of its own, "entity" if the policies of the entity count for it too, and
# "own" if the given token itself gets the policies. `default` is whether the server adds the policy
# default, and `avoid` how a parameter can prevent that, see without_default().
Way = collections.namedtuple("Way", "choice make base creates default avoid", defaults=(False, None))


class Search:
    """Looks for ways from the given token to others and to full control."""

    def __init__(self, server, me):
        self.server = server
        self.me = me  # what the server says about the token
        self.hides_limits = True
        self.reasons = {}  # why a "no" would not be certain, in order
        self.notes = {}
        self.joined = {}  # login method: the names there whose groups may give more, and the text about it
        self.maybe = False  # whether ways with conditions count in this round
        self.invented = set(FILL)  # names that only stand for what may be there
        self.limited = {}  # paths where only limits on parameters stand in the way
        self.start = None  # when the search began, in seconds of computing
        self.own = None

    def doubt(self, text):
        self.reasons[text] = True

    # What a token may do

    def ask_server(self, paths):
        """What the given token may do on some paths. None if the server does not tell."""
        asked = self.own.asked
        for path in paths:
            if path != path.strip():  # the server would tell about the path without these spaces
                asked[path] = frozenset({"root"}) if self.own.rights.root else None
        missing = [path for path in dict.fromkeys(paths) if path not in asked]
        for start in range(0, len(missing), 100):
            part = missing[start : start + 100]
            status, data = self.server.ask("POST", "sys/capabilities-self", {"paths": part})
            for path in part:
                caps = data.get(path) if status == 200 and data else None
                asked[path] = None if caps is None else frozenset(caps)
        return [asked[path] for path in paths]

    def ask_ahead(self, holder, *folders):
        """Ask about many paths in few requests: (folder, names, what may follow a name)."""
        if holder.own and not holder.rights.root:
            paths = [folder + name + after for folder, names, ends in folders for name in names for after in ends]
            found = ((path, *holder.rights.find(path)) for path in paths)
            self.ask_server([
                path for path, rule, certain in found
                if rule or not certain or not holder.rights.complete
            ])  # fmt: skip

    def may(self, holder, cap, path, data=None):
        """Whether a token may do something: False, or a tuple of conditions."""
        self.watch_time()
        if isinstance(holder, Several):
            answers = [self.may(member, cap, path, data) for member in holder.members]
            return min((one for one in answers if one is not False), key=len, default=False)
        rule, certain = holder.rights.find(path)
        if holder.rights.root:
            return ()
        if holder.own:
            if holder.rights.complete and certain and (rule is None or cap not in rule.caps):
                return False
            caps = self.ask_server([path])[0]
            if caps is not None:
                if "root" in caps:
                    return ()
                if cap not in caps:
                    return False
                if rule is None or cap not in rule.caps:
                    return (HIDDEN,)
            elif rule is None or cap not in rule.caps:
                if not holder.rights.complete:
                    self.doubt("it cannot see all of its own rights")
                return False
            elif not holder.rights.complete:
                return (HIDDEN,)
        elif rule is None or cap not in rule.caps:
            return False
        conditions = []
        if not holder.own and self.server.compares_lower(path) and holder.rights.upper_denies(path):
            conditions.append("no rule with another spelling or a name from the login forbids it")
        elif not certain and not holder.own:
            conditions.append("no rule with another spelling or a name from the login forbids it")
        if not holder.own and certain and holder.rights.may_lack(cap, path):
            conditions.append(UNSEEN)
        if data is None and cap not in WRITES:
            refused = Rule(rule.caps, required=rule.required, wrap=rule.wrap, extra=rule.extra).refuses({})
        else:
            refused = rule.refuses(data or {})
            two_names = path.startswith("auth/") and not path.startswith("auth/token/")
            if self.server.renames and two_names and {*TWINS} & {*(data or ())}:
                other = {TWINS.get(key, key): value for key, value in data.items()}
                if refused is False and rule.refuses(other):
                    refused = "a limit on one of policies and token_policies does not count for the other"
        if refused is True:
            self.limited[path] = True
            return False
        if refused:
            conditions.append(refused)
        if holder.own and self.hides_limits:
            conditions.append(HIDDEN)
        return tuple(conditions)

    def can(self, holder, *wanted):
        """Needs and conditions for several (cap, path, data), or None if one is refused."""
        needs, conditions = [], []
        for cap, path, data in wanted:
            answer = self.may(holder, cap, path, data)
            before = re.match("identity/(group|entity)/name/", path)
            if before and self.server.lowers_identity and path[before.end() :] != path[before.end() :].lower():
                # The server looks for a rule with the name in lower case, whatever the request says.
                small = self.may(holder, cap, before[0] + path[before.end() :].lower(), data)
                if answer is False and small is not False:
                    small = (*small, "the server does not tell upper and lower case apart in these names")
                answer = small
            if answer is False:
                for other in self.respelled(holder, cap, path):
                    answer = self.may(holder, cap, other, data)
                    if answer is not False:
                        answer = (*answer, SPACED if " " in other else SPELLING)
                        path = other
                        break
            if answer is False or (answer and not self.maybe):
                if answer:
                    self.waiting = True
                return None
            needs.append(Need(cap, path))
            conditions += answer
        return needs, conditions

    def only_values(self, holder, path, key):
        """The names that a rule lets through for a parameter, None if they cannot all be told."""
        if isinstance(holder, Several):
            able = [one for one in holder.members if self.may(one, "sudo", path) is not False]
            each = [self.only_values(one, path, key) for one in able]
            return None if None in each else set().union(*each)
        rule, _ = holder.rights.find(path)
        values = rule and rule.allowed and rule.allowed.get(key)
        if not values or "*" in rule.allowed:
            return None
        names = set()
        for value in values:
            for name in value if isinstance(value, list) else [value]:
                if not isinstance(name, str) or "*" in name:
                    return None
                names.update(part.strip().lower() for part in name.split(","))
        return names

    def respelled(self, holder, cap, path):
        """The same policy, user or role in upper case letters, so that another rule counts.

        The rules tell them apart, but the server then changes the name to lower case. Newer servers do
        that first, so such a rule never fits there. With spaces around the name of a policy it is the same.
        """
        if self.server.compares_lower(path):
            return
        # userpass saves these under the name as it was sent, and the login does not find that.
        users = [f"auth/{mount}users/" for mount, kind in self.server.logins.items() if kind == "userpass"]
        if path.startswith(tuple(users)) and path.endswith(("/password", "/policies")):
            return
        parts = path.split("/")
        for start in self.server.lower_folders():
            if not path.startswith(start):
                continue
            size = start.count("/")
            # A name in upper case escapes from a rule that forbids the name in lower case.
            # The rule that allows it may need the beginning of the name in lower case.
            for place in range(len(parts[size])):
                name = parts[size][:place] + parts[size][place:].upper()
                new = "/".join((*parts[:size], name, *parts[size + 1 :]))
                rule, _ = holder.rights.find(new)
                if new != path and rule and cap in rule.caps:
                    yield new
                    break
            if start.startswith("sys/"):
                for name in parts[size] + " ", " " + parts[size]:
                    rule, _ = holder.rights.find(start + name)
                    if rule and cap in rule.caps:
                        yield start + name
            for pattern, rule in holder.rights.rules.items():
                if rule.denies or pattern == pattern.lower():
                    continue
                given = pattern.split("/")
                if len(given) <= size or given[size] == given[size].lower():
                    continue
                name = given[size]
                wide = len(given) == size + 1 and name.endswith("*")
                name = name[:-1] if wide else name
                if parts[size].startswith(name.lower()) if wide else parts[size] == name.lower():
                    new = [*parts[:size], name + parts[size][len(name) :], *parts[size + 1 :]]
                    yield "/".join(new)

    def new_first(self, names):
        """Names with those in front that change nothing that is there already."""
        return sorted(names, key=lambda name: name not in self.invented)

    def fill(self, holder, before, after="", known=()):
        """Names worth a try between `before` and `after`."""
        names = dict.fromkeys(known)
        base = tuple(before) + (("+",),) + tuple(after)
        for pattern, rule in holder.rights.rules.items():
            if rule.denies:
                continue
            if Rights.either_slash and pattern.endswith("/") and not is_plus(pattern):
                pattern = pattern[:-1]  # it counts for the path without the slash, too
            made = [meet(tokens(pattern), base, word) for word in FILL]
            for path in filter(None, made):
                name = path[len(before) : len(path) - len(after)]
                names[name] = None
                if made[0] != made[1]:  # not a name that the rule itself gives
                    self.invented |= {name, name.lower()}
        if not holder.rights.complete:
            names.update(dict.fromkeys(FILL))
        names.pop("", None)
        if before.startswith("auth/"):
            # Users and roles cannot have every name. A "*" that is not at the end of a rule is only a letter.
            letters = "[a-zA-Z0-9_.-]"
            if self.server.at_names and before.endswith("/users/") and any(
                "@" in name and name not in known and self.may_quiet_write(holder, before + name) for name in names
            ):
                self.doubt(f"this version may allow names with @ at {before[:-7]}")
            names = [name for name in names if name in known or re.fullmatch(rf"(?!\W){letters}*(?<!\W)", name)]
        if holder.own and not holder.rights.complete:
            self.ask_server([before + name + after for name in names])
        return list(names)

    def listed(self, folder):
        """The names in a folder, as far as the given token may see them, and if that is all."""
        if self.own.rights.complete:
            if self.may_quiet("list", folder) is False and (
                self.may_quiet("list", folder + "/") is False
            ):
                return (), False
        names = self.server.names(folder)
        if names is None:
            self.expect_list(folder)
            return (), False
        if folder != "sys/policies/acl":
            # Some versions list import/ beside the transit keys, once a key was imported.
            names = tuple(name for name in names if name and "/" not in name)
        return names, self.whole_list(folder)

    def expect_list(self, folder):
        """Note an error if the server refused a list that the rules allow. The token may have expired."""
        rights, plain = self.own.rights, folder.rstrip("/")
        # An exact rule counts first, with the slash at the end and then without. If there is none, servers
        # differ in which of the two paths they look for, so each rule that fits has to allow it.
        exact = [path for path in (plain + "/", plain) if path in rights.rules]
        found = [rights.find(path) for path in exact[:1] or (plain + "/", plain)]
        found = [(rule, certain) for rule, certain in found if rule or not certain]
        if folder in self.server.refused and found and all(
            certain and "list" in rule.caps and not rule.wrap and not rule.extra for rule, certain in found
        ):
            self.server.failed[folder] = 403

    def whole_list(self, folder):
        """Whether a list has all names. OpenBao may leave some out, and only the policy says so."""
        if self.server.sure_lists or self.own.rights.root:
            return True
        rules = [self.own.rights.find(path)[0] for path in (folder.rstrip("/"), folder.rstrip("/") + "/")]
        return bool(self.me.get("texts")) and not any(rule and rule.cut for rule in rules)

    def may_quiet_write(self, holder, path):
        rule, _ = holder.rights.find(path)
        return holder.rights.root or bool(rule and rule.caps & {"create", "update"})

    def may_quiet(self, cap, path):
        rule, _ = self.own.rights.find(path)
        return self.own.rights.root or (rule is not None and cap in rule.caps)

    def look(self, path):
        """What the given token can read at a path: data, False if there is nothing, or None."""
        if self.own.rights.complete and not self.may_quiet("read", path):
            return None
        return self.server.read(path)

    # Policies

    @functools.lru_cache(maxsize=None)
    def policy(self, name, mine=False):
        """The rights that a policy gives, None if they cannot be seen.

        `mine` is whether the token has the identity of the given one, and not one of its own.
        """
        data = self.look("sys/policies/acl/" + name) if name else False
        if data is False:
            return Rights()
        if not data or not isinstance(data.get("policy"), str):
            return None
        try:
            rights, unknown = rights_of(data["policy"], self.me["names"] if mine else None)
        except (Unreadable, KeyError, TypeError, AttributeError, RecursionError) as error:
            self.notes[f"it does not understand the policy {name} ({error})"] = True
            return None
        if mine and not self.me["entity"]:
            return rights  # the server leaves out rules with a name that it cannot fill in
        rights.unfilled = mine and bool(unknown)
        for pattern, rule in unknown:
            if rule.denies:
                rights.vague.add(pattern)
            elif rule.caps & {*WRITES, "delete", "sudo"} and any(
                meet(tokens(pattern), tokens(top), "x") for top in ("sys/*", "auth/*", "identity/*")
            ):
                rights.complete = False
        return rights

    def together(self, names, mine=False):
        """The rights of several policies, the names of those that cannot be seen, and whether
        one of these may forbid something that is not known.
        """
        result, hidden, blind = Rights(), [], False
        for name in sorted(names):
            rights = self.policy(name, mine)
            if rights is None:
                hidden.append(name)
                if name in self.own.policies and self.own.rights.complete:
                    # What it forbids, it also forbids the given token.
                    rules = self.own.rights.rules.items()
                    result.vague |= {pattern for pattern, rule in rules if rule.denies}
                    # The same goes for a rule that gives less than another one. It may come from this
                    # policy, also if another one has it too.
                    result.vague |= {
                        pattern for pattern, rule in rules
                        if not pattern.startswith(ABOUT_ITSELF) and (
                            not {"create", "update"} <= rule.caps or rule.allowed or rule.denied
                            or rule.required or rule.wrap or rule.extra
                        )
                    }  # fmt: skip
                    result.narrow.update(
                        (pattern, rule.caps) for pattern, rule in rules
                        if not pattern.startswith(ABOUT_ITSELF)
                    )  # fmt: skip
                else:
                    blind = True
            else:
                result |= rights
        return result, hidden, blind

    def writes_policy(self, holder, name):
        """Needs and conditions to change a policy, or None."""
        if name in NOT_ASSIGNABLE:
            return None
        path = "sys/policies/acl/" + name
        for cap, one, data in (
            ("update", path, {"policy": ANY}),
            ("update", "sys/policy/" + name, {"policy": ANY}),
            ("update", "sys/policy/" + name, {"rules": ANY}),
            ("patch", path, {"policy": ANY}),
        ):
            if cap == "patch" and not self.server.patches:
                continue
            found = self.can(holder, (cap, one, data))
            if found:
                info = self.look(path)
                if cap == "patch" and not info:  # it changes only what is there
                    there = info is None and self.exists(path, self.listed("sys/policies/acl"))
                    if there is False:
                        continue
                    if there is None:
                        if not self.maybe:
                            self.waiting = True
                            return None
                        found[1].append(f"the policy {name} exists")
                if info and info.get("cas_required"):
                    if not self.maybe:
                        self.waiting = True
                        return None
                    found[1].append("the request also gives cas, the version of the policy")
                return found
        return None

    # Ways to other policies

    def exists(self, path, listed):
        """Whether something is there: True, False or None."""
        names, all_of_them = listed
        name = path.rpartition("/")[2]
        if name in names or (
            not path.startswith("auth/token/") and name.lower() in in_lower_case(tuple(names))
        ):
            return True
        if all_of_them:
            return False
        data = self.look(path)
        return None if data is None else bool(data)

    def writes_entry(self, holder, path, listed, options):
        """Whether a token may write a role or user with one of several sets of parameters."""
        there = self.exists(path, listed)
        for data in options:
            for cap, wanted, condition in (
                ("create", False, "it does not exist yet"),
                ("update", True, "it exists already"),
            ):
                if there is (not wanted):
                    continue
                found = self.can(holder, (cap, path, data))
                if not found:
                    continue
                if there is not False:
                    # What is not sent keeps its value.
                    info = self.look(path)
                    if not info or not self.plain(info):
                        if not self.maybe:
                            self.waiting = True
                            continue
                        found[1].append("the other settings of the entry do not stand in the way")
                if there is None:
                    other = "update" if cap == "create" else "create"
                    if self.can(holder, (other, path, data)):
                        found[0].append(Need(other, path))
                    elif not self.maybe:
                        self.waiting = True
                        continue
                    else:
                        found[1].append(condition)
                return found, data, there
        if there is not False and any(
            self.can(holder, ("create", path, data), ("delete", path, None)) for data in options
        ):
            self.doubt(f"it can delete {path} and write it anew")
        return None

    def adds_default(self, path, there):
        """Whether a user or role that it writes gives the policy default, too."""
        info = there is not False and self.look(path)
        if info and info.get("token_no_default_policy"):
            self.doubt(f"{path} gives no policy default, but it may change that")
            return False
        return True

    def plain(self, info):
        """Whether an entry has no setting that limits what it gives."""
        return not limits_of(info) and creates(info) and not any(
            info.get(key)
            for key in (
                "disallowed_policies", "disallowed_policies_glob", "allowed_policies_glob",
                "secret_id_bound_cidrs", "token_strictly_bind_ip",
            )
        )

    def ways(self, holder):
        yield from self.token_ways(holder)
        yield from self.identity_ways(holder)
        for mount, kind in sorted(self.server.logins.items()):
            if kind == "userpass":
                yield from self.userpass_ways(holder, f"auth/{mount}")
            elif kind == "approle":
                yield from self.approle_ways(holder, f"auth/{mount}")

    def token_ways(self, holder):
        if not holder.creates:
            return
        for path in ("auth/token/create", "auth/token/create-orphan"):
            data = {"policies": ANY}
            orphan = path.endswith("orphan")
            sudo = ("sudo", path, None)
            found = not orphan and self.can(
                holder, ("update", path, {**data, "no_parent": True}), sudo
            )
            base = "clean" if found or orphan or not holder.entity else "entity"
            alone = bool(found)
            found = found or self.can(holder, ("update", path, data), sudo)
            only = self.only_values(holder, path, "policies") if found else None
            choice = Choice(allowed=only)
            if not found:
                # Without sudo, only policies that the token has itself, but not all of them.
                found = self.can(holder, ("update", path, data))
                choice = Choice(allowed=set(holder.direct), subset=True)
                # Several tokens have nothing to pass on together. Each of them was tried alone.
                if found and self.forbidden(holder) and not holder.direct and not isinstance(holder, Several):
                    self.doubt("it can create tokens with fewer policies, but not see its own")
                if not self.forbidden(holder):
                    continue
            if found:

                def make(name, found=found, path=path, alone=alone, few=choice.subset):
                    text = f"create a token with {'only ' if few else ''}the policy {name}"
                    text += " and no_parent=true" if alone and holder.entity else ""
                    return Step(
                        "create_token", text, *found, path=path, policy=name, no_parent=alone,
                        policies=name.split(" and "),
                    )  # fmt: skip

                more = {**data, "no_default_policy": True, **({"no_parent": True} if alone else {})}
                sure = () if choice.subset else (sudo,)
                avoid = without_default("request", self.can(holder, ("update", path, more), *sure))
                default = not choice.subset or "default" in holder.direct
                yield Way(choice, make, base, True, default, avoid)
                if not choice.subset and only is None:
                    break
        folder = "auth/token/roles"
        listed = self.listed(folder)
        roles = self.fill(holder, "auth/token/create/", known=listed[0])
        self.ask_ahead(holder, ("auth/token/create/", roles, ("",)), (folder + "/", roles, ("",)))
        # A role that it writes itself allows every policy.
        for role in self.new_first(self.fill(holder, folder + "/", known=roles)):
            data = {"allowed_policies": ANY}
            write = self.writes_entry(
                holder, f"{folder}/{role}", listed, [{**data, "orphan": True}, data]
            )
            use = write and self.can(
                holder, ("update", f"auth/token/create/{role}", {"policies": ANY})
            )
            if use:
                needs, conditions = write[0][0] + use[0], write[0][1] + use[1]

                orphan = "orphan" in write[1]
                there = write[2] is not False and self.look(f"{folder}/{role}") or {}
                stays = bool(there.get("orphan"))  # it is one already

                def make(name, role=role, needs=needs, conditions=conditions, orphan=orphan):
                    text = (
                        f"write the token role {role} so that it allows the policy {name}"
                        f"{' and has orphan=true' if orphan and holder.entity else ''}, "
                        "and create a token with it"
                    )
                    return Step(
                        "write_token_role", text, needs, conditions, role=role, policy=name,
                        orphan=orphan,
                    )  # fmt: skip

                base = "clean" if orphan or stays or not holder.entity else "entity"
                more = {"policies": ANY, "no_default_policy": True}
                avoid = without_default(
                    "request", self.can(holder, ("update", f"auth/token/create/{role}", more))
                )
                if not avoid:
                    more = {**write[1], "token_no_default_policy": True}
                    avoid = without_default("entry", self.can(holder, (*write[0][0][0], more)))
                default = self.adds_default(f"{folder}/{role}", write[2])
                yield Way(Choice(), make, base, True, default, avoid)
                break
        for role in roles:
            path = f"auth/token/create/{role}"
            found = self.can(holder, ("update", path, {"policies": ANY}))
            bare = found or self.can(holder, ("update", path, None))
            if not bare:
                continue
            data = self.look(f"{folder}/{role}")
            if data is False and role in self.invented and not listed[1]:
                self.doubt("it can use token roles, but not see which there are")
            if data is False or (role not in listed[0] and listed[1]):
                continue
            if data is None:
                if role in listed[0] or role not in self.invented:
                    self.doubt(f"it can use the token role {role}, but not see what it allows")
                else:
                    self.doubt("it can use token roles, but not see which there are")
                continue
            if data.get("allowed_entity_aliases"):
                self.doubt(f"the token role {role} can also give the rights of other entities")
            allowed = data.get("allowed_policies") or []
            globs = data.get("allowed_policies_glob") or []
            denied = data.get("disallowed_policies") or []
            # It only keeps the server from adding default. A request that names it still gets it, and
            # for a role without any lists, the server ignores this setting.
            no_default = bool(data.get("token_no_default_policy"))
            denied_globs = data.get("disallowed_policies_glob") or []
            conditions = list(bare[1]) + limits_of(data)
            added = bool(allowed or globs) and not (
                "default" in allowed or any(matches(glob, "default", True) for glob in globs)
            )
            if not no_default and (allowed or globs):
                allowed = allowed + ["default"]
            if allowed or globs or denied or denied_globs:
                default = not no_default and not Choice(denied=denied, denied_globs=denied_globs).forbids("default")
            else:
                default = "default" in holder.direct or bool(self.can(holder, ("sudo", path, None)))
            if allowed or globs:
                choice = Choice(allowed=set(allowed), globs=globs, denied=denied, denied_globs=denied_globs)
            elif denied or denied_globs:
                choice = Choice(denied=denied, denied_globs=denied_globs)
                allowed = sorted(holder.direct)  # what it gives if the request names none
            elif self.can(holder, ("sudo", path, None)):
                choice = Choice()
                bare = (bare[0] + [Need("sudo", path)], bare[1])
            elif not self.forbidden(holder):
                continue
            elif not holder.direct:
                if not isinstance(holder, Several):
                    self.doubt("it can create tokens with fewer policies, but not see its own")
                continue
            else:
                allowed = sorted(holder.direct)
                choice = Choice(allowed=set(allowed), subset=True)
            if not found:
                # Without naming policies, the token gets all that the role allows by name.
                if data.get("allowed_policies") or globs:
                    # The server fails if the role itself allows and forbids default.
                    own = data.get("allowed_policies") or []
                    allowed = [name for name in allowed if name != "default" or name in own or choice.takes(name)]
                if not allowed or not all(map(choice.takes, allowed)):
                    continue
                choice = Choice(fixed=allowed)
            choice.added = added

            batch = str(data.get("token_type")) in ("batch", "default-batch")
            asks = data.get("token_type") == "default-batch"  # it has to ask for a normal token
            if asks:
                kind = self.can(holder, ("update", path, {**({"policies": ANY} if found else {}), "type": ANY}))
                asks, batch = bool(kind), not kind
                conditions += kind[1] if kind else []

            def make(name, role=role, needs=bare[0], conditions=conditions, found=found, asks=asks):
                text = f"create a token with the policy {name} from the token role {role}"
                text += "" if found else ", without naming a policy"
                return Step(
                    "use_token_role", text + (" and type=service" if asks else ""), needs, conditions,
                    role=role, policy=name, policies=name.split(" and "), names_policy=bool(found),
                    service=asks,
                )  # fmt: skip

            orphan = bool(data.get("orphan"))
            base = "clean" if orphan or not holder.entity else "entity"
            more = {**({"policies": ANY} if found else {}), "no_default_policy": True}
            more.update({"type": ANY} if asks else {})
            avoid = without_default("request", self.can(holder, ("update", path, more)))
            creates_more = not batch and not data.get("token_num_uses")
            yield Way(choice, make, base, creates_more, default, avoid)

    def identity_ways(self, holder):
        """The ways over its own entity. The server still shows the old ID if that was merged into another."""
        if not self.me["entity"]:
            return
        for way in self.entity_ways(holder, self.me["entity"]):
            if self.me["entity_seen"] is False:
                self.doubt("its entity was merged into another one, and it can change entities or groups")
                return
            if self.me["entity_seen"] is None:
                if not self.maybe:
                    self.waiting = True
                    return

                def make(*names, way=way):
                    step = way.make(*names)
                    step.conditions = (*step.conditions, NOT_MERGED)
                    return step

                way = way._replace(make=make)
            yield way

    def entity_ways(self, holder, entity):
        name = self.me["names"].get("identity.entity.name")
        for path, more in (
            (f"identity/entity/id/{entity}", {}),
            (f"identity/entity/name/{name}" if name else None, {}),
            ("identity/entity", {"id": entity}),
        ):
            found = path and self.can(holder, ("update", path, {"policies": ANY, **more}))
            if found:

                def make(name, found=found, path=path):
                    text = f"add the policy {name} to those of its own entity"
                    return Step(
                        "write_entity", text, *found, path=path, entity=entity, policy=name
                    )

                yield Way(Choice(), make, "own", self.own.creates)
                break
        data = {"policies": ANY, "member_entity_ids": ANY}
        group = None
        for path, more in (
            ("identity/group", {"name": ANY}),
            *(
                ("identity/group/name/" + name, {})
                for name in self.fill(holder, "identity/group/name/")
            ),
        ):
            found = self.can(holder, ("update", path, {**data, **more}))
            if found and "name" not in more and path.rpartition("/")[2] not in FILL:
                if self.look(path) is not False:
                    continue  # it may be there already, see below
            if found:
                group = path, found
                break
        if group:

            def make(name, path=group[0], found=group[1]):
                text = f"make a group with the policy {name} and itself as a member"
                return Step("write_group", text, *found, path=path, entity=entity, policy=name)

            yield Way(Choice(), make, "own", self.own.creates)
        for word in ("id", "name"):
            before = f"identity/group/{word}/"
            for name in self.fill(holder, before):
                if name in FILL:
                    continue
                path = before + name
                info = self.look(path)
                if info is False or (info and info.get("type") == "external"):
                    continue
                unsure = [] if info else ["the group is not an external one"]
                if not info or info.get("parent_group_ids"):
                    unsure.append("no group above it takes these rights away")
                called = (info or {}).get("name") or name
                for data in (
                    {"policies": ANY, "member_entity_ids": ANY},
                    {"member_entity_ids": ANY},
                ):
                    if unsure and not self.maybe:
                        self.waiting = True
                        continue
                    found = self.can(holder, ("update", path, data))
                    if not found:
                        continue
                    if "policies" in data:
                        choice = Choice()
                    elif info:
                        choice = Choice(fixed=in_lower(info.get("policies")))
                    else:
                        self.doubt(f"it can join the group {called}, but not see what it gives")
                        break

                    has = in_lower((info or {}).get("policies"))
                    # With these, the token would not have what the next steps count on.
                    drop = [
                        name for name in has
                        if name not in self.me["identity_policies"] and not self.harmless(name)
                    ]  # fmt: skip

                    def make(
                        policy, path=path, found=found, called=called, data=data, unsure=unsure,
                        has=has, drop=drop,
                    ):
                        text = f"add itself to the members of the group {called}"
                        if "policies" in data:
                            text += f" and the policy {policy} to its policies"
                            keep = [name for name in has if name not in drop and name != policy]
                            hints = [f"send {' and '.join(keep)} again, which it has"] if keep else []
                            out = [name for name in drop if name != policy]
                            if out:
                                hints.append(f"leave out {' and '.join(out)}, which may forbid something")
                            if hints:  # the server replaces the whole list
                                text += f" ({', and '.join(hints)})"
                        return Step(
                            "join_group", text, found[0], found[1] + unsure, path=path,
                            entity=entity, policy=policy, sets="policies" in data,
                            keep=[name for name in has if name not in drop and name != policy],
                        )  # fmt: skip

                    yield Way(choice, make, "own", self.own.creates)
                    break

    def harmless(self, name):
        """Whether a policy surely takes nothing away that leads further."""
        rights = self.policy(name, True)
        return rights is not None and not rights.vague and not rights.unfilled and not any(
            rule.denies or rule.allowed or rule.denied or rule.required or rule.wrap or rule.extra
            or any(overlap(pattern, top) for top in ("sys/*", "auth/*", "identity/*"))
            for pattern, rule in rights.rules.items() if not pattern.startswith(ABOUT_ITSELF)
        )  # fmt: skip

    def login(self, mount, known):
        """The conditions of a login with a new or a `known` user or role. None if not now."""
        conditions = []
        rules, all_of_them = self.listed("identity/mfa/login-enforcement")
        if rules or not all_of_them:
            conditions.append(NO_MFA)
        if known:
            conditions.append(GROUPS)
        if conditions and not self.maybe:
            self.waiting = True
            return None
        return conditions

    @functools.lru_cache(maxsize=None)
    def forbidden(self, holder):
        """Whether a token might have more rights without some of its policies."""
        rules = holder.rights.rules
        if (
            isinstance(holder, Several)
            or not holder.rights.complete
            or holder.rights.vague
            or any(rule.denies for rule in rules.values())
        ):
            return True
        if len(holder.policies) < 2:
            return False
        # A more exact rule takes away what a wider one gives, and so do limits on the same path.
        strong = {*WRITES, "sudo"}

        def gives(pattern, rule):
            """The rights that lead further. The role ID of an AppRole is a part of its login."""
            login = "auth/+/role/+/role-id"
            more = {"read"} if meet(tokens(pattern), tokens(login), "x") else set()
            return rule.caps & (strong | more)

        found = [
            (pattern, rule) for pattern, rule in rules.items()
            if any(meet(tokens(pattern), tokens(top), "x") for top in ("sys/*", "auth/*", "identity/*"))
            and not pattern.startswith(ABOUT_ITSELF)
        ]  # fmt: skip
        if any(
            rule.caps & strong
            and (rule.allowed or rule.denied or rule.required or rule.wrap or rule.extra)
            for _, rule in found
        ):
            return True
        # There, an exact rule hides the one that differs only in a slash at the end.
        if Rights.either_slash and any(
            pattern + "/" in rules and gives(pattern, rule) != gives(pattern, rules[pattern + "/"])
            for pattern, rule in found
        ):
            return True
        wide = [one for one in found if gives(*one) and (one[0].endswith("*") or is_plus(one[0]))]
        return any(
            gives(pattern, rule) != gives(name, other) and overlap(pattern, name)
            for pattern, rule in wide
            for name, other in found
            if name != pattern
        )

    def joins(self, name, mount):
        """A user or role that is there already may be in groups, and these give rights too."""
        names, before = self.joined.setdefault(mount, ({}, []))
        names[name] = True
        few = ", ".join(itertools.islice(names, 3)) + (f" and {len(names) - 3} more" * (len(names) > 3))
        for text in before:
            self.reasons.pop(text, None)
        before[:] = [f"it can log in as {few} at {mount[:-1]}, whose groups may give it more"]
        self.doubt(before[0])

    def userpass_ways(self, holder, mount):
        folder = mount + "users"
        listed = self.listed(folder)
        found = self.fill(holder, folder + "/", known=listed[0])
        names = self.new_first(dict.fromkeys(map(str.lower, found)))  # the server does that, too
        self.ask_ahead(holder, (folder + "/", names, ("", "/password", "/policies")))
        written = False
        for user in names:
            path = f"{folder}/{user}"
            options = [{"password": ANY, "token_policies": ANY}, {"password": ANY, "policies": ANY}]
            found = None if written else self.writes_entry(holder, path, listed, options)
            login = found and self.login(mount, found[2] is not False)
            if found and login is not None:
                written = True
                needs, conditions = found[0]

                def make(name, user=user, needs=needs, all_=conditions + login, data=found[1]):
                    text = (
                        f"write the user {user} at {mount[:-1]} with the policy {name}, "
                        "and log in as this user"
                    )
                    return Step(
                        "write_user", text, needs, all_, mount=mount, user=user, policy=name,
                        parameter=[key for key in data if key != "password"][0],
                    )  # fmt: skip

                more = {**found[1], "token_no_default_policy": True}
                avoid = without_default("entry", self.can(holder, (*needs[0], more)))
                new = creates(found[2] is not False and self.look(path) or {}, self.server.tuned.get(mount))
                yield Way(Choice(), make, "clean", new, self.adds_default(path, found[2]), avoid)
        users = self.fill(holder, folder + "/", "/password", listed[0])
        myself = self.me["login"][1] if self.me["login"][0] == mount else None
        for user in dict.fromkeys(map(str.lower, [*users, *names, *([myself] if myself else ())])):
            reset = self.can(
                holder, ("update", f"{folder}/{user}/password", {"password": ANY})
            ) or self.can(holder, ("update", f"{folder}/{user}", {"password": ANY}))
            if not reset and user == myself:
                if not self.maybe:
                    self.waiting = True
                    continue
                reset = [], [f"you know the password of {user}"]
            if not reset:
                continue
            info = self.look(f"{folder}/{user}")
            if info is False and user in self.invented and not listed[1]:
                self.doubt(f"it can change passwords at {mount[:-1]}, but not see which users exist")
            if info is False or (listed[1] and user not in listed[0]):
                continue
            login = self.login(mount, True)
            if login is None:
                continue
            if user != myself and (user not in self.invented or user in listed[0]):
                self.joins(f"the user {user}", mount)
            needs, conditions = reset
            conditions = conditions + login + (
                limits_of(info) if info else [f"the user {user} exists, without a limit"]
            )
            give = self.can(
                holder, ("update", f"{folder}/{user}/policies", {"token_policies": ANY})
            ) or self.can(holder, ("update", f"{folder}/{user}/policies", {"policies": ANY}))
            if not needs and not give:
                continue
            if give and info is None and user in self.invented and user not in listed[0]:
                self.doubt(f"it can change passwords at {mount[:-1]}, but not see which users exist")
                continue
            if give:

                def make(
                    name, user=user, needs=give[0] + needs, all_=conditions + give[1], new=bool(needs)
                ):
                    text = (
                        f"give the user {user} at {mount[:-1]} the policy {name}"
                        f"{' and a new password' if new else ''}, and log in as this user"
                    )
                    return Step(
                        "take_user", text, needs, all_, mount=mount, user=user, policy=name,
                        resets=new,
                    )  # fmt: skip

                more = {"token_no_default_policy": True}
                avoid = without_default("entry", self.can(holder, ("update", f"{folder}/{user}", more)))
                default = not (info or {}).get("token_no_default_policy")
                new = creates(info or {}, self.server.tuned.get(mount))
                yield Way(Choice(), make, "clean", new, default, avoid)
                continue
            if info is None:
                if user in self.invented and user not in listed[0]:
                    text = f"it can change passwords at {mount[:-1]}, but not see which users exist"
                else:
                    whose = "its own user" if user == myself else "the user"
                    text = f"it can log in as {whose} {user} at {mount[:-1]}, but not see its rights"
                self.doubt(text)
                continue

            def make(name, user=user, needs=needs, all_=conditions):
                text = f"set a new password for the user {user} at {mount[:-1]} and log in as this user"
                return Step("reset_password", text, needs, all_, mount=mount, user=user)

            new = creates(info, self.server.tuned.get(mount))
            yield Way(Choice(fixed=policies_of(info)), make, "clean", new)

    def approle_ways(self, holder, mount):
        folder = mount + "role"
        listed = self.listed(folder)
        known = dict.fromkeys(listed[0])
        if self.me["login"][0] == mount:  # the role that gave the token is there, even if no list tells
            known[self.me["login"][1]] = None
        ends = ("", "/secret-id", "/custom-secret-id", "/policies", "/role-id")
        for after in ends:
            known.update(dict.fromkeys(self.fill(holder, folder + "/", after, listed[0])))
        self.ask_ahead(holder, (folder + "/", dict.fromkeys(map(str.lower, known)), ends))
        written = False
        for role in self.new_first(dict.fromkeys(map(str.lower, known))):
            path = f"{folder}/{role}"
            alone = {"bind_secret_id": False, "role_id": ANY, "token_bound_cidrs": ANY}
            options = [{**alone, "token_policies": ANY}, {**alone, "policies": ANY}]
            found = None if written else self.writes_entry(holder, path, listed, options)
            login = found and self.login(mount, found[2] is not False)
            if found and login is not None:
                written = True

                word = "token_policies" if "token_policies" in found[1] else "policies"

                def make(name, role=role, needs=found[0][0], all_=found[0][1] + login, word=word):
                    text = (
                        f"write the AppRole {role} at {mount[:-1]} with the policy {name}"
                        f"{'' if word == 'token_policies' else ' (as policies, not token_policies)'}, "
                        "bind_secret_id=false, token_bound_cidrs=0.0.0.0/0,::/0 and a role ID of its own, "
                        "and log in with it"
                    )
                    return Step(
                        "write_approle", text, needs, all_, mount=mount, role=role, policy=name,
                        parameter=word,
                    )  # fmt: skip

                more = {**found[1], "token_no_default_policy": True}
                avoid = without_default("entry", self.can(holder, (*found[0][0][0], more)))
                new = creates(found[2] is not False and self.look(path) or {}, self.server.tuned.get(mount))
                yield Way(Choice(), make, "clean", new, self.adds_default(path, found[2]), avoid)
            yield from self.approle_in(holder, mount, role, listed)

    def approle_in(self, holder, mount, role, listed):
        """Log in with an AppRole that exists already."""
        who = f"the AppRole {role}" if role not in self.invented or role in listed[0] else "an AppRole"
        unknown = []  # what it cannot find out, but needs to log in
        path = f"{mount}role/{role}"
        info = self.look(path)
        if info is False and role in self.invented and not listed[1]:
            if any(
                self.can(holder, (cap, path + name, data))
                for cap, name, data in (
                    ("update", "", {}),
                    ("update", "/secret-id", {}),
                    ("update", "/custom-secret-id", {"secret_id": ANY}),
                    ("read", "/role-id", None),
                    ("update", "/role-id", {"role_id": ANY}),
                )
            ):
                self.doubt(f"it can use the AppRoles at {mount[:-1]}, but not see which there are")
        if info is False or (listed[1] and role not in listed[0]):
            return
        needs, conditions, does = [], [], []
        if not info or info.get("bind_secret_id", True):
            for name, data in ("secret-id", {}), ("custom-secret-id", {"secret_id": ANY}):
                found = self.can(holder, ("update", f"{path}/{name}", data))
                if found:
                    does.append(name)
                    needs += found[0]
                    conditions += found[1]
                    break
            else:
                if self.can(holder, ("update", path + "/bind-secret-id", {"bind_secret_id": False})):
                    self.doubt(f"it can change if {who} at {mount[:-1]} needs a secret ID")
                if self.me["login"] != (mount, role):
                    if info is None and any(
                        self.can(holder, (cap, path + "/role-id", data))
                        for cap, data in (("read", None), ("update", {"role_id": ANY}))
                    ):
                        self.doubt(
                            f"it can get the role ID of {who} at {mount[:-1]}, but not "
                            "see if that is enough to log in"
                        )
                    return
                if not self.maybe:
                    self.waiting = True
                    return
                conditions.append(f"you know the secret ID of {role}")
                unknown += conditions[-1:]
        for cap, data in ("read", None), ("update", {"role_id": ANY}):
            found = self.can(holder, (cap, path + "/role-id", data))
            if found:
                does.append(cap + "-role-id")
                needs += found[0]
                conditions += found[1]
                break
        else:
            # It can neither make a secret ID nor find out the role ID.
            if not does and not conditions and self.me["login"] != (mount, role):
                return
            if not self.maybe:
                self.waiting = True
                return
            conditions.append(f"it knows the role ID of {role}")
            unknown += conditions[-1:]
        login = self.login(mount, True)
        if login is None:
            return
        conditions += login + (limits_of(info) if info else [f"the AppRole {role} exists, without a limit"])
        if info and info.get("secret_id_bound_cidrs"):
            conditions.append("it connects from " + " or ".join(map(str, info["secret_id_bound_cidrs"])))
        only_if = f" (if {' and '.join(unknown)})" if unknown else ""
        if self.me["login"] != (mount, role) and (role not in self.invented or role in listed[0]):
            self.joins(f"the AppRole {role}{only_if}", mount)
        if role in self.invented and role not in listed[0] and info is None:
            self.doubt(f"it can use the AppRoles at {mount[:-1]}, but not see which there are")
            return
        for key in ("token_policies", "policies"):
            give = self.can(holder, ("update", path + "/policies", {key: ANY}))
            if give:

                def make(name, needs=needs + give[0], all_=conditions + give[1], key=key):
                    text = f"give the AppRole {role} at {mount[:-1]} the policy {name} and log in with it"
                    return Step(
                        "take_approle", text, needs, all_, mount=mount, role=role, policy=name,
                        does=does, parameter=key,
                    )  # fmt: skip

                more = {"token_no_default_policy": True}
                avoid = without_default("entry", self.can(holder, ("update", path, more)))
                default = not (info or {}).get("token_no_default_policy")
                new = creates(info or {}, self.server.tuned.get(mount))
                yield Way(Choice(), make, "clean", new, default, avoid)
                return
        if info is None and not needs:
            return  # its own login, which gives what it has already
        if info is None:
            self.doubt(f"it can log in with the AppRole {role} at {mount[:-1]}{only_if}, but not see its rights")
            return

        def make(name):
            text = f"log in with the AppRole {role} at {mount[:-1]}"
            return Step("use_approle", text, needs, conditions, mount=mount, role=role, does=does)

        new = creates(info, self.server.tuned.get(mount))
        yield Way(Choice(fixed=policies_of(info)), make, "clean", new)

    # Putting it together

    def run(self):
        """The steps to full control, or None. Without conditions if possible."""
        if self.own.rights.root:
            return []
        self.start = time.process_time()
        try:
            return self.search()
        except TooLong:
            self.server.cut = True
        finally:
            self.start = None
        del self.holders[20:]  # enough to look at for reasons
        self.maybe = True
        self.look_for_doubts()
        return None

    def watch_time(self):
        if self.start is not None and time.process_time() - self.start > MOST_SECONDS:
            raise TooLong

    def search(self):
        for self.maybe in (False, True):
            self.waiting = False
            self.reasons = {}
            found = self.round()
            if found is not None:
                return found
            if not self.waiting:
                break
        self.maybe = True
        if len(self.holders) > 1 and self.round(self.holders) is not None:
            self.doubt("it can get several tokens that together have the rights for a way")
        self.look_for_doubts()
        return None

    def round(self, before=()):
        """Look for a way. With the tokens from the round `before`, for one that takes several."""
        self.holders = [Several(before), *before] if before else [self.own]
        self.tried = set()  # the tokens that were tried with all policies so far
        self.offered, self.names_to_write = {}, {}
        seen = {(self.own.policies, "own", True, False, False)}
        carriers = []  # (token, way), without a way for the policies that the token has
        for holder in self.holders:  # the list grows while it is read
            ways = list(self.ways(holder))
            count = len(carriers)
            if not isinstance(holder, Several):
                carriers.append((holder, None))
            carriers += [(holder, way) for way in ways]
            found = self.full(carriers, count)
            if found is not None:
                return found
            for way in ways:
                self.watch_time()
                for names in self.offers(way):
                    self.watch_time()
                    useful = bool(way.default and way.avoid) and self.narrows(names - {"default"})
                    # Not which user or role it is, or there would be a token for each of them.
                    rest = (way.default, useful and (way.avoid[0], bool(way.avoid[2])))
                    if {(names, way.base, way.creates, *rest), (names, way.base, True, *rest)} & seen:
                        continue
                    seen.add((names, way.base, way.creates, *rest))
                    self.follow(holder, way, names)
        return None

    def offers(self, way):
        """The sets of policies that a way can give, as far as they are known."""
        key = way.choice.key()
        if key not in self.offered:
            self.offered[key] = self.find_offers(way)
        return self.offered[key]

    def find_offers(self, way):
        if way.choice.fixed is not None:
            return [way.choice.fixed]
        names, all_of_them = self.listed("sys/policies/acl")
        known = {name for name in (*names, *(way.choice.allowed or ())) if way.choice.takes(name)}
        if way.choice.subset:
            known = {name for name in way.choice.allowed if name not in NOT_ASSIGNABLE}
            if len(known) <= 5:
                sets = [
                    some for size in range(1, len(known) + 1)
                    for some in itertools.combinations(sorted(known), size)
                ]  # fmt: skip
                return [frozenset(names) for names in sets]
            strict = {
                name for name in known
                if (rights := self.policy(name)) is None
                or rights.vague or any(rule.denies for rule in rights.rules.values())
            }  # fmt: skip
            sets = [frozenset({name}) for name in sorted(known)]
            sets += [known - {name} for name in sorted(known)]
            sets += [known - strict]
            return [frozenset(names) for names in dict.fromkeys(map(frozenset, sets)) if names]
        if not all_of_them and (way.choice.allowed is None or way.choice.globs):
            step = way.make("NAME")
            needs = f", if {' and '.join(step.conditions)}" if step.conditions else ""
            self.doubt(
                f"it can {step.text} ({step.needs[0].path}){needs}, but not see which policies there are: "
                + ("try likely names that the role allows" if way.choice.globs else "try likely names")
            )
        return [frozenset({name}) for name in sorted(known)]

    @functools.lru_cache(maxsize=None)
    def narrows(self, names):
        """Whether the policy default may take away something that these policies give."""
        default = self.policy("default")
        if default is None or default.vague:
            return True
        rules = self.together(names)[0].rules
        return any(
            rule.denies or rule.allowed or rule.denied or rule.required
            or any(
                other.caps - rule.caps and pattern != name and overlap(pattern, name)
                for name, other in rules.items()
            )
            for pattern, rule in default.rules.items() if not pattern.startswith(ABOUT_ITSELF)
        )  # fmt: skip

    def follow(self, holder, way, names):
        """Add the tokens that a way gives with these policies, with and without the policy default."""
        bare = names - {"default"}
        # If it asks for default alone and for no default, it gets none, but those of the entity stay.
        if way.avoid and not bare and way.base == "entity":
            if not self.narrows(frozenset(self.me["identity_policies"])):
                pass
            elif way.choice.added:  # the server refuses that, but may not if the request names no policy
                self.doubt("it may create a token that has only the policies of its entity")
            else:
                self.add_token(holder, way, names, bare, way.avoid)
        if not way.default:
            self.add_token(holder, way, names, names)
            return
        self.add_token(holder, way, names, names | {"default"})
        if way.avoid and bare and self.narrows(bare):
            self.add_token(holder, way, bare, bare, way.avoid)

    def add_token(self, holder, way, asked, names, avoid=None):
        direct = self.own.direct if way.base == "own" else names
        added = holder.added | (names if way.base == "own" else frozenset())
        rights, hidden, blind = self.together(names, way.base != "clean")
        for name in hidden:
            if name not in self.own.policies or self.forbidden(self.own):
                self.doubt(f"it can get the policy {name}, but not see what it allows")
        step = way.make(label(asked))
        if avoid:
            leave_out_default(step, avoid)
        if way.base == "own":
            more, _, unseen = self.together(holder.added, True)
            rights |= self.own.rights | more
            names |= self.own.policies | holder.added
            blind = blind or unseen
        elif way.base == "entity":
            more, lost, unseen = self.together({*self.me["identity_policies"], *holder.added}, True)
            if lost and self.forbidden(self.own):
                # Without the policies of the login, one of these may give more than it does now.
                self.doubt(f"it can get a token with the policy {label(lost)}, but not see what that allows")
            rights |= more
            names |= frozenset(self.me["identity_policies"]) | holder.added
            blind = blind or unseen
        if blind:
            if not self.maybe:
                self.waiting = True
                return
            step.conditions += (UNSEEN,)
        if len(self.holders) >= MOST_TOKENS:
            raise TooLong
        # The server no longer has to be asked about these, so they are complete in themselves.
        self.holders.append(
            Holder(rights, names, holder, step, way.base != "clean", way.creates, direct, added)
        )

    def full(self, carriers, count):
        """The shortest way to write a policy and have it, or None.

        The first `count` carriers were tried already, but not with the newest tokens.
        """
        best = None
        for writer in self.holders:
            if isinstance(writer, Several) or not writer.writes:
                continue
            start = count if id(writer) in self.tried else 0
            self.tried.add(id(writer))
            for holder, way in carriers[start:]:
                choice = way.choice if way else Choice(fixed=holder.policies)
                for name in self.writable(writer, choice):
                    write = self.writes_policy(writer, name)
                    if not write:
                        continue
                    # The new token may also come first, because the server looks up a policy each time.
                    plan = self.plan(writer, holder, way, name, write) or (
                        way and self.plan(writer, holder, way, name, write, True)
                    )
                    if not plan:
                        self.doubt("it knows a way, but one step there takes away the right for another")
                        continue
                    if plan[-1]["conditions"] and not self.maybe:
                        self.waiting = True
                        continue
                    rank = (
                        sum(len(step["conditions"]) for step in plan),
                        len(plan),
                        holder is not writer,  # simpler to follow if it changes its own policy
                    )
                    if best is None or rank < best[0]:
                        best = rank, plan
                    break
        return best and best[1]

    def writable(self, writer, choice):
        """Names of policies that this token may be able to write, among those of a choice."""
        self.watch_time()
        mine = [pattern for pattern, rule in writer.rights.rules.items() if rule.caps & set(WRITES)]
        key = tuple(sorted(mine)), writer.rights.complete, choice.key()
        if key not in self.names_to_write:
            self.names_to_write[key] = self.find_writable(writer, choice)
        return self.names_to_write[key]

    def find_writable(self, writer, choice):
        names = {}
        for pattern in choice.patterns():
            for word in FILL:
                if not writer.rights.complete:
                    names[meet(pattern, (("*",),), word)] = None
                for before in "sys/policies/acl/", "sys/policy/":
                    for rule_pattern, rule in writer.rights.rules.items():
                        if rule.caps & set(WRITES):
                            small = rule_pattern.lower().rstrip("/")
                            if small.startswith(before):  # the server removes spaces around the name
                                small = before + small[len(before) :].strip()
                            path = meet(tokens(small), tuple(before) + pattern, word)
                            names[path and path[len(before) :].rstrip("/")] = None
        if self.server.patches and any("patch" in rule.caps for rule in writer.rights.rules.values()):
            names.update(dict.fromkeys((*self.listed("sys/policies/acl")[0], *sorted(self.own.policies))))
        fine = [
            name for name in names
            if name and name == name.strip().lower() and choice.takes(name)
            and not {"", ".", ".."} & set(name.split("/"))
        ]  # fmt: skip
        return sorted(fine, key=lambda name: name == "default")

    def barrier(self, holder, way, name, bare=False, more=frozenset()):
        """What still stands in the way after a token got the policy `name` with any content.

        The other policies of the token keep their rules, and no rule can lift a "deny". This does
        not matter if the token can create another one, which has only the new policy.
        """
        mine = holder.own or bool(way and way.base != "clean")
        names = set(way.choice.fixed or ()) if way else set(holder.policies)
        if way:
            names = names - {"default"} if bare else names | ({"default"} if way.default else set())
        if way and way.base == "own":
            names |= self.own.policies | holder.added | more
        elif way and way.base == "entity":
            names |= {*self.me["identity_policies"], *holder.added, *more}
        elif not way and holder.entity:
            names |= more
        others, hidden, blind = self.together(names - {name}, mine)
        if hidden and not (way and way.base != "own"):
            # With the rules of the policy itself, which it cannot tell apart. The policies that
            # the steps before added are not among the own ones.
            others |= self.own.rights if way else holder.rights
            blind = not (way or holder.own) or not self.own.policies.issuperset(hidden)
        creates = way.creates if way else holder.creates
        if blind:
            return (UNSEEN,)
        for path in ("auth/token/create", "auth/token/create-orphan") if creates else ():
            rule, certain = others.find(path)
            if rule is None:
                certain = not any(applies(pattern, path) for pattern in others.vague)
            if certain and not (rule and (rule.denies or rule.denied or rule.wrap or rule.extra)):
                return ()
        # The same goes for limits on the parameters, and for a wrapped answer.
        denies = sorted({
            pattern for pattern, rule in others.rules.items()
            if rule.denies or rule.denied or rule.required or rule.wrap or rule.extra
        })  # fmt: skip
        denies += sorted(others.vague)
        if not denies and not creates:
            return ()
        what = f", which forbid or limit {shorten(denies, 3)}," if denies else ""
        return (f"its other policies{what} leave enough",)

    def plan(self, writer, holder, way, name, write, way_first=False):
        """The steps as dicts, or None if they do not work one after the other.

        "by" is the number of the step that gave the token for it.
        """
        steps, number = [], {id(self.own): 0, id(self.holders[0]): 0}
        written = set()  # the users and roles that the steps so far wrote or changed
        entity = frozenset()  # the policies that they gave to the entity of the given token
        fine = True

        def add(step, token, result=None):
            nonlocal entity, fine
            step = copy.copy(step)
            step.details = dict(step.details)
            fine = fine and self.still(step, token, entity - token.added) and (
                self.write_again(step, token, written)
            )
            place = step.entry() or self.group_of(step)
            if step.do in ("write_group", "join_group") and place in written and step.details.get("sets", True):
                fine = False  # this would replace the policies from before
            if step.do in ("use_token_role", "use_approle", "reset_password") and place in written:
                fine = False  # it no longer gives what it gave before
            if step.do.startswith(("write_", "take_", "join_")) and place:
                written.add(place)
            if step.do in OWN:
                entity |= result.added if result else gained
            steps.append({**step.as_dict(), "by": number[id(token)]})
            # Its entity and groups give the policies to the given token itself.
            number[id(result)] = 0 if step.do in OWN else len(steps)

        def follow(*tokens):
            for token in tokens:
                if id(token) not in number:
                    add(token.step, token.parent, token)

        def last_way():
            fixed = way.choice.fixed
            last = way.make(label(fixed) if fixed is not None else name)
            if way.default and way.avoid and name != "default" and (
                len(self.barrier(holder, way, name, True, entity))
                < len(self.barrier(holder, way, name, False, entity))
            ):
                leave_out_default(last, way.avoid)
            add(last, holder)
            return bool(last.details.get("no_default")), 0 if way.base == "own" else len(steps)

        gained = frozenset({name}) | frozenset(way.choice.fixed or () if way else ())
        if way_first:
            follow(*holder.chain())
            bare, gives = last_way()
        follow(*writer.chain(), *holder.chain())
        if way:
            text = f"write a policy {name} that allows everything"
        else:
            place = number[id(holder)]
            owner = "it" if holder is writer else f"the token from step {place}" if place else (
                "the given token"
            )
            text = f"change the policy {name}, which {owner} has, so that it allows everything"
        need = write[0][0]
        word = "policy" if self.can(writer, (need.cap, need.path, {"policy": ANY})) else "rules"
        text += "" if word == "policy" else " (with the parameter rules, not policy)"
        add(Step("write_policy", text, *write, policy=name, parameter=word), writer)
        if not way:
            bare, gives = False, number[id(holder)]
        elif not way_first:
            bare, gives = last_way()
        steps[-1]["full_control"] = gives  # the token that has it after the last step
        steps[-1]["conditions"] += self.barrier(holder, way, name, bare, entity)
        return steps if fine else None

    def group_of(self, step):
        """The same for two steps that change the same group, None if it is about no group."""
        path = step.details.get("path")
        if step.do not in ("write_group", "join_group") or path == "identity/group":
            return None  # without a name in the path, it can make as many as it likes
        return "group " + str((self.look(path) or {}).get("id") or path)

    def still(self, step, token, more):
        """Whether a token has the rights for a step, now that its entity has `more` policies."""
        if not more or not token.entity:
            return True
        others, hidden, blind = self.together(more, True)
        if hidden or blind:
            return False
        now = token.rights | others
        for need in step.needs:
            before, after = token.rights.find(need.path)[0], now.find(need.path)
            if not before or not after[0] or not after[1] or need.cap not in after[0].caps:
                return False
            limits = ("allowed", "denied", "required", "wrap", "extra")
            if any(getattr(before, key) != getattr(after[0], key) for key in limits):
                return False
        return True

    def write_again(self, step, token, written):
        """Whether a step can write a user or role that may be there now, or another one instead."""
        old = step.needs[0] if step.needs else None
        if not old or old.cap != "create" or old.path not in written:
            return True
        rule, certain = token.rights.find(old.path)
        if rule and certain and "update" in rule.caps:
            step.needs = (Need("update", old.path), *step.needs[1:])
            return True
        folder, _, name = old.path.rpartition("/")
        new = name.replace(*FILL)
        path = f"{folder}/{new}"
        if path in written or self.exists(path, self.listed(folder)) is not False:
            return False
        needs = []
        for need in step.needs:
            other = need.path.replace("/" + name, "/" + new)
            if token.rights.find(need.path)[0] is not token.rights.find(other)[0]:
                return False
            needs.append(Need(need.cap, other))
        step.needs = tuple(needs)
        step.text = step.text.replace(f" {name} ", f" {new} ", 1)
        step.details["user" if "user" in step.details else "role"] = new
        return True

    # What it did not follow

    def look_for_doubts(self):
        """Find rights that could lead further, but that this program does not follow."""
        server = self.server
        known = {**{f"auth/{mount}": kind for mount, kind in server.logins.items()}}
        fine = list(HARMLESS)
        if self.me.get("no_recovery_keys"):
            # OpenBao then gives new recovery keys to anybody who may start this, and these make a root token.
            fine.remove("sys/rotate*")
            fine += ["sys/rotate/config*", "sys/rotate/keyring*", "sys/rotate/root*"]
        fine += [path + "*" for path, kind in known.items() if kind in ("userpass", "approle")]
        childless = any(not holder.creates for holder in self.holders)
        # The policies of tokens that may have more rights without one of them.
        stops = set()
        for holder in self.holders:
            self.watch_time()
            if len(holder.policies) > 1 and not isinstance(holder, Several) and self.forbidden(holder):
                stops |= holder.policies
        for holder in self.holders:
            for pattern, rule in sorted(holder.rights.rules.items()):
                if rule.denies:
                    continue
                if childless and rule.caps & set(WRITES) and meet(
                    tokens(pattern), tokens("sys/mounts/auth/*"), "x"
                ):
                    self.doubt(
                        f"it can write to {pattern}, and with it change which type of token a login gives"
                    )
                if {"read", "sudo"} <= rule.caps and meet(tokens(pattern), tokens("sys/raw/*"), "x"):
                    self.doubt(f"with {pattern} it can read the data of the whole server, as it is stored")
                if "read" in rule.caps and overlap(pattern, "sys/storage/raft/snapshot"):
                    self.doubt(f"with {pattern} it can read a copy of all data, encrypted with the keys of the server")
                if "read" in rule.caps and overlap(pattern, "identity/oidc/token/+"):
                    self.doubt(f"it can get a signed token with {pattern}, which a login method may accept")
                if "delete" in rule.caps and self.forbidden(holder) and any(
                    meet(tokens(pattern), tokens(top), "x")
                    for top in (
                        "identity/group/*", "identity/entity/*",
                        # Without its alias, a login no longer leads to an entity or a group.
                        "identity/group-alias/*", "identity/entity-alias/*", "identity/alias/*", "identity/persona/*",
                    )
                ):  # fmt: skip
                    self.doubt(
                        f"it can delete at {pattern}, and with it an entity or group that forbids something"
                    )
                if not rule.caps & set(WRITES):
                    continue
                if pattern.startswith("auth/") and not any(
                    meet(tokens(pattern), tokens(path + "*"), "x") for path in known
                ):
                    # The server names a login method only to a token that has rights there.
                    if not holder.own:
                        self.doubt(
                            f"it can get the right to write to {pattern}, but not see if there is "
                            "such a login method"
                        )
                    continue
                if not any(meet(tokens(pattern), tokens(top), "x") for top in SENSITIVE):
                    continue
                if pattern == "sys/rotate":  # the key of the storage, which nobody gets to see
                    continue
                if not any(covers(path, pattern) for path in fine) or self.odd(pattern, rule, known):
                    self.doubt(f"it can write to {pattern}, which kelvost does not follow")
            if any(
                "delete" in rule.caps and meet(tokens(pattern), tokens(top), "x")
                for pattern, rule in holder.rights.rules.items()
                for top in ("sys/policies/acl/*", "sys/policy/*")
            ) or (holder.own and not holder.rights.complete):
                able = [
                    tokens(pattern.lower()) for pattern, rule in holder.rights.rules.items() if "delete" in rule.caps
                ]
                for name in sorted((holder.policies | stops) - {"default"}):  # which no server deletes
                    paths = ["sys/policies/acl/" + name, "sys/policy/" + name]
                    if not isinstance(holder, Several):
                        paths = itertools.chain(paths, (
                            other for path in paths
                            if any(  # building all spellings takes a while, so only where one may fit
                                meet(one, tuple(path[: -len(name)] + near), "") is not None
                                for one in able for near in (name, name + " ", " " + name)
                            )
                            for other in self.respelled(holder, "delete", path)
                        ))  # fmt: skip
                    if any(self.may(holder, "delete", path) is not False for path in paths):
                        whose = "its" if name in holder.policies else "another token's"
                        self.doubt(f"it can delete {whose} policy {name}, which may forbid something")
            if not holder.own and not holder.rights.complete and not isinstance(holder, Several):
                self.doubt(
                    f"the policy {label(holder.policies)} has a rule with a name that depends on "
                    "the login"
                )
        for path in self.hidden_mounts():
            if path.startswith("auth/"):
                self.doubt(f"there may be a login method at {path} that the server does not show")
        if self.limited:
            self.doubt(
                f"limits on its parameters stop it at {shorten(sorted(self.limited), 3)}, but there "
                "may be a way around them"
            )
        if not self.own.rights.complete:
            self.doubt(self.me["blind"])
        if server.cut:
            self.doubt("it stopped early, because there was too much to look at or the token has no uses left")
        if server.failed:
            self.doubt(f"the server answered with an error at {shorten(sorted(server.failed), 3)}")

    def hidden_mounts(self):
        """Paths where a mount may be that the server leaves out, because a rule forbids just its path."""
        rules = self.own.rights.rules
        shown = [*self.server.engines, *("auth/" + mount for mount in self.server.logins)]
        for pattern, rule in sorted(rules.items()):
            path = pattern.rstrip("/") + "/"
            if (
                rule.denies and not pattern.endswith("*") and not is_plus(pattern)
                and not path.startswith(("sys/", "identity/", "cubbyhole/", "auth/token/"))
                and not any(path.startswith(mount) for mount in shown)
                and any(
                    not other.denies and other.caps and meet(tokens(name), tokens(path + "*"), "x")
                    for name, other in rules.items()
                )
            ):  # fmt: skip
                yield path

    def odd(self, pattern, rule, known):
        """Rights on a role that matter, but only in a way that this program does not follow."""
        if pattern.startswith("auth/token/roles/"):
            return bool(rule.allowed or rule.denied or rule.required)
        for path, kind in known.items():
            if kind == "approle" and pattern.startswith(path + "role/"):
                parts = pattern[len(path + "role/") :].split("/")
                if len(parts) == 1:
                    return bool(rule.allowed or rule.denied or rule.required)
                return not re.match(r"\*|\+|secret-id|custom-secret-id|role-id|policies", parts[1])
        return False


# Rights to write that do not lead to more rights, or that this program follows to the end.
HARMLESS = (
    "auth/token/*", "auth/+/login*", "sys/policies/*", "sys/policy/*", "sys/capabilities*", "sys/internal/*", "sys/leases*", "sys/renew*",
    "sys/revoke*", "sys/wrapping/*", "sys/tools/*", "sys/control-group/request*", "sys/seal*",
    "sys/step-down*", "sys/metrics*", "sys/quotas/*", "sys/rotate*", "sys/mounts*", "sys/locked-users/*",
    "sys/config/ui*", "sys/config/cors*", "sys/events/*", "identity/lookup/*",
    "identity/oidc/provider/*", "identity/oidc/token/*",
)  # fmt: skip
SENSITIVE = ("sys/*", "auth/*", "identity/*", "agent-registry/*")


def without_default(where, found):
    """How to get a token without the policy default: `where` to say so, and what that takes."""
    return (where, tuple(found[0]), tuple(found[1])) if found else None


def leave_out_default(step, avoid):
    """Let a step ask for a token without the policy default."""
    where, needs, conditions = avoid
    key = "no_default_policy" if where == "request" else "token_no_default_policy"
    step.needs = tuple(dict.fromkeys((*step.needs, *needs)))
    step.conditions = tuple(dict.fromkeys((*step.conditions, *conditions)))
    step.text += f" (with {key} set, because the policy default takes rights away)"
    step.details["no_default"] = where


def label(names):
    names = set(names)
    return " and ".join(sorted(names - {"default"} or names)) or "none"


def in_lower(names):
    """Names of policies as the server looks for them."""
    return list(dict.fromkeys(filter(None, (name.strip().lower() for name in names or ()))))


def policies_of(info):
    """The policies that a login gives, from what the server says about a role or user."""
    names = info.get("token_policies") or info.get("policies") or ()
    # A name can be empty, from a comma at the end of the list. The login leaves it out, too.
    return {*in_lower(names)} | (set() if info.get("token_no_default_policy") else {"default"})


def creates(info, tuned=""):
    """Whether the tokens of a role or user can create other tokens.

    `tuned` is the type of token that the login method is set to.
    """
    kind = str(info.get("token_type") or "default")
    if tuned in ("service", "batch"):
        kind = tuned
    elif tuned == "default-batch":
        kind = "batch" if kind in ("default", "default-batch") else kind
    return not info.get("token_num_uses") and "batch" not in kind


def limits_of(info):
    """Conditions on the tokens of a role or user."""
    result = []
    if info.get("token_bound_cidrs"):
        result.append("it connects from " + " or ".join(map(str, info["token_bound_cidrs"])))
    if info.get("token_num_uses"):
        result.append(f"{info['token_num_uses']} uses of the new token are enough")
    return result


# ---------------------------------------------------------------- secrets


# What a right on a path of an engine is good for. {} is the name of a role or key, `names` the
# folder that lists them, and `needs` tells from the settings of the role or key if that works.
Use = collections.namedtuple("Use", "path cap text names needs")


def setting(key, wanted=True):
    return lambda info: info.get(key) == wanted


USES = {
    "database": (
        Use("creds/{}", "read", "create database accounts with the role", "roles", None),
        Use("static-creds/{}", "read", "read the password of the static role", "static-roles", None),
    ),
    "pki": (
        Use("issue/{}", "update", "issue certificates with the role", "roles", None),
        Use("sign/{}", "update", "sign certificates with the role", "roles", None),
    ),
    "ssh": (
        Use("sign/{}", "update", "sign SSH keys with the role", "roles", setting("key_type", "ca")),
        Use("creds/{}", "update", "create SSH passwords with the role", "roles",
            setting("key_type", "otp")),
    ),
    "transit": (
        Use("decrypt/{}", "update", "decrypt with the key", "keys", setting("supports_decryption")),
        Use("sign/{}", "update", "sign with the key", "keys", setting("supports_signing")),
        Use("export/encryption-key/{}", "read", "export the encryption key", "keys",
            lambda info: info.get("exportable") and info.get("supports_encryption")),
        Use("export/signing-key/{}", "read", "export the signing key", "keys",
            lambda info: info.get("exportable") and info.get("supports_signing")),
    ),
}  # fmt: skip
SETTINGS = {"transit": "keys/", "ssh": "roles/"}  # what says more about a key or role
# What it can do with a key-value secret: a word, the folder in version 2, and one of these rights.
KEY_USES = (
    ("read", "data/", ("read",)),
    ("change", "data/", ("update", "patch")),  # "create" is only for a name that is not there yet
    ("delete", "data/", ("delete",)),
    ("delete", "delete/", ("update",)),
    ("destroy", "metadata/", ("delete",)),
    ("destroy", "destroy/", ("update",)),
    ("read the field names of", "subkeys/", ("read",)),
)
KEY_WORDS = tuple(dict.fromkeys(word for word, _, _ in KEY_USES))


def secrets(search):
    """What the given token can do in each secret engine."""
    result = []
    own = search.own.rights
    for mount, kind in sorted(search.server.engines.items()):
        if kind in ("system", "identity", "cubbyhole", "ns_system", "ns_identity", "ns_cubbyhole",
                    "agent_registry"):  # fmt: skip
            continue
        version = search.server.kv.get(mount)
        if kind == "kv":
            entry = kv_reach(search, mount, version)
        elif kind in USES:
            entry = {"uses": engine_reach(search, mount, kind)}
        else:
            entry = {}
        entry = {"path": mount, "type": kind, "version": version, **entry}
        # The rules themselves, for all that cannot be told in names.
        entry["rules"] = [
            {
                "path": pattern,
                "capabilities": sorted(rule.caps),
                "wrapped": rule.wrap,
                "told": told(mount, kind, version, entry, pattern, rule),
            }
            for pattern, rule in sorted(own.rules.items())
            if rule.caps and meet(tokens(pattern), tokens(mount + "*"), "x")
        ]
        if own.root:
            entry["rules"] = [
                {"path": "*", "capabilities": ["root"], "wrapped": False, "told": False}
            ]
        # The server lists a mount only if the token has some right there, or if it is a public one.
        if (
            not own.complete
            or any(rule["capabilities"] != ["deny"] for rule in entry["rules"])
            or any(entry.get(key) for key in ("keys", "uses"))
        ):
            result.append(entry)
    for path in search.hidden_mounts():
        if not path.startswith("auth/"):
            search.notes[f"there may be an engine at {path} that the server does not show"] = True
    return result


def told(mount, kind, version, entry, pattern, rule):
    """Whether the names in the report say all that a rule allows."""
    if rule.wrap or not pattern.startswith(mount):
        return False
    caps = rule.caps - {"list", "sudo"}
    if not caps:
        return kind != "kv" or entry["all_names"]
    rest = pattern[len(mount) :]
    if kind == "kv":
        if not entry["all_names"]:
            return False
        name = rest.partition("/")[2] if version == 2 else rest
        if "create" in caps and name not in [key["name"] for key in entry["keys"]]:
            return False  # it can add a name
        return version != 2 or any(
            rest.startswith(folder) and caps <= {"create", *some, "read"} | data_rights(folder)
            for _, folder, some in KEY_USES
        )
    for use in USES.get(kind, ()):
        before, after = use.path.split("{}")
        if rest.startswith(before) and rest.endswith(after) and caps - {"create"} == {use.cap}:
            return any(
                use.text == one["can"]
                and (pattern == one["path"] or rule_matches(pattern, one["path"]))
                for one in entry["uses"]
            )
    folders = {use.names for use in USES.get(kind, ())}
    return caps == {"read"} and rest.split("/")[0] in folders  # only settings


def data_rights(folder):
    return {"read", "create", "update", "patch", "delete"} if folder == "data/" else set()


def kv_reach(search, mount, version):
    """The names in a key-value engine and what the token can do with each of them."""
    lists = mount + ("metadata/" if version == 2 else "")
    starts = [""] if search.own.rights.root or not search.own.rights.complete else []
    # The server also takes a rule without the slash for the folder at the top.
    starts += [
        "" for pattern, rule in search.own.rights.rules.items()
        if "list" in rule.caps and rule_matches(pattern, lists[:-1])
    ]  # fmt: skip
    for pattern, rule in search.own.rights.rules.items():
        if "list" in rule.caps:
            path = meet(tokens(pattern), tokens(lists + "*"), "")
            if path is not None and "+" not in pattern:
                folder = path[len(lists) :]
                starts.append(folder if folder.endswith("/") else folder[: folder.rfind("/") + 1])
                if folder and not folder.endswith("/"):
                    starts.append(folder + "/")
            elif path is not None:
                starts.append("")
    keys, folders, refused, seen = [], sorted(set(starts), reverse=True), [], set()
    whole = True
    while folders:
        folder = folders.pop()
        if folder in seen or len(keys) >= MOST_KEYS:
            search.server.cut = search.server.cut or folder not in seen
            continue
        seen.add(folder)
        names = search.server.names(lists + folder)
        if names is None:
            refused.append(folder)
            search.expect_list(lists + folder)
            continue
        whole = whole and search.whole_list(lists + folder)
        for name in names:
            if name.endswith("/"):
                folders.append(folder + name)
            elif len(keys) < MOST_KEYS:
                keys.append(folder + name)
            else:
                search.server.cut = True
    keys = sorted(set(keys))
    uses = [
        (word, mount + (folder if version == 2 else ""), some)
        for word, folder, some in KEY_USES if version == 2 or folder == "data/"
    ]  # fmt: skip
    if version == 1:  # it has no patch
        uses = [(word, before, tuple(cap for cap in some if cap != "patch")) for word, before, some in uses]
    # Only folders on which the token may have a right at all.
    uses = [
        use for use in uses
        if not search.own.rights.complete or search.own.rights.root or any(
            rule.caps & set(use[2]) and meet(tokens(pattern), tokens(use[1] + "*"), "x")
            for pattern, rule in search.own.rights.rules.items()
        )
    ]  # fmt: skip
    search.ask_server([before + key for before in dict.fromkeys(use[1] for use in uses) for key in keys])
    found = []
    for key in keys:
        can = []
        for word, before, some in uses:
            may = search.ask_server([before + key])[0]
            rule, _ = search.own.rights.find(before + key)
            if may is None:
                may = rule.caps if rule else frozenset()
            sends = {"data": ANY} if word == "change" and version == 2 else {}
            if before.endswith(("/delete/", "/destroy/")):
                sends = {"versions": ANY}
            limited = rule and (sends or word == "change")
            if limited and ("*" in rule.denied or rule.refuses(sends) is True):
                continue
            if "root" in may or may & set(some):
                # The rule asks for a wrapped answer, so a plain request is refused.
                end = " (only wrapped)" if rule and rule.wrap else ""
                missing = sorted(rule.required - set(sends)) if rule else ()
                if missing:
                    end += f" (only if the request names {', '.join(missing)})"
                can.append(word + (APPROVED if rule and rule.extra == APPROVAL else end))
        found.append({"name": key, "can": list(dict.fromkeys(can))})
    complete = "" in seen and not refused and not search.server.cut and whole
    return {"keys": found, "all_names": complete}


def engine_reach(search, mount, kind):
    """What the token can do with each role or key of an engine."""
    own, wanted, unsure = search.own.rights, [], set()
    for use in USES[kind]:
        before, after = (mount + use.path).split("{}")
        names, all_of_them = search.listed(mount + use.names)
        names = dict.fromkeys(names)
        listed = set(names)
        for pattern, rule in () if all_of_them else own.rules.items():
            if use.cap not in rule.caps:
                continue
            base = tuple(before) + (("+",),) + tuple(after)
            one, two = (meet(tokens(pattern), base, word) for word in FILL)
            if one and one == two:
                names[one[len(before) : len(one) - len(after)]] = None
            elif one:
                # Any name that fits, which it does not know.
                wanted.append((use, None, pattern, one))
        wanted += [(use, name, before + name + after, before + name + after) for name in names if name]
        unsure.update((use, name) for name in names if name not in listed)
    search.ask_server([path for *_, path in wanted])
    result = []
    for use, name, shown, path in wanted:
        answer = search.may(search.own, use.cap, path)
        if answer is False:
            continue
        conditions = list(answer)
        if name is None:
            name = f"any that fits {shown}"
        elif use.needs:
            info = search.look(mount + SETTINGS[kind] + name)
            if info and not use.needs(info):
                continue
            if not info:
                conditions.append("its settings allow it")
            elif (use, name) in unsure:
                unsure.remove((use, name))
        if (use, name) in unsure:
            conditions.append("it exists")
        entry = {"can": use.text, "name": name, "path": shown, "conditions": conditions}
        if entry not in result:
            result.append(entry)
    return result


# ---------------------------------------------------------------- the whole answer


def examine(server, spend=False):
    """Everything that this program finds out, as a dict."""
    status, seal = server.ask("GET", "sys/seal-status")
    if not isinstance(seal, dict) or "sealed" not in seal:
        raise Failure(f"{server.name} does not answer like Vault or OpenBao")
    if seal["sealed"]:
        raise Failure(f"{server.name} is sealed")
    version = str(seal.get("version") or "")
    # This costs no use of the token. A wrapping token has only one, and the secret goes with it.
    status, _ = server.ask("POST", "sys/wrapping/lookup", {"token": server.token})
    if status == 200:
        raise Failure(
            "this is a wrapping token. It can be used only once, to unwrap what it holds, so kelvost "
            "leaves it alone"
        )
    if not server.failed:
        status, me = server.ask("GET", "auth/token/lookup-self")
    if server.failed:  # without these two answers, nothing tells if a request costs a use
        code = max(server.failed.values())
        raise Failure(
            f"{server.name} answered with error {code}" if code >= 400
            else f"{server.name} does not answer like Vault or OpenBao"
        )  # fmt: skip
    if not me:
        # A token without the right to look itself up gets the same answer as a wrong one.
        me = None
        if not spend:
            raise Failure(
                "the server refuses to say anything about this token. It is wrong, expired or from a "
                "namespace, or it may not look itself up.\nIn the last case, nothing tells if it can be used only a "
                "few times. To go on anyway, add --spend-uses."
            )
    if me and isinstance(me.get("num_uses"), int) and me["num_uses"] < 0:
        raise Failure("this token had only one use left, and asking what it is took that one")
    if me and me.get("num_uses"):
        if not spend:
            raise Failure(
                f"this token can be used only a few more times ({me['num_uses']}), and every "
                "request costs one use.\nIt is revoked after the last one. To go on anyway, add "
                "--spend-uses."
            )
        server.uses = int(me["num_uses"])
    status, mounts = server.ask("GET", "sys/internal/ui/mounts")
    no_mounts = status != 200 or not mounts
    if status not in (0, 200) and me:  # any token that is still valid gets this answer
        server.failed["sys/internal/ui/mounts"] = status
    if no_mounts:
        mounts = {}
    status, shown = server.ask("GET", "sys/internal/ui/resultant-acl")
    if status not in (0, 200, 403) and me:  # a token without the policy default may lack this right
        server.failed["sys/internal/ui/resultant-acl"] = status
    fields = {"exact_paths", "glob_paths"}
    if status == 200 and shown is not None and not shown.get("root") and not fields <= set(shown):
        server.failed["sys/internal/ui/resultant-acl"] = status
        shown = None
    shown = shown if status == 200 else None
    # The list of mounts needs no right of its own, only a token that is valid.
    if me is None and shown is None and not mounts.get("secret") and not mounts.get("auth"):
        raise Failure(
            "the server refuses this token. It is wrong or expired, or it may not use anything, "
            "not even look at itself"
        )
    build = json.dumps(mounts)
    product = "OpenBao" if "builtin.bao" in build else "Vault" if "builtin.vault" in build else ""
    mounts = {
        word: {path: info for path, info in table_of(mounts.get(word)).items() if isinstance(info, dict)}
        for word in ("secret", "auth")
    }
    for path, info in mounts["secret"].items():
        server.engines[path] = kind = "kv" if info.get("type") == "generic" else info.get("type")
        if kind == "kv":
            two = str((info.get("options") or {}).get("version")) == "2"
            server.kv[path] = 2 if two else 1
    for path, info in mounts["auth"].items():
        server.logins[path] = info.get("type")
        server.tuned["auth/" + path] = str(table_of(info.get("config")).get("token_type") or "")

    known = me or {}
    entity = known.get("entity_id") or ""
    facts = {
        "entity": entity,
        "entity_seen": None,  # False if the server says that there is no such entity
        # Older servers keep the names of an entity's policies as they were sent, and find them anyway.
        "identity_policies": in_lower(known.get("identity_policies")),
        "names": {"identity.entity.id": entity} if entity else {},
        "blind": "it cannot see all of its own rights",
        "no_recovery_keys": bool(seal.get("recovery_seal")) and not seal.get("n"),
    }
    server.sure_lists = product == "Vault"
    search = Search(server, facts)
    rights = rights_shown(shown) if shown else Rights()
    plus = any(is_plus(pattern) for pattern in rights.rules)
    enterprise = "+ent" in version or "+hsm" in version
    numbers = tuple(int(part) for part in re.findall(r"\d+", version)[:2])
    rights.complete = shown is not None and (
        rights.root or plus or (product == "Vault" and numbers >= (1, 21))
    )
    if shown is not None and not rights.complete:
        facts["blind"] = (
            "this server does not show it those of its own rules that contain a +" if version
            else "the server hides its version, so nothing tells if it shows all rules"
        )  # fmt: skip
    release = [int(part) for part in re.findall(r"\d+", version)[:3]]
    if product == "Vault":
        Rights.either_slash = release >= [2, 2, 2]
        server.lowers = server.lowers_roles = release >= [2, 1, 2]
        server.lowers_identity = release >= [2, 1, 2]
    else:
        Rights.either_slash = False
        server.renames = release >= [2, 7, 4] or not release
        server.at_names = release > [2, 7, 4]
        server.lowers = release >= [2, 6, 3]
        server.lowers_roles = release >= [2, 7, 2] or [2, 6, 5] <= release < [2, 7]
        server.patches = release >= [2, 6, 1]
    # A login of userpass or AppRole that gave the token.
    found = re.fullmatch(r"auth/(.+/)login(?:/([^/]+))?", str(known.get("path") or ""))
    who = found and (found[2] or (known.get("meta") or {}).get("role_name"))
    facts["login"] = ("auth/" + found[1], str(who).lower()) if who else (None, None)
    direct = in_lower(known.get("policies"))
    policies = [*direct, *facts["identity_policies"]]
    # The start of a batch token says what it is, if the token may not look itself up.
    batch = known.get("type") == "batch" or (me is None and server.token.startswith(("hvb.", "b.")))
    creates_tokens = not batch and not known.get("num_uses")
    search.own = Holder(
        rights, policies, entity=bool(entity), creates=creates_tokens, direct=direct
    )
    if rights.root:
        search.hides_limits = False
    else:
        if entity:
            info = search.look(f"identity/entity/id/{entity}")
            if info is not None:
                facts["entity_seen"] = info is not False
            if info is False:
                del facts["names"]["identity.entity.id"]
            if info:
                facts["names"]["identity.entity.name"] = info.get("name") or ""
                for key, value in (info.get("metadata") or {}).items():
                    facts["names"]["identity.entity.metadata." + key] = value
        if product != "Vault" or release >= [2, 0, 1] or not release:
            # These fill in no name that could change what a rule means. A newer Vault refuses a slash only
            # if it is set up like that.
            letters = {*"*+"} if product == "Vault" and [2, 0, 1] <= release < [2, 0, 4] else {*"/*+"}
            facts["names"] = {key: value for key, value in facts["names"].items() if not letters & {*str(value)}}
        own_texts(search, rights, shown is not None and bool(policies))
        search.hides_limits = enterprise or (
            not facts.get("texts")
            and (not rights.complete or product != "Vault" and not (2, 0) <= numbers < (2, 7))
        )
    if me is None:
        search.doubt("it cannot see its own policies")
    steps = search.run()
    others = any(not isinstance(one, Several) and not one.own for one in getattr(search, "holders", ())) or (
        len(search.own.policies) > 1 and search.own.creates and any(
            search.may(search.own, "update", "auth/token/" + word) is not False
            for word in ("create", "create-orphan")
        )
    )  # fmt: skip
    if no_mounts and steps is None:
        search.doubt("it cannot see which secret engines and login methods there are")
    if me is None and steps is None:
        search.doubt("it cannot see which policies it has")
    status, spaces = server.ask("GET", "sys/internal/ui/namespaces")
    for space in filter(None, (spaces or {}).get("keys") or () if status == 200 else ()):
        search.doubt(f"it has rights in the namespace {space}, which kelvost does not check")
    if status not in (200, 404):  # the token may have expired in between
        search.doubt("it could not ask for namespaces")
    if enterprise and steps is None:
        search.doubt("this is an Enterprise version, on which kelvost was never tried")
    if not version and steps is None:
        search.doubt("the server hides its version, and versions differ in how they compare paths")
    if not version and steps and product != "OpenBao":
        paths = [need["path"] for step in steps for need in step["needs"]]
        if any(re.match("identity/(group|entity)/name/.*[A-Z]", path) for path in paths):
            steps[0]["conditions"].append("the server, which hides its version, is older than Vault 2.1.2")
    asked = {  # one request may need two rights
        (number, need["path"]) for number, step in enumerate(steps or ()) if step["by"] == 0
        for need in step["needs"]
    }  # fmt: skip
    if asked and me is None and not batch:
        steps[0]["conditions"].append(
            "the given token has no limit on its uses (with one, it cannot create tokens)"
            if any(path.startswith("auth/token/create") for _, path in asked) else
            "the given token has enough uses left, if they are limited"
        )  # fmt: skip
    if steps and server.uses is not None:
        # One more if it is this token that has full control in the end.
        server.kept = len(asked) + (steps[-1]["full_control"] == 0)
    elif steps is not None and server.uses is not None:
        server.kept = 1
        if server.uses < 1:
            steps = None
            search.doubt("it has no uses left, so the server has revoked it")
    found = secrets(search)
    if steps and server.uses is not None:
        steps[0]["conditions"].append(
            f"{server.kept} uses of the given token are enough for the steps (it has {server.uses} left)"
            if server.uses >= server.kept else
            f"there is another token like it: the steps need {server.kept} uses, and it has {server.uses} left"
        )  # fmt: skip
    elif steps is not None and server.uses is not None:
        search.notes[f"uses that this root token has left: {server.uses}"] = True
    if steps is None:
        verdict = "not certain" if search.reasons else "no"
    else:
        verdict = "not certain" if any(step["conditions"] for step in steps) else "yes"
    return {
        "server": server.name,
        "product": product or None,
        "version": version,
        "name": known.get("display_name"),
        "policies": sorted(set(policies)),
        "full_control": {
            "answer": verdict,
            "root": search.own.rights.root,
            "steps": steps,
            "reasons": list(search.reasons) if steps is None else [],
        },
        "secrets": found,
        "sees_all_rules": search.own.rights.complete,
        "stopped_early": server.cut,
        "other_tokens": others,
        "errors": sorted(server.failed),
        "lists_may_be_short": not (server.sure_lists or search.own.rights.root or facts.get("texts")),
        "notes": list(search.notes),
        "requests": server.sent,
    }


def table_of(value):
    return value if isinstance(value, dict) else {}


def own_texts(search, rights, comparable):
    """Use the policies of the token, if it can read them, to fill in what the server hides."""
    names = search.own.policies
    if not names:
        return
    whole = Rights()
    for name in sorted(names):
        text = search.policy(name, True)
        if text is None:
            return
        whole |= text
    # Older versions of Vault, and OpenBao, leave out the rules with a + here.
    shown, read = (
        {
            pattern: rule.caps or {"deny"} for pattern, rule in one.rules.items()
            if rights.complete or not is_plus(pattern)
        }
        for one in (rights, whole)
    )  # fmt: skip
    if comparable and shown != read:
        return  # the token has rules from somewhere else, or with a name that is not known
    if whole.unfilled:
        whole.complete = False
    if rights.complete and not whole.complete:
        return
    rights.rules = whole.rules
    rights.vague = whole.vague
    rights.complete = whole.complete
    rights.find.cache_clear()
    search.me["texts"] = whole.complete


# ---------------------------------------------------------------- output


def clean(text):
    """Text from the server without characters that could upset a terminal."""
    text = "".join(letter if letter.isprintable() else "?" for letter in str(text))
    return re.sub(r"(?<=\S)\s{3,}", "  ", text)


def shorten(names, most=8):
    names = [re.sub(r"\s{3,}", "  ", name) for name in names]  # also at the start of a name
    more = f" and {len(names) - most} more" if len(names) > most else ""
    return ", ".join(names[:most]) + more


def visible(path):
    """A path for the output, in quotes if a space in it could be overlooked."""
    return f'"{path}"' if " " in path else path


def show(report):
    lines = []
    out = lines.append
    server = f"{report['product'] or 'Vault or OpenBao'} {report['version']}".strip()
    # Many spaces could push the rest to the start of the next line of a terminal.
    name = " ".join(str(report["name"] or "A token").split())
    name = name if len(name) <= 100 else name[:100] + "..."
    out(f"{name} on {report['server']} ({server})")
    out(f"Policies: {', '.join(report['policies']) or 'not visible'}")
    out("")
    control = report["full_control"]
    out("Full control: " + {"yes": "YES", "no": "no"}.get(control["answer"], "NOT CERTAIN"))
    if control["root"]:
        out("  It is a root token.")
    last = 0
    for number, step in enumerate(control["steps"] or (), 1):
        token = ""
        if step["by"] != last:
            token = f" (with the token from step {step['by']})" if step["by"] else (
                " (with its own token)"
            )
        out(f"  {number}. {step['text']}{token}")
        needs = {}
        for need in step["needs"]:
            needs.setdefault(need["path"], []).append(need["capability"])
        out("       with " + ", ".join(f"{'+'.join(c)} on {visible(p)}" for p, c in needs.items()))
        for condition in dict.fromkeys(step["conditions"]):
            out(f"       if {condition}")
        last = 0 if step["do"] in OWN else step["by"] if step["do"] == "write_policy" else number
    if control["reasons"]:
        out("  But:" if control["root"] else "  It found no way, but cannot rule it out:")
        for reason in control["reasons"][:12]:
            out(f"    - {reason}")
        if len(control["reasons"]) > 12:
            out(f"    - and {len(control['reasons']) - 12} more, see --json")
    elif control["answer"] == "no":
        out("  It sees all its rights, and none of them leads there.")
        if report["secrets"]:
            out("  A secret that it can read may still hold a stronger token or password.")
    out("")
    if not report["secrets"]:
        out("Secrets it can reach: none that it can see")
    else:
        out("Secrets it can reach" + (" without the steps above" if control["steps"] else ""))
    for engine in report["secrets"]:
        version = f" version {engine['version']}" if engine["version"] else ""
        out(f"  {engine['path']} ({engine['type']}{version})")
        told = False
        words = {text for key in engine.get("keys", ()) for text in key["can"]}
        for word in sorted(words, key=lambda text: (KEY_WORDS.index(text.split(" (")[0]), text)):
            names = [key["name"] for key in engine.get("keys", ()) if word in key["can"]]
            if names:
                told = True
                out(f"    {word} {len(names)}: {shorten(names)}")
        only = [key["name"] for key in engine.get("keys", ()) if not key["can"]]
        if only:
            told = True
            out(f"    see only the name of {len(only)}: {shorten(only)}")
        groups = {}
        for use in engine.get("uses", ()):
            groups.setdefault((use["can"], tuple(use["conditions"])), []).append(use["name"])
        for (text, conditions), names in groups.items():
            told = True
            end = f" (if {' and '.join(conditions)})" if conditions else ""
            out(f"    {text}: {shorten(names)}{end}")
        if not engine["rules"] and not told:
            out("    maybe something, but it cannot see what")
        rules = [rule for rule in engine["rules"] if not rule["told"]]
        if rules and told:
            out("    Other rules that it has there:")
        for rule in rules:
            wrapped = " (only wrapped)" if rule["wrapped"] else ""
            out(f"    {', '.join(rule['capabilities'])} on {rule['path']}{wrapped}")
    if report["other_tokens"] and not control["root"]:
        out("")
        out("This is what the given token can do itself. Another token that it can get may reach more.")
    if not report["sees_all_rules"]:
        out("")
        out("It cannot see all of its own rules, so it may reach more than this.")
    if report["lists_may_be_short"] and report["secrets"]:
        out("")
        out("OpenBao can leave names out of a list without saying so, so there may be more.")
    if report["errors"]:
        out("")
        out(f"The server answered with an error at {shorten(report['errors'], 3)}.")
    if report["stopped_early"]:
        out("")
        early = any(reason.startswith("it stopped early") for reason in report["full_control"]["reasons"])
        out(
            f"{'It stopped early' if early else 'The list of secrets may not be complete'}, because there "
            "was too much to look at or the token has no uses left."
        )
    for note in report["notes"]:
        out(f"Note: {note}")
    print("\n".join(map(clean, lines)))


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="kelvost",
        description="Find privilege escalation paths from one HashiCorp Vault or OpenBao token. It only reads. "
        "Use it only on systems that you own or are allowed to test.",
    )
    parser.add_argument("address", help="for example https://vault.example.com:8200")
    trust = parser.add_mutually_exclusive_group()
    trust.add_argument("--ca-cert", metavar="FILE", help="trust the certificates in this file")
    trust.add_argument(
        "-k", "--insecure", action="store_true", help="accept any certificate, only for a test network"
    )
    parser.add_argument(
        "--spend-uses",
        action="store_true",
        help="go on with a token that can be used only a few more times, or that may not look itself up",
    )
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument("--version", action="version", version=f"kelvost {__version__}")
    args = parser.parse_args(argv)
    # The token is never an argument, because others could see it in the list of processes.
    token = os.environ.get("VAULT_TOKEN") or os.environ.get("BAO_TOKEN")
    if not token:
        if not sys.stdin or not sys.stdin.isatty():
            raise Failure("there is no token. Put it into the environment variable VAULT_TOKEN.")
        try:
            token = getpass.getpass("Token: ")
        except EOFError:
            raise Failure("there is no token") from None
    token = token.strip()
    if not token or not token.isascii() or not token.isprintable():
        raise Failure("this is not a token")
    if args.ca_cert == "":
        raise Failure("--ca-cert needs the name of a file")
    server = Server(args.address, token, args.insecure, args.ca_cert)
    if not server.secure and server.host not in ("localhost", "127.0.0.1", "::1"):
        print("Warning: http:// sends the token unencrypted.", file=sys.stderr)
    for name in "VAULT_NAMESPACE", "BAO_NAMESPACE":
        if os.environ.get(name, "").strip("/") not in ("", "root"):
            print(f"Warning: kelvost does not look into namespaces and ignores {name}.", file=sys.stderr)
    # Only for a person who waits at a terminal.
    note = threading.Timer(MOST_SILENCE, print, ["Still working. On a large server this can take some minutes."],
                           {"file": sys.stderr})  # fmt: skip
    note.daemon = True
    if sys.stderr and sys.stderr.isatty():
        note.start()
    try:
        report = examine(server, args.spend_uses)
    finally:
        note.cancel()
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        show(report)


def _run():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):  # a name may not fit the encoding of a file
            stream.reconfigure(errors="backslashreplace")
    try:
        if sys.stdout is None:
            raise Failure("there is no place to write the result to")
        main()
        sys.stdout.flush()
    except Failure as error:
        sys.exit("kelvost: " + "\n".join(map(clean, str(error).split("\n"))))
    except KeyboardInterrupt:
        sys.exit(130)
    except OSError as error:
        # A program such as head has read enough. Windows calls this an invalid argument.
        # What is left goes nowhere, or Python would try to write it once more at the end.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        if error.errno not in (errno.EPIPE, errno.EINVAL):
            sys.exit(f"kelvost: cannot write the result: {error.strerror}")
    except Exception as error:
        # Without the text of the error, because it could hold anything that the server sent.
        place = error.__traceback__
        while place.tb_next:
            place = place.tb_next
        sys.exit(
            f"kelvost: a mistake in kelvost, or a server that answers in an unknown way "
            f"({type(error).__name__} in line {place.tb_lineno}). Please report it."
        )


if __name__ == "__main__":
    _run()
