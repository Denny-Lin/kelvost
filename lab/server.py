# Copyright (C) 2027 Hungyu Lin
# SPDX-License-Identifier: GPL-3.0-or-later
"""Starts throwaway Vault and OpenBao servers for the tests."""

import functools
import http.client
import json
import pathlib
import re
import shutil
import ssl
import subprocess
import time
import urllib.error
import urllib.request

WORK = pathlib.Path("work").resolve()


def certificate():
    """A certificate authority and a certificate for the servers."""
    WORK.mkdir(exist_ok=True)
    if (WORK / "ca.pem").exists():
        return
    subprocess.run(
        "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 "
        "-keyout ca.key -out ca.pem -subj /CN=lab-ca -addext basicConstraints=critical,CA:TRUE "
        "-addext keyUsage=critical,keyCertSign,cRLSign && "
        "openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout tls.key "
        "-out tls.csr -subj /CN=127.0.0.1 && "
        "printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\n' > ext && "
        "openssl x509 -req -in tls.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 "
        "-extfile ext -out tls.pem",
        shell=True, check=True, cwd=WORK, stderr=subprocess.DEVNULL,
    )  # fmt: skip


# OpenBao takes the audit log from its configuration, Vault from a request.
AUDIT = """audit "file" "file" {
  options { file_path = "audit.log" }
}"""
# To read the storage of a server that does not keep it in files, only for the test itself.
RAW = "raw_storage_endpoint = true"


@functools.lru_cache(maxsize=None)
def version(binary):
    return subprocess.run([binary, "version"], capture_output=True, text=True).stdout


class Lab:
    """One running server with its own data."""

    def __init__(self, binary, folder, port, copy=None):
        self.folder = WORK / folder
        shutil.rmtree(self.folder, ignore_errors=True)
        if copy:
            shutil.copytree(copy.folder, self.folder)
            (self.folder / "audit.log").unlink(missing_ok=True)
        (self.folder / "data").mkdir(parents=True, exist_ok=True)
        self.url = f"https://127.0.0.1:{port}"
        # OpenBao can no longer store its data in plain files.
        self.storage = "pebbledb" if "OpenBao v2.7" in version(binary) else "file"
        self.context = ssl.create_default_context(cafile=str(WORK / "ca.pem"))
        config = self.folder / "config.hcl"
        config.write_text(f"""
storage "{self.storage}" {{ path = "{self.folder}/data" }}
listener "tcp" {{
  address = "127.0.0.1:{port}"
  tls_cert_file = "{WORK}/tls.pem"
  tls_key_file = "{WORK}/tls.key"
}}
api_addr = "{self.url}"
{AUDIT if "OpenBao" in version(binary) else ""}
disable_mlock = true
{RAW if self.storage != "file" else ""}
""")
        self.log = open(self.folder / "server.log", "w")
        self.process = subprocess.Popen(
            [pathlib.Path(binary).resolve(), "server", f"-config={config}"],
            stdout=self.log, stderr=self.log, cwd=self.folder,
        )
        self.root, self.crashes = None, []
        for _ in range(150):
            try:
                self.call("GET", "sys/seal-status")
                break
            except OSError:
                if self.process.poll() is not None:
                    raise RuntimeError((self.folder / "server.log").read_text()[-3000:]) from None
                time.sleep(0.1)
        if copy:
            self.root, self.key = copy.root, copy.key
        else:
            answer = self.good("PUT", "sys/init", {"secret_shares": 1, "secret_threshold": 1})
            self.root, self.key = answer["root_token"], answer["keys"][0]
        self.good("PUT", "sys/unseal", {"key": self.key})
        for _ in range(150):
            if self.call("GET", "sys/health")[0] == 200:
                break
            time.sleep(0.1)
        if "OpenBao" not in version(binary) and copy:
            options = {"file_path": str(self.folder / "audit.log")}
            self.good("PUT", "sys/audit/file", {"type": "file", "options": options})

    def call(self, method, path, data=None, token=None):
        """Status and answer of a request, as root if no token is given."""
        request = urllib.request.Request(
            f"{self.url}/v1/{path.replace(' ', '%20')}", method=method, data=json.dumps(data or {}).encode()
            if method in ("PUT", "POST", "PATCH") else None,
        )  # fmt: skip
        if method == "PATCH":
            request.add_header("Content-Type", "application/merge-patch+json")
        if token is None:
            token = self.root
        if token:
            request.add_header("X-Vault-Token", token)
        try:
            with urllib.request.urlopen(request, context=self.context, timeout=60) as answer:
                status, text = answer.status, answer.read()
        except urllib.error.HTTPError as error:
            status, text = error.code, error.read()
        except http.client.RemoteDisconnected:  # a handler of the server crashed
            why = re.findall("panic serving.*", (self.folder / "server.log").read_text())[-1:]
            self.crashes.append(f"{method} {path} {why}")
            return 0, {}
        return status, json.loads(text) if text else {}

    def wrapped(self, path):
        """A wrapping token that holds the answer to a request."""
        request = urllib.request.Request(f"{self.url}/v1/{path}")
        request.add_header("X-Vault-Token", self.root)
        request.add_header("X-Vault-Wrap-TTL", "300")
        with urllib.request.urlopen(request, context=self.context, timeout=60) as answer:
            return json.loads(answer.read())["wrap_info"]["token"]

    def good(self, method, path, data=None, token=None):
        status, answer = self.call(method, path, data, token)
        if status not in (200, 204):
            raise RuntimeError(f"{method} {path}: {status} {answer}")
        return answer

    def stop(self):
        self.process.terminate()
        self.process.wait()
        self.log.close()

    def state(self):
        """Everything that the server stores."""
        if self.storage != "file":
            found, folders = {}, [""]
            while folders:
                folder = folders.pop()
                names = self.good("LIST", "sys/raw/" + folder)["data"]["keys"]
                folders += [folder + name for name in names if name.endswith("/")]
                for name in names:
                    if not name.endswith("/"):
                        found[folder + name] = self.call("GET", "sys/raw/" + folder + name)
            for name in found:
                found[name][1].pop("request_id", None)
            return found
        data = self.folder / "data"
        return {
            str(path.relative_to(data)): path.read_bytes()
            for path in data.rglob("*") if path.is_file()
        }  # fmt: skip
