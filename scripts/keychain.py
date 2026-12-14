"""Read macOS keychain generic-password values in-process, for matching only, and keep the guard's own list of
values a session's output showed.

Goes through /usr/bin/security, the tool that wrote the items, so they trust it and no
access prompt appears. The values stay in this process's memory: never print, log or
write them anywhere but the keychain.
"""
import fnmatch
import os
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor

SECURITY = "/usr/bin/security"
SERVICE = re.compile(r'^\s+"svce"<blob>="(.*)"$', re.M)


def services(dump, target_filter):
    """Generic-password service names in a `security dump-keychain` listing matching target_filter."""
    names = []
    for item in re.split(r"(?m)^keychain: ", dump)[1:]:
        m = SERVICE.search(item)
        if '\nclass: "genp"\n' in item and m and fnmatch.fnmatchcase(m.group(1), target_filter):
            names.append(m.group(1))
    return names


def _security(*args):
    try:
        r = subprocess.run([SECURITY, *args], capture_output=True, encoding="utf-8", timeout=3)
    except subprocess.SubprocessError as e:   # a hung access prompt
        raise OSError(f"security {args[0]}: {type(e).__name__}") from None
    if r.returncode:   # 36: locked, as in an ssh session
        raise OSError(f"security {args[0]} exited {r.returncode}")
    return r.stdout


LINE = 4096   # characters `security -i` reads of one command line; a longer one fails


def _default_keychain(keychain):
    """Raise OSError when no keychain is named and HOME has none, as in a test: `security` would stop on a
    "Keychain Not Found" dialog."""
    # shortcut: checks the folder, not the default keychain itself; ask `security default-keychain` if a HOME with
    # the folder but no default keychain ever shows the dialog
    if not keychain and not os.path.isdir(os.path.join(os.path.expanduser("~"), "Library", "Keychains")):
        raise OSError("no keychain under HOME")


def read_item(service, account, keychain=None):
    """The value of the generic password with this service and account; None when there is none."""
    _default_keychain(keychain)
    kc = [keychain] if keychain else []
    try:
        r = subprocess.run([SECURITY, "find-generic-password", "-s", service, "-a", account, "-w", *kc],
                           capture_output=True, encoding="utf-8", timeout=3)
    except subprocess.SubprocessError as e:
        raise OSError(f"security find-generic-password: {type(e).__name__}") from None
    if r.returncode == 44:   # no such item
        return None
    if r.returncode:
        raise OSError(f"security find-generic-password exited {r.returncode}")
    return r.stdout[:-1] if r.stdout.endswith("\n") else r.stdout


def _interactive(line):
    """Run one `security -i` command line. It goes on stdin, so a value in it never sits in a command line that
    another process can list."""
    if len(line) > LINE:
        raise OSError("security -i: command line too long")
    try:
        r = subprocess.run([SECURITY, "-i"], input=line, capture_output=True, encoding="utf-8", timeout=3)
    except subprocess.SubprocessError as e:
        raise OSError(f"security -i: {type(e).__name__}") from None
    if r.returncode:
        raise OSError(f"security -i exited {r.returncode}")


def write_item(service, account, value, keychain=None):
    """Store value as the generic password with this service and account, replacing any earlier one. Service and
    account must hold no quote; the value goes as hex, so it needs no quoting."""
    _default_keychain(keychain)
    kc = f' "{keychain}"' if keychain else ""
    _interactive(f'add-generic-password -U -s "{service}" -a "{account}" -X {value.encode().hex()}{kc}\n')


def delete_item(service, account, keychain=None):
    kc = f' "{keychain}"' if keychain else ""
    try:
        _default_keychain(keychain)
        _interactive(f'delete-generic-password -s "{service}" -a "{account}"{kc}\n')
    except OSError:
        pass   # gone already


def secret_values(target_filter, keychain=None):
    """Generic-password values whose service name matches target_filter (e.g. 'myapp/*')."""
    kc = [keychain] if keychain else []
    names = services(_security("dump-keychain", *kc), target_filter)
    # ponytail: one `security` per value (~35 ms); in parallel a dozen cost about one.
    with ThreadPoolExecutor(max_workers=16) as pool:
        return [v[:-1] if v.endswith("\n") else v
                for v in pool.map(lambda n: _security("find-generic-password", "-s", n, "-w", *kc), names)]
