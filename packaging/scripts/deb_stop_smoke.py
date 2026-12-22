#!/usr/bin/env python3
"""B143 on Linux: the .deb leaves a validator the holder stopped stopped.

    sudo python3 -I packaging/scripts/deb_stop_smoke.py --validator target/debug/validator

Installs this build's .deb on this machine, where systemd runs, so CI only
(CI=true), as root, on a throwaway runner. In turn:

1. Installed: the service runs and starts with the machine, in the mode
   the machine chose (rc.26: data-center mode on a public cloud, with
   mode-auto naming it; home anywhere else). Then 6529.io's frozen
   cloud-init-v1.sh's init line, twice, and its restart: the service runs
   in data-center mode with its page at 127.0.0.1:6530.
2. `validator service stop`: stopped, disabled, and on file
   (/var/lib/6529-validator/service-stopped).
3. The .deb again (an upgrade: postinst configure with the version before):
   still stopped and disabled, and it says so.
4. rc.7's Stop (the unit disabled and stopped, nothing on file), the .deb
   again: still stopped, and now on file.
5. `validator service start`: running, enabled, off file; the .deb again:
   it runs, as an upgrade of a running validator does.
6. The unit disabled while the service runs (no Stop), the .deb again: it
   runs again, still disabled, and nothing is on file.
7. A failed upgrade (the .deb again with a preinst that fails): dpkg runs
   the installed postinst with abort-upgrade, and the service runs again.
8. Purged.
9. A first install whose `validator init` fails (an empty password file
   left in the data folder): the service is not started and does not
   start with the machine, service-new is on file, and the install says
   so; once `init` has run, `validator service restart` starts it, with
   the package's own unit (no second one in /etc/systemd/system). Purged.

Each `dpkg -i` and `dpkg --purge` first waits, up to 10 minutes, until no
other process holds dpkg's frontend lock, and says who holds it; apt's own
timers on the runner take it too. A call that still finds it held is made
again after another wait.

    python3 -I packaging/scripts/deb_stop_smoke.py --self-test

checks that wait against a lock a child process holds, on any Linux
machine, without root.

Exit codes: 0 every check passed, 1 a check failed, 2 usage or not on CI.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
DATA = pathlib.Path("/var/lib/6529-validator")
STOPPED = DATA / "service-stopped"
UNIT = "6529-validator.service"


class Failed(Exception):
    """A check failed."""


def run(cmd: list[str], ok: tuple[int, ...] | None = (0,), cwd: str | None = None) -> subprocess.CompletedProcess:
    print(f"[{time.strftime('%H:%M:%S', time.gmtime())}] $ {' '.join(cmd)}", flush=True)
    p = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=600, cwd=cwd)
    print(f"    -> exit {p.returncode}", flush=True)
    for line in (p.stdout + p.stderr).strip().splitlines()[:30]:
        print(f"    {line}")
    if ok is not None and p.returncode not in ok:
        raise Failed(f"{' '.join(cmd)} exited {p.returncode}")
    return p


def check(cond: bool, what: str) -> None:
    if not cond:
        raise Failed(what)
    print(f"ok: {what}", flush=True)


# dpkg's frontend lock. apt's timers take it too (apt-daily, and
# apt-daily-upgrade with unattended-upgrades), and this test's
# daemon-reloads can bring their next start forward. dpkg and apt take
# classic fcntl locks, which flock(1) can't see.
DPKG_LOCK = pathlib.Path("/var/lib/dpkg/lock-frontend")
# An upgrade with packages to install holds it for minutes.
DPKG_LOCK_WAIT = 600
# What dpkg says when it finds a lock held, in its wordings since 1.19.
DPKG_LOCKED = re.compile(r"dpkg (frontend|status database)( lock)? (is|was) locked by another process")


def lock_holder(path: pathlib.Path = DPKG_LOCK) -> int | None:
    """Who holds a lock on `path` that a writer would wait for: its pid (-1
    for an open file description lock, which names no process), or None
    when there is none, or no such file. It asks the kernel (F_GETLK) and
    takes no lock, so this test never holds dpkg's lock itself, and the
    file is closed before it returns."""
    import fcntl
    import struct

    try:
        fd = os.open(path, os.O_RDWR)
    except FileNotFoundError:
        return None
    except PermissionError as e:
        raise Failed(f"{path} can't be opened to see who holds it ({e.strerror}): run this as root") from e
    try:
        # struct flock on Linux: l_type, l_whence, l_start, l_len, l_pid; the whole file.
        got = fcntl.fcntl(fd, fcntl.F_GETLK, struct.pack("hhqqi", fcntl.F_WRLCK, os.SEEK_SET, 0, 0, 0) + bytes(4))
    finally:
        os.close(fd)
    kind, _, _, _, pid = struct.unpack_from("hhqqi", got)
    return None if kind == fcntl.F_UNLCK else pid


def command_of(pid: int) -> str:
    """A process's command line, from /proc, for the wait's words."""
    if pid <= 0:
        return "a lock that names no process"
    try:
        raw = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return "a process that has ended"
    return raw.replace(b"\0", b" ").decode("utf-8", "replace").strip() or "a process without a command line"


def wait_for_dpkg_lock(path: pathlib.Path = DPKG_LOCK, seconds: float = DPKG_LOCK_WAIT, every: float = 2) -> float:
    """Waits until no other process holds dpkg's frontend lock, for up to
    `seconds`, with a line when a wait starts or its holder changes, and
    one when it ends. The seconds it waited. Raises Failed, naming the
    holder, when the lock is still held."""
    start = time.monotonic()
    seen = None
    while True:
        holder = lock_holder(path)
        waited = time.monotonic() - start
        if holder is None:
            if seen is not None:
                print(f"    dpkg's frontend lock is free after {waited:.0f} s", flush=True)
            return waited
        if holder != seen:
            print(f"    dpkg's frontend lock is held by pid {holder} ({command_of(holder)}): waiting up to "
                  f"{seconds:.0f} s", flush=True)
            seen = holder
        if waited >= seconds:
            raise Failed(f"dpkg's frontend lock is still held after {seconds:.0f} s, by pid {holder} "
                         f"({command_of(holder)}); run the job again once it ends")
        time.sleep(every)


def dpkg(args: list[str], ok: tuple[int, ...] | None = (0,), tries: int = 3, runner=None, wait=None,
         lock: pathlib.Path = DPKG_LOCK) -> subprocess.CompletedProcess:
    """`dpkg ARGS`, once no other process holds its frontend lock; made
    again after another wait when dpkg still found a lock held (a timer can
    start between the wait and the call), up to `tries` times in all.
    `runner`, `wait` and `lock` stand in for run, wait_for_dpkg_lock and
    dpkg's lock file in the self-test."""
    runner = runner or run
    wait = wait or (lambda: wait_for_dpkg_lock(lock))
    for attempt in range(1, tries + 1):
        wait()
        p = runner(["dpkg", *args], ok=None)
        # dpkg exits 2 when it can't take a lock, and changes nothing then.
        if p.returncode != 2 or not DPKG_LOCKED.search(p.stdout + p.stderr):
            break
        print(f"    dpkg found a lock held after the wait (try {attempt} of {tries})", flush=True)
        if attempt < tries:
            time.sleep(2)
    else:
        holder = lock_holder(lock)
        raise Failed(f"dpkg {' '.join(args)}: a lock was held at each of {tries} tries"
                     + (f"; now by pid {holder} ({command_of(holder)})" if holder is not None else ""))
    if ok is not None and p.returncode not in ok:
        raise Failed(f"dpkg {' '.join(args)} exited {p.returncode}")
    return p


def active() -> str:
    return subprocess.run(["systemctl", "is-active", UNIT], capture_output=True, text=True).stdout.strip()


def enabled() -> str:
    return subprocess.run(["systemctl", "is-enabled", UNIT], capture_output=True, text=True).stdout.strip()


def runs(why: str, unit: str = "enabled") -> None:
    end = time.monotonic() + 90
    while time.monotonic() < end and active() != "active":
        time.sleep(2)
    if unit == "enabled":
        check(active() == "active" and enabled() == "enabled", f"{why}: the service runs and starts with the machine")
    else:
        check(active() == "active" and enabled() == unit, f"{why}: the service runs, and its unit is {unit}")
    check(not STOPPED.exists(), f"{why}: no Stop on file")


API_RS = HERE.parents[1] / "crates" / "node" / "src" / "api.rs"


def public_cloud(dmi: str, api_rs: str | None = None) -> str | None:
    """The public cloud the firmware strings `dmi` name, by node api.rs's
    own rule (cloud_provider's marks, the first that matches, and
    public_cloud's exception), read from its source so the two never
    differ; None for a private cloud or no cloud."""
    text = api_rs if api_rs is not None else API_RS.read_text(encoding="utf-8")
    body = text.split("pub fn cloud_provider(", 1)[1].split("\n}\n", 1)[0]

    def pairs(name: str) -> list[tuple[str, str]]:
        block = re.search(rf"const {name}: \[\(&str, &str\); \d+\] = \[(.*?)\];", body, re.S)
        return re.findall(r'\("([^"]+)", "([^"]+)"\)', block.group(1)) if block else []

    # MARKS anywhere in the strings; LINE_ENDS only where a line ends with it.
    marks, ends = pairs("MARKS"), pairs("LINE_ENDS")
    private = re.search(r'pub const PRIVATE_CLOUDS_TOO: &str = "([^"]+)";', text)
    if not marks or not ends or not private:
        raise Failed("node api.rs's cloud marks can't be read")
    d = dmi.lower()
    name = next((n for m, n in marks if m in d), None) or next(
        (n for m, n in ends if any(line.strip().endswith(m) for line in d.splitlines())), None)
    return None if name == private.group(1) else name


def dmi_files(api_rs: str | None = None) -> list[str]:
    """The files of /sys/class/dmi/id node api.rs dmi_strings reads (from
    its source)."""
    text = api_rs if api_rs is not None else API_RS.read_text(encoding="utf-8")
    files = re.search(r'\[("sys_vendor"[^\]]*)\]', text)
    if not files:
        raise Failed("node api.rs's firmware files can't be read")
    return re.findall(r'"([a-z_]+)"', files.group(1))


def dmi_strings() -> str:
    """This machine's firmware strings, as node api.rs dmi_strings reads
    them."""
    out = []
    for name in dmi_files():
        try:
            out.append((pathlib.Path("/sys/class/dmi/id") / name).read_text())
        except OSError:
            pass
    return "\n".join(out)


def mode_chosen() -> None:
    """rc.26: a first install lets the machine choose its mode (postinst's
    `init --mode auto`): data-center mode on a public cloud, as its
    firmware says, with mode-auto naming the provider; home anywhere else,
    with no record."""
    cloud = public_cloud(dmi_strings())
    mode = re.search(r'^mode = "(\w+)"', (DATA / "config.toml").read_text(), re.M)
    record = DATA / "mode-auto"
    if cloud:
        check(mode is not None and mode.group(1) == "rack", f"a {cloud} machine: data-center mode")
        check(record.is_file() and record.read_text().strip() == cloud, f"mode-auto names {cloud}")
    else:
        check(mode is not None and mode.group(1) == "home", "no public cloud here: home mode")
        check(not record.exists(), "and no mode-auto")


# 6529.io's frozen cloud-init-v1.sh depends on this line, run as root from /
# (see ops/docs/validator-download-page.md in the frontend repo).
CLOUD_INIT_V1 = ["runuser", "-u", "validator6529", "--", "validator", "init", "--data-dir", "/var/lib/6529-validator",
                 "--mode", "datacenter", "--ui-bind", "127.0.0.1:6530", "--force"]

# The data folder's tag, as the validator writes it (crates/validator's
# backups::TAG, whose test holds this file to it).
CACHEDIR_TAG = ("Signature: 8a477f597d28d172789f06886806bc55\n"
                "# 6529 validator: keys and signer state; never restore a copy on a second machine.\n")


def answers(port: int, seconds: float) -> bool:
    """Whether something takes a connection at 127.0.0.1:`port`, trying for
    up to `seconds`."""
    end = time.monotonic() + seconds
    while True:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5):
                return True
        except OSError:
            if time.monotonic() >= end:
                return False
            time.sleep(2)


def setting(section: str, key: str, text: str | None = None) -> str | None:
    """A text setting in config.toml's [section], as `validator init`
    writes it (`key = "value"`); `text` in place of the file, for a test."""
    text = (DATA / "config.toml").read_text() if text is None else text
    part = re.search(rf"^\[{re.escape(section)}\]\n(.*?)(?=^\[|\Z)", text, re.M | re.S)
    value = part and re.search(rf"^{re.escape(key)} = (\"|')(.*)\1$", part.group(1), re.M)
    return value.group(2) if value else None


def password_file() -> pathlib.Path:
    """The keystore password file config.toml names, as the node reads it."""
    name = setting("keys", "password_file")
    if name is None:
        raise Failed("config.toml names no keys.password_file")
    return DATA / name


def cloud_init_v1() -> None:
    """What cloud-init-v1.sh does after it installs the .deb: its init line
    twice, as a holder who runs the script again does, then
    `systemctl restart 6529-validator`. The line runs the .deb's program.
    The service runs in data-center mode, chosen by the holder, with its
    page at 127.0.0.1:6530 (nothing was there before), and config.toml
    names the same keystore password."""
    check(shutil.which("validator") == "/usr/bin/validator",
          f"`validator` on root's PATH is the .deb's /usr/bin/validator ({shutil.which('validator')})")
    before = password_file().read_bytes()
    # 0.31.1: the folder is the service account's home, and init there said
    # it wasn't kept out of backups, left it untagged, and listed
    # `validator run` first. The postinst's tag goes first, so the one
    # checked below is init's.
    (DATA / "CACHEDIR.TAG").unlink(missing_ok=True)
    for _ in range(2):
        out = run(CLOUD_INIT_V1, cwd="/").stdout
    check("kept out of backups" not in out, "cloud-init-v1.sh: init says nothing of backups")
    tag = DATA / "CACHEDIR.TAG"
    check(tag.is_file() and tag.read_text() == CACHEDIR_TAG,
          "cloud-init-v1.sh: init kept the data folder out of backups (CACHEDIR.TAG)")
    check("\nNext:\n  1. sudo validator service restart\n" in out,
          "cloud-init-v1.sh: init's first step restarts the service")
    check(not answers(6530, 0), "cloud-init-v1.sh: nothing answers at 127.0.0.1:6530 before the restart")
    run(["systemctl", "restart", "6529-validator"])
    runs("cloud-init-v1.sh's init line and restart")
    check(setting("ui", "bind") == "127.0.0.1:6530", "cloud-init-v1.sh: config.toml puts the page at 127.0.0.1:6530")
    mode = re.search(r'^mode = "(\w+)"', (DATA / "config.toml").read_text(), re.M)
    check(mode is not None and mode.group(1) == "rack", "cloud-init-v1.sh: data-center mode")
    check(not (DATA / "mode-auto").exists(), "cloud-init-v1.sh: a mode the holder chose (no mode-auto)")
    check(password_file().read_bytes() == before, "cloud-init-v1.sh: config.toml names the same keystore password")
    check(answers(6530, 90), "cloud-init-v1.sh: the page answers at 127.0.0.1:6530")


def stays_stopped(why: str) -> None:
    time.sleep(10)
    check(active() != "active", f"{why}: the service stays stopped ({active()})")
    check(enabled() == "disabled", f"{why}: and does not start with the machine ({enabled()})")
    check(STOPPED.is_file(), f"{why}: the holder's Stop is on file ({STOPPED})")


def deb_of(exe: pathlib.Path, work: pathlib.Path) -> pathlib.Path:
    sys.path.insert(0, str(HERE))
    import installers  # noqa: E402
    import swid_smoke  # noqa: E402

    archive = swid_smoke.make_release(exe, swid_smoke.version_json(exe), work)
    name, data = installers.deb_bytes(installers.Archive(archive))
    deb = work / name
    deb.write_bytes(data)
    return deb


def failing_preinst(deb: pathlib.Path) -> pathlib.Path:
    """`deb` with a preinst that fails: dpkg can't unpack it."""
    tree = deb.parent / "preinst-fails"
    run(["dpkg-deb", "-R", str(deb), str(tree)])
    pre = tree / "DEBIAN" / "preinst"
    pre.write_text("#!/bin/sh\necho 'deb_stop_smoke: this preinst fails on purpose' >&2\nexit 1\n")
    pre.chmod(0o755)
    bad = deb.parent / "preinst-fails.deb"
    run(["dpkg-deb", "--root-owner-group", "-b", str(tree), str(bad)])
    return bad


def smoke(deb: pathlib.Path) -> None:
    dpkg(["-i", str(deb)])
    runs("installed")
    mode_chosen()
    cloud_init_v1()
    run(["/usr/bin/validator", "service", "stop"])
    stays_stopped("validator service stop")
    out = dpkg(["-i", str(deb)]).stdout
    check("stays stopped" in out, "the upgrade says it stays stopped")
    stays_stopped("the .deb again")
    # rc.7's Stop: the unit disabled and stopped, nothing on file.
    STOPPED.unlink()
    run(["systemctl", "disable", "--now", UNIT])
    dpkg(["-i", str(deb)])
    stays_stopped("the .deb over rc.7's Stop")
    run(["/usr/bin/validator", "service", "start"])
    runs("validator service start")
    check(not STOPPED.exists(), "Start took the Stop off file")
    dpkg(["-i", str(deb)])
    runs("the .deb over a running validator")
    # Disabled while it runs, by an administrator who starts it by hand:
    # no Stop. The upgrade starts it again and leaves it disabled.
    run(["systemctl", "disable", UNIT])
    check(active() == "active", "the unit is disabled and the service still runs")
    out = dpkg(["-i", str(deb)]).stdout
    runs("the .deb over a unit disabled while it ran", unit="disabled")
    check("It stays disabled" in out, "the upgrade says it stays disabled")
    run(["systemctl", "enable", UNIT])
    dpkg(["-i", str(failing_preinst(deb))], ok=(1,))
    runs("a failed upgrade (abort-upgrade)")


def init_failed(deb: pathlib.Path) -> None:
    """A first install whose `validator init` fails waits for it, instead
    of starting a service that fails every 30 s."""
    secrets = DATA / "secrets"
    secrets.mkdir(parents=True, exist_ok=True)
    (secrets / "password").write_text("")  # init refuses an empty password file
    out = dpkg(["-i", str(deb)]).stdout
    check("validator init did not finish" in out, "the install says init did not finish")
    time.sleep(10)
    check(not (DATA / "config.toml").exists(), "init did not finish (no config.toml)")
    check(active() != "active", f"a first install without init: not started ({active()})")
    check(enabled() == "disabled", f"and not started with the machine ({enabled()})")
    check((DATA / "service-new").is_file(), "it waits for init (service-new)")
    (secrets / "password").unlink()
    run(["chown", "-R", "validator6529:validator6529", str(DATA)])
    run(["runuser", "-u", "validator6529", "--", "/usr/bin/validator", "init", "--data-dir", str(DATA), "--mode", "home"])
    check("sudo validator service restart" in out, "the install says how to start it")
    run(["/usr/bin/validator", "service", "restart"])
    runs("validator service restart after init")
    check(not (DATA / "service-new").exists(), "the first start took service-new off file")
    check(enabled() == "enabled", f"and it starts with the machine ({enabled()})")
    check(not pathlib.Path("/etc/systemd/system/6529-validator.service").exists(), "no second unit")


# The self-test's lock holder: a classic fcntl lock on the whole file, as
# dpkg and apt take theirs, held for argv[2] seconds.
# It doesn't wait for the lock: if anything still held it, the child ends
# without a word, and the self-test fails.
HOLD = ("import fcntl, sys, time; f = open(sys.argv[1], 'r+'); fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB); "
        "print('held', flush=True); time.sleep(float(sys.argv[2]))")


def self_test() -> int:
    """The lock wait against a lock a child process holds: the probe names
    the child, the wait ends when it lets go, a holder that stays fails the
    wait by name, and dpkg() calls again only when dpkg found a lock held.
    Any Linux machine, no root."""
    def holder(lock: pathlib.Path, seconds: float) -> subprocess.Popen:
        child = subprocess.Popen([sys.executable, "-I", "-c", HOLD, str(lock), str(seconds)], stdout=subprocess.PIPE,
                                 text=True)
        check(child.stdout.readline().strip() == "held", f"a child (pid {child.pid}) holds the lock")
        return child

    try:
        with tempfile.TemporaryDirectory() as tmp:
            lock = pathlib.Path(tmp) / "lock-frontend"
            lock.write_bytes(b"")
            check(lock_holder(lock) is None and lock_holder(lock.with_name("none")) is None,
                  "a free lock, or no lock file, has no holder")
            if os.geteuid() != 0:
                closed = pathlib.Path(tmp) / "read-only"
                closed.write_bytes(b"")
                closed.chmod(0o444)
                try:
                    lock_holder(closed)
                except Failed as e:
                    check("run this as root" in str(e), f"a lock file it can't open fails, and says why: {e}")
                else:
                    check(False, "a lock file it can't open fails")
            child = holder(lock, 4)
            check(lock_holder(lock) == child.pid, "the probe names the child's pid")
            check(sys.executable in command_of(child.pid) and HOLD[:20] in command_of(child.pid),
                  f"and its command line ({command_of(child.pid)[:60]}...)")
            waited = wait_for_dpkg_lock(lock, seconds=60, every=0.2)
            check(2 <= waited < 60 and child.wait(10) == 0, f"the wait ended when the child let go ({waited:.1f} s)")
            check(lock_holder(lock) is None, "and nothing holds it now")
            child = holder(lock, 60)
            try:
                wait_for_dpkg_lock(lock, seconds=1, every=0.2)
            except Failed as e:
                check(f"still held after 1 s, by pid {child.pid} ({sys.executable}" in str(e),
                      f"a holder that stays fails the wait, named: {e}")
            else:
                check(False, "a holder that stays fails the wait")
            finally:
                child.kill()
                child.wait()
        check(command_of(-1) == "a lock that names no process", "pid -1 names no process")
        for said in ("dpkg: error: dpkg frontend lock was locked by another process with pid 673805",
                     "dpkg: error: dpkg frontend lock is locked by another process",
                     "dpkg: error: dpkg frontend is locked by another process",
                     "dpkg: error: dpkg status database is locked by another process"):
            check(DPKG_LOCKED.search(said) is not None, f"dpkg's words read as a lock held: {said}")

        def fake(outputs: list[tuple[int, str]], calls: list[list[str]]):
            def runner(cmd: list[str], ok=None) -> subprocess.CompletedProcess:
                calls.append(cmd)
                code, err = outputs[min(len(calls), len(outputs)) - 1]
                return subprocess.CompletedProcess(cmd, code, "", err)
            return runner

        calls: list[list[str]] = []
        waits: list[int] = []
        free = pathlib.Path("/proc/self/no-such-lock")
        locked = (2, "dpkg: error: dpkg frontend lock was locked by another process with pid 7")
        p = dpkg(["-i", "x.deb"], runner=fake([locked, (0, "")], calls), wait=lambda: waits.append(1))
        check(p.returncode == 0 and calls == [["dpkg", "-i", "x.deb"]] * 2 and len(waits) == 2,
              "dpkg found its lock held after the wait: another wait, then the call again")
        calls.clear()
        try:
            dpkg(["--purge", "p"], ok=None, runner=fake([locked], calls), wait=lambda: None, lock=free)
        except Failed as e:
            check(len(calls) == 3 and "held at each of 3 tries" in str(e), f"held at every try, it fails: {e}")
        else:
            check(False, "held at every try, it fails")
        calls.clear()
        p = dpkg(["-i", "bad.deb"], ok=(1,), runner=fake([(1, "this preinst fails on purpose")], calls),
                 wait=lambda: None)
        check(p.returncode == 1 and len(calls) == 1, "a failure of another kind is the caller's: no second call")
    except Failed as e:
        print(f"deb_stop_smoke: self-test FAILED: {e}")
        return 1
    print("deb_stop_smoke: self-test PASSED")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--validator")
    ap.add_argument("--self-test", action="store_true", help="check the dpkg lock wait (any Linux machine, no root)")
    a = ap.parse_args(argv)
    if a.self_test:
        if sys.platform != "linux":
            print("deb_stop_smoke: the self-test runs on Linux only", file=sys.stderr)
            return 2
        return self_test()
    if not a.validator:
        ap.error("--validator is required")
    if os.environ.get("CI") != "true" or sys.platform != "linux" or os.geteuid() != 0:
        print("deb_stop_smoke: this installs a package and a service; it runs only as root on a Linux CI machine",
              file=sys.stderr)
        return 2
    if not pathlib.Path("/run/systemd/system").is_dir():
        print("deb_stop_smoke: systemd is not running here", file=sys.stderr)
        return 2
    try:
        with tempfile.TemporaryDirectory() as tmp:
            deb = deb_of(pathlib.Path(a.validator).resolve(), pathlib.Path(tmp))
            try:
                smoke(deb)
            finally:
                dpkg(["--purge", "6529-validator"], ok=None)
            try:
                init_failed(deb)
            finally:
                dpkg(["--purge", "6529-validator"], ok=None)
    except (Failed, RuntimeError, OSError) as e:
        # A purge in a finally block that fails too keeps the first failure's words.
        first = e.__context__ if e.__context__ is not None and not e.__suppress_context__ else None
        print(f"deb_stop_smoke: FAILED: {e}" + (f"; before that: {first}" if first is not None else ""))
        run(["journalctl", "-u", UNIT, "-n", "40", "--no-pager"], ok=None)
        return 1
    print("deb_stop_smoke: PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
