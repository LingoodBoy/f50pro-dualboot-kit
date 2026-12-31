"""The add-on probe source must travel over SSH stdin, never in the exec request."""
import hashlib
import io
import json
import shlex
import subprocess
import sys
import threading
import time
import traceback

import paramiko
import pytest

import optional_addons as oa
from test_optional_addons import INERT, _runtime

NAMES = ("bluetooth", *oa.STAGE3)
COMMAND_LIMIT = 2048
MARKER = "synthetic-private-response"


class Channel:
    """Paramiko channel shape that drops the connection on an oversized command."""

    def __init__(self, stdout=b"", rc=0, fault=None, *, stderr=None, block_at=None,
                 block_cap=2.5, send_chunk_limit=None, send_fail_after=None, close_log=None):
        self.stdout, self.rc, self.fault = stdout, rc, fault
        self.stderr = MARKER.encode() if stderr is None else stderr
        self.block_at, self.block_cap = block_at, block_cap
        self.send_chunk_limit, self.send_fail_after = send_chunk_limit, send_fail_after
        self.close_log = close_log
        self.command, self.stdin, self.timeout = None, b"", None
        self.eof = self.closed = False
        self.eof_received = False
        self.status_event = threading.Event()
        self._unblock = threading.Event()
        self._out_pos = 0
        self._err_pos = 0

    def _step(self, name):
        assert not self.closed
        if self.fault == name:
            raise EOFError(MARKER + (self.command or ""))

    def _maybe_block(self, name):
        if self.block_at == name:
            self._unblock.wait(self.block_cap)
            if self.closed:
                raise EOFError("channel closed while blocked")

    def settimeout(self, timeout):
        self.timeout = timeout

    def exec_command(self, command):
        assert self.command is None and self.timeout is not None
        self.command = command
        self._step("exec")
        if len(command.encode()) > COMMAND_LIMIT:
            raise EOFError(MARKER + command)
        self._maybe_block("exec")

    def send_ready(self):
        return True

    def send(self, data):
        assert self.command is not None and not self.eof
        self._step("send")
        self._maybe_block("send")
        raw = bytes(data)
        if self.send_fail_after is not None and len(self.stdin) >= self.send_fail_after:
            raise EOFError(MARKER + "partial-send")
        if self.send_fail_after is not None:
            raw = raw[: max(1, self.send_fail_after - len(self.stdin))]
        if self.send_chunk_limit is not None:
            raw = raw[: self.send_chunk_limit]
        self.stdin += raw
        return len(raw)

    def sendall(self, data):
        assert self.command is not None and not self.eof
        raw = bytes(data)
        offset = 0
        while offset < len(raw):
            n = self.send(raw[offset:])
            if n <= 0:
                raise EOFError("closed during sendall")
            offset += n

    def shutdown_write(self):
        self._step("shutdown")
        self.eof = True
        if self.block_at != "read":
            self.eof_received = True
        if self.block_at not in ("status", "status_wait"):
            self.status_event.set()

    def recv_ready(self):
        if self.closed:
            return False
        if self.eof and (self.fault == "read" or self.block_at == "read"):
            return True
        return self._out_pos < len(self.stdout)

    def recv(self, nbytes):
        assert self.eof or self.command is not None
        self._step("read")
        self._maybe_block("read")
        chunk = self.stdout[self._out_pos : self._out_pos + nbytes]
        self._out_pos += len(chunk)
        return chunk

    def recv_stderr_ready(self):
        if self.closed:
            return False
        return self._err_pos < len(self.stderr)

    def recv_stderr(self, nbytes):
        chunk = self.stderr[self._err_pos : self._err_pos + nbytes]
        self._err_pos += len(chunk)
        return chunk

    def makefile(self, *args):
        assert self.eof, "remote python waits for stdin EOF"
        self._step("read")
        self._maybe_block("read")
        return io.BytesIO(self.stdout)

    def makefile_stderr(self, *args):
        return io.BytesIO(self.stderr)

    def exit_status_ready(self):
        if self.closed:
            return True
        if self.block_at == "status_wait":
            return False
        if self.block_at == "status" or self.fault == "status":
            return True
        return self.status_event.is_set()

    def recv_exit_status(self):
        self._step("status")
        if self.block_at in ("status", "status_wait"):
            self._unblock.wait(self.block_cap)
            if self.closed:
                return -1
        return self.rc

    def close(self):
        if not self.closed:
            self.closed = True
            if self.close_log is not None:
                self.close_log.append("channel")
        self._unblock.set()
        self.status_event.set()


class Transport:
    def __init__(self, channel, *, open_fault=None, close_log=None):
        self.channels = list(channel) if isinstance(channel, list) else [channel]
        self.channel = self.channels[0] if self.channels else None
        self.open_fault = open_fault
        self.close_log = close_log
        self.timeout = None
        self.closed = False
        self.opened = []

    def is_active(self):
        return not self.closed

    def open_session(self, timeout=None):
        if self.closed:
            raise EOFError("transport already closed")
        self.timeout = timeout
        if self.open_fault is not None:
            raise self.open_fault
        ch = self.channels[len(self.opened)]
        self.opened.append(ch)
        return ch

    def close(self):
        if not self.closed:
            self.closed = True
            if self.close_log is not None:
                self.close_log.append("transport")


def _packages():
    return [oa.Package(n, oa.CATALOG[n], INERT,
                       dict(files=[], requires_paths=["/usr/bin/it's " + n], requires_addons=[]), len(INERT))
            for n in NAMES]


def _client(monkeypatch, channel, *, open_fault=None, close_log=None):
    ssh = paramiko.SSHClient()
    transport = Transport(channel, open_fault=open_fault, close_log=close_log)
    monkeypatch.setattr(ssh, "get_transport", lambda: transport)
    monkeypatch.setattr(ssh, "exec_command", lambda *a, **k: pytest.fail("client exec_command"))
    monkeypatch.setattr(oa.po, "ssh_run", lambda *a, **k: pytest.fail("probe sent through ssh_run"))
    return ssh, transport


@pytest.mark.parametrize("full", [True, False])
def test_probe_streams_source_over_stdin(monkeypatch, full):
    packs = _packages()
    info = _runtime(packs)
    channel = Channel(json.dumps(info).encode())
    ssh, transport = _client(monkeypatch, channel)

    assert oa._probe(ssh, packs, full, "a" if full else "") == info

    assert channel.stdin == oa._PROBE.encode("utf-8") and channel.eof and channel.closed
    assert transport.timeout == channel.timeout == 120
    *head, params = shlex.split(channel.command)
    assert head == ["/usr/bin/python3", "-I", "-B", "-"]
    assert json.loads(params) == dict(names=list(NAMES), full=full, stage3=True, slot="a" if full else "",
                                      paths=oa._required_paths(packs))


def test_fake_channel_rejects_inline_source(monkeypatch):
    channel = Channel()
    channel.settimeout(1)
    with pytest.raises(EOFError):
        channel.exec_command(oa._PROBE)


@pytest.mark.parametrize("full,phase", [(True, "preflight"), (False, "readback")])
@pytest.mark.parametrize("change,reason", [
    (dict(fault="exec"), "远端执行状态"), (dict(fault="send"), "远端执行状态"),
    (dict(fault="shutdown"), "远端执行状态"), (dict(fault="read"), "远端执行状态"),
    (dict(fault="status"), "远端执行状态"), (dict(rc=-1), "远端执行状态"),
    (dict(rc=42), "读写挂载"), (dict(rc=1), "未能核验"), (dict(rc=0), "响应不完整"),
])
def test_probe_stdin_failures_stay_private(monkeypatch, full, phase, change, reason):
    channel = Channel(MARKER.encode(), **change)
    ssh, _ = _client(monkeypatch, channel)

    with pytest.raises(oa._ProbeRefused, match=reason) as exc:
        oa._probe(ssh, _packages(), full, "a")

    assert exc.value.phase == phase and channel.closed
    assert exc.value.__context__ is None and exc.value.__cause__ is None
    rendered = "".join(traceback.format_exception(exc.type, exc.value, exc.tb))
    assert MARKER not in rendered and oa._PROBE not in rendered


def test_probe_without_transport_is_refused(monkeypatch):
    ssh, _ = _client(monkeypatch, Channel())
    monkeypatch.setattr(ssh, "get_transport", lambda: None)
    with pytest.raises(oa._ProbeRefused) as exc:
        oa._probe(ssh, _packages(), True, "a")
    assert exc.value.phase == "preflight" and exc.value.__context__ is None


@pytest.mark.parametrize("block_at", ["exec", "send", "read", "status", "status_wait"])
def test_probe_blocking_channel_times_out_and_closes_transport(monkeypatch, block_at):
    close_log = []
    channel = Channel(b"{}", block_at=block_at, block_cap=2.5, close_log=close_log)
    ssh, transport = _client(monkeypatch, channel, close_log=close_log)
    params = dict(names=["frpc"], full=True, stage3=False, slot="a", paths=[])

    start = time.monotonic()
    with pytest.raises(oa._ProbeRefused) as exc:
        oa._probe_command(ssh, params, "preflight", timeout=0.15)
    elapsed = time.monotonic() - start

    assert elapsed < 1.2
    assert exc.value.phase == "preflight" and exc.value.__context__ is None and exc.value.__cause__ is None
    assert channel.closed and transport.closed
    assert close_log == ["channel", "transport"]


@pytest.mark.parametrize("block_at,expected_phase", [
    ("exec", "before_apply"),
    ("send", "before_apply"),
    ("read", "apply_unknown"),
    ("status", "apply_unknown"),
    ("status_wait", "apply_unknown"),
])
def test_transfer_blocking_timeout_attributes_phase_and_cleanup_does_not_hang(monkeypatch, block_at, expected_phase):
    pack = oa.Package("task-scheduler", oa.CATALOG["task-scheduler"], INERT,
                      dict(files=[], requires_paths=[], requires_addons=[]), len(INERT))
    initial = _runtime([pack])
    close_log = []
    mktemp_ch = Channel(b"/tmp/f50pro-addon.1234567890\n", rc=0)
    mktemp_ch.eof_received = True
    mktemp_ch.status_event.set()
    apply_ch = Channel(b"", rc=0, block_at=block_at, block_cap=2.5, close_log=close_log)
    cleanup_ch = Channel(b"", rc=0, block_at="exec", block_cap=2.5)
    ssh, transport = _client(monkeypatch, [mktemp_ch, apply_ch, cleanup_ch], close_log=close_log)
    monkeypatch.setattr(oa, "_upload_archive", lambda *a, **k: None)
    assert hasattr(oa, "_APPLY_TIMEOUT")
    monkeypatch.setattr(oa, "_APPLY_TIMEOUT", 0.15)

    start = time.monotonic()
    with pytest.raises(oa._ProbeRefused) as exc:
        oa._transfer(ssh, pack, initial)
    elapsed = time.monotonic() - start

    assert elapsed < 1.2
    assert exc.value.phase == expected_phase
    assert exc.value.__context__ is None and exc.value.__cause__ is None
    assert apply_ch.closed and transport.closed
    assert close_log == ["channel", "transport"]
    assert len(transport.opened) == 2 and not cleanup_ch.closed


def test_probe_and_apply_commands_within_2048_bytes(monkeypatch):
    all_packs = [
        oa.Package(n, oa.CATALOG[n], INERT,
                   dict(files=[], requires_paths=[f"/usr/bin/{n}"], requires_addons=[]), len(INERT))
        for n in oa.CATALOG
    ]
    info = _runtime(all_packs)
    probe_ch = Channel(json.dumps(info).encode())
    ssh, _ = _client(monkeypatch, probe_ch)
    assert oa._probe(ssh, all_packs, True, "a") == info
    assert len(probe_ch.command.encode("utf-8")) <= COMMAND_LIMIT

    for pack in all_packs:
        remote = "/tmp/f50pro-addon.1234567890/pack.tar.gz"
        cmd = oa._apply_command(pack, info, remote)
        assert len(cmd.encode("utf-8")) <= COMMAND_LIMIT
        assert "sha256sum" not in cmd and " -c " not in cmd

    target = all_packs[0]
    receipt = dict(ok=1, id=target.name, version=target.pin.version, action="upgraded_pack", active_resynced=False)
    mktemp_ch = Channel(b"/tmp/f50pro-addon.1234567890\n", rc=0)
    mktemp_ch.eof_received = True
    mktemp_ch.status_event.set()
    apply_ch = Channel(json.dumps(receipt).encode(), rc=0)
    cleanup_ch = Channel(b"", rc=0)
    cleanup_ch.eof_received = True
    cleanup_ch.status_event.set()
    ssh2, transport2 = _client(monkeypatch, [mktemp_ch, apply_ch, cleanup_ch])
    monkeypatch.setattr(oa, "_upload_archive", lambda *a, **k: None)
    oa._transfer(ssh2, target, info)
    assert len(apply_ch.command.encode("utf-8")) <= COMMAND_LIMIT
    assert apply_ch.stdin == oa._BEFORE_APPLY.encode("utf-8") and apply_ch.eof
    assert len(transport2.opened) == 3 and cleanup_ch.command.startswith("rm -f ")


@pytest.mark.parametrize("open_fault", [
    EOFError(MARKER),
    RuntimeError(MARKER),
    paramiko.SSHException(MARKER),
])
def test_open_session_exception_refused_privately(monkeypatch, open_fault):
    ssh, _ = _client(monkeypatch, Channel(), open_fault=open_fault)
    with pytest.raises(oa._ProbeRefused) as exc:
        oa._probe(ssh, _packages(), True, "a")
    assert exc.value.phase == "preflight" and exc.value.__context__ is None and exc.value.__cause__ is None
    rendered = "".join(traceback.format_exception(exc.type, exc.value, exc.tb))
    assert MARKER not in rendered


@pytest.mark.parametrize("bad_rc", [True, False, None, "0", 0.0, -1])
def test_non_int_or_negative_exit_code_refused(monkeypatch, bad_rc):
    packs = _packages()
    info = _runtime(packs)
    channel = Channel(json.dumps(info).encode(), rc=bad_rc)
    ssh, _ = _client(monkeypatch, channel)
    with pytest.raises(oa._ProbeRefused) as exc:
        oa._probe(ssh, packs, True, "a")
    assert exc.value.phase == "preflight" and channel.closed
    assert exc.value.__context__ is None and exc.value.__cause__ is None


@pytest.mark.parametrize("stream", ["stderr", "stdout"])
def test_remote_stream_over_byte_limit_is_rejected(monkeypatch, stream):
    packs = _packages()
    info = _runtime(packs)
    stderr_limit = getattr(oa, "_MAX_REMOTE_STDERR_BYTES", 64 * 1024)
    stdout_limit = getattr(oa, "_MAX_REMOTE_STDOUT_BYTES", 256 * 1024)
    if stream == "stderr":
        channel = Channel(json.dumps(info).encode(), rc=0, stderr=(MARKER.encode() + b"x" * (stderr_limit + 1024)))
    else:
        channel = Channel(b" " * (stdout_limit + 1024) + json.dumps(info).encode(), rc=0, stderr=b"")
    ssh, _ = _client(monkeypatch, channel)
    with pytest.raises(oa._ProbeRefused) as exc:
        oa._probe(ssh, packs, True, "a")
    assert exc.value.phase == "preflight" and channel.closed
    assert exc.value.__context__ is None and exc.value.__cause__ is None
    rendered = "".join(traceback.format_exception(exc.type, exc.value, exc.tb))
    assert MARKER not in rendered


@pytest.mark.parametrize("mode,expected_phase", [
    ("open_fail", "before_apply"),
    ("exec_fail", "before_apply"),
    ("partial_send", "before_apply"),
    ("rc_1", "before_apply"),
    ("rc_41", "before_apply"),
    ("rc_42", "before_apply"),
    ("rc_43", "before_apply"),
    ("shutdown_fail", "apply_unknown"),
    ("read_fail", "apply_unknown"),
    ("status_fail", "apply_unknown"),
    ("rc_44", "apply_unknown"),
    ("bad_json", "apply_unknown"),
])
def test_transfer_stage_attribution_follows_stdin_progress(monkeypatch, mode, expected_phase):
    pack = oa.Package("task-scheduler", oa.CATALOG["task-scheduler"], INERT,
                      dict(files=[], requires_paths=[], requires_addons=[]), len(INERT))
    initial = _runtime([pack])
    mktemp_ch = Channel(b"/tmp/f50pro-addon.1234567890\n", rc=0)
    mktemp_ch.eof_received = True
    mktemp_ch.status_event.set()
    cleanup_ch = Channel(b"", rc=0)
    cleanup_ch.eof_received = True
    cleanup_ch.status_event.set()

    if mode == "open_fail":
        class FailSecondTransport(Transport):
            def open_session(self, timeout=None):
                if len(self.opened) == 1:
                    self.opened.append(None)
                    raise paramiko.SSHException(MARKER)
                return super().open_session(timeout=timeout)
        ssh = paramiko.SSHClient()
        tr = FailSecondTransport([mktemp_ch, None, cleanup_ch])
        monkeypatch.setattr(ssh, "get_transport", lambda: tr)
        monkeypatch.setattr(oa.po, "ssh_run", lambda *a, **k: pytest.fail("ssh_run"))
    else:
        kwargs = {}
        if mode == "exec_fail":
            kwargs["fault"] = "exec"
        elif mode == "partial_send":
            kwargs["send_fail_after"] = 64
            kwargs["send_chunk_limit"] = 64
        elif mode == "shutdown_fail":
            kwargs["fault"] = "shutdown"
        elif mode == "read_fail":
            kwargs["fault"] = "read"
        elif mode == "status_fail":
            kwargs["fault"] = "status"
        elif mode.startswith("rc_"):
            kwargs["rc"] = int(mode.split("_")[1])
        elif mode == "bad_json":
            kwargs["stdout"] = b"{broken"
        apply_ch = Channel(**kwargs)
        ssh, _ = _client(monkeypatch, [mktemp_ch, apply_ch, cleanup_ch])

    monkeypatch.setattr(oa, "_upload_archive", lambda *a, **k: None)
    with pytest.raises(oa._ProbeRefused) as exc:
        oa._transfer(ssh, pack, initial)
    assert exc.value.phase == expected_phase
    assert exc.value.__context__ is None and exc.value.__cause__ is None
    rendered = "".join(traceback.format_exception(exc.type, exc.value, exc.tb))
    assert MARKER not in rendered


def test_truncated_before_apply_never_triggers_store():
    from test_addon_mount import ARCHIVE, RID, View

    ok_code = getattr(oa, "_BEFORE_APPLY_OK", None)
    assert type(ok_code) is int and ok_code not in (0, 1, 41, 42, 43, 44)
    view = View()
    token = view.execute(oa._MOUNT_PROBE)[2]
    root_hash = hashlib.sha256(RID.encode()).hexdigest()
    digest = hashlib.sha256(b"sample").hexdigest()
    args = [token, root_hash, "task-scheduler", ARCHIVE, digest, digest, digest, digest]
    source = oa._BEFORE_APPLY
    assert source == source.rstrip()

    store_calls = 0
    for cut in range(len(source)):
        prefix = source[:cut]
        try:
            rc, _, _ = view.execute(prefix, args)
        except Exception:
            rc = 1
        if rc == ok_code:
            store_calls += 1
    assert store_calls == 0

    # Also verify real Python -I -B - on truncated prefixes never produces ok_code.
    for cut in (0, 1, len(oa._MOUNT_PROBE), len(source) - 25, len(source) - 2, len(source) - 1):
        res = subprocess.run(
            [sys.executable, "-I", "-B", "-", *args],
            input=source[:cut].encode("utf-8"),
            capture_output=True,
            timeout=10,
        )
        assert res.returncode != ok_code


def test_interleaved_stdout_and_stderr_drains_cleanly(monkeypatch):
    packs = _packages()
    info = _runtime(packs)
    payload = json.dumps(info).encode("utf-8")
    # Force many small chunks across both stdout and stderr (both below limits).
    stderr_data = b"warn\n" * 6000  # ~30 KiB < 64 KiB

    class InterleavedChannel(Channel):
        def recv(self, nbytes):
            return super().recv(min(nbytes, 128))

        def recv_stderr(self, nbytes):
            return super().recv_stderr(min(nbytes, 512))

    channel = InterleavedChannel(payload, rc=0, stderr=stderr_data, send_chunk_limit=256)
    ssh, _ = _client(monkeypatch, channel)
    assert oa._probe(ssh, packs, True, "a") == info
    assert channel.stdin == oa._PROBE.encode("utf-8") and channel.eof and channel.closed
    assert channel._err_pos == len(stderr_data)
