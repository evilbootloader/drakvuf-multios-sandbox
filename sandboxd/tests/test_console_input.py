"""A viewer of the live console watches until the sample was started, and acts only then.

Before that point Dom0's injections believe what the guest answers. Until 2026-12-29 every byte of a viewer went to QEMU
from the moment the clone existed, so a tenant could type into the desktop of the clone that preconfig was working in
(X-21a1ccde82).

The other end here takes a client's bytes apart as QEMU 9.1.0 does (`protocol_client_msg`, ui/vnc.c), in code of its own:
what a filter lets through is decided by what the server makes of it.
"""
from __future__ import annotations

import asyncio
import random
import struct
import sys
import threading
import time
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sandboxd import guests, timing, vnc  # noqa: E402
from sandboxd import stages as S  # noqa: E402
from sandboxd.proc import Completed  # noqa: E402
from sandboxd.tests import test_analysis_clock as clock  # noqa: E402
from sandboxd.tests import test_stages as stages  # noqa: E402

HELLO = b"RFB 003.008\n" + b"\x01" + b"\x01"
PIXEL_FORMAT = struct.pack(">BxxxBBBBHHHBBBxxx", 0, 32, 24, 0, 1, 255, 255, 255, 16, 8, 0)
UPDATE = struct.pack(">BBHHHH", 3, 1, 0, 0, 1280, 800)


def encodings(*wanted) -> bytes:
    return struct.pack(f">BxH{len(wanted)}i", 2, len(wanted), *wanted)


def key(symbol: str, down=1) -> bytes:
    return struct.pack(">BBxxI", 4, down, ord(symbol))


def qemu_key(symbol: str) -> bytes:
    return struct.pack(">BBHII", 255, 0, 1, ord(symbol), 30)


def cut_text(data: bytes, extended=False) -> bytes:
    return struct.pack(">Bxxxi", 6, -len(data) if extended else len(data)) + data


POINTER = struct.pack(">BBHH", 5, 1, 100, 100)
POWER_OFF = bytes((250, 0, 1, 2))
RESIZE = struct.pack(">BxHHBx", 251, 800, 600, 1) + bytes(16)


class Refused(Exception):
    """QEMU ends the session (`vnc_client_error`)."""


def as_qemu_reads(data: bytes) -> list[bytes]:
    """The client's messages after the handshake; one that is not whole is not there."""
    assert HELLO.startswith(data[:len(HELLO)]), data[:20]
    data, messages = data[len(HELLO):], []
    while data:
        kind = data[0]
        need = {0: 20, 2: 4, 3: 10, 4: 8, 5: 6, 6: 8, 250: 4, 251: 8, 255: 2}.get(kind)
        if need is None:
            raise Refused(kind)
        if len(data) >= need:
            if kind == 2:
                need = 4 + 4 * struct.unpack_from(">H", data, 2)[0]
            elif kind == 6:
                length = abs(struct.unpack_from(">i", data, 4)[0])
                if length > 1 << 20:
                    raise Refused("cut text")
                need = 8 + length
            elif kind == 251:
                need = 8 + 16 * data[6]
            elif kind == 255:
                if data[1] != 0:
                    raise Refused("qemu")
                need = 12
        if len(data) < need:
            break
        messages.append(data[:need])
        data = data[need:]
    return messages


class Qemu:
    """The VNC server of a clone: what each connection brought, with a picture for each request."""

    def __init__(self):
        self.connections: list[bytearray] = []

    async def serve(self, reader, writer):
        got = bytearray()
        self.connections.append(got)
        writer.write(b"RFB 003.008\n")
        try:
            while data := await reader.read(65536):
                got += data
                writer.write(b"picture" * data.count(UPDATE))
                await writer.drain()
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            writer.close()

    def messages(self, n=0) -> list[bytes]:
        return as_qemu_reads(bytes(self.connections[n]))


class Socket:
    """The platform's end. `feed` may be called from any thread."""

    def __init__(self, *frames):
        self.loop, self.queue, self.before, self.sent = None, None, list(frames), []

    async def recv(self):
        if self.queue is None:
            self.loop, self.queue = asyncio.get_running_loop(), asyncio.Queue()
            for frame in self.before:
                self.queue.put_nowait(frame)
        return await self.queue.get()

    async def send(self, data):
        self.sent.append(data)

    def feed(self, *frames):
        for frame in frames:
            self.loop.call_soon_threadsafe(self.queue.put_nowait, frame)


def viewing(*frames, script=None, **kw) -> Qemu:
    """Bridge a viewer who sends `frames`, then does `script(ws, qemu)`, to a Qemu, and let it work for a moment."""
    qemu = Qemu()

    async def run():
        server = await asyncio.start_server(qemu.serve, "127.0.0.1", 0)
        ws = Socket(vnc.PEER_ATTACHED, *frames)
        relay = asyncio.create_task(vnc.bridge(ws, "127.0.0.1", server.sockets[0].getsockname()[1], **kw))
        try:
            await asyncio.wait({relay}, timeout=0.3)
            if script is not None:
                await script(ws, qemu)
                await asyncio.wait({relay}, timeout=0.3)
            if relay.done():
                relay.result()
            qemu.pictures = b"".join(ws.sent).count(b"picture")
        finally:
            relay.cancel()
            await asyncio.gather(relay, return_exceptions=True)
            server.close()

    asyncio.run(run())
    return qemu


# --- before the sample was started ---------------------------------------------------------

@pytest.mark.parametrize("act", [key("a"), POINTER, cut_text(b"rm -rf"), cut_text(b"\x10\0\0\1zlib", extended=True),
                                 qemu_key("a"), POWER_OFF, RESIZE],
                         ids=["key", "pointer", "cut-text", "extended-cut-text", "qemu-key", "power", "resize"])
def test_nothing_that_acts_on_the_guest_arrives_and_the_picture_does(act):
    qemu = viewing(HELLO, PIXEL_FORMAT, encodings(0, 7, -224), act, UPDATE, act + UPDATE)
    assert qemu.messages() == [PIXEL_FORMAT, encodings(0, 7, -224), UPDATE, UPDATE]
    assert qemu.pictures == 2


def test_messages_are_told_apart_wherever_the_frames_are_cut():
    stream = HELLO + PIXEL_FORMAT + key("a") + encodings(7, 0) + POINTER + UPDATE + cut_text(UPDATE * 3) + qemu_key("b") + UPDATE
    expected = [PIXEL_FORMAT, encodings(7, 0), UPDATE, UPDATE]
    assert viewing(stream).messages() == expected
    assert viewing(*(stream[i:i + 1] for i in range(len(stream)))).messages() == expected


def test_a_key_inside_another_message_is_not_one():
    """Whatever is sent, in whatever pieces: QEMU reads no message that acts on the guest."""
    rng = random.Random(21)
    for _ in range(300):
        stream = bytearray(HELLO)
        for _ in range(rng.randrange(1, 12)):
            stream += rng.choice([
                PIXEL_FORMAT, UPDATE, POINTER, POWER_OFF, RESIZE, key("a"), qemu_key("a"), cut_text(key("x") * rng.randrange(4)),
                cut_text(b"\0\0\0\0" + key("x") * rng.randrange(4), extended=True), b"\x00" + key("y") * 2 + b"\x04\x01\x00",
                encodings(*(rng.randrange(-400, 0x04010000) for _ in range(rng.randrange(6)))), b"\x03" + key("z") + b"\x04"])
        viewer, out = vnc.ViewerInput(None), b""
        while stream:
            n = rng.randrange(1, 40)
            out, stream = out + viewer.feed(bytes(stream[:n])), stream[n:]
        assert {m[0] for m in as_qemu_reads(out)} <= {0, 2, 3}


def test_a_long_clipboard_text_is_thrown_away_as_it_comes():
    viewer = vnc.ViewerInput(None)
    viewer.feed(HELLO)
    text = cut_text(key("a") * (1 << 17), extended=True)
    assert len(text) > 1 << 20
    for at in range(0, len(text), 5000):
        assert viewer.feed(text[at:at + 5000]) == b""
        assert len(viewer._held) < 16
    assert viewer.feed(UPDATE) == UPDATE


@pytest.mark.parametrize("sent, said", [
    (HELLO + bytes((7,)) + key("a"), "message of type 7"),
    (HELLO + bytes((150,)) + bytes(9), "message of type 150"),              # QEMU knows no continuous updates
    (HELLO + bytes((255, 1, 0, 0)), "QEMU message of type 1"),              # audio
    (HELLO + struct.pack(">Bxxxi", 6, (1 << 20) + 1), "clipboard text of"),
    (HELLO + struct.pack(">Bxxxi", 6, -(1 << 31)), "clipboard text of"),
    (HELLO + struct.pack(">Bxxxi", 6, -3) + b"abc", "clipboard text of"),
    (b"RFB 003.003\n" + key("a"), "began with"),                            # its next byte would not be a security type
    (b"RFB 003.008\n\x02" + key("a"), "began with"),
])
def test_what_is_not_known_ends_the_session(sent, said):
    with pytest.raises(vnc.ConsoleUnavailable, match=said):
        viewing(sent)


def test_no_encoding_goes_on_that_makes_a_pointer_message_longer():
    assert viewing(HELLO, encodings(7, -316, 0)).messages() == [encodings(7, 0)]


def test_a_second_viewer_is_held_to_the_same_and_has_its_own_handshake():
    qemu = viewing(HELLO, UPDATE, key("a")[:5], vnc.PEER_GONE, vnc.PEER_ATTACHED, HELLO, key("b"), UPDATE)
    assert [qemu.messages(n) for n in range(2)] == [[UPDATE], [UPDATE]]


# --- from then on --------------------------------------------------------------------------

def test_what_is_typed_after_the_start_arrives():
    started = threading.Event()

    async def start(ws, qemu):
        started.set()
        ws.feed(key("b"), POINTER + UPDATE)

    qemu = viewing(HELLO, key("a"), UPDATE, script=start, input_allowed=started)
    assert qemu.messages() == [UPDATE, key("b"), POINTER, UPDATE]


@pytest.mark.parametrize("cut", [1, 7])
@pytest.mark.parametrize("begun, arrives", [(key("a"), []), (cut_text(key("x") * 9), []), (UPDATE, [UPDATE])])
def test_a_message_begun_before_the_start_is_finished_before_the_rest_goes_on(begun, arrives, cut):
    started = threading.Event()

    async def start(ws, qemu):
        started.set()
        ws.feed(begun[cut:] + key("b"), key("c"))

    qemu = viewing(HELLO, begun[:cut], script=start, input_allowed=started)
    assert qemu.messages() == [*arrives, key("b"), key("c")]


# --- when that is --------------------------------------------------------------------------

def opens_after(tmp_path, *, after_output, at_most, write_at=None, stop_at=None) -> float | None:
    """Seconds until the console takes input, or None when it had not after 1.5."""
    log, session, began = tmp_path / "trace.log", vnc.ConsoleSession("http://p", "t", "job-1"), time.monotonic()
    log.touch()
    if write_at is not None:
        threading.Timer(write_at, lambda: log.write_text("{}\n")).start()
    if stop_at is not None:
        threading.Timer(stop_at, session.stop).start()
    session.allow_input_later(log, after_output, at_most)
    return time.monotonic() - began if session._input.wait(1.5) else None


def test_the_input_opens_a_while_after_drakvufs_first_output(tmp_path):
    assert 0.5 <= opens_after(tmp_path, after_output=0.3, at_most=60.0, write_at=0.2) < 1.5


def test_an_empty_trace_says_nothing_and_the_wait_has_an_end(tmp_path):
    assert opens_after(tmp_path, after_output=0.0, at_most=60.0) is None
    assert 0.6 <= opens_after(tmp_path, after_output=0.0, at_most=0.6) < 1.5


def test_a_trace_that_names_the_start_is_not_judged_by_its_first_output(tmp_path):
    assert opens_after(tmp_path, after_output=None, at_most=60.0, write_at=0.1) is None


def test_the_end_of_the_session_ends_the_wait(tmp_path):
    assert opens_after(tmp_path, after_output=None, at_most=0.8, stop_at=0.2) is None


def test_the_record_of_the_samples_start_opens_the_input(tmp_path):
    """And not one before it: `_await_trace` is what tells the two apart."""
    log, child, seen = tmp_path / "trace.log", clock.Drakvuf(), []
    log.write_bytes(b'{"Plugin":"syscall"}\n')
    began = time.monotonic()
    threading.Timer(0.3, lambda: log.open("ab").write(clock.START)).start()
    S.Analysis._await_trace(child, log, clock.MARKER, 1, 20.0, clock.BEAT, poll=0.05,
                            on_start=lambda: seen.append(time.monotonic() - began))
    assert len(seen) == 1 and seen[0] >= 0.25


@pytest.mark.parametrize("second_pass", [False, True])
def test_in_a_whole_job_only_the_trace_can_be_typed_into(tmp_path, monkeypatch, second_pass):
    """The viewer types "p" during every injection of preconfig, "d" as DRAKVUF starts and "t" when the sample runs; the
    clone's console is a Qemu, and the relay is the real one."""
    from sandboxd.tests import test_stagehints as hints
    monkeypatch.setattr(guests, "LAUNCH_DELAY", 0.4)
    qemu, sockets, port = Qemu(), [], threading.Event()
    loop = asyncio.new_event_loop()

    async def listen():
        port.number = (await asyncio.start_server(qemu.serve, "127.0.0.1", 0)).sockets[0].getsockname()[1]
        port.set()

    threading.Thread(target=lambda: (loop.create_task(listen()), loop.run_forever()), daemon=True).start()
    assert port.wait(5)

    class Connect:
        def __init__(self, url, **kw):
            sockets.append(Socket(vnc.PEER_ATTACHED, HELLO, UPDATE))

        async def __aenter__(self):
            return sockets[-1]

        async def __aexit__(self, *a):
            return False

    client = types.ModuleType("websockets.asyncio.client")
    client.connect = Connect
    monkeypatch.setitem(sys.modules, "websockets.asyncio.client", client)
    config = stages.config

    def with_a_platform(tmp_path):
        cfg = config(tmp_path)
        cfg.console_api = "http://platform"
        return cfg

    monkeypatch.setattr(stages, "config", with_a_platform)

    def typed(what: str, wait=0.15):
        deadline = time.monotonic() + 5
        # The session of THIS run: it dials on a thread of its own
        while ((len(sockets) < len(runner.find(("xenstore-read",))) or sockets[-1].queue is None)
               and time.monotonic() < deadline):
            time.sleep(0.01)
        sockets[-1].feed(key(what), UPDATE)
        time.sleep(wait)

    runner = hints.two_run_runner()[0] if second_pass else stages.runner_ready()
    runner.responses.insert(0, {"prefix": ("xenstore-read",), "rc": 0, "stdout": f"{port.number}\n", "stderr": "",
                                "timed_out": False, "times": None})
    plain = runner.run

    def run(argv, **kw):
        name = Path(argv[0]).name
        if name == "injector":
            typed("p")
        if name == "drakvuf":
            log = Path(kw["stdout_path"])
            log.write_text("")
            kw["started"](clock.Drakvuf())
            typed("d")
            log.write_text('{"Plugin":"inject"}\n')
            deadline = time.monotonic() + 10
            while (len(qemu.connections) < len(sockets) or key("t") not in qemu.connections[-1]) and time.monotonic() < deadline:
                typed("t")
        return plain(argv, **kw)

    runner.run = run
    lease = hints.Lease(plugins=hints.PLUGINS) if second_pass else None
    try:
        outcome, _ = stages.run(tmp_path, runner=runner, lease=lease, console_enabled=True)
    finally:
        loop.call_soon_threadsafe(loop.stop)
    assert outcome.state == "completed", outcome.failure_reason
    assert len(qemu.connections) == 1 + second_pass
    for n in range(len(qemu.connections)):
        messages = qemu.messages(n)
        assert {chr(m[7]) for m in messages if m[0] == 4} == {"t"}
        assert messages.count(UPDATE) >= 4, "the picture stood still during preconfig"


def test_the_longest_wait_is_behind_every_start_seen():
    assert timing.CONSOLE_INPUT_AT_MOST > guests.LAUNCH_SLACK
