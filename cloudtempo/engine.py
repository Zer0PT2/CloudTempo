"""trevorspray subprocess handling.

One trevorspray process sprays one password across the eligible users with a
single thread.  Output is read line by line (splitting on both CR and LF,
because trevorspray's progress counter uses bare CRs) so CloudTempo can react
to each result and stop the process during trevorspray's inter-request delay,
before the next request is sent.
"""

from __future__ import annotations

import os
import queue
import re
import signal
import subprocess
import threading
import time
from typing import List, Optional

TIMEOUT = object()
_SPLIT = re.compile(rb"[\r\n]")


class ToolProcess:
    def __init__(self, cmd: List[str], env: Optional[dict] = None):
        full_env = dict(os.environ)
        full_env["PYTHONUNBUFFERED"] = "1"
        if env:
            full_env.update(env)
        self.cmd = cmd
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,   # trevorspray's 10-lockout prompt then aborts instead of hanging
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=full_env,
            start_new_session=True,     # our Ctrl-C does not reach it directly; we stop it deliberately
            bufsize=0,
        )
        self.q: "queue.Queue[Optional[str]]" = queue.Queue()
        self.last_output = time.monotonic()
        self.eof = False
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def _read(self) -> None:
        fd = self.proc.stdout.fileno()
        buf = b""
        try:
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                buf += chunk
                parts = _SPLIT.split(buf)
                buf = parts.pop()
                for part in parts:
                    if part.strip():
                        self.q.put(part.decode("utf-8", "replace"))
        except OSError:
            pass
        if buf.strip():
            self.q.put(buf.decode("utf-8", "replace"))
        self.q.put(None)

    def next_line(self, timeout: float):
        """Return a line, ``None`` at EOF, or ``TIMEOUT``."""
        if self.eof:
            return None
        try:
            line = self.q.get(timeout=timeout)
        except queue.Empty:
            return TIMEOUT
        if line is None:
            self.eof = True
        else:
            self.last_output = time.monotonic()
        return line

    def silent_for(self) -> float:
        return time.monotonic() - self.last_output

    def running(self) -> bool:
        return self.proc.poll() is None

    def _signal(self, sig) -> None:
        try:
            os.killpg(self.proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            try:
                self.proc.send_signal(sig)
            except ProcessLookupError:
                pass

    def stop(self, grace: float = 15.0) -> None:
        """SIGINT (trevorspray saves its files and exits), then TERM, then KILL."""
        if self.proc.poll() is not None:
            return
        for sig, wait in ((signal.SIGINT, grace), (signal.SIGTERM, 5.0), (signal.SIGKILL, 5.0)):
            self._signal(sig)
            try:
                self.proc.wait(timeout=wait)
                return
            except subprocess.TimeoutExpired:
                continue

    def drain(self, timeout: float = 10.0) -> List[str]:
        """Collect remaining output after the process has exited or been stopped."""
        lines = []
        deadline = time.monotonic() + timeout
        while not self.eof and time.monotonic() < deadline:
            line = self.next_line(timeout=0.5)
            if line is TIMEOUT:
                if self.proc.poll() is not None and not self._reader.is_alive():
                    break
                continue
            if line is None:
                break
            lines.append(line)
        return lines

    def wait(self, timeout: Optional[float] = None) -> Optional[int]:
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None
