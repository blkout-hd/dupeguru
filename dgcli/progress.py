"""GPLv3. JSONL progress on stderr; stdout remains machine-readable."""
import json
import sys
import time
from threading import Event

class Progress:
    def __init__(self, emit=None, cancelled=None):
        self.emit = emit or self._stderr
        self.cancelled = cancelled or Event()
        self.completed = 0
        self.started = time.monotonic()
    @staticmethod
    def _stderr(event):
        sys.stderr.write(json.dumps(event)+"\n")
        sys.stderr.flush()
    def tick(self, phase, **fields):
        if self.cancelled.is_set():
            raise InterruptedError('Scan cancelled')
        self.completed += 1
        self.emit(dict(phase=phase, completed=self.completed,
                       elapsed_s=round(time.monotonic()-self.started, 3), **fields))
