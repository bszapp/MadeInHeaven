"""Report completed work in the on-device builder, without a timer thread."""
import logging
import sys
import time
from collections.abc import Sized


def note(message, step=2):
    print(f"[{step}/4] {message}", flush=True)


class Counter:
    """Counters with unknown totals report absolute quantities only."""

    def __init__(self, label, total=None, *, unit="项", step=2):
        self.label = label
        self.total = total
        self.unit = unit
        self.step = step
        self.last = 0
        self.last_time = time.monotonic()
        # Large fast loops get milestones. Slow loops report advancing counts
        # between milestones, even during the expensive ELF string table pass.
        if total:
            self.interval = max((total + 3) // 4, (4 << 20) if unit == "B" else 1024)
        else:
            self.interval = {"B": 8 << 20, "行": 65536}.get(unit, 2048)

    def update(self, done, *, final=False):
        if done <= self.last:
            return
        now = time.monotonic()
        if not final and done - self.last < self.interval and now - self.last_time < 2:
            return
        self.last, self.last_time = done, now
        unit = self.unit
        scale = 1
        if unit == "B" and (self.total or done) >= 1 << 20:
            unit, scale = "MiB", 1 << 20
        value = f"{done / scale:.2f}" if scale > 1 else str(done)
        if self.total:
            target = f"{self.total / scale:.2f}" if scale > 1 else str(self.total)
            percent = done * 1000 // self.total / 10
            value = f"{value}/{target} {unit} ({percent:.1f}%)"
        else:
            value = f"{value} {unit}"
        note(f"{self.label}  {value}", self.step)


def counted(label, iterable, total=None, *, unit="项", step=2):
    """Count after the consumer handles each item, including on continue."""
    if total is None and isinstance(iterable, Sized):
        total = len(iterable)
    counter = Counter(label, total, unit=unit, step=step)
    done = 0
    batch = 1 if total and total < 256 else 256
    for done, item in enumerate(iterable, 1):
        yield item
        if done % batch == 0 and done != total:
            counter.update(done)
    counter.update(done, final=True)


def enable_elf_messages():
    """Keep discovery results and all warnings from the standalone input worker."""
    seen = set()

    def keep(record):
        if record.levelno >= logging.WARNING:
            return True
        message = record.getMessage()
        if not message.startswith(("[+] Found ", "[+] Successfully applied ",
                                   "[+] Guessed architecture:", "[+] Kernel symbol names ")):
            return False
        # vmlinux-to-elf 1.0 announces the same relocation table twice.
        if message in seen:
            return False
        seen.add(message)
        return True

    handler = logging.StreamHandler(sys.stdout)
    handler.addFilter(keep)
    logging.basicConfig(level=logging.INFO, format="[2/4] ELF %(message)s",
                        handlers=[handler], force=True)
