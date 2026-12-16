"""Resource limits shared by local administration and public-facing simulators."""
from __future__ import annotations

import socket
import threading
from http.server import ThreadingHTTPServer


class BoundedHTTPServer(ThreadingHTTPServer):
    """Limit threads before creating them and release the slot on every exit."""
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, *args, workers=12, on_busy=None, **kwargs):
        self.on_busy = on_busy
        self.slots = threading.BoundedSemaphore(workers)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            if self.on_busy:
                self.on_busy()
            return
        try:
            request.settimeout(10)
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        # A socket's idle timeout alone does not bound a slow, continuous request.
        def expire():
            try:
                request.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        timer = threading.Timer(90, expire)
        try:
            timer.start()
            super().process_request_thread(request, client_address)
        finally:
            timer.cancel()
            self.slots.release()


# Shared across protocols so concurrent large messages cannot each reserve
# the full per-connection limit. No waiters or unbounded work queues.
BODY_SLOTS = threading.BoundedSemaphore(8)


def http_limit(settings):
    size = int(settings.get("max_http_body", 0))
    return min(size, 4*1024*1024) if size > 0 else 1024*1024


def busy(core):
    return getattr(getattr(core, "bus", None), "pressured", False) is True
