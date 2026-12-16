"""Runtime container wiring the components together."""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path

from .bus import EventBus, Reader
from .config import Paths, load_settings
from .creds import CredStore
from .persona import Persona, PersonaSet, build_personas
from .session import Session, SessionManager

log = logging.getLogger("hp.core")


class Core:
    def __init__(self):
        self.settings = load_settings()
        self.paths: Paths = self.settings.paths
        self.paths.ensure()
        cfg = self.paths.config / "personas.json"
        if not cfg.exists():
            fallback = Path(__file__).resolve().parent.parent / "config" / "personas.json"
            if fallback.exists():
                cfg.write_text(fallback.read_text(encoding="utf-8"), encoding="utf-8")
        self.personas = build_personas(cfg)
        self.persona_set = PersonaSet(self.personas, self.settings.get("persona_pin"))
        self.bus = EventBus(self.paths.db, self.paths.events,
                            int(self.settings.get("retention_days", 30)), limits=self.settings.limits)
        self.bus.start()
        self.creds = CredStore(self.paths, self.bus, self.personas)
        self.creds.register_personas()
        self.reader = Reader(self.paths.db)
        from .authlock import PasswordBindings
        self.password_bindings = PasswordBindings(self)
        from .portcat import PortCatalog
        self.port_catalog = PortCatalog(self)
        from .softcatalog import SoftwareCatalog
        self.software_catalog = SoftwareCatalog(self)
        self.sessions = SessionManager(self)
        from .router import DynamicRouter
        self.router = DynamicRouter(self)
        from .llm_client import load_env_file
        load_env_file(self.paths.config / "ai.env")
        try:
            from . import ai as ai_mod
            ai_mod.set_model(os.environ.get("HP_AI_MODEL") or os.environ.get("OPENAI_MODEL"))
        except Exception:
            pass
        from .llm_unknown import LLMUnknownResponder
        self.llm_unknown = LLMUnknownResponder(self)
        self.analyzer = None
        self.web = None
        self.dispatcher = None
        self.ssh_server = None
        self.real = None
        self.dyn_auth = None
        self.dynbackends = None
        self.synwatch = None
        self.metrics = None
        self._sweep_thread = None
        self._stop = threading.Event()
        self.started_at = time.time()

    # ---- helpers ---------------------------------------------------------
    def persona_for(self, ip: str) -> Persona:
        return self.persona_set.for_ip(ip)

    def persona(self, pid: str) -> Persona | None:
        return self.persona_set.get(pid)

    def new_session(self, source_ip: str, source_port: int, dest_port: int, protocol: str,
                    service: str | None = None, persona: Persona | None = None,
                    client_fp: str = "") -> Session | None:
        p = persona or self.persona_for(source_ip)
        svc = service or p.service_name(dest_port, protocol)
        return self.sessions.new_session(source_ip, source_port, dest_port, protocol, svc, p, client_fp)

    def background(self):
        from .analyzer import Analyzer
        from .web import WebConsole
        self.analyzer = Analyzer(self)
        self.analyzer.start()
        self.web = WebConsole(self)
        self.web.start()
        try:
            from .real import RealServiceCollector
            self.real = RealServiceCollector(self)
            self.real.start()
        except Exception:
            self.real = None
        try:
            from .credcapture import DynamicAuthCollector
            self.dyn_auth = DynamicAuthCollector(self)
            self.dyn_auth.start()
        except Exception:
            self.dyn_auth = None
        try:
            from .dynbackends import DynamicBackends
            self.dynbackends = DynamicBackends(self)
            self.dynbackends.start()
        except Exception:
            log.exception("Dynamic backends disabled due to initialization error")
            self.dynbackends = None
        try:
            from .synwatch import SynWatcher
            self.synwatch = SynWatcher(self)
            self.synwatch.start()
        except Exception:
            self.synwatch = None
        try:
            from .metrics import MetricsServer
            self.metrics = MetricsServer(self)
            self.metrics.start()
        except Exception:
            self.metrics = None
        self._sweep_thread = threading.Thread(target=self._sweeper, name="hp-sweeper", daemon=True)
        self._sweep_thread.start()

    def _sweeper(self):
        while not self._stop.wait(10):
            try:
                self.sessions.sweep()
            except Exception as exc:
                log.warning("sweep error: %s", exc)

    def shutdown(self):
        self._stop.set()
        try:
            self.sessions.close_all()
        except Exception:
            pass
        if self.dispatcher:
            self.dispatcher.stop()
        if self.ssh_server:
            self.ssh_server.stop()
        if self.analyzer:
            self.analyzer.stop()
        if self.web:
            self.web.stop()
        if self.real:
            self.real.stop_event.set()
        if self.dyn_auth:
            self.dyn_auth.stop_event.set()
        if self.dynbackends:
            self.dynbackends.stop_all()
        if self.synwatch:
            self.synwatch.stop_event.set()
        if self.metrics:
            self.metrics.stop()
        self.bus.stop()
