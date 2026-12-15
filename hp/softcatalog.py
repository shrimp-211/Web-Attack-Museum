"""Catalog of obscure open-source server software and Docker images.

The data is a merged snapshot produced by the research agents under
real-services/dynamic/catalog and stored as config/software_catalog.json.
"""
from __future__ import annotations

import json
from pathlib import Path


class SoftwareCatalog:
    def __init__(self, core=None):
        self.core = core
        self.items: list[dict] = []
        self.meta: dict = {}
        self.by_port: dict[int, list[dict]] = {}
        self._load()

    def _index(self):
        self.by_port = {}
        for item in self.items:
            for p in item.get("ports", []) or []:
                try:
                    port = int(p.get("port"))
                except Exception:
                    continue
                self.by_port.setdefault(port, []).append(item)
        for port, items in self.by_port.items():
            items.sort(key=lambda x: (not bool(x.get("image_exists")),
                                      str(x.get("name", ""))))

    def for_port(self, port: int) -> list[dict]:
        return list(self.by_port.get(int(port), []))

    def _load(self):
        candidates = []
        if self.core is not None:
            candidates.append(Path(self.core.paths.config) / "software_catalog.json")
        candidates.append(Path(__file__).resolve().parent.parent / "config" / "software_catalog.json")
        for p in candidates:
            try:
                if not p.exists():
                    continue
                raw = json.loads(p.read_text(encoding="utf-8"))
                items = raw.get("software") if isinstance(raw, dict) else raw
                if isinstance(items, list):
                    self.items = [x for x in items if isinstance(x, dict)]
                    self.meta = {k: v for k, v in raw.items() if k != "software"}
                    self._index()
                    return
            except Exception:
                continue

    @staticmethod
    def _hay(item: dict) -> str:
        ports = " ".join(str(p.get("port", "")) for p in item.get("ports", [])
                         if isinstance(p, dict))
        return " ".join(str(item.get(k, "")) for k in
                        ("name", "image", "notes", "auth_capture", "category")) + " " + \
            " ".join(str(x) for x in item.get("service_names", [])) + " " + ports

    def search(self, query: str = "", limit: int = 100,
               category: str = "", verified_only: bool = False) -> list[dict]:
        try:
            limit = max(1, min(int(limit), 500))
        except Exception:
            limit = 100
        q = (query or "").strip().lower()
        out = []
        for item in self.items:
            if category and str(item.get("category", "")).lower() != category.lower():
                continue
            if verified_only and not item.get("image_exists"):
                continue
            if q and q not in self._hay(item).lower():
                continue
            out.append(item)
            if len(out) >= limit:
                break
        return out

    def summary(self) -> dict:
        cats: dict[str, int] = {}
        verified = 0
        for x in self.items:
            cats[str(x.get("category", ""))] = cats.get(str(x.get("category", "")), 0) + 1
            if x.get("image_exists"):
                verified += 1
        return {"total": len(self.items), "verified_images": verified,
                "categories": cats, "generated": self.meta.get("generated", "")}
