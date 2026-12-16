"""Create a clearly labelled synthetic preview outside the production roots."""
import json
import random
import shutil
import sys
import time
from pathlib import Path

root = Path(__file__).resolve().parent
sys.path.insert(0, str(root.parent))
from hp.public_stats import WINDOWS

def demo():
    rng = random.Random(211)
    end = int(time.time() // 3600 - 2) * 3600
    counts = [int(rng.uniform(190, 850)) for _ in range(696)] + [
        346, 305, 416, 365, 504, 539, 392, 306, 364, 633, 709, 575,
        489, 528, 466, 682, 930, 692, 612, 394, 434, 609, 588, 750]
    windows = []
    for hours, step in WINDOWS:
        values = counts[-hours:]
        n = sum(values)
        hourly = [0] * 24
        series = [[0, 0] for _ in range(hours // step)]
        types = [int(n * p) for p in (.386, .248, .154, .107, .069)]
        for i, v in enumerate(values):
            hourly[(end // 3600 + 8 + i) % 24] += v
            series[i // step][0] += v
            series[i // step][1] += int(v * rng.uniform(.09, .38))
        high = sum(pair[1] for pair in series)
        windows.append(dict(series=series, hourly=hourly, sources=n // 5,
                            levels=[n - high, high - n // 25, n // 25],
                            types=types + [n - sum(types)]))
    return {"version": 1, "demo": True, "end": end, "windows": windows}


if __name__ == "__main__":
    target = Path(sys.argv[1]).resolve()
    target.mkdir(parents=True, exist_ok=False)
    for name in ("index.html", "museum.css", "museum.js", "mark.svg", "globe.svg"):
        shutil.copyfile(root / "public" / name, target / name)
    (target / "stats.json").write_text(json.dumps(demo()), encoding="ascii")
