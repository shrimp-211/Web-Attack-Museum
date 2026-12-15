# Simulator Plugin SDK

A plugin is a Python module in this directory with:

```python
from ..sim.base import Ctx

META = {
    "my-service": ("My Service", ["myproto"], "S1", "描述"),
}

async def handler(ctx: Ctx):
    await ctx.sendline("220 my-service ready")

def register(reg):
    reg.register(12345, handler, "my-service")
```

It is imported at startup by `hp.sdk.load_plugins()`; metadata is exposed via
`/api/simulators`. Plugins run in-process, so they must never execute attacker
input on the host and must emit events via `ctx.session`.
