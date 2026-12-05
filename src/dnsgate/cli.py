import asyncio
import logging
from pathlib import Path
from typing import Annotated

import typer

from . import server
from .config import Config, parse_addr
from .gateway import Gateway
from .store import Store

app = typer.Typer(no_args_is_help=True)


@app.callback()
def _main() -> None:
    """LLM-assisted DNS filtering gateway."""


ConfigOpt = Annotated[Path, typer.Option("--config", "-c", exists=True, dir_okay=False)]


@app.command()
def serve(config: ConfigOpt = Path("policy.yaml")) -> None:
    """Run the DNS gateway."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    cfg = Config.load(config)

    store = Store(cfg.db)
    policy = cfg.build_policy(store)
    logging.info(
        "loaded %d blocklist entries, %d top-list domains", len(policy.blocklist), len(policy.top)
    )

    async def main() -> None:
        handler = Gateway(policy, store, parse_addr(cfg.upstream), cfg.upstream_timeout_s)
        host, port = parse_addr(cfg.listen)
        listener = await server.start(handler, host, port)
        logging.info("listening on %s:%d (udp+tcp)", host, listener.port)
        await asyncio.Event().wait()

    asyncio.run(main())
