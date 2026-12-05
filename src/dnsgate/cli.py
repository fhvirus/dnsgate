import asyncio
import json
import logging
from dataclasses import asdict
from pathlib import Path
from typing import Annotated

import typer

from . import server
from .config import Config, parse_addr
from .gateway import Gateway
from .policy import normalize, registrable
from .store import Store

app = typer.Typer(no_args_is_help=True)


@app.callback()
def _main() -> None:
    """LLM-assisted DNS filtering gateway."""


ConfigOpt = Annotated[Path, typer.Option("--config", "-c", exists=True, dir_okay=False)]


def _setup_logging() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    # Keep per-request HTTP logs from the LLM client out of the gateway log.
    for name in ("httpx", "httpx2"):  # openai>=3 ships its own httpx2 fork
        logging.getLogger(name).setLevel(logging.WARNING)


@app.command()
def serve(config: ConfigOpt = Path("policy.yaml")) -> None:
    """Run the DNS gateway."""
    _setup_logging()
    cfg = Config.load(config)

    store = Store(cfg.db)
    policy = cfg.build_policy(store)
    logging.info(
        "loaded %d blocklist entries, %d top-list domains", len(policy.blocklist), len(policy.top)
    )

    async def main() -> None:
        classifier = cfg.build_classifier(store)
        if classifier is None:
            logging.warning("llm.model not set: unknown domains are allowed unclassified")
        handler = Gateway(
            policy,
            store,
            parse_addr(cfg.upstream),
            cfg.upstream_timeout_s,
            classifier,
            cfg.mode,
            cfg.hold_timeout_ms / 1000,
        )
        host, port = parse_addr(cfg.listen)
        listener = await server.start(handler, host, port)
        logging.info("listening on %s:%d (udp+tcp), mode=%s", host, listener.port, cfg.mode)
        await asyncio.Event().wait()

    asyncio.run(main())


@app.command()
def classify(domain: str, config: ConfigOpt = Path("policy.yaml")) -> None:
    """Classify one domain with the LLM (ignores lists and cache, stores nothing)."""
    _setup_logging()
    cfg = Config.load(config)
    classifier = cfg.build_classifier(Store())
    if classifier is None:
        raise typer.BadParameter("llm.model is not set in the config")
    domain = registrable(normalize(domain)) or normalize(domain)
    verdict = asyncio.run(classifier.classify(domain))
    typer.echo(json.dumps(asdict(verdict), indent=2))
