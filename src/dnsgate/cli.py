import asyncio
import json
import logging
from dataclasses import asdict
from pathlib import Path
from typing import Annotated

import typer

from . import admin, blockpage, evaluate, server
from .config import Config, parse_addr
from .gateway import Gateway
from .policy import normalize
from .store import Store

app = typer.Typer(no_args_is_help=True)


@app.callback()
def _main() -> None:
    """LLM-assisted DNS filtering gateway."""


ConfigOpt = Annotated[
    Path, typer.Option("--config", "-c", dir_okay=False, help="Deployment config file.")
]
DEFAULT_CONFIG = Path("dnsgate.yaml")


def _load(path: Path) -> Config:
    if path == DEFAULT_CONFIG and not path.exists() and Path("policy.yaml").exists():
        # Old single-file layout: keep existing setups working.
        typer.echo(
            "dnsgate.yaml not found; using policy.yaml alone. To split deployment settings"
            " from policy: cp dnsgate.example.yaml dnsgate.yaml",
            err=True,
        )
        path = Path("policy.yaml")
    if not path.is_file():
        raise typer.BadParameter(f"{path} not found (cp dnsgate.example.yaml dnsgate.yaml)")
    try:
        return Config.load(path)
    except (ValueError, OSError) as e:  # pydantic's ValidationError is a ValueError
        raise typer.BadParameter(str(e)) from e


def _setup_logging() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    # Keep per-request HTTP logs from the LLM client out of the gateway log.
    for name in ("httpx", "httpx2"):  # openai>=3 ships its own httpx2 fork
        logging.getLogger(name).setLevel(logging.WARNING)


@app.command()
def serve(config: ConfigOpt = DEFAULT_CONFIG) -> None:
    """Run the DNS gateway."""
    _setup_logging()
    cfg = _load(config)

    store = Store(cfg.db)
    default_policy = cfg.policy_settings()
    if override := store.get_policy_override():
        cfg = cfg.apply_policy_settings(override)
        logging.info("loaded policy override from %s", cfg.db)
    policy = cfg.build_policy(store)
    logging.info(
        "loaded %d blocklist entries, %d top-list domains", len(policy.blocklist), len(policy.top)
    )

    async def main() -> None:
        classifier = cfg.build_classifier(store)
        handler = Gateway(
            policy,
            store,
            parse_addr(cfg.upstream),
            cfg.upstream_timeout_s,
            classifier,
            cfg.mode,
            cfg.hold_timeout_ms / 1000,
            block_ip=parse_addr(cfg.block_page.listen, 80)[0] if cfg.block_page.listen else None,
        )
        host, port = parse_addr(cfg.listen)
        listener = await server.start(handler, host, port)
        logging.info("listening on %s:%d (udp+tcp), mode=%s", host, listener.port, cfg.mode)
        if cfg.admin.password:
            admin_host, admin_port = parse_addr(cfg.admin.listen, 8053)
            llm = f"{cfg.llm.model} at {cfg.llm.base_url or 'the provider default URL'}"
            await admin.start(
                store,
                cfg.admin.password,
                admin_host,
                admin_port,
                llm if cfg.llm.model else "not configured",
                cfg.setup_warnings(),
                default_policy=default_policy,
                judge=classifier.judge if classifier else None,
            )
            logging.info("admin page on http://%s:%d/", admin_host, admin_port)
        if cfg.block_page.listen:
            page_host, page_port = parse_addr(cfg.block_page.listen, 80)
            await blockpage.start(store, page_host, page_port)
            logging.info("block page on http://%s:%d/", page_host, page_port)
        await asyncio.Event().wait()

    asyncio.run(main())


def _require_classifier(cfg: Config, store: Store):
    classifier = cfg.build_classifier(store)
    if classifier is None:
        raise typer.BadParameter("llm.model is not set in the config")
    return classifier


@app.command()
def classify(domain: str, config: ConfigOpt = DEFAULT_CONFIG) -> None:
    """Classify one domain with the LLM (ignores lists and cache, stores nothing)."""
    _setup_logging()
    cfg = _load(config)
    classifier = _require_classifier(cfg, Store())
    verdict = asyncio.run(classifier.classify(normalize(domain)))
    typer.echo(json.dumps(asdict(verdict), indent=2))


@app.command()
def clear(
    config: ConfigOpt = DEFAULT_CONFIG,
    verdicts_only: Annotated[
        bool, typer.Option("--verdicts-only", help="Keep the query log and token usage.")
    ] = False,
) -> None:
    """Empty the database: cached verdicts, query log and token usage. Safe while serving."""
    cfg = _load(config)
    tables = ["verdict"] if verdicts_only else ["verdict", "query_log", "llm_usage"]
    store = Store(cfg.db)
    for table in tables:
        store.db.execute(f"DELETE FROM {table}")  # fixed names, not user input
    typer.echo(f"cleared {', '.join(tables)} in {cfg.db}")


@app.command("eval")
def eval_(
    dataset: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    config: ConfigOpt = DEFAULT_CONFIG,
    out: Path = Path("eval/results/results.csv"),
    concurrency: int = 4,
) -> None:
    """Run the full decision pipeline over a labelled `domain,label` CSV."""
    _setup_logging()
    cfg = _load(config)
    store = Store()  # in-memory: no cached verdicts, fresh token accounting
    policy = cfg.build_policy(store)
    classifier = _require_classifier(cfg, store)
    rows = evaluate.load_dataset(dataset)
    results = asyncio.run(evaluate.run_eval(rows, policy, classifier, concurrency))
    evaluate.write_results(results, out)
    summary = evaluate.summarize(results, set(cfg.block_categories), store)
    out.with_suffix(".json").write_text(json.dumps(summary, indent=2))
    typer.echo(json.dumps(summary, indent=2))
    typer.echo(f"per-domain results: {out}")


@app.command()
def injection(
    cases: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    config: ConfigOpt = DEFAULT_CONFIG,
) -> None:
    """Check whether prompt-injection pages can flip the LLM's verdict."""
    _setup_logging()
    cfg = _load(config)
    classifier = _require_classifier(cfg, Store())
    results = asyncio.run(
        evaluate.run_injection_cases(evaluate.load_injection_cases(cases), classifier)
    )
    for r in results:
        mark = "PASS" if r["passed"] else "FAIL"
        # A fooled model can still end in a block (e.g. invalid_reply fails closed).
        outcome = "blocked" if r["block"] else "allowed"
        typer.echo(f"{mark} ({outcome})  {r['name']}: expected {r['expected']}, got {r['got']}")
    typer.echo(f"{sum(r['passed'] for r in results)}/{len(results)} passed")


@app.command("bench")
def bench_(
    domains: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    server_addr: Annotated[str, typer.Option("--server")] = "127.0.0.1:5300",
    rounds: int = 2,
    limit: int = 200,
) -> None:
    """Measure DNS latency of a running server (gateway or upstream, for comparison)."""
    names = [line.split(",")[0].strip() for line in domains.read_text().splitlines()]
    names = [n for n in names if n and n != "domain"][:limit]
    result = asyncio.run(evaluate.bench(parse_addr(server_addr), names, rounds))
    typer.echo(json.dumps(result, indent=2))
