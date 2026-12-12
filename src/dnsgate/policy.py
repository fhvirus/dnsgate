"""Static list matching and cached-verdict lookup."""

import logging
from dataclasses import dataclass
from pathlib import Path

import tldextract

from .store import Store

log = logging.getLogger(__name__)

# Offline: use the bundled PSL snapshot. Private suffixes (github.io, ...) make each
# user site its own registrable domain, so one phishing page can't ride on a popular host.
_extract = tldextract.TLDExtract(
    suffix_list_urls=(), include_psl_private_domains=True, cache_dir=None
)

_HOSTS_IPS = {"0.0.0.0", "127.0.0.1", "::", "::1"}


@dataclass(frozen=True)
class Decision:
    action: str  # "allow" | "block"
    reason: str

    @property
    def blocked(self) -> bool:
        return self.action == "block"


def normalize(domain: str) -> str:
    return domain.strip().rstrip(".").lower()


def registrable(domain: str) -> str | None:
    """eTLD+1 of a domain, or None for names outside the public DNS (lan, arpa, ...)."""
    if domain.endswith(".arpa") or domain == "arpa":
        return None
    ext = _extract(domain)
    if ext.top_domain_under_public_suffix:
        return ext.top_domain_under_public_suffix
    # The name is itself a multi-label public suffix. Those still serve sites: a company's
    # PSL entry (reserve-online.net) or any host under a wildcard rule such as
    # *.compute-1.amazonaws.com (every EC2 hostname). Judge it as its own site instead of
    # allowing it as non-public; bare TLDs (com) have no site to judge.
    if "." in ext.suffix:
        return domain
    return None


def parse_list_line(line: str) -> str | None:
    """Parse one line of a plain, hosts, wildcard (*.d) or adblock (||d^) list."""
    line = line.split("#", 1)[0].strip()
    if not line or line.startswith("!"):
        return None
    parts = line.split()
    if len(parts) >= 2 and parts[0] in _HOSTS_IPS:
        line = parts[1]
    elif len(parts) != 1:
        return None
    if line.startswith("||"):
        line = line[2:].split("^", 1)[0]
    line = normalize(line.removeprefix("*."))
    if not line or "/" in line or line in ("localhost", "localhost.localdomain"):
        return None
    return line


def load_list(path: Path) -> set[str]:
    with path.open(encoding="utf-8", errors="replace") as f:
        return {d for line in f if (d := parse_list_line(line))}


def load_top_list(path: Path, size: int) -> set[str]:
    """Tranco-style "rank,domain" CSV; keeps the first `size` rows."""
    top: set[str] = set()
    with path.open() as f:
        for line in f:
            if len(top) >= size:
                break
            top.add(normalize(line.rsplit(",", 1)[-1]))
    return top


def suffix_match(domain: str, entries: set[str]) -> str | None:
    labels = domain.split(".")
    for i in range(len(labels)):
        candidate = ".".join(labels[i:])
        if candidate in entries:
            return candidate
    return None


class Policy:
    def __init__(
        self,
        store: Store,
        allow: set[str] = frozenset(),
        block: set[str] = frozenset(),
        blocklist: set[str] = frozenset(),
        top: set[str] = frozenset(),
    ):
        self.store = store
        self.allow = {normalize(d) for d in allow}
        self.block = {normalize(d) for d in block}
        self.blocklist = blocklist
        self.top = top

    def lookup(self, domain: str) -> Decision | None:
        """Decision from manual lists, blocklists, top list or cache; None if unknown."""
        if suffix_match(domain, self.allow):
            return Decision("allow", "manual-allow")
        if suffix_match(domain, self.block):
            return Decision("block", "manual-block")
        # Blocklists win over the top list: popular ad/tracker domains rank high on Tranco.
        if suffix_match(domain, self.blocklist):
            return Decision("block", "blocklist")
        reg = registrable(domain)
        if reg is None:
            # Reverse lookups (PTR) have no site to judge; label them apart from local names.
            reason = "reverse-lookup" if domain.endswith(".arpa") else "non-public"
            return Decision("allow", reason)
        if reg in self.top:
            return Decision("allow", "top-list")
        # Per hostname, not per registrable domain: user sites on a builder the PSL doesn't
        # list (x.weeblysite.com) would otherwise share one verdict, and the LLM would judge
        # the builder's homepage instead of the site.
        # A `*.<registrable>` verdict exists once that domain used up its hostname budget.
        verdict = self.store.get_verdict(domain) or self.store.get_verdict(f"*.{reg}")
        if verdict is not None:
            return Decision("block" if verdict.block else "allow", f"cache:{verdict.category}")
        return None
