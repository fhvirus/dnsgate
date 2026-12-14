import asyncio
import json
from types import SimpleNamespace

from dnsgate.store import Verdict


class FakeJudge:
    """Judge returning scripted verdicts; optionally slow or failing."""

    def __init__(self, verdicts: dict[str, tuple[str, bool]], delay: float = 0.0):
        self.verdicts = verdicts
        self.delay = delay
        self.calls: list[tuple[str, str | None]] = []
        self.fail = False

    async def judge(self, domain: str, page: str | None) -> Verdict:
        self.calls.append((domain, page))
        await asyncio.sleep(self.delay)
        if self.fail:
            raise RuntimeError("llm down")
        category, block = self.verdicts.get(domain, ("benign", False))
        return Verdict(domain, category, block, 0.9, "scripted")


class FakeOpenAI:
    """Minimal stand-in for openai.AsyncOpenAI().chat.completions."""

    def __init__(self, content: str | dict, thinking_tokens: int = 0):
        self.content = content if isinstance(content, str) else json.dumps(content)
        self.thinking_tokens = thinking_tokens
        self.requests: list[dict] = []
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    async def _create(self, **kwargs):
        self.requests.append(kwargs)
        message = SimpleNamespace(content=self.content)
        # Like Gemini's OpenAI-compatible endpoint: thinking counts in total_tokens only.
        total = 120 + 30 + self.thinking_tokens
        usage = SimpleNamespace(prompt_tokens=120, completion_tokens=30, total_tokens=total)
        return SimpleNamespace(choices=[SimpleNamespace(message=message)], usage=usage)
