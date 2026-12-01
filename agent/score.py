"""Model-agnostic scoring: a thin adapter interface, JSON validation, retries, timeout.

Pick a backend with LLM_PROVIDER=anthropic|openai|fake and LLM_MODEL=<model id>.
Start with a cheap model (e.g. claude-haiku-5-5); swap later without touching the rest of the code.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Protocol

from pydantic import ValidationError

from agent.schema import Score

PROMPT = (Path(__file__).parent / "prompt.md").read_text()


class LLMClient(Protocol):
    def complete(self, prompt: str, timeout: float) -> str: ...


class AnthropicClient:
    def __init__(self, model: str):
        import anthropic
        self.client = anthropic.Anthropic()
        self.model = model
        self.input_tokens = 0   # running totals, read by the pipeline for cost counters
        self.output_tokens = 0  # includes thinking tokens (billed as output)

    def complete(self, prompt: str, timeout: float) -> str:
        # thinking tokens count toward max_tokens, so leave headroom above the ~150-token JSON;
        # low effort is plenty for a short extraction
        msg = self.client.messages.create(
            model=self.model, max_tokens=2000, timeout=timeout,
            output_config={"effort": "low"},
            messages=[{"role": "user", "content": prompt}],
        )
        self.input_tokens += msg.usage.input_tokens
        self.output_tokens += msg.usage.output_tokens
        if msg.stop_reason == "refusal":
            raise ValueError(f"model declined: {getattr(msg.stop_details, 'category', None)}")
        return "".join(b.text for b in msg.content if b.type == "text")


class OpenAIClient:
    def __init__(self, model: str):
        import openai
        self.client = openai.OpenAI()
        self.model = model

    def complete(self, prompt: str, timeout: float) -> str:
        resp = self.client.chat.completions.create(
            model=self.model, timeout=timeout,
            response_format={"type": "json_object"},
            messages=[{"role": "user", "content": prompt}],
        )
        return resp.choices[0].message.content or ""


class FakeClient:
    """Deterministic stand-in for tests and offline dev."""

    def __init__(self, responses: list[str] | None = None):
        self.responses = list(responses or [])
        self.calls = 0

    def complete(self, prompt: str, timeout: float) -> str:
        self.calls += 1
        if self.responses:
            return self.responses.pop(0)
        return json.dumps({"threat_type": "not_threat", "severity": 1, "indicators": [],
                           "rationale": "fake client default", "confidence": 0.5})


def client_from_env() -> LLMClient:
    provider = os.getenv("LLM_PROVIDER", "fake")
    model = os.getenv("LLM_MODEL", "")
    if provider == "anthropic":
        return AnthropicClient(model)
    if provider == "openai":
        return OpenAIClient(model)
    return FakeClient()


class ScoringError(Exception):
    pass


def _extract_json(text: str) -> dict:
    match = re.search(r"\{.*\}", text, flags=re.S)  # tolerate ```json fences / chatter
    if not match:
        raise ValueError("no JSON object in model output")
    return json.loads(match.group(0))


def score_post(text: str, client: LLMClient, retries: int = 2,
               timeout: float = 20.0, backoff: float = 1.0) -> Score:
    prompt = PROMPT.replace("{post_text}", text[:2000])
    last_err: Exception | None = None
    for attempt in range(retries + 1):
        try:
            return Score.model_validate(_extract_json(client.complete(prompt, timeout)))
        except (ValueError, ValidationError) as e:   # bad JSON / schema -> retry
            last_err = e
        except Exception as e:                        # network/timeout -> retry with backoff
            last_err = e
            time.sleep(backoff * (2 ** attempt))
    raise ScoringError(f"scoring failed after {retries + 1} attempts: {last_err}")
