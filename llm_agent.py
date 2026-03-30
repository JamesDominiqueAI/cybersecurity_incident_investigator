import asyncio
import json
import os
import re
from typing import Any

from guardrails import MAX_PROMPT_CHARS, clamp_text


JSON_MODE_INSTRUCTION = (
    "Return only valid json. "
    "Your final answer must be a single json object with no markdown, no prose, and no code fences."
)


class JSONLLMClient:
    """Small helper for JSON-only LLM interactions with graceful fallback."""

    def __init__(self, model_name: str = "gpt-4o-mini"):
        self.model_name = model_name
        self.api_key = os.getenv("OPENAI_API_KEY")
        self._client = None
        self._import_error = None

        if not self.api_key or self.api_key == "your_openai_api_key_here":
            return

        try:
            from openai import OpenAI

            self._client = OpenAI(api_key=self.api_key)
        except Exception as exc:  # pragma: no cover - defensive import handling
            self._import_error = exc

    @property
    def available(self) -> bool:
        return self._client is not None

    async def complete_json(self, system_prompt: str, user_prompt: str) -> Any:
        if not self.available:
            raise RuntimeError("LLM client unavailable")

        system_prompt = self._ensure_json_mode_prompt(system_prompt, role="system")
        user_prompt = self._ensure_json_mode_prompt(user_prompt, role="user")
        return await asyncio.to_thread(
            self._complete_json_sync,
            clamp_text(system_prompt, MAX_PROMPT_CHARS),
            clamp_text(user_prompt, MAX_PROMPT_CHARS),
        )

    def _complete_json_sync(self, system_prompt: str, user_prompt: str) -> Any:
        response = self._client.chat.completions.create(
            model=self.model_name,
            temperature=0.2,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            response_format={"type": "json_object"},
        )

        content = response.choices[0].message.content or ""
        return self._extract_json(content)

    def _extract_json(self, content: str) -> Any:
        if not content:
            raise ValueError("LLM returned empty content")

        try:
            return json.loads(content)
        except json.JSONDecodeError:
            match = re.search(r"```json\s*(.*?)\s*```", content, re.DOTALL)
            if match:
                return json.loads(match.group(1))

            start_obj = content.find("{")
            start_arr = content.find("[")
            starts = [idx for idx in [start_obj, start_arr] if idx != -1]
            if not starts:
                raise

            start = min(starts)
            snippet = content[start:].strip()
            return json.loads(snippet)

    def _ensure_json_mode_prompt(self, prompt: str, role: str) -> str:
        text = str(prompt or "").strip()
        if "json" not in text.lower():
            prefix = f"{JSON_MODE_INSTRUCTION}\n\n"
            if role == "user":
                prefix += "Respond in json exactly matching the requested schema.\n\n"
            text = prefix + text
        return text
