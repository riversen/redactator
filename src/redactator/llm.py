"""Local LLM fallback for ambiguous tokens ("when in doubt").

Talks to a local OpenWebUI instance over its OpenAI-compatible chat-completions
endpoint, using the ``gpt-oss:20b`` model by default. Only the standard library
is used (``urllib``) so the package has no third-party dependencies.

The client is deliberately fail-soft: any connection error, timeout or malformed
response yields an empty classification and sets :attr:`last_error`, so the main
redaction flow continues on regex + config signal alone.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request

from .config import Config

# Categories the model may choose from; mapped onto our placeholder categories.
_ALLOWED = {
    "hostname", "username", "client", "domain", "ipv4", "ipv6", "mac",
    "email", "hash", "token", "password", "sid", "uuid", "ccard", "other", "none",
}
_MAP = {"other": "term", "email": "term"}

_SUGGEST_SYSTEM = (
    "You are helping an operator build a redaction config for penetration-test "
    "and IT/terminal logs. From the provided text, identify terms that identify a "
    "specific client organization, its people, or its internal systems, and that a "
    "regex-based redactor would likely MISS - for example: company/client names, "
    "product or project codenames, person or team names, bare (non-FQDN) internal "
    "hostnames, and distinctive internal domain labels. Do NOT include things a "
    "regex already handles well: IP addresses, e-mail addresses, MAC addresses, "
    "obvious hashes or tokens, or full dotted domain names. Only include terms that "
    "literally appear in the text. Respond with ONLY a JSON array; each element "
    "{\"term\": the exact substring, \"category\": one of client|hostname|username|"
    "domain|extra, \"reason\": short why}."
)

_SYSTEM = (
    "You are a redaction assistant for penetration-test reports and IT/terminal "
    "logs. For each token decide whether it is sensitive information that could "
    "identify a specific client or organization, or compromise security, and so "
    "must be redacted before the log is sent to a third-party cloud service. "
    "Treat as sensitive: internal hostnames/computer names, usernames, client or "
    "company names, internal domains, credential hashes, secrets/tokens. Treat as "
    "NOT sensitive: generic technical terms, product names, common software, "
    "public/well-known values, protocol names. Respond with ONLY a JSON array, no "
    "prose. Each element: {\"token\": str, \"sensitive\": bool, \"category\": one of "
    + ", ".join(sorted(_ALLOWED)) + "}."
)

_CANDIDATE_PATHS = [
    "{path}",
    "/api/chat/completions",
    "/v1/chat/completions",
    "/ollama/v1/chat/completions",
]


class LLMClient:
    def __init__(self, config: Config):
        self.cfg = config
        self.last_error: str | None = None
        self._working_url: str | None = None

    # -- public API --------------------------------------------------------
    def classify(self, items: list[dict]) -> dict[str, dict]:
        """Classify ``[{token, context}, ...]`` -> ``{token: {sensitive, category}}``."""
        if not items:
            return {}
        payload = self._build_payload(items)
        content = self._chat(payload)
        if content is None:
            return {}
        return self._parse(content)

    # -- internals ---------------------------------------------------------
    def _build_payload(self, items: list[dict]) -> dict:
        lines = []
        for it in items:
            ctx = (it.get("context") or "").replace("\n", " ")[:120]
            lines.append(f"- token: {it['token']!r}   context: {ctx!r}")
        user = (
            "Classify each token. Return a JSON array with one object per token, "
            "in the same order.\n\n" + "\n".join(lines)
        )
        return {
            "model": self.cfg.llm_model,
            "messages": [
                {"role": "system", "content": _SYSTEM},
                {"role": "user", "content": user},
            ],
            "temperature": 0,
            "stream": False,
        }

    def _urls(self):
        base = self.cfg.llm_url.rstrip("/")
        seen = set()
        for tmpl in _CANDIDATE_PATHS:
            path = tmpl.format(path=self.cfg.llm_path)
            url = base + path
            if url not in seen:
                seen.add(url)
                yield url

    def _chat(self, payload: dict) -> str | None:
        self.last_error = None  # reset so a prior failure cannot look current
        body = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.cfg.llm_api_key:
            headers["Authorization"] = f"Bearer {self.cfg.llm_api_key}"
        urls = [self._working_url] if self._working_url else list(self._urls())
        last_exc: Exception | None = None
        for url in urls:
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.cfg.llm_timeout) as resp:
                    raw = resp.read().decode("utf-8", "replace")
                data = json.loads(raw)
                content = self._extract_content(data)
                if content is not None:
                    self._working_url = url
                    return content
            except urllib.error.HTTPError as exc:  # noqa: PERF203
                last_exc = exc
                if exc.code in (404, 405):
                    continue  # try next candidate path
            except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
                last_exc = exc
                continue
        self.last_error = f"{type(last_exc).__name__}: {last_exc}" if last_exc else "no response"
        return None

    @staticmethod
    def _extract_content(data: dict) -> str | None:
        try:
            return data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            # Some Ollama-native responses use {"message": {"content": ...}}
            try:
                return data["message"]["content"]
            except (KeyError, TypeError):
                return None

    @staticmethod
    def _first_json_array(content: str):
        """Return the first well-formed JSON array in *content*, else None.

        Uses raw_decode from each '[' so trailing prose or extra brackets after
        the array do not invalidate it (a greedy ``\\[.*\\]`` would).
        """
        text = content.strip()
        fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.DOTALL)
        if fence:
            text = fence.group(1).strip()
        decoder = json.JSONDecoder()
        i = text.find("[")
        while i != -1:
            try:
                value, _ = decoder.raw_decode(text, i)
            except ValueError:
                i = text.find("[", i + 1)
                continue
            if isinstance(value, list):
                return value
            i = text.find("[", i + 1)
        return None

    def _parse(self, content: str) -> dict[str, dict]:
        arr = self._first_json_array(content)
        if arr is None:
            self.last_error = "no JSON array in model output"
            return {}
        out: dict[str, dict] = {}
        for el in arr:
            if not isinstance(el, dict) or "token" not in el:
                continue
            cat = str(el.get("category", "other")).lower()
            if cat not in _ALLOWED:
                cat = "term"
            sensitive = bool(el.get("sensitive", False)) and cat != "none"
            cat = _MAP.get(cat, cat)
            if cat == "none":
                cat = "term"
            out[str(el["token"])] = {"sensitive": sensitive, "category": cat}
        return out


    # -- term suggestion (interactive config building) --------------------
    def suggest_terms(self, chunks: list[str]) -> list[dict]:
        """Ask the model to propose redaction terms from text chunks.

        Returns a list of ``{term, category, reason}`` dicts (possibly with
        duplicates across chunks). Fail-soft: chunks that error are skipped and
        :attr:`last_error` is set.
        """
        out: list[dict] = []
        responded = False
        for chunk in chunks:
            payload = {
                "model": self.cfg.llm_model,
                "messages": [
                    {"role": "system", "content": _SUGGEST_SYSTEM},
                    {"role": "user", "content": "Extract terms from this text:\n\n" + chunk},
                ],
                "temperature": 0,
                "stream": False,
            }
            content = self._chat(payload)
            if content is None:
                if not responded:
                    break  # server unreachable - don't retry it for every chunk
                continue
            responded = True
            out.extend(self._extract_terms(content))
        return out

    @staticmethod
    def _extract_terms(content: str) -> list[dict]:
        arr = LLMClient._first_json_array(content)
        if arr is None:
            return []
        out: list[dict] = []
        for el in arr:
            if isinstance(el, dict) and el.get("term"):
                out.append({
                    "term": str(el["term"]),
                    "category": str(el.get("category", "extra")).lower(),
                    "reason": str(el.get("reason", "")),
                })
        return out
