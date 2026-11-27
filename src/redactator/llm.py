"""Local LLM fallback for ambiguous tokens ("when in doubt").

Talks to a local OpenWebUI instance over its OpenAI-compatible chat-completions
endpoint, using the ``gpt-oss:20b`` model by default. Only the standard library
is used (``urllib``) so the package has no third-party dependencies.

The client is deliberately fail-soft: any connection error, timeout or malformed
response yields an empty classification and sets :attr:`last_error`, so the main
redaction flow continues on regex + config signal alone.
"""
from __future__ import annotations

import http.client
import json
import re
import socket
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from .config import Config
from .constants import LLM_CHUNK_OVERLAP, LLM_MIN_CHUNK_CHARS

# Categories the model may choose from; mapped onto our placeholder categories.
_ALLOWED = {
    "hostname", "username", "client", "person", "domain", "ipv4", "ipv6", "mac",
    "email", "phone", "hash", "token", "password", "sid", "uuid", "ccard", "other", "none",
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
    "{\"term\": the exact substring, \"category\": one of client|person|hostname|"
    "username|domain|extra, \"reason\": short why}. Use person for people's names "
    "and client for organisation names and their abbreviations."
)

_SYSTEM = (
    "You are a redaction assistant for penetration-test reports and IT/terminal "
    "logs. For each token decide whether it is sensitive information that could "
    "identify a specific client or organization, or compromise security, and so "
    "must be redacted before the log is sent to a third-party cloud service. "
    "Treat as sensitive: internal hostnames/computer names, usernames, client or "
    "company names, people's names, internal domains, credential hashes, "
    "secrets/tokens. Treat as "
    "NOT sensitive: generic technical terms, product names, common software, "
    "public/well-known values, protocol names. Respond with ONLY a JSON array, no "
    "prose. Each element: {\"token\": str, \"sensitive\": bool, \"category\": one of "
    + ", ".join(sorted(_ALLOWED)) + "}."
)

_PRODUCT_SYSTEM = (
    "You review ONE candidate term that a redaction tool proposes to hide in a "
    "penetration-test document. Decide whether the term is the name of a "
    "commercial or open-source product, cloud service or platform that a "
    "third-party vendor sells or publishes (for example: Rubrik, PureStorage "
    "Flash Array, Microsoft Azure, SmarTeam, Meraki MX, Aveva Historian). "
    "Answer product=false for: abbreviations or acronyms, names of sites, "
    "facilities, offices, regions, teams, departments, internal systems, "
    "toolkits, projects or networks, anything naming the client or another "
    "organisation in the engagement, and anything you are not sure about. If "
    "product=true you must name the vendor. Respond with ONLY a JSON object: "
    "{\"product\": true|false, \"vendor\": \"<company that makes it, or empty>\"}."
)
# Short all-caps tokens (QTD, QPS, XRT) are almost always internal names.
_ACRONYM = re.compile(r"[A-Z0-9&\-]{2,6}")

_CANDIDATE_PATHS = [
    "{path}",
    "/api/chat/completions",
    "/v1/chat/completions",
    "/ollama/v1/chat/completions",
]


def is_plaintext_remote(url: str) -> bool:
    """True when *url* would send text unencrypted to another machine."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    local = host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".localhost")
    return parts.scheme == "http" and not local


def describe_error(exc: BaseException, url: str, timeout: float) -> str:
    """Turn a urllib failure into a message that says what to check."""
    parts = urlsplit(url)
    root = f"{parts.scheme}://{parts.netloc}"
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code in (401, 403):
            return (f"HTTP {exc.code} from {url}: authentication failed - set OPENWEBUI_API_KEY "
                    "(Open WebUI: Settings > Account > API keys) or llm.api_key in the config")
        body = ""
        try:
            body = exc.read(300).decode("utf-8", "replace").strip()
        except Exception:  # noqa: BLE001 - best effort only
            pass
        return f"HTTP {exc.code} from {url}" + (f": {body}" if body else "")
    reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(reason, http.client.RemoteDisconnected):
        return (f"{root} closed the connection without replying - check the URL or SSH tunnel "
                f"reaches Open WebUI itself (curl -s {root}/health) and that the model loads "
                f"within {timeout:g}s (--timeout)")
    if isinstance(reason, ConnectionRefusedError):
        return f"nothing is listening at {root} - is the server or SSH tunnel up?"
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return (f"no reply from {url} within {timeout:g}s - large models can be slow to "
                "load; raise --timeout")
    if isinstance(reason, socket.gaierror):
        return f"cannot resolve the host in {root}"
    if isinstance(reason, ConnectionResetError):
        return f"{root} reset the connection - check the URL, proxy or tunnel"
    if isinstance(exc, ValueError):
        return f"{url} did not return JSON - is this the Open WebUI API URL?"
    return f"{type(exc).__name__}: {exc}"


_EFFORTS = {"low", "medium", "high", "none"}


def _is_timeout(exc: BaseException) -> bool:
    return isinstance(exc, (TimeoutError, socket.timeout)) or \
        isinstance(getattr(exc, "reason", None), (TimeoutError, socket.timeout))


def _with_reasoning(payload: dict, effort: str | None, model: str) -> dict:
    """Ask for a reasoning level: the OpenAI-style field (Ollama maps it to
    'think'), plus gpt-oss's own 'Reasoning: <level>' system line in case a
    proxy in between drops unknown fields."""
    if not effort or effort not in _EFFORTS:
        return payload
    payload["reasoning_effort"] = effort
    if model.lower().startswith("gpt-oss") and effort != "none":
        msgs = payload.get("messages") or []
        if msgs and msgs[0].get("role") == "system":
            msgs[0] = {**msgs[0], "content": f"Reasoning: {effort}\n\n" + msgs[0]["content"]}
        else:
            msgs.insert(0, {"role": "system", "content": f"Reasoning: {effort}"})
    return payload


_CLOUD_SUFFIX = re.compile(r"(?:[:-]cloud)(?:$|[:@])", re.I)


def classify_model_entry(entry: dict) -> tuple[bool, str]:
    """(is_local, why) for one entry of Open WebUI's /api/models list.

    Local means served by an Ollama connection that Open WebUI marks local and
    that is not one of Ollama's own cloud-hosted models. Anything else (an
    OpenAI-compatible connection such as the Gemini API, a pipe/function, an
    Ollama ':cloud' model) counts as remote.
    """
    mid = str(entry.get("id", ""))
    owned = entry.get("owned_by")
    conn = entry.get("connection_type")
    oll = entry.get("ollama") if isinstance(entry.get("ollama"), dict) else {}
    if _CLOUD_SUFFIX.search(mid) or oll.get("remote_host") or oll.get("remote_model"):
        return False, f"{mid} is an Ollama cloud model (runs on ollama.com)"
    if entry.get("pipe"):
        return False, f"{mid} is an Open WebUI pipe/function; its destination is unknown"
    if owned == "ollama" and conn in (None, "local"):
        return True, f"{mid} is served by a local Ollama connection"
    if conn == "local":
        return True, f"{mid} is on a connection the admin marked local"
    return False, (f"{mid} comes from a remote connection (owned_by={owned!r}, "
                   f"connection_type={conn!r})")


class LLMClient:
    def __init__(self, config: Config):
        self.cfg = config
        self.last_error: str | None = None
        self._working_url: str | None = None
        self._local_checked: tuple[bool, str] | None = None

    # -- local-only guard --------------------------------------------------
    def _get_json(self, url: str, timeout: float = 15):
        headers = {}
        if self.cfg.llm_api_key:
            headers["Authorization"] = f"Bearer {self.cfg.llm_api_key}"
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))

    def verify_local(self) -> tuple[bool, str]:
        """Confirm the configured model runs locally before sending client text.

        Asks Open WebUI's /api/models (refreshing once if the model is not
        listed); for a plain Ollama URL, asks /api/tags. Cached per client.
        """
        if self._local_checked is not None:
            return self._local_checked
        base = self.cfg.llm_url.rstrip("/")
        model = self.cfg.llm_model
        result: tuple[bool, str] | None = None
        try:
            for suffix in ("/api/models", "/api/models?refresh=true"):
                data = self._get_json(base + suffix)
                entries = data.get("data") if isinstance(data, dict) else None
                if not isinstance(entries, list):
                    break
                hit = next((e for e in entries if isinstance(e, dict) and e.get("id") == model), None)
                if hit is not None:
                    result = classify_model_entry(hit)
                    break
                result = (False, f"{model} is not offered by {base} (check the exact model id)")
        except urllib.error.HTTPError as exc:
            if exc.code not in (404, 405):
                result = (False, describe_error(exc, base + "/api/models", 15))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            result = (False, describe_error(exc, base + "/api/models", 15))
        if result is None:  # not Open WebUI: try a plain Ollama server
            try:
                tags = self._get_json(base + "/api/tags")
                names = {m.get("name") or m.get("model") for m in tags.get("models", [])}
                if model in names and not _CLOUD_SUFFIX.search(model):
                    result = (True, f"{model} is a model on the Ollama server at {base}")
                else:
                    result = (False, f"{model} is not a local model on {base}")
            except (urllib.error.URLError, TimeoutError, OSError, ValueError, AttributeError):
                result = (False, f"cannot tell whether {model} at {base} is local")
        self._local_checked = result
        return result

    def _ensure_local(self) -> str | None:
        """None when OK to send; otherwise the reason for refusing."""
        if self.cfg.llm_allow_remote:
            return None
        ok, why = self.verify_local()
        if ok:
            return None
        return (f"refused to send client text: {why}. Use a local model, or set "
                "llm.allow_remote / --llm-allow-remote if you really mean it")

    # -- public API --------------------------------------------------------
    def classify(self, items: list[dict], progress=None) -> dict[str, dict]:
        """Classify ``[{token, context}, ...]`` -> ``{token: {sensitive, category}}``.

        Items go in batches of ``llm.batch_size``; a batch that times out is
        halved and retried. Fail-soft: tokens in failed batches are absent
        from the result and :attr:`last_error` keeps the last failure.
        """
        size = max(1, self.cfg.llm_batch_size)
        queue = [items[i:i + size] for i in range(0, len(items), size)]
        out: dict[str, dict] = {}
        error, responded, done = None, False, 0
        while queue:
            batch = queue.pop(0)
            t0 = time.monotonic()
            content = self._chat(self._build_payload(batch))
            if content is None:
                if self.last_timeout and len(batch) > 1:
                    half = len(batch) // 2
                    queue[:0] = [batch[:half], batch[half:]]
                    continue
                error = self.last_error
                if not responded and not self.last_timeout:
                    break   # server unreachable or refused: the rest would fail too
                done += len(batch)
                continue
            responded = True
            out.update(self._parse(content))
            done += len(batch)
            if progress:
                progress(done, len(items), time.monotonic() - t0)
        self.last_error = error
        return out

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
        self.last_timeout = False
        refusal = self._ensure_local()
        if refusal:
            self.last_error = refusal
            return None
        payload = _with_reasoning(dict(payload), self.cfg.llm_reasoning, self.cfg.llm_model)
        body = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.cfg.llm_api_key:
            headers["Authorization"] = f"Bearer {self.cfg.llm_api_key}"
        urls = [self._working_url] if self._working_url else list(self._urls())
        last_exc: Exception | None = None
        last_url = urls[0] if urls else self.cfg.llm_url
        for url in urls:
            last_url = url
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
                    continue  # wrong path: try the next candidate
                break         # auth / server error: other paths will not help
            except ValueError as exc:
                last_exc = exc
                continue      # not JSON (e.g. a web page): try the next path
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_exc = exc
                break         # connection-level: same host, same result
        if last_exc is None:
            self.last_error = "no response"
        else:
            self.last_timeout = _is_timeout(last_exc)
            self.last_error = f"{type(last_exc).__name__}: " + describe_error(
                last_exc, last_url, self.cfg.llm_timeout)
        return None

    def check(self) -> tuple[bool, str]:
        """Send a tiny request; return (ok, human-readable detail)."""
        t0 = time.monotonic()
        content = self._chat({
            "model": self.cfg.llm_model,
            "messages": [{"role": "user", "content": "Reply with the single word: ok"}],
            "temperature": 0,
            "stream": False,
        })
        if content is None:
            return False, self.last_error or "no response"
        dt = time.monotonic() - t0
        where = (self._local_checked or (None, "remote allowed"))[1]
        return True, (f"{self._working_url} answered in {dt:.1f}s "
                      f"(model {self.cfg.llm_model}): {content.strip()[:60]!r}; {where}")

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


    # -- product second pass --------------------------------------------
    def flag_products(self, items: list[dict]) -> dict[str, str]:
        """Terms judged to be third-party product names -> their vendor.

        One request per term, so a verdict does not depend on what else was
        suggested in this run. Conservative: abbreviations are never flagged,
        and a "product" verdict without a vendor is ignored. Fail-soft: stops
        at the first failed request (see :attr:`last_error`).
        """
        out: dict[str, str] = {}
        for it in items:
            term = it["term"]
            if _ACRONYM.fullmatch(term):
                continue
            content = self._chat({
                "model": self.cfg.llm_model,
                "messages": [
                    {"role": "system", "content": _PRODUCT_SYSTEM},
                    {"role": "user", "content": (
                        f"Term: {term!r}\nSuggested as: {it.get('category', '')}\n"
                        f"Context: {(it.get('context') or '')[:160]!r}")},
                ],
                "temperature": 0,
                "stream": False,
            })
            if content is None:
                break
            obj = self._first_json_object(content)
            if not obj or obj.get("product") is not True:
                continue
            vendor = str(obj.get("vendor") or "").strip()
            if vendor and vendor.casefold() not in {"unknown", "n/a", "none", "-"}:
                out[term] = vendor
        return out

    @staticmethod
    def _first_json_object(content: str) -> dict | None:
        text = content.strip()
        fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.DOTALL)
        if fence:
            text = fence.group(1).strip()
        decoder = json.JSONDecoder()
        i = text.find("{")
        while i != -1:
            try:
                value, _ = decoder.raw_decode(text, i)
            except ValueError:
                i = text.find("{", i + 1)
                continue
            if isinstance(value, dict):
                return value
            i = text.find("{", i + 1)
        return None

    # -- term suggestion (interactive config building) --------------------
    def suggest_terms(self, chunks: list[str], progress=None) -> list[dict]:
        """Ask the model to propose redaction terms from text chunks.

        Returns a list of ``{term, category, reason}`` dicts (possibly with
        duplicates across chunks). A chunk that times out is split in half and
        both halves are retried, down to ``LLM_MIN_CHUNK_CHARS``. Fail-soft:
        chunks that still fail are skipped and :attr:`last_error` is set.
        *progress(index, total, chars, secs, n_terms, status)* is called per
        request.
        """
        from .suggest import _chunk   # lazy: suggest imports this module's users

        out: list[dict] = []
        responded = False
        error = None
        queue = list(chunks)
        n = 0
        limit = None     # learned from timeouts: later chunks start at this size
        while queue:
            chunk = queue.pop(0)
            if limit and len(chunk) > limit:
                pieces = _chunk(chunk, limit, overlap=LLM_CHUNK_OVERLAP // 2)
                if len(pieces) > 1:
                    queue[:0] = pieces
                    continue
            n += 1
            payload = {
                "model": self.cfg.llm_model,
                "messages": [
                    {"role": "system", "content": _SUGGEST_SYSTEM},
                    {"role": "user", "content": "Extract terms from this text:\n\n" + chunk},
                ],
                "temperature": 0,
                "stream": False,
            }
            t0 = time.monotonic()
            content = self._chat(payload)
            secs = time.monotonic() - t0
            total = n + len(queue)
            if content is None:
                if self.last_timeout and len(chunk) >= 2 * LLM_MIN_CHUNK_CHARS:
                    limit = len(chunk) // 2 + 1
                    halves = _chunk(chunk, limit, overlap=LLM_CHUNK_OVERLAP // 2)
                    if len(halves) > 1:
                        queue[:0] = halves
                        if progress:
                            progress(n, n + len(queue), len(chunk), secs, 0, "timeout, splitting")
                        continue
                error = self.last_error
                if progress:
                    progress(n, total, len(chunk), secs, 0, "failed")
                if not responded and not self.last_timeout:
                    break  # server unreachable - don't retry it for every chunk
                continue
            responded = True
            terms = self._extract_terms(content)
            out.extend(terms)
            if progress:
                progress(n, total, len(chunk), secs, len(terms), "ok")
        self.last_error = error if not out else (error and f"some chunks failed ({error})")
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
