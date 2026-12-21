"""A language model on this machine, asked by a UOL program.

The specification wanted language primitives "without an external library";
version 1.1 says how that can hold without a hosted service: a model is local
and declared like a node (`model m = local("http://127.0.0.1:11434")`), and
`ask(m, prompt)` sends the prompt to it. The endpoint speaks the OpenAI-style
chat completions API (`POST /v1/chat/completions`), which Ollama, llama.cpp's
server, vLLM and LM Studio all serve. Nothing here talks to a model elsewhere:
the address must be this machine, and redirects are refused.

The answer is the model's text, marked `untrusted`: a program reads it, and
the compiler keeps `ask` out of sign programs, so a model's answer never
decides what is signed or where money goes.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import urllib.error
import urllib.request
from urllib.parse import urlsplit

import uol_rpc

MAX_PROMPT = 64 * 1024
MAX_TOKENS = 4096
MAX_ANSWER = 256 * 1024


def _err(code: str, msg: str) -> ValueError:
    return ValueError("%s: %s" % (code, msg))


def loopback(url: str) -> bool:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or parts.username or parts.password:
        return False
    host = (parts.hostname or "").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _number(opts: dict, name: str, default, low, high, kind=int):
    v = opts.get(name, default)
    if isinstance(v, bool) or not isinstance(v, (int, float)) or (kind is int and not isinstance(v, int)) \
            or not low <= v <= high:
        raise _err("UOL-MODEL-003", "\"%s\" is a number from %s to %s" % (name, low, high))
    return v


def ask(url: str, prompt: str, opts: dict | None = None) -> dict:
    opts = opts or {}
    if not loopback(url):
        raise _err("UOL-MODEL-001", "%s is not this machine; a model runs locally" % url)
    uol_rpc.check_url(url)
    if not isinstance(prompt, str) or not prompt.strip():
        raise _err("UOL-MODEL-003", "the prompt is text, and not empty")
    if len(prompt.encode()) > MAX_PROMPT:
        raise _err("UOL-MODEL-003", "the prompt is %d bytes, at most %d" % (len(prompt.encode()), MAX_PROMPT))
    name = opts.get("model", "local")
    system = opts.get("system")
    if not isinstance(name, str) or not 1 <= len(name) <= 128:
        raise _err("UOL-MODEL-003", "\"model\" names the model to use, 1 to 128 characters")
    if system is not None and (not isinstance(system, str) or len(system.encode()) > MAX_PROMPT):
        raise _err("UOL-MODEL-003", "\"system\" is text, at most %d bytes" % MAX_PROMPT)
    tokens = _number(opts, "max_tokens", 512, 1, MAX_TOKENS)
    temperature = _number(opts, "temperature", 0, 0, 2, float)
    timeout = _number(opts, "timeout", 120, 1, 600, float)
    messages = ([{"role": "system", "content": system}] if system else []) + [{"role": "user", "content": prompt}]
    body = json.dumps({"model": name, "messages": messages, "max_tokens": tokens, "temperature": temperature,
                       "stream": False}).encode()
    req = urllib.request.Request(url.rstrip("/") + "/v1/chat/completions", data=body,
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with uol_rpc._OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_ANSWER + 1)
    except (urllib.error.URLError, OSError) as exc:
        raise _err("UOL-MODEL-004", "the model at %s did not answer (%s)" % (url, exc)) from None
    if len(raw) > MAX_ANSWER:
        raise _err("UOL-MODEL-004", "the model's answer is larger than %d bytes" % MAX_ANSWER)
    try:
        answer = json.loads(raw)
        choice = answer["choices"][0]
        text = choice["message"]["content"]
    except (ValueError, KeyError, IndexError, TypeError):
        raise _err("UOL-MODEL-004", "the answer is not a chat completion (choices[0].message.content)") from None
    if not isinstance(text, str):
        raise _err("UOL-MODEL-004", "the answer's content is not text")
    usage = answer.get("usage") if isinstance(answer.get("usage"), dict) else {}
    return {"text": text, "served_by": str(answer.get("model") or name)[:128], "finish": choice.get("finish_reason"),
            "tokens": {k: usage[k] for k in ("prompt_tokens", "completion_tokens") if isinstance(usage.get(k), int)},
            "untrusted": True, "local": True}


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()
