"""Внешняя языковая модель (OpenAI-совместимый API): обезличивание, отправка, разбор ответа.

Единственное место, откуда данные уходят в модель. Свободный текст из сети (баннеры, вывод проверок) проходит mask() и повторную проверку;
ответ модели — только совет: ничего не запускает и не меняет уверенность находок."""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field

import httpx

from .logging_setup import scrub


class LlmError(Exception):
    """Текст пригоден для показа пользователю."""


_SECRETS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S),
    re.compile(r"(?i)\b(?:set-)?cookie\s*:[^\r\n]*"),
    re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)\b(?:api[_-]?key|access[_-]?key|session(?:id)?|sid|key)\s*[=:]\s*[^\s,;&\"']+"),
    re.compile(r"\b(?=[A-Za-z0-9_+/=-]*\d)[A-Za-z0-9_+/=-]{32,}"),                 # длинные ключи и хэши
)
_URL_AUTH = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s@\"']+@")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_MAC = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d]|\.\d)")
_IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])")
_FQDN = re.compile(r"(?i)(?<![\w.-])(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?\.)+[a-z]{2,}(?![\w-])")
_NB = re.compile(r"(?i)\b(domain|workgroup|host(?:name)?|computer(?: name)?|server name)(\s*[:=]\s*)(?!<)[^\s,;)]+")


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def hide_secrets(text: str) -> str:
    """Пароли, ключи, cookie и длинные токены. Адреса и имена остаются."""
    out = scrub(str(text))
    for rx in _SECRETS:
        out = rx.sub("<секрет>", out)
    return _URL_AUTH.sub(r"\1<секрет>@", out)


def mask(text: str, names: tuple[str, ...] | list[str] = ()) -> str:
    """Убирает секреты и заменяет адреса и имена обозначениями. Бросает LlmError, если после очистки что-то осталось."""
    if not text:
        return ""
    out = hide_secrets(text)
    seen: dict[str, str] = {}

    def alias(kind: str, value: str) -> str:
        key = f"{kind}:{value.lower()}"
        if key not in seen:
            seen[key] = f"<{kind}-{sum(1 for k in seen if k.startswith(kind + ':')) + 1}>"
        return seen[key]

    out = _EMAIL.sub(lambda m: alias("почта", m[0]), out)
    out = _MAC.sub(lambda m: alias("mac", m[0]), out)
    out = _IPV4.sub(lambda m: alias("ip", m[0]) if _is_ip(m[0]) else m[0], out)
    out = _IPV6.sub(lambda m: alias("ip", m[0]) if _is_ip(m[0]) else m[0], out)
    for name in sorted({n for full in names if full for n in (full, full.split(".")[0]) if len(n) >= 3 and not _is_ip(n)}, key=len, reverse=True):
        out = re.sub(rf"(?i)(?<![\w-]){re.escape(name)}(?![\w-])", lambda m: alias("узел", m[0]), out)
    out = _FQDN.sub(lambda m: alias("узел", m[0]), out)
    out = _NB.sub(r"\1\2<имя>", out)
    if "PRIVATE KEY-----" in out or any(_is_ip(m) for m in _IPV4.findall(out) + _IPV6.findall(out)):
        raise LlmError("Обезличивание не прошло проверку: запрос не отправлен")
    return out


@dataclass
class Conn:
    base_url: str
    model: str
    type: str = "openai_compatible"
    api_key: str = ""
    headers: dict = field(default_factory=dict)
    temperature: float = 0.1
    send_temperature: bool = True
    supports_system: bool = True
    max_tokens: int = 2000
    timeout_s: int = 120
    verify_tls: bool = True


async def chat(cfg: Conn, system: str, user: str, *, transport: httpx.AsyncBaseTransport | None = None) -> str:
    anthropic = cfg.type == "anthropic"
    system_message = cfg.supports_system and not anthropic
    messages = [{"role": "system", "content": system}, {"role": "user", "content": user}] if system_message else [{"role": "user", "content": user if anthropic else f"{system}\n\n{user}"}]
    body: dict = {"model": cfg.model, "messages": messages, "max_tokens": cfg.max_tokens}
    if cfg.send_temperature:
        body["temperature"] = cfg.temperature
    if anthropic:
        body["system"] = system
        headers = {"x-api-key": cfg.api_key, "anthropic-version": "2023-06-01", **cfg.headers}
    else:
        body["stream"] = False
        headers = {**({"Authorization": f"Bearer {cfg.api_key}"} if cfg.api_key else {}), **cfg.headers}
        if cfg.type == "openai":                                                   # новые модели OpenAI не принимают max_tokens
            body["max_completion_tokens"] = body.pop("max_tokens")
    try:
        async with httpx.AsyncClient(timeout=cfg.timeout_s, verify=cfg.verify_tls, transport=transport, follow_redirects=False) as c:
            r = await c.post(f"{cfg.base_url}/{'messages' if anthropic else 'chat/completions'}", json=body, headers=headers)
    except httpx.TimeoutException:
        raise LlmError(f"Модель не ответила за {cfg.timeout_s} с") from None
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        raise LlmError(f"Нет связи с моделью: {type(exc).__name__}") from None
    if r.status_code != 200:                                                        # тело ответа не показываем: провайдер может повторить в нём ключ или запрос
        hint = {401: "ключ не принят", 403: "доступ запрещён", 404: "проверьте адрес API и название модели", 402: "на счёте нет средств", 429: "превышен лимит запросов"}.get(r.status_code, "")
        raise LlmError(f"Модель вернула ошибку HTTP {r.status_code}{f': {hint}' if hint else ''}")
    try:
        data = r.json()
        text = "".join(b.get("text", "") for b in data["content"] if b.get("type") == "text") if anthropic else data["choices"][0]["message"]["content"]
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        raise LlmError("Ответ модели в неожиданном формате: проверьте тип подключения") from None
    text = re.sub(r"(?s)<think>.*?(</think>|\Z)", "", text or "").strip()              # рассуждения локальных моделей
    if not text:
        raise LlmError("Модель вернула пустой ответ (возможно, весь предел ушёл на рассуждения — увеличьте его в подключении)")
    return text[:20_000]


def parse_json(text: str) -> dict:
    """Первый-последний объект JSON из ответа (в том числе внутри ```); не получилось — пустой словарь."""
    start, end = text.find("{"), text.rfind("}")
    try:
        data = json.loads(text[start:end + 1])
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def parse_advice(text: str) -> dict:
    """JSON из ответа; если модель ответила обычным текстом — он становится пояснением, вывод «неясно»."""
    data = parse_json(text) or {"explanation": text}
    steps = lambda v: [str(x)[:600] for x in (v if isinstance(v, list) else [v] if v else [])][:8]
    verdict = data.get("verdict")
    return {"verdict": verdict if verdict in ("likely_false", "likely_real") else "unclear",
            "explanation": str(data.get("explanation") or "")[:4000], "how_to_check": steps(data.get("how_to_check")), "fix": steps(data.get("fix"))}
