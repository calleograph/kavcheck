"""Внешняя языковая модель (OpenAI-совместимый API): обезличивание, отправка, разбор ответа.

Единственное место, откуда данные уходят в модель. Свободный текст из сети (баннеры, вывод проверок) проходит mask() и повторную проверку;
ответ модели — только совет: ничего не запускает и не меняет уверенность находок."""
from __future__ import annotations

import ipaddress
import json
import re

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


def mask(text: str, names: tuple[str, ...] | list[str] = ()) -> str:
    """Убирает секреты и заменяет адреса и имена обозначениями. Бросает LlmError, если после очистки что-то осталось."""
    if not text:
        return ""
    out = scrub(str(text))
    for rx in _SECRETS:
        out = rx.sub("<секрет>", out)
    out = _URL_AUTH.sub(r"\1<секрет>@", out)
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


async def chat(cfg, system: str, user: str, *, transport: httpx.AsyncBaseTransport | None = None) -> str:
    if not (cfg.enabled and cfg.base_url and cfg.model):
        raise LlmError("Языковая модель не настроена (Администрирование → Pentest)")
    headers = {"Authorization": f"Bearer {cfg.api_key}"} if cfg.api_key else {}
    body = {"model": cfg.model, "temperature": 0.1, "max_tokens": 2000, "stream": False,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
    try:
        async with httpx.AsyncClient(timeout=cfg.timeout_s, verify=cfg.verify_tls, transport=transport, follow_redirects=False) as c:
            r = await c.post(f"{cfg.base_url}/chat/completions", json=body, headers=headers)
    except httpx.TimeoutException:
        raise LlmError(f"Модель не ответила за {cfg.timeout_s} с") from None
    except httpx.HTTPError as exc:
        raise LlmError(f"Нет связи с моделью: {type(exc).__name__}") from None
    if r.status_code != 200:                                                        # тело ответа не показываем: провайдер может повторить в нём ключ или запрос
        hint = {401: "ключ не принят", 403: "доступ запрещён", 404: "проверьте адрес API и название модели", 402: "на счёте нет средств", 429: "превышен лимит запросов"}.get(r.status_code, "")
        raise LlmError(f"Модель вернула ошибку HTTP {r.status_code}{f': {hint}' if hint else ''}")
    try:
        text = r.json()["choices"][0]["message"]["content"]
    except (ValueError, KeyError, IndexError, TypeError):
        raise LlmError("Ответ модели не в формате OpenAI chat/completions") from None
    if not isinstance(text, str) or not text.strip():
        raise LlmError("Модель вернула пустой ответ")
    return text.strip()[:20_000]


def parse_advice(text: str) -> dict:
    """JSON из ответа; если модель ответила обычным текстом — он становится пояснением, вывод «неясно»."""
    start, end = text.find("{"), text.rfind("}")
    try:
        data = json.loads(text[start:end + 1])
        assert isinstance(data, dict)
    except (ValueError, AssertionError):
        data = {"explanation": text}
    steps = lambda v: [str(x)[:600] for x in (v if isinstance(v, list) else [v] if v else [])][:8]
    verdict = data.get("verdict")
    return {"verdict": verdict if verdict in ("likely_false", "likely_real") else "unclear",
            "explanation": str(data.get("explanation") or "")[:4000], "how_to_check": steps(data.get("how_to_check")), "fix": steps(data.get("fix"))}
