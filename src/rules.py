"""Wbudowane reguly wykrywania podejrzanych konstrukcji skryptowych."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from errors import ConfigurationError
from models import Finding


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    title: str
    description: str
    severity: str
    languages: tuple[str, ...]
    pattern: re.Pattern[str]
    tags: tuple[str, ...]


def default_rules() -> tuple[Rule, ...]:
    """Zwraca deterministyczny zestaw regul prototypu."""

    flags = re.IGNORECASE | re.MULTILINE
    return (
        Rule(
            "PS-EXEC-001",
            "Dynamiczne wykonanie PowerShell",
            "Invoke-Expression lub jego alias moze uruchamiac tekst jako kod.",
            "high",
            ("powershell",),
            re.compile(r"\b(?:invoke-expression|iex)\b", flags),
            ("execution", "powershell"),
        ),
        Rule(
            "PS-NET-001",
            "Pobieranie danych przez PowerShell",
            "Skrypt zawiera konstrukcje typowe dla pobierania z sieci.",
            "high",
            ("powershell",),
            re.compile(
                r"\b(?:downloadstring|downloadfile|invoke-webrequest|invoke-restmethod|iwr|irm)\b"
                r"|\bnet\.webclient\b",
                flags,
            ),
            ("network", "powershell"),
        ),
        Rule(
            "PS-OBF-001",
            "Zakodowane polecenie PowerShell",
            "Parametr EncodedCommand jest czesto uzywany do ukrywania polecen.",
            "high",
            ("powershell",),
            re.compile(r"-(?:encodedcommand|enc)\b", flags),
            ("obfuscation", "powershell"),
        ),
        Rule(
            "JS-EXEC-001",
            "Dynamiczne wykonanie JavaScript",
            "eval lub konstruktor Function moze uruchamiac tekst jako kod.",
            "high",
            ("javascript",),
            re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\(", flags),
            ("execution", "javascript"),
        ),
        Rule(
            "JS-PROC-001",
            "Uruchamianie procesu z JavaScript",
            "Modul child_process umozliwia tworzenie procesow systemowych.",
            "high",
            ("javascript",),
            re.compile(r"\bchild_process\b|\b(?:exec|execSync|spawn|spawnSync)\s*\(", flags),
            ("execution", "javascript"),
        ),
        Rule(
            "JS-OBF-001",
            "Budowanie tekstu z kodow znakow",
            "String.fromCharCode bywa uzywane do ukrywania lancuchow.",
            "medium",
            ("javascript",),
            re.compile(r"\bString\.fromCharCode\s*\(", flags),
            ("obfuscation", "javascript"),
        ),
        Rule(
            "SH-NET-001",
            "Potok pobrania do powloki",
            "Dane pobierane z sieci sa kierowane do interpretera polecen.",
            "critical",
            ("bash",),
            re.compile(r"\b(?:curl|wget)\b[^\r\n|]{0,240}\|\s*(?:ba|z)?sh\b", flags),
            ("network", "execution", "bash"),
        ),
        Rule(
            "SH-NET-002",
            "Polaczenie przez pseudo-urzadzenie TCP",
            "Uzycie /dev/tcp moze oznaczac bezposrednia komunikacje sieciowa.",
            "high",
            ("bash",),
            re.compile(r"/dev/(?:tcp|udp)/", flags),
            ("network", "bash"),
        ),
        Rule(
            "GEN-PERS-001",
            "Mozliwy mechanizm utrwalania",
            "Wykryto odwolanie do harmonogramu, autostartu albo crona.",
            "medium",
            ("powershell", "javascript", "bash"),
            re.compile(r"\b(?:schtasks|register-scheduledtask|crontab)\b|currentversion[\\/]run\b", flags),
            ("persistence",),
        ),
        Rule(
            "GEN-CRED-001",
            "Mozliwy dostep do danych uwierzytelniajacych",
            "Wykryto nazwe narzedzia lub magazynu powiazanego z poswiadczeniami.",
            "high",
            ("powershell", "javascript", "bash"),
            re.compile(r"\b(?:mimikatz|lsass|credentialmanager|login\.keychain)\b", flags),
            ("credential-access",),
        ),
    )


def load_custom_rules(path: Path, reserved_ids: set[str]) -> tuple[Rule, ...]:
    """Wczytuje ograniczony zestaw regul literalnych bez wykonywania wyrazen uzytkownika."""
    try:
        if not path.is_file():
            raise ValueError("oczekiwano zwyklego pliku")
        with path.open("rb") as stream:
            raw = stream.read(65_537)
        if len(raw) > 65_536:
            raise ValueError("limit pliku to 64 KiB")
        entries = json.loads(raw.decode("utf-8-sig"))
        if not isinstance(entries, list) or len(entries) > 32:
            raise ValueError("oczekiwano tablicy maksymalnie 32 regul")
        rules = []
        seen = set(reserved_ids)
        for index, entry in enumerate(entries, start=1):
            if not isinstance(entry, dict) or set(entry) != {
                "id", "title", "description", "severity", "languages", "literal",
            }:
                raise ValueError(f"regula {index}: nieprawidlowy zestaw pol")
            if any(
                not isinstance(entry[key], str) or not 1 <= len(entry[key]) <= 256
                or not entry[key].isprintable() or not entry[key].strip()
                for key in ("id", "title", "description", "severity", "literal")
            ):
                raise ValueError(f"regula {index}: nieprawidlowa wartosc tekstowa")
            rule_id = entry["id"]
            if not re.fullmatch(r"CUSTOM-[A-Z0-9][A-Z0-9-]{0,39}", rule_id) or rule_id in seen:
                raise ValueError(f"regula {index}: nieprawidlowy lub powtorzony identyfikator")
            if entry["severity"] not in {"low", "medium", "high", "critical"}:
                raise ValueError(f"regula {index}: nieprawidlowa waznosc")
            languages = entry["languages"]
            if not isinstance(languages, list) or not 1 <= len(languages) <= 3 or any(
                language not in ("powershell", "javascript", "bash") for language in languages
            ):
                raise ValueError(f"regula {index}: nieprawidlowa lista jezykow")
            seen.add(rule_id)
            rules.append(Rule(
                rule_id, entry["title"], entry["description"], entry["severity"],
                tuple(languages), re.compile(re.escape(entry["literal"]), re.IGNORECASE),
                ("custom",),
            ))
        return tuple(rules)
    except (OSError, ValueError, RecursionError) as error:
        raise ConfigurationError(f"Nie mozna wczytac regul {path}: {error}") from error


def line_number(text: str, offset: int) -> int:
    """Przelicza indeks znaku na numer linii liczony od jednego."""

    return text.count("\n", 0, max(0, offset)) + 1


def excerpt_for(text: str, start: int, end: int, limit: int = 180) -> str:
    """Buduje jednowierszowy, ograniczony fragment dowodu detekcji."""

    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)
    excerpt = " ".join(text[line_start:line_end].strip().split())
    return excerpt if len(excerpt) <= limit else excerpt[: limit - 3] + "..."


def scan_suspicious(
    text: str,
    language: str,
    rules: tuple[Rule, ...] | None = None,
) -> tuple[Finding, ...]:
    """Dopasowuje reguly bez interpretowania lub wykonywania badanego kodu."""

    active_rules = rules if rules is not None else default_rules()
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for rule in active_rules:
        if language not in rule.languages:
            continue
        offset, match_line, previous_line = 0, 1, 0
        for match in rule.pattern.finditer(text):
            match_line += text.count("\n", offset, match.start())
            offset = match.start()
            if match_line == previous_line:
                continue
            previous_line = match_line
            key = (rule.rule_id, match_line)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    description=rule.description,
                    line=match_line,
                    excerpt=excerpt_for(text, match.start(), match.end()),
                    tags=rule.tags,
                )
            )
    return tuple(sorted(findings, key=lambda item: (item.line, item.rule_id)))
