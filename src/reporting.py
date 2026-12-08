"""Raport terminalowy oraz deterministyczne JSON i PDF bez zaleznosci runtime."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import unicodedata
from collections import Counter
from pathlib import Path
from typing import Any

from errors import ReportError
from models import AnalysisResult, to_primitive
from sanitization import defang_data, defang_observable, defang_text

CONNECTION_LABELS = {
    "confirmed": "TAK - zarejestrowano zdarzenie polaczenia",
    "request-observed": "ZADANIE URL - brak dowodu poprawnej odpowiedzi",
    "blocked": "ZABLOKOWANA PROBA - nie potwierdza nawiazania polaczenia",
    "allowed": "DOZWOLONA PROBA - brak dowodu nawiazania polaczenia",
    "dns-only": "TYLKO DNS - nie potwierdza polaczenia",
    "host-only": "TYLKO HOST URL - nie potwierdza uzycia pelnego URL",
    "mentioned-only": "TYLKO WZMIANKA - brak dowodu polaczenia",
    "not-observed": "NIE WYKRYTO - brak dowodu w sprawdzonych danych",
    "not-checked": "NIE SPRAWDZONO - brak odpowiednich zdarzen sieciowych",
}

# Standard Helvetica advance widths for printable ASCII, in 1/1000 em.
HELVETICA_WIDTHS = (
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
    1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
    333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
    556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
)


def history_report_lines(result: AnalysisResult) -> list[str]:
    """Wspolna prezentacja dowodow i ograniczen dla terminala oraz PDF."""
    lines = [f"SPRAWDZENIE POLACZEN ({len(result.connection_checks)})"]
    for check in result.connection_checks:
        value = defang_observable(check.ioc_kind, check.ioc_value)
        detail = CONNECTION_LABELS.get(check.status, "NIEZNANY STATUS")
        lines.append(f"  {value}: {detail}; liczba wpisow: {check.match_count}")
        if check.evidence_types:
            lines.append(f"    Rodzaje dowodow: {', '.join(check.evidence_types)}")
    if not result.connection_checks:
        lines.append("  Brak IOC do sprawdzenia")
    lines.extend(("", f"DOWODY DOPASOWAN ({len(result.connection_matches)})"))
    for match in result.connection_matches:
        lines.append(
            f"  {defang_observable(match.ioc_kind, match.ioc_value)} @ "
            f"{match.timestamp or 'brak czasu'} [{match.event_type}]"
        )
        lines.append(f"    Log: {match.log_source}")
        attribution = "ZGODNY PROCES (host + ProcessGuid)" if match.script_related else "NIE USTALONO"
        lines.append(f"    Zwiazek z wywolaniem badanego skryptu: {attribution}")
    if not result.connection_matches:
        lines.append("  Brak")
    execution = result.execution_check
    labels = {
        "confirmed": "TAK - zarejestrowano wywolanie skryptu",
        "not-observed": "NIE WYKRYTO - brak dowodu w zdarzeniach uruchomienia",
        "not-checked": "NIE SPRAWDZONO - brak odpowiednich zdarzen uruchomienia",
    }
    lines.extend(("", "CZY SKRYPT BYL URUCHAMIANY", f"  {labels.get(execution.status, 'NIEZNANY STATUS')}"))
    for match in execution.matches:
        lines.append(f"  {match.timestamp or 'brak czasu'} | {match.identity} | {match.log_source}")
        lines.append(f"    {match.detail}")
    lines.extend(("", "ZRODLA HISTORII"))
    for source in result.history_sources:
        lines.append(
            f"  {source.name}: {source.status}; zdarzenia sieciowe: {source.network_event_count}; "
            f"utworzenia procesu: {source.execution_event_count}. {source.detail}"
        )
    if not result.history_sources:
        lines.append("  Nie podano logow ani --system-history")
    lines.extend((
        "", "Brak dowodu nie oznacza, ze zdarzenia nigdy nie bylo.",
        "Zdarzenie polaczenia nie dowodzi udanej odpowiedzi serwera.",
        "Wywolanie skryptu nie dowodzi wykonania wszystkich jego instrukcji.",
    ))
    return lines


def safe_component(value: str) -> str:
    """Ogranicza nazwe elementu sciezki do przenosnego, bezpiecznego podzbioru."""

    normalized = unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode("ascii")
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", normalized).strip(".-")
    return cleaned[:80] or "analysis"


def report_payload(result: AnalysisResult) -> dict[str, Any]:
    """Dodaje podsumowanie do pelnego, serializowalnego wyniku analizy."""

    payload = to_primitive(result)
    for item in payload["iocs"]:
        item["value"] = defang_observable(item["kind"], item["value"])
    for item in payload["connection_checks"]:
        item["ioc_value"] = defang_observable(item["ioc_kind"], item["ioc_value"])
    for item in payload["connection_matches"]:
        item["ioc_value"] = defang_observable(item["ioc_kind"], item["ioc_value"])
    payload = defang_data(payload)
    payload["summary"] = {
        "finding_count": len(result.findings),
        "high_or_critical_count": sum(
            finding.severity in {"high", "critical"} for finding in result.findings
        ),
        "obfuscation_signal_count": len(result.obfuscation_signals),
        "ioc_count": len(result.iocs),
        "connection_confirmed_count": sum(
            item.status == "confirmed" for item in result.connection_checks
        ),
        "connection_match_count": len(result.connection_matches),
        "execution_status": result.execution_check.status,
        "execution_match_count": len(result.execution_check.matches),
    }
    payload["evidence_limitations"] = [
        "Brak wpisu nie dowodzi, ze zdarzenia nigdy nie bylo.",
        "Dopasowanie sciezki nie potwierdza historycznej zawartosci skryptu.",
        "Wywolanie skryptu nie dowodzi ukonczenia jego wykonania.",
        "Zdarzenie polaczenia nie dowodzi poprawnej odpowiedzi serwera.",
    ]
    return payload


def render_json(result: AnalysisResult) -> bytes:
    """Serializuje raport JSON w stabilnym kodowaniu UTF-8."""

    return (json.dumps(report_payload(result), ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def terminal_text(value: str, limit: int = 500) -> str:
    """Usuwa znaki sterujace, aby niezaufany tekst nie sterowal terminalem."""

    value = defang_text(value)
    printable = "".join(character if character.isprintable() else " " for character in value)
    return " ".join(printable.split())[:limit]


def engine_report_lines(result: AnalysisResult) -> list[str]:
    """Prezentuje pokrycie silnikow niezaleznie od liczby detekcji."""
    labels = {
        "ok": "ZAKONCZONO",
        "partial": "CZESCIOWO",
        "unavailable": "NIEDOSTEPNY",
        "skipped": "POMINIETO",
        "error": "BLAD",
    }
    lines = ["STATUS NARZEDZI ANALIZY"]
    decoded = []
    for run in result.engine_runs:
        line = f"  {run.engine}: {labels[run.status]}"
        if run.detail:
            line += f" - {run.detail}"
        if run.representation == "deobfuscated":
            decoded.append(line)
        else:
            lines.append(line)
    if decoded:
        lines.extend(("", "Kopia po defuskacji", *decoded))
    return lines


def render_terminal(result: AnalysisResult) -> str:
    """Buduje szczegolowy, czytelny raport przeznaczony do terminala."""

    lines = [
        "=" * 78,
        "Analiza zakonczona - raport pasywnej analizy",
        "=" * 78,
        f"Plik:       {terminal_text(result.source.path)}",
        f"Jezyk:      {terminal_text(result.language)}",
        f"Rozmiar:    {result.source.size_bytes} B",
        f"SHA-256:    {result.hashes.sha256}",
        f"Start UTC:  {result.started_at.iso_utc} ({result.started_at.source})",
        f"Koniec UTC: {result.completed_at.iso_utc} ({result.completed_at.source})",
        "",
        f"DETEKCJE ({len(result.findings)})",
    ]
    if result.findings:
        for finding in result.findings:
            lines.append(
                f"  [{finding.severity.upper()}] {finding.rule_id}, linia {finding.line}: "
                f"{terminal_text(finding.title)}"
            )
            lines.append(f"    Dowod: {terminal_text(finding.excerpt)}")
    else:
        lines.append("  Brak")

    if result.engine_runs:
        lines.extend(("", *map(terminal_text, engine_report_lines(result))))
    lines.extend(("", f"OBFUSKACJA ({len(result.obfuscation_signals)})"))
    if result.obfuscation_signals:
        for signal in result.obfuscation_signals:
            lines.append(
                f"  [{terminal_text(signal.confidence)}] {terminal_text(signal.kind)}, "
                f"linia {signal.line}: {terminal_text(signal.detail)}"
            )
    else:
        lines.append("  Brak")

    lines.extend(("", f"TRANSFORMACJE ({len(result.transformations)})"))
    if result.transformations:
        escaped_by_line: dict[int, int] = {}
        for transformation in result.transformations:
            if transformation.kind == "escaped-character":
                escaped_by_line[transformation.line] = escaped_by_line.get(transformation.line, 0) + 1
                continue
            original = terminal_text(transformation.original, 80)
            transformed = terminal_text(transformation.transformed, 120)
            lines.append(
                f"  linia {transformation.line}, {terminal_text(transformation.kind)}: "
                f"{original!r} -> {transformed!r}"
            )
        for line, count in sorted(escaped_by_line.items()):
            lines.append(f"  linia {line}, escaped-character: wykonano {count} prostych zamian")
    else:
        lines.append("  Brak")

    lines.extend(("", f"IOC ({len(result.iocs)})"))
    if result.iocs:
        for item in result.iocs:
            sources = ", ".join(terminal_text(source) for source in item.sources)
            lines.append(
                f"  {terminal_text(item.kind)}: "
                f"{terminal_text(defang_observable(item.kind, item.value))} [zrodla: {sources}]"
            )
    else:
        lines.append("  Brak")

    lines.append("")
    lines.extend(terminal_text(line, 2000) for line in history_report_lines(result))

    lines.extend(("", "OSTRZEZENIA"))
    lines.extend(f"  {terminal_text(warning)}" for warning in result.warnings)
    if not result.warnings:
        lines.append("  Brak")
    lines.extend(("", "Analizator nie uruchamial badanego kodu.", "=" * 78))
    return "\n".join(lines) + "\n"


def pdf_printable(value: str) -> str:
    """Przygotowuje rozbrojony tekst ASCII przed pomiarem wierszy."""

    value = "".join(char if char.isprintable() else " " for char in defang_text(value))
    value = value.translate(str.maketrans("łŁ", "lL"))
    ascii_text = unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode("ascii")
    return defang_text(ascii_text)


def pdf_text(value: str, *, prepared: bool = False) -> str:
    """Escapuje literał PDF, opcjonalnie przygotowujac tekst zrodlowy."""
    literal = value if prepared else pdf_printable(value)
    return literal.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def pdf_lines(result: AnalysisResult) -> list[str]:
    """Buduje czytelna, liniowa reprezentacje wyniku dla raportu PDF."""

    lines = [
        "RAPORT PASYWNEJ ANALIZY SKRYPTU",
        "BADANY PLIK",
        f"Plik: {result.source.name}",
        f"Jezyk: {result.language}",
        f"SHA-256: {result.hashes.sha256}",
        f"SHA-1: {result.hashes.sha1}",
        f"MD5: {result.hashes.md5}",
        f"Start UTC: {result.started_at.iso_utc}",
        f"Koniec UTC: {result.completed_at.iso_utc}",
        "",
        f"DETEKCJE ({len(result.findings)})",
    ]
    for finding in result.findings:
        lines.append(
            f"[{finding.severity.upper()}] {finding.rule_id}, linia {finding.line}: "
            f"{finding.title}"
        )
        lines.append(f"    Dowod: {finding.excerpt}")
    if not result.findings:
        lines.append("  Brak")
    if result.engine_runs:
        lines.extend(("", *engine_report_lines(result)))
    lines.extend(("", f"OBFUSKACJA ({len(result.obfuscation_signals)})"))
    for signal in result.obfuscation_signals:
        lines.append(f"[{signal.confidence}] {signal.kind}, linia {signal.line}: {signal.detail}")
    if not result.obfuscation_signals:
        lines.append("  Brak")
    lines.extend(("", f"TRANSFORMACJE ({len(result.transformations)})"))
    counts = Counter(item.kind for item in result.transformations)
    lines.extend(f"  {kind}: {count}" for kind, count in sorted(counts.items()))
    if not counts:
        lines.append("  Brak")
    lines.extend(("", f"IOC ({len(result.iocs)})"))
    for item in result.iocs:
        value = defang_observable(item.kind, item.value)
        lines.append(f"{item.kind}: {value}")
    if not result.iocs:
        lines.append("  Brak")
    lines.append("")
    lines.extend(history_report_lines(result))
    lines.extend(("", "OSTRZEZENIA"))
    lines.extend(f"  {warning}" for warning in (result.warnings or ("Brak",)))
    lines.extend(("", "Analizator nie uruchamial badanego kodu."))
    return lines


def pdf_wrap(value: str, width: int, size: int, *, monospace: bool = False) -> list[str]:
    """Zawija przygotowany tekst ASCII zgodnie z szerokoscia glifow."""
    limit = width * 1000
    result = []
    start = end = advance = 0
    last_space = -1
    while end < len(value):
        character = value[end]
        letter_width = (600 if monospace else HELVETICA_WIDTHS[ord(character) - 32]) * size
        if advance + letter_width > limit and end > start:
            split = last_space if last_space > start else end
            result.append(value[start:split].rstrip())
            start = end = split
            while end < len(value) and value[end] == " ":
                end += 1
            start = end
            advance = 0
            last_space = -1
            continue
        if character == " ":
            last_space = end
        advance += letter_width
        end += 1
    return [*result, value[start:].rstrip()] if start < len(value) else result or [""]


def build_pdf(lines: list[str], *, summary: tuple[int, int, int] | None = None) -> bytes:
    """Tworzy raport A4 z podsumowaniem, czytelna typografia i paginacja."""
    sections = re.compile(
        r"(?:BADANY PLIK|STATUS NARZEDZI ANALIZY|"
        r"CZY SKRYPT BYL URUCHAMIANY|ZRODLA HISTORII|OSTRZEZENIA|"
        r"(?:DETEKCJE|OBFUSKACJA|TRANSFORMACJE|IOC|SPRAWDZENIE POLACZEN|DOWODY DOPASOWAN) \(\d+\))"
    )
    severity_colors = {
        "CRITICAL": ("0.99 0.90 0.92", "0.53 0.10 0.19"),
        "HIGH": ("0.99 0.91 0.86", "0.55 0.19 0.10"),
        "MEDIUM": ("0.99 0.95 0.83", "0.44 0.29 0.08"),
        "LOW": ("0.87 0.94 0.93", "0.09 0.33 0.30"),
        "INFO": ("0.91 0.94 0.97", "0.19 0.30 0.44"),
    }
    ink = "0.10 0.17 0.25"
    muted = "0.30 0.37 0.46"
    teal = "0.08 0.39 0.36"
    pages: list[list[str]] = [[]]
    y = 764
    compact = summary is not None and summary[0] == 0

    def draw_text(value: str, x: int, baseline: int, font: str, size: int, color: str) -> None:
        pages[-1].append(
            f"BT /{font} {size} Tf {color} rg {x} {baseline} Td "
            f"({pdf_text(value, prepared=True)}) Tj ET"
        )

    if summary is not None:
        pages[-1].extend((
            "0.09 0.17 0.26 rg 38 725 519 79 re f",
            "0.26 0.76 0.65 rg 38 725 5 79 re f",
        ))
        draw_text("ScriptScanner  /  Analiza statyczna", 59, 778, "F2", 10, "0.66 0.91 0.86")
        draw_text("Raport analizy skryptu", 59, 742, "F2", 29, "1 1 1")
        draw_text("PODSUMOWANIE", 38, 705, "F2", 9, teal)
        labels = ("Detekcje", "Wysokie lub krytyczne", "Wskazniki IOC")
        for index, (label, count) in enumerate(zip(labels, summary, strict=True)):
            x = 38 + 175 * index
            pages[-1].append(f"0.93 0.96 0.97 rg {x} 634 169 55 re f")
            draw_text(str(count), x + 13, 662, "F2", 23, ink)
            draw_text(label, x + 13, 646, "F1", 10, muted)
        y = 610

    section = ""

    def reserve(height: int) -> None:
        nonlocal y
        if y - height >= 56:
            return
        pages.append([])
        y = 764
        if section:
            draw_text(f"{section} / ciag dalszy", 38, y, "F2", 10, teal)
            y -= 22

    skip_empty_row = False
    for index, line in enumerate(lines):
        if skip_empty_row:
            skip_empty_row = False
            continue
        if line == "RAPORT PASYWNEJ ANALIZY SKRYPTU":
            continue
        if not line:
            y -= 5 if compact else 7
            continue
        if sections.fullmatch(line):
            section = ""
            caption = line if line.startswith("IOC") else line.capitalize()
            if index + 1 < len(lines) and lines[index + 1] == "  Brak":
                reserve(20)
                draw_text(caption, 38, y, "F2", 11, ink)
                draw_text("Brak", 260, y, "F1", 10, muted)
                pages[-1].append(f"0.88 0.91 0.93 RG 38 {y - 6} m 557 {y - 6} l S")
                y -= 17 if compact else 18
                skip_empty_row = True
                continue
            reserve(54 if compact else 62)
            section = caption
            draw_text(section, 38, y, "F2", 16, ink)
            pages[-1].append(f"0.80 0.85 0.88 RG 38 {y - 7} m 557 {y - 7} l S")
            y -= 22 if compact else 24
            continue

        value = pdf_printable(line).lstrip()
        indent = min(len(line) - len(line.lstrip()), 4)
        x = 38 + indent * 5
        finding = re.match(r"^\[([A-Z]+)\] (.+)$", value)
        badge = finding.group(1) if finding and finding.group(1) in severity_colors else ""
        if badge:
            reserve(32)
            fill, label_color = severity_colors[badge]
            pages[-1].append(f"{fill} rg 38 {y - 4} 63 17 re f")
            draw_text(badge, 45, y + 1, "F2", 8, label_color)
            x = 113
            value = finding.group(2)

        ioc_row = section.startswith("IOC") and indent == 0
        monospace = ioc_row or value.startswith(("Dowod:", "SHA-256:", "SHA-1:", "MD5:"))
        if ioc_row:
            x += 8
        size = 10 if monospace else 11
        font = "F3" if monospace else "F1"
        color = muted if value.startswith("Dowod:") else ink
        for part in pdf_wrap(value, 557 - x - 8, size, monospace=monospace):
            reserve(15)
            if ioc_row:
                pages[-1].append(f"0.95 0.97 0.98 rg 38 {y - 5} 519 16 re f")
            draw_text(part, x, y, font, size, color)
            if ioc_row:
                y -= 19
            else:
                y -= 13 if compact else 15
    font_id = 3 + 2 * len(pages)
    objects: list[bytes] = [b"", b""]
    page_ids = [3 + 2 * index for index in range(len(pages))]
    for index, page_lines in enumerate(pages):
        page_id = page_ids[index]
        content_id = page_id + 1
        commands = []
        if index or summary is None:
            commands.extend((
                f"BT /F2 11 Tf {ink} rg 38 804 Td (ScriptScanner  /  Raport analizy skryptu) Tj ET",
                f"{teal} RG 38 793 m 557 793 l S",
            ))
        commands.extend((
            *page_lines,
            "0.80 0.85 0.88 RG 38 48 m 557 48 l S",
            f"BT /F1 9 Tf {muted} rg 38 33 Td (ScriptScanner  /  Analiza statyczna) Tj ET",
            f"BT /F1 9 Tf {muted} rg 482 33 Td (Strona {index + 1} / {len(pages)}) Tj ET",
        ))
        stream = "\n".join(commands).encode("ascii")
        page_object = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 {font_id} 0 R /F2 {font_id + 1} 0 R "
            f"/F3 {font_id + 2} 0 R >> >> /Contents {content_id} 0 R >>"
        ).encode("ascii")
        content_object = b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"\nendstream"
        objects.extend((page_object, content_object))
    kids = " ".join(f"{page_id} 0 R" for page_id in page_ids)
    objects[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
    objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>".encode("ascii")
    for font in ("Helvetica", "Helvetica-Bold", "Courier"):
        objects.append(f"<< /Type /Font /Subtype /Type1 /BaseFont /{font} >>".encode("ascii"))

    document = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for object_id, body in enumerate(objects, start=1):
        offsets.append(len(document))
        document.extend(f"{object_id} 0 obj\n".encode("ascii"))
        document.extend(body)
        document.extend(b"\nendobj\n")
    xref_offset = len(document)
    document.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    document.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        document.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    document.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(document)


def render_pdf(result: AnalysisResult) -> bytes:
    """Renderuje wynik jako samowystarczalny dokument PDF."""

    summary = (
        len(result.findings),
        sum(item.severity in {"high", "critical"} for item in result.findings),
        len(result.iocs),
    )
    return build_pdf(pdf_lines(result), summary=summary)


def atomic_write(path: Path, content: bytes) -> Path:
    """Zapisuje plik przez tymczasowy plik w tym samym katalogu i podmiane."""

    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temporary:
            temporary_name = temporary.name
            temporary.write(content)
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temporary_name, path)
    except OSError as error:
        if temporary_name:
            Path(temporary_name).unlink(missing_ok=True)
        raise ReportError(f"Nie mozna zapisac raportu {path}: {error}") from error
    return path


def analysis_directory(result: AnalysisResult, output_root: Path) -> Path:
    """Wyznacza czytelny katalog analizy na podstawie pliku, czasu i skrotu."""

    source = safe_component(Path(result.source.name).stem)
    language = safe_component(result.language)
    iso_timestamp = result.completed_at.iso_utc
    if "." in iso_timestamp:
        timestamp_base, fraction = iso_timestamp.split(".", 1)
        iso_timestamp = f"{timestamp_base}-{fraction.rstrip('Z')[:3]}Z"
    timestamp = iso_timestamp.replace("T", "_").replace(":", "-")
    timestamp = timestamp.replace(".", "-").replace("Z", "_UTC")
    readable_name = (
        f"{source}-{language}__{safe_component(timestamp)}__sha256-{result.hashes.sha256[:8]}"
    )
    return Path(output_root).resolve() / readable_name


def write_reports(
    result: AnalysisResult,
    output_root: Path,
    formats: tuple[str, ...],
    source_bytes: bytes | None = None,
) -> tuple[Path, ...]:
    """Zapisuje wybrane raporty i kopie danych pochodnych, nie ruszajac zrodla."""

    directory = analysis_directory(result, output_root)
    renderers = {"json": render_json, "pdf": render_pdf}
    for report_format in formats:
        if report_format not in renderers:
            raise ReportError(f"Nieobslugiwany format raportu: {report_format}")

    artifacts = {f"raport.{item}": renderers[item](result) for item in formats}
    if result.deobfuscated_text is not None:
        artifacts["deobfuscated.txt"] = defang_text(result.deobfuscated_text).encode("utf-8")
    if source_bytes is not None:
        if hashlib.sha256(source_bytes).hexdigest() != result.hashes.sha256:
            raise ReportError("Kopia dowodowa nie odpowiada skrotowi analizowanego pliku")
        artifacts["evidence.bin"] = source_bytes
        artifacts["SHA256SUMS"] = "".join(
            f"{hashlib.sha256(content).hexdigest()}  {name}\n"
            for name, content in artifacts.items()
        ).encode("ascii")
        try:
            directory.mkdir(parents=True, exist_ok=False)
        except FileExistsError:
            try:
                directory = Path(tempfile.mkdtemp(prefix=f"{directory.name}-", dir=directory.parent))
            except OSError as error:
                raise ReportError(f"Nie mozna utworzyc katalogu raportu: {error}") from error
        except OSError as error:
            raise ReportError(f"Nie mozna utworzyc katalogu raportu: {error}") from error

    return tuple(atomic_write(directory / name, content) for name, content in artifacts.items())
