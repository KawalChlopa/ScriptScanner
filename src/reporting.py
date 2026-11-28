"""Raport terminalowy oraz deterministyczne JSON i PDF bez zaleznosci runtime."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import textwrap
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
        "PODSUMOWANIE",
        f"  Detekcje: {len(result.findings)} | IOC: {len(result.iocs)}",
        f"  Wysokie lub krytyczne: "
        f"{sum(item.severity in {'high', 'critical'} for item in result.findings)}",
        "",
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
        lines.append(f"{item.kind}: {value} (zrodla: {', '.join(item.sources)})")
    if not result.iocs:
        lines.append("  Brak")
    lines.append("")
    lines.extend(history_report_lines(result))
    lines.extend(("", "OSTRZEZENIA"))
    lines.extend(f"  {warning}" for warning in (result.warnings or ("Brak",)))
    lines.extend(("", "Analizator nie uruchamial badanego kodu."))
    return lines


def build_pdf(lines: list[str]) -> bytes:
    """Tworzy wielostronicowy raport A4 z naglowkami i numeracja stron."""
    sections = re.compile(
        r"(?:PODSUMOWANIE|BADANY PLIK|STATUS NARZEDZI ANALIZY|"
        r"CZY SKRYPT BYL URUCHAMIANY|ZRODLA HISTORII|OSTRZEZENIA|"
        r"(?:DETEKCJE|OBFUSKACJA|TRANSFORMACJE|IOC|SPRAWDZENIE POLACZEN|DOWODY DOPASOWAN) \(\d+\))"
    )
    pages: list[list[str]] = [[]]
    y = 738
    for line in lines:
        if line == "RAPORT PASYWNEJ ANALIZY SKRYPTU":
            continue
        if not line:
            y -= 6
            continue
        heading = bool(sections.fullmatch(line))
        wrapped = textwrap.wrap(
            pdf_printable(line), width=80, subsequent_indent="    ", break_on_hyphens=False,
        ) or [""]
        for row, part in enumerate(wrapped):
            if y < (104 if heading else 62):
                pages.append([])
                y = 738
            if heading:
                pages[-1].append(f"0.89 0.94 0.96 rg 46 {y - 7} 503 24 re f")
                font, size, color = "F2", 11, "0.07 0.23 0.31"
            elif row == 0 and line.startswith(("[HIGH]", "[CRITICAL]")):
                font, size, color = "F3", 10, "0.54 0.16 0.12"
            else:
                font, size, color = "F3", 10, "0.12 0.17 0.23"
            pages[-1].append(
                f"BT /{font} {size} Tf {color} rg 55 {y} Td ({pdf_text(part, prepared=True)}) Tj ET"
            )
            y -= 28 if heading else 15
    font_id = 3 + 2 * len(pages)
    objects: list[bytes] = [b"", b""]
    page_ids = [3 + 2 * index for index in range(len(pages))]
    for index, page_lines in enumerate(pages):
        page_id = page_ids[index]
        content_id = page_id + 1
        commands = [
            "0.06 0.14 0.21 rg 0 779 595 63 re f",
            "0.14 0.60 0.62 rg 0 775 595 4 re f",
            "BT /F1 10 Tf 0.73 0.92 0.93 rg 46 820 Td (ScriptScanner) Tj ET",
            "BT /F2 21 Tf 1 1 1 rg 46 792 Td (Raport pasywnej analizy skryptu) Tj ET",
            *page_lines,
            "0.75 0.80 0.83 RG 46 46 m 549 46 l S",
            "BT /F1 9 Tf 0.26 0.33 0.39 rg 46 30 Td (ScriptScanner | Analiza statyczna) Tj ET",
            f"BT /F1 9 Tf 0.26 0.33 0.39 rg 482 30 Td (Strona {index + 1} / {len(pages)}) Tj ET",
        ]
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

    return build_pdf(pdf_lines(result))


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
