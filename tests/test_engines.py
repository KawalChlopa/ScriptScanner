from __future__ import annotations

import base64
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from config import AnalysisConfig
from engines import (
    PACKAGE_UNAVAILABLE,
    EngineError,
    engine_command,
    engine_temp_directory,
    parse_engine_output,
    parse_unused_functions,
    run_engine,
    scan_engines,
    trusted_executable,
)
from models import EngineRun, Finding, UnusedFunction
from pipeline import analyze_and_write, analyze_file
from reporting import render_json, render_pdf, render_terminal


class EngineAdapterTests(unittest.TestCase):
    def test_unused_function_spans_are_bounded_and_non_overlapping(self) -> None:
        self.assertEqual(parse_unused_functions("{}", 8), ())
        self.assertEqual(
            parse_unused_functions('{"unused_functions": [[1, 3], [5, 6]]}', 8),
            (UnusedFunction(1, 3), UnusedFunction(5, 6)),
        )
        for rows in (False, [[True, 1]], [[2, 1]], [[1, 2], [2, 3]], [[5, 9]], [[1, 1]] * 101):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                parse_unused_functions(json.dumps({"unused_functions": rows}), 8)

    def test_commands_use_trusted_programs_and_offline_options(self) -> None:
        with patch("engines.trusted_executable", return_value="/tools/fixed"):
            semgrep = engine_command("semgrep")
            self.assertIn("--metrics=off", semgrep)
            self.assertIn("--disable-version-check", semgrep)
            self.assertIn("--disable-nosem", semgrep)
            self.assertIn("--norc", engine_command("shellcheck"))
            self.assertIn("-NoProfile", engine_command("powershell-parser"))
        with patch("engines.trusted_executable", return_value=None):
            self.assertIsNone(engine_command("semgrep"))
            self.assertIsNone(engine_command("shellcheck"))
            self.assertIsNone(engine_command("powershell-parser"))
        for engine in ("yara", "esprima"):
            self.assertEqual(engine_command(engine)[:2], [sys.executable, "-I"])

    def test_executable_discovery_ignores_relative_path(self) -> None:
        with patch("engines.os.get_exec_path", return_value=[".", "relative"]):
            self.assertIsNone(trusted_executable("shellcheck"))
        with (
            patch("engines.os.get_exec_path", return_value=[str(Path(sys.executable).parent)]),
            patch("engines.shutil.which", return_value=sys.executable) as which,
        ):
            self.assertEqual(trusted_executable("shellcheck"), sys.executable)
            self.assertTrue(Path(which.call_args.args[0]).is_absolute())

    def test_runner_input_exit_code_timeout_and_limits(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            command = [sys.executable, "-I", "-c"]
            program = "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read()); sys.exit(7)"
            with (
                patch.dict(os.environ, {"INFA_SLED_API_KEY": "test-key"}),
                patch("engines.subprocess.Popen", wraps=subprocess.Popen) as popen,
            ):
                code, output = run_engine([*command, program], directory, b"example")
            self.assertIs(popen.call_args.kwargs["shell"], False)
            self.assertNotIn("INFA_SLED_API_KEY", popen.call_args.kwargs["env"])
            self.assertEqual((code, output), (7, "example"))
            self.assertEqual(list(directory.iterdir()), [])
            with self.assertRaisesRegex(EngineError, "czasu"):
                run_engine([*command, "import time; time.sleep(2)"], directory, b"", timeout=0.1)
            self.assertEqual(list(directory.iterdir()), [])
            for stream, limit_name in (
                ("stdout", "MAX_STDOUT_BYTES"), ("stderr", "MAX_STDERR_BYTES"),
            ):
                with self.subTest(stream=stream), patch(f"engines.{limit_name}", 16):
                    with self.assertRaisesRegex(EngineError, "wyjscia"):
                        program = f"import sys; sys.{stream}.write('x'*2000)"
                        run_engine([*command, program], directory, b"")
                    self.assertEqual(list(directory.iterdir()), [])

    def test_temp_directory_retries_windows_sharing_violation(self) -> None:
        original_cleanup = tempfile.TemporaryDirectory.cleanup
        sharing_error = PermissionError("locked")
        sharing_error.winerror = 32
        outcomes = iter((sharing_error, None))

        def cleanup(temporary: tempfile.TemporaryDirectory) -> None:
            error = next(outcomes)
            if error is not None:
                raise error
            original_cleanup(temporary)

        with tempfile.TemporaryDirectory() as parent:
            with patch.object(tempfile.TemporaryDirectory, "cleanup", cleanup):
                with self.assertRaisesRegex(EngineError, "limit"):
                    with engine_temp_directory(Path(parent), "blocked-") as directory:
                        (directory / "stderr").write_bytes(b"sample")
                        raise EngineError("limit")
            self.assertEqual(list(Path(parent).iterdir()), [])
            with patch.object(tempfile.TemporaryDirectory, "cleanup", side_effect=PermissionError):
                with self.assertRaises(PermissionError):
                    with engine_temp_directory(Path(parent), "denied-"):
                        pass

    def test_output_mapping_distinguishes_empty_partial_and_malformed(self) -> None:
        diagnostic = {"code": 2086, "line": 3, "level": "warning", "message": "Quote the expansion"}
        detections, partial = parse_engine_output("shellcheck", json.dumps([diagnostic]), "one\necho $x")
        self.assertEqual(
            (detections[0].rule_id, detections[0].line, detections[0].excerpt, detections[0].severity),
            ("SC2086", 2, "echo $x", "low"),
        )
        self.assertFalse(partial)
        diagnostic["level"] = "error"
        self.assertTrue(parse_engine_output("shellcheck", json.dumps([diagnostic]), "")[1])
        self.assertEqual(parse_engine_output("shellcheck", "[]", ""), ((), False))
        with self.assertRaises(ValueError):
            parse_engine_output("shellcheck", '[{"code":"2086"}]', "")

        payload = {
            "results": [{"check_id": "SEMGREP-JS-001", "start": {"line": 2}}],
            "errors": [], "paths": {"scanned": ["sample.js"]},
        }
        detections, partial = parse_engine_output("semgrep", json.dumps(payload), "one\ntwo")
        self.assertEqual((detections[0].tags, detections[0].excerpt), (("semgrep",), "two"))
        self.assertFalse(partial)
        payload["paths"]["scanned"] = []
        self.assertTrue(parse_engine_output("semgrep", json.dumps(payload), "one\ntwo")[1])
        with patch("engines.MAX_FINDINGS", 0):
            self.assertEqual(parse_engine_output("semgrep", json.dumps(payload), ""), ((), True))

    def test_unavailable_bad_output_and_failed_command_do_not_stop_analysis(self) -> None:
        with tempfile.TemporaryDirectory() as temp, patch(
            "engines.engine_command", side_effect=[["yara"], ["semgrep"], ["esprima"]],
        ), patch("engines.run_engine", side_effect=[(PACKAGE_UNAVAILABLE, ""), (2, ""), (0, "{")]):
            detections, statuses = scan_engines("", b"", "javascript", Path(temp), "original")
            self.assertEqual(detections, ())
            self.assertEqual([run.status for run in statuses], ["unavailable", "error", "error"])
            self.assertEqual(list(Path(temp).iterdir()), [])

    def test_powershell_guard_and_input_limit_precede_invocation(self) -> None:
        with tempfile.TemporaryDirectory() as temp, patch("engines.MAX_INPUT_BYTES", 100), patch(
            "engines.engine_command", return_value=["fixed"],
        ), patch("engines.run_engine") as run:
            text = "UsInG module 'local.psm1'\n"
            _, statuses = scan_engines(text, b"x" * 101, "powershell", Path(temp), "original")
            self.assertEqual([status.status for status in statuses], ["skipped", "skipped"])
            self.assertIn("5 MB", statuses[0].detail)
            self.assertIn("zasobow", statuses[1].detail)
            run.assert_not_called()

    def test_semgrep_only_receives_snapshot_and_trusted_local_rules(self) -> None:
        def fake_run(args: list[str], directory: Path, data: bytes) -> tuple[int, str]:
            self.assertEqual(args[-1], "sample.js")
            self.assertEqual((directory / "sample.js").read_bytes(), b"first\nsecond")
            self.assertEqual(data, b"")
            self.assertIn("rules", json.loads((directory / "rules.yml").read_text(encoding="utf-8")))
            return 0, '{"results":[],"errors":[],"paths":{"scanned":["sample.js"]}}'

        with tempfile.TemporaryDirectory() as temp, patch(
            "engines.engine_command", side_effect=[None, ["fixed"], None],
        ), patch("engines.run_engine", side_effect=fake_run):
            output = Path(temp) / "reports"
            findings, runs = scan_engines("first\r\nsecond", b"", "javascript", output, "original")
            self.assertEqual(findings, ())
            self.assertEqual([run.status for run in runs], ["unavailable", "ok", "unavailable"])
            self.assertEqual(list(output.iterdir()), [])

    def test_pipeline_combines_transformed_detections_and_reports_status(self) -> None:
        original_run = EngineRun("yara", "original", "unavailable", "Brak pakietu")
        decoded_run = EngineRun("yara", "deobfuscated", "ok")
        decoded = Finding("YARA-PS-001", "tytul", "high", "opis", 1, "dowod", ("yara",))
        with tempfile.TemporaryDirectory() as temp, patch(
            "pipeline.scan_engines", side_effect=[((), (original_run,)), ((decoded,), (decoded_run,))],
        ) as scan:
            path = Path(temp) / "sample.ps1"
            path.write_bytes(b'$x="SUVYIGh0dHBzOi8vYmFkLmV4YW1wbGUvYQ=="')
            result = analyze_file(path, AnalysisConfig(output_dir=Path(temp) / "out"))
            self.assertEqual(scan.call_args.args[-1], "deobfuscated")
            self.assertEqual(result.engine_runs, (original_run, decoded_run))
            finding = next(item for item in result.findings if item.rule_id == decoded.rule_id)
            self.assertIn("deobfuscated", finding.tags)
            self.assertEqual(json.loads(render_json(result))["engine_runs"][0]["status"], "unavailable")
            terminal = render_terminal(result)
            self.assertIn("STATUS NARZEDZI ANALIZY", terminal)
            self.assertIn("yara: NIEDOSTEPNY - Brak pakietu", terminal)
            self.assertIn("Kopia po defuskacji\nyara: ZAKONCZONO", terminal)
            self.assertNotIn("(original)", terminal)
            pdf = render_pdf(result)
            self.assertIn(b"(Status narzedzi analizy)", pdf)
            self.assertIn(b"Kopia po defuskacji", pdf)
            self.assertIn(b"yara: ZAKONCZONO", pdf)
            original_only = replace(result, engine_runs=(original_run,))
            self.assertNotIn("Kopia po defuskacji", render_terminal(original_only))


@unittest.skipUnless(importlib.util.find_spec("esprima"), "requires Esprima")
class UnusedFunctionEngineTests(unittest.TestCase):
    def test_pipeline_prunes_the_readable_copy_and_keeps_decoded_evidence(self) -> None:
        encoded = base64.b64encode(b"https://unused.example/fixture").decode()
        source = (
            "export function render() {\n"
            "    function retired() {\n"
            f"        return '{encoded}';\n"
            "    }\n"
            "    function active() { return 'visible'; }\n"
            "    return active();\n"
            "}\n"
        )
        with (
            tempfile.TemporaryDirectory() as temp,
            patch.dict("engines.ENGINES_BY_LANGUAGE", {"javascript": ("esprima",)}),
        ):
            root = Path(temp)
            script = root / "sample.mjs"
            script.write_bytes(source.encode())
            config = AnalysisConfig(output_dir=root / "reports", report_formats=("json",))
            result, outputs = analyze_and_write(script, config)
            artifacts = {path.name: path for path in outputs}
            copy = artifacts["deobfuscated.txt"].read_text(encoding="utf-8")
            self.assertEqual(copy.count("\n"), source.count("\n"))
            self.assertNotIn("retired", copy)
            self.assertIn(
                "/* ScriptScanner: usunięto nieużywaną funkcję (linie 2–4 w oryginale) */", copy,
            )
            self.assertIn("return active();", copy)
            self.assertEqual(artifacts["evidence.bin"].read_bytes(), source.encode())
            kinds = {(item.kind, item.line) for item in result.transformations}
            self.assertEqual(kinds, {("unused-function", 2), ("base64", 3)})
            self.assertIn("https://unused.example/fixture", {item.value for item in result.iocs})
            saved = json.loads(artifacts["raport.json"].read_bytes())
            self.assertIn("hxxps://unused[.]example/fixture", {item["value"] for item in saved["iocs"]})

    def test_esprima_finds_private_functions_and_preserves_possible_calls(self) -> None:
        source = (
            "function publicEntry() {\n"
            "    function neverCalled() {\n"
            "        return 42;\n"
            "    }\n"
            "    function recursiveOnly() { return recursiveOnly(); }\n"
            "    function registered() { return 7; }\n"
            "    const callback = registered;\n"
            "    function early() { return 8; }\n"
            "    register(callback, early());\n"
            "    function inline() {} return callback;\n"
            "}\n"
            "function publicGlobal() {}\n"
        )
        with (
            tempfile.TemporaryDirectory() as temp,
            patch.dict("engines.ENGINES_BY_LANGUAGE", {"javascript": ("esprima",)}),
        ):
            spans: list[UnusedFunction] = []
            _, statuses = scan_engines(
                source, source.encode(), "javascript", Path(temp), "original",
                unused_functions=spans,
            )
        self.assertEqual([status.status for status in statuses], ["ok"])
        self.assertEqual(spans, [UnusedFunction(2, 4), UnusedFunction(5, 5)])

    def test_esprima_protects_exports_dynamic_code_and_parse_errors(self) -> None:
        module = (
            "export function published() {}\n"
            "function namedExport() {}\n"
            "export { namedExport };\n"
            "function unusedModuleLocal() {}\n"
        )
        cases = (
            (module, False, "ok", [UnusedFunction(4, 4)]),
            ("function moduleLocal() {}\n", True, "ok", [UnusedFunction(1, 1)]),
            ("function globalName() {}\n", False, "ok", []),
            ("function entry() {\n function local() {}\n eval('local()');\n}\n", False, "ok", []),
            ("function entry() {\n function local() {}\n \\u0065val('local()');\n}\n", False, "ok", []),
            ("function entry() {\n function local() {}\n const =;\n}\n", False, "partial", []),
        )
        with (
            tempfile.TemporaryDirectory() as temp,
            patch.dict("engines.ENGINES_BY_LANGUAGE", {"javascript": ("esprima",)}),
        ):
            for source, module_mode, status, expected in cases:
                with self.subTest(source=source, module_mode=module_mode):
                    spans: list[UnusedFunction] = []
                    _, statuses = scan_engines(
                        source, source.encode(), "javascript", Path(temp), "original",
                        unused_functions=spans, javascript_module=module_mode,
                    )
                    self.assertEqual([item.status for item in statuses], [status])
                    self.assertEqual(spans, expected)


@unittest.skipUnless(os.environ.get("TEST_STATIC_ENGINES") == "1", "requires installed engines")
class InstalledEngineTests(unittest.TestCase):
    def test_rules_match_real_tools_on_positive_and_negative_samples(self) -> None:
        cases = (
            ("powershell", "PSAST-001", "& 'Invoke-Expression' '1'", "'Invoke-Expression'"),
            ("powershell", "PSAST-002", "[ScriptBlock]::Create('1')", "'[ScriptBlock]::Create'"),
            ("powershell", "YARA-PS-001", "# Invoke-Expression DownloadString", "# DownloadString"),
            ("javascript", "YARA-JS-001", "// child_process and execSync", "// child_process"),
            ("bash", "YARA-SH-001", "# bash -i and /dev/tcp/", "# /dev/tcp/"),
            ("javascript", "ESPRIMA-JS-001", 'globalThis["eval"]("1")', 'const s = "eval(1)";'),
            (
                "javascript", "SEMGREP-JS-001",
                'require("child_process").exec("true");',
                '// require("child_process").exec("true");',
            ),
            ("bash", "SEMGREP-SH-001", 'eval "true"', '# eval "true"'),
            (
                "bash", "SC2086",
                '#!/bin/bash\nvalue="a b"\necho $value',
                '#!/bin/bash\nvalue="a b"\necho "$value"',
            ),
        )
        with tempfile.TemporaryDirectory() as temp:
            for language, rule_id, positive, negative in cases:
                for source, expected in ((positive, True), (negative, False)):
                    with self.subTest(rule_id=rule_id, positive=expected):
                        findings, runs = scan_engines(
                            source, source.encode("utf-8"), language, Path(temp), "original",
                        )
                        self.assertTrue(all(run.status == "ok" for run in runs), runs)
                        self.assertEqual(rule_id in {finding.rule_id for finding in findings}, expected)

    def test_esprima_parse_failure_and_shellcheck_sample_directive(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            findings, runs = scan_engines("const =;", b"const =;", "javascript", Path(temp), "original")
            self.assertEqual(next(run.status for run in runs if run.engine == "esprima"), "partial")
            self.assertFalse(any("esprima" in item.tags for item in findings))
            source = (
                '# shellcheck disable=SC2086 source=other.sh\n'
                'source missing.sh\nvalue="a b"\necho $value'
            )
            findings, runs = scan_engines(source, source.encode(), "bash", Path(temp), "original")
            self.assertEqual(next(run.status for run in runs if run.engine == "shellcheck"), "ok")
            self.assertIn(("SC2086", 4), {(item.rule_id, item.line) for item in findings})
            self.assertNotIn("SC1091", {item.rule_id for item in findings})
