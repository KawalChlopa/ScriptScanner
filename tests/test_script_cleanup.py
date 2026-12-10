"""Statyczne przekształcenia kopii, bez uruchamiania próbek."""

import unittest
from unittest.mock import patch

from models import UnusedFunction
from script_cleanup import (
    _constant_condition,
    _constant_for_condition,
    annotate_removed_code,
    clean_script,
    remove_unused_functions,
)


class ScriptCleanupTests(unittest.TestCase):
    def test_annotations_preserve_lines_and_hide_edits_inside_removed_functions(self) -> None:
        source = (
            "if (false) {} // opis wejściowy\r\n"
            "function hidden() {\r\n"
            "    while (false) { 1; }\r\n"
            "}\r\n"
            "for (let i = 0; i < 0; i++) {}\r\n"
        )
        cleaned, cleanup = clean_script(source, "javascript")
        pruned, removed = remove_unused_functions(cleaned, [UnusedFunction(2, 4)])
        self.assertEqual(
            annotate_removed_code(pruned, "javascript", cleanup, removed),
            "; /* ScriptScanner: usunięto martwy blok (linia 1 w oryginale) */"
            " // opis wejściowy\r\n"
            "; /* ScriptScanner: usunięto nieużywaną funkcję (linie 2–4 w oryginale) */\r\n"
            "\r\n\r\n"
            "; /* ScriptScanner: usunięto pętlę o zerowej liczbie iteracji "
            "(linia 5 w oryginale) */\r\n",
        )

    def test_annotations_follow_language_comment_syntax(self) -> None:
        cases = (
            ("powershell", "    while ($false) {}  # opis\n",
             "    <# ScriptScanner: usunięto pętlę o zerowej liczbie iteracji "
             "(linia 1 w oryginale) #>  # opis\n"),
            ("bash", "while [[ 1 -eq 0 ]]; do :; done\n",
             "[[ 1 == 1 ]] # ScriptScanner: usunięto pętlę o zerowej liczbie iteracji "
             "(linia 1 w oryginale)\n"),
            ("bash", "if [[ 1 == 0 ]]; then :; fi  # opis\n",
             "[[ 1 == 1 ]]  # opis | ScriptScanner: usunięto martwy blok (linia 1 w oryginale)\n"),
            ("javascript", "const value = 2;  \n", "const value = 2;\n"),
        )
        for language, source, expected in cases:
            with self.subTest(language=language, source=source):
                cleaned, cleanup = clean_script(source, language)
                self.assertEqual(annotate_removed_code(cleaned, language, cleanup, ()), expected)

    def test_function_removal_preserves_line_endings_and_prevents_new_directives(self) -> None:
        source = "function outer() {\r\n    function hidden() {\r\n        42;\n    }\r\n"
        source += "    'use strict';\n    return 'ok';\r\n}\r\n"
        cleaned, changes = remove_unused_functions(source, [UnusedFunction(2, 4)])
        self.assertEqual(
            cleaned,
            "function outer() {\r\n    ;\r\n\n\r\n    'use strict';\n    return 'ok';\r\n}\r\n",
        )
        self.assertEqual([(change.kind, change.line) for change in changes], [
            ("unused-function", 2),
        ])
        self.assertEqual(remove_unused_functions(source, []), (source, ()))
        self.assertEqual(remove_unused_functions(source, [UnusedFunction(2, 12)]), (source, ()))
        nonstandard = source.replace("\r\n", "\r")
        self.assertEqual(
            remove_unused_functions(nonstandard, [UnusedFunction(2, 4)]), (nonstandard, ()),
        )

    def test_javascript_cleans_later_nested_blocks_and_preserves_line_endings(self) -> None:
        source = (
            " \t\r\n"
            "if (false) { 42; }\r\n"
            "function readValue() {  \n"
            "    if (!(2 < 3) && true) {\r\n"
            "        81;\n"
            "        99\r\n"
            "    }\n"
            "    return 3;\n"
            "}\r\n"
            "if ((3 === 4) || false) { 101; }"
        )
        cleaned, changes = clean_script(source, "javascript")
        self.assertEqual(
            cleaned,
            "\r\n;\r\nfunction readValue() {\n    ;\r\n\n\r\n\n    return 3;\n}\r\n;",
        )
        self.assertEqual(
            [(change.kind, change.line) for change in changes],
            [("formatting", 1), ("dead-code", 2), ("formatting", 3),
             ("dead-code", 4), ("dead-code", 10)],
        )
        self.assertEqual(changes[3].transformed, "    ;\r\n\n\r\n")

    def test_javascript_protects_comments_templates_regex_and_alternatives(self) -> None:
        protected = (
            "const regex = /[\x60'\"]/;\n"
            "const quotient = 10 / 2;\n"
            "const template = \x60${quotient}\n"
            "if (false) {}  \n"
            "   \n"
            "\x60;\n"
            "/* comment\n"
            "if (false) { 42; }\n"
            "*/\n"
            "if (false) {}\n"
            "/* across a comment */ // comment\n"
            "\u00a0else { active(); }\n"
            "if (false && dynamic()) { 42; }\n"
            "if (false) { var retained; }\n"
        )
        source = protected + "if (1 === 0) { 42; }\n"
        cleaned, changes = clean_script(source, "javascript")
        self.assertEqual(cleaned, protected + ";\n")
        self.assertEqual([change.line for change in changes], [15])

    def test_powershell_uses_its_operator_precedence_and_protects_here_strings(self) -> None:
        source = (
            "$data = @'\n"
            "if ($false) { 41 }  \n"
            "'@\n"
            "<#\nif ($false) { 42 }\n#>\n"
            "if ($false) {}\n# alternative follows\nelseif ($true) { 1 }\n"
            "if ($true -or $false -and $false) {\n    42\n}\n"
            "if (-NOT ($TRUE -xor (2 -lt 1))) { 2 }\n"
            "Write-Host ok  \n"
        )
        cleaned, changes = clean_script(source, "powershell")
        self.assertEqual(
            cleaned,
            "$data = @'\nif ($false) { 41 }  \n'@\n"
            "<#\nif ($false) { 42 }\n#>\n"
            "if ($false) {}\n# alternative follows\nelseif ($true) { 1 }\n"
            "\n\n\n\nWrite-Host ok\n",
        )
        self.assertEqual([change.line for change in changes], [10, 13, 14])

    def test_bash_resumes_after_heredocs_and_keeps_real_conditionals(self) -> None:
        protected = (
            "#!/bin/bash\n"
            "cat <<'TEXT' <<-END\n"
            "if [[ 1 == 0 ]]; then :; fi  \n"
            "TEXT\n"
            "\tif [[ 1 == 0 ]]; then :; fi\n"
            "\tEND\n"
            "if [[ 1==0 ]]; then :; fi\n"
            "if [[ 1 -eq 1 ]]; then :; else printf live; fi\n"
            "printf '%s' \\  \n"
        )
        source = protected + "if [[ ! ( 2 -gt 1 && 1 != 0 ) ]]; then\n    :\nfi\nprintf done  \n"
        # The escaped space before the last space on the printf line is part of the argument.
        expected = protected.removesuffix(" \n") + "\n[[ 1 == 1 ]]\n\n\nprintf done\n"
        cleaned, changes = clean_script(source, "bash")
        self.assertEqual(cleaned, expected)
        self.assertEqual([change.line for change in changes], [9, 10, 13])

    def test_unknown_or_ambiguous_contexts_are_left_intact(self) -> None:
        cases = (
            ("unknown", "if (false) {}  \n"),
            ("javascript", "const value = \x60${call(\x60nested\nif (false) {}  \n\x60)}\x60;\n"),
            ("javascript", "// legacy\u2028const value = \x60\nif (false) {}  \n\x60;"),
            ("javascript", "if (active) /[\x60]/;\nif (false) {}  \n"),
            ("javascript", "const value = /[[]/vg;\nif (false) {}\n"),
            ("powershell", '$x = "$(Call-It \"inside\")\nif ($false) {}  \n"'),
            ("bash", "cat <<TEXT\nprefix\\\nTEXT\nif [[ 1 == 0 ]]; then :; fi  \nTEXT\n"),
            ("bash", "cat <<'TEXT'.end\nif [[ 1 == 0 ]]; then :; fi  \nTEXT.end\n"),
            ("bash", "echo \\\nif [[ 1 == 0 ]]; then :; fi\n"),
        )
        for language, source in cases:
            with self.subTest(language=language, source=source):
                self.assertEqual(clean_script(source, language), (source, ()))

    def test_constant_conditions_reject_coercion_unrecognized_syntax_and_limits(self) -> None:
        for language, condition, expected in (
            ("javascript", "true || false && false", True),
            ("javascript", "(2 > 1) === false", False),
            ("javascript", "1 == false", None),
            ("javascript", "false && lookup()", None),
            ("javascript", "(false", None),
            ("javascript", "false &&", None),
            ("javascript", "!" * 65 + "false", None),
            ("powershell", "$true -or $false -and $false", False),
            ("powershell", "1 -eq $false", None),
            ("powershell", "0 -eq 01", None),
            ("bash", "! 1 -eq 2", True),
            ("bash", "1 -eq 1 || 2 -lt 1 && 3 -le 1", True),
            ("bash", "1==0", None),
            ("bash", "-0 != 0", None),
            ("bash", "0", None),
        ):
            with self.subTest(language=language, condition=condition):
                self.assertIs(_constant_condition(condition, language), expected)

    def test_cleanup_honors_the_edit_limit(self) -> None:
        source = "let value = 2;  \nif (false) { 31; }\nif (false) { 32; }\n"
        with patch("script_cleanup.MAX_CLEANUP_EDITS", 2):
            cleaned, changes = clean_script(source, "javascript")
        self.assertEqual(cleaned, "let value = 2;\n;\nif (false) { 32; }\n")
        self.assertEqual(len(changes), 2)

    def test_formatting_preserves_comments_and_applies_to_active_code(self) -> None:
        source = "if (false) {}  // note  \nif (true) { 12; }  \n"
        cleaned, changes = clean_script(source, "javascript")
        self.assertEqual(cleaned, ";  // note  \nif (true) { 12; }\n")
        self.assertEqual([(change.kind, change.line) for change in changes], [
            ("dead-code", 1), ("formatting", 2),
        ])

    def test_cleanup_resumes_after_simple_substitutions_without_editing_them(self) -> None:
        for language, prefix, block, replacement in (
            ("bash", 'dir=$(pwd)\nprintf "%s" "${dir} $(pwd)"\n',
             "if [[ 1 != 1 ]]; then :; fi\n", "[[ 1 == 1 ]]\n"),
            ("powershell", '$path = "$(Get-Location)"\n', "if ($false) {}\n", "\n"),
        ):
            with self.subTest(language=language):
                cleaned, changes = clean_script(prefix + block, language)
                self.assertEqual(cleaned, prefix + replacement)
                self.assertEqual([change.line for change in changes], [prefix.count("\n") + 1])

    def test_javascript_removes_zero_iteration_loops_in_the_middle_of_a_function(self) -> None:
        source = (
            "function assemble() {\r\n"
            "    const label = 'start';\r\n"
            "    while (true && (2 > 3)) { 801; }\r\n"
            "    for (let _counter2 = -1; (_counter2 > 0) || false; ++_counter2) {\n"
            "        802;\n"
            "    }\r\n"
            "    for (; false; i--) {}\r\n"
            "    for (let i = 0; i < 2; i++) { 803; }\r\n"
            "    return label;\r\n"
            "}\r\n"
        )
        cleaned, changes = clean_script(source, "javascript")
        self.assertEqual(
            cleaned,
            "function assemble() {\r\n    const label = 'start';\r\n    ;\r\n    ;\n\n"
            "\r\n    ;\r\n    for (let i = 0; i < 2; i++) { 803; }\r\n    return label;\r\n}\r\n",
        )
        self.assertEqual([(change.kind, change.line) for change in changes], [
            ("dead-code", 3), ("dead-code", 4), ("dead-code", 7),
        ])

    def test_powershell_removes_loops_with_a_false_test_and_no_initializer(self) -> None:
        source = (
            "$count = 9\n"
            "WHILE (2 -gt 3) { 801 }\n"
            "for (; $false; $count++) { 802 }\n"
            "for ($count = 1; $false; $count++) { 803 }\n"
            "while ($count -gt 0) { 804 }\n"
            "$count\n"
        )
        cleaned, changes = clean_script(source, "powershell")
        self.assertEqual(
            cleaned,
            "$count = 9\n\n\nfor ($count = 1; $false; $count++) { 803 }\n"
            "while ($count -gt 0) { 804 }\n$count\n",
        )
        self.assertEqual([change.line for change in changes], [2, 3])

    def test_bash_removes_while_until_and_for_when_no_iteration_is_possible(self) -> None:
        source = (
            "printf start\n"
            "while [[ 1 -eq 0 ]]; do :; done\n"
            "until [[ 1 == 1 ]]; do\n    :\ndone\n"
            "for item in; do :; done\n"
            "for item in one; do :; done\n"
            "while [[ 1 == 1 ]]; do :; done\n"
            "until [[ 1 == 0 ]]; do :; done\n"
            "printf done\n"
        )
        cleaned, changes = clean_script(source, "bash")
        self.assertEqual(
            cleaned,
            "printf start\n[[ 1 == 1 ]]\n[[ 1 == 1 ]]\n\n\n[[ 1 == 1 ]]\n"
            "for item in one; do :; done\nwhile [[ 1 == 1 ]]; do :; done\n"
            "until [[ 1 == 0 ]]; do :; done\nprintf done\n",
        )
        self.assertEqual([change.line for change in changes], [2, 3, 6])

    def test_loop_cleanup_preserves_do_while_and_protected_text(self) -> None:
        cases = (
            ("javascript", "do { record(); }\nwhile (false)\n{ 999; }\n"),
            ("powershell", "do { Write-Output ok }\nwhile ($false)\n{ 999 }\n"),
            ("javascript", "const value = \x60text\nwhile (false) {}\n\x60;\n"),
            ("javascript", "while (false) { var retained; }\n"),
            ("bash", "while [[ 2 -eq 1 ]]; do :; done > report.txt\n"),
        )
        for language, source in cases:
            with self.subTest(language=language, source=source):
                self.assertEqual(clean_script(source, language), (source, ()))

    def test_for_condition_rejects_side_effects_and_unsupported_clauses(self) -> None:
        cases = (
            ("javascript", "let i = 1; i < 0; ++i", False),
            ("javascript", "let i = 1; i < 2; --i", True),
            ("javascript", "let i = 0; i < limit; i++", None),
            ("javascript", "let i = setup(); false; i++", None),
            ("javascript", "var i = 0; false; i++", None),
            ("javascript", "i = 0; false; i++", None),
            ("javascript", "let false = 0; false; i++", None),
            ("javascript", "let i = 0, j = 1; false; i++", None),
            ("javascript", "; false; ++i++", None),
            ("javascript", ";;", None),
            ("javascript", "false", None),
            ("powershell", "; $false; ++$i", False),
            ("powershell", "$i = 0; $false; $i++", None),
        )
        for language, header, expected in cases:
            with self.subTest(language=language, header=header):
                self.assertIs(_constant_for_condition(header, language), expected)
