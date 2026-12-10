"""Statyczne porządkowanie kopii skryptu w rozpoznanych kontekstach."""

from __future__ import annotations

import operator
import re
from collections import deque
from heapq import merge

from models import Transformation, UnusedFunction

MAX_CLEANUP_EDITS = 1000
SMART_QUOTES = "‘’‚‛“”„‟"

# These are lexical boundaries, not complete grammars. An ambiguous boundary
# protects the remainder of the source from edits.
SPECIAL = {
    "javascript": re.compile(r"""//|/\*|<!--|^[ \t]*-->|\#!|['"`/\\]""", re.M),
    "powershell": re.compile(r"""<#|@['"]|['"`#‘’‚‛“”„‟]"""),
    "bash": re.compile(r"""\n|<<<|<<-?|\$'|\$\(|\$\{|['"`#\\]"""),
}
COMMENT_END = {"/*": "*/", "<#": "#>"}
SIMPLE_PARAMETER = r"\$\{[A-Za-z_][A-Za-z_0-9]*\}"
SIMPLE_SUBSTITUTION = r"\$\([ \t]*[\w.-]+(?:[ \t]+[\w.-]+)*[ \t]*\)"
BASH_EXPANSION = re.compile(SIMPLE_PARAMETER + "|" + SIMPLE_SUBSTITUTION)
QUOTED = {
    "javascript": {
        "'": re.compile(r"\\[\s\S]|'"),
        '"': re.compile(r'\\[\s\S]|"'),
        "`": re.compile(r"\\[\s\S]|\$\{[ \t]*[\w$.]+[ \t]*\}|\$\{|`"),
    },
    "powershell": {
        "'": re.compile(r"''|['" + SMART_QUOTES + "]"),
        '"': re.compile(r'`[\s\S]|""|' + SIMPLE_SUBSTITUTION + r'|\$\(|["' + SMART_QUOTES + "]"),
    },
    "bash": {
        "'": re.compile("'"),
        "$'": re.compile(r"\\[\s\S]|'"),
        '"': re.compile(
            r'\\[\s\S]|' + BASH_EXPANSION.pattern + r'|\$\(|\$\{|[`"]',
        ),
        "`": re.compile(r"\\[\s\S]|`"),
    },
}
UNSUPPORTED_IN_QUOTE = {"`": {"${"}, '"': {"$(", "${", "`"}}
JS_REGEX = re.compile(
    r"/(?:\\[^\r\n]|\[(?:\\[^\r\n]|[^\[\]\\\r\n])*\]|[^/\[\\\r\n])*/(?P<flags>[a-zA-Z]*)"
)
JS_WORD = re.compile(r"[\w$]+$")
JS_REGEX_PREFIXES = {
    "case", "default", "delete", "do", "else", "extends", "in", "instanceof",
    "new", "return", "throw", "typeof", "void",
}
JS_CONTEXTUAL_KEYWORDS = {"await", "of", "yield"}
HERE_WORD = re.compile(r"""[ \t]*(?P<quote>['"]?)(?P<word>[\w.-]+)(?P=quote)(?=[\s;|&()<>]|$)""")
LINE_ENDING = re.compile(r"\r?\n")
PROTECTED_CHARS = re.compile(r"[^\r\n]+")
NEXT_CODE = re.compile(r"[^\s\ufeff\x01]")
ALTERNATIVE = re.compile(r"els(?:eif|e)\b", re.IGNORECASE)
NONSTANDARD_LINE_ENDING = re.compile(r"\r(?!\n)|[\u2028\u2029]")
DO_STATEMENT = re.compile(r"(?<![\w$])do(?![\w$])", re.IGNORECASE)

INTEGER = re.compile(r"-?(?:0|[1-9][0-9]{0,8})")
JS_IDENTIFIER = r"[A-Za-z_$][A-Za-z0-9_$]*"
JS_RESERVED = frozenset(
    "arguments await break case catch class const continue debugger default delete do else enum "
    "eval export extends false finally for function if implements import in instanceof "
    "interface let new null package private protected public return static super switch "
    "this throw true try typeof var void while with yield".split()
)
FOR_LOCAL = re.compile(rf"let[ \t\r\n]+(?P<name>{JS_IDENTIFIER})[ \t\r\n]*=[ \t\r\n]*"
                       rf"(?P<value>{INTEGER.pattern})")
LOOP_VARIABLE = {
    "javascript": re.compile(JS_IDENTIFIER),
    "powershell": re.compile(r"\$[A-Za-z_][A-Za-z_0-9]*"),
}
STEP_OPERATORS = ("++", "--")
BRACE_BODY_LINE = re.compile(r"[ \t]*(?:(?:[0-9]+[ \t]*)?;[ \t]*)*(?:[0-9]+[ \t]*)?")
EXPRESSION_TOKEN = re.compile(
    rf"===|!==|==|!=|<=|>=|&&|\|\||-[a-zA-Z]+|{JS_IDENTIFIER}|-?[0-9]+|[^ \t\r\n]"
)
COMPARISON = {
    "==": operator.eq, "===": operator.eq, "-eq": operator.eq,
    "!=": operator.ne, "!==": operator.ne, "-ne": operator.ne,
    ">": operator.gt, "-gt": operator.gt, ">=": operator.ge, "-ge": operator.ge,
    "<": operator.lt, "-lt": operator.lt, "<=": operator.le, "-le": operator.le,
}
# PowerShell's logical operators share one precedence. Bash negates a whole
# comparison, whereas JavaScript and PowerShell negation bind to the operand.
PRECEDENCE = {
    "javascript": {
        "||": 1, "&&": 2, "==": 4, "===": 4, "!=": 4, "!==": 4,
        "<": 5, ">": 5, "<=": 5, ">=": 5,
    },
    "powershell": {
        "-and": 1, "-or": 1, "-xor": 1,
        "-eq": 4, "-ne": 4, "-lt": 4, "-le": 4, "-gt": 4, "-ge": 4,
    },
    "bash": {
        "||": 1, "&&": 2, "==": 4, "!=": 4,
        "-eq": 4, "-ne": 4, "-lt": 4, "-le": 4, "-gt": 4, "-ge": 4,
    },
}
BOOLEAN = {"javascript": {"true": True, "false": False},
           "powershell": {"$true": True, "$false": False}, "bash": {}}
NOT = {"javascript": {"!"}, "powershell": {"!", "-not"}, "bash": {"!"}}

BRACE_BLOCK = (
    r"^[ \t]*(?P<keyword>if|while|for)[ \t]*\((?P<condition>[^{}\x00\x01]{1,512})\)"
    r"[ \t\r\n]{0,512}"
    r"\{(?P<body>[0-9; \t\r\n]{0,2048})\}"
)
BASH_SEPARATOR = r"(?:[ \t]*;|[ \t]*\r?\n)[ \t\r\n]{0,512}"
BASH_NO_OP_BODY = r"[ \t\r\n]{1,512}:[ \t]*(?:;|\r?\n)[ \t\r\n]{0,512}"
BASH_BLOCK = (
    r"^[ \t]*(?P<keyword>(?P<if_keyword>if)|while|until)[ \t]+\[\[[ \t]+"
    r"(?P<condition>[^\[\]\x00\x01]{1,512})[ \t]+\]\]"
    + BASH_SEPARATOR + r"(?(if_keyword)then|do)"
    + BASH_NO_OP_BODY + r"(?(if_keyword)fi|done)"
)
BASH_EMPTY_FOR = (
    r"^[ \t]*(?P<keyword>for)[ \t]+[A-Za-z_][A-Za-z_0-9]*[ \t]+in"
    + BASH_SEPARATOR + "do" + BASH_NO_OP_BODY + "done"
)
TRAILING_SPACE = re.compile(r"(?P<formatting>(?<![ \t])[ \t]+)(?=\r?$)", re.M)
STATEMENT_END = r"(?=[ \t\x01]*\r?$)"
DEAD_BLOCK = {
    "javascript": (re.compile(BRACE_BLOCK + r"(?:[ \t]*;)?" + STATEMENT_END, re.M),),
    "powershell": (re.compile(BRACE_BLOCK + STATEMENT_END, re.M | re.I),),
    "bash": (re.compile(BASH_BLOCK + STATEMENT_END, re.M),
             re.compile(BASH_EMPTY_FOR + STATEMENT_END, re.M)),
}
NO_OP = {"javascript": ";", "powershell": "", "bash": "[[ 1 == 1 ]]"}
LOOP_START = re.compile(r"[ \t]*(?:for|while|until)\b", re.IGNORECASE)
REMOVAL_COMMENT = {
    "javascript": "/* {} */",
    "powershell": "<# {} #>",
    "bash": "# {}",
}
ESCAPE = {"javascript": "\\", "powershell": "`", "bash": "\\"}


def _javascript_slash_end(text: str, start: int) -> int:
    """Skip a recognizable regex literal or keep scanning after division."""
    cursor = start
    while cursor and text[cursor - 1] in " \t\r\n":
        cursor -= 1
    preceding = text[cursor - 1] if cursor else ""
    word_match = JS_WORD.search(text, max(0, cursor - 16), cursor)
    word = word_match[0] if word_match else ""
    if word_match and (word in JS_REGEX_PREFIXES or word in JS_CONTEXTUAL_KEYWORDS):
        before_word = word_match.start()
        while before_word and text[before_word - 1] in " \t\r\n":
            before_word -= 1
        if before_word and text[before_word - 1] == ".":
            return start + 1
    elif word or (preceding and preceding in "]'\"`"):
        return start + 1
    if not cursor or preceding in "=([,:;!?{" or word in JS_REGEX_PREFIXES:
        match = JS_REGEX.match(text, start)
        if match and "v" not in match["flags"]:
            return match.end()
    return len(text)


def _quoted_end(text: str, start: int, token: str, language: str) -> int:
    for match in QUOTED[language][token].finditer(text, start):
        if match[0] == token[-1]:
            return match.end()
        if match[0] in UNSUPPORTED_IN_QUOTE.get(token, ()) or (
            language == "powershell" and match[0] in SMART_QUOTES
        ):
            break
    return len(text)


def _lexical_view(text: str, language: str) -> str:
    """Mask quoted data and comments while retaining offsets and newlines."""
    parts = []
    heredocs: deque[tuple[re.Pattern[str], bool]] = deque()
    special = SPECIAL[language]
    cursor = copied_until = escaped_until = 0
    while match := special.search(text, cursor):
        start, cursor = match.span()
        delimiter = match[0]
        marker = "\x00"

        if delimiter in COMMENT_END:
            end = COMMENT_END[delimiter]
            close = text.find(end, cursor)
            cursor = len(text) if close < 0 else close + len(end)
            marker = "\x01"
        elif delimiter in {"//", "<!--", "#!", "#"} or delimiter.endswith("-->"):
            if language == "bash" and start and start == escaped_until and text[start - 1] == "\n":
                cursor = len(text)
            elif language == "bash" and start and (
                text[start - 1] not in " \t\r\n;|&()<>" or start == escaped_until
            ):
                continue
            else:
                newline = LINE_ENDING.search(text, cursor)
                cursor = newline.start() if newline else len(text)
                marker = "\x01"
        elif delimiter in QUOTED[language]:
            cursor = _quoted_end(text, cursor, delimiter, language)
        elif delimiter.startswith("@"):
            end = re.compile(r"^" + delimiter[-1] + r"@", re.M)
            close = end.search(text, cursor)
            cursor = close.end() if close else len(text)
        elif delimiter == "/":
            cursor = _javascript_slash_end(text, start)
            if cursor == start + 1:
                continue
        elif delimiter in {"\\", "`"}:
            newline = LINE_ENDING.match(text, cursor)
            cursor = newline.end() if newline else min(cursor + 1, len(text))
            escaped_until = cursor
        elif delimiter in {"$(", "${"}:
            expansion = BASH_EXPANSION.match(text, start)
            cursor = expansion.end() if expansion else len(text)
        elif delimiter in {"<<", "<<-"}:
            word = HERE_WORD.match(text, cursor)
            if not word:
                cursor = len(text)
            else:
                tabs = r"\t*" if delimiter == "<<-" else ""
                end = re.compile(r"^" + tabs + re.escape(word["word"]) + r"\r?$", re.M)
                heredocs.append((end, bool(word["quote"])))
                cursor = word.end()
                continue
        elif delimiter == "\n":
            if not heredocs:
                continue
            while heredocs:
                end, quoted = heredocs.popleft()
                close = end.search(text, cursor)
                if close is None or (
                    not quoted and text[max(0, close.start() - 3):close.start()].endswith(
                        ("\\\n", "\\\r\n")
                    )
                ):
                    cursor = len(text)
                    break
                cursor = min(close.end() + 1, len(text))
        elif delimiter == "<<<":
            continue
        else:
            cursor = len(text)

        parts.append(text[copied_until:start])
        parts.append(
            PROTECTED_CHARS.sub(lambda span, fill=marker: fill * len(span[0]), text[start:cursor])
        )
        copied_until = cursor
    parts.append(text[copied_until:])
    return "".join(parts)


def _constant_condition(
    condition: str, language: str, local: tuple[str, int] | None = None,
) -> bool | None:
    """Interpret literals, listed operators and an optional loop-local integer."""
    condition = condition.lower() if language == "powershell" else condition
    tokens = EXPRESSION_TOKEN.findall(condition)
    if len(tokens) > 64 or (language == "bash" and (condition.split() != tokens or "-0" in tokens)):
        return None
    precedence = PRECEDENCE[language]
    boolean = BOOLEAN[language]
    negate = NOT[language]
    remaining = deque((*tokens, ""))

    def expression(minimum: int) -> bool | int:
        atom = remaining.popleft()
        if atom in negate:
            operand = expression(3 if language == "bash" else 6)
            if not isinstance(operand, bool):
                raise ValueError
            value = not operand
        elif atom == "(":
            value = expression(1)
            if remaining.popleft() != ")":
                raise ValueError
        elif atom in boolean:
            value = boolean[atom]
        elif INTEGER.fullmatch(atom):
            value = int(atom)
        elif local and atom == local[0]:
            value = local[1]
        else:
            raise ValueError

        while (level := precedence.get(remaining[0], 0)) >= minimum:
            operation = remaining.popleft()
            right = expression(level + 1)
            if type(value) is not type(right):
                raise ValueError
            if operation in COMPARISON:
                if language == "bash" and isinstance(value, bool):
                    raise ValueError
                if isinstance(value, bool) and operation in {"<", ">", "<=", ">=", "-lt",
                                                              "-gt", "-le", "-ge"}:
                    raise ValueError
                value = COMPARISON[operation](value, right)
            elif not isinstance(value, bool):
                raise ValueError
            elif operation in {"&&", "-and"}:
                value = value and right
            elif operation in {"||", "-or"}:
                value = value or right
            else:
                value = value != right
        return value

    try:
        value = expression(1)
    except ValueError:
        return None
    return value if remaining[0] == "" and isinstance(value, bool) else None


def _constant_for_condition(header: str, language: str) -> bool | None:
    """Check the first condition of a for loop with side-effect-free setup."""
    clauses = header.split(";")
    if len(clauses) != 3:
        return None
    initial, condition, repeat = (clause.strip(" \t\r\n") for clause in clauses)
    if repeat:
        # A step expression is never evaluated for a zero-iteration loop.
        if repeat.startswith(STEP_OPERATORS):
            operation, variable = repeat[:2], repeat[2:]
        else:
            operation, variable = repeat[-2:], repeat[:-2]
        if (
            operation not in STEP_OPERATORS
            or not LOOP_VARIABLE[language].fullmatch(variable)
            or variable in JS_RESERVED
        ):
            return None
    local = None
    if initial:
        if language != "javascript":
            return None
        binding = FOR_LOCAL.fullmatch(initial)
        if not binding or binding["name"] in JS_RESERVED:
            return None
        local = (binding["name"], int(binding["value"]))
    return _constant_condition(condition, language, local)


def _is_dead_block(match: re.Match[str], language: str, first_do: int) -> bool:
    keyword = match["keyword"].lower()
    if keyword == "for":
        return language == "bash" or _constant_for_condition(match["condition"], language) is False
    if keyword == "while" and match.start() > first_do:
        return False  # A previous do can give this while a different grammatical role.
    condition = _constant_condition(match["condition"], language)
    expected = keyword == "until"
    return condition is expected


def clean_script(text: str, language: str) -> tuple[str, tuple[Transformation, ...]]:
    """Remove recognized inert blocks and trailing whitespace from a copy."""
    if language not in DEAD_BLOCK or NONSTANDARD_LINE_ENDING.search(text):
        return text, ()
    masked = _lexical_view(text, language)
    do_statement = DO_STATEMENT.search(masked) if language != "bash" else None
    first_do = do_statement.start() if do_statement else len(masked)
    parts: list[str] = []
    changes: list[Transformation] = []
    cursor = 0
    line = 1
    escape = ESCAPE[language]
    continuation = (escape + "\n", escape + "\r\n")
    candidates = (pattern.finditer(masked) for pattern in DEAD_BLOCK[language])
    matches = merge(*candidates, TRAILING_SPACE.finditer(masked), key=re.Match.start)
    for match in matches:
        start, end = match.span()
        if start < cursor or text[max(0, start - 3):start].endswith(continuation):
            continue
        original = text[start:end]
        if match.lastgroup == "formatting":
            if start and text[start - 1] == escape:
                continue
            kind, replacement = "formatting", ""
        else:
            if not _is_dead_block(match, language, first_do):
                continue
            if language != "bash":
                next_code = NEXT_CODE.search(masked, end)
                if next_code and (
                    ALTERNATIVE.match(masked, next_code.start())
                    or (language == "powershell" and next_code[0] == "|")
                ):
                    continue
                if not all(BRACE_BODY_LINE.fullmatch(body) for body in match["body"].splitlines()):
                    continue
            kind = "dead-code"
            statement = NO_OP[language]
            indent = original[:len(original) - len(original.lstrip(" \t"))]
            replacement = (indent + statement if statement else "") + "".join(
                LINE_ENDING.findall(original)
            )
        line += text.count("\n", cursor, start)
        changes.append(Transformation(kind, line, original, replacement))
        parts.extend((text[cursor:start], replacement))
        line += original.count("\n")
        cursor = end
        if len(changes) == MAX_CLEANUP_EDITS:
            break
    parts.append(text[cursor:])
    return "".join(parts), tuple(changes)


def remove_unused_functions(
    text: str, functions: list[UnusedFunction],
) -> tuple[str, tuple[Transformation, ...]]:
    """Blank whole JavaScript declarations while keeping line endings and directive boundaries."""
    if not functions or NONSTANDARD_LINE_ENDING.search(text):
        return text, ()
    lines = text.split("\n")
    if any(not 1 <= function.first_line <= function.last_line <= len(lines)
           for function in functions):
        return text, ()
    changes = []
    for function in functions:
        start, end = function.first_line - 1, function.last_line
        original_lines = lines[start:end]
        indent = original_lines[0][:len(original_lines[0]) - len(original_lines[0].lstrip(" \t"))]
        replacement = ["\r" if line.endswith("\r") else "" for line in original_lines]
        replacement[0] = f"{indent};{replacement[0]}"
        lines[start:end] = replacement
        changes.append(Transformation(
            "unused-function", function.first_line, "\n".join(original_lines),
            "\n".join(replacement),
        ))
    return "\n".join(lines), tuple(changes)


def annotate_removed_code(
    text: str, language: str, cleanup: tuple[Transformation, ...],
    removed: tuple[Transformation, ...],
) -> str:
    """Mark omissions on their first line in the readable copy."""
    annotations = {change.line: change for change in cleanup if change.kind == "dead-code"}
    for function in removed:
        last_line = function.line + function.original.count("\n")
        for line in range(function.line, last_line + 1):
            annotations.pop(line, None)
        annotations[function.line] = function
    if not annotations:
        return text

    template = REMOVAL_COMMENT[language]
    lines = text.split("\n")
    for number, change in annotations.items():
        if change.kind == "unused-function":
            detail = "usunięto nieużywaną funkcję"
        elif LOOP_START.match(change.original):
            detail = "usunięto pętlę o zerowej liczbie iteracji"
        else:
            detail = "usunięto martwy blok"

        last_line = number + change.original.count("\n")
        location = f"linia {number}" if last_line == number else f"linie {number}–{last_line}"
        label = f"ScriptScanner: {detail} ({location} w oryginale)"
        statement = change.transformed.partition("\n")[0].removesuffix("\r")
        current = lines[number - 1]
        comment = template.format(label)
        if language == "bash" and "#" in current:
            body = current.removesuffix("\r")
            lines[number - 1] = f"{body} | {label}{current[len(body):]}"
        elif statement:
            lines[number - 1] = f"{statement} {comment}{current[len(statement):]}"
        else:
            indent = change.original[:len(change.original) - len(change.original.lstrip(" \t"))]
            lines[number - 1] = f"{indent}{comment}{current}"
    return "\n".join(lines)
