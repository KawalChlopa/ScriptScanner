"""Zaufane reguly i programy adapterow. Tresc probki trafia wylacznie jako dane."""

# id -> (tytul, waznosc, opis)
RULE_DETAILS = {
    "YARA-PS-001": (
        "Pobieranie i dynamiczne wykonanie", "high",
        "Sygnatura YARA laczy nazwe metody pobierania z Invoke-Expression.",
    ),
    "YARA-JS-001": (
        "Synchroniczne uruchamianie procesu Node.js", "high",
        "Sygnatura YARA laczy nazwe modulu child_process z execSync.",
    ),
    "YARA-SH-001": (
        "Interaktywna powloka i polaczenie TCP", "high",
        "Sygnatura YARA laczy uruchomienie bash -i z pseudo-urzadzeniem /dev/tcp.",
    ),
    "SEMGREP-JS-001": (
        "Proces potomny Node.js", "high",
        "Semgrep wykryl bezposrednie wywolanie exec z modulu child_process.",
    ),
    "SEMGREP-SH-001": (
        "Dynamiczne wykonanie Bash", "high",
        "Semgrep wykryl instrukcje eval w drzewie skladni Bash.",
    ),
    "ESPRIMA-JS-001": (
        "Dynamiczne wykonanie JavaScript w AST", "high",
        "Wywolanie eval albo Function moze interpretowac dane jako kod.",
    ),
    "PSAST-001": (
        "Dynamiczne polecenie PowerShell w AST", "high",
        "Parser rozpoznal wywolanie Invoke-Expression albo aliasu iex.",
    ),
    "PSAST-002": (
        "Tworzenie ScriptBlock z tekstu", "high",
        "Parser rozpoznal statyczne wywolanie ScriptBlock.Create.",
    ),
}

# Przekazywane do kompilatora YARA ze stalego argumentu. Brak modulow i include.
YARA_RULES = r"""
rule script_download_and_eval {
    strings:
        $download = "DownloadString" ascii wide nocase fullword
        $execute = "Invoke-Expression" ascii wide nocase fullword
    condition:
        all of them
}
rule node_sync_child_process {
    strings:
        $process = "child_process" ascii wide fullword
        $execute = "execSync" ascii wide fullword
    condition:
        all of them
}
rule bash_interactive_tcp {
    strings:
        $socket = "/dev/tcp/" ascii wide
        $shell = "bash -i" ascii wide fullword
    condition:
        all of them
}
"""

YARA_WORKER = """
import json
import sys
import yara

rules = yara.compile(source=sys.argv[1], includes=False)
matches = rules.match(data=sys.stdin.buffer.read(), timeout=5)
rule_ids = {
    "script_download_and_eval": "YARA-PS-001",
    "node_sync_child_process": "YARA-JS-001",
    "bash_interactive_tcp": "YARA-SH-001",
}
print(json.dumps({"items": [{"id": rule_ids[match.rule], "line": 1}
                            for match in matches], "incomplete": False}))
"""

SEMGREP_RULES = {
    "rules": [
        {
            "id": "SEMGREP-JS-001",
            "languages": ["javascript"],
            "severity": "ERROR",
            "message": RULE_DETAILS["SEMGREP-JS-001"][2],
            "pattern-either": [
                {"pattern": 'require("child_process").exec(...)'},
                {"pattern": 'require("node:child_process").exec(...)'},
            ],
        },
        {
            "id": "SEMGREP-SH-001",
            "languages": ["bash"],
            "severity": "ERROR",
            "message": RULE_DETAILS["SEMGREP-SH-001"][2],
            "pattern": "eval ...",
        },
    ],
}

MAX_UNUSED_FUNCTIONS = 100
MAX_UNUSED_FUNCTION_CHARS = 8192
MAX_TRACKED_JS_NAMES = 20_000
ESPRIMA_WORKER = f"""
max_unused_functions = {MAX_UNUSED_FUNCTIONS}
max_unused_function_chars = {MAX_UNUSED_FUNCTION_CHARS}
max_tracked_names = {MAX_TRACKED_JS_NAMES}
""" + """
import json
import re
import sys
import esprima

source = sys.stdin.buffer.read().decode("utf-8")
if source.startswith("#!"):
    source = "\\n" + source.partition("\\n")[2]
mode = sys.argv[1] if len(sys.argv) > 1 else ""
collect = bool(mode) and not re.search(r"[\\r\\u2028\\u2029]", source)
parsers = (
    (esprima.parseModule,) if mode == "module-functions"
    else (esprima.parseScript, esprima.parseModule)
)
for parse in parsers:
    try:
        tree = parse(source, loc=True)
    except esprima.Error:
        continue
    break
else:
    print('{"items": [], "incomplete": true}')
    sys.exit(0)

items = []
declarations = []
names = {} if collect else None
function_types = {"FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"}
if collect and tree.sourceType == "module":
    declarations.extend(node for node in tree.body if node.type == "FunctionDeclaration")
pending = [tree]
while pending and len(items) <= 500:
    node = pending.pop()
    if names is not None:
        if node.type in {"WithStatement", "DebuggerStatement"}:
            names = None
        elif node.type == "Identifier":
            name = node.name
            if name in {"eval", "Function"} or len(names) >= max_tracked_names:
                names = None
            else:
                start = (node.loc.start.line, node.loc.start.column)
                end = (node.loc.end.line, node.loc.end.column)
                first, last = names.get(name, (start, end))
                names[name] = (min(first, start), max(last, end))
        elif node.type in function_types and node.body.type == "BlockStatement":
            declarations.extend(
                child for child in node.body.body if child.type == "FunctionDeclaration"
            )
    if node.type in {"CallExpression", "NewExpression"}:
        callee = node.callee
        name = None
        if callee.type == "Identifier":
            name = callee.name
        elif (callee.type == "MemberExpression" and callee.object.type == "Identifier"
              and callee.object.name in {"globalThis", "window", "global"}):
            prop = callee.property
            if callee.computed and prop.type == "Literal":
                name = prop.value if isinstance(prop.value, str) else None
            elif not callee.computed and prop.type == "Identifier":
                name = prop.name
        if name in {"eval", "Function"}:
            items.append({"id": "ESPRIMA-JS-001", "line": node.loc.start.line})
    for key, child in reversed(tuple(vars(node).items())):
        if key == "loc":
            continue
        if isinstance(child, esprima.nodes.Node):
            pending.append(child)
        elif isinstance(child, list):
            pending.extend(item for item in reversed(child) if isinstance(item, esprima.nodes.Node))
unused_functions = []
if names is not None and not pending and declarations:
    lines = source.split("\\n")
    previous_end = 0
    for node in sorted(declarations, key=lambda node: (node.loc.start.line, node.loc.start.column)):
        if not node.id or node.id.name == "arguments":
            continue
        start = (node.loc.start.line, node.loc.start.column)
        end = (node.loc.end.line, node.loc.end.column)
        first, last = names[node.id.name]
        if first < start or last > end or start[0] <= previous_end:
            continue
        first_line = lines[start[0] - 1]
        last_line = lines[end[0] - 1]
        if (first_line[:start[1]].strip(" \\t") or last_line[end[1] - 1:end[1]] != "}"
                or last_line[end[1]:].strip(" \\t")):
            continue
        # Bound the amount of source recorded as a transformation.
        if end[0] - start[0] >= max_unused_function_chars:
            continue
        if sum(len(line) + 1 for line in lines[start[0] - 1:end[0]]) > max_unused_function_chars:
            continue
        unused_functions.append([start[0], end[0]])
        previous_end = end[0]
        if len(unused_functions) == max_unused_functions:
            break
print(json.dumps({"items": items, "incomplete": False, "unused_functions": unused_functions}))
"""

POWERSHELL_WORKER = r"""
$ErrorActionPreference = 'Stop'
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$source = [Console]::In.ReadToEnd()
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput(
    $source, [ref]$tokens, [ref]$errors)
$items = [Collections.Generic.List[object]]::new()
foreach ($node in $ast.FindAll({
    param($item)
    $item -is [System.Management.Automation.Language.CommandAst] -or
    $item -is [System.Management.Automation.Language.InvokeMemberExpressionAst]
}, $true)) {
    $id = $null
    if ($node -is [System.Management.Automation.Language.CommandAst]) {
        $name = $node.GetCommandName()
        if ($name -match '^(Microsoft\.PowerShell\.Utility\\)?(iex|Invoke-Expression)$') {
            $id = 'PSAST-001'
        }
    } elseif ($node.Static -and
              $node.Expression -is [System.Management.Automation.Language.TypeExpressionAst] -and
              $node.Expression.TypeName.FullName -in @('ScriptBlock', 'System.Management.Automation.ScriptBlock') -and
              $node.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
              $node.Member.Value -eq 'Create') {
        $id = 'PSAST-002'
    }
    if ($id) {
        $items.Add(@{id = $id; line = $node.Extent.StartLineNumber})
        if ($items.Count -gt 500) { break }
    }
}
@{items = $items.ToArray(); incomplete = ($errors.Length -gt 0)} |
    Microsoft.PowerShell.Utility\ConvertTo-Json -Compress -Depth 4
"""
