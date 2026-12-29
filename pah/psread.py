"""PowerShell, written the way a Unix shell would say it.

The guard reads commands as bash does. PowerShell runs what stands in its blocks, brackets and strings by rules of its own:
`if ($x) { rm a }`, `$n = rm a`, `. 'rm' a`, `icm { rm a }`, `iex 'a ''b'' c'`. as_shell() puts every command it finds there on
a line of its own, with the quotation marks of a Unix shell and with what its variables hold. Nothing is run, and nothing is looked up.
"""

from __future__ import annotations

import os
import re
from functools import cmp_to_key
from itertools import permutations

from .lazyre import lazy
from .plaindata import dataclass, field
from .shellnames import MAY_RUN

ON_WINDOWS = os.name == "nt"
DEEPEST = 40  # blocks inside blocks
TOO_DEEP = "$(" * 20 + "true" + ")" * 20  # what the reader of commands cannot read to the end either, and asks about
LONGEST = 100_000  # what a text may grow to while its variables are filled in
MOST_AGAIN = 400_000  # characters of functions, blocks and texts that are read once more with what they are given
MOST_WAYS = 40  # how often a command is read again as if some of its blocks had been left out

_SINGLE, _DOUBLE = "'\u2018\u2019\u201a\u201b", '"\u201c\u201d\u201e'  # PowerShell takes the curly ones as well
_DASHES = dict.fromkeys(map(ord, "\u2013\u2014\u2015"), "-")
_MAY_BE = lazy(r"[{($'\"\\`\r\u2013-\u2015\u2018-\u201e\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]|<#|(?:^|[;&|\n])\s{0,40}\.\s|\]::[^\n;|&=]{1,200}=|\b(?:return|throw|exit)\s|--%|\s-[A-Za-z]{2,30}:|\|\s{0,40}(?:%|foreach|foreach-object|rm|ri|del|erase|rd|rmdir|remove-item|gc|cat|type|get-content|clc|clear-content)\b|\|\s{0,40}%|\|[ \t]{0,40}[\n#]|\n[ \t]{0,40}\||,\s{0,9}(?:[~./]|[A-Za-z]:/)|\b(?:sal|nal|set-alias|new-alias)\s|\b(?:alias|function|variable):", re.I)
_LOOKS_LIKE_IT = lazy(r"(?-i:\b[A-Z][a-z]{2,15}-[A-Z][A-Za-z]{2,30}\b)|\b(?:add|clear|copy|get|invoke|move|new|out|remove|set|start|stop|write)-(?:alias|childitem|command|content|expression|file|item(?:property)?|job|object|process"
                      r"|restmethod|service|variable|webrequest)\b|\$(?:true|false|null|psitem|env:\w)|\b(?:iex|iwr|irm|icm|gci|gcm|saps|spps)\s|\s-(?:i?like|i?match|notmatch|notlike|contains|join|replace)\s"
                      r"|\]::\w|<#|@['\"]\n|(?:^|[;{|(])\s{0,20}(?:foreach|if|while|switch)\s{0,9}\([^\n]{0,300}\)\s{0,9}\{", re.I)
_NOTHING = r"(?:\s|`\s|#[^\n]*(?![^\n])|<#(?:[^#]|#(?!>))*#>)*"  # blanks, line ends and remarks
_UP_TO_MORE = lazy(_NOTHING)
_PIPE_BELOW = lazy(_NOTHING + r"\|(?!\|)")
_LOOKS_LIKE_UNIX = lazy(r"\\[\"'$`(]|<<|\b(?:then|fi|done|esac)\b|\[\[\s|/dev/|(?:^|[;&|(\n]\s{0,9})\w{1,60}=\S|[^\S\n]\\\r?\n")
_SETS = lazy(r"(?:\[[\w.,\[\] ]{1,80}\]\s{0,3}){0,3}\$(?:\{([^}\n]{1,80})\}|((?:[A-Za-z]{1,12}:)?\w{1,80}))(\.\w{1,60}|\[(?:'[^'\n]{0,80}'|\"[^\"\n`(]{0,80}\"|[^\]\n()'\"`]{0,80})\]){0,4}"
             r"(\s{0,9},\s{0,9}\$[\w:]{1,60}){0,9}[^\S\n]{0,9}([-+*/%]|\?\?)?=[ \t]{0,40}")
_TO_SIGN = lazy(r"(?:[^'\u2018-\u201b\"\u201c-\u201e`()\[\]{}=;|&\n#$@<]|`[^\n])*")  # what may stand before the sign of assignment
_TO_SINGLE = lazy(r"[^'\u2018-\u201b]*['\u2018-\u201b]")
_IN_A_TEXT = lazy(r"[\"\u201c-\u201e`$]")
_TWO_FOR_ONE = lazy(r"[`\"\u201c-\u201e]([\"\u201c-\u201e])")  # "$(echo ""a"")"
_OPTION_AND_MORE = lazy(r"(-[A-Za-z]{1,40}):(.*)", re.S)  # -Path:$HOME
_KEY = lazy(r"([\w.-]{1,80}|'[^'\n]{0,80}'|\"[^\"\n$`]{0,80}\"|\$\w{1,60})(?=[\s=`])")  # @{ name = ... }
_A_LIST = lazy(r"\[(?:system\.)?(?:[\w.]{1,60}\[\]|array|[\w.]{0,40}list(?:\[[\w.]{1,40}\])?)\]", re.I)  # [string[]], [array]
_IN = lazy(r"in(?!\w)", re.I)  # foreach ($x in ...)
_LABEL = lazy(r":[^\W\d]\w{0,200}(?=[\s`])")
_LOOP = lazy(r"(?:while|do|for|foreach|switch)(?=[\s({])", re.I)
_PARAMS = lazy(r"param(?=[\s(`])", re.I)
_A_CLASS = lazy(r"(?:class|enum)\s{1,40}[^\W\d]\w{0,200}(?:\s{0,40}:[^{}()\n]{1,300})?\s{0,200}\{", re.I)
_ATTRIBUTE = lazy(r"\[\s{0,9}[\w.]{1,100}\s{0,9}\(")  # [ValidateSet('a')]
_OF_BASE = lazy(r":\s{0,200}\w{1,20}\s{0,40}\(")  # X($a) : base($a) { ... }
_PARAM = lazy(r"\$(\w{1,60})\s{0,9}(?=[,)=\n])")
_TYPED_PARAM = lazy(r"\[([\w.]{1,60}\[\]|array|string)\]\s{0,9}\$(\w{1,60})", re.I)
_DEFINES = lazy(r"(?:function|filter|workflow|configuration)\s{1,20}(?:\w{1,20}:)?((?![$@][\w({])(?:\$\([^()\n]{0,100}\)|[^\s;|&,(){}'\"`\u2018-\u201e]){1,100})\s{0,40}", re.I)
_VARIABLE = lazy(r"\$(?:\{(?:[^}`]|`[\s\S]){1,2000}\}|[$?^]|(?:\w|:(?=[\w?:]))(?:[\w?]|:(?=[\w?])){0,100})")  # $a?b and $a:b:c are names, $a::b is none
_MEMBER = lazy(r"\.([A-Za-z_]\w{0,60})|\[\s{0,9}(?:'([^'\n]{0,80})'|\"([^\"\n$`]{0,80})\"|(-?\d{1,6}(?:\s{0,9}(?:,|\.\.)\s{0,9}-?\d{1,6}){0,400})|\$(\w{1,60}))\s{0,9}\]|\.\$(\w{1,60})(?![\w:?])")
_BASE = lazy(r"\$?\{(?:[^}`]|`[\s\S]){1,2000}\}|\$?[\w:?^$]{0,200}")
_PLACE = lazy(r"\$(?:\{[^}\n]{1,80}\}|[\w:]{1,100})(?:\.\$?\w{1,60}|\[[^\]\n]{0,80}\]){1,9}")
_SPREAD = lazy(r"@(?:(?:script|global|local|private|using):)?(\w{1,80})", re.I)  # f @given
_LABELED = lazy(r":[^\W\d]\w{0,200}[^\s;|&,(){}]?")  # :a'b c is two words: one sign behind the name counts as it stands
_OPTION = lazy(r"[-\u2013-\u2015](?=[^\W\d]|\?)[^\s{}();,|&.\[:'\"\u2018-\u201e]{1,400}")  # nothing is filled in in -a$b
_ASKS = lazy(r"(?:\.(?!\.)|::)(?![\s;|&,)}]|$)")  # a remark may stand between it and the name
_ASKS_ON = lazy(r"\.(?!\.)|::")  # and where something is worked out, also blanks and line ends
_ITS_NAME = lazy(r"[^\W\d]\w{0,200}|(?:0[xX][0-9a-fA-F]{1,40}|\d{1,40}(?:\.(?!\.)\d{0,40})?(?:[eE][-+]?\d{1,4})?)[dDlL]?(?:[kmgtpKMGTP][bB])?(?!\w)")
_BARE = lazy(r"[^\s;|&,(){}<>'\"`$@\u2018-\u201e]{1,400}")
_BARE_IN_SUMS = lazy(r"[^\s;|&,(){}<>'\"`$@#\u2018-\u201e]{1,400}")
_BARE_IN_INDEX = lazy(r"[^\s;|&,(){}<>'\"`$@#\]\u2018-\u201e]{1,400}")
_IN_QUOTES = lazy(r"[^\"\u201c-\u201e`$\n]{1,4000}")
_REDIRECTS = lazy(r"(?:\*|[1-6])?>{1,2}(?:&[1-6])?")
_PLAIN = lazy(r"[\w./~:@%+=\\*?!^\[\]#-]+")
_NUMBER = lazy(r"[-+]?(?:0[xX][0-9a-fA-F]{1,16}|\d[\d.]{0,40}(?:[eE]\d{1,4})?(?:[kmgtpKMGTP][bB])?(?:\.\.[-+]?\d{1,20})?)")
_CASTS = lazy(r"(?:\[(?:system\.)?(?:string|char|byte|s?byte|u?int(?:16|32|64)?|long|object|array)(?:\[\])?\]){1,6}", re.I)  # [char], [char[]]
_TYPE_NAME = lazy(r"[^\W\d][\w.+`\\#]*")
_VERBATIM = lazy(r"--%(?![^\s;|&,(){}])((?:[^\n|&\"\u201c-\u201e]|[\"\u201c-\u201e][^\n\"\u201c-\u201e]*[\"\u201c-\u201e]?|&(?!&))*)")
_OF_TYPE = lazy(r"::\w{1,60}(?:\.\w{1,60}){0,4}")
_NUMERAL = lazy(r"[-+\u2013-\u2015]?(?:0[xX][0-9a-fA-F]{1,40}|(?:\d{1,400}(?:\.\d{1,40}|\.(?![\w.]))?|\.\d{1,40})(?:[eE][-+]?\d{1,4})?)[dDlL]?(?:[kmgtpKMGTP][bB])?(?!\w)")
_IS_NUMBER = lazy(r"[-+\u2013-\u2015]?(?:0[xX][0-9a-fA-F]{1,40}|(?:\d{1,400}(?:(?![\d.])|(?=\.\.)|\.(?![\d.])|\.\d{1,40}(?!\d))|\.\d{1,40}(?!\d))(?:[eE][-+]?\d{1,4})?)[dDlL]?(?:[kmgtpKMGTP][bB])?(?=[\s;|&,(){}!#%*+./<=>\]\u2013-\u2015-]|$)")  # 1: and 1.a are names of commands
_KEYWORD = lazy(r"[A-Za-z]{2,13}(?=[\s;|&,(){}]|$)")  # if#a and return'a' are names of commands
_SIGN_FIRST = lazy(r"\.\.|\+\+|--|[-\u2013-\u2015][A-Za-z]{1,20}|[-+\u2013-\u2015](?=[-+!($'\"@\[{\u2013-\u201e\s#]|<#|`\s|\Z)|!(?=[-+!($@'\"\[{\d.\u2013-\u201e\s#]|<#|`\s|\Z)|[*/%]")  # -join 'a', -($n)
_ITS_SIGN = lazy(r"[-+!\u2013-\u2015](?=[-+!($@'\"\[{\u2013-\u201e\s#]|<#|`\s|\Z)")  # what stands behind it is worked out: + 1, !$x, -<#...#>'a'
_SIGN_NEXT = lazy(r"\.\.|\+\+|--|[-\u2013-\u2015][A-Za-z]{1,20}|[-+*/%\u2013-\u2015]")  # 'a'+'b', $n -1
_SIGN_LAST = lazy(r"\.\.|[-\u2013-\u2015][A-Za-z]{1,20}|[-+*/%!\u2013-\u2015]")
_A_METHOD = lazy(r"(?:[\])}'\"\u2018-\u201e]\.|::|\[[\w.]{0,60})\w{1,60}$")
_UNARY = lazy(r"[-\u2013-\u2015](?:b?not|join|[ic]?split)(?!\w)", re.I)  # -w is the name of a command
_A_SIGN = lazy(r"\.\.|\+\+|--|-[A-Za-z]{1,20}|[-+*/%!]|\[[^\n]{1,200}\]")
_FOR = lazy(r"\s*(?:\[\w{1,20}\]\s{0,9})?\$(\w{1,60})\s{0,9}=([^;\n]{1,200});\s{0,9}\$\1\s{0,9}-(lt|le|gt|ge|ne)\b([^;\n]{1,200});\s{0,9}"
            r"(?:\$\1\s{0,9}(\+\+|--)|(\+\+|--)\s{0,9}\$\1|\$\1\s{0,9}([-+])=\s{0,9}(\d{1,6})|\$\1\s{0,9}=\s{0,9}\$\1\s{0,9}([-+])\s{0,9}(\d{1,6}))\s*", re.I)
_KNOWN = lazy(r"(\]::|\.)(getfolderpath|getenvironmentvariable|expandenvironmentvariables|combine|getdirectoryname|getparent|getfullpath|getstring|getbytes|frombase64string|toint(?:16|32|64)|tobyte|tochar|convertfromutf32|unescape|unescapedatastring|urldecode|htmldecode|replace|split|reverse)$", re.I)
_CAST = lazy(r"\[(?:system\.)?(?:string|object|array|psobject|void|ordered|pscustomobject|hashtable|(?:collections\.)?arraylist|(?:collections\.)?generic\.list\[\w{1,20}\])(?:\[\])?\](?=['\"$(@\[\u2018-\u201e])", re.I)
_METHOD = lazy(r"\.(substring|trim|trimstart|trimend|replace|tolower|toupper|tolowerinvariant|toupperinvariant|insert|remove|split|tostring|tochararray|getenumerator|padleft|padright|indexof)$", re.I)
_ADDS = lazy(r"(.+)\.(?:add|addrange|append|set_item)", re.I | re.S)  # $table.Add('a', 'b'), $list.Add('a'), $builder.Append('a')
_APPENDS = lazy(r"\.append(?:line)?\(", re.I)
_STATIC = lazy(r"\[(?:system\.)?string\]::(join|concat|format|new|copy)$", re.I)
_NEW_LIST = lazy(r"list(?:\[[\w.]{1,60}\])?\]?$|collection(?:\[[\w.]{1,60}\])?\]?$|queue|stack", re.I)
_NEW_TEXT = lazy(r"stringbuilder\]?$", re.I)
_INDEX = lazy(r"\[(\s{0,9}-?\d{1,6}(?:\s{0,9}\.\.\s{0,9}-?\d{1,6})?(?:\s{0,9},\s{0,9}-?\d{1,6}(?:\s{0,9}\.\.\s{0,9}-?\d{1,6})?){0,400})\s{0,9}\]")
_ONLY_LOOKS = lazy(r"(?:contains\w*|indexof\w*|lastindexof|startswith|endswith|equals|compare\w*|write\w*|escape|unescape|ismatch|match\w*|parse\w*|tryparse|exists|getfilename\w*|getextension|getfullpath|combine|getenvironmentvariable)$", re.I)
_STARTS_IT = lazy(r"\]::Start$|\.(?:ShellExecute|Start)$", re.I)  # [Diagnostics.Process]::Start('cmd', '/c ...')
_WRITES_IT = lazy(r"\]::(?:Write|Append)All(?:Text|Lines)$", re.I)
_ONLY_GIVES = lazy(r"\]::ReadAll(?:Text|Lines)$|encoding\]::(?:new|getencoding)$", re.I)
_LEFT_SIDE = lazy(r"\$\{?([\w:]{1,80})")
_SOME_SIGN = r"(?:[^\\^$.|?*+()\[\]{}]|\\[^\w\s]|\\[dwsDWSntr]|\.|\[(?!\^\])(?:[^\[\]\\]|\\[^\n]){1,60}\])"
_SIMPLE_REGEX = lazy(rf"\^?{_SOME_SIGN}{{0,99}}{_SOME_SIGN}[+*]{_SOME_SIGN}{{0,99}}\$?|\^{_SOME_SIGN}{{1,200}}|{_SOME_SIGN}{{1,200}}\$|{_SOME_SIGN}{{1,200}}(?:\|{_SOME_SIGN}{{1,200}}){{0,40}}")  # one that never takes long
_PLAIN_REGEX = lazy(r"(?:[^\\^$.|?*+()\[\]{}]|\\[^\w\s]){1,200}")
_NO_COMMAND = lazy(r"[-+!*=@\[\]\d]|/(?![\w.~])")  # what stands first in something that is worked out, and starts no program
_COPIES_IT = lazy(r"(?i)(\.(?:copy|move)to)$|\bFile(?:System)?\]::(?:copy|move|replace)(?:File)?$|\.(?:copy|move|download)file$")
_ENDS = lazy(r"[\n\"'`<>{}()\[\]|;=#]+")
_ALL_ENDS = lazy(r"[\n\"'`<>{}()\[\]|;=#,:]+")
_ONE_MORE = lazy(r"\s*(?:(?:\+\+|--)\s*\$[\w:]{1,60}|\$[\w:]{1,60}\s*(?:\+\+|--))\s*;?\s*")  # $i++ hands on nothing
_LEVELS = {"..": 4, "-f": 3, "*": 2, "/": 2, "%": 2, "+": 1, "-": 1}  # which sign is worked out first
_LAST_LEVEL = frozenset("-join -replace -creplace -ireplace -split -csplit -isplit -bxor -band -bor -shl -shr".split())
_CONTROL = frozenset("if elseif else while until do try finally catch trap begin process end dynamicparam foreach for switch data parallel sequence".split())
_THEN = {"if": ("elseif", "else"), "elseif": ("elseif", "else"), "try": ("catch", "finally"), "catch": ("catch", "finally"), "do": ("until",)}  # what may go on with it; elsewhere these are names of programs
_GOES_ON = frozenset(word for words in _THEN.values() for word in words)
_HEADS = frozenset("param begin process end dynamicparam".split())  # they stand at the beginning of a block, or are names of programs
_IN_WORKFLOWS = frozenset(("parallel", "sequence"))
_LEFT_OUT = frozenset("return throw exit".split())
_WANTS_MORE = frozenset("if while for foreach do trap try data".split())  # without its bracket or block PowerShell runs nothing of the whole text: if [ -f a ], for f in *
_UNIX_ONLY = lazy(r"\[[ \t]{0,20}[-!$\"'(\[]|--[ \t]{0,20}[A-Za-z_]")  # [ -f a ] and --force where a line begins: a type or a variable must stand there
_ALWAYS = frozenset("do finally begin process end dynamicparam data parallel sequence".split())  # blocks that nothing leaves out
_TESTS = frozenset("if elseif while until for foreach switch".split())  # what brackets stand behind
_LOOPS = frozenset("while until do for foreach".split())
_RUNS_TEXT = frozenset(("iex", "invoke-expression"))
_SETS_NAME = frozenset("set-variable sv new-variable nv clear-variable clv remove-variable rv set-item si new-item ni set-content sc remove-item clear-item".split())
_INTO_NAME = lazy(r"-(?:ov|outv\w*|pv|pipelinev\w*|v\w*)$", re.I)  # Tee-Object -Variable a
_RUNS_BLOCK = frozenset(("invoke-command", "icm", "start-job", "start-threadjob", "inlinescript"))
_EACH_OF = frozenset(("%", "foreach-object", "foreach", "?", "where-object", "where"))
_NEVER_HELD = frozenset("true false null home pwd pid host error profile matches psscriptroot pscommandpath myinvocation".split())
_MAKES_CODE = lazy(r"(?i)(?:\[(?:System\.)?(?:Management\.Automation\.)?ScriptBlock\]::Create|\.(?:InvokeScript|NewScriptBlock|AddScript|InvokeExpression))$")
_HOME = frozenset(("home", "env:userprofile", "env:home"))
_THE_PATH = frozenset("fullname path pspath providerpath directoryname tostring".split())  # $_.FullName of what `gci ~` hands on
# What hands files and folders on through a pipe: these themselves, or what lies in them
_ITEMS = frozenset("get-item gi resolve-path rvpa convert-path cvpa".split())
_CHILDREN = frozenset("get-childitem gci ls dir".split())
_AS_IT_CAME = frozenset("sort-object sort select-object select tee-object tee write-output echo write out-string".split())
_CHOOSES = frozenset("select-object select sort-object sort".split())
_FOR_ALL = lazy(r"[${]{0,2}(?:script|global):", re.I)
_FOR_EACH = lazy(r"\bprocess\s{0,9}\{", re.I)
_AROUND_EACH = lazy(r"\b(?:begin|end)\s{0,9}\{", re.I)
_LEAVES = lazy(r"\b(?:if|switch|continue|break|return|exit)\b", re.I)  # in a block that is run once for each thing
_STARTS = frozenset("start-process saps start".split())
_SHELLS = _STARTS | frozenset("powershell powershell.exe pwsh pwsh.exe cmd cmd.exe bash bash.exe sh sh.exe wsl wsl.exe".split())
_FEWER = lazy(r"-(?:f|first|l|last|sk|skip\w*|i|index)$", re.I)  # Select-Object -First 1
_FILTERS = frozenset(("where-object", "where", "?"))
_TAKES_FILES = frozenset("remove-item rm ri del erase rd rmdir get-content gc cat type clear-content clc clear-item cli".split())
_GOES_TO = frozenset("set-location cd sl chdir push-location pushd".split())
_OF_FILES = _ITEMS | _CHILDREN | _TAKES_FILES | _GOES_TO | {"join-path"}
_HAS_VALUE = lazy(r"-(?:fi|filter|in|inc\w*|ex|exc\w*|d|dep\w*|ea|errora\w*|wa|warninga\w*|at|attr\w*|st|stream|enc\w*|ta|tail|to\w*|head|first|last|rea\w*|de\w*|cr\w*|stackname)$", re.I)
_IS_PATH = lazy(r"-(?:p|pa|pat|path|l\w{0,10}|lp|pspath|chi\w*|add\w*)$", re.I)
_DELETES = lazy(r"\]::(?:Delete|DeleteDirectory|DeleteFile)$|\.(?:DeleteFolder|DeleteFile)$", re.I)
# [Environment]::GetFolderPath('...')
_FOLDERS = {"userprofile": "~", "desktop": "~/Desktop", "desktopdirectory": "~/Desktop", "mydocuments": "~/Documents", "personal": "~/Documents", "mypictures": "~/Pictures", "mymusic": "~/Music", "myvideos": "~/Videos",
            "applicationdata": "~/AppData/Roaming", "localapplicationdata": "~/AppData/Local", "startup": "~/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup", "commonstartup": "C:/ProgramData/Microsoft/Windows/Start Menu/Programs/Startup",
            "windows": "C:/Windows", "system": "C:/Windows/System32", "programfiles": "C:/Program Files", "programfilesx86": "C:/Program Files (x86)", "commonapplicationdata": "C:/ProgramData"}
# How many things a command takes that have no name before them
_TAKES_ONE = frozenset("remove-item rm del erase rd ri rmdir get-content cat gc type set-location cd sl chdir push-location pushd tee-object tee sort-object sort invoke-webrequest curl wget iwr invoke-restmethod irm"
                       " invoke-expression iex stop-process kill spps start-sleep sleep mkdir md new-item ni clear-content clc clear-item cli get-item gi invoke-item ii resolve-path rvpa convert-path cvpa get-process ps gps"
                       " test-path split-path select-object select measure-object measure group-object group get-help help man remove-variable rv get-variable gv clear-variable clv out-string".split())
_TAKES_TWO = frozenset("copy-item cp copy cpi move-item mv move mi rename-item ren rni set-content sc add-content ac get-childitem ls dir gci start-process start saps set-variable set sv new-variable nv compare-object diff compare"
                       " set-alias sal new-alias nal set-item si out-file select-string sls where-object where ? join-path get-history history h set-itemproperty sp get-itemproperty gp remove-itemproperty rp new-psdrive mount ndr".split())
_TAKES_ANY = frozenset("write-output echo write write-host foreach-object foreach % get-command gcm".split())
_KNOWN_OPTION = lazy(r"-(?:a(?:rg|sb|sj|t|s$)|co?|com|con|cr|d$|de|enc?|er|exc?|fi|fo|fr|f$|in|it|l$|li|me|mo|na|new$|no|o$|ou|pa?|pas|pr|r$|re|ro|sc|st|t$|to|ty|u$|ur|us|v$|va|ve|wa|wh|wi|wo)[a-z]{0,24}(?::|$)", re.I)
_READS_CODE = lazy(r"(?:.*/)?(?:node(?:js)?|bun|deno|py|python[\d.]*|ruby|perl|php)(?:\.exe)?", re.S)
_CODE_NEXT = frozenset(("-e", "-c", "-p", "-pe", "-r", "--eval", "--print"))
_CMDLET = lazy(r"[a-z]{2,20}-[a-z]{2,40}|sv|nv|sal|nal|si|ni|sc|ac|iex|icm|saps|start|sajb|echo|write", re.I)
_FILE_INFO = lazy(r"\[?(?:System\.)?IO\.(?:Directory|File)Info\]?$", re.I)
_NAMES_ANOTHER = frozenset("set-alias new-alias sal nal".split())
_NAMES_OF = frozenset("get-command gcm get-alias gal".split())
_COPIES_A_NAME = frozenset("copy-item copy cp cpi move-item move mv mi rename-item ren rni".split())
_MADE_THERE = lazy(r"(alias|function):[\\/]{0,2}(.{1,80})", re.I | re.S)  # $function:f, Set-Item alias:a
_ESCAPES = {"n": "\n", "r": "\n", "t": "\t", "0": "", "a": "", "b": "", "e": "", "f": "", "v": ""}
_WITH_FORM = lazy(r"\{\d{1,3}[,:]")
_FIELD = lazy(r"\{(\d{1,3})(?:,[^}]{0,9})?(?::[^}]{0,20})?\}|\{\{|\}\}")


class _NotPowerShell(Exception):
    pass


class _TooDeep(Exception):
    pass


@dataclass
class _Word:
    parts: list[tuple[str, str]] = field(default_factory=list)  # ("is", text), ("name", "$x") or ("any", "")
    quoted: bool = False
    block: tuple[str, int, bool] | None = None  # a text, where the block in it begins, and whether that is a function with its name
    sign: str = ""  # a comma, a redirection
    items: list[str] | None = None  # what a bracket holds that is always the same: ('a','b')
    gives: list[str] | None = None  # what a block hands on: { 'a' }
    at: tuple[int, int] = (0, 0)
    leaf: str = ""  # README.md of (Join-Path $where README.md)
    joins: bool = False  # it begins where the one before it ends, as b does in 'a'b


@dataclass
class _Part:
    """One stage of a pipeline: a command with its words, or something that is worked out."""
    words: list[_Word]
    called: str = ""  # & or ., when it stands behind one
    gives: list[str] | None = None  # what a block or a function in it handed on when it was read


class _Files(list):
    """Paths that a cmdlet found, not texts that stand in the command."""


class _Several(list):
    """Texts that PowerShell keeps as a list even when there is only one: 'a'.Split(';')[0] is 'a', and 'ab'[0] is a letter."""


class _Number(str):
    """A number that is no text: 1 + 2 is 3, and '1' + 2 is '12'."""


class _Letter(str):
    """A [char]: as a number it is its place in Unicode, but [char]65 + 1 is 'A1'."""


class _Range(_Several):
    """1..100: things that do not stand in the command."""


class _Nest(str):
    """A list in a list, as the text PowerShell makes of it."""
    items: list[str]


class _Table(str):
    """@{ a = 'b' }, or something whose .a is given a value. It says nothing as a text."""
    holds: dict[str, tuple[str, list[str] | None]]  # by the name in small letters: the name as it is written, and what it stands for if that is known


def _table(holds: dict[str, tuple[str, list[str] | None]] | None = None) -> _Table:
    table = _Table("System.Collections.Hashtable")
    table.holds = {} if holds is None else holds
    return table


def _the_table(items: list[str] | None) -> _Table | None:
    return items[0] if items and len(items) == 1 and isinstance(items[0], _Table) else None


def _told(items: list[str], between: str = " ") -> str | None:
    """Some things as one text. None when one of them is a table."""
    return None if any(isinstance(x, _Table) for x in items) else between.join(items)


def _sum(old: list[str], more: list[str]) -> list[str]:
    """$a += 'b'"""
    if (a := _the_table(old)) is not None and (b := _the_table(more)) is not None:
        return [_table({**a.holds, **b.holds})]
    if _is_list(old) or _told([*old, *more]) is None:
        return _Several([*old, *more])
    if isinstance(old[0], _Number):
        a, b = _int(old[0]), _int(more[0]) if len(more) == 1 else None
        if a is not None and b is not None:
            return [_number(a + b)]
    return [old[0] + " ".join(more)]


def _int(x: str) -> int | None:
    if isinstance(x, _Letter):
        return ord(x)
    m = re.fullmatch(r"\s{0,9}([-+]?)(0x[0-9a-f]{1,15}|\d{1,15})(kb|mb|gb)?\s{0,9}", x, re.I)
    if not m:
        return None
    n = int(m.group(2), 16 if m.group(2)[1:2] in "xX" and m.group(2)[1:] else 10) * 1024 ** ("kmg".index(m.group(3)[0].lower()) + 1 if m.group(3) else 0)
    return -n if m.group(1) == "-" else n


def _number(n: int) -> _Number:
    return _Number(str(n))


def _range(a: int, b: int) -> _Range:
    return _Range(map(_number, range(a, b + 1)[:4000] if b >= a else range(a, b - 1, -1)[:4000]))


def _as_number(said: str) -> list[str] | None:
    """3, 0x1f, 1kb, 1..3. None for what is no number."""
    first, two, last = said.partition("..")
    a, b = _int(first), _int(last) if two else None
    if two:
        return None if a is None or b is None else _range(a, b)
    return [_number(a)] if a is not None else [_Number(said)] if _NUMBER.fullmatch(said) else None


def _letter(x: str) -> str | None:
    n = _int(x) if isinstance(x, _Number) or len(x) > 1 else None
    return _Letter(chr(n)) if n is not None and 0 <= n < 0x110000 else _Letter(x) if len(x) == 1 else None


def _cast(kind: str, items: list[str]) -> list[str] | None:
    """[char]114, [string]('a', 'b'), [int]'3'"""
    several = kind.endswith("[]") or kind == "array"
    kind = kind.removesuffix("[]")
    if kind in ("object", "array"):
        return _Several(items) if several else items
    if _told(items) is None:
        return None
    if kind == "string":
        return _Several("".join(x) for x in items) if several else ["" + " ".join(items)]
    if kind == "char" and several and len(items) == 1 and not isinstance(items[0], _Number):
        return _Several(map(_Letter, items[0][:20_000]))
    out: list = [_letter(x) for x in items] if kind == "char" else [None if (n := _int(x)) is None else _number(n) for x in items]
    if None in out or not several and len(out) != 1:
        return None
    return _Several(out) if several else out


def _regex(said: str, exact: bool = False) -> re.Pattern | None:
    """What -replace and -split look for, when it is simple enough to take no time."""
    return re.compile(said, 0 if exact else re.I) if _SIMPLE_REGEX.fullmatch(said) else None


def _calculated(left: list[str], sign: str, got: list[str]) -> list[str] | None:
    """What two things and the sign between them come to. None when nobody knows from here."""
    if sign == "+":
        return None if isinstance(left[0] if len(left) == 1 else "", _Number) and (len(got) != 1 or _int(got[0]) is None) and not _is_list(left) else _sum(left, got) if left or _is_list(left) else got
    if _told([*left, *got]) is None or sign[1:2] in "crsi" and sign[0] == "-" and max(map(len, left), default=0) > 20_000:
        return None
    a, b = _int(left[0]) if len(left) == 1 and (isinstance(left[0], _Number) or sign != "*") else None, _int(got[0]) if len(got) == 1 else None
    if sign == "..":
        return None if a is None or b is None else _range(a, b)
    if sign in ("-", "/", "%", "-bxor", "-band", "-bor", "-shl", "-shr") or sign == "*" and a is not None and not _is_list(left):
        if a is None or b is None or abs(a) > 1 << 60 or abs(b) > 1 << 60 or sign in ("/", "%") and not b or sign == "/" and a % b or sign in ("-shl", "-shr") and not 0 <= b < 32:
            return None
        n = {"-": a - b, "*": a * b, "/": a // b if b else 0, "%": abs(a) % abs(b) * (1 if a >= 0 else -1) if b else 0, "-bxor": a ^ b, "-band": a & b, "-bor": a | b}.get(sign)
        return [_number(n if n is not None else a << b if sign == "-shl" else a >> b)]
    if sign == "*":
        if b is None or isinstance(left[0] if left else "", _Letter) and not _is_list(left) or b < 0 or b * sum(map(len, left)) > LONGEST or b * len(left) > 4000:
            return None
        return _Several(list(left) * b) if _is_list(left) else [left[0] * b]
    if sign == "-join":
        return [(got[0] if left and got else "").join(left)]
    if sign == "-f" and _WITH_FORM.search("".join(left)):  # '{0:x}' -f 97
        return None
    if sign == "-f":
        return [_FIELD.sub(lambda m: m.group()[0] if m.group(1) is None else got[int(m.group(1))] if int(m.group(1)) < len(got) else "", "".join(left))]
    if not got or not got[0] or (what := _regex(got[0], exact=sign[1] == "c")) is None:
        return None
    if "split" in sign:
        most = _int(got[1]) if len(got) > 1 else 0
        return None if most is None or most < 0 else _Several(y for x in left for y in what.split(x, max(0, most - 1)))
    to = got[1] if len(got) > 1 else ""
    if re.search(r"\$[\d&{$`'+_]", to):
        return None
    out = [what.sub(lambda _: to, x) for x in left]
    return _Several(out) if _is_list(left) else out


def _is_list(items: list[str]) -> bool:
    return isinstance(items, _Several) or len(items) != 1


def _row(values: list[list[str]]) -> list[str]:
    """'a', ('b', 'c')"""
    out: list[str] = _Several()
    for v in values:
        if _is_list(v):
            inner = _Nest(" ".join(v))
            inner.items = v
            out.append(inner)
        else:
            out.append(v[0])
    return out


def _in_order(items: list[str]) -> list[str] | None:
    """As Sort-Object puts them. None where that goes by the rules of a language: those skip a hyphen, and have an order of their own for signs."""
    if all(isinstance(x, _Number) and _int(x) is not None for x in items):
        return sorted(items, key=lambda x: _int(x) or 0)
    sure = not any(isinstance(x, (_Number, _Table, _Nest)) for x in items) and len(items) < 1000

    def compare(a: str, b: str) -> int:
        nonlocal sure
        a, b = a.lower(), b.lower()
        n = next((n for n, (x, y) in enumerate(zip(a, b, strict=False)) if x != y), None)
        if n is None:
            return len(a) - len(b)
        sure = sure and re.fullmatch(r"[^'-]*[a-z0-9]", a[:n + 1]) is not None and re.fullmatch(r"[^'-]*[a-z0-9]", b[:n + 1]) is not None
        return -1 if a[n] < b[n] else 1

    out = sorted(items, key=cmp_to_key(compare)) if sure else []
    return out if sure else None


def _alone(item: str) -> list[str]:
    """What one thing of a list is by itself."""
    return _Several(item.items) if isinstance(item, _Nest) else [item]


def _picked(items: list[str], said: str) -> tuple[list[str], int]:
    """'mr'[1,0], ('a','b')[1], 'abc'[0..1]: a text is read letter by letter. And how many were asked for."""
    of = items if _is_list(items) else list(map(_Letter, items[0]))
    at: list[int] = []
    for piece in said.split(","):
        first, _, last = piece.partition("..")
        a, b = int(first), int(last or first)
        at += range(a, b + 1)[:4000] if b >= a else range(a, b - 1, -1)[:4000]
    got = [of[n] for n in at[:4000] if -len(of) <= n < len(of)]
    return _alone(got[0]) if len(at) == len(got) == 1 and "." not in said else _Several(got), len(at)


class _Line(list):
    """The stages of a pipeline, and what the line hands on to whoever runs the block it stands in."""
    gives: list[str] | None = None
    kept = False  # a name was given it: then nobody else gets it


@dataclass
class Step:
    """A line of the command, the brackets of a method in it or the head of a loop, for whoever wants to know what becomes of a text (textonly.py)."""
    begin: int
    end: int
    line: list[_Part] | None = None
    names: list[str] = field(default_factory=list)  # what is given its value
    method: str = ""  # "looks", "writes" or "runs"
    path: list[_Word] = field(default_factory=list)  # the first thing a method is given


def _worked(method: str, x: str, args: list[list[str] | None]) -> list[str] | None:
    """What a method of a text gives back: 'xrm'.Substring(1)."""
    flat = [a[0] if a else None for a in args]
    first = flat[0] if flat else None
    try:
        if method == "substring" and first is not None:
            size = flat[1] if len(flat) > 1 else None
            return [x[int(first):][:int(size)] if size is not None else x[int(first):]]
        if method.startswith("trim"):
            sides = {"trim": str.strip, "trimstart": str.lstrip, "trimend": str.rstrip}[method]
            return [sides(x, "".join(a for a in flat if a) or None)]
        if method == "replace" and first and len(flat) == 2:
            return [x.replace(first, flat[1] or "")]
        if method.startswith(("tolower", "toupper")):
            return [x.lower() if method.startswith("tolower") else x.upper()]
        if method == "insert" and first is not None and len(flat) == 2:
            return [x[:int(first)] + (flat[1] or "") + x[int(first):]]
        if method == "remove" and first is not None:
            return [x[:int(first)] + (x[int(first) + int(flat[1]):] if len(flat) > 1 and flat[1] is not None else "")]
        if method == "split" and all(a is not None for a in args):
            most = _int(flat[-1]) if len(flat) > 1 and args[-1] and isinstance(args[-1][0], _Number) else None  # 'a;b;c'.Split(';', 2)
            signs = "".join(a for a in (flat if most is None else flat[:-1]) if a)
            return [x] if most == 1 else re.split("[" + re.escape(signs) + "]", x, maxsplit=max((most or 1) - 1, 0)) if signs else x.split(None, (most or 0) - 1)
        if method == "tostring" and not isinstance(x, _Nest):
            return [x]
        if method == "tochararray":
            return list(map(_Letter, x[:2000]))
        if method.startswith("pad") and (many := _int(first or "")) is not None and many < 4_000:
            return [getattr(x, "rjust" if method == "padleft" else "ljust")(many, (flat[1] or " ")[0] if len(flat) > 1 else " ")]
        if method == "indexof" and first is not None and len(flat) == 1:
            return [_number(x.find(first))]
    except ValueError:
        pass
    return None


def _quote(text: str) -> str:
    return f'"{text}"' if "'" in text and not re.search(r'["\\`$]', text) else "'" + text.replace("'", "'\\''") + "'"


def _key(name: str) -> str:
    name = name.strip("${}").lower()
    return name.split(":", 1)[1] if name.startswith(("script:", "global:", "local:", "private:", "variable:", "using:")) else name


def _above(path: str) -> str:
    """The folder that this one lies in."""
    p = path.rstrip("/\\")
    at = max(p.rfind("/"), p.rfind("\\"))
    return p[:at + (p[:at][-1:] in (":", ""))] if at >= 0 else p + "/.." if p[:1] in ("~", "$", "%", ".") else ""


def _apart(words: list[_Word]) -> list[_Word]:
    """-Path:x as two words, and -Force:$false as none."""
    out: list[_Word] = []
    for w in words:
        m = _OPTION_AND_MORE.match(w.parts[0][1]) if w.parts and w.parts[0][0] == "is" and not w.quoted and w.items is None else None
        if not m:
            out.append(w)
            continue
        rest = _Word([*([("is", m.group(2))] if m.group(2) else []), *w.parts[1:]])
        switch = rest.parts[0][1].lower() if len(rest.parts) == 1 and rest.parts[0][0] == "name" else ""
        out += [_Word([("is", m.group(1))])] * (switch != "$false") + [rest] * (bool(rest.parts) and switch not in ("$true", "$false"))
    return out


def _called(name: str) -> str:
    """$function:f is what f runs."""
    key = _key(name)
    return m.group(2) if key[:1] == "f" and (m := _MADE_THERE.fullmatch(key)) else key


class _Reader:
    def __init__(self, text: str, leaves: frozenset[tuple[str, int]] = frozenset(), sure: bool = False) -> None:
        self.s = self.command = text
        self.i = 0
        self.ended = self.upto = 0  # where the last word ended, and where the last line did
        self.stands: dict[int, int] = {}  # where each line of the command begins and ends
        self.open: list[tuple[int, int]] = []  # what stands between a pipe, && or || at the end of a line and that to which it leads
        self.sure = sure  # it is known that PowerShell reads this
        self.leaves = leaves  # the blocks that this reading takes for left out: what they set is set back behind them
        self.out: list[str] = []
        self.blocks: dict[str, tuple[str, int, bool]] = {}  # functions by name, blocks by "$name"
        self.more = 0  # characters that were read once more
        self.within: list[tuple[str, int, bool]] = []  # the functions and blocks that are being read
        self.filters: set[str] = set()  # functions that are run for each thing that comes through a pipe
        self.names: dict[str, str] = {"select": "Select-Object"}  # Set-Alias; and what is a word of its own in a Unix shell
        self.holds: dict[str, list[list[str]]] = {}  # what a name holds, in a list of its own that is empty when nobody knows
        self.log: list[tuple[str, list | dict, str | None, object]] = []  # a name, where what it holds is kept, and what stood there before
        self.set_by: dict[str, dict[tuple[str, int], None]] = {}  # the blocks behind which a name may hold something else than without them
        self.branches: dict[tuple[str, int], None] = {}  # those of them of which somebody has looked at a name since
        self.body_at = (text, 0)  # where the last block of an `if` or a loop begins
        self.grown = 0
        self.defaults: set[str] = set()  # the parameters read last that hold something when nobody gives it to them
        self.turning = 0  # above 0 in a loop of which nobody knows how often it runs
        self.taken: tuple[str, int] | None = None  # the block of an `if` that this reading takes for run: what stands behind its `else` is not
        self.filled = True  # whether the last bracket held anything
        self.last: tuple[str, ...] = ()  # the words that may go on with the statement before: `else` behind an `if`
        self.heads = 0  # above 0 when the last statement was one that only stands at the beginning of a block: 2 when param(...) may still come
        self.case = False  # the first word that comes is what a switch compares, and no name of a program
        self.workflow = False
        self.at: str | None = None  # the folder a `cd` went to
        self.gave: list[str] | None = None  # what the block read last hands on
        self.waits: list[str] = []  # who is given the value of an `if` whose `else` may follow
        self.begun = (text, 0)  # where the line begins that is being read
        self.around: list[tuple[str, int, int]] = []  # for each bracket and block that is open: the text, where the line around it begins, and where it does itself
        self.back: dict[str, list[str]] = {}  # what a function hands on
        self.texts: dict[str, None] = {}  # every text that stands in it
        self.pieces: dict[str, None] = {}  # what stands around $a or $( ... ) in a text
        self.unknown = False  # whether something is run as a command of which nobody knows from here what it says
        self.unsure = False  # whether something is dropped, sorted or changed in a way that is not followed here
        self.runs = False  # whether a text or a name that was worked out is run
        self.calls: dict[str, None] = {}  # with which words such a name is called
        self.clauses: set[tuple[str, int]] = set()  # the blocks of a switch
        self.only_blocks: set[tuple[str, int]] = set()  # those of if, foreach, switch ...: param and begin are names of programs there
        self.sets = 0  # how often a name was given something
        self.outer: set[str] = set()  # names that a function sets for everybody: $script:a
        self.takes: dict[str, str] = {}  # parameters that take a list or one text: param([string[]]$a, [string]$b)
        self.anew = 0  # above 0 while something is read that is not the command itself, or not for the first time
        self.steps: list[Step] = []
        self.literals: list[tuple[int, int]] = []  # where texts stand in the command
        self.mentions: list[tuple[int, str]] = []  # where names stand in it: -1 for one in a text that is run
        self.given_to: dict[str, list[list[_Part] | None]] = {}  # the line whose value each name is given in it, None for what nobody can tell
        self.groups: list[list[_Word]] = []  # what a method was given last
        self.read_at: dict[tuple[str, int, bool], int] = {}  # how often it had been when a block was read last
        self.seen: dict[tuple[str, int, bool], tuple[int, bool, bool]] = {}  # how long a block is, whether it runs something, and whether it sets something

    # ---------------------------------------------------------------- what is always the same

    def look(self, name: str) -> list[str] | None:
        """What $a, $a[1] or $a.b['c'] holds."""
        m = _BASE.match(name)
        key, rest = _key(m.group()), name[m.end():]
        if key in self.set_by:
            self.branches.update(self.set_by.pop(key))
        held = self.holds.get(key)
        items = held[0] if held else ["~"] if key in _HOME else None
        while rest and items is not None:
            if not (m := _MEMBER.match(rest)):
                return None
            rest = rest[m.end():]
            items = self.member(items, m)
        return items

    def which(self, m: re.Match) -> str | None:
        """The name in .a, ['a'] or [$a]."""
        word, single, double, _, of, by = m.groups()
        if of or by:
            said = self.look(of or by)
            return said[0] if said and len(said) == 1 and not isinstance(said[0], _Table) else None
        return next((x for x in (word, single, double) if x is not None), None)

    def member(self, items: list[str], m: re.Match) -> list[str] | None:
        """What lies at .a, ['a'], [1] or [$a] of something."""
        places, table = m.group(4), _the_table(items)
        if m.group(5) or m.group(6):
            of = self.which(m)
            if of is None:  # any of them may be it
                self.unsure = True
                return items if table is None and _is_list(items) else _values(table) if table is not None else None
            places = of if re.fullmatch(r"-?\d{1,6}", of) and (table is None or of not in table.holds) else None
        if places:
            return self.picked(items, places) or None
        name, got = self.which(m) or "", []
        if name.lower() in ("length", "count") and (table is None or name.lower() not in table.holds):
            return None if isinstance(items, _Files) else [_number(len(table.holds) if table is not None else len(items) if _is_list(items) or name.lower() == "count" else len(items[0]))]
        if isinstance(items, _Files) and name.lower() in ("parent", "directory", "directoryname"):  # (Get-Item ~/a).Parent
            return _Files(map(_above, items))
        for x in items[:200]:
            its = _in_table(x, name.lower()) if isinstance(x, _Table) else [x] if name.lower() in _THE_PATH else None
            if its is None or len(items) == 1:
                return its
            got += its
        return got

    def picked(self, items: list[str], places: str) -> list[str] | None:
        """What lies at [1] or [2..0] of a text, a list, a table or a number. None when nobody knows."""
        if (table := _the_table(items)) is not None:  # 1 is another name than '1'
            return self.not_sure(_in_table(table, places))
        if not _is_list(items) and isinstance(items[0], (_Number, _Letter)):  # (114)[0] is 114
            return items if places.strip() in ("0", "-1") and isinstance(items[0], _Number) else self.not_sure(None)
        got, asked = _picked(items, places)
        return got if asked == len(got) or _is_list(items) else self.not_sure(got)  # what is not there counts as nothing in one place, and not at all in another

    def becomes(self, name: str, where: list | dict, now: object, key: str | None = None) -> None:
        """A name, or a place in a table that it stands for, is given something else. What was there is kept, for when the block is left out that does this."""
        self.sets += 1
        if isinstance(where, list):
            self.log.append((name, where, None, where[:]))
            where[:] = now
        else:
            self.log.append((name, where, key, where.get(key)))
            where[key] = now

    def hold(self, name: str, items: list[str], more: bool = False) -> None:
        name = self.named_for(name)
        if m := _MADE_THERE.fullmatch(name):
            self.makes(m.group(1).lower(), m.group(2).lower(), _told(items))
        if not name or name in _NEVER_HELD:
            return
        if more and (old := self.look(name)) is not None:
            items = _sum(old, items)
        elif more and name in self.holds:  # something unknown, and this behind it
            self.unsure = True
        self.grown += sum(map(len, items))
        if self.grown < LONGEST:
            self.unsure = self.unsure or self.looked_at(name)
            self.becomes(name, self.holds.setdefault(name, []), [items])

    def looked_at(self, name: str) -> bool:
        """$a + $($a = 'x'; 'b'): whether a line around what is being read has looked at this name already, and took what it held then."""
        return any(f"${name}" in line or f"${{{name}" in line for s, at, end in self.around if (line := s[at:end][:4000].lower()))

    def one_more(self, name: str, by: int) -> None:
        """$i++, unless nobody knows how often"""
        held = self.look(name)
        if held and len(held) == 1 and isinstance(held[0], _Number) and (n := _int(held[0])) is not None and not self.turning:
            self.hold(name, [_number(n + by)])
        else:
            self.forget(name)

    def forget(self, name: str) -> None:
        """It is given something of which nobody knows from here what it is."""
        if (name := self.named_for(name)) and name not in _NEVER_HELD:
            self.becomes(name, self.holds.setdefault(name, []), [])
            self.unknown = self.unknown or name[:9] == "function:"

    def makes(self, kind: str, name: str, told: str | None) -> None:
        """Another name of a command, or a function whose body is given as a text."""
        if kind == "function" and told is not None:
            self.blocks[name] = (told + "\n}", 0, False)
        elif told and told.strip():
            if len(self.names) < 300:  # one of its own, so that a block can be left out
                self.names = dict(self.names)
            self.names[name] = self.names.get(told.lower(), told)

    def named_for(self, name: str) -> str:
        if _FOR_ALL.match(name):
            self.outer.add(_key(name))
        return _key(name)

    def only_there(self, since: tuple[int, dict[str, str], str | None]) -> None:
        """Behind a function or & { }: the names that it gave something hold again what they held before. A list or a table that it changed stays changed."""
        kept = []
        for one in reversed(self.log[since[0]:]):
            name, where, key, old = one
            if key is None and where is self.holds.get(name) and name not in self.outer and name[:4] != "env:":
                where[:] = old
            else:
                kept.append(one)
        self.log[since[0]:] = kept[::-1]

    def put(self, place: str, items: list[str] | None, more: bool = False) -> None:
        """$a.b = 'c', $a['b'] = 'c', $a[0] = 'c'. What has such a place is a table, also when nobody saw where it comes from."""
        m = _BASE.match(place)
        name, rest, ways = _key(m.group()), place[m.end():], []
        while m := _MEMBER.match(rest):
            ways.append(m)
            rest = rest[m.end():]
        if rest or not ways or not name or name in _NEVER_HELD:
            return
        held = self.look(name)
        at = ways[-1].group(4) or (of if ways[-1].group(5) and held is not None and _the_table(held) is None and (of := self.which(ways[-1])) is not None and of.isdigit() else "")
        if at:  # a list with something else at one place
            told = _told(items or [""])
            if held is not None and _is_list(held) and len(ways) == 1 and re.fullmatch(r"-?\d{1,6}", at) and -len(held) <= int(at) < len(held):
                other = _Several(held)
                other[int(at)] = items[0] if items and told is None else told or ""
                for one in [one for one, its in self.holds.items() if its and its[0] is held]:  # $b = $a are two names of one list
                    self.hold(one, other)
            return
        table = _the_table(held)
        if table is None:
            if held is not None:
                return
            table = _table()
            self.hold(name, [table])
        for m in ways[:-1]:
            one = self.which(m)
            if one is None:
                return
            inner = _the_table(table.holds.get(one.lower(), ("", None))[1])
            if inner is None:
                inner = _table()
                self.becomes(name, table.holds, (one, [inner]), one.lower())
            table = inner
        one = self.which(ways[-1])
        if one is None:
            return
        old = table.holds.get(one.lower(), ("", None))[1]
        items = _sum(old, items) if more and old is not None and items is not None else items
        self.grown += len(one) + sum(map(len, items or ()))
        if self.grown < LONGEST:
            self.becomes(name, table.holds, (one, items), one.lower())

    def mark(self) -> tuple[int, dict[str, str], str | None]:
        return len(self.log), self.names, self.at

    def set_back(self, since: tuple[int, dict[str, str], str | None]) -> None:
        """Every name holds again what it held then."""
        many, self.names, self.at = since
        for _, where, key, old in reversed(self.log[many:]):
            if isinstance(where, list):
                where[:] = old
            elif old is None:
                where.pop(key, None)
            else:
                where[key] = old
        del self.log[many:]

    def may_not_run(self, block: tuple[str, int], since: tuple[int, dict[str, str], str | None]) -> None:
        """Behind a block that a shell may leave out. A reading that leaves it out goes on as if nothing had been set in it."""
        many, names, at = since
        if block in self.leaves:
            self.set_back(since)
            return
        for name in {one[0] for one in self.log[many:]}:
            self.set_by.setdefault(name, {})[block] = None
        if self.names is not names or self.at != at:
            self.branches[block] = None

    def said(self, w: _Word) -> str | None:
        """What a word says, when it says the same every time."""
        if w.sign or w.block:
            return None
        if w.items is not None:
            return _told(w.items)
        out = []
        for kind, text in w.parts:
            if kind == "is":
                out.append(text)
            elif kind == "name" and (held := self.look(text)) is not None and (told := _told(held)) is not None:
                out.append(told)
            else:
                return None
        return "".join(out)

    def listed(self, w: _Word) -> list[str] | None:
        if w.items is not None:
            return w.items
        if len(w.parts) == 1 and w.parts[0][0] == "name":
            return self.look(w.parts[0][1])
        said = self.said(w)
        return None if said is None else [said] if w.quoted else _as_number(said)

    def starts(self, part: _Part) -> bool:
        """Whether it is a command, not something that is worked out."""
        first = part.words[0] if part.words else None
        if first is None or first.block or first.sign:
            return False
        if part.called:
            return True
        if first.quoted or first.items is not None or not first.parts or first.parts[0][0] != "is":
            return False
        head = first.parts[0][1]
        return not _NO_COMMAND.match(head) or bool(re.match(r"\d[\w.-]*[A-Za-z]", head) and not _NUMBER.fullmatch(head))

    def value(self, part: _Part) -> list[str] | None:
        """'a' + 'b', "a","b", 'a','b' -join '', '{0}' -f 'a': what something worked out comes to, when it is always the same."""
        if part.called or not part.words or self.starts(part):
            return None
        if (at := next((n for n, w in enumerate(part.words) if n and w.parts and w.parts[0][1] in ("?", "??") and not w.quoted), 0)):
            return self.either(part.words, at)
        steps: list[tuple[str, list[list[str]]]] = []  # an operator and what stands behind it
        sign, first, casts, minus, more, leads = "", "", [], False, False, False  # leads: ,'a'
        for w in part.words:
            raw = "" if w.quoted or w.items is not None else self.said(w) or ""
            said = raw.lower() if all(kind == "is" for kind, _ in w.parts) else ""  # what a name holds is no sign: $a = '-'
            if w.sign or w.block:
                if w.sign != "," or more or sign or casts:
                    return None
                more, leads = bool(steps), leads or not steps
            elif said in _LEVELS or said in _LAST_LEVEL:
                if steps and not (sign or more or casts):
                    sign = said
                elif said in ("-", "+"):
                    minus ^= said == "-"
                elif said in ("-join", "-split", "-csplit", "-isplit") and not (first or casts):  # -join $a: what stands before all others
                    first = said
                else:
                    return None
            elif _CASTS.fullmatch(said):
                casts += [kind.removeprefix("system.") for kind in re.findall(r"\[([\w.]+(?:\[\])?)\]", said)]
            else:
                got = self.listed(w)
                if got is None and re.fullmatch(r"\[(?:system\.)?environment\]::newline", said):
                    got = ["\n"]
                if got is None and (m := re.match(_CASTS.pattern, raw, re.I)):  # [char]114 among the words of a command
                    casts += [kind.removeprefix("system.") for kind in re.findall(r"\[([\w.]+(?:\[\])?)\]", m.group().lower())]
                    got = _as_number(raw[m.end():]) or [raw[m.end():]]
                if got is None or steps and not sign and not more:
                    return None
                for kind in reversed(casts):
                    if (got := _cast(kind, got)) is None:
                        return None
                if minus:
                    if len(got) != 1 or (n := _int(got[0])) is None:
                        return None
                    got = [_number(-n)]
                if first:
                    if (told := _told(got, "")) is None:
                        return None
                    got = [told] if first == "-join" else _Several(told.split())
                if more:
                    steps[-1][1].append(got)
                else:
                    steps.append((sign, [got]))
                sign, first, casts, minus, more = "", "", [], False, False
        if sign or first or casts or minus or more or not steps:
            return None
        todo = [(sign, row[0] if len(row) == 1 and (n or not leads) else _row(row)) for n, (sign, row) in enumerate(steps)]
        for level in (4, 3, 2, 1, 0):
            done = todo[:1]
            for sign, got in todo[1:]:
                if _LEVELS.get(sign, 0) < level:
                    done.append((sign, got))
                    continue
                out = _calculated(done[-1][1], sign, got)
                if out is None or sum(map(len, out)) > LONGEST:
                    return None
                done[-1] = (done[-1][0], out)
            todo = done
        return todo[0][1]

    def either(self, words: list[_Word], at: int) -> list[str] | None:
        """$a ?? 'b', $a ? 'b' : 'c': PowerShell 7 takes one of them, and a second reading the other."""
        ends = len(words) if words[at].parts[0][1] == "??" else next((n for n in range(at, len(words)) if words[n].parts[:1] == [("is", ":")]), len(words))
        first, second = (words[:at], words[at + 1:]) if ends == len(words) else (words[at + 1:ends], words[ends + 1:])
        self.branches[(self.s, words[at].at[0])] = None
        got = [self.value(_Part(second)), self.value(_Part(first))]
        one = got[0] if (self.s, words[at].at[0]) in self.leaves else got[1]
        self.unsure = self.unsure or None in got
        return one if one is not None else got[0] or got[1]

    # ---------------------------------------------------------------- files that go through a pipe

    def named(self, part: _Part) -> str:
        name = (self.said(part.words[0]) or "").lower() if self.starts(part) else ""
        return self.names.get(name, name).lower()

    def given(self, part: _Part) -> tuple[list[str], str]:
        """The paths a cmdlet is given, and what its -Filter says."""
        paths, leaf, kind = [], "", ""
        for w in part.words[1:]:
            if w.sign:
                kind = kind if w.sign == "," else "skip"
                continue
            said = "" if w.quoted or w.items is not None or w.block else self.said(w) or ""
            if said[:1] == "-" and len(said) > 1:
                kind = "path" if _IS_PATH.match(said) else "leaf" if re.match(r"-(?:fi|in)", said, re.I) else "skip" if _HAS_VALUE.match(said) else ""
                continue
            got = self.listed(w) or ([x] if (x := self.said(w)) is not None else None)
            got = None if got is not None and _told(got) is None else got
            if kind == "leaf" and got:
                leaf = got[0]
            elif kind != "skip" and not w.block:
                paths += got or ["\0"]  # a path nobody knows from here
            kind = ""
        return paths, leaf

    def handed_on(self, part: _Part, came: list[str] | None) -> list[str] | None:
        """What a stage of a pipeline hands on when `came` came in: a text, or the paths of files and folders."""
        value = self.value(part) if part.gives is None else part.gives
        if value is not None or not (name := self.named(part)):
            return value
        texts = came is not None and not isinstance(came, _Files)  # each of them stands in the command: any may be the one that is left
        if name == "out-string" and texts and (told := _told(came or [], "\n")) is not None:
            return [told + "\n"]
        if name in _AS_IT_CAME:
            if texts and name in _CHOOSES and (len(part.words) > 1 or name[:2] == "so"):
                return self.chosen(part, came or []) if name[:2] == "se" else self.in_order(part, came or [])
            return came if texts or not any(_FEWER.match(self.said(w) or "") for w in part.words[1:]) else None
        if name in _FILTERS:  # fewer files, unless what it asks is always so
            blocks = [w.block for w in part.words if w.block]
            self.unsure = self.unsure or texts
            return came if texts or blocks and re.match(r"\s*(?:\$true|1|\$_)\s*\}", blocks[0][0][blocks[0][1]:blocks[0][1] + 40], re.I) else None
        if name in _NAMES_OF:  # $x = gcm rm; & $x a
            return [s for w in part.words[1:] if (s := self.said(w)) and s[:1] != "-"][:1] or None
        if name in ("get-variable", "gv"):
            said = [s for w in part.words[1:] if (s := self.said(w)) and s[:1] != "-"]
            return self.look(said[0]) if said else None
        if name == "new-object":  # New-Object psobject -Property @{ ... }, New-Object System.Collections.ArrayList
            table = next((w.items for w in part.words[1:] if _the_table(w.items) is not None), None)
            kind = next((s for w in part.words[1:] if (s := self.said(w)) and s[:1] != "-"), "")
            if _FILE_INFO.match(kind) and len(said := [s for w in part.words[1:] if (s := self.said(w)) and s[:1] != "-"]) == 2:
                return _Files(said[1:])
            return table or (_Several() if _NEW_LIST.search(kind) else [""] if _NEW_TEXT.search(kind) else None)
        if name == "split-path":
            paths = self.given(part)[0] or came or []
            how = next((s.lower() for w in part.words[1:] if not w.quoted and (s := self.said(w)) and re.match(r"-(?:le|q|no|is|e)", s, re.I)), "")
            if not paths or "\0" in paths or how[:3] not in ("", "-le", "-no") or _told(paths) is None:
                return None
            return [_above(p) if not how else re.sub(r"^[A-Za-z]:", "", p) if how[:2] == "-n" else re.split(r"[/\\]", p.rstrip("/\\"))[-1] for p in paths]
        if name not in _OF_FILES or name in _TAKES_FILES or name in _GOES_TO:
            return None
        paths, leaf = self.given(part)
        if name == "join-path":
            return ["/".join(p.strip("/\\") if k else p.rstrip("/\\") for k, p in enumerate(paths))] if paths and "\0" not in paths else None
        if name in _CHILDREN and len(paths) > 1 and not leaf:  # its second one is the filter
            paths, leaf = paths[:1], paths[1]
        paths = [p for p in paths or came or [self.at or "."] if p != "\0"]
        if self.at and paths:
            paths = [p if re.match(r"[~/\\$%]|[A-Za-z]:", p) else f"{self.at}/{p}" for p in paths]
        return _Files([p.rstrip("/\\") + "/" + (leaf or "*") if "*" not in p else p for p in paths] if name in _CHILDREN else paths) or None

    def not_sure(self, items: list[str] | None) -> list[str] | None:
        self.unsure = True
        return items

    def chosen(self, part: _Part, came: list[str]) -> list[str]:
        """'a', 'b', 'c' | Select-Object -Last 2"""
        takes: dict[str, list[int]] = {}
        kind = ""
        for w in part.words[1:]:
            said = "" if w.quoted or w.items is not None or w.block else self.said(w) or ""
            if said[:1] == "-" and len(said) > 1 and not _NUMBER.fullmatch(said):
                kind = next((k for k in ("first", "last", "skip", "index", "unique") if k.startswith(said[1:].lower())), "")
                takes.setdefault(kind, [])
            elif w.sign != ",":
                got = [_int(x) for x in self.listed(w) or [""]]
                if not kind or None in got:
                    return self.not_sure(came) or []
                takes[kind] += got
        if "" in takes or any(not many and k != "unique" for k, many in takes.items()):
            return self.not_sure(came) or []
        if "index" in takes:
            came = [came[n] for n in takes["index"] if 0 <= n < len(came)]
        if "skip" in takes:
            came = came[takes["skip"][0]:] if "last" not in takes else came[:-takes["skip"][0] or None]
        came = came[:takes["first"][0]] if "first" in takes else came[-takes["last"][0]:] if takes.get("last", [0])[0] else came
        return list(dict.fromkeys(came)) if "unique" in takes else list(came)

    def in_order(self, part: _Part, came: list[str]) -> list[str]:
        """'b', 'a' | sort -Descending"""
        options = [(self.said(w) or "?").lower() if not w.block else "?" for w in part.words[1:]]
        out = _in_order(came) if all(len(x) > 1 and ("-descending".startswith(x) or "-unique".startswith(x)) for x in options) else None
        if out is None:
            return self.not_sure(came) or []
        out = out[::-1] if any("-descending".startswith(x) for x in options) else out
        return list({x.lower(): x for x in out}.values()) if any("-unique".startswith(x) for x in options) else out

    def flow(self, line: list[_Part]) -> list[str] | None:
        came = None
        for part in line:
            came = self.handed_on(part, came) if part.words else None
        return came

    def removes(self, items: list[str] | None) -> None:
        """What a method called Delete is asked to do, as a command."""
        for item in (items or [])[:20]:
            if not isinstance(item, _Table):
                self.out.append("Remove-Item -Recurse -Force " + self.plain(item))

    # ---------------------------------------------------------------- writing it down

    def word_out(self, w: _Word) -> str:
        if w.sign:
            return w.sign
        items = w.items if w.items is not None else self.look(w.parts[0][1]) if len(w.parts) == 1 and w.parts[0][0] == "name" and not w.quoted else None
        if items is not None:
            return "$_" if _told(items) is None else " ".join(map(self.plain, items))
        said = self.said(w)
        if said is not None:
            return self.plain(said)
        out = "".join("$_" if kind == "any" else text if kind == "name" and ((held := self.look(text)) is None or _told(held) is None) else re.sub(r'(["\\`$])', r"\\\1", text if kind == "is" else " ".join(held or ())) for kind, text in w.parts)
        return out.replace("\\\\", "/") if re.fullmatch(r"[\w./~:@%+=*?${}\[\]\\-]+", out) else f'"{out}"'

    @staticmethod
    def plain(said: str) -> str:
        return said.replace("\\", "/") if _PLAIN.fullmatch(said) and not said.startswith("\\\\") else _quote(said)

    def part_out(self, part: _Part) -> str:
        value = self.value(part)
        if value is not None:
            return "$_" if (told := _told(value, "\n")) is None else _quote(told)
        said = " ".join(self.word_out(w) for w in part.words if not w.block and w.sign != ",")
        return said if self.starts(part) else "echo " + said  # $a | f: what stands first is handed on, not run

    def write(self, line: list[_Part], depth: int) -> None:
        came = None
        for part in line:
            piped = came
            if not part.words:
                came = None
                continue
            first = part.words[0]
            if first.block and part.called:  # & { param($x) ... } 'a'
                part.gives = self.call(first.block, part.words[1:], piped, depth, part.called == "&") or first.gives
            if self.starts(part) and _CMDLET.fullmatch(self.named(part)):
                part.words = _apart(part.words)
            came = self.handed_on(part, piped)
            if not self.starts(part):
                self.into_file(part)
                continue
            name = (self.said(first) or "").lower()
            if name in self.names:
                first = part.words[0] = _Word([("is", self.names[name])])
                name = self.names[name].lower()
            keeps = any(w.parts and w.parts[0][1][:1] == "-" for w in part.words[1:])
            if keeps and name in ("tee", "tee-object"):
                self.into_name(part, name, piped)
            if name in _OF_FILES:
                self.on_files(part, name, piped)
            elif name == "tee-object":
                part.words = [_Word([("is", "tee")]), *(w for w in part.words[1:] if (self.said(w) or "")[:1] != "-")]
            if part.called and name not in self.blocks and (first.items is not None or any(kind != "is" for kind, _ in first.parts)):  # & $a b
                self.runs, self.unsure = True, self.unsure or self.said(first) is None
                self.calls[" ".join(self.word_out(w) for w in part.words[1:] if not w.block and w.sign != ",")] = None
            elif name in _SHELLS and any(self.said(w) is None and not w.sign and not w.block for w in part.words[1:]):
                self.runs, self.unsure, self.unknown = True, True, self.unknown or name not in _STARTS
            if name in _NAMES_ANOTHER:
                self.sets_name(part, name, piped)
            elif name in _RUNS_TEXT:
                self.runs = True
                rest = [w for w in part.words[1:] if (self.said(w) or "").lower() not in ("-command", "-c")]
                said = self.said(rest[0]) if len(rest) == 1 else _told(piped, "\n") if piped and not rest else None
                each = (self.listed(rest[0]) or [] if len(rest) == 1 else [])[:200] if said is not None else []  # any of them may be the one: $a[$i]
                if [True for x in (said, *(each if len(each) > 1 else ())) if x is not None and self.read(x, depth)]:
                    part.words = []
                self.unknown = self.unknown or said is None
            elif name in _EACH_OF:  # 'a','b' | % { ... $_ ... }
                gives: list[str] = []
                for w in part.words[1:]:
                    gives += self.each(w.block, piped, depth) if w.block else []
                if gives and name not in _FILTERS:
                    came = part.gives = gives
                if any((self.said(w) or "").lower() == "delete" for w in part.words[1:]):  # gci ~ | % Delete
                    self.removes(piped)
            elif name in self.filters and piped:
                came = part.gives = self.each(self.blocks[name], piped, depth) or self.back.get(name)
            elif name in self.blocks:
                came = part.gives = self.call(self.blocks[name], part.words[1:], piped, depth, part.called != ".") or self.back.get(name)
            elif name in _RUNS_BLOCK or part.called and len(first.parts) == 1 and first.parts[0][0] == "name":
                at = next((n for n, w in enumerate(part.words) if len(w.parts) == 1 and w.parts[0][0] == "name" and _called(w.parts[0][1]) in self.blocks), None)
                if at is not None:
                    block = _called(part.words[at].parts[0][1])
                    came = part.gives = self.call(self.blocks[block], part.words[at + 1:], piped, depth, part.called == "&") or self.back.get(block)
            if part.called and piped and not name:  # 'rm a' | & $who
                self.unknown = True
            if name in _COPIES_A_NAME and any(m := _MADE_THERE.match(self.said(w) or "") for w in part.words[1:3]):
                self.gives_another_name(part, m)
            if name in _SETS_NAME:
                self.sets_name(part, name, piped)
            elif keeps and name not in ("tee", "tee-object"):
                self.into_name(part, name, piped)
        if any(map(self.starts, line)):
            self.out.append(" | ".join(filter(None, map(self.part_out, line))))

    def into_file(self, part: _Part) -> None:
        """'rm a' > a.ps1: a text that is written down, as echo would do it."""
        at = next((n for n, w in enumerate(part.words) if w.sign[:1] == ">"), 0)
        text = self.value(_Part(part.words[:at])) if at else None
        to = self.said(part.words[at + 1]) if text is not None and _told(text) is not None and at + 1 < len(part.words) else None
        if text and to:
            self.out.append(f"echo {_quote(chr(10).join(text))} {part.words[at].sign} {self.plain(to)}")

    def sets_name(self, part: _Part, name: str, piped: list[str] | None) -> None:
        """Set-Variable a 'b', Set-Item env:a 'b', Clear-Variable a, Set-Alias a b, New-Item -Path function: -Name a -Value { b }"""
        of, value, rest, option, leaf = None, None, [], "", None
        for w in part.words[1:]:
            said = "" if w.quoted or w.items is not None else self.said(w) or ""
            if said[:1] == "-" and len(said) > 1:
                option = "leaf" if name in ("new-item", "ni") and re.match(r"-na", said, re.I) else "of" if re.match(r"-(?:n|na|nam|name|p|pa|path|l\w*)$", said, re.I) else "value" if re.match(r"-v", said, re.I) else "skip" if re.match(r"-(?:s|sc|scope|o|op\w*|d\w*|ea|e\w*)$", said, re.I) else ""
            elif not w.sign:
                of, value, leaf = w if option == "of" else of, w if option == "value" else value, w if option == "leaf" else leaf
                rest += [w] if not option else []
                option = ""
        of = of or (rest.pop(0) if rest else None)
        value = value or (rest.pop(0) if rest else None)
        to = (self.said(of) or "") + (self.said(leaf) or "" if leaf is not None else "") if of is not None else None
        if to and name in _NAMES_ANOTHER:
            to = "alias:" + to
        if not to or "variable" not in name and name not in ("sv", "nv", "clv", "rv") and not re.match(r"(?:variable|env|alias|function):", to, re.I):
            return
        if value is not None and value.block and (m := _MADE_THERE.fullmatch(to)):
            self.blocks[m.group(2).lower()] = value.block
            return
        items = piped if value is None else self.listed(value) or ([s] if (s := self.said(value)) is not None else None)
        if any((self.said(w) or "")[:2].lower() in ("-s", "-o") for w in part.words[1:] if not w.quoted):  # -Scope, -Option AllScope
            self.outer.add(_key(to))
        if items is None or name[:2] in ("cl", "re", "rv"):
            self.forget(to)
        else:
            self.hold(to, items)

    def gives_another_name(self, part: _Part, m: re.Match) -> None:
        """Copy-Item alias:rm alias:a, Rename-Item function:f g"""
        words = [s for w in part.words[1:] if (s := self.said(w)) and s[:1] != "-"]
        old, new = m.group(2).lower(), _MADE_THERE.sub(r"\2", words[-1]).lower()
        if m.group(1).lower() == "alias":
            self.makes("alias", new, self.names.get(old, old))
        elif old in self.blocks:
            self.blocks[new] = self.blocks[old]

    def into_name(self, part: _Part, name: str, piped: list[str] | None) -> None:
        """'a' | Tee-Object -Variable b, ls -OutVariable b"""
        for w, to in zip(part.words[1:], part.words[2:], strict=False):
            option = w.parts[0][1] if w.parts and w.parts[0][0] == "is" and not w.quoted else ""
            if option[:1] == "-" and _INTO_NAME.match(option) and (option[1:2] in "oOpP" or name in ("tee", "tee-object")) and (said := self.said(to)):
                if piped is not None and name in ("tee", "tee-object"):
                    self.hold(said.lstrip("+"), piped)
                else:
                    self.forget(said.lstrip("+"))

    def on_files(self, part: _Part, name: str, piped: list[str] | None) -> None:
        """-Path:x as two words, and what comes through the pipe as a path: `gci ~ | rm -r` empties the home folder."""
        part.words = words = _apart(part.words)
        if name in _GOES_TO:
            paths = self.given(part)[0]
            self.at = paths[0] if len(paths) == 1 and paths[0] != "\0" else None
        elif name in _TAKES_FILES and piped and not self.given(part)[0]:
            part.words = [*words, *(_Word([("is", item)]) for item in piped[:20])]

    def again(self, depth: int, size: int) -> None:
        self.more += size + 40
        if depth > DEEPEST or self.more > MOST_AGAIN:
            raise _TooDeep

    def read(self, text: str, depth: int) -> bool:
        """The commands of a text that is run where it stands: iex '...'. False when PowerShell cannot read it."""
        self.again(depth, len(text))
        was, many = (self.s, self.i), len(self.out)
        self.s, self.i = text.replace("\r\n", "\n"), 0
        self.anew += 1
        self.mentions += [(-1, _key(m.group())) for m in _VARIABLE.finditer(self.s)][:1000]
        try:
            self.statements("", depth + 1)
        except _NotPowerShell:
            del self.out[many:]
            return False
        finally:
            self.s, self.i = was
            self.anew -= 1
        return True

    def call(self, block: tuple[str, int, bool], words: list[_Word], piped: list[str] | None, depth: int, own: bool = False) -> list[str] | None:
        """The body of a function or a block once more, with what it is called with, and what it hands on."""
        options = [(self.said(w) or "").lower() for w in words]
        words = [w for w, option in zip(words, options, strict=True) if not w.block and option not in ("-argumentlist", "-args", "-scriptblock")]
        words = [w for w in words if w.sign != ","] if {"-argumentlist", "-args"} & {*options} else self.together(words)
        if not words and piped is None and self.read_at.get(block) == self.sets and (own or not block[2]) or block in self.within:  # nothing new, or a function that calls itself
            return None
        size = self.seen.get(block, (0,))[0]
        if piped and _FOR_EACH.search(block[0], block[1], block[1] + size):  # function f { process { $_ } }
            self.unsure = self.unsure or bool(_AROUND_EACH.search(block[0], block[1], block[1] + size))
            return [x for item in self.rounds(piped, size, True) for x in self.once_more(block, {"_": [item], "psitem": [item]}, words, depth, own) or ()] or None
        return self.once_more(block, {name: [piped] for name in ("_", "psitem", "input")} if piped is not None else {}, words, depth, own)

    def together(self, words: list[_Word]) -> list[_Word]:
        """f 'a', 'b' 'c': what commas join is given to a function as one thing."""
        groups: list[list[_Word]] = []
        lists: list[bool] = []
        for n, w in enumerate(words):
            joined = n > 0 and words[n - 1].sign == ","
            if w.sign == ",":
                continue
            if joined and groups:
                groups[-1].append(w)
                lists[-1] = True
            else:
                groups.append([w])
                lists.append(joined)
        out = []
        for group, several in zip(groups, lists, strict=True):
            values = [self.listed(w) or ([said] if (said := self.said(w)) is not None else None) for w in group] if several else []
            out.append(group[0] if not several else _Word([("any", "")]) if None in values else _Word(quoted=True, items=_row([v for v in values if v])))
        return out

    def left(self, held: dict[str, list[list[str]]], since: tuple[int, dict[str, str], str | None], but: tuple[str, ...] | list[str] = (), own: bool = False) -> None:
        """Behind a block: what it has set may still be so, unless its names are its own."""
        if own:
            self.only_there(since)
        inner, self.holds = self.holds, held
        for name, values in inner.items():
            if name not in held and name not in ("_", "psitem", "args", "input") and name not in but and (not own or name in self.outer or name[:4] == "env:"):
                held[name] = values

    def each(self, block: tuple[str, int, bool], items: list[str] | None, depth: int) -> list[str]:
        """What a block hands on that is run for each thing that comes through a pipe."""
        size, runs, sets = self.seen.get(block, (0, True, True))
        if items is not None:
            self.unsure = self.unsure or bool(_LEAVES.search(block[0], block[1], block[1] + size))
            return [x for item in self.rounds(items, size, runs) for x in self.once_more(block, {"_": [item], "psitem": [item]}, [], depth) or ()]
        for _ in range(sets + (sets and len(self.within) < 2)):  # nobody knows what comes: once for what it sets, and once for what it finds then
            self.once_more(block, {"_": [], "psitem": []}, [], depth)
        return []

    def rounds(self, items: list[str], size: int, runs: bool) -> list[list[str]]:
        """What a loop is read with: each of its things, and from where that would be too much, all the others at once."""
        most = 24 if runs and isinstance(items, _Range) else max(24, 100_000 // (size + 40))
        self.unsure = self.unsure or len(items) > most
        return [_alone(x) for x in items] if len(items) <= most else [*(_alone(x) for x in items[:most - 1]), _Several(items[most - 1:])]

    def counts(self, head: str, depth: int) -> tuple[str, list[str]] | None:
        """for ($i = 0; $i -lt 3; $i++): $i and what it is in each round."""
        if not (m := _FOR.fullmatch(head)):
            return None
        first, last = self.number(m.group(2), depth), self.number(m.group(4), depth)
        step = int(m.group(8) or m.group(10) or 1) * (-1 if "-" in (m.group(5) or m.group(6) or m.group(7) or m.group(9)) else 1)
        if first is None or last is None or not step:
            return None
        last += {"le": 1, "ge": -1}.get(m.group(3).lower(), 0)
        if m.group(3).lower() == "ne" and (last - first) % step or (step > 0) != (m.group(3).lower() in ("lt", "le")) and m.group(3).lower() != "ne":
            return None
        return m.group(1), _Range(map(_number, range(first, last, step)[:4000]))

    def number(self, text: str, depth: int) -> int | None:
        got = self.aside(text, depth)
        return _int(got[0]) if got and len(got) == 1 else None

    def aside(self, text: str, depth: int) -> list[str] | None:
        """What a piece of the command comes to that is read by itself."""
        was, many = (self.s, self.i), len(self.out)
        self.s, self.i = text, 0
        self.anew += 1
        try:
            got = self.value(self.part(depth + 1))
            self.skip(lines=False)
            return got if self.i >= len(text) else None
        except _NotPowerShell:
            return None
        finally:
            self.s, self.i = was
            self.anew -= 1
            del self.out[many:]

    def once_more(self, block: tuple[str, int, bool], given: dict[str, list[list[str]]], words: list[_Word], depth: int, own: bool = False) -> list[str] | None:
        was, held, since = (self.s, self.i), self.holds, self.mark()
        self.s, self.i, named = block
        self.holds = {**held, **given}
        self.within.append(block)
        self.anew += 1
        begun, around = self.begun, len(self.around)
        try:
            takes = self.body(depth + 1, words, named)
            self.again(depth, self.i - block[1])
        except _NotPowerShell:  # a text that was to be a function, and is none: this step fails, and the others run
            if block[0] is was[0]:
                raise
            takes, self.gave, self.begun = [], None, begun
            del self.around[around:]
        finally:
            self.s, self.i = was
            self.within.pop()
            self.anew -= 1
        self.left(held, since, [*takes, *given], own)
        self.may_not_run(block[:2], since)
        self.read_at[block] = self.sets
        return self.gave

    def body(self, depth: int, words: list[_Word] | None = None, named: bool = False, takes: list[str] | None = None) -> list[str]:
        """What stands between { and }, with its parameters filled in when the words of a call are given. The names of these are given back."""
        takes = takes or []
        begin = self.i
        if named and (m := _DEFINES.match(self.s, self.i)):  # function f($a, $b) { ... }
            self.i = m.end()
            self.workflow = self.workflow or m.group()[:8].lower() == "workflow"
            if self.s[self.i:self.i + 1] == "(":
                takes = self.params(depth)
                self.skip(lines=True)
            if self.s[self.i:self.i + 1] != "{":
                raise _NotPowerShell
            self.i += 1
        own = None if self.skip(lines=True) or (self.s, begin) in self.only_blocks else self.param_list(depth)
        takes = own or takes
        if words is None:  # what it is called with is not known here, and is not what the text around it was called with
            self.holds = {k: v for k, v in self.holds.items() if (k not in takes or k in self.defaults) and k not in ("args", "input")}
        else:
            self.give(takes, words)
        cases = (self.s, begin) in self.clauses
        self.gave = self.flows(self.statements("}", depth, cases=cases, first=0 if (self.s, begin) in self.only_blocks else 1), cases)
        if self.i <= begin:
            raise _NotPowerShell
        return takes

    def flows(self, lines: list[_Line], clauses: bool = False) -> list[str] | None:
        """The texts that some lines hand on: { 'a'; 'b' }. clauses: they are those of a switch, and each may be left out: 1 { 'a' } 2 { 'b' }."""
        out: list[str] = []
        for line in lines[:200]:
            if clauses and len(line) == 1 and line[0].words and line[0].words[-1].block:
                names = True  # what is compared may be a block as well: { $_ -gt 1 } { 'a' }
                for w in line[0].words:
                    if not names and w.gives:
                        self.branches[w.block[:2]] = None
                        out += w.gives if w.block[:2] not in self.leaves else ()
                    names = not names and bool(w.block)
            elif not line.kept:
                self.unsure = self.unsure or line.gives is None
                out += line.gives or ()
        return out or None

    def behind(self) -> int:
        """Where what stands behind [Flags()] and its like begins. Nothing in them is looked at."""
        begin = self.i
        while _ATTRIBUTE.match(self.s, self.i):
            inside = 0
            while True:
                c = self.s[self.i:self.i + 1]
                if not c:
                    raise _NotPowerShell
                if c == "[" and (end := self.type_ends(self.i)):
                    self.i = end
                    continue
                inside += (c in "([{") - (c in ")]}")
                self.i = self.i + 1 if c in "([{)]}" else self.over(self.i)
                if not inside:
                    break
            self.skip(lines=True)
        at, self.i = self.i, begin
        return at

    def attributes(self, depth: int) -> None:
        """[Flags()], [ValidateScript({ ... })]: what stands in them is read."""
        while m := _ATTRIBUTE.match(self.s, self.i):
            self.i = m.end()
            self.statements(")", depth + 1, True)
            self.skip(lines=True)
            if self.s[self.i:self.i + 1] != "]":
                raise _NotPowerShell
            self.i += 1
            self.skip(lines=True)

    def param_list(self, depth: int) -> list[str] | None:
        """param(...), with what stands before it in square brackets. None when there is none here."""
        if self.s[self.i:self.i + 1] not in ("p", "P", "[") or not (m := _PARAMS.match(self.s, self.behind())):
            return None
        begin, self.i = self.i, m.end()
        begins = not self.skip(lines=True) and self.s[self.i:self.i + 1] == "("
        at, self.i = self.i, begin
        if not begins:
            return None
        self.attributes(depth)
        self.i = at
        return self.params(depth)

    def params(self, depth: int) -> list[str]:
        at, many, since = self.i, len(self.out), len(self.log)
        self.i += 1
        self.statements(")", depth + 1)
        self.defaults = {name for name, *_ in self.log[since:]}
        self.out[many:] = [line for line in self.out[many:] if not re.match(r"[A-Za-z]\w*=", line)]  # [Parameter(Mandatory=$true)]
        takes = list(dict.fromkeys(n.lower() for n in _PARAM.findall(self.s, at, self.i) if n.lower() not in _NEVER_HELD))
        for name in takes:
            self.now_holds(name, None)
            self.takes.pop(name, None)  # another function may have one of that name
        self.takes.update((n.lower(), "text" if kind.lower() == "string" else "list") for kind, n in _TYPED_PARAM.findall(self.s, at, self.i))
        return takes

    def give(self, takes: list[str], words: list[_Word]) -> None:
        """f -text 'a' and f 'a': which parameter gets what."""
        rest: list[_Word] = []
        given: dict[str, _Word] = {}
        left = iter(words)
        for w in left:
            said = "" if w.quoted else (self.said(w) or "").lower()
            option = next((n for n in takes if len(said) > 1 and said[0] == "-" and n.startswith(said[1:].rstrip(":"))), "")
            if option and (value := next(left, None)):
                given[option] = value
            else:
                rest.append(w)
        for name, w in [*given.items(), *zip([n for n in takes if n not in given], rest, strict=False)]:
            self.holds.pop(name, None)
            if (said := self.listed(w) or ([s] if (s := self.said(w)) is not None else None)) is not None:
                self.holds[name] = [_Several(said) if self.takes.get(name) == "list" else [told] if name in self.takes and (told := _told(said)) is not None else said]
        several = [self.listed(w) or ([said] if (said := self.said(w)) is not None else None) for w in rest]
        self.holds.pop("args", None)
        if several and None not in several:
            self.holds["args"] = [_row([s for s in several if s])]

    # ---------------------------------------------------------------- what becomes of a text

    def step(self, begin: int, **what) -> None:
        if not self.anew:
            self.steps.append(Step(begin, self.i, **what))

    def literal(self, begin: int) -> None:
        if not self.anew:
            self.literals.append((begin, self.i))

    def mention(self, at: int, name: str) -> None:
        if not self.anew:
            self.mentions.append((at, _key(name)))

    def now_holds(self, name: str, line: list[_Part] | None) -> None:
        if not self.anew:
            self.given_to.setdefault(_key(name), []).append(line)

    # ---------------------------------------------------------------- blanks, comments

    def skip(self, lines: bool) -> bool:
        """Past blanks and comments, and past the ends of lines where nothing has begun yet. Whether a ; was among them."""
        s, n, passed = self.s, len(self.s), False
        while self.i < n:
            c = s[self.i]
            if c.isspace() and (lines or c != "\n"):
                self.i += 1
            elif lines and c == ";":
                self.i += 1
                self.last, passed = (), True
            elif c == "`" and s[self.i + 1:self.i + 2].isspace():
                self.i += 2
            elif s.startswith("<#", self.i):
                end = s.find("#>", self.i + 2)
                if end < 0:
                    raise _NotPowerShell
                self.i = end + 2
            elif c == "#":
                end = s.find("\n", self.i)
                self.i = n if end < 0 else end
            else:
                break
        return passed

    def type_ends(self, begin: int) -> int:
        """Where the name of a type ends that begins with the [ at this place, 0 where there is none: [string], [a.b[]], [List[int]],
        and [a, the name of its file], in which every sign up to the ] stands for itself."""
        s, back, held, before = self.s, self.i, [True], "["  # held: for each [ whether one type stands in it, so that the name of its file may follow
        self.i = begin + 1
        try:
            while held:
                self.skip(lines=True)
                c = s[self.i:self.i + 1]
                if c == "," and before == "a" and held[-1]:
                    end = s.find("]", self.i)
                    if end < 0 or s.find("\n", self.i, end) >= 0:
                        return 0
                    self.i = end
                elif c == "," and not held[-1]:
                    before = c
                    self.i += 1
                elif c == "[":
                    if len(held) > DEEPEST:
                        raise _TooDeep
                    held.append(before != "a")  # behind a name stands what it is made of, or its dimensions
                    before = c
                    self.i += 1
                elif c == "]" and (before == "a" or not held[-1]):
                    held.pop()
                    before = "a"
                    self.i += 1
                elif before != "a" and (m := _TYPE_NAME.match(s, self.i)):
                    before = "a"
                    self.i = m.end()
                else:
                    return 0
            return self.i
        finally:
            self.i = back

    # ---------------------------------------------------------------- statements

    def statements(self, end: str, depth: int, plain: bool = False, cases: bool = False, first: int = 0) -> list[_Line]:
        """Everything up to `end`. What is run goes to self.out; the pipelines are given back as well, for a bracket that only holds a text.
        plain: `if` and its like are names of programs, as in ( ... ). cases: they are those of a switch. first: above 0 where begin { } may stand, 2 where param(...) may."""
        first = first if end else 2
        if depth > DEEPEST:
            raise _TooDeep
        found: list[_Line] = []
        begun = self.begun
        self.around.append((*begun, self.i if self.s is begun[0] else len(begun[0])))
        self.last = ()
        while True:
            if self.skip(lines=True):
                first = min(first, 1)
            if self.i >= len(self.s):
                if end:
                    raise _NotPowerShell
                return found
            if self.s[self.i] in ")}":
                if self.s[self.i] != end:
                    raise _NotPowerShell
                self.i += 1
                self.begun = begun
                self.around.pop()
                return found
            before = self.i
            self.begun = (self.s, before)
            self.case = cases
            line = self.statement(depth, plain, first)
            first = min(first, self.heads)
            if self.s is self.command and not self.anew:
                self.stands.setdefault(before, self.upto if line else self.i)
            if line or line.gives:
                found.append(line)
            if self.i == before:
                raise _NotPowerShell

    def statement(self, depth: int, plain: bool = False, first: int = 0) -> _Line:
        """One of them. first: above 0 when nothing but param(...) or begin { } stands before it, 2 when nothing but `using` does."""
        s, start = self.s, self.i
        last, self.last, self.heads = self.last, (), 0
        if first > 1 and self.param_list(depth) is not None:
            self.last, self.heads = (), 1
            return _Line()
        to: list[tuple[str, bool]] = []
        into: list[tuple[str, bool]] = []  # $a.b = 'x'
        several: list[str] = []  # $a, $b = 'x', 'y'
        lists = lost = False  # [string[]]$a = 'x'; throw 'x'
        left: list[str] = []  # every name on the left side, also those of which only a part is given something: $a.b = ...
        unclear: list[str] = []  # ,$a = 'x'; $a[$n + 1] = 'x'
        waits, self.waits = self.waits, []
        while True:
            if m := _LABEL.match(s, self.i):  # :name while (...) { ... }
                at, self.i = self.i, m.end()
                self.skip(lines=True)
                self.i = self.i if _LOOP.match(s, self.i) else at
            if m := _SETS.match(s, self.i):  # $a = $b = ...
                left += _LEFT_SIDE.findall(m.group())
                lists = lists or bool(_A_LIST.search(m.group()))
                if m.group(5) not in (None, "+", "??"):
                    for name in left:
                        self.forget(name)
                elif not m.group(3) and not m.group(4):
                    to.append((m.group(1) or m.group(2), m.group(5) == "+"))
                elif m.group(4) and not m.group(3):
                    several = re.findall(r"\$([\w:]{1,60})", m.group())
                elif not m.group(4) and (place := _PLACE.search(m.group())):
                    into.append((place.group(), m.group(5) == "+"))
                self.i, plain = m.end(), False
                self.skip(lines=True)
                continue
            if not plain and s[self.i:self.i + 1] in ("c", "C", "e", "E", "[") and (m := _A_CLASS.match(s, self.behind())):
                self.attributes(depth)
                self.i = m.end()
                self.members_of(depth + 1)
                self.last = ()
                self.step(start, method="runs")  # who calls a method of it is not known
                return _Line()
            if end := self.assigned():  # $a.b['c'] = ..., [a]::b = ..., (ls).c = ...
                left += _LEFT_SIDE.findall(s, self.i, end[0]) or ["?"]
                unclear += _LEFT_SIDE.findall(re.sub(r"\[[^\[\]]*\]", "", s[self.i:end[0]][:4000]))
                self.s = s[:end[0]]
                self.part(depth)
                self.s, self.i, plain = s, end[1], False
                self.skip(lines=True)
                continue
            if not plain and s[self.i:self.i + 1] == "[" and (m := _DEFINES.match(s, self.behind())):  # [CmdletBinding()] configuration name { ... }
                self.attributes(depth)
            word = m.group().lower() if not plain and (m := _KEYWORD.match(s, self.i)) else ""
            if word in _GOES_ON and (self.i > start or word not in last) or word in _HEADS and (self.i > start or not first) or word in _IN_WORKFLOWS and not self.workflow:
                word = ""  # the name of a program
            if word in ("break", "continue"):
                self.i = m.end()
                self.leaves_loop(depth)
                for name, _ in to:
                    self.forget(name)
                self.last, self.heads, self.unsure = (), 0, True
                return _Line()
            if word not in _LEFT_OUT:
                break
            lost = lost or word != "return"
            self.i, plain = m.end(), True
            self.skip(lines=False)
        right, since, chain = self.i, self.mark(), self.taken
        self.taken = None
        if word in _CONTROL and self.control(word, depth):  # $a = if (...) { 'x' } else { 'y' }
            block, line = self.body_at, _Line()
            names = [*(n for n, _ in to), *(n for n, _ in into)] or (waits if word in ("elseif", "else", "catch", "finally") else [])
            before = chain if word in ("elseif", "else", "catch") else None  # it is run where that one is not
            self.taken = before or (block if word in ("if", "elseif", "try") and block not in self.leaves else None)
            if self.gave and not left and not names and (depth or self.anew):
                if before is None and block not in self.leaves:
                    line.gives = self.gave
                if before or word not in _ALWAYS:
                    self.branches[before or block] = None
            for name in names:
                if _PLACE.fullmatch(name):
                    self.put(name, self.gave)
                elif self.gave:
                    self.hold(name, self.gave if word != "finally" else _Several([*(self.look(name) or ()), *self.gave]))
                elif word != "finally":
                    self.forget(name)
            if word not in _ALWAYS:
                self.may_not_run(self.body_at, since)
            self.waits = names
            for name in left:
                self.now_holds(name, None)
            for name in unclear:
                self.forget(name)
            self.step(start, names=[*left, *names])
            self.last, self.heads = _THEN.get(word, ()), int(word in _HEADS)
            return line
        if word in _WANTS_MORE and not self.case:
            raise _NotPowerShell
        if word in ("function", "filter", "workflow", "configuration") and self.define(depth):
            self.last, self.heads = (), 0
            return _Line()
        line = _Line()
        while True:
            if not self.case and _UNIX_ONLY.match(s, self.i):
                raise _NotPowerShell
            line.append(self.part(depth))
            if s[self.i:self.i + 1] == "\n" and (m := _PIPE_BELOW.match(s, self.i)):  # PowerShell 7
                if (gap := _UP_TO_MORE.match(s, self.ended)) and gap.end() == m.end() - 1:
                    self.goes_on(self.ended, m.end() - 1)
                self.i = m.end() - 1
            if s[self.i:self.i + 1] != "|" or s[self.i:self.i + 2] == "||":
                break
            self.i += 1
            at = self.i
            self.skip(lines=True)
            self.goes_on(at, self.i)
        self.upto = self.ended
        if s[self.i:self.i + 2] in ("||", "&&"):
            self.i += 2
            self.goes_on(self.i, _UP_TO_MORE.match(s, self.i).end())
        elif s[self.i:self.i + 1] in ("&", ";", "\n"):
            self.i += 1
        if to and len(line) == 1 and len(line[0].words) == 1 and line[0].words[0].block:
            for name, _ in to:
                self.blocks[_called(name)] = line[0].words[0].block
                if line[0].words[0].gives:
                    self.back[_called(name)] = line[0].words[0].gives
        if not self.anew:
            as_read = [_Part(list(p.words), p.called) for p in line]
            self.step(start, line=as_read, names=left)
            for name in left:
                self.now_holds(name, as_read if len(left) == 1 and to and not to[0][1] else None)
        self.write(line, depth)
        items = line.gives = self.flow(line)
        line.kept = bool(left) or lost or bool(_ONE_MORE.fullmatch(s, start, self.i))
        for n, name in enumerate(several):
            left = (items or [])[n:]
            if items:
                self.hold(name, _Several(left) if n == len(several) - 1 and len(left) > 1 else _alone(left[0]) if left else [])
            else:
                self.forget(name)
        for name, more in to:
            since, late, grows = self.mark(), self.looked_at(_key(name)), more or f"${_key(name)}" in s[right:self.i][:4000].lower()
            if items is None or self.turning and grows and len(items) == 1 and isinstance(items[0], _Number):
                self.forget(name)  # what a program says is not known, and neither is how often $i += 1 is run
            else:
                self.hold(name, _Several(items) if lists else items, more)
                if not late and (":" not in name or name.lower().startswith("env:")):
                    continue
                grows = True  # $global:a is $a on the command line, and another one in a script
            if grows or late:  # $a = $a | f: it may still be what it was
                self.may_not_run((s, start), since)
        for place, more in into:
            self.put(place, items, more)
        for name in unclear:
            self.forget(name)
        self.last, self.heads = (), 2 * (word == "using")
        return line

    def goes_on(self, begin: int, end: int) -> None:
        """A line of the command goes on in a later one."""
        if self.s is self.command and not self.anew and "\n" in self.s[begin:end]:
            self.open.append((begin, end))

    def assigned(self) -> tuple[int, int] | None:
        """Where the sign of assignment begins and ends, when what begins here is something that is given a value."""
        s, i, inside = self.s, self.i, ""
        c = s[i:i + 1]
        if not c or c not in "$([{@," + _SINGLE + _DOUBLE and not _IS_NUMBER.match(s, i) or c == "$" and s[i + 1:i + 2] != "(" and not _VARIABLE.match(s, i):
            return None
        try:
            for _ in range(400):
                i = _TO_SIGN.match(s, i).end()
                c = s[i:i + 1]
                if not c or not inside and c in ";|&\n)]}":
                    return None
                if c == "=" and not inside:
                    return i - (2 if s.endswith("??", 0, i) else 1 if s[i - 1] in "-+*/%" else 0), i + 1
                if c == "[" and (end := self.type_ends(i)):
                    i = end
                    continue
                if c in "([{":
                    inside += {"(": ")", "[": "]", "{": "}"}[c]
                elif c == inside[-1:]:
                    inside = inside[:-1]
                elif c in ")}":
                    return None
                i = self.over(i)
        except _NotPowerShell:
            pass
        return None

    def over(self, at: int) -> int:
        """Behind the text, the remark or the name that begins here, else behind one sign."""
        s, c, then = self.s, self.s[at], self.s[at + 1:at + 2]
        if c in _DOUBLE:
            return self.past_text(at)
        if c == "#":
            return end if (end := s.find("\n", at)) > 0 else len(s)
        if c == "$" and (then == "{" or _VARIABLE.match(s, at)):
            return self.past_name(at)
        if c == "@" and then and then in _SINGLE + _DOUBLE:
            return self.past_here(at)[2]
        m = _TO_SINGLE.match(s, at + 1) if c in _SINGLE else re.compile(r"[\s\S]*?#>").match(s, at + 2) if c == "<" and then == "#" else None
        if not m and (c in _SINGLE or c == "<" and then == "#"):
            raise _NotPowerShell
        return m.end() if m else at + 1 + (c == "`")

    def control(self, word: str, depth: int) -> bool:
        """if (...) { ... }, foreach ($x in ...) { ... }, try { ... }: what stands in the brackets and the block is run. False when the word is a command here."""
        begin, self.i = self.i, self.i + len(word)
        self.body_at = (self.s, begin)
        name, items, tested = "", [], False
        self.gave = None
        for _ in range(12):  # switch -Regex (...), catch [Type]
            self.skip(lines=True)
            c = self.s[self.i:self.i + 1]
            if c == "(" and word in _TESTS:
                self.i += 1
                tested, head = True, self.i
                if word == "foreach":
                    name = self.each_name()
                lines = self.statements(")", depth + 1, True)
                if word == "for" and (counted := self.counts(self.s[head:self.i - 1], depth)):
                    name, items = counted
                    continue
                if name or word == "switch":
                    self.now_holds(name or "_", None)
                    self.step(head, names=[name or "_"])
                if name or word == "switch":  # switch ($x) { default { ... $_ ... } }
                    items = lines[0].gives or [] if len(lines) == 1 else []
                    self.holds.pop(_key(name), None)
                if word in ("while", "until"):
                    end = self.i
                    self.skip(lines=True)
                    if self.s[self.i:self.i + 1] != "{":
                        self.i = end
                        return True
            elif c == "{":
                self.i += 1
                block, since, many = (self.s, self.i, False), self.mark(), len(self.out)
                self.body_at = block[:2]
                self.only_blocks.add(block[:2])
                if word == "switch":
                    self.clauses.add(block[:2])
                turning, self.turning = self.turning, self.turning + (word in _LOOPS and not items)
                try:
                    gave = self.flows(self.statements("}", depth + 1, cases=word == "switch"), word == "switch") or []
                    if items:
                        self.set_back(since)  # each round is read by itself
                        gave = []
                    elif word in _LOOPS and len(self.log) > since[0] and len(self.within) < 3 and self.more + self.i - block[1] < MOST_AGAIN // 2:
                        gave += self.once_more(block, {}, [], depth) or []  # its second round finds what the first one set
                finally:
                    self.turning = turning
                self.unsure = self.unsure or word in _LOOPS and (not items or bool(_LEAVES.search(self.s, block[1], self.i)))
                for item in self.rounds(items, self.i - block[1], len(self.out) > many):  # foreach ($x in 'a','b') { ... }
                    gave += self.once_more(block, {_key(name or "_"): [item]}, [], depth) or []
                    self.hold(name, item)
                self.body_at = block[:2]
                self.gave = gave or None
                return True
            elif c == "[" and word in ("catch", "trap") and (end := self.type_ends(self.i) or self.s.find("]", self.i) + 1):
                self.i = end
            elif c == "-" and word in ("switch", "foreach") or word in ("switch", "data") and c and c not in ";|&)}":
                self.word(depth)
            elif c == "," and word == "catch":
                self.i += 1
            else:
                break
        if tested and word not in ("elseif", "until") and not re.search(r"(?<![$@])\(\s*$", self.s[max(0, begin - 40):begin]):  # if (...) with no block behind it; (if ...) runs a program of that name
            raise _NotPowerShell
        self.i = begin
        return False

    def define(self, depth: int) -> bool:
        """function name($a) { ... }: what it runs, whatever it is called with. Each call reads it once more."""
        m, begin, held, since = _DEFINES.match(self.s, self.i), self.i, self.holds, self.mark()
        if not m or self.s[m.end():m.end() + 1] not in ("(", "{"):
            return False
        takes = self.body(depth + 1, named=True)
        self.left(held, since, takes, own=True)
        self.may_not_run((self.s, begin), since)
        self.blocks[m.group(1).lower()] = (self.s, begin, True)
        if self.s[begin:begin + 6].lower() == "filter":
            self.filters.add(m.group(1).lower())
        self.read_at[(self.s, begin, True)] = self.sets
        self.seen[(self.s, begin, True)] = (self.i - begin, True, True)
        self.step(begin, method="runs")  # what it leaves goes to whoever calls it
        if self.gave:
            self.back[m.group(1).lower()] = self.gave
        return True

    def leaves_loop(self, depth: int) -> None:
        """break, break name, break $name: what stands behind the name is a line of its own."""
        self.skip(lines=False)
        s, c, then = self.s, self.s[self.i:self.i + 1], self.s[self.i + 1:self.i + 2]
        if m := _ITS_NAME.match(s, self.i):
            self.i = m.end()
        elif c == "{":
            self.i += 1
            self.body(depth + 1)
            if s[self.i:self.i + 1] == "[" or _ASKS_ON.match(s, self.i):
                self.word(depth, 1, after=True)
        elif c == "$" and (m := _VARIABLE.match(s, self.i)) and s[m.end():m.end() + 1] not in (".", "[") and s[m.end():m.end() + 2] != "::":
            self.i = m.end()
        elif c and (c in "(" + _SINGLE + _DOUBLE or c == "$" and (then in ("(", "{") or m) or c == "@" and then in ("(", "{", *_SINGLE, *_DOUBLE)):
            self.word(depth)

    def each_name(self) -> str:
        """foreach ($x in ...): the name, and past the `in`."""
        begin = self.i
        self.skip(lines=True)
        if m := _VARIABLE.match(self.s, self.i):
            self.i = m.end()
            self.skip(lines=True)
            if then := _IN.match(self.s, self.i):
                self.i = then.end()
                self.skip(lines=True)
                return m.group().strip("${}")
        self.i = begin
        return ""

    def members_of(self, depth: int) -> None:
        """class X { [string]$a = 'b'; [void] M($c) { ... } }: what its methods run, whatever they are called with, and what its names begin with."""
        if depth > DEEPEST:
            raise _TooDeep
        s = self.s
        while True:
            self.skip(lines=True)
            begin, c = self.i, s[self.i:self.i + 1]
            if c == "}":
                self.i += 1
                return
            if m := _VARIABLE.match(s, begin) or _ITS_NAME.match(s, begin):  # $a, static, hidden, M
                self.i = m.end()
            elif c == "[" and (end := self.type_ends(begin)):  # [string]
                self.i = end
            elif c == "=":
                self.i += 1
                self.skip(lines=True)
                self.part(depth)
            elif _ATTRIBUTE.match(s, begin):
                self.attributes(depth)
            elif c == "(":
                takes = self.params(depth)
                self.skip(lines=True)
                if m := _OF_BASE.match(s, self.i):
                    self.i = m.end()
                    self.statements(")", depth, True)
                    self.skip(lines=True)
                if s[self.i:self.i + 1] != "{":
                    raise _NotPowerShell
                self.i += 1
                held, since = self.holds, self.mark()
                self.left(held, since, self.body(depth, takes=takes), own=True)
                self.may_not_run((s, begin), since)
            else:
                raise _NotPowerShell

    # ---------------------------------------------------------------- the words of one command

    def part(self, depth: int, index: bool = False) -> _Part:
        s, words, called, behind, sums = self.s, [], "", -1, index
        case, self.case = self.case, False
        while True:
            self.ended = self.i
            self.skip(lines=False)
            joins, behind = self.i == behind and not sums, -1
            c = s[self.i:self.i + 1]
            if not words and not called and (c == "&" and s[self.i + 1:self.i + 2] != "&" or c == "." and re.match(r"[\s'\"({$&]", s[self.i + 1:self.i + 2])):
                self.i += 1
                called = c
                continue
            if c == "\n" and sums and words and not words[-1].quoted and _SIGN_LAST.fullmatch(s, *words[-1].at):  # 'a' + and the rest on the next line
                self.skip(lines=True)
                if s[self.i:self.i + 1] not in ("", ")", "}"):
                    continue
                c = ""
            if not c or c in "\n;|&)}" or index and c == "]":
                return _Part(words, called) if sums or not any(w.joins for w in words) else self.told_apart(words, called)
            if c == ",":
                sums = sums or not words and not called  # ,$a is a list
                self.i += 1
                self.skip(lines=True)
                words.append(_Word(sign=","))
            elif m := _REDIRECTS.match(s, self.i):
                self.i = m.end()
                words.append(_Word(sign=m.group().replace("*>", "&>").replace("&>>", ">>")))
            elif c == "{":
                self.i += 1
                words.append(_Word(block=(s, self.i, False), joins=joins))
                if case and len(words) > 1:
                    self.only_blocks.add(words[-1].block[:2])
                held, since, many, begin = self.holds, self.mark(), len(self.out), self.i
                takes = self.body(depth + 1)
                self.left(held, since, takes, own=called == "&" and len(words) == 1)
                self.seen[words[-1].block] = (self.i - begin, len(self.out) > many, len(self.log) > since[0])
                if len(words) > 1 and self.named(_Part(words[:1])) in _EACH_OF:  # write() reads it again for each thing that comes
                    self.set_back(since)
                else:
                    self.may_not_run(words[-1].block[:2], since)
                words[-1].gives = self.gave
                self.read_at[words[-1].block or (s, 0, False)] = self.sets
                if s[self.i:self.i + 1] == "(" and len(words) > 1 and (at := words[-2].at)[1] == begin - 1 and (sums or s[at[0]] in ("$(@{.[" if words[-2].joins else "$(@{") + _SINGLE + _DOUBLE) and s[at[0]:begin - 1].rstrip()[-1:] in (".", ":"):  # (a).{b}()
                    self.handed("", depth)
                if s[self.i:self.i + 1] == "[" or _ASKS.match(s, self.i):  # { ... }.b
                    words.append(self.word(depth, after=True))
                    words[-1].joins = True
                behind = self.i
            elif not sums and (words[-1].sign[-1:] not in (">", ",") if words else called) and (m := _VERBATIM.match(s, self.i)):
                words.append(_Word(sign=m.group(1).strip()))
                self.i = m.end()
            else:
                sums = sums or not words and not called and not case and self.sum_begins()  # switch ($x) { 1# { ... } }: one word
                w = self.word(depth, 0 if not sums or words and words[-1].sign[-1:] == ">" else 2 if words and not words[-1].sign and (words[-1].quoted or not _A_SIGN.fullmatch(self.s, *words[-1].at)) else 1, not words, not words and not called and not case, index=index)
                if len(w.parts) == 1 and w.parts[0][0] == "name" and words and s[slice(*words[-1].at)].lower() == "[ref]":
                    self.forget(w.parts[0][1])
                w.joins, behind = joins, self.i
                words += self.spread(w) if c == "@" and words else [w]

    def told_apart(self, words: list[_Word], called: str) -> _Part:
        """'a'/b are two words for PowerShell. They are put together, as they were most likely meant, where the command takes no second one, where a program is given them and nobody knows whether
        PowerShell reads this, and in the code behind node -e, where only quotes make several words of it."""
        name = self.named(_Part(words, called))
        most = 1 if name in _TAKES_ONE else 2 if name in _TAKES_TWO else 99 if self.sure or name in self.blocks or name in _TAKES_ANY or re.fullmatch(r"[a-z]{2,16}-[a-z]{2,40}", name) else 0
        given = sum(not w.sign and not (w.parts and w.parts[0][1][:1] == "-") and not (n and words[n - 1].sign) for n, w in enumerate(words[1:], 1))
        code = next((n + 1 for n, w in enumerate(words[1:], 1) if self.said(w) in _CODE_NEXT), 0) if _READS_CODE.fullmatch(name.replace("\\", "/")) else 0
        out = words[:1]
        for n, w in enumerate(words[1:], 1):
            option = w.parts and not w.quoted and w.parts[0][0] == "is" and w.parts[0][1][:1] == "-"
            if not w.joins or w.block or self.s[w.at[0]] == "(" or out[-1].block or out[-1].sign or len(out) == 1 or not 0 < code < n and (most and _KNOWN_OPTION.match(w.parts[0][1]) or self.sure if option else given <= most):
                out.append(w)
                continue
            one = out[-1]
            both = [[("is", " ".join(x.items))] if x.items is not None else x.parts for x in (one, w)]
            out[-1] = _Word([*both[0], *both[1]], quoted=one.quoted, at=(one.at[0], w.at[1]), leaf=w.leaf)
        return _Part(out, called)

    def sum_begins(self) -> bool:
        """Whether what begins here is worked out, and is no command with its words. There 'a'+'b' are three words."""
        s, i = self.s, self.i
        c, then = s[i], s[i + 1:i + 2]
        return c in _SINGLE or c in _DOUBLE or c in "([" or c == "$" and (then == "(" or bool(_VARIABLE.match(s, i))) or c == "@" and then in (*"({", *_SINGLE, *_DOUBLE) or bool(_IS_NUMBER.match(s, i) or _ITS_SIGN.match(s, i) or _UNARY.match(s, i) or c == "!" and _IS_NUMBER.match(s, i + 1))

    def spread(self, w: _Word) -> list[_Word]:
        """Remove-Item @given: the options in a table, or the words in a list."""
        items = self.look(m.group(1)) if (m := _SPREAD.fullmatch(self.s, *w.at)) else None
        if items is None:
            return [w]
        if (table := _the_table(items)) is None:
            return [_Word([("is", x)], at=w.at) for x in items[:400]] if _told(items) is not None else [w]
        out: list[_Word] = []
        for name, value in list(table.holds.values())[:200]:
            if value != ["False"]:
                out.append(_Word([("is", "-" + name)], at=w.at))
                out += [] if value == ["True"] else [_Word([("any", "")], at=w.at) if value is None else _Word(quoted=True, items=value, at=w.at)]
        return out

    def past(self, at: int) -> int:
        """Where a $( ends inside a word or a text. PowerShell only counts brackets there, whatever is quoted."""
        inside = 1
        for m in re.compile(r"[()]").finditer(self.s, at):
            inside += 1 if m.group() == "(" else -1
            if not inside:
                return m.end()
        raise _NotPowerShell

    def past_text(self, at: int) -> int:
        """Where a text between double quotation marks ends. Nothing in it is looked at."""
        s, i = self.s, at + 1
        while m := _IN_A_TEXT.search(s, i):
            i, then = m.end(), s[m.end():m.end() + 1]
            if m.group() == "`" or then and m.group() != "$" and then in _DOUBLE:
                i += 1
            elif m.group() != "$":
                return i
            elif then == "(":
                i = self.past(i + 1)
            elif then == "{":
                i = self.past_name(i - 1)
            elif then == "$":  # $$( is $$ and a bracket
                i += 1
        raise _NotPowerShell

    def cut_out(self, depth: int, plain: bool = False) -> _Word:
        """$( ... ) in a text or a word. PowerShell finds its end by counting brackets, and \"\" and `\" are one quotation mark in it (not in a text of several lines: plain)."""
        s, begin, end = self.s, self.i + 2, self.past(self.i + 2)
        told = s[begin:end] if plain else _TWO_FOR_ONE.sub(r"\1", s[begin:end])
        if len(told) == end - begin:
            self.i = begin
            got = self.bracket(depth, "$")
            if self.i > end:  # something is still open where it ends
                raise _NotPowerShell
        else:
            self.s, self.i = told, 0
            self.anew += 1
            self.mentions += [(-1, _key(m.group())) for m in _VARIABLE.finditer(told)][:1000]
            try:
                got = self.bracket(depth, "$")
            finally:
                self.s = s
                self.anew -= 1
        self.i = end
        return got

    def past_name(self, at: int) -> int:
        """Where a ${ ends. Anything may stand in it."""
        if m := _VARIABLE.match(self.s, at):
            return m.end()
        if self.s.find("}", at) < at + 3:
            raise _NotPowerShell
        raise _TooDeep

    def index(self, depth: int) -> str | None:
        """[ ... ] behind something: 2, 3,2,1, 'a'. What stands in it is run. None when nobody knows from here what it comes to."""
        if depth > DEEPEST:
            raise _TooDeep
        self.i += 1
        self.skip(lines=True)
        part = self.part(depth + 1, True)
        self.skip(lines=True)
        if self.s[self.i:self.i + 1] != "]":
            raise _NotPowerShell
        self.i += 1
        got = self.value(part) if part.words else None
        if not got or _told(got) is None:
            return None
        if all(_int(x) is not None for x in got):
            return ",".join(str(_int(x)) for x in got[:400])
        return f"'{got[0]}'" if len(got) == 1 and re.fullmatch(r"[^'\n]{0,80}", got[0]) else None

    def word(self, depth: int, sums: int = 0, first: bool = False, named: bool = False, after: bool = False, index: bool = False) -> _Word:
        """One word. sums: whether it stands in something that is worked out, 1 where a text or a number is expected, 2 where a sign is. first: it is what a command begins with.
        named: and no & or . stands before it. after: it is asked of a block that stands before it. index: it stands in [ ... ]."""
        s, w, begin, several, whole, nothing, grows = self.s, _Word(), self.i, False, False, False, ""
        c, then = s[begin], s[begin + 1:begin + 2]
        ends, calls = after or not sums and (c in _SINGLE or c in _DOUBLE or c == "(" or c in "$@" and then == "(" or c == "@" and then in ("{", *_SINGLE, *_DOUBLE)), -1  # closed: what follows directly is a word of its own, or asked of it
        if sums and c == "[" and _ATTRIBUTE.match(s, begin):  # [Parameter()][string]$a
            self.attributes(depth)
            return _Word([("is", "[]")], at=(begin, self.i))
        if not sums and not after and (c == "]" or c == "." and then in ("$", "'", '"')):  # one word whatever follows
            self.i += 1
            return _Word([("is", c)], at=(begin, self.i))
        if not sums and c in "$@" and then in ("$", "?", "^") and (third := s[begin + 2:begin + 3]) and (c == "@" or third not in ";|&,(){}" and not third.isspace()):
            self.i += 2  # $$.b is no part of $$
            w.parts.append(("is", c + then))
        if not sums and (m := (_LABELED if c == ":" else _OPTION).match(s, begin)):
            self.i = m.end()
            w.parts.append(("is", m.group().translate(_DASHES)))
            if c != ":" and s[self.i:self.i + 1] == ":":  # -Path:'a'
                self.i += 1
                w.parts[0] = ("is", w.parts[0][1] + ":")
                then = "" if first else s[self.i:self.i + 1]
                if then and then not in ";|&,(){}#>" and not then.isspace() and s[self.i:self.i + 2] != "<#" and not (then == "`" and s[self.i + 1:self.i + 2].isspace()):
                    of = self.word(depth)
                    w.parts += [("is", " ".join(of.items))] if of.items is not None else of.parts or [("any", "")]
                w.at = (begin, self.i)
                return w
            if c != ":" and s[self.i:self.i + 1] in (".", "["):  # -a.b is two words
                w.at = (begin, self.i)
                return w
        naming = False
        while True:
            if naming:  # (a)."b", $a.$b: a ( that follows directly calls it
                calls, naming = self.i, False
            c = s[self.i:self.i + 1]
            if not c or c in ";|&,){}" or c.isspace():
                break
            if (ends and self.i > begin or after) and calls and not (c == "[" or c == "(" and self.i == calls or c in ".:" and _ASKS.match(s, self.i)):
                break
            has = bool(w.parts) or w.items is not None
            if sums and (index and c == "]" or has and (c == "#" or s.startswith("<#", self.i))):
                break
            asked = after or has and (ends and self.i > begin or sums > 0)
            if c in "<>":  # `a>b` and `a<b` are one word there, and < is the name of a command where one begins
                if self.i > begin and not sums and not ends or c == "<" and (self.i == begin and first or sums):  # an error where something is worked out
                    w.parts.append(("is", c))
                    self.i += 1
                    if self.i == begin + 1:
                        break
                    continue
                if c == ">":
                    break
                raise _NotPowerShell
            if sums:
                if has:
                    if c in "+-*/%\u2013\u2014\u2015" or s.startswith("..", self.i):  # 'a'+'b'
                        break
                elif self.i == begin and (m := (_SIGN_NEXT if sums > 1 else _SIGN_FIRST).match(s, self.i)) or (m := _NUMERAL.match(s, self.i)):
                    w.parts.append(("is", s[self.i:m.end()].translate(_DASHES)))
                    self.i = m.end()
                    if s[self.i:self.i + 1] == "." and s[self.i + 1:self.i + 2] != "." and w.parts[0][1][-1].isdigit():
                        continue
                    break
                elif c == "[" and (end := self.type_ends(self.i)) and (not _CAST.match(s, self.i) or s[end:end + 1] == "["):
                    of, at = _OF_TYPE.match(s, end), self.i
                    if of or at == begin:
                        self.i = of.end() if of else end
                        w.parts.append(("is", s[at:self.i]))
                        if of or _ASKS_ON.match(s, self.i):
                            continue
                        break  # [char]114: two words
            if c == "[" and not w.parts and w.items is None and (m := _CAST.match(s, self.i)):  # [string]'a'
                self.i, several, whole, nothing = m.end(), several or bool(_A_LIST.match(m.group())), m.group()[-7:].lower() == "string]", nothing or m.group()[-5:].lower() == "void]"
                continue
            if grows and (m := _APPENDS.match(s, self.i)):  # $builder.Append('a').Append('b')
                self.i = m.end()
                w.items = self.added(grows, self.arguments(depth))
                continue
            if c in ".[" and (w.items is not None or w.quoted) and (got := self.worked_on(w, depth)) is not None:
                w.items, w.parts, w.quoted = got, [], True
                continue
            if w.items is not None:  # ('a','b')[0] and whatever else is done with it
                if s[self.i:self.i + 8].lower() == ".delete(":
                    self.removes(w.items)
                w.items, w.parts = None, [("any", "")]
            open_at = self.i
            if asked and c in ".:" and (m := (_ASKS_ON if sums else _ASKS).match(s, self.i)):
                self.i = m.end()
                self.skip(lines=True)
                of = _ITS_NAME.match(s, self.i)
                self.i = of.end() if of else self.i
                w.parts.append(("is", m.group() + (of.group() if of else "")))
                calls = self.i if of else 0  # 0: what follows is the name of what is asked
                continue
            if asked and c == "[":
                w.parts.append(("is", f"[{self.index(depth) or '$_'}]"))
                calls = -2
                continue
            naming = not calls  # $a.'b', $a.@'...'@
            if naming:
                calls = -2
            if c in _SINGLE:
                w.quoted = w.quoted or not w.parts
                w.parts.append(("is", self.single()))
                self.literal(open_at)
            elif c in _DOUBLE and named and self.i > begin and not sums and not ends:  # so is X="$(ls)"
                self.i = self.past_text(self.i)
                w.parts.append(("any", ""))
                self.literal(open_at)
            elif c in _DOUBLE:
                w.quoted = w.quoted or not w.parts
                self.i += 1
                w.parts += self.double(depth)
                self.literal(open_at)
            elif c == "@" and s[self.i + 1:self.i + 2] in (*_SINGLE, *_DOUBLE) and (naming or not w.parts):
                w.quoted = True
                w.parts += self.here(depth)
                self.literal(open_at)
            elif c == "@" and self.i > begin and not sums and not ends:  # stash@{0} is stash@ and a block
                w.parts.append(("is", c))
                self.i += 1
            elif c == "@" and s[self.i + 1:self.i + 2] == "{":
                self.i += 2
                table = self.table(depth)
                if w.parts:
                    w.parts.append(("any", ""))
                else:
                    w.items, w.quoted = [table], True
            elif c == "$" and named and self.i > begin and s[self.i + 1:self.i + 2] == "(" and not sums and not ends:
                self.i = self.past(self.i + 2)  # x=$(ls) is the name of a command, taken as it stands
                w.parts.append(("any", ""))
            elif c == "$" and self.i > begin and s[self.i + 1:self.i + 2] == "(" and not sums and not ends:  # a$(b)
                got = self.cut_out(depth)
                w.parts += [("is", " ".join(got.items))] if got.items is not None else got.parts or [("any", "")]
            elif c == "(" or c in "$@" and s[self.i + 1:self.i + 2] == "(":
                if c == "(" and w.parts and not sums and not ends and w.parts[0][1][:1] != "[":
                    break
                if c == "(" and w.parts:
                    if _DELETES.search(s[max(begin, self.i - 60):self.i]):  # [IO.Directory]::Delete($HOME, $true)
                        self.i += 1
                        lines = self.statements(")", depth + 1, True)
                        if lines and lines[0] and lines[0][0].words:
                            first = lines[0][0].words[0]
                            self.removes(self.listed(first) or ([x] if (x := self.said(first)) is not None else None))
                        w.parts, w.quoted = [("any", "")], False
                        self.step(open_at, method="runs")
                        continue
                    if len(w.parts) == 1 and w.parts[0][0] == "name" and (m := re.fullmatch(r"(.+)\.delete", w.parts[0][1], re.I | re.S)):
                        self.removes(self.look(m.group(1)))  # $_.Delete()
                    if _MAKES_CODE.search(s[max(begin, self.i - 80):self.i]):
                        self.i += 1
                        got = self.bracket(depth)
                        if (said := self.said(got)) is None or not self.read(said, depth):
                            self.out.append("iex " + self.word_out(got))
                            self.unknown = True
                        w.parts, w.quoted = [("any", "")], False
                        self.step(open_at, method="runs")
                        continue
                    if len(w.parts) == 1 and w.parts[0][0] == "name" and (m := re.fullmatch(r"(.+)\.invoke(?:returnasis)?", w.parts[0][1], re.I | re.S)) and _called(m.group(1)) in self.blocks:
                        w.parts = [("name", m.group(1))]  # $block.Invoke('a')
                        self.i += 1
                        self.call(self.blocks[_called(m.group(1))], [_Word([("any", "")]) if a is None else _Word(quoted=True, items=a) for a in self.arguments(depth)], None, depth)
                        w.parts = [("any", "")]
                        self.step(open_at, method="runs")
                        continue
                    if len(w.parts) == 1 and w.parts[0][0] == "name" and (m := _ADDS.fullmatch(w.parts[0][1])) and self.look(m.group(1)) is not None:
                        self.i += 1
                        grows = m.group(1)
                        w.items, w.parts, w.quoted = self.added(grows, self.arguments(depth)), [], True
                        self.step(open_at, method="runs")  # it may come out of there again
                        continue
                    if s.startswith("::new", self.i - 5) and (kind := s[max(begin, self.i - 100):self.i - 5]) and (_NEW_LIST.search(kind) or _NEW_TEXT.search(kind) or _FILE_INFO.match(kind)):
                        self.i += 1  # [System.Collections.Generic.List[string]]::new()
                        args = self.arguments(depth)
                        w.items, w.parts, w.quoted = _Files([(_told(args[0]) or "") if args and args[0] else ""]) if _FILE_INFO.match(kind) else _Several() if _NEW_LIST.search(kind) else [(_told(args[0]) or "") if args and args[0] else ""], [], True
                        self.step(open_at, method="runs")
                        continue
                    if (m := _STATIC.search(s[max(begin, self.i - 40):self.i])) or len(w.parts) == 1 and w.parts[0][0] == "name" and _METHOD.search(w.parts[0][1]):
                        self.i += 1
                        args = self.arguments(depth)
                        got = self.joined(m.group(1).lower(), args) if m else self.asked(w.parts[0][1], args)
                        w.items, w.parts, w.quoted = got, [] if got is not None else [("any", "")], got is not None
                        continue
                    if not w.quoted and w.parts[0][0] == "is" and not (after or ends or re.match(r"\[[^\n]{1,200}\](?:::|\.)" if sums else r"\[[^\n]{1,200}\]::", s[begin:self.i])):
                        break  # rm(a), -join('a','b'), [void](a): no method of something
                if c == "(" and w.parts:
                    got = self.handed(s[max(begin, self.i - 80):self.i], depth)
                    w.items, w.parts, w.quoted = got, [("any", "")] if got is None else [], got is not None
                    continue
                self.i += 1 if c == "(" else 2
                got = self.bracket(depth, c)
                if c == "(" and not w.parts and not self.filled and not _A_METHOD.search(s, max(0, begin - 80), begin):
                    raise _NotPowerShell  # f() { ... } is a function of a Unix shell
                if w.parts:
                    w.parts += [("is", " ".join(got.items))] if got.items is not None else got.parts or [("any", "")]
                else:
                    w.parts, w.quoted, w.items, w.leaf = got.parts, got.quoted, got.items, got.leaf
                    if c == "(" and len(w.parts) == 1 and w.parts[0][0] == "name" and s[self.i:self.i + 1] in (".", "["):
                        w.parts = [("name", self.members(w.parts[0][1], depth))]  # ($a).b is $a.b
                        calls = self.i if s[self.i - 1] != "]" else calls
                    if w.items is not None and c != "(":
                        w.items = _Several(w.items) if c == "@" else list(w.items)
            elif c == "$" and (m := _VARIABLE.match(s, self.i) or s[self.i + 1:self.i + 2] == "{" and self.past_name(self.i)):
                self.mention(self.i, m.group())
                self.i = m.end()
                name = m.group()
                if sums or self.i == begin + len(name):
                    name = self.members(name, depth)
                    if not sums and (self.i > m.end() or s[self.i:self.i + 1] in ("[", ".") or _ASKS.match(s, self.i)):
                        ends, calls = s[m.end():m.end() + 2] != "::" or name[1] != "{", self.i if s[self.i - 1] != "]" and self.i > m.end() else -2  # ${a}::b is one word
                if s.startswith(("++", "--"), self.i) or w.parts == [("is", "++")] or s.endswith("++", 0, begin) or sums and s.endswith("--", 0, begin):  # $i++
                    old = self.look(name) if not self.turning and not w.parts and s.startswith(("++", "--"), self.i) else None
                    self.one_more(name, -1 if s.startswith("--", self.i) or s.endswith("--", 0, begin) else 1)
                    self.i += 2 * (sums > 0 and s[self.i:self.i + 1] in ("+", "-") and s[self.i:self.i + 1] == s[self.i + 1:self.i + 2])
                    if old is not None and sums:  # $b = $a++ is given what $a held before
                        w.items, w.quoted = old, True
                        break
                w.parts.append(("name", name))
            elif c == "`":
                w.parts.append(("is", s[self.i + 1:self.i + 2]))
                self.i += 2
            elif m := (_BARE_IN_INDEX if index else _BARE_IN_SUMS if sums else _BARE).match(s, self.i):
                self.i = m.end()
                w.parts.append(("is", m.group().translate(_DASHES) if not w.parts else m.group()))
            else:
                if c == "@" and (m := _LEFT_SIDE.match("$" + s[self.i + 1:self.i + 82])):  # f @given
                    self.mention(self.i, m.group())
                    if self.i == begin and not sums and s[self.i + m.end():self.i + m.end() + 1] in (".", "["):
                        self.i += m.end()
                        w.parts.append(("is", s[begin:self.i]))
                        break
                w.parts.append(("is", c))
                self.i += 1
        if self.i == begin:
            raise _NotPowerShell
        if (several or whole) and (items := self.listed(w)) is not None:  # [string[]]'a', [string]('a', 'b')
            w.items, w.parts, w.quoted = [_told(items) or ""] if whole else _Several(items), [], True
        if nothing and (w.items is not None or w.parts == [("any", "")]):  # [void]$list.Add('a')
            w.items, w.parts, w.quoted = [], [], True
        w.at = (begin, self.i)
        return w

    def known(self, before: str, args: list[list[str] | None]) -> list[str] | None:
        """[convert]::ToInt32('72', 16), [Text.Encoding]::UTF8.GetString(...): what is always the same."""
        if (m := _KNOWN.search(before)) and m.group(2).lower() == "getfolderpath" and args == [None] and len(self.groups[0]) == 1:  # GetFolderPath([Environment+SpecialFolder]::Startup)
            args = [[re.sub(r".*::", "", self.said(self.groups[0][0]) or "")]]
        if not m or not args or any(a is None or _told(a) is None for a in args):
            return None
        method, first, static = m.group(2).lower(), args[0] or [""], m.group(1) == "]::"
        one = first[0] if len(first) == 1 else None
        try:
            if static and method == "getfolderpath":
                return [_FOLDERS[one.lower()]] if one is not None and one.lower() in _FOLDERS else None
            if static and method == "getenvironmentvariable" and one:
                return self.look("env:" + one) or ([f"$env:{one}"] if re.fullmatch(r"(?i)(?:local)?appdata|te?mp|system(?:root|drive)|windir|program\w+|home(?:drive|path)|onedrive|allusersprofile", one) else None)
            if static and method == "expandenvironmentvariables" and one is not None:
                return [re.sub(r"%(\w{1,60})%", lambda m: _told(self.look("env:" + m.group(1)) or [m.group()]) or m.group(), one)]
            if static and method == "combine":
                return ["/".join(x.strip("/\\") if n else x.rstrip("/\\") for n, x in enumerate(_told(a) or "" for a in args))]
            if method in ("getdirectoryname", "getparent", "getfullpath"):
                return None if not static or one is None else _Files([one if method == "getfullpath" else _above(one)])
            if method == "getstring":
                raw = bytes(n & 255 for x in first if (n := _int(x)) is not None)
                return [raw.decode("utf-16-le" if raw[1::2].count(0) * 3 > len(raw) else "utf-8", "replace")] if len(first) == len(raw) else None
            if method == "getbytes" and one is not None:
                return _Several(_number(b) for b in one[:20_000].encode())
            if method == "frombase64string" and one is not None and len(one) < 80_000:
                import base64

                return _Several(map(_number, base64.b64decode(one)))
            if method.startswith(("toint", "tobyte")) and static and one is not None:
                n = int(one, _int(args[1][0]) or 10) if len(args) > 1 and args[1] else _int(one)
                return None if n is None else [_number(n)]
            if method in ("tochar", "convertfromutf32") and one is not None:
                return None if (n := _int(one)) is None or not 0 <= n < 0x110000 else [_Letter(chr(n))]
            if method in ("unescapedatastring", "urldecode") and one is not None:
                from urllib.parse import unquote

                return [unquote(one)]
            if method == "htmldecode" and one is not None:
                import html

                return [html.unescape(one)]
            if method == "unescape" and one is not None:
                return [re.sub(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|(.))", lambda m: m.group(3) or chr(int(m.group(1) or m.group(2), 16)), one)]
            if method in ("replace", "split") and re.search(r"\[regex\]::$", before[:m.start(2)], re.I) and one is not None and len(args) > 1:
                return _calculated([one], f"-c{method}", [x for a in args[1:3] for x in a or [""]])
            if method == "reverse" and static and self.groups and len(self.groups[0]) == 1 and self.groups[0][0].parts[:1] and self.groups[0][0].parts[0][0] == "name":
                if (held := self.look(name := self.groups[0][0].parts[0][1])) is not None:
                    self.becomes(_key(name), held, held[::-1])
                return []
        except (ValueError, OverflowError):
            pass
        return None

    def handed(self, before: str, depth: int) -> list[str] | None:
        """A method nobody knows from here: what it is given may be run by it, as by any program: $shell.Run('rm a'). What it gives back is known of a few."""
        begin, self.i = self.i, self.i + 1
        got = self.arguments(depth)
        if (known := self.known(before, got)) is not None:
            self.step(begin, method="runs")
            return known
        self.unsure = True
        args = [(_told(a) or "") if a else "" for a in got]
        name = (re.search(r"[\w.]{1,60}$", before) or re.match("", "")).group()
        if name.lower() == "setenvironmentvariable" and len(args) > 1 and args[0]:
            self.hold("env:" + args[0], [args[1]])
        if _STARTS_IT.search(before):  # $info.FileName = 'cmd'; $info.Arguments = '/c ...'; [Diagnostics.Process]::Start($info)
            of = self.look("$" + name.rpartition(".")[0].lstrip(".") + ".StartInfo") if not got and "." in name.strip(".") else got[0] if got else None
            if (table := _the_table(of)) is not None and (first := _in_table(table, "filename")):
                self.out.append(" ".join([self.plain(_told(first) or "$_"), *(_told(x) or "" for x in [_in_table(table, "arguments") or _in_table(table, "argumentlist")] if x)]))
        to = 0
        if (m := _COPIES_IT.search(before)) and len(self.groups) > (to := int(not m.group(1))):  # [IO.File]::Copy('a', 'b'), $file.CopyTo('b')
            words = [self.plain(a) if a else "".join(map(self.word_out, g)) for a, g in zip(args, self.groups, strict=False)]
            self.out.append(" ".join(["cp", words[0] if to else "$_", words[to]]))
        self.step(begin, method="writes" if m or _WRITES_IT.search(before) else "looks" if _ONLY_LOOKS.search(name) or _ONLY_GIVES.search(before) else "runs", path=self.groups[to] if len(self.groups) > to else [])
        if _STARTS_IT.search(before) and args and args[0]:
            self.out.append(" ".join([self.plain(args[0]), *args[1:]]))
        elif _WRITES_IT.search(before) and len(args) > 1:
            to = self.plain(args[0]) if args[0] else "".join(map(self.word_out, self.groups[0])) if self.groups else "$_"
            self.out.append(f"echo {_quote(args[1])} {'>>' if 'append' in name.lower() else '>'} {to}")
        elif not _ONLY_LOOKS.search(name) and any(re.search(r"\S\s", a[:4000]) for a in args):
            self.out.append(" ".join([name.rsplit(".", 1)[-1] or "method", *map(_quote, args)]))
        return None

    def arguments(self, depth: int) -> list[list[str] | None]:
        """What stands between the brackets of a method: ('a', 1)."""
        lines = self.statements(")", depth + 1, True)
        self.groups = []
        if len(lines) != 1 or len(lines[0]) != 1:
            return [None] if lines else []
        groups: list[list[_Word]] = [[]]
        for w in lines[0][0].words:
            groups.append([]) if w.sign == "," else groups[-1].append(w)
        self.groups = groups
        return [self.value(_Part(g)) for g in groups]

    def members(self, name: str, depth: int) -> str:
        """$a with what is asked of it: $a.b, $a[0], $a[$n + 1]."""
        while True:
            if m := _MEMBER.match(self.s, self.i):
                if (text := 2 if m.group(2) is not None else 3) == 2 or m.group(3) is not None:  # ['a']
                    self.i = m.end(text) + 1
                    self.literal(m.start(text) - 1)
                self.i = m.end()
                name += m.group()
            elif self.s[self.i:self.i + 1] == "[":
                name += f"[{self.index(depth) or '$0'}]"
            else:
                return name

    def worked_on(self, w: _Word, depth: int) -> list[str] | None:
        """'xrm a'.Substring(1), ('a','b')[1], 'mr'[1..0]: a text that something is done with. None when it is something else, and nothing was read."""
        items = w.items if w.items is not None else [said] if (said := self.said(w)) is not None else None
        if items is None:
            return None
        if m := _INDEX.match(self.s, self.i):
            self.i = m.end()
            return got if (got := self.picked(items, m.group(1))) is not None else self.not_sure([""])
        if (m := _MEMBER.match(self.s, self.i)) and self.s[m.end():m.end() + 1] != "(" and (got := self.member(items, m)) is not None:
            self.i = m.end()  # @{ a = 'b' }.a, 'abc'.Length
            return got
        if self.s[self.i:self.i + 1] == "[":  # ('a', 'b')[$n + 1]
            at = self.index(depth)
            return self.not_sure(items) if at is None else self.member(items, _MEMBER.match(f"[{at}]")) or []
        m = re.compile(r"\.(\w{1,24})\(").match(self.s, self.i)
        if not m or not _METHOD.fullmatch("." + m.group(1)):
            return None
        self.i = m.end()
        return self.done(m.group(1).lower(), items, self.arguments(depth))

    def asked(self, name: str, args: list[list[str] | None]) -> list[str] | None:
        """$a.Substring(1)"""
        name, _, method = name.rpartition(".")
        items, method = self.look(name), method.lower()
        if items is not None and isinstance(items, _Several) and method in ("insert", "remove") and args and args[0] and _the_table(items) is None:  # of a list
            at = _int(args[0][0]) if method == "insert" else next((n for n, x in enumerate(items) if x == args[0][0]), len(items))
            if at is None or len(args) > 1 and args[1] is None:
                return self.not_sure(items)
            self.becomes(_key(name), items, [*items[:at], *(args[1] or [] if method == "insert" and len(args) > 1 else ()), *items[at + (method == "remove"):]])
            return []
        return self.done(method.lower(), items, args) if items is not None else None

    def done(self, method: str, items: list[str], args: list[list[str] | None]) -> list[str]:
        """What it gives back, and the text as it was when that cannot be told."""
        if method == "getenumerator":
            return _Several(y for x in items for y in (_entries(x) if isinstance(x, _Table) else [x]))
        if method == "remove" and (table := _the_table(items)) is not None and args and args[0]:
            self.becomes("", table.holds, ("", None), (_told(args[0]) or "").lower())
            return []
        if _told(items) is None:
            return items
        if method == "indexof" and _is_list(items) and len(args) == 1 and args[0]:  # which of them it is, not where it stands in one
            return [_number(next((n for n, x in enumerate(items) if x == args[0][0]), -1))]
        got = [_worked(method, x, args) if not isinstance(x, _Nest) or method == "tostring" else self.done(method, x.items, args) for x in items[:200]]
        if any(x is None for x in got):
            return self.not_sure(items) or []
        out = [y for x in got for y in x or ()]
        return _Several(out) if len(out) > 1 or method in ("split", "tochararray") and not isinstance(items, _Several) else out

    def added(self, name: str, args: list[list[str] | None]) -> list[str]:
        """$table.Add('a', 'b'), $list.Add('a'), $builder.Append('a')"""
        held = self.look(name)
        self.unsure = self.unsure or None in args
        if (table := _the_table(held)) is not None:
            if len(args) == 2 and args[0] and (key := _told(args[0])) is not None:
                self.becomes(_key(name), table.holds, (key, args[1]), key.lower())
        elif held is not None and args and args[0] is not None:  # whoever else holds this list sees it as well
            self.grown += sum(map(len, args[0]))
            if self.grown < LONGEST:
                self.becomes(_key(name), held, [*held, *args[0]] if _is_list(held) else [held[0] + " ".join(args[0])])
            return [] if _is_list(held) else held
        return []

    def joined(self, method: str, args: list[list[str] | None]) -> list[str] | None:
        """[string]::Join(' ', 'a', 'b')"""
        if not args or any(a is None or _told(a) is None for a in args):
            return None
        first, rest = args[0] or [""], [x for a in args[1:] for x in a or ()]
        if method == "join":
            return [first[0].join(rest)]
        if method == "format":
            return [_FIELD.sub(lambda m: m.group()[0] if m.group(1) is None else rest[int(m.group(1))] if int(m.group(1)) < len(rest) else "", first[0])]
        if method == "new" and len(args) > 1:  # [string]::new('r', 1), [string]::new($letters, 0, 2)
            many = [_int((a or [""])[0]) for a in args[1:]]
            if None in many or len(args) > 3 or max(map(abs, many)) > 4_000:
                return self.not_sure(first)
            return ["".join(first)[many[0]:many[0] + many[1]] if len(many) > 1 else first[0][:1] * many[0]]
        return ["".join(first if len(args) == 1 else [" ".join(a or ()) for a in args])]

    def bracket(self, depth: int, sign: str = "(") -> _Word:
        """( ... ), $( ... ), @( ... ): the text it holds, a variable, the program Get-Command names, or something unknown."""
        many = len(self.steps)
        lines = self.statements(")", depth + 1, sign == "(")
        self.filled = bool(lines) or not self.s[:self.i - 1].rstrip().endswith("(")
        if sign != "(":  # what is given a name in it is not handed on, and nothing is an empty list
            left = [line for line in lines if not line.kept]
            if not left and (lines or not self.filled) and not any(s.line is None for s in self.steps[many:]):
                return _Word(quoted=True, items=[])
            lines = left
        if len(lines) == 1 and len(lines[0]) > 1 and (items := lines[0].gives) is not None:
            return _Word(quoted=True, items=items)
        if any(not line for line in lines) and all(line.gives is not None for line in lines):  # $(if ($x) { 'a' } else { 'b' })
            return _Word(quoted=True, items=self.flows(lines) or [])
        if lines and all(len(line) == 1 for line in lines):
            values = [line.gives for line in lines]
            part = lines[0][0]
            if len(lines) == 1 and len(part.words) == 1 and not part.called and len(part.words[0].parts) == 1 and part.words[0].parts[0][0] == "name" and (sign == "(" or values[0] is None):
                return part.words[0]
            if all(v is not None for v in values):
                return _Word(quoted=True, items=(values[0] or []) if len(values) == 1 else [x for v in values for x in v or ()])
            if len(lines) == 1 and self.starts(part) and (self.said(part.words[0]) or "").lower() in _NAMES_OF and (told := [w for w in part.words[1:] if (self.said(w) or "-")[0] != "-"]):
                return _Word([("is", self.said(told[0]) or "")])
            if len(lines) == 1 and self.named(part) == "join-path" and (leaf := (self.given(part)[0] or [""])[-1]) not in ("", "\0"):
                return _Word([("any", "")], leaf=leaf)
        return _Word([("any", "")])

    def table(self, depth: int) -> _Table:
        """@{ name = ...; other = ... }: what the names stand for is worked out, and blocks in it are run later."""
        if depth > DEEPEST:
            raise _TooDeep
        table = _table()
        while True:
            self.skip(lines=True)
            if self.s[self.i:self.i + 1] == "}":
                self.i += 1
                return table
            if self.i >= len(self.s):
                raise _NotPowerShell
            before, name, whole = self.i, "", self.s
            if m := _KEY.match(self.s, self.i):
                self.i = m.end()
                self.skip(lines=False)
                m, self.i = (m, self.i + 1) if self.s[self.i:self.i + 1] == "=" else (None, before)
            if m:
                name = m.group(1).strip("'\"")
                if name[:1] == "$":
                    self.mention(m.start(1), name)
                    name = (_told(self.look(name) or [""]) or "") if m.group(1)[:1] == "$" else name
            elif end := self.assigned():  # "$(...)" = 1, (a).b = 1
                self.s = whole[:end[0]]
                self.part(depth + 1)
                self.s, self.i = whole, end[1]
            self.skip(lines=True)
            begin, self.gave = self.i, None
            line = self.statement(depth + 1)
            if self.i == before:
                raise _NotPowerShell
            items = line.gives if line else self.gave
            if items is None and (m := re.compile(r"\$(true|false|null)\s*(?=[;}\n#]|$)", re.I).match(self.s, begin)):
                items = [{"t": "True", "f": "False"}.get(m.group(1)[0].lower(), "")]
            if not name:  # nobody knows it: it counts among the values, and what is asked by another name is not known
                table.holds[f"\0{begin}"] = ("$_", items)
            elif items is not None or name.lower() not in table.holds:  # a = if ($x) { 'b' } else { 'c' }
                table.holds[name.lower()] = (name, items)

    # ---------------------------------------------------------------- strings

    def single(self) -> str:
        s, out = self.s, []
        self.i += 1
        while True:
            m = re.compile(r"[^'\u2018-\u201b]*").match(s, self.i)
            out.append(m.group())
            self.i = m.end() + 1
            if m.end() >= len(s):
                raise _NotPowerShell
            if self.i < len(s) and s[self.i] in _SINGLE:
                out.append("'")
                self.i += 1
            else:
                self.texts["".join(out)] = None
                return "".join(out)

    def double(self, depth: int) -> list[tuple[str, str]]:
        s, out = self.s, [("is", "")]
        while True:
            if self.i >= len(s):
                raise _NotPowerShell
            c = s[self.i]
            if c in _DOUBLE:
                self.i += 1
                if self.i < len(s) and s[self.i] in _DOUBLE:
                    out.append(("is", '"'))
                    self.i += 1
                    continue
                return self.whole(out)
            self.inside(c, depth, out)

    def whole(self, out: list[tuple[str, str]]) -> list[tuple[str, str]]:
        """A text with names in it has been read to its end."""
        if (said := self.said(_Word(out))) is not None:
            self.texts[said] = None
        return out

    def inside(self, c: str, depth: int, out: list[tuple[str, str]], plain: bool = False) -> None:
        """One piece of a text between double quotation marks."""
        s = self.s
        if c == "`":
            out.append(("is", _ESCAPES.get(s[self.i + 1:self.i + 2], s[self.i + 1:self.i + 2])))
            self.i += 2
        elif c == "$" and s[self.i + 1:self.i + 2] == "(":
            got = self.cut_out(depth, plain)
            out += [("is", " ".join(got.items))] if got.items is not None else got.parts or [("any", "")]
        elif c == "$" and (m := _VARIABLE.match(s, self.i) or s[self.i + 1:self.i + 2] == "{" and self.past_name(self.i)):
            self.mention(self.i, m.group())
            self.i = m.end()
            out.append(("name", m.group()))
        elif m := _IN_QUOTES.match(s, self.i):
            self.i = m.end()
            out.append(("is", m.group()))
            self.pieces[m.group()] = None
        else:
            out.append(("is", c))
            self.i += 1

    def here(self, depth: int) -> list[tuple[str, str]]:
        """@' ... '@ and @" ... "@, whose first and last line hold nothing else."""
        s, plain = self.s, self.s[self.i + 1] in _SINGLE
        begin, end, behind = self.past_here(self.i)
        if plain or end < begin:
            self.i = behind
            self.texts[s[begin:end]] = None
            return [("is", s[begin:end])]
        ends = re.compile(r"\n[" + _DOUBLE + "]@")
        out: list[tuple[str, str]] = [("is", "")]
        self.i = begin
        while self.i < len(s):
            if m := ends.match(s, self.i):
                self.i = m.end()
                return self.whole(out)
            if s[self.i] in "\n" + _DOUBLE:
                out.append(("is", s[self.i]))
                self.i += 1
            else:
                self.inside(s[self.i], depth, out, True)
        raise _NotPowerShell

    def past_here(self, at: int) -> tuple[int, int, int]:
        """Where the first line of @' ... '@ begins, where the last one ends, and what comes behind it."""
        head = re.compile(r"[ \t]*\n").match(self.s, at + 2)
        end = re.compile(r"\n[" + (_SINGLE if self.s[at + 1] in _SINGLE else _DOUBLE) + "]@").search(self.s, head.end() - 1) if head else None
        if not end:
            raise _NotPowerShell
        return head.end(), end.start(), end.end()


def _in_table(table: _Table, name: str) -> list[str] | None:
    """$table.a, $table.Keys"""
    if name in table.holds:
        return table.holds[name][1]
    return _values(table) if name == "values" else _Several(written for written, _ in table.holds.values()) if name == "keys" else None


def _values(table: _Table) -> list[str]:
    return _Several(x for _, items in table.holds.values() for x in items or ())


def _entries(table: _Table) -> list[str]:
    """$table.GetEnumerator(): a .Key and a .Value each."""
    return [_table({"key": ("Key", [name]), "name": ("Name", [name]), "value": ("Value", items)}) for name, items in table.holds.values()]


def _ways(blocks: list[tuple[str, int]], most: int) -> list[frozenset[tuple[str, int]]]:
    """Which blocks a shell may leave out: every way when there are up to four of them. With more: all of them, all but one,
    ways in which any two are run both, one of them or none, and one alone."""
    many = range(len(blocks))
    if len(blocks) < 5:
        ways = [[k for k in many if n >> k & 1] for n in range(1, 1 << len(blocks))]
    else:
        blocks = blocks[:200]
        many = range(len(blocks))
        ways = [list(many), *([k for k in many if k != n] for n in many), *([k for k in many if bin(n & (k % 15 + 1)).count("1") % 2] for n in range(1, 16)), *([n] for n in many)]
    return [frozenset(blocks[k] for k in way) for way in ways[:max(most, 0)]]


def may_be(text: str, sure: bool = False) -> bool:
    """Whether PowerShell may be what reads a text of which nobody says who does. sure: only when it looks like nothing else.
    On Windows any agent's command may be one, however much it looks like a Unix shell's: a comment that says "fi" is quickly written."""
    return bool(_LOOKS_LIKE_IT.search(text)) or not sure and (ON_WINDOWS or not _LOOKS_LIKE_UNIX.search(text))


def places_of_texts(text: str) -> list[tuple[int, int]] | None:
    """Where the texts between quotation marks stand in a PowerShell command. None when PowerShell cannot read it."""
    reader = _Reader(text)
    try:
        reader.statements("", 0)
    except _NotPowerShell:
        return None
    except (_TooDeep, RecursionError):
        pass
    return reader.literals


def lines_that_go_on(text: str) -> list[tuple[int, int]]:
    """What stands between a pipe, && or || at the end of a line, or a pipe at the beginning of one, and the other half of the command."""
    reader = _Reader(text)
    try:
        reader.statements("", 0)
    except _NotPowerShell:
        return []
    except (_TooDeep, RecursionError):
        pass
    return reader.open


def texts_in(text: str) -> list[str]:
    """Every text that stands between quotation marks in a PowerShell command, as it says it. None when PowerShell cannot read the command."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    out = []
    for begin, end in places_of_texts(text) or ():
        here = text[begin] == "@"
        said, plain = text[text.index("\n", begin) + 1:end - 3] if here else text[begin + 1:end - 1], text[begin + here] in _SINGLE
        if not plain:
            said = re.sub(r"`([\s\S])", lambda m: _ESCAPES.get(m.group(1), m.group(1)), said)
        out.append(said if here else re.sub(f"[{_SINGLE}]{{2}}", "'", said) if plain else re.sub(f"[{_DOUBLE}]{{2}}", '"', said))
    return list(dict.fromkeys(out))


def _perhaps(texts: list[str], pieces: list[str], calls: list[str]) -> str:
    """Lines that may come of these texts when nobody knows what is made of them: each by itself, all from one of them on, without one of them, from the end,
    any two of them, without the first words, only what stands in quotation marks or brackets."""
    said = [x[:2000] for x in dict.fromkeys(texts) if re.search(r"\w", x)][:60]
    rows = [said, said[::-1], *([*said[:n], *said[n + 1:]] for n in range(len(said) if 2 < len(said) < 9 else 0)), *(said[n:] for n in range(1, len(said)))]
    whole = [between.join(x)[:2000] for x in rows for between in (" ", "")]
    lines: dict[str, None] = {}

    def add(pieces: list[str], most: int, upto: int) -> None:
        for x in pieces:
            parts = _ALL_ENDS.split(x)
            for piece in (*_ENDS.split(x), " ".join(parts), " ".join(parts[::-1])):
                words = piece.split(None, 100)
                lines.update((" ".join(words[n:])[:300], None) for n in range(min(len(words) - 1, most)))
            if sum(map(len, lines)) > upto:
                return

    add(sorted(said, key=len), 12, 20_000)
    add([x[::-1] for x in (*sorted(said, key=len), *whole[:2])], 12, 30_000)
    add(whole, 4, 60_000)
    some = [x for x in dict.fromkeys((*said, *pieces)) if re.search(r"\w", x) and len(x) < 1000]
    some = [*some[:5], *some[5:][-5:]]
    add([*pieces[:10], *(f"{a}{between}{b}" for a, b in permutations(some, 2) for between in (" ", ""))], 2, 65_000)
    for x in (*said, *whole, *(x[::-1] for x in (*said, *whole[:2]))) if calls else ():
        if re.fullmatch(r"[\w.-]{2,20}", x):
            lines.update((f"{x} {words}"[:300], None) for words in calls[:4])
    return "\n".join(lines)[:70_000]


def as_shell(text: str, sure: bool = False, stands: list[tuple[int, str]] | None = None) -> list[str]:
    """Every command that PowerShell runs in this text. Nothing for a text that PowerShell cannot read, or one with nothing that it reads in a way of its own.
    stands: is given each line of it as it is written, and where it begins."""
    if not _MAY_BE.search(text):
        return []
    text = text.replace("\r\n", "\n").replace("\r", "\n")  # one alone ends a line as well
    out: dict[str, None] = {}
    todo: list[frozenset[tuple[str, int]]] = [frozenset()]
    try:
        for n, leaves in enumerate(todo):
            reader = _Reader(text, leaves, sure)
            reader.statements("", 0)
            out.update(dict.fromkeys(reader.out))
            if stands is not None and not n:
                stands += [(a, text[a:b]) for a, b in sorted(reader.stands.items())]
            if reader.unknown or reader.unsure and reader.runs:  # `iex $x.Foo()`: any text that stands in the command may be what is run, so a harmful one is asked about
                texts = list(reader.texts)[:200]
                whole = "".join(texts)
                turned = [x[::-1] for x in (*texts, whole) if len(x) < 4000]  # what is hidden this way is put together or turned round
                texts += [whole, " ".join(texts)] if 1 < len(texts) and len(whole) < 4000 else []
                out[" ".join([MAY_RUN, "$_", *(_quote(said) for said in dict.fromkeys((*texts, *turned)) if re.search(r"\S\s", said[:4000]))])] = None
                if lines := _perhaps(list(reader.texts), list(reader.pieces), list(reader.calls)):
                    out[f"{MAY_RUN} $_ {_quote(lines)}"] = None
            if not n:
                todo += _ways(list(reader.branches), min(MOST_WAYS, 200_000 // (len(text) + 1)))
    except _NotPowerShell:
        return []
    except (_TooDeep, RecursionError):
        return [TOO_DEEP]
    return list(out)
