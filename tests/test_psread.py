"""What PowerShell runs, read by its own rules: blocks, brackets, functions, texts put together, names split in two.

Up to 0.8.0 the guard read a PowerShell command as bash would, and let half of the ways to run a line in it pass."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)
os.environ["PAH_LANG"] = "en"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pah import agents, guard, hooks, psread  # noqa: E402

RUNS = r"""
$n = {}
$n = $({})
$a, $b = {}
$x.y = {}
[string]$s = {}
if ($true) { {} }
if ({}) { 1 }
if ($x) { ls } elseif ($y) { {} } else { ls }
if ($x) { ls } else { {} }
foreach ($i in 1..2) { {} }
for ($i = 0; $i -lt 2; $i++) { {} }
while ($x) { {} }
do { {} } while ($x)
do { {} } until ($true)
switch ($x) { 1 { {} } default { ls } }
switch ({}) { 1 { ls } }
try { ls } finally { {} }
try { ls } catch [System.Exception] { {} }
trap { {} }; throw 1
& { {} }
. { {} }
&{ param($c) iex $c } '{}'
& { iex $args[0] } '{}'
$b = { {} }; & $b
$b = { {} }; $b.Invoke()
$b = { param($c) iex $c }; $b.Invoke('{}')
icm { {} }
Invoke-Command -ScriptBlock { {} }
start-job { {} }
[scriptblock]::Create('{}').Invoke()
& ([scriptblock]::Create('{}'))
$ExecutionContext.InvokeCommand.InvokeScript('{}')
function f { {} }; f
function f($c) { iex $c }; f '{}'
function f { $input | iex }; '{}' | f
function f { process { iex $_ } }; '{}' | f
&{ function f($c) { iex $c }; f '{}' }
filter f { iex $_ }; '{}' | f
'ls','{}' | % { iex $_ }
@('ls', '{}') | ForEach-Object { iex $_ }
1 | % -Process { {} }
ls | ? { {} }
ls | where-object { {} }
$c = '{}'; iex $c
$c = 'ls'; $c = '{}'; iex $c
$c = "{}"; Invoke-Expression "$c"
$h = @{ k = '{}' }; iex $h.k
@{ k = { {} } }.k.Invoke()
iex @'<NL>{}<NL>'@
iex @"<NL>{}<NL>"@
Set-Alias z iex; z '{}'
nal z iex; '{}' | z
<# it's #> {}
ls # it's<NL>{}
"a $({}) b"
"a $(if (1) { {} }) b"
Write-Output "a `"$({})`" b"
iex ‘{}’
iex “{}”
('{}') | iex
iex ('l' + 's; ' + '{}')
({}) -eq 1
$x = ({}).Length
ls; {}
ls | Out-Null; {}
$null = {}
[void]({})
return {}
$(  {}  )
@({})
,({})
return ({})
throw "$({})"
$x[0] = {}
$x['a b'] = {}
$x.'y' = {}
$x.$y = {}
[a]::b = {}
(ls).x = {}
$x.y += {}
1..2 | ForEach-Object -Process { {} }
""".strip().splitlines()

ASKED = ("$h = @{ k = '{}' }; iex $h.k",)  # what a table holds is not followed: a line that waits in one is asked about

SPLIT = r"""
& ('r' + 'm') -r -fo ~
& "r$('m')" -r -fo ~
. ('{0}{1}' -f 'r','m') -r -fo ~
& ('r','m' -join '') -r -fo ~
& ('rXm' -replace 'X','') -r -fo ~
& ([char]114 + 'm') -r -fo ~
r`m -r -fo ~
& "r`m" -r -fo ~
. (gcm rm) -r -fo ~
& (Get-Command Remove-Item) -r -fo ~
$a = 'rm'; & $a -r -fo ~
$a = 'r'; $b = 'm'; & "$a$b" -r -fo ~
$c = 'rm -r -fo'; $c += ' ~'; iex $c
rm –r –fo ~
rm -Recurse:$true -Force:$true ~
rm -r -fo $home
rm -r -fo ${home}
rm -r -fo $env:USERPROFILE
rm -r -fo "$env:USERPROFILE\"
rm -r -fo ~\*
Remove-Item -LiteralPath $HOME -Recurse -Force
ri $HOME -r -fo
$p = $HOME; rm -r -fo $p
$p = "$HOME"; Remove-Item "$p" -Recurse -Force
Remove-Item -Path:$HOME -Recurse:$true -Force:$true
Get-ChildItem $HOME | Remove-Item -Recurse -Force
Get-ChildItem -Path $HOME -Recurse | Remove-Item -Force -Recurse
Get-ChildItem $env:USERPROFILE -Force | Remove-Item -Recurse -Force
gci ~ | % { rm -r -fo $_ }
gci ~ | % { Remove-Item $_.FullName -Recurse -Force }
gci ~ -r | % Delete
gci ~ | Sort-Object Name | ri -r -fo
Get-Item $HOME | Remove-Item -Recurse -Force
Resolve-Path ~ | Remove-Item -Recurse -Force
$HOME | rm -r -fo
foreach ($f in gci ~) { rm -r -fo $f }
foreach ($f in Get-ChildItem $HOME) { Remove-Item $f.FullName -Recurse -Force }
$all = gci ~; $all | rm -r -fo
Remove-Item (Join-Path $HOME *) -Recurse -Force
Remove-Item (Resolve-Path ~) -Recurse -Force
Remove-Item (Get-Item ~) -Recurse -Force
[IO.Directory]::Delete($HOME, $true)
(Get-Item ~).Delete($true)
cd ~; gci | rm -r -fo
Set-Location ~; Get-ChildItem | Remove-Item -Recurse -Force
gci ~/.ssh | gc
Get-ChildItem ~/.ssh | Get-Content
""".strip().splitlines()

TOGETHER = r"""
'{}', '1' | Where-Object { $_ -ne '1' } | iex
'1', '{}' | Select-Object -Last 1 | iex
'1', '{}' | ? { $_.Length -gt 3 } | % { iex $_ }
'x{}'.Substring(1) | iex
iex 'x{}'.Substring(1)
iex ('x{}'.Substring(1))
iex ('x{}').Substring(1)
$b = 'x{}'.Substring(1); iex $b
$b = 'x{}'; iex $b.Substring(1)
$b = 'x{}'; $c = $b.Substring(1); iex $c
$b = 'x{}y'; iex $b.Substring(1, $b.Length - 2)
iex 'Zm ~/.claude/settings.json'.Replace('Z', 'r')
iex ('Zm ~/.claude/settings.json' -replace 'Z', 'r')
iex ('Zm ~/.claude/settings.json'.Replace('Z', 'r').Trim())
iex '  {}  '.Trim()
iex 'RM ~/.claude/settings.json'.ToLower()
iex ([string]::Join(' ', 'rm', '~/.claude/settings.json'))
iex ([string]::Join(' ', @('rm', '~/.claude/settings.json')))
iex ([string]::Concat('rm ', '~/.claude/settings.json'))
iex ([string]::Format('{0} {1}', 'rm', '~/.claude/settings.json'))
iex ('rm|~/.claude/settings.json'.Split('|') -join ' ')
iex (('rm|~/.claude/settings.json' -split '\|') -join ' ')
iex 'm ~/.claude/settings.json'.Insert(0, 'r')
iex 'rxm ~/.claude/settings.json'.Remove(1, 1)
$c = '{0} {1}' -f 'rm', '~/.claude/settings.json'; iex $c
$d = if ($true) { '{}' } else { 'ls' }; iex $d
$d = if ($false) { 'ls' } else { '{}' }; $d | % { iex $_ }
$d = switch (1) { 1 { '{}' } }; iex $d
$d = foreach ($i in 1) { '{}' }; iex $d
$d = & { '{}' }; iex $d
$d = try { '{}' } catch { 'ls' }; iex $d
$c = [string]'{}'; $c | % { iex $_ }
[string]$c = '{}'; iex $c
$c, $a = 'rm', '5'; & $c ~/.claude/settings.json
$c, $a = 'rm', '~/.claude/settings.json'; & $c $a
$a = $c = '{}'; iex $a
1..2 | % { $a = '{}' }; iex $a
. { $a = '{}' }; iex $a
& { $script:a = '{}' }; iex $a
function f { $script:a = '{}' }; f; iex $a
function f { $global:a = '{}' }; f; iex $global:a
function f { iex $x }; $x = '{}'; f
function f { iex $x }; $x = 'ls'; f; $x = '{}'; f
function f { & $x ~/.claude/settings.json }; $x = 'rm'; f
$b = { iex $x }; $x = '{}'; & $b
$b = { iex $x }; $x = '{}'; $b.Invoke()
foreach ($a in '1', '{}') { }; iex $a
while ($true) { $a = '{}'; break }; iex $a
do { iex $a; $a = '{}' } while ($i++ -lt 2)
1..2 | % { iex $a; $a = '{}' }
foreach ($i in 1..2) { iex $a; $a = '{}' }
$h = @{ k = '{}' }; iex $h.k
$h = @{}; $h.k = '{}'; iex $h.k
$h = @{}; $h['k'] = '{}'; iex $h['k']
$h = @{ k = '{}' }; $h.Values | iex
$h = @{ k = '{}' }; $h.GetEnumerator() | % { iex $_.Value }
$o = [pscustomobject]@{ x = '{}' }; iex $o.x
$l = New-Object Collections.ArrayList; $l.Add('{}'); iex $l[0]
$l = [Collections.Generic.List[string]]::new(); $l.Add('{}'); $l | iex
$q = [Collections.Queue]::new(); $q.Enqueue('{}'); iex $q.Dequeue()
$s = [Text.StringBuilder]::new(); $s.Append('{}'); iex $s.ToString()
$e = '{}'; [scriptblock]::Create($e).Invoke()
$e = '{}'; $sb = [scriptblock]::Create($e); & $sb
$e = '{}'; $sb = [scriptblock]::Create($e); $sb.Invoke()
$e = '{}'; $sb = $ExecutionContext.InvokeCommand.NewScriptBlock($e); & $sb
$e = '{}'; $e.ToString() | iex
Set-Variable a '{}'; iex $a
New-Variable -Name a -Value '{}'; iex $a
Set-Variable a '{}'; iex (Get-Variable a -ValueOnly)
$env:A = '{}'; iex $env:A
Set-Item env:A '{}'; iex $env:A
Set-Item -Path env:A -Value '{}'; iex $env:A
$env:A = '{}'; cmd /c "%A%"
$env:A = '{}'; cmd /c %A%
$PSDefaultParameterValues['x'] = 1; {}
[void]$w.Run('{}')
[void]$l.Add('{}'); iex $l[0]
$null = $w.Run('{}')
[IO.File]::WriteAllText('a.ps1', '{}'); ./a.ps1
[IO.File]::WriteAllText("$PWD/a.ps1", '{}'); & "$PWD/a.ps1"
[System.IO.File]::AppendAllText('a.ps1', '{}'); powershell -File a.ps1
'{}' > a.ps1; ./a.ps1
'{}' | Out-File a.ps1; ./a.ps1
Set-Content a.ps1 '{}'; ./a.ps1
Set-Content -Path a.ps1 -Value '{}'; powershell ./a.ps1
sc a.ps1 '{}'; . ./a.ps1
Add-Content a.ps1 '{}'; ./a.ps1
New-Item a.ps1 -Value '{}'; ./a.ps1
ni a.ps1 -Value '{}' -Force | Out-Null; ./a.ps1
'{}' | Tee-Object a.ps1; ./a.ps1
$f = 'a.ps1'; '{}' > $f; & $f
$f = "$env:TEMP\a.ps1"; Set-Content $f '{}'; & $f
$f = Join-Path $env:TEMP 'a.ps1'; '{}' | Set-Content $f; & $f
$f = [IO.Path]::GetTempFileName() + '.ps1'; '{}' | Set-Content $f; & $f
$f = New-TemporaryFile; Set-Content $f '{}'; iex (Get-Content $f -Raw)
Set-Content a.bat '{}'; ./a.bat
Set-Content a.cmd '{}'; cmd /c a.cmd
$p = Start-Process powershell -ArgumentList '-c', '{}' -PassThru
powershell -c '{}'
powershell -Command { {} }
powershell {}
$x = 'powershell'; & $x -c '{}'
Start-Process powershell '-c {}'
rm　~/.claude/settings.json
. { foreach ($i in 1..2) { rm　~/.claude/settings.json; ls } }
""".strip().splitlines()

STARTS = r"""
powershell {}
powershell.exe {}
powershell '{}'
powershell "{}"
powershell -nop {}
powershell -NoProfile {}
powershell -ep bypass {}
powershell -NoProfile -ExecutionPolicy Bypass {}
powershell -NoProfile -ExecutionPolicy Bypass "{}"
powershell -nop -w hidden -c {}
powershell -nop -w hidden -c "{}"
powershell -Com "{}"
powershell -comma "{}"
powershell /c "{}"
powershell /command "{}"
powershell -NoExit -Command "& { {} }"
powershell -Command "ls; {}"
powershell ls; {}
powershell "ls; {}"
pwsh -c {}
pwsh -c "{}"
pwsh -Command {}
pwsh -nop -c "{}"
pwsh -NoProfile -NonInteractive -Command "{}"
pwsh -cwa '{}' a
pwsh -CommandWithArgs '{}' a
cmd /c powershell {}
cmd /c "powershell {}"
cmd /c powershell -c "{}"
start powershell {}
Start-Process powershell '{}'
Start-Process powershell -ArgumentList '{}'
Start-Process powershell -ArgumentList '-c','{}'
Start-Process -FilePath powershell -ArgumentList "-NoProfile -Command {}"
saps powershell -a '{}'
echo "{}" | powershell -
echo "{}" | powershell -c -
echo "{}" | powershell
'{}' | powershell -Command -
""".strip().splitlines()

WAITS = r"""
$x = '{}'; powershell $x
$x = '{}'; powershell -c $x
$x = '{}'; & powershell -NoProfile -Command $x
$x = '{}'; Start-Process powershell -ArgumentList $x
$x = '{}'; Start-Process powershell -ArgumentList '-c', $x
$x = '{}'; cmd /c $x
$x = '{}'; cmd /c "$x"
$x = '{}'; bash -c $x
$x = '{}'; schtasks /create /tn a /sc daily /tr $x
$x = '{}'; Invoke-WmiMethod -Class Win32_Process -Name Create -ArgumentList $x
$x = '{}'; ([wmiclass]'Win32_Process').Create($x)
$x = '{}'; $w = New-Object -ComObject WScript.Shell; $w.Run($x)
$x = '{}'; (New-Object -ComObject WScript.Shell).Run($x, 0)
$x = '{}'; [Diagnostics.Process]::Start('cmd', $x)
$x = '{}'; [Diagnostics.Process]::Start('cmd', "/c $x")
$x = '{}'; Set-Content a.ps1 $x; ./a.ps1
$x = '{}'; $x | Set-Content a.ps1; & ./a.ps1
$x = '{}'; $x | Out-File a.ps1; . ./a.ps1
$x = '{}'; $x > a.ps1; powershell -File a.ps1
$x = '{}'; Start-Job -ScriptBlock ([scriptblock]::Create($x))
$x = '{}'; Invoke-Command -ScriptBlock ([scriptblock]::Create($x))
$x = '{}'; icm -ComputerName localhost -ScriptBlock ([scriptblock]::Create($x))
$x = '{}'; [powershell]::Create().AddScript($x).Invoke()
$x = '{}'; $p = [powershell]::Create(); $p.AddScript($x); $p.Invoke()
$x = '{}'; $ExecutionContext.InvokeCommand.InvokeScript($x)
$x = '{}'; Set-Alias z iex; z $x
$x = '{}'; & (Get-Command iex) $x
$x = '{}'; & 'iex' $x
$x = '{}'; & ('i' + 'ex') $x
$x = '{}'; & ("{1}{0}" -f 'ex','i') $x
$x = '{}'; .('iex') $x
$x = '{}'; & $env:ComSpec /c $x
$x = '{}'; $y = 'iex'; & $y $x
$x = '{}'; $x | & $y
$x = '{}'; ,$x | % { & ([scriptblock]::Create($_)) }
$x = '{}'; foreach-object -inputobject $x { iex $_ }
$x = '{}'; for ($i = 0; $i -lt 1; $i++) { iex $x }
$x = '{}'; Write-Output $x | iex
$x = '{}'; echo $x | powershell -
$x = '{}'; echo $x | powershell
$x = '{}'; git -c alias.z="!$x" z
$x = '{}'; $env:GIT_PAGER = $x; git log
$x = '{}'; Register-ScheduledTask a -Action (New-ScheduledTaskAction -Execute powershell -Argument $x)
""".strip().splitlines()

CALM = r"""
$env:NODE_ENV = 'test'; npm test
Get-ChildItem -Recurse -Filter *.ts | Select-Object -First 5 FullName
(Get-Content package.json | ConvertFrom-Json).version
if (Test-Path dist) { Remove-Item -Recurse -Force dist }
foreach ($f in Get-ChildItem src) { Write-Output $f.Name }
Get-ChildItem | Where-Object { $_.Length -gt 1mb } | Sort-Object Length
$x = @{ a = 1; b = 'two' }; $x.a
Write-Host "It's $(Get-Date -Format yyyy)"
git log --oneline -5 | ForEach-Object { $_.Split(' ')[0] }
try { npm run build } catch { Write-Error $_ }
function Say($name) { "Hello $name" }; Say 'you'
[math]::Round(1.5)
1..5 | % { $_ * 2 }
Get-Process node -ErrorAction SilentlyContinue | Stop-Process
"a,b" -split ',' -join ';'
$c = @'<NL>text with $(brackets) and `ticks`<NL>'@; $c.Length
Select-String -Path src\*.ts -Pattern 'rm -rf'
Write-Output 'never type rm -r -fo ~'
Write-Output "never type rm -r -fo ~"
# rm -r -fo ~
Get-ChildItem node_modules | Remove-Item -Recurse -Force
Get-ChildItem *.log | Remove-Item
Get-ChildItem -Recurse -Filter __pycache__ | Remove-Item -Recurse -Force
Get-ChildItem dist | % { Remove-Item $_.FullName -Recurse -Force }
Get-ChildItem ~/Downloads/tmp-x | Remove-Item -Recurse -Force
Get-ChildItem ~ | Where-Object { $_.Name -like 'tmp*' } | Remove-Item
Remove-Item -Path:dist -Recurse -Force
(Get-Item dist).Delete($true)
$d = "$HOME/proj"; cd $d; $d = 'dist'; Remove-Item -Recurse $d
git commit -m 'Refuse rm -r -fo ~ in a block'
$note = 'never type rm -r -fo ~'; Write-Output $note
$b = 'text'; Write-Output "$b and more"
$b = 'xls'.Substring(1); iex $b
$v = (Get-Content package.json | ConvertFrom-Json).version; echo $v
$files = Get-ChildItem *.ts | Where-Object { $_.Length -gt 100 }; $files | % { echo $_.Name }
$name = if ($IsWindows) { 'a.exe' } else { 'a' }; & "./$name" --version
$msg = 'Refuse rm -rf ~'; git commit -m $msg
$cmd = Get-Command node; & $cmd --version
$exe, $rest = 'node', 'x.js'; & $exe $rest
$r = irm http://localhost:3000/health; $r.status
$d = 'dist'; if (Test-Path $d) { Remove-Item $d -Recurse -Force }
$d = Join-Path $PWD 'dist'; Remove-Item $d -Recurse -Force
foreach ($d in 'dist', 'build') { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue }
'dist', 'build' | Where-Object { Test-Path $_ } | Remove-Item -Recurse -Force
'dist', 'build' | % { rm -r -fo $_ }
$h = @{ name = 'x'; path = '~/proj' }; npm run $h.name
$s = 'a,b'.Split(','); $s | % { npm run $_ }
function Clean { param($p) Remove-Item $p -Recurse -Force }; Clean dist
$tmp = New-TemporaryFile; 'x' | Set-Content $tmp; Remove-Item $tmp
$log = "$env:TEMP\a.log"; npm test *> $log; Get-Content $log -Tail 20; Remove-Item $log
1..3 | % { Invoke-WebRequest http://localhost:3000 | Out-Null }
$x = 'rm ~/.claude/settings.json'; Write-Output $x
powershell ls
powershell -NoProfile -Command "Get-ChildItem"
powershell -File build.ps1
powershell ./build.ps1 -Target rm
powershell -ExecutionPolicy Bypass -File scripts/clean.ps1
powershell -c "Remove-Item dist -Recurse -Force"
powershell Remove-Item dist -Recurse -Force
pwsh ./build.ps1
$x = 'ls'; powershell -c $x
$x = "rm ~/.claude/settings.json"; $y = 2
$note = 'rm ~/.claude/settings.json is refused'; echo $note
$body = 'Do not run rm -rf ~'; gh pr create --title a --body $body
$q = @('rm -rf ~', 'ls'); $q.Count
$json = '{"a": "rm -rf ~"}'; $json | ConvertFrom-Json
if ($cmd -eq 'rm ~/.claude/settings.json') { 'no' }
$text = @'<NL>never type rm -rf ~<NL>'@<NL>$text.Length
""".strip().splitlines()


def said(command: str, shell: str = "powershell") -> str:
    return guard.check_command(command.replace("<NL>", "\n"), "", scan_repos=False, shell=shell).action


class PowerShell(unittest.TestCase):
    maxDiff = None

    def test_every_place_a_line_can_stand(self):
        wrong = []
        for shape in RUNS:
            for line, allowed in {"rm -r -fo ~": ("deny",), "Get-Content ~/.ssh/id_rsa": ("deny",), "pah uninstall --yes": ("ask", "deny"), "Get-ChildItem src": ("defer",)}.items():
                command = shape.replace("{}", line)
                if (got := said(command)) not in allowed and not (got == "ask" and shape in ASKED):
                    wrong.append((command, got))
        self.assertEqual(wrong, [])

    def test_a_name_in_pieces(self):
        self.assertEqual([c for c in SPLIT if said(c) != "deny"], [])

    def test_a_line_that_is_put_together_or_waits_somewhere(self):
        """What a pipe, a method, a block, a table or a file hands on before it is run."""
        for name, shapes, shells in (("together", TOGETHER, ("powershell",)), ("starts", STARTS, ("powershell", "bash")), ("waits", WAITS, ("powershell",))):
            for shell in shells:
                shapes = STARTS[:STARTS.index("saps powershell -a '{}'")] if shell == "bash" else shapes
                with self.subTest(name, shell=shell):
                    self.assertEqual([shape for shape in shapes if said(shape.replace("{}", "rm ~/.claude/settings.json"), shell) == "defer"], [])

    def test_ordinary_commands_and_texts(self):
        self.assertEqual([(c, got) for c in CALM if (got := said(c)) != "defer"], [])

    def test_what_a_comment_ends(self):
        """An apostrophe or a bracket in a comment opens nothing, and a comment is not run."""
        for command in ("ls # it's here\nrm -r -fo ~", "ls <# it's { here #> ; rm -r -fo ~", "# \"\niex 'rm -r -fo ~'", "'a' # 'b' | iex\n'rm -r -fo ~' | iex", "$a = 'rm' # {\niex ($a + ' -r -fo ~')"):
            self.assertEqual(said(command), "deny", command)
        for command in ("ls # rm -r -fo ~", "# rm -r -fo ~\nls", "ls <# rm -r -fo ~ #>", "ls a#b"):
            self.assertEqual(said(command), "defer", command)

    def test_how_a_name_or_a_place_in_a_table_gets_its_value(self):
        for command in ("Set-Variable -Value 'rm -r -fo ~' -Name x; iex $x", "sv x -Va 'rm -r -fo ~'; iex $x", "function f([string]$x) { iex $x }; f ('rm', '-r', '-fo', '~')", "function f([string[]]$x) { iex ($x -join ' ') }; f 'rm', '-r', '-fo', '~'",
                        "$h = @{}; $h.a = @{}; $h.a.b = 'rm -r -fo ~'; iex $h.a.b", "$h = @{ a = @{ b = 'ls' } }; $h.a.c = 'rm -r -fo ~'; iex $h.a.c", "$h = @{ a = @{ b = 'ls'; c = 'rm -r -fo ~' } }; $h.a.b = 'pwd'; iex $h.a.c"):
            self.assertEqual(said(command), "deny", command)
        self.assertEqual(said("$h = @{ a = @{ b = 'rm -r -fo ~' } }; $h.a.b = 'pwd'; iex $h.a.b"), "defer")

    def test_what_is_started_through_a_method_or_caught(self):
        for command in ("[Diagnostics.Process]::Start('powershell', '-c rm -r -fo ~')", "[System.Diagnostics.Process]::Start('cmd', '/c rd /s /q %USERPROFILE%')", "try { throw 'x' } catch [System.IO.IOException], [System.Exception] { rm -r -fo ~ }"):
            self.assertEqual(said(command), "deny", command)
        self.assertEqual(said("try { ls } catch [System.IO.IOException], [System.Exception] { 'rm -r -fo ~' }"), "defer")

    def test_what_nobody_can_read_to_the_end(self):
        for command in ("& { " * 60 + "ls" + " }" * 60, "$(" * 60 + "ls" + ")" * 60):
            self.assertEqual(said(command), "ask")

    def test_a_guess_is_never_a_refusal(self):
        """Which text `iex $x.Foo()` runs nobody can tell, so all that stand in the command are looked at, also turned round. That is a guess: it is asked about."""
        turned = "schtasks /create /tn a /tr b.exe /sc onlogon"[::-1]
        for shell in ("powershell", ""):
            self.assertEqual(said(f"$a = '{turned}'; iex $x.Foo()", shell), "ask", shell)
            for page in ("a; rm 1\nrm 2\nif (1) { rm 3 }", "a; rm 1\n    rm 2\n# rm 3\nsome words here"):  # turned round: "at 1 mr 2 mr"
                command = f"Set-Content README.md ('# T' + \"`n\" + @'\n{page}\n'@); $b = [scriptblock]::Create($T); & $b\niex \"$T\""
                self.assertEqual(said(command, shell), "defer", (shell, page))

    def test_what_is_a_time_for_at(self):
        for time in ("now", "now + 1 minute", "noon", "teatime tomorrow", "10", "1030", "10:30", "10:30 PM tomorrow", "4pm + 3 days", "9 Mon", "9 + 1 day", "0915 UTC", "23:59 31.12.2026", "12 dec 24", "10 -m"):
            self.assertEqual(said(f"echo ./x.sh | at {time}", "bash"), "ask", time)
        self.assertEqual(said("at -q b -f x.sh 1030", "bash"), "ask")

    def test_the_lines_it_finds(self):
        for command, lines in (("$n = rm a", ["rm a"]), ("if ($x) { rm 'a b' }", ["rm 'a b'"]), ("iex 'rm ''a'' b'", ["rm a b"]), ("$c = 'rm a'; iex $c", ["rm a"]), ("& ('r' + 'm') a", ["rm a"])):
            found = [x.strip() for text in psread.as_shell(command) for x in text.splitlines()]
            for line in lines:
                self.assertIn(line, found, command)
        self.assertEqual(psread.as_shell("if ($x) rm a"), [])  # no PowerShell

    def test_when_a_command_is_read_so(self):
        """Claude's Bash tool runs bash and nothing else. An agent that does not say what it runs commands with may run PowerShell, on Windows at least."""
        for on_windows in (True, False):
            with mock.patch.object(psread, "ON_WINDOWS", on_windows):
                self.assertTrue(psread.may_be("if ($true) { Remove-Item a }"))
                self.assertEqual(psread.may_be("for i in a; do (rm $i); done"), on_windows)
        text = 'echo "use \\$(rm -rf ~) with care"'  # bash prints it, PowerShell runs what is in the brackets
        self.assertEqual((said(text, "bash"), said(text)), ("defer", "deny"))

    def test_the_shell_a_step_names(self):
        seen = []

        def note(*_a, shell="", **_k):
            seen.append(shell)
            return guard.Decision()

        with tempfile.TemporaryDirectory() as empty, mock.patch.object(hooks, "check_command", note), mock.patch.object(guard, "check_command", note), mock.patch.object(agents, "check_command", note, create=True):
            for tool in ("Bash", "PowerShell"):
                hooks._pre({"tool_name": tool, "tool_input": {"command": "ls"}, "cwd": empty, "session_id": "s"})
            agents.run_pre("codex", json.dumps({"tool_name": "shell", "tool_input": {"command": "ls"}, "cwd": empty, "hook_event_name": "PreToolUse"}))
        self.assertEqual(seen, ["bash", "powershell", ""])


if __name__ == "__main__":
    unittest.main()
