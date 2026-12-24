"""Write pah/data/webguard.json and its copy web/webguard.json: the request rules that pah/webguard.py and web/pah-webguard.mjs both read.

The rules are kept here as raw strings with comments, because JSON has neither. Every pattern must mean the same in
Python's re and in JavaScript (no \\Z, no possessive quantifiers, no inline flags) and take linear time: bounded gaps
only. They run on text that normalize() has already decoded and lower-cased.

    python -I scripts/build_webguard.py
"""
from __future__ import annotations

import json
import re
from pathlib import Path

try:
    from re._parser import parse
except ImportError:  # Python 3.10
    from sre_parse import parse

ROOT = Path(__file__).resolve().parent.parent
OUT = [ROOT / "pah" / "data" / "webguard.json", ROOT / "web" / "webguard.json"]  # the web folder can be copied on its own

# Files that an app never serves on purpose. Asking for one is a probe whatever the app would answer.
SECRET_FILES = [
    r"/\.env(?!\.(?:example|sample|template|dist)$)(?:[._~-][\w.~-]{0,40})?$|^/\.env\.(?:example|sample|template|dist)$",
    r"/\.(?:git|svn|hg|bzr)(?:/[\w./-]{0,200})?$",
    r"/\.git(?:-credentials|config)$",
    r"^/(?:[\w-]{1,40}/)?wp-content/(?:[\w-]{1,40}/){0,2}(?:debug|errors?)\.log$",
    r"^/@fs/(?:etc|proc|root)/",  # a development server that hands out any file of the machine
    r"/\.(?:aws|ssh|docker|kube|azure|gcloud|config/gcloud|gnupg|claude|codex|cursor|gemini|continue|openclaw|opencode|zed|windsurf|codeium|copilot|cline|roo|kiro|junie|trae|qwen|goose|aider)/[\w./-]{1,100}$",
    r"/\.(?:npmrc|pypirc|netrc|pgpass|my\.cnf|dockercfg|dockerconfigjson|htpasswd|htaccess|bash_history|zsh_history|mysql_history|psql_history|"
    r"ds_store|bashrc|bash_profile|zshrc|profile|s3cfg|boto|ftpconfig|remote-sync\.json|esmtprc|msmtprc|mailrc|travis\.yml|circleci/config\.yml|"
    r"gitlab-ci\.yml|vscode/sftp\.json|idea/[\w./-]{1,60}|terraform/[\w./-]{1,60}|mcp\.json|credentials(?:\.json)?|"
    r"secrets?(?:\.\w{2,5})?|production|local|streamlit/secrets\.toml)$",
    r"/(?:id_(?:rsa|dsa|ecdsa|ed25519)|(?:server|private|privkey|privatekey|ssl|localhost)\.(?:key|pem|ppk|pfx|p12)|credentials\.(?:json|ya?ml|csv|xml|txt|db)|"
    r"service[-_]?account(?:[-_]?key)?\.json|firebase-adminsdk[\w-]{0,40}\.json|secrets?\.(?:json|ya?ml|toml|env|txt|xml)|"
    r"terraform\.tfstate(?:\.backup)?|terraform\.tfvars|wp-config\.(?:php|txt|inc|old)[\w.~-]{0,20}|"
    r"config\.php[\w.~-]{1,20}|local_settings\.py|web\.config[\w.~-]{0,20}|"
    r"\.?env\.(?:bak|old|save|txt|php|production|local|dev|development|staging|prod))$",
    r"^/(?!downloads?/|releases?/|files/|assets/|static/|media/)(?:[\w-]{1,30}/)?(?:backup|backups|dump|db|database|mysql|sql|public_html|wwwroot|htdocs)[\w-]{0,20}\.(?:sql|sql\.gz|sql\.zip|bak|tar|tar\.gz|tgz|rar|7z|zip|sqlite3?|db|mdb|dump|old)$",
    r"^/(?:[\w-]{1,30}/)?(?:data|site|www|html|web|website|old|bak|code|src|source|app|archive|users?|prod|production|release)[\w-]{0,20}\.(?:sql|sql\.gz|sql\.zip|bak|mdb|dump|old)$",
    r"^/\.vscode/[\w./-]{1,60}$",
    r"/web-inf/|/meta-inf/(?:context|persistence)\.xml$",
]
# Pages of software that this app may or may not be. They count only when the app has nothing there (404).
PRODUCT_PAGES = [
    # files and archives that some sites do offer
    r"/(?:serverless\.ya?ml|docker-compose(?:[.-]\w{1,20})?\.ya?ml|settings\.py|database\.ya?ml|appsettings(?:\.\w{1,20})?\.json|parameters\.ya?ml|application(?:-\w{1,20})?\.(?:properties|ya?ml)|"
    r"env\.(?:js|json)|credentials)$",
    r"^/(?:[\w-]{1,30}/)?(?:data|site|www|html|web|website|old|bak|code|src|source|app|archive|users?|prod|production|release)[\w-]{0,20}\.(?:tar|tar\.gz|tgz|rar|7z|zip|sqlite3?|db)$",
    r"\.(?:php\d?|phtml|asp|aspx|ashx|asmx|jsp|jspx|jsf|do|action|cgi|pl|cfm|cfc|nsf|dll|exe|axd|pfx|bak|old|swp|sql|log|ini|conf|cfg|yml|yaml|toml|pem|key)$",
    r"^/(?:(?:wp-(?:admin|content|includes|json|login)|xmlrpc|phpmyadmin|pma|myadmin|mysqladmin|adminer|cgi-bin|vendor|actuator|jolokia|solr|jenkins|hudson|manager/|host-manager|"
    r"console|invoker|jmx-console|web-console|struts|axis2?|druid|nacos|grafana|kibana|prometheus|metrics|debug|_debugbar|_profiler|_ignition|telescope|horizon|"
    r"server-(?:status|info)|swagger|api-docs|v2/_catalog|graphiql|geoserver|confluence|jira|gitlab|owa|ecp|autodiscover|remote/|dana-na|global-protect|"
    r"boaform|hnap1|setup|cfide|weblogic|wls-wsat|_async|bitrix|joomla|drupal|magento|typo3|laravel|storage/logs|logs?/|backup|containers/json|"
    r"evox|sdk|onvif|goform|cgi/|portal/|login\.action|solarwinds|vpn/|mgmt|tmui|ui/vropspluginui|_all_dbs|_cat/|_cluster|__clockwork|elmah)(?:[/.;]|$)|(?:wls|hnap|axis|cgi|remote|portal|manager)[\w-]{0,20}/|_all_dbs|_cat/)",
]

# class, pattern and, for patterns that ordinary text in a body can hold, "url": only paths and queries are searched for it.
ATTACKS = [
    ("traversal", r"(?:^|[\\/=:\"' ])\.{2,3}[\\/]{1,3}\.{2,3}(?:[\\/]{1,3}\.{2,3})?(?:[\\/](?!\.|[\w-]{1,40}\.(?:md|png|jpe?g|svg|gif|html?|css)\b)|$)"),
    ("traversal", r"\.\.[\\/;][^\n]{0,120}(?:etc[\\/]|win(?:dows|nt)[\\/]|boot\.ini|system32|proc[\\/]self|passwd|web\.config|web-inf|\.env\b)"),
    ("traversal", r"(?:^|[^\w.-])[\\/]{0,6}etc[\\/]{1,4}(?:passwd|shadow|hosts|group|issue|motd|sudoers|crontab|ssh[\\/]|mysql|nginx|apache2?|hostname|resolv\.conf|kubernetes)\b", "url"),
    ("traversal", r"(?:^|[=:\"'({\[;,|<>&%.])[\\/]{0,6}etc[\\/]{1,4}(?:passwd|shadow|hosts|group|issue|motd|sudoers|crontab|ssh[\\/]|mysql|nginx|apache2?|hostname|resolv\.conf|kubernetes)\b|\betc[\\/]{1,4}(?:passwd|shadow|sudoers)\b"),
    ("traversal", r"\bproc[\\/]{1,3}(?:self|version|\d{1,6})(?:[\\/]{1,3}(?:environ|cmdline|fd|maps|status|exe))?\b[^\w]{0,3}$|\bboot\.ini\b|\bwin(?:dows|nt)[\\/]{1,3}(?:win\.ini|system32[\\/]\w|system\.ini|repair)"),
    # encodings no server should accept still name the file they are after
    ("traversal", r"etc(?:[^a-z0-9\s]|0x[25]\w|%\w{2})\S{0,12}?(?:passwd|shadow|hosts\b|issue\b|motd|group\b)|etc[^\n]{1,14}(?:passwd|shadow)|boot\.ini|win(?:dows|nt)[^\n]{1,14}(?:system32|win\.ini)"),
    ("traversal", r"(?:\.{2,4}(?:[\\/;]|0x[25][cf]|%\w{2}|[\u2215\u2216\uefc8\uf025]){1,3}){3}|^(?:\.{2,4}(?:[\\/;]|0x[25][cf]|%\w{2}|[\u2215\u2216\uefc8\uf025]){1,3}){2}"),
    ("traversal", r"^\.\.[\\/](?:var|usr|etc|opt|proc|root|home\d?|apache2?|windows|program files)[\\/]|^\.\.[\\/][^\n]{0,120}\.(?:log|ini|conf|env|pem|key|sqlite3?|htpasswd|php|m?js|ts|py|rb|java|cs|go|ya?ml|json|xml|config|properties|sql|bak)$"),
    ("traversal", r"^\\\\[\w.-]{3,80}\\[\w$.-]{1,60}\\|^/(?:var/(?:www|log|lib|run)|etc|root|proc|sys/class|opt|usr/(?:local|share))/\S{1,120}\.(?:php|log|conf|key|pem|ini|db|env|py|rb)$|^/etc/(?:environment|os-release|fstab|profile|ssl/private/)|"
                  r"^(?:(?:\.{0,2}|[a-z]:)[\\/]|~/)\S{0,120}(?:secrets?/kubernetes\.io|\.ssh/|\.aws/|\.env(?:\.\w{1,20})?$|/id_(?:rsa|ed25519|ecdsa|dsa)$|web\.config$|wp-config\.php|\.git/(?:config|head)$|\.kube/config|\.pgpass$|\.netrc$)"),
    ("traversal", r"\bphp://(?:filter|input|temp|memory|stdin|stdout|output|fd)|\b(?:phar|expect|zip|glob|compress\.zlib|ogg|rar|ssh2(?:\.\w{2,8})?)://"),
    ("sqli", r"(?:\b|\d)union(?:\s{1,3}(?:all|distinct)\b)?[\s(]{1,20}(?:select\b|values\s{0,3}\(|table\s{1,3}\w{1,40}\s{0,3}$)|\b(?:except|intersect)\s{1,3}(?:all\s{1,3})?select\b"),
    ("sqli", r"(?:^|[\"'`)\d\s])(?:or|and|xor|\|\||&&)\s{0,3}(?:not\s{1,3})?[(\s\"'`]{0,8}(\w{1,30})[\"'`)\s]{0,6}(?:=|<=>|<>|!=|like\b|rlike\b|regexp\b)[(\s\"'`]{0,8}\1[\"'`)\s]{0,4}(?:$|[-#/;)&|]|\b(?:or|and)\b|limit|union|order|group)"),
    ("sqli", r"[\"'`)]\s{0,3}(?:or|and|xor|\|\||&&|having|where)\s{0,3}(?:not\s{1,3})?[(\s\"'`]{0,8}[\w.@%-]{0,30}[\"'`)\s]{0,6}(?:=|<=>|<>|!=|<|>|(?:like|rlike|regexp)\s{0,3}(?:binary\s{0,3})?[\"'`(%\d]|"
             r"\bbetween\s{0,3}[\"'\d(]|\bin\s{0,3}\(\s{0,3}[\"'\d(s]|\bis\s{1,3}(?:not\s{1,3})?null)"),
    ("sqli", r"\b(?:or|and|having|where)\s{1,3}[(\s]{0,6}[-+~!]?(\d{1,10}(?:\.\d{1,6})?)[)\s]{0,6}(?:(?:=|<=>|like\b)[(\s]{0,6}[-+~!]?\1\b|(?:=|<|>|<>|!=|like\b|between\b)[(\s]{0,6}[-+~!]?\d{1,10}[)\s]{0,4}(?:$|--|#|/\*|;|\b(?:or|and|union|limit|order)\b))"),
    ("sqli", r"[\"'\d)]\s{0,3}(?:or|and|\|\||&&)\s{1,3}(?:not\s{1,3})?[(\s]{0,4}(?:!\s{0,2}\d|\d{1,6}\s{0,2}[-+*/|&^]\s{0,2}\d{1,6}\s{0,2}(?:=|<|>)|\w{1,30}\s{1,3}(?:notnull|isnull|glob|sounds\s{1,3}like)\b|n['\"]|\w{1,30}\([^\n]{0,60}\)\s{0,3}(?:$|--|#|=|<|>|!=|is\s{1,3}(?:not\s{1,3})?null|like\b))"),
    ("sqli", r"^[^'\"\n]{0,30}['\"]\s{0,2}[-*^%/]\s{0,2}['\"]\w{0,10}$|^\d{1,10}\s{0,2}\|\|\s{0,2}\d{1,10}$|\b(?:load_extension|pg_read_file|pg_ls_dir|pg_sleep_for|gtid_subset|json_length|json_extract|lo_import|dblink|sys_eval|sys_exec)\s{0,3}\("),
    ("sqli", r"^\s{0,3}-?(\d{1,12})[\"')\s]{1,6}(?:or|\|\|)\s{1,3}(?:not\s{1,3})?(?:not\s{1,3})?(?:\1\s{0,3}$|(?:id|username|user_id|password|email)\s{0,3}$)|['\"]\s{0,3}\)?\s{0,3}(?:or|and|\|\|)\s{1,3}\(?-?\d{1,10}\)?\s{0,3}(?:--|#|/\*|$)"),
    ("sqli", r"\b(?:or|and|having|where)\s{1,3}(?:not\s{1,3})?[(\s]{0,4}(?:length|substr|substring|ascii|ord|hex|mid|left|right|char_length|count|lower|upper|unicode|instr|coalesce|ifnull|nullif|cast|if|iif|version|database)\((?!s\))[^\n]{0,60}(?:=|<|>|\blike\b)"),
    ("sqli", r"\b(?:pg_sleep|dbms_pipe\.receive_message|dbms_lock\.sleep|randomblob|extractvalue|updatexml|load_file|group_concat|xp_cmdshell|xp_dirtree|"
             r"utl_inaddr\.\w{1,30}|utl_http\.request|ctxsys\.\w{1,30}\.\w{1,30})\s{0,3}\(\s{0,3}[-(\d'\"~@s\w]|\b(?:sleep|benchmark|exp|elt|make_set|json_keys)\(\s{0,3}(?:[-+(\d'\"~@]|se|co)|\b(?:sleep|benchmark)\s{1,3}\(\s{0,3}-?\d{1,10}\s{0,3}[,)]"),
    ("sqli", r"[\"')\d]\s{0,3}(?:or|and|\|\||&&)\s{1,3}\(?(?:true|false|exists|\w{1,20}\s{1,3}is\s{1,3}(?:not\s{1,3})?null|isnull\s{0,2}\()\)?[^\n]{0,20}(?:--|#|/\*|\)|$)|\bexec(?:ute)?\s{1,3}(?:master\.|xp_|sp_)|'\s{0,2}(?:::\w{2,10}\s{0,2})?(?:<@|@>)"),
    ("sqli", r"\bwaitfor\s{1,3}(?:delay|time)\s{0,3}['\"]|\binto\s{0,3}(?:out|dump)file\b|\binformation_schema\b|\bsqlite_master\b|\bpg_catalog\b|@@(?:version|hostname|datadir|servername)\b|\bprocedure\s{1,3}analyse\b"),
    ("sqli", r";\s{0,3}(?:(?:drop|truncate)\s{1,3}(?:table|database|schema|view|index)\s{1,3}(?:if\s{1,3}exists\s{1,3})?[\w.`\"\[\]]{1,60}\s{0,3}(?:$|[;,-]|#|/\*|cascade)|alter\s{1,3}(?:table|user|database)\b|create\s{1,3}(?:table|database|function|procedure|trigger|view)\s{1,3}[\w.`\"\[]{1,60}\s{0,3}(?:[(;]|as\b|$)|"
             r"create\s{1,3}(?:user|login)\s{1,3}[^\n]{1,60}\b(?:identified|password)\b|attach\s{1,3}database\b|replace\s{1,3}into\b|copy\s{1,3}\w{1,40}\s{1,3}(?:from|to)\b|grant\s{1,3}\w{1,20}\s{1,3}on\b|merge\s{1,3}into\b|"
             r"pragma\s{1,3}\w{1,40}\s{0,3}[(=]|vacuum\s{1,3}into\b|call\s{1,3}\w{1,40}\s{0,3}\()|;\s{0,3}(?:insert\s{1,3}into|delete\s{1,3}from|update\s{1,3}\w{1,40}\s{1,3}set|"
             r"exec(?:ute)?\s{1,3}(?:master|xp_|sp_|immediate|\()|declare\s{1,3}@|shutdown\s{0,3}(?:$|;|--|with)|select\s{1,3}(?:\*|pg_|\w{1,30}\s{0,3}\(|\d|case|count))"),
    # a list of columns, "from" and a name: English has more than one word between "select" and "from", or "the" after it
    ("sqli", r"\bselect\s{1,3}(?:(?:distinct|all|top\s{1,3}\d{1,5})\s{1,3})?[^\s,]{1,60}(?:\s{0,2},\s{0,2}[^\s,]{1,40}){0,20}(?:\s{1,2}as\s{1,2}\w{1,20})?\s{1,3}from\s{1,3}(?!(?:the|an?|our|your|this|these|those|my|all|any|one|each|among|below|above|it|left|right|here|there|users)\b)[\w`\"\[(.@]"
             r"[^\n]{0,60}(?:\bwhere\b|\bdual\b|\blimit\s{1,3}\d|--|\(\s{0,3}select\b|\bsys\w{0,12}\.|\ball_\w{2,20}\b|generate_series)|\(\s{0,3}select\s{1,3}(?:\(|\d|\*|\w{1,30}\s{0,3}\(|case|concat|count|char|chr)|"
             r"\(\s{0,3}select\s{1,3}[\w.*,`\s]{1,80}\sfrom\s{1,3}[\w.`\"]{1,60}\s{0,3}(?:\)|where|limit)|\bselect\s{1,3}[\w.*,`(]{1,60}\s{1,3}from\s{1,3}users?\s{0,3}(?:$|--|;|where|\))"),
    ("sqli", r"[\"'`)]\s{0,4}(?:--(?!-)\s{0,3}-?\s{0,3}$|#\s{0,3}$|;\s{0,3}--(?:\s|$))|\d\s{0,3}--\s{0,3}$|^\s{0,3}(?:admin|root|\w{1,20})?['\"]\s{0,3}(?:--(?!-)|#(?:\s|$)|/\*)"),
    ("sqli", r"['\"][+&]['\"(]", "url"),
    ("sqli", r"^\s{0,3}select\s{1,3}(?:[\w.]{1,40}\(|(?:\*|[\w.]{1,40}(?:\s{0,2},\s{0,2}[\w.]{1,40}){1,20}|\w{0,30}_\w{1,30}|\w{1,30}\.\w{1,30}|pw|id|passw\w{1,4})\s{1,3}from\s{1,3}(?!(?:the|an?|our|your|this|these|my|all|any|one|each|among|below)\b)\w|@@|(?:current|session|system)_user\b)"),
    ("sqli", r"['\"`]\s{0,3}\|\|\s{0,3}(?:['\"`(]|(?:chr|char|select|concat|cast|convert)\b)|['\"`]\s{0,3}(?:\+|&)\s{0,3}(?:(?:chr|char|select|concat|cast|convert)\s{0,3}\(|\(\s{0,3}select\b)|"
             r"['\"](?:\s{0,2}(?:<>|!=|<=>)\s{0,2}|=|\s{0,2}=)['\"(]|^[^'\"\n]{0,40}['\"]\s{0,2}(?:=|like)\s{0,2}['\"(]|\b(?:chr|char)\s{0,2}\(\s{0,2}\d{1,3}\s{0,2}\)\s{0,2}(?:\|\||\+|,|&)"),
    ("sqli", r"(?:[\d'\")]\s{0,3}order\s{1,3}by\s{1,3}\d{1,4}\s{0,3}(?:--|#|$|,\s{0,2}\d|;)|\border\s{1,3}by\s{1,3}\d{1,4}\s{0,3}(?:--|#))|\bgroup\s{1,3}by\s{1,3}[^\n]{1,60}\bhaving\b|\bcase\s{1,3}when\b[^\n]{1,100}\bthen\b[^\n]{1,60}\b(?:else|end)\b|\bconvert\s{0,2}\(\s{0,2}int\b|\brlike\s{0,3}\(\s{0,3}select|"
             r"(?:^|[\s\d(,])if\(\s{0,2}[^,\n(\"]{1,60}(?:=|<|>)[^,\n\"]{1,40},|\bcast\s{0,2}\([^)\n]{1,60}\bas\s{1,3}(?:int|numeric|char|varchar|signed)"),
    ("xss", r"<\s{0,3}/?\s{0,3}script\b"),
    ("xss", r"<[a-z!/?][^<>]{0,400}?[\s/\"'`)]on[a-z]{3,32}\s{0,4}=\s{0,4}[^\s>]"),
    ("xss", r"[\"'`][^<>\"'`\n]{0,60}[\s/]on(?!(?:ce|ly|line|going|board|set|to|us|es|e|site|demand|screen|air|road|ward|wards|shore)\b)[a-z]{4,32}\s{0,4}=\s{0,4}[^\s>={]"),
    ("xss", r"['\"]\s{0,3}[;,)}-]\s{0,3}[\s(]{0,4}(?:(?:location|top|name|self|window|document|origin)\s{0,2}(?:=|\.|\[)|reflect\.|\(?\d,\s{0,2}\w{2,20}\)|\w{2,20}\?\.\()"),
    ("xss", r"<\s{0,2}form\b[^<>]{0,300}\saction\s{0,3}=\s{0,3}['\"]?\s{0,3}(?:https?:)?//|<\s{0,2}link\b[^<>]{0,300}\shref\s{0,3}=\s{0,3}['\"]?\s{0,3}(?:https?:)?//|<\s{0,2}style\b[^<>]{0,100}>[^<]{0,300}(?:@import|url\s{0,2}\(|expression\()", "url"),
    ("xss", r"<[a-z][^<>]{0,200}?\s(?:v-(?:html|on|bind)|ng-(?:init|click|focus|include|app|bind-html\w{0,10})|x-(?:on|html|init|data)|hx-on|@\w{2,20})[\w:.-]{0,30}\s{0,3}="),
    ("xss", r"\bimport\s{0,2}\(\s{0,2}['\"`]?\s{0,2}(?:https?:|//|data:)", "url"),
    ("xss", r"(?:^|[\"'`\s/])on(?:abort|activate|after\w{3,20}|animation\w{3,20}|auxclick|before\w{3,20}|begin|blur|bounce|canplay\w{0,10}|change|click|close|contextmenu|copy|cuechange|cut|"
            r"dbl\w{3,8}|drag\w{0,12}|drop|durationchange|end|ended|error|finish|focus\w{0,6}|fullscreen\w{0,10}|gesture\w{3,10}|got\w{3,20}|hashchange|input|invalid|key\w{2,8}|load\w{0,12}|lost\w{3,20}|message|"
            r"mouse\w{2,8}|moz\w{3,20}|page\w{2,12}|paste|pause|play\w{0,8}|pointer\w{2,16}|popstate|progress|ratechange|readystatechange|repeat|reset|resize|scroll\w{0,20}|search|seek\w{2,6}|select\w{0,16}|show|start|"
            r"stop|submit|suspend|timeupdate|toggle|touch\w{2,8}|transition\w{3,10}|unhandledrejection|unload|volumechange|waiting|webkit\w{3,30}|wheel)\s{0,4}=\s{0,4}[\"'`]?\s{0,3}[\w$(\[&\\]"),
    ("xss", r"\b(?:j\s{0,2}a\s{0,2}v\s{0,2}a|vb|live)\s{0,3}s\s{0,2}c\s{0,2}r\s{0,2}i\s{0,2}p\s{0,2}t\s{0,3}:(?!\s{0,2};?\s{0,2}(?:$|[\"'>])|\s{0,2}void\s{0,2}\(?\s{0,2}0\s{0,2}\)?\s{0,2};?\s{0,2}(?:$|[\"'>]))(?:[^\s,)}&]|\s{1,3}[^\n]{0,80}[(=`\[])|\bdata\s{0,2}:\s{0,2}(?:(?:text/(?:html|xml)|application/xhtml)[^\s]{0,40}[,;]\s{0,2}(?:base64|<)|image/svg\+xml[^\s]{0,40},\s{0,2}<)"),
    ("xss", r"<\s{0,3}(?:iframe|embed|applet|base|meta(?![^<>]{0,60}\b(?:name|charset|property)\s{0,2}=)|frameset|isindex|noscript|xss|portal|animate|handler|listener)(?:[\s/][^<>]{0,300})?(?:=|>|$)|<(?:object|template|set)\s[^<>]{0,300}="),
    ("xss", r"\b(?:(?:eval|settimeout|setinterval|importscripts)\(\s{0,3}[^)\s]|(?:alert|eval)\s{1,3}\(\s{0,3}(?:['\"`/\d]|document|window|location|atob|string|self|this|name)|(?:alert|confirm|prompt|print)\(\s{0,3}(?:[\"'`/\d)]|document|window|location|origin|self|this|top|name|cookie|string|\w{1,20}[.(\[])|(?:alert|confirm|prompt|eval|print)\s{0,3}(?:`[^\s`]|&lpar;|\.(?:call|apply|bind)\b))[^\n]{0,60}(?:\)|`|;|$)"),
    ("xss", r"\b(?:document|window|top|self|parent|frames|globalthis)\s{0,2}(?:\.(?:cookie|domain|write(?:ln)?|location|body|name)\b|\[\s{0,2}[\"'`/(a-z\d])|\bstring\.fromcharcode\b|\b(?:document|window|self|top)\s{0,2}\)\s{0,2}\[|\.\s{0,2}call\s{0,2}`|\.constructor\s{0,2}(?:\(|\.constructor)|\bexpression\s{0,2}\([^)\n]{0,40}(?:alert|eval|document)"),
    ("xss", r"<\s{0,2}(?:svg|math|img|image|video|audio|source|track|body|details|marquee|input|button|form|style|link|a|div|p|x|b|xml|bgsound|layer|ilayer|table|td|select|textarea|keygen)\b[^<>]{0,300}(?:javascript:|vbscript:|data:text|formaction|srcdoc|\bxlink:href|expression\(|@import|behaviou?r:)"),
    ("command", r"[^\n]\n\s{0,4}(?:/{0,2}(?:usr/)?(?:local/)?s?bin/)?(?:cat|ls|wget|curl|nc|ncat|ping|bash|sh|powershell|python[23]?|perl|php|ruby|sleep|nslookup|dig|rm|touch|chmod)\s{1,3}(?:-{1,2}[a-z]|\.{0,2}/|\d{1,4}\s{0,3}$|https?:)", "url"),
    ("command", r"[;|&`]\s{0,3}(?:\{[a-z]{2,12},[^}\s]{1,80}\}|(?:[a-z]{1,8}(?:''|\"\"|\\(?![nrt]\b)|\$@|\^)){1,8}[a-z]{1,8}(?:\s{1,3}[/$-]|\s{0,3}$)|[a-z]{0,6}(['\"])[a-z]{1,8}\1[a-z]{0,8}(?:\s{1,3}/|\s{0,3}$)|\$(?:0|shell)(?:\s|$)|/[a-z?*]{2,5}/[a-z]{0,8}[?*][a-z?*]{0,8}\s|"
                r"(?:\.|source)\s{1,3}/\w|(?:sudo|tee|tac|nl|less|more|xxd|od|base64|base32|rev|strings|node|lua|gcc|xargs|nohup|timeout|eval)\s{1,3}(?:-{1,2}[a-z]\b|/[\w.]|(?:id|whoami|sh|bash)\b)|telnet\s{1,3}[\w.-]{3,60}\s{1,3}\d|ssh\s{1,3}(?:-\w|\w{1,30}@)|getent\s{1,3}\w)|"
                r"^<\(\s{0,3}[a-z]{2,10}\b|^-(?:oproxycommand|-(?:upload-pack|output|exec|checkpoint-action|to-command|use-compress-program))="),
    ("command", r"\.__class__\b|\.__subclasses__\b|\brequire\s{0,2}\(\s{0,2}['\"](?:fs|os|child_process|net|vm)['\"]|\bprocess\.(?:mainmodule|binding|env)\b|\bos\.execute\s{0,2}\(|\bopen\s{0,2}\(\s{0,2}['\"][^'\"\n]{1,80}['\"]\s{0,2}[^)\n]{0,10}\)\.read"),
    ("command", r"^\s{0,4}(?:cat|ls|wget|curl|nc|ncat|netcat|ping|bash|sh|powershell|python[23]?|perl|php|echo|sleep|nslookup|dig|rm|touch|chmod|uname)\s{1,3}(?:-[a-z]{1,2}(?:\s|$)|--[a-z]|\.{0,2}/[a-z.*]|~/|\$[({\w]|https?:|\d{1,3}\.\d|['\"]?\$\()|"
                r"(?:[;|&`\"')(]|\$\()\s{0,4}(?:/{0,2}(?:usr/)?(?:local/)?s?bin/)?(?:cat|ls|whoami|uname|wget|curl|nc|ncat|netcat|ping|bash|sh|zsh|ksh|powershell|pwsh|cmd(?:\.exe)?|python[23]?|perl|php|ruby|echo|sleep|"
                r"nslookup|dig|netstat|ifconfig|ipconfig|rm|touch|chmod|tftp|socat|busybox|certutil|bitsadmin|net\s{1,2}user|reg\s{1,2}query|systeminfo|tasklist|printenv)(?:\s{1,3}(?:-{1,2}\w|/[a-z]|\$|https?:|\d{1,3}\.|['\"&|;>{]|"
                r"[\w./-]{0,60}[./][\w./-]{0,60}\s{0,2}(?:$|[;|&`>\"')\n])))|[;|&`\"')(]\s{0,4}(?:cat|ls|whoami|uname|ifconfig|ipconfig|netstat|printenv|systeminfo|tasklist|sleep|ping)\s{0,2}(?:[;|`]|&&)|\$\(\s{0,4}(?!document\b|this\b|window\b)[a-z/][\w./-]{1,30}(?:\s[^\n)]{0,80})?\)"),
    ("command", r"(?:[;|&`]|\$\()\s{0,4}(?:cat|ls|whoami|uname|wget|curl|nc|ncat|ping|bash|sh|powershell|cmd|python[23]?|perl|php|echo|sleep|nslookup|dig|netstat|ifconfig|ipconfig|rm|chmod|env|ps|pwd|"
                r"grep|killall|expr|printf|system|exec|phpversion|phpinfo|response\.write|sed|awk|cp|mv|mkdir|tar|crontab|lsof|df|du|hostname|arp|nid)\b"
                r"(?:\s{0,3}(?:[)<>({$%^\\/#-])|\s{1,3}(?:['\"\d.*]|[\w-]{1,40}[./\\]\w))|"
                r"(?:[;|&`]|\$\()\s{0,4}(?:id|dir|type|touch|set|which|find|head|tail|kill|reboot|shutdown|print|route|ver)\b(?:\s{0,3}(?:[<>{$%^\\/#]|-[a-z]|\)\s{0,3}(?:$|[;|&`]))|\(\s{0,3}['\"$`)]|\s{1,3}(?:['\"*]|\d{4,6}\s{0,3}(?:$|[;|&])|[\w-]{1,40}[./\\]\w))|"
                r"(?:[;|&`]|\$\()\s{0,4}(?:ls|whoami|uname|pwd|ifconfig|ipconfig|netstat|nid|phpinfo|printenv)\s{0,3}(?:$|[;|&`)])|(?:[;|`]|&&|\S&|\$\()\s{0,4}(?:id|ps|env|dir|ver|hostname)\s{0,3}(?:$|[;|&`)])|^(?:id|whoami|ls|uname)\s{0,2}\|"),
    ("command", r"(?:^|[;|&`]|\$\()\s{0,4}(?:(?:dir|type|del|copy)\s{1,3}[a-z]:\\|net\s{1,2}(?:view|users?|localgroup|share|use)\b|ipconfig\s{1,2}/)|(?:\\n|\n)(?:id|ls|whoami|uname)\s{0,2}(?:$|\\n|[;|])|(?:^|[^\w.])exec\s{0,2}\(\s{0,2}['\"]|"
                r"/(?:usr/)?(?:local/)?s?bin/[\w\[\].-]{2,24}\s{1,3}-"),
    ("command", r"\$\{?ifs\b|\$\(\(\s{0,3}\d{1,10}\s{0,2}[-+*]\s{0,2}\d|\b(?:cmd|command)(?:\.exe)?\s{0,3}/[ckv]\b|\bpowershell(?:\.exe)?\s{1,3}[^\n]{0,60}-(?:enc|e|c|nop|w|ep|command|encodedcommand)\b|/{1,2}bin/{1,2}(?:cat|sh|bash|ls|id|nc|ping|sleep|echo|uname)\b"),
    ("command", r"\b(?:system|assert)\(\s{0,3}['\"$`(]|\b(?:system|assert)\s{1,3}\(\s{0,3}(?:['\"][^'\"\n]{1,80}['\"]\s{0,3}\)\s{0,3};|\$)|\b(?:passthru|shell_exec|popen|proc_open|pcntl_exec|phpinfo|phpversion|base64_decode|call_user_func|create_function|runtime\.getruntime|processbuilder|child_process|execsync|os\.system|subprocess\.\w{2,20}|"
                r"file_put_contents|file_get_contents|getallheaders|array_map|usort)\s{0,3}\(|<\?(?:php|=)|\bimport\s{0,2}\(\s{0,2}['\"]os['\"]|\b__import__\s{0,2}\(|\bprint\s{0,2}\(\s{0,2}[`'\"][^)\n]{0,80}\)\s{0,2};|\bset\s{0,2}/a\s{0,2}\d"),
    ("jndi", r"\$\{[^\n$]{0,80}(?:jndi|\b(?:lower|upper|env|sys|java|date|main|ctx|base64)\s{0,2}:|:-)|\$%7bjndi|\bjndi\s{0,2}:\s{0,2}(?:ldaps?|rmi|dns|iiop|nis|corba|https?)\b"),
    ("shellshock", r"^[\s.]{0,4}\([\s.]{0,2}\)[\s.]{0,3}\{"),
    ("xxe", r"<!\s{0,2}entity\b|<!doctype\s{1,3}[\w:.-]{1,40}\s{0,3}(?:\[|system\b|public\s{1,3}[\"'][^\"']{0,80}[\"']\s{1,3}[\"'](?:file|http|ftp|php|expect):)|<\w{0,8}:?include\b[^>]{0,120}\bhref|\bxmlns:xi\s{0,2}=|\+adwaiq|\+adw-[\w!]"),  # the last two: "<!" and "<" in UTF-7
    ("template", r"\{%[^\n]{0,80}(?:import|for|if|set|include)\b", "url"),  # a body may be a page of a shop or a site generator, so there it takes more
    ("template", r"\{\{[\s{(\[]{0,4}[^\n{}]{0,120}(?:\d\s{0,2}[-*+/]\s{0,2}['\"]?\d|['\"\])]\s{0,2}\.\s{0,2}\w{2,30}\s{0,2}\(|['\"]\[|\b(?:dump|include|source|system|range|print|cycler|url_for|get_flashed_messages)\s{0,2}\(|\|\s{0,2}\w{2,20}\s{0,2}\(|__\w{2,20}__|\bconfig\b|\bself\.|\brequest\.|constructor|\|\s{0,2}(?:attr|safe|join)|cycler|lipsum|namespace)[^\n{}]{0,200}\}|<#(?:assign|list|if|include|import|macro)\b|#set\s{0,2}\(\s{0,2}\$|^[@#%$]?[{(]\s{0,2}\d{1,6}\s{0,2}[*+]\s{0,2}\d{1,6}\s{0,2}[)}]$|^[@$]\(\d{1,6}[*+]\d{1,6}\)|%\{\s{0,2}\(#|\$\{(?:application|session|request|param|header)scope\}|\{%[^\n]{0,80}(?:\b(?:import|include|extends|popen|system|exec|eval|range|config|request|self|cycler|lipsum|debug)\b|__|['\"]\[)|\{%[-+]?\s{0,3}(?:if|for|set)\s{0,3}(?:[(\[\d'\"]|\w{1,20}\s{0,2}=\s{0,2}['\"(\[]|\w{1,20}\s{1,2}in\s{1,2}[(\['\"])|<%[=@!]?\s{0,3}[\w\"'(]|"
                 r"[#$@*]\{\s{0,3}(?:\d{1,8}\s{0,2}[*+]\s{0,2}\d|t\s{0,2}\(|#|@|\w{1,20}\.(?:class|getclass|forname|constructor)|new\s)|\{(?:php|system|literal|if\s{1,2}phpinfo)\b[^}\n]{0,40}\}"),
    ("ognl", r"\(#[a-z_][\w.]{1,40}\s{0,2}=\s{0,2}(?:[@#('\"]|new\s|true\b|false\b)|@java\.lang|\bjava\.(?:lang\.)?(?:runtime|processbuilder)\b|\bjava\.lang\.(?:class|string)\s{0,2}[.(@]|\bognl\b|class[.\[\]]{1,3}module[.\[\]]{1,3}classloader|\bt\(java\."),
    ("ssrf", r"(?:[/\\@:]|^)(?:169\.254\.169\.254|0xa9fea9fe|2852039166|metadata\.google\.internal|100\.100\.100\.200|\[?fd00:ec2::254|\[?(?:0{0,4}:){1,5}(?:ffff:)?a9fe:a9fe|\[?fd00:0?ec2:|169\.254\.170\.2|168\.63\.129\.16|192\.0\.0\.192)|/{2}metadata/computemetadata|^https?:/{1,3}(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|localhost|0\.0\.0\.0|\[::1?\]):(?:22|25|2375|2379|3306|5432|5984|6379|8500|9200|10250|11211|27017)\b|\b(?:gopher|dict|tftp|jar|netdoc|ldaps?|rmi)://|^\s{0,3}(?:url:)?file:/{1,3}[^\s]"),
    ("nosql", r"(?:\[|\.|^|\"|')\$(?:ne|gte?|lte?|regex|where|nin|exists|expr|function|jsonschema)(?:\]|\"|'|$)|\[\$(?:in|or|and|nor|not|eq|type|mod|text|all|elemmatch|size|accumulator|lookup)\]|^\$(?:or|and|nor)\["),
    ("prototype", r"__proto__(?!\s\w)|constructor[\s\[\].\"']{1,4}prototype|:constructor:constructor"),
    # Objects only: an array of texts (a:3:{s:2:"id";...}) is how PHP sites keep a session in a cookie, and starts nothing.
    ("deserialization", r"(?:^|[=:,;\s\"'])(?:ro0ab[a-z0-9+/_-]{8}|aced0005|o:\d{1,4}:\"[\w\\]{1,80}\":\d{1,4}:\{|gasv[a-z0-9+/_-]{8}|ga[nr]j[a-z0-9+/_-]{12,}|aaeaaad[/_]{4}[a-z0-9+/_-]{4}|c:\d{1,4}:\"\w{3,60}\":\d{1,6}:\{)|_\$\$nd_func\$\$_|xyqktkrfrlvoqyqkx|8kje5ex0zvtkmkjf|fjcrorf9gvu5djcrf|!!(?:python|java|javax|ruby)[/.\w]{3,}|"
                        r"!<tag:yaml\.org,2002:(?:python|java|ruby)|\"@type\"\s{0,3}:\s{0,3}\"(?:com|org|java|javax|sun|net)\.|^(?:com\.sun|org\.apache|javax?|ch\.qos|org\.springframework)\.[\w.$]{5,120}(?:impl|datasource|context|factory|templates|bean)\w{0,20}$"),
    # A line break followed by a header line. Bodies hold such lines honestly, and do not end up in a response header.
    ("header", r"[\r\n]\s{0,3}(?:set-cookie|location|content-(?:type|length|disposition|encoding)|http/1\.[01]|x-[\w-]{2,30}|access-control-[\w-]{4,30}|cache-control|transfer-encoding|content-security-policy|link|refresh|b?cc)\s{0,2}:|[\r\n]\s{0,3}<html|\u560a\u560d|[\r\n](?:set|flushall|config|slaveof|eval)\s[^\n]{1,80}[\r\n]", "url"),
    ("header", r"^[^\s@]{1,80}@[^\s@]{1,100}[\r\n]\s{0,3}(?:bcc|cc|to|content-type|subject)\s{0,2}:"),
    # The grammar of cmd.exe: loops over %a, conditions that only batch files have, and conditions that end in one of its commands
    ("command", r"\bfor\s(?:/[dflr]\s[^%\n]{0,120})?%{1,2}[^\s%]{0,12}\sin\s?\(|\bif\s?/i\s|\bif\s(?:not\s)?(?:errorlevel|cmdextversion)\s\d|\bif\s(?:not\s)?\(?[^\s=]{1,60}\)?\s(?:equ|neq|lss|leq|gtr|geq)\s"),
    ("command", r"\bif\s(?:not\s)?(?:(?:exist|defined)\s(?:\"[^\"\n]{1,120}\"|\([^()\n]{1,80}\)|[^\s\"(]{1,120})|(?:\"[^\"\n]{0,60}\"|\([^()\n]{1,60}\)|[^\s=\"(]{1,60})\s?={2,3}\s?(?:\"[^\"\n]{0,60}\"|\([^()\n]{1,60}\)|[^\s\"(]{1,60}))"
                r"\s?(?:\(\s?)?(?:do\s)?@?(?:(?:echo|cmd|goto|del|md|rd|ren)\b|call\s:|set\s\"?\w{1,30}=)"),
    # What a shell puts together by itself: names given to commands, paths with one letter in brackets, sums, lists in braces, output sent to a file
    ("command", r"\balias\s(?:[-+]\w{1,5}\s)?['\"]?[\w.]{1,20}['\"]?=['\"\\$\w]"),
    ("command", r"(?:^|[\s=:;|&<>\"'(`])/{1,3}(?:(?:etc|usr|bin|sbin|var|proc|dev|opt|root|home|tmp)/{1,3}[a-z/]{0,20}?)?(?:[a-z]{1,8}\[[!^]?[a-z/-]{1,16}\][a-z]{0,8}|\[[!^]?[a-z/-]{1,16}\][a-z]{1,8})(?:/|\s|$)"),
    ("command", r"\$\[\s?\d{1,10}\s?[-+*/]\s?\d|\$\{[a-z_]\w{0,30}(?:#|:\d{1,3}[:}]|\^\^|,,)|(?:^|[\s=;|&])[<>]\(\s?(?:cmd|cat|ls|id|sh|bash|tee|curl|wget|nc|echo|env|whoami|printf|python[23]?|perl)\b"),
    ("command", r"(?:^|[\s;|&`/])\{(?:,[a-z]{2,12}[,}]|[a-z]{2,12},\}|[a-z]{1,3},-[a-z]{1,4}\}[a-z])|(?:^|\s)[12&]?>{1,2}/(?:tmp|dev|var|etc|usr|home|root|opt)/\w"),
    # A shell that is handed its commands, alone, behind a program that starts others, or at the end of a pipe
    ("command", r"(?:\b(?:sh|bash|zsh|ksh|dash|ash)|\$\{?shell\}?)\s-[a-z]{0,3}[ci](?:\s|$)|\b(?:curl|wget)\s[^|\n]{1,200}\|\s?(?:sudo\s)?(?:sh|bash|zsh|python[23]?|perl)\b", "url"),
    ("command", r"(?:^['\"]?|[;|&]\s?)(?:(?:time|env|watch|nohup|timeout|xargs|sudo|exec|nice|setsid|stdbuf|builtin)\s(?:-\w{1,10}\s(?:\d{1,4}\s)?){0,3})?(?:sh|bash|zsh|ksh|dash|ash|\$\{?shell\}?)\s-[a-z]{0,3}[ci](?:\s|$)|\b(?:sh|bash),-c,|"
                r"(?:^|[;|&]\s?)(?:nohup|sudo|setsid|xargs|timeout\s\d{1,4})\s(?:whoami|ifconfig|uname|netstat|printenv|wget|curl|nc)\b|\|\s?(?:rev|base64|xxd|tac|gunzip|openssl)\b[^|\n]{0,60}\|\s?(?:sh|bash|zsh|python[23]?|perl)\b"),
    # A value of at most one word, a separator, and then a program with an option
    ("command", r"^[^\s;|&]{0,40}\s?(?:[;|]|&&|\|\|)\s?[a-z][\w.-]{1,24}\s-(?:[a-z]|-[a-z][\w-]{1,20})(?:[\s=]|$)"),
    ("command", r"[;|&]\s?(?:adduser|useradd|usermod|lastlog|lastlogin|visudo|apt-get|systemctl|journalctl|iptables|lsblk|tcpdump|crontab|7z[arx]?|gcc[\d.]{0,5})(?:\s|$|[;|&`<>])|[;|&]\s?(['\"])(?:curl|wget|cat|id|ls|nc|bash|sh|whoami)\1\s|^['\"]?(?:zstd|bz|xz|z|lz4?)cat\s[-/~.]"),
    ("command", r"\binvoke-(?:web|rest|expr|command|wmi|cim)\w{0,12}", "url"),
    ("command", r"(?:^|[;|&({=]\s?)(?:invoke-(?:web|rest|expr|command|wmi|cim)\w{0,12}|start-bitstransfer\b|(?:iwr|irm|iex|iwmi|icm)\s(?:-[a-z]|['\"(]|https?:|\$))"),
    # Windows programs that attackers find on every machine
    *[("command", start + r"\s?(?:bcdboot|bcdedit|dsquery|dsget|dsadd|dsrm|csvde|ldifde|wmic|mshta|rundll32|regsvr32|certutil|certreq|bitsadmin|cmstp|msiexec|schtasks|vssadmin|wevtutil|nltest|icacls|takeown|installutil|cscript|wscript|forfiles)"
                          r"(?:\.exe)?\s?(?:[-/][a-z?]|[a-z]:\\|\\\\)|" + start + r"\s?(?:ds(?:query|get|add|rm|mod)\s(?:user|computer|group|ou|server|contact|\*)|wmic\s(?:process|os|service|computersystem|useraccount|product|qfe)\b)") for start in ("^", r"[;|&\n]")],
    # PHP: what a request brought, a function named by a string or a variable, a variable named by one
    ("command", r"\$_(?:get|post|cookie|server|request|session|files|env)\s?\[|\$globals\s?\[|(?:^|[\s&;])(?:auto_(?:prepend|append)_file|allow_url_(?:include|fopen)|disable_functions|open_basedir|extension_dir)\s?=", "url"),
    ("command", r"['\"](?:system|exec|passthru|shell_exec|assert|popen|phpinfo)\s{0,2}['\"]\s?\)?\s?\(|\((?:system|exec|passthru|shell_exec|assert|popen|phpinfo)\)\s?\(|"
                r"\([a-z_]\w{2,30}\)\(['\"]|['\"]\s?\.\s?['\"][a-z_]{1,12}['\"]\s?\)?\s?\(\s?['\"$]"),
    ("command", r"(?:\$[$a-z_][\w$]{0,40}|\$\s?\{[^{}\n]{1,40}\})(?:\s?\[[^\]\n]{1,40}\]){0,4}(?:->\$\w{1,30})?\s?\(\s?(?:['\"$@)]|\d{1,6}\s?\))|\$\s?\{\s?(?:['\"][^'\"\n]{0,30}['\"]|\$\w{1,30})\s?\}"),
    ("command", r"<\?\s{1,5}(?:php|echo|print|system|exec|eval|passthru|include|require)\b|^(?:-d\s?)?(?:auto_(?:prepend|append)_file|allow_url_(?:include|fopen)|disable_functions|open_basedir|extension_dir)\s?=|^-d\s?(?:auto_(?:prepend|append)_file|allow_url_(?:include|fopen)|disable_functions|open_basedir|extension_dir)"),
    # JavaScript for a server that evaluates it, and loops that never end
    ("command", r"\bprocess\s?\[\s?['\"]?(?:env|mainmodule|binding)|^\s?while\s?\((?!\s?(?:!\s?(?:true|1)|false|0|null|undefined|nan)\s?\))(?:[^()\n]|\(\)){1,40}\)\s?[;{]?\s?$|\bfor\s?\(\s?;\s?;\s?\)|\bruntime\.exec\s?\(|\$\w{1,20}(?:\.\w{1,30}){0,3}\.invoke\s?\("),
    ("command", r"\bmodule\.exports\s?(?:=|\[)|\bconsole\.(?:log|info|warn|error|debug|dir)\s?(?:\(|\.\s?(?:call|apply)\b)|\bwhile\s?\(\s?(?:true|1|!0)\s?\)|\bnew\sfunction\(", "url"),
    # Names that only a program says. A search box and a path may hold them, so neither is searched for this class.
    ("code", r"^(?:java\.(?:io|nio|rmi|beans)\.(?!\w{1,40}(?:exception|error)$)[\w.$]{2,80}|java\.lang\.(?:reflect\b[\w.$]{0,80}|class(?:loader)?|process|system|thread|compiler|runtime|processbuilder)|javax\.(?:script|management|naming|el)\.[\w.$]{2,80}|"
             r"com\.opensymphony\.xwork\d?\b[\w.$]{0,80}|com\.sun\.org\.apache\b[\w.$]{0,80}|org\.apache\.commons\.(?:collections\d?|beanutils|jexl\d?|jelly)\b[\w.$]{0,80}|org\.omg\.corba\b[\w.$]{0,80}|sun\.(?:misc|reflect|rmi)\.[\w.$]{2,80}|(?:groovy\.lang|org\.codehaus\.groovy)\.[\w.$]{2,80})$"),
    ("code", r"(?:^|[^\w.$>])(?:(?:posix|curl|pcntl|proc|shell|openssl|mcrypt|highlight|ini|call_user|get_defined|func_get|stream|socket|apache|preg|php|spl)_[a-z_]{2,30}|array_(?:map|filter|walk|reduce)|strip_tags|str_(?:replace|rot13)|parse_(?:ini_\w{4,6}|str)|gz(?:inflate|deflate|decode|encode|compress|uncompress|open|file)|"
             r"bz(?:compress|decompress|open)|p?fsockopen|strrev|(?:chr|ord|unpack|substr|readfile|fopen|fputcsv|filegroup|fileowner|fileperms))\s?\(|(?:^|[^\w.])(?:exec|eval|system|assert)\s{1,3}\(\s?\)", "url"),
    ("code", r"^\s?(?:(?:posix|curl|pcntl|proc|shell|openssl|highlight|ini|call_user|get_defined|func_get|stream|socket|apache|preg|php|spl)_[a-z_]{2,30}|array_(?:map|filter|walk|reduce)|strip_tags|parse_ini_\w{4,6}|gz(?:inflate|decode|uncompress)|bzdecompress|p?fsockopen|strrev|eval|exec|system|unpack)\([^\n]{0,80}\)(?:\[\w{1,10}\])?\s?;?\s?$"),
    # The parts of Commons Collections that call any method, which its authors switched off for this reason, and a process to start
    ("code", r"\bprocessbuilder\.\w|\b(?:invoker|instantiate|clone|chained|constant)transformer\b|\b(?:for|while)closure\b|\bprototype(?:clone|serialization)factory\b|\binstantiatefactory\b"),
    # SQL: PostgreSQL's casts and the operators of its JSON, functions put in place, statements behind a quote
    ("sqli", r"['\"]\s?::\s?(?:jsonb?|text|int\d?|integer|bigint|smallint|numeric|varchar|bool(?:ean)?|regclass|date|timestamp|bytea|name|money|xml)\b|[)\]]\s?::\s?(?:jsonb?|int\d?|integer|bigint|smallint|numeric|varchar|bool(?:ean)?|regclass|bytea)\b|['\"]\s?(?:->>|#>>?|#-|@>|<@|@\?)\s?['\"\d{$]|"
             r"[}\]]['\"]\s?(?:->|\?[|&]?|@@?)\s?(?:['\"]|array\s?\[)|['\"]\$\.[\w\[\].*]{1,40}['\"]\s?[=<]\s?['\"\d]"),
    ("sqli", r"\bselect\s{1,3}(?:pg_sleep\b|sleep\s?\(|benchmark\s?\()|\bfind_in_set\s?\(\s?['\"\d]|['`]\s?;\s?select\s\w{1,30}\s?(?:$|,|from\b)|;\s?(?:insert|replace)\s(?:into\s)?[\w.`\"]{1,40}\s?\([^)\n]{1,120}\)\s?values?\s?(?:\(|$)|^\s?declare\s@\w{1,30}\s?(?:$|[;=])|\bdeclare\s@\w{1,30}\s(?:as\s)?(?:n?varchar|n?char|int|bigint|bit|table|datetime|sysname|cursor)\b|"
             r"\bcreate\s(?:or\sreplace\s)?(?:function|procedure)\s[\w.]{1,40}\s?\([^\n]{0,120}\)\s?returns?\b|^\s?alter\stable\s[\w.`\"\[\]]{1,80}\s(?:add|change|drop|modify|rename|alter)\s|^[^'\"`\s]{1,80}['`]\s?;\s?$"),
    ("sqli", r"\)\s?like\s?\(", "url"),
    ("xss", r"\bdocument\s{1,2}\.\s{0,2}(?:cookie|domain|write)\b|\burl\s?\(\s?['\"]?\s?(?:java|vb)script\s?(?::|$)|\(\s?!{1,2}\s?\[\s?\]\s?\+?\s?\[\s?\]\s?\)\s?\[|<\s?/?\s?\w{1,10}:script\b"),
    # Names that lead somewhere only from inside a machine or a cluster
    ("ssrf", r"^(?:https?://)?(?:localhost\.localdomain|localhost[46]\b|ipv?6-localhost|host\.docker\.internal|kubernetes\.default|metadata\.packet\.net|[\w-]{1,60}(?:\.[\w-]{1,60})?\.svc\.cluster\.local)(?:\.|[:/?#]|$)"),
    ("traversal", r"^\.(?:ssh|aws|kube|docker|gnupg)/\w|^\.\.[\\/](?:[\w.-]{1,40}[\\/]){0,6}\.[a-z]\w{2,30}(?:[\\/]|$)|^/proc/(?:interrupts|cpuinfo|meminfo|mounts|net/|sched_debug|kallsyms|modules|partitions|mdstat)"),
]
# Names that only a query language or a prototype has, as the name of a form field or a JSON key.
KEYS = r"^\$(?:ne|eq|gte?|lte?|n?in|n?or|and|not|regex|where|exists|expr|function|json[sS]chema|type|mod|text|all|elem[mM]atch|size|accumulator|lookup)$"
# A file name in an upload that leaves the folder it is saved in.
UPLOAD_NAMES = r"(?:^|[\\/])\.\.[\\/]|^/[^/]"
# Names a web server may run instead of handing out, also with one more ending behind them (photo.php.jpg) or cut off by the system.
UPLOAD_PROGRAMS = (r"\. ?(?:php[2-9s]?|phtml|phar|pht|jspx?|jspf|jsw|jsv|aspx?|ashx|asmx|ascx|asa|cshtml|vbhtml|cfml?|cfc|cgi|shtml?|war)(?:\.(?!(?:txt|zip|t?gz|7z|rar|diff|patch|md|pdf)$)\w{1,5}|[ ./\\]{1,20}|[;:%].{0,20})?$"
                   r"|(?:^|[\\/])(?:\.htaccess|\.user\.ini|web\.config)$|(?:^|[\\/])sess_[\w,-]{20,256}$")  # the last: a session of PHP, which it reads back as objects
# Some frameworks serve the path in these instead of the one in the request line, which is the one a proxy in front has checked.
PATH_HEADERS = ["x-original-url", "x-rewrite-url"]
# Uploads that are sent as the whole body say their name here.
UPLOAD_HEADERS = ["x-filename", "x-file-name", "x_filename", "x.filename", "x-upload-filename"]
# Fields where people look for something or write about it.
SEARCH_FIELDS = r"^(?:q|qs|query|search[\w-]{0,20}|s|k|kw|kwd|keywords?|terms?|text|wd|words?|find|filter|title|subject|content|body|message|comment|description|summary|notes?|prompt|question|ask)$"
# Fields that hold secrets: random characters are honest there, so a match must come with a word people attack with.
SECRET_FIELDS = r"(?:pass(?:wd|word|phrase|code)?|pwd|secret|token|otp|pin|signature|sig|hash|nonce|csrf\w{0,20}|captcha\w{0,20}|(?:access|refresh|id)_token)\]?$"
# Files an attacker reads: a body that names one is refused even when words follow it.
GRAVE_PATHS = r"passwd|shadow|sudoers|boot\.ini|win\.ini|system32|proc[\\/]|php://|\.env\b|id_rsa|web\.config|web-inf|\.ssh|\.aws|\.git[\\/]"
# A video or a map that an editor puts into a page: these hosts, and no attribute that runs anything.
PLAYERS = (r"<iframe(?:[ \t\r\n]{1,5}(?:(?:width|height|title|frameborder|allow|allowfullscreen|loading|referrerpolicy|class|name|id|scrolling|mozallowfullscreen|webkitallowfullscreen)(?:=(?:\"[^\"<>]{0,300}\"|'[^'<>]{0,300}'|\w{1,20}))?"
           r"|style=\"border:[ ]?0;?\"|src=[\"'](?:https:)?//(?:(?:www\.)?youtube(?:-nocookie)?\.com/embed/|player\.vimeo\.com/video/|www\.google\.com/maps/embed\?|open\.spotify\.com/embed/|w\.soundcloud\.com/player/|(?:www\.)?loom\.com/embed/|codepen\.io/|www\.figma\.com/embed\?"
           r"|player\.bilibili\.com/|tv\.naver\.com/embed/|play-tv\.kakao\.com/embed/)[^\"'<>]{0,500}[\"'])){1,20}[ \t\r\n/]{0,5}>[ \t\r\n]{0,20}</iframe>")
ATTACK_WORDS = r"[\s'\"`)\d](?:or|and|xor|like)[\s'\"`(!-]|\b(?:union|select|sleep|waitfor|benchmark|jndi|script|onerror|onload|passwd|having|where)\b|['\"]\s{0,2}\|\|\s{0,2}['\"]|\.\.[\\/]|\b(?:wget|curl|whoami|uname|ifconfig|phpinfo|powershell|nslookup)\b|/(?:bin|etc)/|\b(?:system|exec|eval)\(|\{\{[^{}]{1,80}\}\}|__(?:class|proto|import|globals|builtins|subclasses|init|mro|java)"
# Classes that a cookie is searched for.
COOKIE_CLASSES = ["traversal", "sqli", "deserialization", "jndi", "xxe", "command", "code"]
# Addresses inside a cloud machine that hand out its keys, in any spelling of a number.
METADATA = ["169.254.169.254", "169.254.170.2", "100.100.100.200"]
# Networks that are nobody's public address: private, local, documentation, multicast.
SPECIAL_NETWORKS = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
                    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3", "::/8", "100::/64", "2001::/23", "2001:db8::/32", "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/9", "ff00::/8"]
# Classes whose text has no honest use in any header.
HEADER_CLASSES = ["jndi", "shellshock", "ssrf", "ognl", "xxe", "deserialization", "code"]
# Headers that only name addresses.
ADDRESS_HEADERS = ["x-forwarded-for", "x-real-ip", "client-ip", "x-client-ip", "true-client-ip", "cf-connecting-ip",
                   "remote-ip", "x-remote-ip", "x-remote-addr", "x-originating-ip", "x-cluster-client-ip"]
# A header is looked at only when it holds one of these. Most requests have none, so the search for them is most of what the guard costs:
# the words behind a sign are looked for only when the sign is there.
HEADER_WORDS = {"": ["rO0AB", "aced0005", "gopher:", "file:/", "()", "( )", "169.254", "%{", "java", "xwork", "ProcessBuilder"], "<": ["<script", "<!"], "$": ["${", "$%7b", "$%7B"],
                "%2": ["%24%7b", "%24%7B", "%24{", "%25%7b", "%25%7B"], "%3": ["%3c!", "%3C!"]}
SCANNERS = (r"^(?:vega|hydra|qualys|nmap|httpx)(?:/|$)|\b(?:sqlmap|nikto|nuclei|wpscan|gobuster|feroxbuster|dirbuster|dirsearch|wfuzz|ffuf|fuzz faster u fool|masscan|zgrab|nmap|acunetix|nessus|openvas|"
            r"arachni|w3af|havij|commix|xsser|joomscan|whatweb|jaeles|burpcollaborator|zaproxy|owasp zap|skipfish|metasploit|httpx - open-source|naabu|katana|"
            r"crackmapexec|netsparker|detectify|interactsh|l9explore|l9tcpid|leakix)\b")
CRAWLERS = (r"googlebot|google-inspectiontool|storebot-google|adsbot-google|mediapartners-google|google-extended|googleother|bingbot|applebot|duckduckbot|yandex(?:bot|images)|baiduspider|yeti|naverbot|daum|"
            r"facebookexternalhit|meta-external|twitterbot|linkedinbot|slackbot|discordbot|telegrambot|whatsapp|kakaotalk-scrap|pinterest|redditbot|gptbot|oai-searchbot|chatgpt-user|claudebot|claude-user|"
            r"claude-searchbot|perplexitybot|amazonbot|ccbot|bytespider|archive\.org_bot|ia_archiver|uptimerobot|pingdom")
LOGIN = r"(?:^|[/_-])(?:log-?in|sign-?in|auth|authenticate|session|sessions|token|oauth|password|passwd|otp|2fa|mfa|verify|verification|pin|coupon|redeem|invite|reset|unlock)(?:[_.-][\w.-]{0,40})?/?$"
# What a value of letters, digits and "-.,:@" may still hold.
PLAIN_WORDS = r"__proto__|0x|ro0ab|aced0005|gasv|aaeaaad|classloader|constructor|metadata|2852039166|a9fe|ga[nr]j|transformer"
# The same for a value with a point in it.
PLAIN_NAMES = r"\.\.|169\.254|100\.100\.100|java\.|boot\.ini|javax\.|com\.sun|org\.apache|ch\.qos|springframework|xwork|org\.omg|sun\.(?:misc|reflect|rmi)|groovy|processbuilder|process\."


# Keys whose shape cannot be anything else, in a response. What documentation uses as an example is left out.
LEAKS = [
    ("Anthropic key", r"sk-ant-[a-z]{2,8}\d{0,2}-[A-Za-z0-9_-]{24,200}"), ("OpenAI key", r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{24,200}"),
    ("AWS key", r"\b(?:AKIA|ASIA)(?![0-9A-Z]{9}EXAMPLE)[0-9A-Z]{16}\b"), ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"),
    ("Stripe secret key", r"\b[sr]k_live_[A-Za-z0-9]{20,120}"), ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{20,120}"), ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("Hugging Face token", r"\bhf_[A-Za-z0-9]{30,60}\b"), ("private key", r"-----BEGIN (?:[A-Z]{2,10} )?PRIVATE KEY-----(?:[A-Za-z0-9+/=\s]|\\[nr]){40,8000}"),
    ("database password", r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@\"'<>]{1,60}:(?!(?:password|passwd|pass|secret|pwd|changeme|your\w{0,20}|x{3,20}|\*{3,20})@|[$<{\[%])"
                          r"[^\s@/\"'<>]{4,100}@(?!(?:localhost|127\.0\.0\.1|host|hostname|(?:[\w-]{1,60}\.){0,4}example(?:\.\w{2,10})?)(?![\w.-]))[\w.-]{4,100}"),
]

# ------------------------------------------------------------------------------------------ making the patterns cheap
#
# Looking for a word costs a fraction of running a pattern, so each pattern is stored with words of which one must be in the
# text. They are read off the pattern itself, so they cannot be wrong. Alternatives are stored as patterns of their own where
# that gives them better words, and those that are anchored at the beginning are kept apart, because they need no search.

def _weight(word: str) -> float:
    """How often ordinary text with a sign in it holds this word, roughly."""
    if len(word) == 1:
        if word.isalnum():
            return 1.5
        return 1.0 if word in " '\"()/.,:;=-&\n\r" else 0.4
    return 0.15 if len(word) < 4 or word in ("bin/", " by ", "from", "http", "data", "name") else 0.03


def _lead(tokens) -> str:
    """The letters that a branch begins with."""
    word = ""
    for op, arg in tokens:
        if str(op) != "LITERAL":
            break
        word += chr(arg)
    return word


# Signs that decide which patterns are tried at all: a text without a bracket needs none of the patterns that have one. A blank stands for \\s,
# because normalize() leaves only it and line breaks.
SIGNS = "('\"<${[=%;|&`\\,>:/.- \n\r"
SPACE = frozenset(" \n\r")


def _signs(tokens) -> set[frozenset]:
    """Sets of signs. Every match has at least one sign of each set."""
    found = set()
    for op, arg in tokens:
        op = str(op)
        if op == "LITERAL":
            found.add(frozenset(chr(arg)))
        elif op == "SUBPATTERN":
            found |= _signs(arg[-1])
        elif op in ("MAX_REPEAT", "MIN_REPEAT") and arg[0] >= 1:
            found |= _signs(arg[2])
        elif op == "BRANCH":
            each = [_signs(branch) for branch in arg[1]]
            if all(each):
                found |= set.intersection(*each) | {frozenset().union(*[min(sets, key=lambda s: (len(s), sorted(s))) for sets in each])}
        elif op == "IN" and all(str(o) == "LITERAL" or str(a) == "CATEGORY_SPACE" for o, a in arg):
            found.add(frozenset().union(*[SPACE if str(o) == "CATEGORY" else {chr(a)} for o, a in arg]))
    found = {s for s in found if s <= set(SIGNS)}
    return {s for s in found if not any(other < s for other in found)}


def _needed(tokens) -> list[str] | None:
    """Words of which at least one is in every match, or None."""
    found, run = [], ""
    for op, arg in [*tokens, (None, None)]:
        if str(op) == "LITERAL":
            run += chr(arg)
            continue
        if run:
            found.append([run])
            if str(op) == "BRANCH" and all(leads := [_lead(branch) for branch in arg[1]]):
                found.append(sorted({run + lead for lead in leads}))  # the parser takes a letter that all begin with out of the brackets
        run = ""
        words = None
        if str(op) == "SUBPATTERN":
            words = _needed(arg[-1])
        elif str(op) in ("MAX_REPEAT", "MIN_REPEAT") and arg[0] >= 1:
            words = [chr(arg[2][0][1]) * arg[0]] if len(arg[2]) == 1 and str(arg[2][0][0]) == "LITERAL" else _needed(arg[2])
        elif str(op) == "BRANCH":
            each = [_needed(branch) for branch in arg[1]]
            words = None if None in each else sorted({w for e in each for w in e})
        elif str(op) == "IN" and all(str(o) == "LITERAL" for o, _ in arg) and len(arg) <= 6:
            words = [chr(a) for _, a in arg]
        if words:
            found.append(words)
    return min(found, key=lambda words: sum(map(_weight, words)) + len(words) / 50, default=None)


def needs(pattern: str) -> list[str]:
    words = _needed(parse(pattern, re.A)) or []
    return [w for w in words if not any(o != w and o in w for o in words)]  # "or" makes "order" needless


def alternatives(pattern: str) -> list[str]:
    """The parts of a pattern between the bars that are in no bracket."""
    parts, depth, begin, i = [], 0, 0, 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\":
            i += 1
        elif c == "[":
            i += 1
            while pattern[i] != "]":
                i += 2 if pattern[i] == "\\" else 1
        elif c in "()":
            depth += 1 if c == "(" else -1
        elif c == "|" and not depth:
            parts.append(pattern[begin:i])
            begin = i + 1
        i += 1
    return [*parts, pattern[begin:]]


def split(name: str, pattern: str, where: str = "") -> list[list]:
    parts = alternatives(pattern)
    first = [p for p in parts if p.startswith("^")]
    rest = [p for p in parts if not p.startswith("^")]
    cheap = [p for p in rest if sum(map(_weight, needs(p) or ["a"])) < 0.5]
    out = [first, *[[p] for p in cheap], [p for p in rest if p not in cheap]]
    return [[name, "|".join(ps), [] if ps is first and len(needs("|".join(ps))) > 6 else needs("|".join(ps)), where, sorted("".join(sorted(s)) for s in _signs(parse("|".join(ps), re.A)))] for ps in out if ps]


def main() -> None:
    data = {
        "about": "Request rules for pah/webguard.py and web/pah-webguard.mjs. Written by scripts/build_webguard.py; edit that file.",
        "signs": SIGNS, "secret_files": SECRET_FILES, "product_pages": PRODUCT_PAGES, "attacks": [entry for a in ATTACKS for entry in split(*a)],
        "header_classes": HEADER_CLASSES, "header_words": HEADER_WORDS, "address_headers": ADDRESS_HEADERS, "upload_headers": UPLOAD_HEADERS, "search_fields": SEARCH_FIELDS, "cookie_classes": COOKIE_CLASSES, "keys": KEYS, "upload_names": UPLOAD_NAMES,
        "upload_programs": UPLOAD_PROGRAMS, "path_headers": PATH_HEADERS,
        "secret_fields": SECRET_FIELDS, "attack_words": ATTACK_WORDS, "grave_paths": GRAVE_PATHS, "players": PLAYERS, "plain_words": PLAIN_WORDS, "plain_names": PLAIN_NAMES, "metadata": METADATA, "special_networks": SPECIAL_NETWORKS, "leaks": LEAKS, "scanners": SCANNERS, "crawlers": CRAWLERS, "login": LOGIN,
    }
    for out in OUT:
        out.write_text(json.dumps(data, indent=1, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n")
    print(f"{OUT[0].name}: {len(SECRET_FILES) + len(PRODUCT_PAGES)} path patterns, {len(ATTACKS)} attack patterns")


if __name__ == "__main__":
    main()
