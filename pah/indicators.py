"""Indicators shared by the scanner and the guard's light paths (file reads, fetches).

Kept free of heavy imports so a hook that only needs to check a path or a URL starts fast.
"""
from __future__ import annotations

import re

from .lazyre import lazy, words

# One of these stands in every text that SECRET_PATHS matches (in lower case).
SECRET_NEED = (".ssh", "id_rsa", "id_ed25519", "id_ecdsa", ".aws", "gcloud", "application_default", ".azure", ".kube",
               ".docker", ".git-credentials", ".netrc", "hosts.yml", ".pypirc", ".claude", ".codex", ".gemini", "openclaw",
               ".cline", ".continue", "state.vscdb", ".copilot", "github-copilot", "login data", "cookies", "local state",
               "web data", "key3.db", "key4.db", "logins.json", "wallet.dat", "exodus", "electrum", "nkbihfbeogaeaoehlefnkodbefgpgknn",
               "bfnaelmomeimhlpmgjnjophhpkkoljpa", "keychain", "leveldb", "tdata")
SECRET_PATHS = lazy(
    r"\.ssh[\\/](?:id_[a-z0-9_]+|authorized_keys|config)\b|\bid_(?:rsa|ed25519|ecdsa)\b"
    r"|\.aws[\\/](?:credentials|config)\b|\.config[\\/]gcloud\b|application_default_credentials\.json"
    r"|\.azure[\\/](?:accessTokens|msal_token_cache|azureProfile)|\.kube[\\/]config\b|\.docker[\\/]config\.json"
    r"|\.git-credentials\b|\.netrc\b|\.config[\\/]gh[\\/]hosts\.yml|\.pypirc\b"
    r"|\.claude[\\/]\.credentials\.json|\.claude\.json\b|\.codex[\\/]auth\.json|\.gemini[\\/](?:\.env|oauth_creds\.json)"
    r"|openclaw\.json\b|\.openclaw[\\/](?:credentials|device|openclaw)|\.cline[\\/]data[\\/]secrets\.json"
    r"|\.continue[\\/]config\.(?:ya?ml|json)|\bstate\.vscdb\b|\.copilot[\\/]hosts\.json|github-copilot[\\/](?:hosts|apps)\.json"
    r"|(?:Chrome|Chromium|Edge|Brave|Opera|Vivaldi|Yandex)[^\n]{0,80}(?:Login Data|Cookies|Local State|Web Data)"
    r"|\bLogin Data\b|\bkey[34]\.db\b|\blogins\.json\b|\bwallet\.dat\b|[\\/]Exodus[\\/]|[\\/]Electrum[\\/]"
    r"|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|login\.keychain|Library[\\/]Keychains"
    # Messaging apps keep their login tokens here: Discord's local storage, Telegram Desktop's session folder.
    r"|Local Storage(?:['\"]\s*[,+]\s*['\"]|[\\/]{1,2})leveldb|Telegram Desktop(?:['\"]\s*[,+]\s*['\"]|[\\/]{1,2})tdata",
    re.I,
    starts=words(".ssh", "id_rsa", "id_ed25519", "id_ecdsa", ".aws", ".config", "application_default_credentials.json", ".azure", ".kube", ".docker", ".git-credentials", ".netrc", ".pypirc", ".claude", ".codex", ".gemini",
                 "openclaw", ".openclaw", ".cline", ".continue", "state.vscdb", ".copilot", "github-copilot", "chrome", "chromium", "edge", "brave", "opera", "vivaldi", "yandex", "login data", "key3.db", "key4.db", "logins.json", "wallet.dat",
                 "nkbihfbeogaeaoehlefnkodbefgpgknn", "bfnaelmomeimhlpmgjnjophhpkkoljpa", "login.keychain", "library", "local storage", "telegram desktop") | words("exodus", "electrum", back=1))

# Files that hold keys, tokens or what somebody typed as well, and that programs read for their own work: naming or reading one is no
# finding, sending it to a stranger is.
KEPT_SECRETS = lazy(
    r"(?:^|[\\/\s\"'=@({,:~}])(?:\.(?:npmrc|yarnrc(?:\.yml)?|pgpass|my\.cnf|mylogin\.cnf|vault-token|boto|s3cfg|databrickscfg"
    r"|(?:bash|zsh|sh|psql|mysql|python|node_repl|sqlite|rediscli)_history|(?:config[\\/])?composer[\\/]auth\.json"
    r"|terraform\.d[\\/]credentials[\w.]*|cargo[\\/]credentials(?:\.toml)?|gem[\\/]credentials|m2[\\/]settings(?:-security)?\.xml"
    r"|gradle[\\/]gradle\.properties|kaggle[\\/]kaggle\.json|(?:cache[\\/])?huggingface[\\/](?:token|stored_tokens)"
    r"|supabase[\\/]access-token|fly[\\/]config\.yml|wrangler[\\/]config|cursor[\\/]mcp\.json|gnupg[\\/](?:secring|private-keys)[\w.-]*"
    r"|config[\\/](?:solana[\\/][\w-]+\.json|rclone[\\/]rclone\.conf|pip[\\/]pip\.conf|stripe[\\/]config\.toml|doctl[\\/]config\.yaml"
    r"|configstore|netlify|op[\\/]config|sops[\\/]age[\\/]keys\.txt|heroku[\\/]credentials\.json|hub(?=[\s\"')]|$)|glab-cli[\\/]config\.yml)|snowflake[\\/](?:connections|config)\.toml|Renviron|snowsql[\\/]config|dbt[\\/]profiles\.yml"
    r"|oci[\\/]config|railway[\\/]config\.json|msmtprc|local[\\/]share[\\/](?:keyrings|kwalletd|fish[\\/]fish_history))"
    # the logins and the conversations of coding agents, and what any tool calls its keys in its own folder of the home folder
    r"|\.(?:claude(?:\.json(?!\.?\w)|[\\/](?:\.credentials\.json|projects(?=[\\/\s\"')*]|$)|history\.jsonl|transcripts|paste-cache|shell-snapshots))|codex[\\/](?:auth\.json|sessions|history\.jsonl)|gemini[\\/](?:oauth_creds\.json|tmp)|cursor[\\/]chats"
    r"|openclaw[\\/](?:credentials|agents|openclaw\.json)|local[\\/]share[\\/](?:opencode|amp|goose|crush)[\\/](?:auth\.json|secrets\.json|storage|threads|sessions|history\w*)|(?!github|vscode|gitlab|circleci|devcontainer|idea)[a-z][\w-]{1,30}[\\/](?:[\w.-]{1,40}[\\/]){0,2}"
    r"(?:auth|credentials?|secrets?|tokens?|oauth_creds)\.(?:json|ya?ml|toml|db)|(?!github|vscode)[a-z][\w-]{1,30}[\\/](?:wallets?|mnemonic|seed(?:[_-]?phrase)?|private[_-]?keys?)\.(?:txt|json|key|dat))"
    r"|ConsoleHost_history\.txt|(?:recentservers|sitemanager)\.xml)(?![\w-])", re.I)

# The address where a rented machine asks for the keys it runs with, in the spellings a client takes, and the paths that give keys.
CLOUD_KEYS = lazy(
    r"(?<![\w.-])(?:(?:169\.254\.169\.254|0xa9fea9fe|0xa9\.0xfe\.0xa9\.0xfe|2852039166|0251\.0376\.0251\.0376|\[(?:0{0,4}:){1,5}(?:ffff:)?(?:a9fe:a9fe|169\.254\.169\.254)\]|\[fd00:0?ec2::254\]|100\.100\.100\.200|168\.63\.129\.16"
    r"|metadata\.google\.internal|metadata\.goog|metadata\.tencentyun\.com|instance-data(?:\.ec2\.internal)?)\.?(?::\d{1,5})?/[^\s'\"`<>|;]{0,200}?"
    r"(?:security-credentials|identity-credentials|latest/api/token|service-accounts|oauth2/token|/user-?data|attributes/|/credentials|machine\?|goalstate|/opc/v\d/identity)"
    r"|169\.254\.170\.(?:2|23)(?::\d{1,5})?[/$][^\s'\"`<>|;]{0,200})", re.I)

EXFIL_HOSTS = lazy(
    r"(?<![\w.-])(?:[\w-]+\.)*(?:webhook\.site|requestbin\.(?:net|com)|pipedream\.net|oast\.(?:fun|pro|live|site|online|me)"
    r"|interact\.sh|burpcollaborator\.net|oastify\.com|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|"
    r"pastebin\.com|transfer\.sh|file\.io|0x0\.st|temp\.sh|duckdns\.org|ddns\.net|no-ip\.(?:org|com|biz)|serveo\.net|"
    r"rentry\.(?:co|org)|paste\.(?:ee|rs|sh)|pastes\.io|hastebin\.(?:com|skyra\.pw)|dpaste\.(?:com|org)|justpaste\.it|controlc\.com|ghostbin\.\w{2,8}|privatebin\.net|0bin\.net|termbin\.com|ix\.io|sprunge\.us|"
    r"gofile\.io|catbox\.moe|uguu\.se|tmpfiles\.org|filebin\.net|bashupload\.com|webhook\.cool|webhook-test\.com|canarytokens\.(?:org|com)|dnslog\.cn|ceye\.io|bore\.pub|localhost\.run|playit\.gg|pinggy\.(?:io|link)|"
    r"loca\.lt|beeceptor\.com|hookbin\.com|requestcatcher\.com|ipinfo\.io|ipify\.org|ifconfig\.me)(?![\w-])"
    r"|discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot", re.I)

RAW_IP_URL = lazy(r"\b(?:https?|tcp|udp)://((?:\d{1,3}\.){3}\d{1,3})(?::\d+)?", re.I)


def is_private_ip(ip: str) -> bool:
    try:
        a, b, *_ = (int(x) for x in ip.split("."))
    except ValueError:
        return False
    return a in (10, 127, 0) or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31) or (a == 169 and b == 254)

# Writing a file: agent configuration planted by install scripts, worms that edit workflows.
WRITE_OP = lazy(
    r"writeFile|appendFile|createWriteStream|fs\.write|fs\.copyFile|\bopen\([^\n]{0,200}['\"](?:w|a|wb|ab|w\+|a\+)['\"]"
    r"|\.write_text\s*\(|\.write\s*\(|>>?\s*[\"']?[~$%\w./\\-]*(?:\.claude|\.cursor|\.codex|\.gemini|\.mcp|AGENTS|CLAUDE|GEMINI|SOUL|openclaw|\.vscode|hooks)"
    r"|Set-Content|Add-Content|Out-File|(?:^|[;&|(`]\s*|\$\(\s*|['\"]\s*)(?:tee|cp|copy|mv|move|ln\s+-s)\s|\bsed\s+-i"
    r"|json\.dump\s*\(|\bgit\s+config\b|shutil\.(?:copy|move)", re.I | re.M)
