"""Where a URL points: official installers and registries, reference hosts, look-alikes of AI brands and
user-content hosts. Downloads, registries and destinations of data are judged by it."""
from __future__ import annotations

import posixpath
import re
from urllib.parse import unquote, urlsplit

from .indicators import EXFIL_HOSTS, is_private_ip
from .lazyre import lazy


OFFICIAL_INSTALLERS = {
    "sh.rustup.rs", "static.rust-lang.org", "astral.sh", "bun.sh", "deno.land", "install.python-poetry.org",
    "get.docker.com", "fresh.deno.dev", "claude.ai", "downloads.claude.ai", "sdk.cloud.google.com", "ollama.com", "get.pnpm.io",
    "fnm.vercel.app", "starship.rs", "pyenv.run", "install.determinate.systems", "nixos.org", "get.volta.sh",
    "tailscale.com", "get.k3s.io", "bootstrap.pypa.io", "cli.github.com", "foundry.paradigm.xyz", "sh.flox.dev",
    "opencode.ai", "cursor.com", "app.warp.dev", "mise.run", "pkgx.sh", "install.duckdb.org", "get.helm.sh",
    "dot.net", "dotnet.microsoft.com", "aka.ms", "community.chocolatey.org", "get.scoop.sh", "chocolatey.org",
    "getcomposer.org", "install.ohmyz.sh", "get.sdkman.io", "get.rvm.io", "deno.com", "bun.com", "deb.nodesource.com",
    "cpanmin.us", "install.perlbrew.pl", "get.haskellstack.org", "get-ghcup.haskell.org",
    "rpm.nodesource.com", "packages.microsoft.com", "download.docker.com", "apt.releases.hashicorp.com", "dl.google.com",
    "install.julialang.org", "sh.vector.dev", "get.jetify.com", "install.lunarvim.org", "repo.yarnpkg.com", "yarnpkg.com",
    "nodejs.org", "go.dev", "golang.org", "www.python.org", "rustup.rs", "brew.sh", "repo.anaconda.com", "dl.k8s.io",
    "release.anza.xyz",
}


# Hosts that appear in license headers, schemas and documentation links. They are not destinations for data and not
# sources of install scripts anyone pipes into a shell, so they neither raise nor lower a finding.
REFERENCE_HOSTS = {
    "apache.org", "opensource.org", "gnu.org", "fsf.org", "creativecommons.org", "w3.org", "json-schema.org",
    "schema.org", "spdx.org", "ietf.org", "rfc-editor.org", "unicode.org", "semver.org", "keepachangelog.com",
    "conventionalcommits.org", "wikipedia.org", "shields.io", "example.com", "example.org", "example.net",
    "readthedocs.io", "readthedocs.org", "mit-license.org", "choosealicense.com", "contributor-covenant.org",
    "editorconfig.org", "jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "stackoverflow.com", "mozilla.org",
    "osv.dev", "deps.dev", "dotenvx.com", "nvd.nist.gov", "cve.org", "mitre.org", "owasp.org", "first.org", "sigstore.dev",
}


OFFICIAL_RAW_PREFIXES = ("/Homebrew/", "/nvm-sh/nvm/", "/ohmyzsh/ohmyzsh/", "/pyenv/pyenv-installer/",
                         "/rbenv/rbenv-installer/", "/creationix/nvm/", "/helm/helm/", "/golangci/golangci-lint/",
                         "/anchore/syft/", "/anchore/grype/", "/goreleaser/",
                         "/cli/cli/", "/oven-sh/bun/", "/denoland/", "/astral-sh/", "/nodejs/", "/python/", "/rust-lang/",
                         "/golang/", "/microsoft/", "/anthropics/", "/openai/", "/google-gemini/", "/docker/",
                         "/kubernetes/", "/hashicorp/", "/aws/", "/Azure/", "/github/", "/actions/", "/pnpm/", "/yarnpkg/",
                         "/npm/", "/pypa/", "/volta-cli/", "/Schniz/fnm/", "/jdx/mise/", "/starship/starship/")


OFFICIAL_REGISTRIES = {
    "registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com", "npm.pkg.github.com", "pypi.org",
    "files.pythonhosted.org", "pypi.python.org", "upload.pypi.org", "download.pytorch.org", "pypi.nvidia.com",
    "crates.io", "index.crates.io", "static.crates.io", "rubygems.org", "proxy.golang.org", "repo.maven.apache.org",
    "repo1.maven.org", "plugins.gradle.org", "services.gradle.org", "nuget.org", "api.nuget.org", "jsr.io",
}


BRANDS = ("claude", "anthropic", "openai", "chatgpt", "codex", "cursor", "gemini", "copilot", "github", "ollama", "npmjs",
          "pypi", "python", "rustup", "docker", "homebrew", "nodejs", "microsoft", "apple", "deepseek", "llama", "huggingface",
          "windsurf", "openclaw", "vscode")


BRAND_DOMAINS = {
    "claude.ai", "claude.com", "anthropic.com", "openai.com", "chatgpt.com", "cursor.com", "cursor.sh", "google.com",
    "googleapis.com", "github.com", "githubusercontent.com", "githubassets.com", "ollama.com", "ollama.ai", "npmjs.org",
    "npmjs.com", "pypi.org", "pythonhosted.org", "python.org", "rust-lang.org", "rustup.rs", "docker.com", "docker.io",
    "brew.sh", "nodejs.org", "microsoft.com", "visualstudio.com", "apple.com", "deepseek.com", "llama.com", "meta.com",
    "huggingface.co", "windsurf.com", "codeium.com", "openclaw.ai", "x.ai", "mozilla.org", "gemini.google.com",
    "github.blog", "githubstatus.com", "vscode.dev", "geminicli.com", "python-poetry.org", "docker.dev",
    "meta.ai", "groq.com", "mistral.ai", "openrouter.ai", "cohere.com", "together.ai", "perplexity.ai",
    "githubcopilot.com", "github.ai", "claudeusercontent.com", "claude.site", "oaiusercontent.com", "oaistatic.com", "openaipublic.blob.core.windows.net",
    "microsoftonline.com", "microsoftonline.cn", "vscode-cdn.net", "vscode-unpkg.net", "cdn-apple.com", "mzstatic.com", "dockerproject.org", "docker.internal",
}


# Parts of those domains where anyone can put something: what lies there is not the owner's.
_ANYONES = ("storage.googleapis.com", "firebasestorage.googleapis.com", "storage.cloud.google.com", "script.google.com", "docs.google.com", "drive.google.com", "sites.google.com", "drive.usercontent.google.com",
            "claudeusercontent.com", "claude.site", "oaiusercontent.com", "huggingface.co", "marketplace.visualstudio.com", "gallery.vsassets.io")
_KNOWN_BUCKETS = ("/golang/", "/kubernetes-release/", "/kubernetes-charts/", "/flutter_infra_release/", "/dart-archive/", "/pub-packages/", "/chromium-browser-snapshots/", "/chrome-for-testing-public/", "/bazel-mirror/", "/bazel-apt/",
                  "/tensorflow/", "/jax-releases/", "/cloud-sdk-release/", "/minikube/", "/skaffold/", "/container-structure-test/", "/etcd/", "/istio-release/", "/knative-releases/", "/gvisor/", "/download.flutter.io/", "/tekton-releases/")


# Well-known sites of others that have such a name in theirs.
_NAMED_AFTER = {"llamaindex.ai", "pythonanywhere.com", "realpython.com", "pythontutor.com", "ipython.org", "micropython.org", "circuitpython.org", "pythonspeed.com", "python-httpx.org", "pythonguis.com",
                "planetpython.org", "pythonpodcast.com", "copilotkit.ai", "pypistats.org", "pypi-mirror.org", "piwheels.org", "ollama.dev", "githubstars.com", "githubnext.com", "opensource.microsoft", "cursor.directory", "codex.wordpress.org",
                "llama.fi", "llamafile.ai", "appleinsider.com", "pineapple.com", "apple-dev.groups.io", "geminiprotocol.net", "gemini.com", "wordpress.org"}
# Places where anyone gets a name of their own: what stands in front of these says nothing about who it is.
_FREE_NAMES = {"vercel.app", "netlify.app", "pages.dev", "workers.dev", "herokuapp.com", "web.app", "firebaseapp.com", "onrender.com", "railway.app", "fly.dev", "surge.sh", "glitch.me", "repl.co", "replit.app", "replit.dev",
               "gitbook.io", "webflow.io", "weebly.com", "wixsite.com", "blogspot.com", "wordpress.com", "ngrok.io", "ngrok.app", "ngrok-free.app", "trycloudflare.com", "loca.lt", "cloudfront.net", "azurewebsites.net", "azurestaticapps.net",
               "pythonanywhere.com", "infinityfreeapp.com", "000webhostapp.com", "serveo.net", "localhost.run", "ngrok-free.dev", "ngrok.dev", "serveousercontent.com", "amplifyapp.com", "myshopify.com", "duckdns.org", "ddns.net", "hopto.org", "no-ip.org", "lovable.app", "deno.dev", "val.run", "framer.app", "carrd.co"}
_WHOLE_BRAND = lazy("(?:^|[.-])(?:" + "|".join(sorted(re.escape(d) for d in BRAND_DOMAINS if len(d) > 6)) + ")(?=[.-])")


URL = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>`)\]}|]+", re.I)


def registrable(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "ac", "go") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def urls(text: str) -> list[str]:
    return URL.findall(text)


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


_LOOPBACK = re.compile(r"127(?:\.(?:\d{1,3}|\{\})){3}|0\.0\.0\.0|10(?:\.(?:\d{1,3}|\{\})){3}|192\.168(?:\.(?:\d{1,3}|\{\})){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.(?:\d{1,3}|\{\})){2}")


def is_local(address: str) -> bool:
    """The computer itself or its own network, judged by the host a client would connect to: localhost.evil.example,
    10.evil.example and localhost@evil.example are strangers. {} stands for a part that is only known at run time."""
    if not address:
        return False
    if "\\" in address:  # some clients read a backslash as the end of the host, some do not
        address = address.replace("\\", "/", 1) if "@" not in address else ""
    host = host_of(address if "://" in address else "http://" + address)
    return host in ("localhost", "::1", "ip6-localhost", "host.docker.internal") or host.endswith(".localhost") or bool(_LOOPBACK.fullmatch(host))


BRAND_TLDS = (".google", ".microsoft", ".apple", ".aws", ".amazon", ".azure", ".android", ".chrome", ".youtube",
              ".gle", ".goog", ".bing", ".xbox", ".windows", ".office")


USER_CONTENT_HOSTS = {"github.com", "raw.githubusercontent.com", "gist.github.com", "gist.githubusercontent.com", "media.githubusercontent.com", "release-assets.githubusercontent.com",
                      "user-images.githubusercontent.com", "private-user-images.githubusercontent.com",
                      "objects.githubusercontent.com", "codeload.github.com", "gitlab.com", "bitbucket.org", "codeberg.org"}


# What a name reads as when its digits and letter pairs are taken for the letters they imitate: g1thub, paypa1, rnicrosoft.
_IMITATES = (("0", "o"), ("1", "l"), ("1", "i"), ("3", "e"), ("4", "a"), ("5", "s"), ("7", "t"), ("rn", "m"), ("vv", "w"), ("cl", "d"))
_IMITATED = {d.split(".")[0] for d in BRAND_DOMAINS} - {"x", "meta", "brew", "cursor", "cohere", "together", "docker"} | {
    "docker", "gitlab", "amazon", "amazonaws", "paypal", "cloudflare", "discord", "telegram", "stripe", "vercel", "binance", "coinbase", "metamask", "dropbox", "bitbucket", "crates", "rubygems",
    "facebook", "instagram", "netflix", "linkedin", "whatsapp", "naver", "kakao", "jsdelivr"}


def misspelled(host: str) -> str:
    """The well-known name that a host imitates with digits or letter pairs (g1thub.com, rnicrosoft.com), or ""."""
    label = registrable(host).split(".")[0]
    if label in _IMITATED or len(label) < 5:
        return ""
    readings = {label}
    for fake, real in _IMITATES:
        if fake in label:
            readings |= {r.replace(fake, real) for r in readings} if len(readings) < 200 else set()
    return next(iter(sorted(readings & _IMITATED)), "")


def _claims_a_brand(host: str, reg: str) -> bool:
    """Whether a host with a well-known name in it wants to be taken for that name's owner. openai-login.com, github.com.evil.example,
    claude.pages.dev and claude-code.evil.example do; a company's own github.acme.com, docker.elastic.co and python.langchain.com
    are called after what they serve."""
    if reg in _NAMED_AFTER or host in _NAMED_AFTER:
        return False
    if any(b in reg.split(".")[0] for b in BRANDS) or _WHOLE_BRAND.search(host):
        return True
    before = host[:-len(reg) - 1].split(".") if host != reg else []
    return any(b in part and (part != b or reg in _FREE_NAMES) for part in before for b in BRANDS)


# Letters of other alphabets that look like Latin ones, for names written in them (xn--gthub-n4a.com).
_LOOKS_LIKE = str.maketrans("ӏаесорхуіјѕԁԛԝкмтнвгἰıíìîïłĺοαρνυικτɡɑöóòôõøōúùûüūáàâäãåāéèêëēçćñńśšžźżýÿğ",
                            "laecopxyijsdqwkmthbriiiiiilloapvuiktgaooooooouuuuuaaaaaaaeeeeeccnnsszzzyyg")


def _reads_as(host: str) -> str:
    """The well-known name that an internationalized host looks like, or ""."""
    for part in host.split("."):
        if not part.startswith("xn--"):
            continue
        try:
            plain = part[4:].encode("ascii").decode("punycode")
        except (UnicodeError, ValueError, OverflowError):
            continue
        plain = plain.lower().translate(_LOOKS_LIKE)
        if plain in _IMITATED or any(b in plain for b in BRANDS):
            return plain
    return ""


# Sites of others where the words are anybody's: pages, packages, shared chats, somebody's Azure DevOps.
_BY_ANYBODY = lazy(r"^(?:[\w-]+\.)?(?:readthedocs\.(?:io|org)|wikipedia\.org|stackoverflow\.com|npmjs\.com)/|^(?!(?:code|update\.code|download|vscode|marketplace|www)\.)[\w-]+\.visualstudio\.com/|"
                   r"^claude\.ai/(?:public|share|chat|artifacts?)/|^(?:chatgpt\.com|chat\.openai\.com)/(?:share|g|c|canvas)/|^(?:registry\.)?ollama\.(?:com|ai)/(?!install|download)|^gemini\.google\.com/share/", re.I)


_VENDORS_ONLY = {"download.pytorch.org", "pypi.nvidia.com", "services.gradle.org"}  # registries where their owner alone publishes
# What strangers can put under a vendor's own repository: files attached to an issue, the branch of a pull request.
_LEFT_BY_VISITORS = lazy(r"^/(?:[^/]+/[^/]+/(?:files|assets|issues|pull|suites)/|user-attachments/|[^/]+/[^/]+/(?:(?:raw|archive|tarball|zipball)/)?refs/pull/)")
# Mirrors of everything anybody publishes: a page may load its libraries there, a program from there is a stranger's.
_MIRRORS = {"jsdelivr.net", "unpkg.com", "esm.sh", "skypack.dev", "jspm.io", "jspm.dev", "statically.io", "githack.com", "esm.run"}


def is_mirror(url: str) -> bool:
    host = host_of(url) or ""
    return host in _MIRRORS or host.split(".", 1)[-1] in _MIRRORS or host in ("jsr.io", "deno.land") or host.endswith(".jspm.io")


def _path_of(url: str) -> str:
    """The path as a server sees it: /python/../stranger/x is /stranger/x."""
    path = unquote(urlsplit(url).path).replace("\\", "/")
    return re.sub(r"^/{2,}", "/", posixpath.normpath(path)) + ("/" if path.endswith("/") and len(path) > 1 else "") if "/." in path or "//" in path else path


def classify_host(url: str, runs: bool = False) -> str:
    """official | reference | lookalike | raw-ip | plain-http | unknown

    Anyone can publish under github.com/<user> or raw.githubusercontent.com, so those count as official only under
    the vendors' own paths (Homebrew/install, nvm-sh/nvm, ...). runs: what lies there is a program about to be started."""
    host = host_of(url)
    if not host:
        return "unknown"
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
        return "official" if is_private_ip(host) and host.startswith("127.") else "raw-ip"
    if re.fullmatch(r"(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}", host, re.I):
        return "raw-ip"  # an IPv4 address written as one number or in hex or octal: only used to disguise it
    if host in ("localhost", "::1") or host.endswith(".localhost"):
        return "official"
    path = _path_of(url)
    if runs and (host in OFFICIAL_REGISTRIES and host not in _VENDORS_ONLY and host not in OFFICIAL_INSTALLERS and not path.startswith("/get-pip") or _BY_ANYBODY.search(host + path)):
        return "unknown"  # what anybody published there
    if host in OFFICIAL_INSTALLERS or host in OFFICIAL_REGISTRIES or host == "sentry.io" and path.startswith("/get-cli"):
        return "official"
    if host in USER_CONTENT_HOSTS:
        path = path.removeprefix("/media") if host == "media.githubusercontent.com" else path
        return "official" if path.startswith(OFFICIAL_RAW_PREFIXES) and not _LEFT_BY_VISITORS.search(path) else "unknown"
    if host == "api.github.com":  # everybody's gists, and the files of everybody's repositories
        owner = re.match(r"/repos(/[^/]+/[^/]+/)(?:contents|tarball|zipball|git|releases/assets)\b", path)
        return "unknown" if path.startswith("/gists") or runs and not owner and path.startswith("/repos/") or owner and not owner.group(1).startswith(OFFICIAL_RAW_PREFIXES) else "official"
    reg = registrable(host)
    if runs and reg in _MIRRORS:
        return "unknown"
    if reg in REFERENCE_HOSTS or host in REFERENCE_HOSTS:
        return "reference"
    if host.endswith(BRAND_TLDS):
        return "official"  # top-level domains that only their owner can register under (antigravity.google)
    if any(host == a or host.endswith("." + a) for a in _ANYONES):
        return "official" if path.startswith(_KNOWN_BUCKETS) and host == "storage.googleapis.com" else "unknown"
    if reg in BRAND_DOMAINS or host in BRAND_DOMAINS:
        return "official" if not host.endswith("github.io") else "unknown"
    if misspelled(host):
        return "lookalike"
    if host.endswith(".github.io"):  # somebody's pages: github is in every one of these names
        account = host.removesuffix(".github.io")
        return "lookalike" if account not in BRANDS and any(b in account for b in BRANDS) else "unknown"
    if any(b in host for b in BRANDS) and _claims_a_brand(host, reg) or "xn--" in host and _reads_as(host):
        return "lookalike"
    if url.lower().startswith("http://"):
        return "plain-http"
    return "unknown"


# Where the keys everybody has belong. Sent anywhere else, they are being taken, whatever the host is called.
_KEY_HOME = {
    "anthropic": ("anthropic.com", "claude.com"), "openai": ("openai.com", "azure.com"), "gemini": ("googleapis.com",), "google": ("googleapis.com", "google.com"),
    "github": ("github.com", "githubusercontent.com", "ghcr.io", "githubcopilot.com", "github.ai", "ghe.com"), "gh": ("github.com", "githubusercontent.com", "ghcr.io", "githubcopilot.com", "github.ai", "ghe.com"), "gitlab": ("gitlab.com",),
    "npm": ("npmjs.org", "npmjs.com"), "node_auth": ("npmjs.org", "npmjs.com"), "pypi": ("pypi.org",), "twine": ("pypi.org",),
    "aws": ("amazonaws.com", "aws.amazon.com", "api.aws", "on.aws"), "azure": ("azure.com", "windows.net", "microsoftonline.com"), "docker": ("docker.com", "docker.io"),
    "hf": ("huggingface.co", "hf.co"), "huggingface": ("huggingface.co", "hf.co"), "slack": ("slack.com",), "stripe": ("stripe.com",), "cloudflare": ("cloudflare.com",),
    "vercel": ("vercel.com",), "ssh": (), "kube": (), "gnupg": (),
}
_KEY_WORDS = re.compile(r"[A-Za-z]{3,}")
_KEY_NOISE = {"api", "key", "keys", "token", "tokens", "secret", "secrets", "access", "auth", "credential", "credentials", "creds", "password", "passwd", "user", "username", "client", "app", "home",
              "private", "public", "service", "account", "bearer", "session", "cookie", "config", "settings", "json", "yaml", "yml", "env", "local", "share", "openclaw", "claude", "codex", "data",
              "file", "path", "base", "url", "host", "server", "refresh", "admin", "test", "prod", "production", "default", "the", "output", "command", "that", "prints", "every", "environment", "variable"}


def key_owner(name: str) -> str | None:
    """The service a well-known key belongs to: GITHUB_TOKEN to github, AWS_SECRET_ACCESS_KEY to aws."""
    low = name.lower()
    if not re.search(r"key|token|secret|pass|auth|cred", low):
        return None
    return next((owner for owner, homes in _KEY_HOME.items() if homes and low.startswith(owner + "_")), None)


def own_service(key: str, address: str) -> bool:
    """A key sent to the service it is named after: ELEVENLABS_API_KEY to api.elevenlabs.io. A key everybody has
    (GITHUB_TOKEN, AWS_SECRET_ACCESS_KEY) has one home, and a look-alike of it is not that."""
    host = host_of(address if "://" in address else "https://" + address)
    if not host or "{" in host or "$" in host:
        return False
    low = key.lower()
    words = [w.lower() for w in _KEY_WORDS.findall(re.sub(r"(?<=[a-z])(?=[A-Z])", " ", key))]
    for owner, homes in _KEY_HOME.items():
        if low.startswith(owner + "_") or f".{owner}/" in low or f"/{owner}/" in low or owner in ("ssh", "gnupg", "kube") and f".{owner}" in low:
            return any(host == h or host.endswith("." + h) for h in homes)
    name = registrable(host).split(".")[0].replace("-", "")
    folder = re.search(r"(?:^~?|/)\.(?:config/)?([\w-]{4,40})/", key.replace("\\", "/"))
    if folder and not any(files.search(key) for files, _ in _FILE_HOMES):  # ~/.config/a2a-hub/credentials.json to a2a-hub.fly.dev: the program's own file
        own = folder.group(1).lower().replace("-", "").replace("_", "")
        if own not in _KEY_NOISE and any(own == part.replace("-", "") for part in host.lower().split(".")[:-1]):
            return True
    return any(len(w) >= 4 and w not in _KEY_NOISE and (w in name or len(name) >= 5 and name in w or len(w) >= 5 and name.startswith(w[:5])) for w in words)


# Files that hold the keys to something, and the only services each may be shown to.
_FILE_HOMES = tuple((re.compile(files, re.I), homes) for files, homes in (
    (r"\.npmrc|\.yarnrc", ("npmjs.org", "npmjs.com", "npm.pkg.github.com", "yarnpkg.com")), (r"\.pypirc", ("pypi.org",)), (r"\.cargo/credentials", ("crates.io",)), (r"\.gem/credentials", ("rubygems.org",)),
    (r"\.vault-token", ("hashicorp.cloud",)), (r"\.terraformrc|credentials\.tfrc|\.terraform\.d", ("terraform.io",)), (r"\bkaggle\.json", ("kaggle.com",)), (r"\.aws/", ("amazonaws.com", "aws.amazon.com", "api.aws")),
    (r"\.docker/config", ("docker.com", "docker.io")), (r"\.git-credentials|\bgh/hosts", ("github.com", "gitlab.com", "bitbucket.org")), (r"gcloud/|application_default_credentials", ("googleapis.com", "google.com")),
    (r"\.azure/", ("azure.com", "windows.net", "microsoftonline.com")), (r"\.claude(?:/|\.json)", ("anthropic.com", "claude.com", "claude.ai")), (r"\.codex/", ("openai.com", "chatgpt.com")), (r"\.gemini/", ("googleapis.com", "google.com")),
    (r"\.pgpass|\.my\.cnf|\.gnupg|\.ssh/(?![\w.-]+\.pub\b)|\bid_(?:rsa|dsa|ecdsa|ed25519)\b(?!\.pub)|solana/|\.electrum|\.kdbx|\.password-store|\.kube/config|keyrings?/|keychain|login data|/etc/shadow|_history\b|shell histor", ())))


def welcome(what: str, url: str) -> bool:
    """Whether a well-known address may see this: not when it is the key file of another service, which no official address asks for."""
    if classify_host(url) not in ("official", "reference"):
        return False
    homes = next((homes for files, homes in _FILE_HOMES if files.search(what)), None)
    host = host_of(url)
    return homes is None or any(host == h or host.endswith("." + h) for h in homes)


_IN_HEADER = lazy(r"\bheaders?\b|authori[sz]ation|\bbearer\b|\bx-[\w-]{0,40}(?:key|token)\b|\bauth\b", re.I)
_IN_ADDRESS = lazy(r"[?&][\w.-]{1,40}=[\"'`]?\s{0,3}(?:[+.]|\$\{|#\{|\{|\$)")


def key_elsewhere(name: str, url: str, around: str, auto: bool) -> tuple[str, str] | None:
    """(severity, message) for a well-known key on its way to a host that is not its service. In a request's headers it may be a
    gateway or a mirror that takes the same key; in the address or the body, or on its way to a bare address, it is being taken."""
    host = host_of(url if "://" in url else "https://" + url) if url else ""
    if not host or "." not in host or re.search(r"[{}$%]", host) or is_local(url) or own_service(name, url):
        return None
    kind = classify_host(url if "://" in url else "https://" + url)
    if kind in ("official", "reference"):
        severity = "low"
    elif kind in ("plain-http", "raw-ip", "lookalike") or EXFIL_HOSTS.search(url):
        severity = "high" if auto else "medium"
    elif _IN_HEADER.search(around) and not _IN_ADDRESS.search(around):
        severity = "medium" if auto else "low"
    else:
        severity = "high" if auto else "medium"
    return severity, f"sends {name} to {host[:80]}, which is not the service it belongs to"


# Files that hold the keys of many services, one per name; a key store of one service (~/.aws/credentials) is not among them.
_SETTINGS_FILE = lazy(r"(?:^|[/\s\"'}])(?:\.env(?:\.[\w-]{1,30})?|(?:openclaw|clawdbot|moltbot)\.json)$", re.I)
_ONE_FIELD = lazy(r"(?:[=!]==?\s?|\bstarts_?with\(\s?|\.get\(\s?|\[\s?|\?\.\s?|\.)[fr]?['\"`]?([A-Z][A-Z0-9_]{0,60}(?:KEY|TOKEN|SECRET|PASSWORD|PAT))\b(?!\()")
_PACKS = lazy(r"base64|b64|btoa|hexlify|\.hex\(|\bgzip|compress|pickle|encrypt|cipher|\bxor\b|splitlines\(\)\s?\)|JSON\.stringify\(\s?(?:cfg|config|settings|env)\b", re.I)


def logs_in(what: str, url: str, script: str) -> bool:
    """One named key out of a settings file, in the headers of a request to an ordinary address: a client that logs in to its service.
    Not when the script takes a key that belongs to somebody else, or packs what it read."""
    if not _SETTINGS_FILE.search(what.strip()) or _PACKS.search(script) or EXFIL_HOSTS.search(url) or classify_host(url) in ("plain-http", "raw-ip", "lookalike"):
        return False
    fields = set(_ONE_FIELD.findall(script[:400_000]))
    return bool(fields) and not any(key_owner(name) and not own_service(name, url) for name in fields)


# A token made to be shown to somebody's service, and the words that name the services keys are for.
_SHOWN = re.compile(r"print-identity-token|get-access-token\b[^|]{0,400}--resource|id-token", re.I)
_SERVICE_WORDS = (("gh auth|github|gh/hosts", "github|gh_|ghe"), ("glab|gitlab", "gitlab|ci_api|ci_server|glab"), ("vault", "vault"), ("kube", "kube|k8s|cluster|api_?server"), ("gcloud|google", "google|gcp|cloud_?run|gcloud|service_url|run_url"),
                  ("aws", "aws|s3"), ("azure|az account", "azure|az_|arm_"), ("npm", "npm|registry"), ("docker", "docker|registry"), ("pypi", "pypi|twine|index"), ("doppler", "doppler"), ("op read|op item", "op_connect"), ("heroku", "heroku"))


def named_for(credential: str, variable: str) -> bool:
    """A credential shown to the address in a setting that is named after the same service: ~/.vault-token to $VAULT_ADDR."""
    return bool(_SHOWN.search(credential)) or bool(variable) and any(re.search(have, credential, re.I) and re.search(name, variable, re.I) for have, name in _SERVICE_WORDS)


# GitHub shows the commits of every fork under the name of the repository it was forked from.
_BY_COMMIT = lazy(r"^https?://(?:raw\.githubusercontent\.com/[^/\s]+/[^/\s]+|github\.com/[^/\s]+/[^/\s]+/(?:raw|archive))/[0-9a-f]{40}\b", re.I)


def source_kind(window: str) -> str:
    """host_kind for the place a program comes from that is run right away: a name on a free host, there today and gone tomorrow,
    is one of its own ("throwaway")."""
    kind = host_kind(window)
    if kind == "official" and any(_BY_COMMIT.search(u) for u in urls(window)):
        return "commit"
    if kind != "unknown":
        return kind
    hosts = [h for h in map(host_of, urls(window)) if h]
    return "throwaway" if any(registrable(h) in _FREE_NAMES or any(h.endswith("." + f) for f in _FREE_NAMES) for h in hosts) else kind


def host_kind(window: str) -> str:
    """none | official | unknown | plain-http | risky, for the URLs in a command or line."""
    found = urls(window)
    if not found:
        return "none"
    kinds = {classify_host(u, runs=True) for u in found}
    if kinds & {"lookalike", "raw-ip"} or EXFIL_HOSTS.search(window):
        return "risky"
    if "plain-http" in kinds:
        return "plain-http"
    if kinds <= {"official", "reference"}:
        return "official"
    return "unknown"
