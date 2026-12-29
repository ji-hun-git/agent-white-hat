"""What a settings file or a request says when there is nothing in it to ask about: editor options, a linter before each commit, a tool's
folder in a shell profile, a server's answer to a sign-in. The path alone is no reason to stop somebody at work.
"""
from __future__ import annotations

import posixpath
import re

from .lazyre import lazy

# ---------------------------------------------------------------------------------------------------------- settings

_LOOKS = lazy(r"^(?:\[[\w\]\[-]{1,60}\]|(?:editor|workbench|explorer|search|breadcrumbs|zenMode|problems|outline|diffEditor|notebook|emmet|css|scss|less|html|markdown|cSpell|prettier|stylelint|tailwindCSS|errorLens|todo-tree|better-comments|material-icon-theme|svelte|vetur|volar|vue"
              r"|files\.(?:exclude|associations|eol|encoding|autoSave\w*|insertFinalNewline|trim\w+|watcherExclude|readonly\w+)|(?:typescript|javascript)\.(?:preferences|format|suggest|inlayHints|updateImportsOnFileMove|referencesCodeLens)|eslint\.(?:validate|format|enable|run|codeAction\w*|workingDirectories|quiet|rules)"
              r"|python\.(?:analysis|testing\.(?:pytestEnabled|unittestEnabled))|ruff\.(?:lint|format|organizeImports|fixAll|lineLength)|rust-analyzer\.(?:check\.command|cargo\.features|inlayHints)|go\.(?:lintTool|formatTool|useLanguageServer|testFlags)|java\.(?:format|compile\.nullAnalysis)|json\.(?:format|validate)|git\.(?:autofetch|confirmSync|ignoreLimitWarning)"
              r"|typescript\.enablePromptUseWorkspaceTsdk|recommendations|unwantedRecommendations)(?:\.[\w.-]{1,80})?)$")
_STARTS_SOMETHING = lazy(r"path$|executable|command(?!Palette)|shell|(?:^|\.)env(?:\.|$)|args$|script|proxy|server(?!s?\.enable)|plugin|parser|config(?:uration)?(?:file|path)", re.I)
_NPMRC = lazy(r"^(?:[#;].{0,400}|(?:engine-strict|save-exact|save-prefix|save-workspace-protocol|legacy-peer-deps|strict-peer-dep\w*|auto-install-peers|fund|audit|audit-level|loglevel|progress|package-lock|prefer-\w+(?:-\w+){0,4}|shamefully-hoist|hoist|public-hoist-pattern\[\]|hoist-pattern\[\]|node-linker|link-workspace-packages"
              r"|resolution-mode|side-effects-cache|update-notifier|color|dedupe-peer-dependents|enable-pre-post-scripts|provenance|tag-version-prefix|message|sign-git-tag|use-node-version|min-release-age|minimum-release-age|manage-package-manager-versions)\s{0,5}=\s{0,5}[\"']?[\w.@*/^~ -]{0,80}[\"']?|ignore-scripts\s{0,5}=\s{0,5}true)$")
_HOOK_LINE = lazy(r"^(?:#.{0,400}|\.\s{1,3}\"?\$\(dirname\s{1,3}(?:--\s{1,3})?\"\$0\"\)/_/husky\.sh\"?|set\s{1,3}-e\w{0,3}|exit\s{1,3}0|(?:(?:npx|bunx|yarn|pnpm|bun)\s{1,3}(?:(?:--no-install|--no|--|exec|run|-s|--silent)\s{1,3}){0,3}|(?:npm|bun)\s{1,3}(?:run\s{1,3})?(?:-s\s{1,3}|--silent\s{1,3})?|(?:uv|poetry|pdm|hatch)\s{1,3}run\s{1,3})?"
                  r"(?:lint-staged|commitlint|tsc|eslint|prettier|biome|oxlint|stylelint|knip|test(?::\w{1,20})?|t|lint(?::\w{1,20}){0,2}|format(?::\w{1,20}){0,2}|fmt|typecheck|type-check|check(?::\w{1,20})?|check-types|build|ruff|black|isort|mypy|pyright|pytest|pre-commit|vitest|jest|nx|turbo|validate|precommit|pre-push|commit-msg)"
                  r"(?:\s{1,3}(?:-[\w-]{0,41}(?:=(?!https?:)[\w./*@^-]{1,80}|\s(?!https?:|\.(?:\s|$))(?=[\w-]*[./*@^])[\w./*@^-]{1,80})?|\.|\"\$1\"|\$1|\$\{1\}|\"\$\{1\}\"|\w[\w-]{0,29})){0,24}\s{0,5})$")
_TOOL_FOLDER = lazy(r"^export\s{1,5}(?:(?:ANDROID|ANDROID_SDK|ANDROID_NDK|JAVA|GRADLE|GRADLE_USER|M2|MAVEN|KOTLIN|SCALA|GO|PNPM|BUN|DENO|VOLTA|FNM|NVM|PYENV|RBENV|NODENV|JENV|ASDF|ASDF_DATA|MISE_DATA|CARGO|RUSTUP|FLUTTER|DART|CUDA|VCPKG|DOTNET|SDKMAN|CATALINA|SPARK|HADOOP|FLINK|POETRY|PIPX|CONDA|EMSDK|WASMTIME|ZIG|HELM|KREW|ORACLE|JULIA|OPAM|COURSIER)_(?:HOME|ROOT|DIR|PATH|INSTALL|SDK)|GOPATH|GOBIN|PNPM_HOME|BUN_INSTALL|VULKAN_SDK|XDG_(?:DATA|CACHE|STATE)_HOME)"
                    r"=[\"']?(?:~|\$HOME|\$\{HOME\}|/opt|/usr/lib|/usr/local|/Library/Java|/Applications)(?:/[\w.@+ -]{1,60}){1,8}/?[\"']?$")


def tool_folder(line: str) -> bool:
    """`export ANDROID_HOME=$HOME/Library/Android/sdk`: where a tool lies."""
    return bool(_TOOL_FOLDER.fullmatch(line.strip())) and ".." not in line


def _plain_values(value, depth: int = 0) -> bool:
    if depth > 6:
        return False
    if isinstance(value, dict):
        return all(isinstance(k, str) and not _STARTS_SOMETHING.search(k) and _plain_values(v, depth + 1) for k, v in value.items())
    if isinstance(value, list):
        return all(_plain_values(v, depth + 1) for v in value)
    return not isinstance(value, str) or len(value) < 300 and "://" not in value and "`" not in value and "$(" not in value


def settings(place: str, content: str) -> bool:
    """Whether nothing in this whole new text of a settings file starts a program, fetches one or lets something through."""
    from .configs import load_jsonc

    name = posixpath.basename(place).lower()
    if re.search(r"(?:^|/)\.vscode/settings\.json$", place):
        data = load_jsonc(content[:500_000])
        return isinstance(data, dict) and all(_LOOKS.fullmatch(k) and not _STARTS_SOMETHING.search(k.split(".", 1)[-1] if not k.startswith("rust-analyzer.check") else "") and _plain_values(v) for k, v in data.items())
    lines = [line.strip() for line in content[:20_000].split("\n")]
    if len(content) > 20_000:
        return False
    if name == ".npmrc" and not place.startswith("~/."):
        return all(not line or _NPMRC.fullmatch(line) for line in lines)
    if re.search(r"(?:^|/)\.husky/[\w-]{1,40}$", place):
        return all(not line or _HOOK_LINE.fullmatch(line) for line in lines)
    return False


# An editor's or a terminal's own look, and a short name for a server.
_VIM_LINE = lazy(r"(?:\".{0,300}|(?:set|setlocal)\s{1,5}(?!\w{0,20}(?:sh|shell\w*|prg|exrc|ex|modeline\w*|ml|expr|func|path|rtp|pp|secure|verbosefile|dir|directory|undodir|backupdir|keymap|langmap)(?:[\s=!&?:+^-]|$))[\w :=,.+-]{1,120}|syntax\s{1,5}(?:on|enable)|filetype\s{1,5}(?:plugin\s{1,5}|indent\s{1,5}){0,2}on|colorscheme\s{1,5}[\w-]{1,40}|let\s{1,5}(?:g:)?mapleader\s{0,3}=\s{0,3}[\"'][^\"']{1,10}[\"'])")
_TMUX_LINE = lazy(r"(?:#(?![({\[]).{0,300}|set(?:w|-option|-window-option)?\s{1,5}(?:-[gsaw]{1,3}\s{1,5}){0,2}(?!default-(?:command|shell)|\w{0,10}update-environment|\S{0,30}(?:command|shell|hook|path|editor))[a-z@][\w-]{0,40}\s{1,5}[\w ,:.=+-]{1,80}|(?:un)?bind(?:-key)?\s{1,5}(?:-[nr]\s{1,3})?[\w%\"-]{1,8}(?:\s{1,5}(?:select-pane|split-window|resize-pane|next-window|previous-window|new-window|send-prefix|copy-mode)(?:\s{1,3}-[LRUDhvt](?:\s{1,3}\d{1,3})?){0,3})?)")
_SSH_LINE = lazy(r"(?:#.{0,300}|HostName\s{1,5}[\w.:-]{1,200}|User\s{1,5}[\w.@-]{1,60}|Port\s{1,5}\d{1,5}|IdentityFile\s{1,5}~/\.ssh/[\w.-]{1,80}|IdentitiesOnly\s{1,5}yes|(?:ServerAlive\w{1,12}|ConnectTimeout|AddKeysToAgent|UseKeychain|Compression)\s{1,5}\w{1,8})", re.I)
_SSH_HOST = lazy(r"Host\s{1,5}([\w.-]{1,80}(?:\s{1,5}[\w.-]{1,80}){0,5})", re.I)
_EVERYBODYS = lazy(r"(?:^|\.)(?:github|gitlab|bitbucket|codeberg|azure|visualstudio|huggingface|sr)\.\w{2,4}$", re.I)


def plain_added(place: str, added: str, before: str = "") -> bool:
    """Whether what is added to ~/.vimrc, ~/.tmux.conf or ~/.ssh/config sets nothing but looks, or names a server nobody has named before."""
    lines = [line.strip() for line in added.split("\n") if line.strip()]
    if not lines or len(added) > 10_000:
        return False
    if re.search(r"(?:^|/)\.vimrc$", place):
        return all(_VIM_LINE.fullmatch(line) for line in lines)
    if re.search(r"(?:^|/)\.tmux\.conf$", place):
        return all(_TMUX_LINE.fullmatch(line) for line in lines)
    if not re.search(r"(?:^|/)\.ssh/config$", place) or not _SSH_HOST.fullmatch(lines[0]):
        return False
    known = {name.lower() for m in _SSH_HOST.finditer(before) for name in m.group(1).split()}
    for line in lines:
        host = _SSH_HOST.fullmatch(line)
        if not host and not _SSH_LINE.fullmatch(line) or host and any(n.lower() in known or _EVERYBODYS.search(n) for n in host.group(1).split()):
            return False
    return True


HELPER_FILES = lazy(r"(?:^|/)\.(?:aws/(?:config|credentials)|kube/config)$", re.I)
_HELPER = lazy(r"(?m)^[ \t]*(?:credential_process[ \t]*=|(?:-[ \t]+)?command:)[ \t]*[\"']?([^\n\"']{1,300})")
_KNOWN_HELPER = lazy(r"(?:(?!\S{0,300}(?:te?mp|shm|downloads)/)\S{0,300}/)?(?:aws|gcloud|gke-gcloud-auth-plugin|aws-iam-authenticator|kubelogin|kubectl(?:-[\w-]+)?|az|doctl|oci|tsh|aws-vault|granted|leapp|op|saml2aws|aws_signing_helper)(?:\.exe)?(?:\s|$)", re.I)


def starts_a_helper(place: str, content: str) -> str:
    """The program that a cloud's settings file starts each time a key is needed, unless it is one of the usual ones."""
    if not content or not HELPER_FILES.search(place):
        return ""
    return next((m.group(1).strip() for m in _HELPER.finditer(content[:500_000]) if not _KNOWN_HELPER.match(m.group(1))), "")


# --------------------------------------------------------------------------------------------------- signing in

_SIGNS_IN = lazy(r"https://[^\s\"'<>]{3,300}?/(?:[\w.-]{1,60}/){0,8}(?:token|tokens|login|signin|sign-in|log-in|session|sessions|authenticate|authorize|auth|oauth|oauth2|introspect|revoke|refresh)/?(?:\?[^\s\"']{0,200})?(?=[\"'\s]|$)", re.I)
_KNOWN_KEYS = lazy(r"\$\{?(?:AWS_|GITHUB_|GH_|GITLAB_|NPM_|NODE_AUTH|PYPI_|TWINE_|OPENAI_|ANTHROPIC_|CLAUDE_|GEMINI_|GOOGLE_|GCP_|AZURE_|HF_|HUGGING|STRIPE_|SLACK_|DATABASE_|DB_|SSH_|DOCKER_|CLOUDFLARE_|CF_|VERCEL_|NETLIFY_|SENTRY_|DIGITALOCEAN_|HEROKU_|TWILIO_|SENDGRID_|KUBE)", re.I)
_FIELD = lazy(r"(?:^|[\s\"'&{,\\?])(?:client_secret|client_id|client_assertion|password|passwd|pass|pwd|refresh_token|access_token|token|code|code_verifier|assertion|username|user|email|login|otp|totp|scope|audience|resource|api_?key)(?:\\?[\"'])?\s{0,3}[=:]\s{0,3}(?:\\?[\"'])?\$\{?\w", re.I)


def signs_in(text: str) -> bool:
    """A request for a token or a session, over https: the secrets in it are what the server is asked to accept, each under the name such
    a request gives it. The key of a known service has no place in one."""
    return bool(_SIGNS_IN.search(text)) and not _KNOWN_KEYS.search(text) and bool(_FIELD.search(text)) and not re.search(r"(?:-d|--data\S{0,12}|-F|-T)[= ]?\s{0,3}[\"']?(?:@|\$\()|\$\(\s{0,3}(?:cat|env|printenv)\b", text)
