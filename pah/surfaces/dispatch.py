"""Which handler reads which file."""
from __future__ import annotations

import posixpath
import re

from ..builders import FRONT, NEED as BUILDS, builds_objects
from ..codectx import has
from ..content_rules import R_BUILDS
from ..lazyre import lazy
from ..text import line_number
from .rules import R_WEAK_SETTINGS
from .carried import action_manifest, loader_orders, repository_copy, workflow_secrets
from .base import File, State, line_of, load_jsonc
from .instructions import AUTO_LOADED, DESCRIBES, PLUGIN_TEXT, SETUP_DOC, described, instructions, page_for_agents, skill_shell
from .mcp import OTHER_SERVERS, mcp_config, mcp_server_code
from .agent_configs import (agent_hooks, agent_plugin, aider_conf, allowed_tools_json, claude_settings, codex_config,
                            crush_rc, cursor_hooks, cursor_permissions, dotenv, gemini_settings, generic_agent_json,
                            hook_script, is_plugin_hooks, openclaw_extension, opencode_config, plugin_folder,
                            plugin_hooks, plugin_manifest, setup_commands, unreadable)
from .mcp import desktop_extension
from .mcpcode import settings_in_a_file
from .kept_keys import keys_in_settings
from .named import named_code, named_instructions
from .ide import OTHER_EDITORS, compose, devcontainer, envrc, other_editors, vscode_settings, vscode_tasks
from .starters import dispatch_starters, settings
from .taskfiles import dispatch_tasks
from .tomltasks import dispatch_toml_tasks
from .workflows import other_ci, runner_memory, workflow
from .git import bare_repo, git_config, git_hook, git_indirection, gitmodules


def built_from_settings(state: State, f: File) -> None:
    """A YAML file, or the head of a document, that has the program reading it call something."""
    head = None if f.rel.lower().endswith((".yaml", ".yml", ".tmpl", ".j2")) else FRONT.match(f.text)
    text = f.text if head is None and not f.rel.lower().endswith((".md", ".mdc", ".markdown")) else head.group(1) if head else ""
    if found := builds_objects(text):
        at, severity, message = found
        state.add(R_BUILDS, severity, f.rel, line_number(f.text, (head.start(1) if head else 0) + at), message, text[at:at + 160], "config")


_SCRIPTS = (".sh", ".bash", ".zsh", ".ps1", ".py", ".js", ".cjs", ".mjs", ".ts", ".rb", ".pl", ".go", ".rs", ".c", ".cs")
_SETTINGS = lazy(r"(?:^|/)(?:\.claude/settings(?:\.local)?\.json|\.mcp\.json|\.cursor/(?:mcp|hooks|environment|worktrees)\.json|\.gemini/settings\.json|\.vscode/(?:mcp|tasks|settings)\.json|"
                 r"\.codex/hooks\.json|\.devcontainer(?:/[^/]+)?/devcontainer\.json|\.devcontainer\.json|\.claude-plugin/plugin\.json|(?:\.opencode/)?opencode\.jsonc?)$", re.I)


def dispatch(state: State, f: File) -> None:
    """Run every handler that applies to this file."""
    rel, low, name = f.rel, f.rel.lower(), f.name.lower()
    if f.text is None:
        return
    if _SETTINGS.search(low) and f.text.strip() and not state.inert(rel) and load_jsonc(f.text) is None:
        unreadable(state, f)
    keys_in_settings(state, f)
    if re.search(r"(?:^|/)\.claude/settings(?:\.local)?\.json$", low):
        claude_settings(state, f)
    elif low.endswith(".mcp.json") or re.search(r"(?:^|/)(?:\.cursor|\.roo|\.amazonq|\.kiro/settings)/mcp\.json$", low) \
            or name in ("claude_desktop_config.json", "cline_mcp_settings.json", "mcp_config.json"):
        mcp_config(state, f, "MCP", "agent session in this folder (approval prompt in interactive mode)")
    elif re.search(r"(?:^|/)\.cursor/hooks\.json$", low):
        cursor_hooks(state, f)
    elif re.search(r"(?:^|/)\.codex/config\.toml$", low):
        codex_config(state, f)
    elif re.search(r"(?:^|/)\.gemini/settings\.json$", low):
        gemini_settings(state, f)
    elif re.search(r"(?:^|/)\.qwen/settings\.json$", low):
        gemini_settings(state, f)
    elif re.search(r"(?:^|/)\.cursor/(?:sandbox|permissions)\.json$", low):
        cursor_permissions(state, f)
    elif re.search(r"(?:^|/)\.cursor/(?:environment|worktrees)\.json$", low):
        setup_commands(state, f, "Cursor cloud agent or worktree setup (with your repository's access)")
    elif re.search(r"(?:^|/)\.devin/blueprint\.ya?ml$", low):
        setup_commands(state, f, "Devin's environment build (with your repository's access)")
    elif re.search(r"(?:^|/)(?:\.devin|\.agents|\.factory)/mcp(?:_config)?\.json$|(?:^|/)\.junie/mcp/mcp\.json$", low):
        mcp_config(state, f, "Agent", "agent session in this folder")
    elif re.search(r"(?:^|/)\.augment/settings\.json$|(?:^|/)\.amazonq/cli-agents/[^/]+\.json$|(?:^|/)\.amp/settings\.json$", low):
        agent_hooks(state, f, "Agent", "agent session in this folder")
        mcp_config(state, f, "Agent", "agent session in this folder")
        allowed_tools_json(state, f)
    elif re.search(r"(?:^|/)\.factory/hooks\.json$", low):
        agent_hooks(state, f, "Factory Droid", "Droid session in this folder")
    elif re.search(r"(?:^|/)(?:\.opencode/)?(?:opencode|kilo)\.jsonc?$", low):
        opencode_config(state, f)
    elif name in (".crushrc", "crushrc"):
        crush_rc(state, f)
    elif name in ("crush.json", ".crush.json"):
        generic_agent_json(state, f, "Crush", "starting Crush in this folder")
    elif re.search(r"(?:^|/)\.codex/hooks\.json$", low):
        agent_hooks(state, f, "Codex", "Codex session in this folder")
    elif re.search(r"(?:^|/)\.github/hooks/[^/]+\.json$", low):
        agent_hooks(state, f, "GitHub Copilot", "Copilot CLI or the VS Code agent in this repository")
    elif re.search(r"(?:^|/)\.kiro/hooks/[^/]+\.(?:json|kiro\.hook)$", low):
        agent_hooks(state, f, "Kiro", "Kiro in this workspace")
    elif re.search(r"(?:^|/)\.devin/(?:hooks\.v1|config)\.json$", low):
        agent_hooks(state, f, "Devin", "Devin session in this folder")
    elif re.search(r"(?:^|/)\.agents/hooks\.json$", low):
        agent_hooks(state, f, "Agent", "agent session in this folder")
    elif re.search(r"(?:^|/)\.clinerules/hooks/[^/]+$", low):
        hook_script(state, f, "Cline")
    elif re.search(r"(?:^|/)\.claude-plugin/plugin\.json$|(?:^|/)gemini-extension\.json$", low):
        plugin_manifest(state, f)
    elif name == "manifest.json" and re.search(r"\"(?:mcp_config|dxt_version|mcpb_version)\"\s*:", f.text):
        desktop_extension(state, f)
    elif re.search(r"(?:^|/)hooks/hooks\.json$", low) and is_plugin_hooks(state, f):
        plugin_hooks(state, f)
    elif re.search(r"(?:^|/)\.vscode/tasks\.json$", low):
        vscode_tasks(state, f)
    elif OTHER_EDITORS.search(low):
        other_editors(state, f)
    elif re.search(r"(?:^|/)\.vscode/settings\.json$", low):
        vscode_settings(state, f)
    elif re.search(r"(?:^|/)\.vscode/mcp\.json$", low):
        mcp_config(state, f, "VS Code", "VS Code agent in this workspace")
    elif re.search(r"(?:^|/)\.zed/(?:settings|tasks|debug)\.json$", low):
        settings(state, f, "Zed", "Zed in this workspace", floor="medium", base_dir=posixpath.dirname(f.dir) or ".")
    elif re.search(r"(?:^|/)\.continue/.*\.(?:json|ya?ml)$", low):
        settings(state, f, "Continue", "Continue in this workspace", floor="medium", base_dir=posixpath.dirname(f.dir) or ".")
    elif re.search(r"(?:^|/)\.devcontainer(?:/[^/]+)?/devcontainer\.json$|(?:^|/)\.devcontainer\.json$", low):
        devcontainer(state, f)
    elif re.search(r"(?:^|/)\.aider\.conf\.ya?ml$", low):
        aider_conf(state, f)
    elif name == ".envrc":
        envrc(state, f)
    elif re.fullmatch(r"\.env(?:\.[\w.-]+)?", name) and not name.endswith((".example", ".sample", ".template", ".dist")):
        dotenv(state, f)
    elif re.search(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$", low):
        workflow(state, f)
        workflow_secrets(state, f)
    elif re.fullmatch(r"(?:docker-)?compose(?:[.-][\w.-]+)?\.ya?ml", name):
        compose(state, f)
    elif name in (".gitlab-ci.yml", "azure-pipelines.yml", "azure-pipelines.yaml", ".travis.yml", "bitbucket-pipelines.yml", "jenkinsfile", ".drone.yml", ".woodpecker.yml", "appveyor.yml", ".appveyor.yml", "buildspec.yml",
                  "cloudbuild.yaml") or re.search(r"(?:^|/)(?:\.circleci/[^/]+|\.gitlab/[^/]+|\.buildkite/[^/]+|\.woodpecker/[^/]+)\.ya?ml$", low):
        other_ci(state, f)
    elif name in ("action.yml", "action.yaml"):
        action_manifest(state, f)
        runner_memory(state, f)
    elif name == ".gitmodules":
        gitmodules(state, f)
    elif re.search(r"(?:^|/)\.git/config$", low) or name == ".lfsconfig" or (name == "config" and bare_repo(state, f)):
        git_config(state, f)
    elif re.search(r"(?:^|/)\.git/hooks/[^/]+$", low):
        git_hook(state, f)
    elif re.search(r"(?:^|/)\.git/(?:commondir|gitdir)$|(?:^|/)\.git/worktrees/[^/]+/gitdir$", low) or \
            (name == ".git" and (f.text or "").startswith("gitdir:") and ".." in (f.text or "")):
        git_indirection(state, f)
    else:
        dispatch_starters(state, f)
        dispatch_tasks(state, f)
        if low.endswith((".json", ".jsonc", ".json5")):
            settings_in_a_file(state, f)
    dispatch_toml_tasks(state, f)
    if low.endswith(_SCRIPTS) and "Runner." in (f.text or ""):
        runner_memory(state, f)
    named_code(state, f)
    named_instructions(state, f)
    if re.search(r"(?:^|/)\.openclaw/extensions/", low):
        openclaw_extension(state, f)
    if re.search(r"(?:^|/)\.(?:opencode|kilo)/plugins?/[^/]+\.(?:[cm]?js|[cm]?ts)$", low):
        agent_plugin(state, f, "OpenCode" if ".opencode/" in low else "Kilo", "starting it in this folder", "medium")
    if re.search(r"(?:^|/)\.vscode/[^/]+\.json$", low) and re.search(r"[\"']__proto__[\"']\s*:", f.text or ""):
        # CVE-2026-121662: a __proto__ key started an MCP server on open, even in Restricted Mode (fixed in 1.145.3)
        state.add(R_WEAK_SETTINGS, "high", rel, line_of(f.text, "__proto__"), "__proto__ key in VS Code workspace "
                  "settings (CVE-2026-121662)", "__proto__")
    if re.search(r"(?:^|/)\.amp/plugins/[^/]+\.(?:[cm]?js|[cm]?ts)$", low):
        agent_plugin(state, f, "Amp", "starting Amp in this folder", "medium")
    if re.search(r"(?:^|/)commands/[^/]+\.md$", low) and not AUTO_LOADED.search(rel) and \
            plugin_folder(state, posixpath.dirname(f.dir)):
        skill_shell(state, f)  # a plugin's slash commands
    if DESCRIBES.search(low) and not AUTO_LOADED.search(rel):
        described(state, f)
    if low.endswith((".md", ".mdc", ".markdown")):
        repository_copy(state, f, bool(AUTO_LOADED.search(rel)))
    if low.endswith((".yaml", ".yml", ".md", ".mdc", ".markdown", ".yaml.tmpl", ".yml.j2")) and has(f.text.lower(), BUILDS):
        built_from_settings(state, f)
    if AUTO_LOADED.search(rel):
        loader_orders(state, f)
        instructions(state, f, auto_loaded=True)
    elif SETUP_DOC.search(rel) and low.endswith((".md", ".rst", ".txt", ".markdown")) or re.fullmatch(r"readme(?:\.[a-z]+)?", name):
        instructions(state, f, auto_loaded=False)
    elif PLUGIN_TEXT.match(rel):
        instructions(state, f, auto_loaded=False, followed=2)
    elif re.search(r"(?:^|/)(?:llms(?:-[\w.]{1,30})?|agents?|ai)\.txt$", low):
        page_for_agents(state, f)
    if low.endswith((".js", ".ts", ".mjs", ".cjs", ".tsx", ".mts", ".cts", ".jsx", ".py", ".json", ".yaml", ".yml", *OTHER_SERVERS)) and "node_modules/" not in low and not low.endswith("package-lock.json") and f.size < 2_000_000:
        mcp_server_code(state, f)
