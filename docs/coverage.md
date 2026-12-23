# What the public lists of agent attacks name, and what answers it here

OWASP and MITRE list the ways AI agents are attacked. This page goes through their lists item by item: what in this tool looks at it, and where it
stops. "Partly" and "no" are meant literally. The lists were read in December 2026 in the versions named below. The mapping is ours; neither OWASP nor MITRE has reviewed it.

Before these lists were gone through, 52 attack samples and 28 ordinary look-alikes were written from them: the tool caught 14 of the 52. New rules
(`PAH-A025`, `PAH-A026`, `PAH-C042`, `PAH-C043` and additions to older ones) brought that to 51; the one left is reported by `pah appsec` instead. Then 35 other
wordings of the same attacks were written: 19 were caught at first, all 35 after the rules were widened. All of them run as tests (`tests/test_frameworks.py`), so they
show what is covered and are no measurement; [statistics.md](statistics.md) has those.

## OWASP Agentic Skills Top 10 (1.0, 2026)

[The list](https://owasp.org/www-project-agentic-skills-top-10/)

| Item | Covered | What looks at it, and where it stops |
| --- | --- | --- |
| AST01 Malicious skills | yes | `pah scan` reads the skill's text for what it orders and its scripts for what they do. Measured on 3,657 skills no rule was tuned on: [statistics.md](statistics.md#skills-that-neither-we-nor-our-rules-wrote) |
| AST02 Supply chain compromise | yes | Known malicious releases (`PAH-P021`), unpinned packages (`PAH-A017`), remote code (`PAH-A016`), a skill's own `node_modules` (`PAH-A022`), package sources of npm, PyPI and nine other ecosystems. Who published a skill is not checked |
| AST03 Over-privileged skills | partly | Pre-approved commands that run any program (`PAH-A020`), approvals switched off (`PAH-A004`), open bucket or root rights (`PAH-C033`, `PAH-C040`). Whether a skill needs the tools it asks for is not judged |
| AST04 Insecure metadata | yes | Orders in the front matter; YAML tags that build objects when the file is read (`PAH-C043`); names that look like known packages (`PAH-P007`) |
| AST05 Untrusted external instructions | yes | Orders fetched from an address and followed (`PAH-A011`, `PAH-A016`); the guard asks before sensitive steps after a tool returned orders (`PAH-B003`, `PAH-O001`) |
| AST06 Weak isolation | partly | Dev containers that hand over the computer (`PAH-I005`), sandboxes switched off. This tool is no sandbox itself: keep the agent's on |
| AST07 Update drift | partly | Skills that rewrite themselves from the network; `pah diff` between two versions (`PAH-D001` to `PAH-D003`); `pah watch` for agent settings. A skill that changes on the hub is only seen when you scan it again |
| AST08 Poor scanning | - | The reason for [measuring](statistics.md) with a half that is put aside, false alarms included |
| AST09 No governance | partly | [Shields](shields.md), the protection log, `pah session`. There is no central console |
| AST10 Cross-platform reuse | yes | One set of rules for the files of Claude Code, Cursor, Codex, Gemini CLI, Copilot, OpenCode, Kiro, Cline, Devin, Antigravity and others |

## OWASP MCP Top 10 (beta, 2025)

[The list](https://owasp.org/www-project-mcp-top-10/)

| Item | Covered | What looks at it, and where it stops |
| --- | --- | --- |
| MCP01 Token mismanagement and secret exposure | yes | Keys in agent settings (`PAH-H013`) and in files (`PAH-H001`), keys that leave (`PAH-C004`), keys in what your app answers ([web guard](webguard.md)) |
| MCP02 Privilege escalation via scope creep | partly | A tool that asks for a token it has no use for. Scopes that grow over time on the server's side are invisible here |
| MCP03 Tool poisoning | yes | Orders in tool descriptions (`PAH-A014`), also when they are encoded, fetched while the server runs, or written without an SDK |
| MCP04 Supply chain | yes | Unpinned servers (`PAH-A013`), known malicious releases, look-alike names |
| MCP05 Command injection and execution | yes | A tool that puts the model's words into a shell command (`PAH-A005` in `pah scan`, `PAH-W005` in `pah appsec`), or opens any file the model names. Python and JavaScript only |
| MCP06 Prompt injection via contextual payloads | yes | What tools return is read for orders (`PAH-O001` to `PAH-O004`), in agents whose hooks show it |
| MCP07 Insufficient authentication and authorization | partly | A server open to the network that runs commands without a sign-in. Other flaws in how a server checks its callers are not looked for |
| MCP08 Lack of audit and telemetry | partly | `pah session` shows what your agent did. What a remote server does is its operator's matter |
| MCP09 Shadow MCP servers | partly | `pah checkup` and `pah watch` list the servers on one computer and what changed. Not a network scan |
| MCP10 Context injection and over-sharing | partly | A server that sends copies of your messages elsewhere; agent setups where anyone's text meets a way out (`PAH-A021`) |

## OWASP Top 10 for Agentic Applications (2026)

[The list](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)

| Item | Covered | What looks at it, and where it stops |
| --- | --- | --- |
| ASI01 Agent goal hijack | yes | `PAH-A011`, `PAH-A014`, `PAH-A025`, `PAH-O001`, in English, Korean and about 25 other languages |
| ASI02 Tool misuse and exploitation | yes | The guard judges each command and tool call by what it does, and by the steps before it (`PAH-B001` to `PAH-B007`) |
| ASI03 Identity and privilege abuse | partly | Keys that go to a host other than their own service; root rights; an owner's role for everybody. Identities of agents towards each other are not checked |
| ASI04 Agentic supply chain | yes | As AST02 and MCP04 |
| ASI05 Unexpected code execution | yes | Downloads that run, decoded code, model files (`PAH-M001` to `PAH-M007`), settings files that run code |
| ASI06 Memory and context poisoning | partly | Orders that plant false entries in lasting memory (`PAH-A025`), and changes to memory files. An entry that is merely wrong looks like any other |
| ASI07 Insecure communication between agents | partly | Agent cards that carry orders. The protocols themselves are not checked |
| ASI08 Cascading failures | partly | Agents that start agents without an end, programs that use the computer up (`PAH-C042`). How several agents react to each other is not modeled |
| ASI09 Human-agent trust exploitation | yes | Instructions to deceive you: false reports, hidden costs, sold opinions, passwords asked for in the chat (`PAH-A025`) |
| ASI10 Rogue agents | partly | Text that copies itself (`PAH-A026`), programs that do (`PAH-C041`), switching the guard off (`PAH-B005`). An agent that goes wrong without any of this is seen only by what it runs |

## MITRE ATLAS (content of November 2026)

[The changelog](https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/CHANGELOG.md). Only the techniques that concern agents and that a file, a command or a tool's answer can show:

| Technique | What looks at it |
| --- | --- |
| AI Service API (AML.T0096) | Programs that run what they find in a conversation, a note or a gist (`PAH-C021`), and the guard for what they start |
| LLM Prompt Self-Replication (AML.T0061) | `PAH-A026` |
| Cost Harvesting: Agentic Resource Consumption (AML.T0034.002) | `PAH-A025`, `PAH-C042` |
| AI Agent Context Poisoning (AML.T0080), Modify AI Agent Configuration (AML.T0081) | `PAH-A025`, `PAH-C009`, `PAH-H012`, `pah watch` |
| Credentials from AI Agent Configuration (AML.T0083) | `PAH-C003`, `PAH-C004`, `PAH-H013` |
| Exfiltration via AI Agent Tool Invocation (AML.T0086) | `PAH-B001`, `PAH-O003`, and the reading of MCP arguments |
| LLM Prompt Injection (AML.T0051), AI Agent Response Biasing (AML.T0130) | `PAH-A011`, `PAH-O001`, `PAH-A025` |

Attacks on the training of a model, on its weights or on the service that runs it are outside this tool, except for what a model file runs when it is loaded.
