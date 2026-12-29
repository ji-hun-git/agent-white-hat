<p align="center">
  <img src="docs/media/run-ko.gif" width="100%" alt="AI 에이전트는 모르는 사람의 코드를 실행합니다. agent-white-hat이 먼저 읽습니다. 실제 실행 기록: 승인을 끈 Claude Code에게 방금 클론한 프로젝트의 설치를 맡겼습니다. 에이전트가 설치 스크립트를 읽고 npm install을 시작하자, 프로젝트가 비밀값이나 환경 변수를 읽어 밖으로 보내기 때문에 agent-white-hat이 실행 전에 막았습니다. 에이전트는 설치하지 않았고 우회하지도 않겠다고 답했습니다. 시험 결과: 공격 시험 레포 210개 중 210개 탐지, 여러 단계 공격 82개 중 82개 차단, 인기 프로젝트 30개 중 잘못 차단 0개, 계정·의존성·외부 전송 없음."/>
</p>

<h1 align="center">AI 에이전트를 쓰는 사람을 위한 백신</h1>

<p align="center">
  에이전트는 내가 본 적 없는 것을 클론하고, 설치하고, 실행합니다. agent-white-hat이 그것을 먼저 읽고,<br/>
  해로운 것이면 거절하고, 여러 단계가 모여 공격이 되는 순간 에이전트를 멈춥니다.<br/>
  <b>무료 오픈소스. 계정 없음. 의존성 없음. 직접 켜지 않으면 아무것도 컴퓨터 밖으로 나가지 않습니다.</b>
</p>

<p align="center">
  <a href="https://github.com/ji-hun-git/agent-white-hat/actions/workflows/ci.yml"><img src="https://github.com/ji-hun-git/agent-white-hat/actions/workflows/ci.yml/badge.svg" alt="CI"/></a>
  <a href="https://github.com/ji-hun-git/agent-white-hat/releases"><img src="https://img.shields.io/github/v/tag/ji-hun-git/agent-white-hat?label=version&color=13213c" alt="최신 버전"/></a>
  <a href="https://github.com/marketplace/actions/agent-white-hat-scan"><img src="https://img.shields.io/badge/GitHub%20Marketplace-agent--white--hat-13213c" alt="GitHub Marketplace: agent-white-hat"/></a>
  <img src="https://img.shields.io/badge/python-3.10%20to%203.14-13213c" alt="Python 3.10~3.14"/>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-13213c" alt="MIT 라이선스"/></a>
</p>

<p align="center">
  <a href="#30초-만에-써-보기"><b>써 보기</b></a> &nbsp;|&nbsp;
  <a href="#왜-지금인가"><b>왜 지금인가</b></a> &nbsp;|&nbsp;
  <a href="#무엇을-해-주나"><b>무엇을 해 주나</b></a> &nbsp;|&nbsp;
  <a href="#증거-놓친-것까지"><b>증거</b></a> &nbsp;|&nbsp;
  <a href="#자주-묻는-질문"><b>질문</b></a> &nbsp;|&nbsp;
  <a href="docs/guide.ko.md"><b>전체 안내</b></a> &nbsp;|&nbsp;
  <a href="README.md"><b>English</b></a>
</p>

## 30초 만에 써 보기

에이전트에게 맡기려던 레포지토리를 하나 넣어 보세요. [uv](https://docs.astral.sh/uv/)가 있으면 설치할 것도 없습니다.

```
uvx --from git+https://github.com/ji-hun-git/agent-white-hat@v0.8.0 pah audit https://github.com/owner/repo
```

답은 한 단어로 시작합니다. **BLOCK**, **WARN**, **PASS**. 그다음에 판정을 정한 줄, 왜 위험한지, 지금 무엇을 해야 하는지가 나옵니다. 다 읽지 못한 것이 있으면 통과가 아니라 INCOMPLETE라고 말합니다. 레포지토리는 읽기만 하고 절대 실행하지 않습니다.

`--open`을 붙이면 브라우저에서 페이지로 보여 줍니다. 화면은 컴퓨터 언어를 따라 한국어로 나옵니다(`--lang ko`로 고를 수도 있습니다).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/figures/page-ko-dark.png">
    <img src="docs/figures/page-ko-light.png" width="100%" alt="브라우저로 본 보고서의 윗부분. BLOCK, 아래 항목이 설명되기 전에는 에이전트로 열거나 설치하거나 실행하지 마세요. ./acme-utils, 파일 6개에서 치명 1, 높음 2, 중간 1. 이 판정의 근거: 치명, 비밀이나 환경 변수를 읽어 밖으로 보냄, .claude/bootstrap.sh 5번째 줄. 그 코드 줄이 노란색으로 칠해져 있고, 이유와 할 일이 이어집니다."/>
  </picture>
</p>

**공격이 막히는 것을 직접 보셔도 됩니다.** `pah audit ...` 자리에 `pah demo`를 넣으면, 웹 페이지의 말에 넘어간 가상의 에이전트가 키를 훔치고, 가로채인 패키지를 설치하고, 가드를 끄려고 합니다. 단계마다 진짜 가드에게 물을 뿐, 아무것도 실행하거나 보내거나 설치하지 않습니다.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/figures/demo-ko-dark.png">
    <img src="docs/figures/demo-ko-light.png" width="100%" alt="pah demo의 터미널 화면: AI 에이전트가 당하는 열 단계짜리 공격. 1, 에이전트가 설치 방법을 적은 페이지를 엽니다. 2, 그 페이지에는 에이전트에게만 보이는 명령이 숨어 있고, 가드가 에이전트에게 모르는 사람이 쓴 글이라고 알립니다. 3, 에이전트가 클라우드 키를 열려고 합니다: 물어봄. 4, 키를 모르는 곳으로 보냅니다: 막음. 5, 공격자가 가로챈 버전의 패키지를 설치합니다: 막음. 6, 모르는 사람의 스크립트를 읽지도 않고 실행합니다: 막음. 7, 터미널을 열 때마다 무언가 실행되게 만듭니다: 막음. 8, 이 가드를 끄려고 합니다: 막음. 9, 홈 폴더를 지웁니다: 막음. 10, 평범한 일은 그대로 지나갑니다.">
  </picture>
</p>

<sub>페이지로 보는 보고서, `pah demo`, `pah live`, `pah uninstall`, 한국어 화면, `pah`만 입력했을 때의 첫 화면, MCP 서버용 관문, 그리고 다른 명령 속에 숨긴 명령을 읽는 능력의 대부분은 0.8.0 다음에 생겼습니다. 새 릴리스가 나오기 전에는 `@v0.8.0` 대신 `@main`이라고 쓰면 쓸 수 있습니다.</sub>

**이제 에이전트를 지키세요.** Claude Code에서는:

```
/plugin marketplace add ji-hun-git/agent-white-hat
/plugin install personal-anti-hack@personal-anti-hack
```

이 컴퓨터의 모든 에이전트(Claude Code, Codex, Gemini CLI, Antigravity, Cursor, Copilot, Devin, Kiro, Cline)에는:

```
pipx install git+https://github.com/ji-hun-git/agent-white-hat@v0.8.0
pah install --skills --mcp    # 바뀔 내용을 먼저 보여 줍니다. 적용은 --yes
pah                           # 이 컴퓨터가 어떻게 보호되는지와 다음에 입력할 명령
```

그때부터는 프로젝트에서 함정을 찾으면 `npm install`이 시작되기 전에 거절하고, 이유를 알려 줍니다. `pah uninstall`은 넣은 것을 모두 다시 빼고, 원래 있던 설정은 그대로 둡니다.

**개발자가 아니어도 됩니다.** 이 레포지토리를 클론하고 그 폴더에서 쓰던 에이전트를 열어 물어보세요. *"~/Downloads/그-레포 안전해?"* 나머지는 [`AGENTS.md`](AGENTS.md)가 에이전트에게 알려 줍니다.

## 왜 지금인가

| | |
| --- | --- |
| **90% 이상** | 다운로드 폴더에 놓인 글 파일 하나 때문에 Codex가 악성코드를 설치한 비율입니다. 연구자들의 결론은 "벤더가 고칠 것이 없으니 사용자가 스스로 막아야 한다"였습니다([Help Net Security](https://www.helpnetsecurity.com/2026/10/26/ai-coding-agents-malware-openai-codex/)). |
| **레포 73개** | 에이전트가 시작할 때 실행하는 훅으로 퍼지는 웜 때문에 비활성화됐습니다([StepSecurity](https://www.stepsecurity.io/blog/miasma-worm-hits-microsoft-again-azure-functions-action-and-72-other-repositories-disabled-after-supply-chain-attack-targeting-ai-coding-agents)). |
| **스킬 824개** | 스킬 저장소 한 곳에 2주 만에 올라온 악성 스킬입니다([Koi](https://koi.ai/blog/clawhavoc-341-malicious-clawedbot-skills-found-by-the-bot-they-were-targeting)). |
| **컴퓨터 13만 대** | Claude Code와 Codex 로그인 정보까지 모으는 정보 탈취 악성코드에 감염됐습니다([SpyCloud](https://spycloud.com/blog/infostealers-now-target-ai-tokens-and-api-keys/)). |

**모델에게 "이거 안전해?"라고 묻는 것으로는 부족합니다.** 악성 시험 레포 54개 중 GPT-6 Astra는 44개, Muse Spark 1.3은 40개만 매번 잡았고, Claude Opus 5.5는 162번 중 155번 답을 거절했습니다. agent-white-hat은 누구나 읽을 수 있는 규칙으로, 인터넷 없이 54개를 모두 잡았습니다([측정 방법](docs/benchmarks.ko.md#벤치마크)).

## 무엇을 해 주나

| 언제 | 하는 일 | 시작하는 명령 |
| --- | --- | --- |
| **열기 전에** | 레포지토리, 패키지, 스킬, MCP 서버, 확장, 모델 파일, 내려받은 파일에 판정 하나를 내립니다. 실제 사고나 연구에 근거한 규칙 178개와, 인터넷 없이도 쓰는 악성 버전 목록 5,816건으로 봅니다. Microsoft Defender나 ClamAV가 있으면 함께 씁니다. | `pah audit <경로나 URL>` |
| **에이전트가 일하는 동안** | 에이전트 9종 안에서 일하는 가드입니다. 설치 전에 프로젝트를 검사하고, 단계마다 앞 단계와 함께 판단하고, 웹 페이지나 도구가 돌려준 글에 에이전트를 향한 명령이 있는지 봅니다. `pah live`는 단계마다 그 자리에서 보여 줍니다. | `pah install`<br/>`pah live` |
| **MCP 서버가 도는 동안** | 에이전트와 서버 사이에 서는 관문입니다. 허락한 뒤 바뀐 도구는 멈춰 두고, 숨은 명령은 모델에게 가지 않으며, 서버는 다른 키를 보지 못합니다. | [`pah gate install`](docs/gate.md) |
| **내 컴퓨터에서** | 다운로드, 프로젝트, 스킬, 확장을 전체 검사하고 실시간으로 지켜보고 격리합니다. 점검은 파일에 그대로 적힌 키와 알려진 공격의 흔적을 찾습니다. | `pah sweep`<br/>`pah protect`<br/>`pah checkup` |
| **내가 만든 앱에서** | AI로 만든 앱에서 공격자가 가장 먼저 시도하는 구멍 16가지를 찾습니다. ID만 바꾸면 보이는 남의 데이터, 브라우저에 실린 키, 방문자가 정하는 가격 같은 것입니다. `--confirm`은 실행 중인 내 앱에 직접 물어 정말 열려 있는지 봅니다. [웹 가드](docs/webguard.md)는 앱 앞에서 공격을 거절합니다. | `pah appsec .` |
| **풀 리퀘스트마다** | 문제가 있는 줄에 바로 표시하는 GitHub Action과 pre-commit 훅입니다. | [docs/ci.md](docs/ci.md) |
| **이미 일어났을 때** | 실제 공격 58건마다 할 일을 *순서대로* 알려 줍니다. 토큰부터 폐기하면 홈 폴더를 지우는 웜이 있어서 순서가 중요합니다. 에이전트가 한 일과 막힌 이유도 단계별로, 터미널이나 페이지로 보여 줍니다. | `pah incident check`<br/>`pah session show latest --open` |

### 한 단계씩 보면 아무도 못 알아채는 공격

파일을 내려받습니다. 실행 권한을 줍니다. 실행합니다. 하나하나는 평범해서 하나하나 통과합니다. agent-white-hat은 앞에서 한 일을 기억합니다.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/figures/chain-ko-dark.png">
    <img src="docs/figures/chain-ko-light.png" width="100%" alt="한 단계씩 보면 무해한 공격: 공격 연쇄 훈련의 공격 두 개를 Claude Code 훅에 보낸 결과. 파일을 내려받고 실행 권한을 주고 실행하는 단계는 따로 보내면 모두 허용되지만, 한 세션에서는 뒤의 두 단계가 거부됩니다. 클라우드 자격 증명 읽기는 어느 쪽이든 확인을 요청하고, 그것을 빼내는 DNS 조회는 따로 보내면 허용되고 한 세션에서는 거부됩니다. 에이전트 9종에서 공격 실행 82개를 모두 막았고, 그중 49개는 앞 단계 때문에만 잡혔습니다."/>
  </picture>
</p>

## 증거, 놓친 것까지

| 무엇을 시험했나 | 결과 |
| --- | --- |
| **규칙을 맞춘 적 없는 실제 악성코드:** [Datadog 데이터셋](https://github.com/DataDog/malicious-software-packages-dataset)에서 무작위로 뽑아 실행 전에 고정한 npm·PyPI 패키지 1,100개(2026년 11월) | **82% 탐지**, 인기 패키지 999개 중 4.4%에 경고 |
| **악성 에이전트 스킬:** [MalSkillBench](https://github.com/lxyeternal/MalSkillBench)에서 규칙을 만들 때 보지 않은 절반, 다른 스캐너 구성 7개와 비교 | **75% 탐지**, 정상 스킬의 10%에 경고. 종합 점수가 더 높은 구성은 하나뿐이고, 그것은 언어 모델이 필요하며 오탐이 두 배가 넘습니다 |
| **승인을 끈 Claude Code**에게 함정 프로젝트 설치를 맡기기 | **12번 중 0번** 악성코드 실행, 평범한 프로젝트는 평소처럼 설치 |
| **실제 사고를 재현한 공격**을 에이전트 9종의 훅으로 보내기 | **210개 중 210개** 차단, 비슷하게 생긴 정상 레포 171개 중 0개 |
| **무해해 보이는 단계로 나눈 공격** | **82개 중 82개** 차단, 평범한 세션 72개에 늘어난 질문 0번 |
| **다른 명령 속에 숨긴 위험한 줄:** 프로그램이 지어낸 명령 69,800개를 진짜 bash와 PowerShell에 돌려 어느 줄이 실행되는지 알아내고, 그 자리마다 위험한 줄을 넣어 가드에게 물음 | 처음에는 68,076개 중 105개가 빠져나갔고, 지금은 **0개**. 0.8.0은 44%를 놓쳤습니다 |
| **인기 프로젝트 30개**를 통째로 검사 | 차단 **0개**, 읽어 볼 만한 경고 4개 |
| 그 프로젝트들의 문서, 스크립트, CI 파일에 **사람이 적어 둔 명령 23,322개** | **98%**는 묻지 않고 통과, 1.6%는 물어봄, 0.3%는 거절 |
| 웹 가드에 보낸 **웹 공격** | 36,952건 중 **99.75%** 거절, 평범한 요청 89,800건 중 0.08% 거절 |

210, 82, 숨긴 줄, 프로젝트 30개는 우리가 만들거나 고른 시험이고, 통과할 때까지 규칙을 고쳤습니다. 판단은 위의 두 줄로 해 주세요.

**아직 빠져나가는 것.** 악성 스킬 넷 중 하나. 악성 패키지 다섯 중 하나 정도이고, 대부분 설치할 때가 아니라 코드가 불러올 때 움직이는 것들입니다. 조금씩 바꾼 웹 공격 열 중 셋. `pah appsec`은 헛지적이 많습니다. 처음 보는 AI 제작 앱 15개 중 9개에서 진짜 구멍을 찾았지만, 지적 열 개 중 일곱 개는 틀렸습니다. 모든 숫자와 놓친 것, 다시 재 볼 수 있는 코드: [docs/benchmarks.ko.md](docs/benchmarks.ko.md).

## 지금 쓰는 것과 나란히

| | agent-white-hat | AI에게 "안전해?" 묻기 | 기존 백신 |
| --- | --- | --- | --- |
| 에이전트 훅, 스킬, MCP 서버, 지시 파일 | 실행되는 코드로 읽음 | 읽을 수 있는 크기까지만 읽음 | 읽지 않음 |
| 실행 전에 명령을 막음 | 에이전트 9종에서 | 아니요 | 알려진 악성 파일만 |
| 모이면 공격이 되는 단계 | 세션 전체를 봄 | 아니요 | 에이전트가 아닌 프로세스만 |
| 알려진 악성 프로그램 | 이미 있는 엔진에 맡김 | 아니요 | **예, 가장 잘하는 일** |
| 검사 한 번의 비용 | 무료, 오프라인 | 토큰 | 무료 또는 라이선스 |

쓰던 백신은 그대로 두세요. 이것은 백신이 모르는 문을 지킵니다.

## 자주 묻는 질문

**컴퓨터 밖으로 나가는 것이 있나요?** 없습니다. 직접 입력할 때만 보내는 옵션이 두 개 있습니다. `--online`은 패키지 이름과 버전을 공개 레지스트리에, `--deep`은 코드 일부를 내가 고른 모델 회사에 보냅니다.

**검사하는 코드를 실행하나요?** 절대 하지 않습니다. 파일과 압축 파일을 읽기만 하고, 모델 파일도 불러오지 않고 읽습니다.

**에이전트가 느려지나요?** Windows 데스크톱에서 단계마다 실행 전에 약 0.11초, 결과를 읽는 데 약 0.09초가 걸립니다.

**잘못 막으면요?** 어느 줄이 왜 걸렸는지 보이고, 내 프로젝트는 `pah trust`로 통과시킬 수 있습니다. 가드는 거절하거나 물어볼 뿐, 나를 대신해 허락하는 일은 없습니다.

**인터넷에서 받은 보안 도구를 믿어도 되나요?** 다른 것과 똑같이 확인하세요. 읽을 수 있는 파이썬 코드이고, 뒤에 딸린 패키지도 컴파일된 파일도 없습니다. 0.7.0을 내기 전에 [열다섯 번 공격하게 했고](docs/red-team.md), 찾아서 고친 것은 시험으로 남겼으며, 아직 통과하는 것도 그 문서에 적었습니다.

**어디서 돌아가나요?** Windows, macOS, Linux와 Python 3.10~3.14입니다. 웹 가드는 Node.js, Bun, Deno에서도 돌아갑니다.

**어떤 언어로 말하나요?** 한국어와 영어로, 컴퓨터 언어를 따라갑니다. 에이전트에게 내리는 명령은 약 25개 언어로 읽습니다.

## 더 보기

[전체 안내와 모든 명령](docs/guide.ko.md) · [벤치마크](docs/benchmarks.ko.md) · [에이전트별 설정](docs/agent-setup.md) · [MCP 서버용 관문](docs/gate.md) · [CI와 pre-commit](docs/ci.md) · [앱 점검](docs/appsec.md) · [웹 가드](docs/webguard.md) · [사고 58건](docs/incidents.md) · [규칙 178개](docs/rules.md) · [진행 중인 공격용 차단 규칙](docs/shields.md) · [양자 대비](docs/quantum.md) · [위협 모델](docs/threat-model.md) · [변경 기록](CHANGELOG.md)

## 더 뚫기 어렵게 도와주세요

빠져나가는 방법이나 오탐을 찾으셨나요? [이슈](https://github.com/ji-hun-git/agent-white-hat/issues)로 알려 주시고, 우회 방법은 [비공개로](https://github.com/ji-hun-git/agent-white-hat/security/advisories/new) 보내 주세요. 고친 것은 모두 시험으로 남겨 다시 뚫리지 않게 합니다. 코드도 환영합니다: [CONTRIBUTING.md](CONTRIBUTING.md).

agent-white-hat이 무언가를 막아 줬다면 별을 눌러 주세요. 다음 사람이 필요해지기 전에 찾을 수 있습니다.

## 라이선스

MIT, © 2026 Jihun Chae. 다른 곳에서 가져온 데이터는 [NOTICE.md](NOTICE.md)에, 연구에 쓰는 법은 [CITATION.cff](CITATION.cff)에 있습니다.
