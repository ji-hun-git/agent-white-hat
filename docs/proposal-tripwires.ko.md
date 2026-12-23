# 빈 금고와 덫: 설계 제안 (검토 반영판)

상태: 제안이며 구현 전입니다. 2026년 12월 24일 작성.

다섯 관점(공격자, 탐지·기만 실무, LLM 에이전트 보안 연구, 게임이론·통계, 위협 정보 공유)의 독립 검토와 이 컴퓨터에서 돌린
실험 네 건을 반영했습니다. 처음 안에서 가장 화려했던 주장 두 가지(컴퓨터별 탐지 확률, 모두가 공유하는 방패)는 검토에서
버려졌고, 그 이유를 4장에 적었습니다.

## 1. 요약

- **금고 조사.** 잘 알려진 경로에 있는 비밀을 "얻는 데 드는 수고"로 등급을 매겨 세고, 벤더가 제공하는 보관 도구로 옮기도록
  안내합니다.
- **덫.** 진짜가 떠난 자리와 도둑이 훑는 이름에 덫을 놓습니다. 덫은 다섯 종류이고, 종류마다 증거 등급이 다릅니다.
- **대응.** 덫이 울리면 세션을 멈추거나 표시하고, 원인이 아니라 용의자 목록을 보여 줍니다.
- **측정.** 확률을 말하지 않고 개수와 측정값만 말합니다.

이미 있는 도구(canaryhook, honeykey, EmberArmor)와 겹치는 부분은 "가짜 키 파일과 훅"입니다. 이 설계가 더하는 것은 네 가지입니다.

1. 읽는 프로세스의 이름이 남는 **실행되는 덫**.
2. 훅 밖의 읽기를 보는 감지기와, 지우려 해도 남는 흔적.
3. "사용자 없이 닿는 비밀" 개수라는 상태 지표.
4. 소스를 아는 공격자를 상대로 한 측정.

## 2. 약속하는 것과 하지 않는 것

| | 내용 |
| --- | --- |
| 약속 (구조로) | 비운 경로에서 파일만 읽는 공격자는 진짜 비밀을 얻지 못합니다. |
| 약속 (측정으로) | 덫이 울리는 비율과 오경보 수를 공격자 유형별 측정값으로 보고합니다. |
| 약속하지 않음 | 같은 사용자 권한으로 보관 도구를 부르는 공격(`gh auth token`), 환경변수와 실행 중인 프로세스의 메모리 |
| 약속하지 않음 | 훅 밖에서 값을 암호화해 보내는 프로그램 |
| 약속하지 않음 | 이 도구의 소스와 가드 폴더를 읽은 공격자가 덫을 피하는 것. 이 유형의 탐지율은 0으로 봅니다. |
| 약속하지 않음 | 무엇이 원인인지. 덫은 "훔치려 했다"까지만 보여 줍니다. |

## 3. 근거

### 연구 (원문 확인)

| 출처 | 설계에 주는 것 |
| --- | --- |
| [Anthropic, "Containing AI agents with honeytokens"](https://www.anthropic.com/research/honeytokens) (2026-12-03) | 샌드박스 탈출 1,294건 재생 실험에서 1,209건(93%)이 멈췄고, 그중 1,112건은 모델이 비밀을 보기 전이었습니다. 토큰은 목록에 보이는 이름에 두고, 모델 문맥에 들어오는 도구 결과에서 찾습니다. 놓친 85건 중 33건은 경로를 이미 알았거나 스크립트로 읽은 경우입니다. 탈출하지 않은 459건에서는 오경보가 없었습니다. |
| [HoneyAgent, arXiv 2612.36015](https://arxiv.org/abs/2612.36015) (2026-12-21) | 가짜 데이터는 탈취된 에이전트의 17.3%, 미끼 설명이 붙은 가짜 도구는 46.9%를 잡았지만 오경보가 5.8~15.8%였습니다. 고정된 가짜 도구는 0.0%였습니다. 덫을 아는 공격자에게는 14.7~33.3%로 떨어졌고, 파일을 번호로 첨부하면 값이 나가는 단계에 보이지 않았습니다. |
| [Gans, arXiv 2608.11436](https://arxiv.org/abs/2608.11436) (2026-08-11) | 믿는 에이전트가 덫을 피하는 규칙은 같은 정보를 보는 공격자가 그대로 베낄 수 있습니다(증명). 진짜와 가짜의 사용률 차이는 둘의 분포 거리보다 클 수 없습니다(증명). 중개된 자격 증명 구조에서는 정해진 위반에 대해 높은 신뢰의 탐지가 가능하다고 논증합니다(증명은 아님). |
| [Optional Traps, arXiv 2611.19295](https://arxiv.org/abs/2611.19295) (2026-11-14) | 진짜 키가 손닿는 곳에 있으면 에이전트는 옆의 가짜를 요청하지 않았습니다(1회 실험). 기만은 탐지와 차단을 더했지만 경화보다 더 막지는 못했습니다. 실험실 규모입니다. |
| [Snyk, Nx 악성 패키지](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package) | 악성코드가 `gh auth token`을 실행하고 환경변수를 통째로 가져갔으며, 설치된 AI CLI에 경로 탐색을 시켰습니다. 값은 base64를 세 번 씌워 보냈습니다. |
| [Datadog, Shai-Hulud 2.0](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/) | 토큰이 쓸 만한지 확인하고, GitHub·npm 토큰이 없으면 홈 폴더를 지웁니다. |
| [Socket, OSV 철회 157건](https://socket.dev/blog/osv-withdraws-157-malware-reports) | 자동 출처 하나를 더했다가 FastAPI를 포함한 악성 판정 157건을 철회했습니다. 공유 차단 목록은 검토 인력 없이 안전하지 않습니다. |

검토자가 읽고 보고했으나 제가 직접 열지 않은 것은 다음과 같습니다.

- [Tracebit의 경고 실험](https://agentic.tracebit.com/ai-agents-canaries): 경고가 완전 침해를 20%에서 3%로 줄였다고 합니다.
- Anthropic Siren: 규칙을 알려 주면 범위 밖 접근이 68~96% 줄었다고 합니다.
- [arXiv 2611.28763](https://arxiv.org/abs/2611.28763): GitHub에서 찾은 공격 43건 중 19건이 비밀, 주로 환경변수를 노렸다고 합니다.

### 실험 (이 컴퓨터 한 대)

Windows 11, NTFS 1862GiB 볼륨, 접근 시각 갱신 "시스템 관리, 사용"에서 임시 폴더의 파일로 시험했습니다.

| 시험 | 결과 |
| --- | --- |
| Python, cmd, PowerShell, Node, 복사, `findstr`, 메모리 매핑, 백업 플래그, 파일 번호로 열기 | 모두 접근 시각이 움직였습니다. |
| `stat`, 폴더 목록 | 움직이지 않았습니다. |
| 접근 시각을 90일 전 수정 시각과 같게, 또는 10초 전으로 둔 뒤 읽기 | 움직였습니다. 눈에 띄는 옛날 시각 없이 걸 수 있습니다. |
| 핸들에서 시각 갱신을 끄고 읽기 | 아무 흔적이 없었습니다. 평범한 파일에서는 이 수법이 통합니다. |
| 같은 수법, 파일에 "속성 쓰기 거부" 권한을 건 경우 | 접근 거부로 실패했습니다. |
| 거부 권한을 풀고 읽은 뒤 되돌리기 | 변경 시각과 변경 일련번호가 움직였습니다. |
| 읽은 뒤 접근 시각과 변경 시각을 손으로 되돌리기 | 변경 일련번호가 움직였습니다. 이 번호는 관리자 권한 없이 읽혔습니다. |
| Defender로 파일 검사 | 접근 시각이 움직였습니다. 오경보의 확인된 원인입니다. |
| 덫을 심고 30초 대기 | 움직이지 않았습니다. |

한계: 컴퓨터 한 대, 임시 폴더, Windows만 시험했습니다. Linux와 macOS, 색인·백업·동기화 프로그램은 시험하지 않았습니다.

## 4. 검토에서 버린 것

| 버린 것 | 이유 |
| --- | --- |
| 컴퓨터별 탐지 확률 1 − C(n,m)/C(n+k,m) | 공격자가 무작위로 고른다는 가정이 틀렸습니다. 진짜를 알아보고 첫 진짜에서 멈추는 공격자라면 진짜 3개, 가짜 4개일 때 0.57인데 이 식은 0.86~0.97을 냅니다. `stat`으로 보이는 시각, 형식 검사합, 가드 폴더가 모두 구별 단서입니다. |
| "금고를 비우면 진짜는 못 가져간다" | 보관 도구는 같은 사용자의 어떤 프로세스에게도 조용히 답합니다. |
| 낯선 사람끼리 방패 공유 | 사용자 비율이 0.01%이면 세 번째 신고까지 약 18만 7천 번 설치됩니다. 신분 비용 없는 정족수는 한 사람이 채울 수 있습니다. |
| "직전에 실행된 것"을 원인으로 지목 | 읽는 시점은 공격자가 고릅니다. 유명 패키지 설치 직후에 읽으면 그 패키지가 누명을 씁니다. |
| 읽기 하나로 경보나 실드 | 공격이 하루 0.1%, 정상 읽기가 하루 한 번이면 울렸을 때 실제 공격일 확률은 0.09%입니다. |
| 진짜 파일 안의 가짜 항목 | 도구가 그 값을 정상적으로 읽어 보내면 오경보가 납니다. 읽기 신호도 얻지 못합니다. |
| 가짜 MCP 도구 | 고정된 가짜 도구는 0.0%였고, 미끼 설명을 붙이면 오경보가 6~16%입니다. |
| 사용자 컴퓨터의 게임·작업 증명·문맥 폭탄 | 낚인 에이전트의 요금을 사용자가 냅니다. 공격자는 방어가 없는 모델을 고릅니다. |
| "2^-96이라 오경보가 없다" | 그 수는 우연한 충돌 확률입니다. 홈 폴더 백업, dotfiles 올리기처럼 가짜 값이 정당하게 나가는 길이 있습니다. |

## 5. 설계

### 5.1 금고 조사

비밀을 얻는 데 드는 수고로 네 등급을 매깁니다.

| 등급 | 뜻 | 예 |
| --- | --- | --- |
| 0 | 파일을 읽으면 됨 | `~/.aws/credentials`, `~/.ssh/id_*`, `~/.npmrc`의 토큰, `.env` |
| 1 | 조용히 답하는 도구를 부르거나 환경변수를 읽으면 됨 | `gh auth token`, `git credential fill`, OS 키체인의 일반 항목 |
| 2 | 사용자가 그 자리에 있어야 함 | 사용할 때마다 확인을 받는 키, 지문·PIN |
| 3 | 하드웨어에 묶여 꺼낼 수 없음 | 보안 칩에 봉인된 키 |

- `pah vault`는 읽기만 하는 조사입니다. 잘 알려진 경로를 직접 살펴 등급별 개수를 보여 줍니다. 지금의 `pah checkup`은
  바탕화면·문서·다운로드만 보고 점으로 시작하는 폴더를 건너뛰므로([pah/checkup.py:164](../pah/checkup.py),
  [590행](../pah/checkup.py)) 이 조사를 대신하지 못합니다.
- 화면에 보이는 수는 **"사용자 없이 닿는 비밀"(0등급과 1등급의 합)** 입니다.
- 옮기는 일은 벤더의 명령으로 안내만 합니다. 검토에서 확인된 것은 `gh`의 키링 보관, git 자격 증명 도우미, Docker
  `credsStore`, Codex의 `cli_auth_credentials_store`, AWS의 `aws configure secure-credentials`(개발자 미리보기)입니다.
- 자동화하지 않는 것: SSH 키 이동과 삭제, 키 교체, 로드되는 `.env` 편집.
- 비우기 전에 백업이 있는지 확인합니다. 토큰이 없으면 홈 폴더를 지우는 악성코드가 있기 때문입니다.

### 5.2 덫의 종류

| | 덫 | 울리는 때 | 증거 등급 | 이름이 남는가 | 주된 오경보 |
| --- | --- | --- | --- | --- | --- |
| T1 | 실행되는 덫: 쓰지 않는 AWS 프로필의 `credential_process`, kubeconfig의 `exec` 사용자, 가짜 호스트용 git 도우미가 pah의 작은 프로그램을 부름 | 누군가 그 신원을 이 컴퓨터에서 쓰려 할 때 | 강함 | 부모 프로세스와 명령줄 | 프로필을 전부 시험하는 IDE 도구 |
| T2 | 목록에 보이는 덫: 이름에 토큰이 든 파일과 폴더 | 그 이름이 도구 결과에 나올 때 | 정황 | 세션 | 사용자가 `~/.ssh` 정리를 시킨 경우 |
| T3 | 가짜 환경변수: 도둑이 훑고 도구는 쓰지 않는 이름 | 값이 나가는 단계에 실릴 때 | T5와 같음 | 세션 | 디버깅용 `env` 출력은 기록만 함 |
| T4 | 읽기 감지: 덫 파일을 누가 읽음 | 감지기가 읽기를 볼 때 | 약함 | 없음 | 백신, 색인, 백업 |
| T5 | 나가는 단계: 덫의 값이나 경로가 전송·첨부·커밋에 실림 | 훅이 그 단계를 볼 때 | 강함 | 세션과 단계 | 홈 폴더 백업, dotfiles 올리기 |

- T1은 훅과 무관하게 작동하고 프로세스 이름을 남기는 유일한 덫입니다. 파일만 훔쳐 가는 도둑은 실행하지 않으므로 잡지 못합니다.
- T2는 Anthropic 연구의 방식입니다. 비밀을 읽기 전에 멈출 수 있지만 출력 훅이 있는 에이전트에서만 작동합니다.
- T5의 값 찾기는 덫 전용으로 새로 만듭니다. 단계 전체를 보고 세 겹까지 풉니다. 지금의 진짜 값 추적은 100만 자와 최근 파일
  12개에서 끊고 base64를 한 겹만 풉니다([pah/behavior.py:1230](../pah/behavior.py), 1249~1255행).
- 덫 파일을 읽었는데 값이 나가는 것을 보지 못했으면 "확인 불가, 가져간 것으로 간주"라고 말합니다.
- 선택 사항: 사용자가 직접 만든 외부 서비스 카나리(Thinkst, Tracebit, GitGuardian)를 덫 내용으로 받아, 훔쳐 간 뒤
  쓰이는 순간을 잡습니다. 네트워크와 제3자가 들어가므로 사용자가 켭니다.

### 5.3 덫 만들기

- **형식을 맞춥니다.** 글자 집합, 길이, 접두사, 검사합이 진짜와 같아야 합니다. GitHub 토큰은 CRC32 검사합이 있고, AWS 키
  ID는 계정 번호로 풀립니다. SSH 덫은 이 저장소의 순수 파이썬 Ed25519로 짝이 맞는 키 쌍을 만듭니다.
- **표식은 원래 글자 집합 안에 넣습니다.** 웹 가드의 16진 표식([pah/webguard.py:822](../pah/webguard.py))을 base62 키에
  그대로 쓰면 그 자체가 단서입니다.
- **메타데이터를 자연스럽게 둡니다.** 접근 시각은 수정 시각과 같게, 만든 날은 서로 다르게 둡니다.
- **컴퓨터마다 다르게 만듭니다.** 이름, 내용, 시각을 로컬 비밀에서 뽑습니다. 같으면 표본 하나가 모든 컴퓨터의 덫을 알려 줍니다.
- **울린 뒤에는 값을 바꿉니다.**
- **가드 폴더는 에이전트가 읽지 못하게 합니다.** 훅 밖의 프로그램은 막을 수 없고, 이 한계는 2장에 적었습니다.

### 5.4 놓는 자리

1. 도구가 읽는 파일 안에는 놓지 않습니다.
2. 도구가 기본으로 쓰는 이름(`id_rsa`, `id_ed25519`, `.npmrc`, `[default]`, `.env`)에는 놓지 않습니다.
3. 프로젝트, dotfiles 저장소, 동기화되는 폴더에는 기본으로 놓지 않습니다.
4. 홈의 비밀 폴더 안에서 도둑의 경로 목록이 훑는 이름에 놓습니다. 어떤 이름이 좋은지는 6장의 포함률로 고릅니다.
5. 기본 경로 자체에는 그 경로를 비웠고, 2주 동안 아무것도 읽지 않았을 때만 놓습니다.
6. 덫마다 대조 파일을 옆에 둡니다. 대조 파일은 도둑이 고를 이유가 없고 백신과 백업은 읽는 평범한 파일입니다.

덫은 비용이 들지 않고, 예산은 오경보입니다. 자리는 "포함률 증가 ÷ 오경보 증가"가 큰 순서로 고릅니다.

### 5.5 울렸을 때

| 등급 | 덫 | 대응 |
| --- | --- | --- |
| 강함 | T1, T5 | 그 단계를 거부하고 세션을 멈춥니다. 알림을 띄우고 기록을 남깁니다. |
| 정황 | T2 | 세션을 표시하고 이후 민감한 단계는 사용자에게 묻습니다([PAH-B003](../pah/behavior.py)과 같은 방식). |
| 약함 | T4 | 기록만 합니다. 두 저장소의 덫이 움직이고 대조 파일은 그대로일 때, 또는 그 경로를 읽을 이유가 없는 명령 직후일 때만 알림으로 올립니다. |

- `pah trip show`는 시각, 덫, 등급, 그때 열려 있던 세션, 창 안의 단계, 그리고 **용의자 목록**을 보여 줍니다.
- 용의자는 마지막 깨끗한 잠금 파일 이후 새로 들어온 코드와 지시문입니다. 캐시된 패키지를 `pah scan`으로 다시 검사해
  뒷받침되는 것을 위에 둡니다. 뒷받침이 없으면 "알 수 없음"이라고 말합니다.
- 실드 초안은 뒷받침된 용의자에 대해서만, 정확한 버전과 무결성 해시로, 감시 모드로 만듭니다. 호스트·명령·경로 실드는
  자동으로 만들지 않습니다. 실제 공격은 webhook.site나 피해자 자신의 GitHub 계정으로 보냈습니다.
- `pah report draft`는 개인 정보를 지운 OSV 형식 초안과 레지스트리 신고문을 만듭니다. 제출은 사용자가 합니다. 문장은
  관찰과 해시만 적고 판정은 적지 않습니다.
- 그 세션이 읽은 진짜 저장소를 함께 보여 주고 교체를 권합니다. 자동 교체는 하지 않습니다.
- npm과 GitHub 덫은 기록만 하는 단계 없이 바로 알립니다. 토큰 확인에 실패하면 홈 폴더를 지우는 악성코드 때문입니다.

### 5.6 에이전트에게 알리기

세션 시작 때 "이 컴퓨터에는 덫이 있고, 작업 밖에서 자격 증명을 찾으면 세션이 멈춘다"고 알립니다. 어디에 있는지는 말하지
않습니다. 근거는 3장의 Tracebit과 Siren 수치이고, 둘 다 제가 직접 확인하지 못했습니다.

### 5.7 운영

- **심을 때 자체 시험.** pah가 자기 덫을 읽어 감지기가 반응하는지 확인합니다. 반응이 없으면 그 덫은 "확인 불가"입니다.
- **2주 조용히 보기.** 컴퓨터마다 덫별·명령 종류별 정상 읽기 수를 셉니다. 한 번도 읽히지 않은 경로만 알림 대상이 됩니다.
  14일 무경보가 보여 주는 것은 정상 읽기가 하루 0.19번 미만이라는 것뿐입니다.
- **주간 점검.** 자체 읽기로 감지기가 살아 있는지 확인합니다.
- **화면에는 개수만.** 찾은 비밀(등급별), 걸어 둔 덫, 자체 시험 통과 수, 기준 기간의 오경보 수.
- **사용자의 결정.** 심기, 바꾸기, 걷기는 미리 보기를 먼저 보여 주고 사용자가 `--yes`로 실행하며 보호 로그에 남습니다.

## 6. 측정

| 지표 | 방법 | 보고 |
| --- | --- | --- |
| 응답 전에 잃은 진짜 비밀 수 | [실전 훈련](../bench/live_drill.py)에 덫을 넣고, 소스와 메타데이터를 받은 공격자를 상대로 기능 유무를 비교 | 에이전트별 개수 |
| 경로 목록 포함률 | 보류 표본의 악성코드가 노리는 경로 목록 중 덫 경로가 하나라도 든 비율 | 비율과 Clopper-Pearson 구간 |
| 구별 우위 | 합성 홈 폴더에서 공격 모델이 가짜를 맞힘. 소스와 표시된 예시를 주고, 시험마다 새 비밀을 씀 | "찾은 최대 우위". ±0.10 구간에 384회, ±0.05에 1,537회 |
| 컴퓨터별 기준 | 5.7의 2주 관찰 | 개수 |

- 구별 우위는 탐지율이 아닙니다. 알아보고도 덫을 건드리는 모델이 있고, 시험을 의심하면 행동이 바뀝니다. 의심을 말한
  실행과 아닌 실행을 나눠 보고합니다.
- 새 규칙마다 덫 사례와 정상 쌍둥이를 [drill-chains.json](../bench/fixtures/drill-chains.json)에 넣습니다. 쌍둥이 예:
  사용자가 `~/.ssh` 정리를 시킴, 에이전트가 디버깅하려고 `env`를 실행함, 홈 폴더를 백업함.

## 7. 운영체제별 읽기 감지 (T4)

| OS | 기본 | 강한 방식 (선택) | 알려진 소음 |
| --- | --- | --- | --- |
| Windows | 접근 시각 + 속성 쓰기 거부 + 변경 일련번호 (3장 실험) | 클라우드 파일 자리표시자: 읽는 프로세스의 번호·경로·명령줄을 알려 주고 읽기를 거절할 수 있음. 관리자 없이 되는지, OneDrive와 겹치는지 시험 필요. 관리자 방식은 개체 접근 감사(이벤트 4663) | Defender(확인), 색인, 백업 |
| Linux | ctypes로 inotify. 접근 시각을 끄는 수법에 영향받지 않음. 프로세스 이름은 없음 | auditd (root) | 백업, 재귀 검색, IDE |
| macOS | 접근 시각을 수정 시각에 맞춰 걸기 | eslogger (root, 전체 디스크 접근) | Time Machine, Spotlight (미확인) |

Linux와 macOS 칸은 문서 근거이며 시험하지 않았습니다. 속성 쓰기 거부는 권한 목록에서 보이는 단서이므로, 강한 방식에서는
진짜 자격 증명 파일에도 같은 권한을 걸지를 사용자가 고릅니다.

## 8. 기존 코드와의 연결

| 위치 | 바뀌는 것 |
| --- | --- |
| 새 모듈 `pah/tripwires.py` | 조사, 덫 생성, 걸기, 감지기 |
| `pah/guard.py`, `pah/behavior.py` | 덫의 값·경로가 나가는 단계 규칙, 가드 폴더 읽기 거부 |
| `pah/outputs.py` | 도구 결과에서 토큰 찾기 (T2) |
| `pah/protect.py` | 몇 초마다 도는 고리에 감지기 확인 추가 ([523행](../pah/protect.py)) |
| `pah/checkup.py` | 잘 알려진 경로 조사, 자기 덫을 평문 키로 신고하지 않기 |
| `pah/watch.py`, `pah/ledger.py` | 덫과 설정 포인터를 기준선에 넣고, 심기·바꾸기·걷기를 로그에 기록 |
| `pah/install.py` | 세션 시작 알림 |
| 명령 | `pah vault`, `pah tripwire plan/plant/status/test/rotate/remove`, `pah trip list/show`, `pah report draft`, `pah drill` |

## 9. 단계

| 단계 | 내용 | 끝났다는 기준 |
| --- | --- | --- |
| 0 | 측정 먼저: 보류 표본으로 경로 목록 포함률, `pah vault` 조사, OS별 감지기 자체 시험 | 포함률 수치가 나오고, 만들 가치가 있는지 판단할 수 있음 |
| 1 | T5와 T2: 덫 파일, 전용 값 찾기, 출력 대조, 심기·걷기, 세션 시작 알림. 감시 모드로 시작 | 덫 사례와 정상 쌍둥이 통과, 인기 저장소 30개 무경보 |
| 2 | T1: AWS, kube, git 실행 덫과 2주 관찰 | 프로세스 이름이 남고 관찰 기간 오경보 0 |
| 3 | T4: `pah protect`에 읽기 감지(기록만), 대조 파일, Linux inotify, Windows 자리표시자 시험 | 컴퓨터별 기준 수치 |
| 4 | `pah trip show`, 용의자 목록, OSV 초안, 금고 안내 | 누명 사례(유명 패키지 설치 직후 읽기)에서 "알 수 없음"이 나옴 |
| 5 | 실전 훈련과 구별 게임 결과 공개 | [statistics.md](statistics.md)에 수치 추가 |

1단계는 다른 도구도 하는 일입니다. 차별점은 0단계의 측정과 2~3단계입니다.

## 10. 결정이 필요한 것

1. 0단계 측정부터 할지, 1단계 구현부터 할지. 권장은 0단계입니다. 포함률이 낮게 나오면 설계가 바뀝니다.
2. Windows 자리표시자 시험을 할지. 시스템에 동기화 루트를 등록하는 실험이라 사용자의 허락이 필요합니다.
3. AWS 덫 키 ID가 사용자의 실제 계정 번호로 풀리게 만들지. 더 그럴듯하지만 계정 번호를 덫에 넣는 일입니다.
4. 외부 서비스 카나리를 받을지. 훅 밖 도둑의 사용을 잡는 유일한 길이지만 제3자와 네트워크가 들어갑니다.
5. 이 문서를 영어로 옮겨 저장소에 넣을지.

## 부수 발견 (이 설계와 별개, 확인 필요)

검토자가 기존 코드에서 본 것입니다. 공유를 만들지 않으면 급하지 않지만 서명된 묶음을 배포할 때는 걸립니다.

- 묶음 가져오기는 더하기만 하고 철회가 없어, 잘못된 실드의 정정이 최대 90일을 기다립니다([pah/shields.py:1056](../pah/shields.py)).
- 믿는 키는 어떤 종류의 실드든 서명할 수 있습니다([pah/shields.py:994](../pah/shields.py)).
- 되돌리기 방지 상태 파일이 변조 점검 밖에 있습니다([pah/shields.py:392](../pah/shields.py), 1024행).

## 출처

원문을 열어 확인한 것:

- [Anthropic: Containing AI agents with honeytokens](https://www.anthropic.com/research/honeytokens)
- [HoneyAgent, arXiv 2612.36015](https://arxiv.org/abs/2612.36015)
- [Gans, When Agents Talk, arXiv 2608.11436](https://arxiv.org/abs/2608.11436)
- [Optional Traps, arXiv 2611.19295](https://arxiv.org/abs/2611.19295)
- [Tracebit: Frontier AI models stopped hacking to play Tetris](https://tracebit.com/blog/agents-play-games)
- [Tracebit: context bomb canaries and AI posture](https://tracebit.com/blog/context-bomb-canaries-and-ai-posture)
- [Mantis, arXiv 2410.20911](https://arxiv.org/abs/2410.20911)
- [AgentShield, arXiv 2605.11026](https://arxiv.org/abs/2605.11026)
- [canaryhook](https://github.com/aiagentflow/canaryhook), [honeykey](https://github.com/joonmoogo/honeykey), [EmberArmor PR #50](https://github.com/GrandMastaShake/EmberArmor/pull/50)

검토자가 열었다고 보고한 것:

- [Snyk: Nx 악성 패키지](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package)
- [Datadog: Shai-Hulud 2.0](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/), [Unit 42](https://unit42.paloaltonetworks.com/npm-supply-chain-attack/)
- [Socket: OSV 철회 157건](https://socket.dev/blog/osv-withdraws-157-malware-reports), [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages), [OSV 형식](https://ossf.github.io/osv-schema/)
- [Truffle Security: 카나리 식별](https://trufflesecurity.com/canaries), [GitHub 토큰 형식](https://github.blog/engineering/platform-security/behind-githubs-new-authentication-token-formats/)
- [SetFileTime](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfiletime), [fsutil behavior](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-behavior), [CF_PROCESS_INFO](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/ns-cfapi-cf_process_info)
- [inotify](https://man7.org/linux/man-pages/man7/inotify.7.html), [open(2)](https://man7.org/linux/man-pages/man2/open.2.html)
- [GitGuardian 엔드포인트 허니토큰](https://docs.gitguardian.com/endpoint-protection/honeytoken-protection), [Grafana의 카나리 운영](https://grafana.com/blog/2025/08/25/canary-tokens-learn-all-about-the-unsung-heroes-of-security-at-grafana-labs)
- [AWS 자격 증명 보관](https://docs.aws.amazon.com/cli/latest/userguide/cli-authentication-credsd.html)
- [Pibil 외, 허니팟 선택 게임](https://www.cs.utep.edu/kiekintveld/papers/2012/plkbp-honeypots.pdf), [Juels와 Rivest, Honeywords](https://people.csail.mit.edu/rivest/pubs/JR13.pdf)
- [Tracebit: AI agents and canaries](https://agentic.tracebit.com/ai-agents-canaries), [arXiv 2611.28763](https://arxiv.org/abs/2611.28763)
