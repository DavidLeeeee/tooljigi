# tooljigi (툴지기)

**AI 에이전트의 Tool 문지기.** 툴지기 = Tool + 문지기.
권한·감사·비용·승인 같은 작은 게이트들을 엮어서, 에이전트의 모든 Tool 호출을 실행 직전에 통제합니다. FastMCP·LangGraph·LangChain에 어댑터 하나로 붙고, 런타임 의존성은 0개입니다.

> **코드 없이 먼저 체험해 보세요: [tooljigi-playground](https://github.com/DavidLeeeee/tooljigi-playground).** AI 에이전트가 실제 툴(파일, 앱, 웹, 가짜 메일함·은행)로 내 PC에서 일하고, tooljigi가 호출마다 어떻게 판정하는지 콘솔로 보여 주는 Windows 앱입니다.
> [설치 파일을 받고](https://github.com/DavidLeeeee/tooljigi-playground/releases/latest) **설정**에서 내 API 키(Anthropic, OpenAI, Google)를 넣은 뒤, 같은 질문을 인턴으로 한 번, 팀장으로 한 번 해 보세요. 키는 Windows 자격 증명 관리자에만 저장됩니다.

```bash
pip install tooljigi                  # 코어: 표준 라이브러리만
pip install "tooljigi[fastmcp]"       # + FastMCP 미들웨어
pip install "tooljigi[langchain]"     # + LangChain create_agent 미들웨어
pip install "tooljigi[rbac,logger]"   # 게이트 추가: rbac logger budget approve locker args identity delegate
pip install "tooljigi[secure]"        # 추천 조합: rbac + logger + locker + args
pip install "tooljigi[all]"           # 패밀리 전체
```

## 필요한 것만 골라 쓰기

모든 게이트 패키지는 **혼자서도** 동작합니다. 예를 들어 tool-rbac는 tooljigi 없이 쓸 수 있습니다. 여러 게이트를 함께 쓰고, 설정 파일 하나와 프레임워크 어댑터 한 벌로 관리하고 싶을 때 tooljigi를 더하면 됩니다. 쓰고 싶은 게이트를 설치하고, 등록하고, `tooljigi.toml`에 그 게이트의 섹션을 적습니다.

| 패키지 | 등록 | 섹션 | 하는 일 |
| --- | --- | --- | --- |
| tool-rbac 1.1.2+ | `gates=[RBACGate]` | `[rbac]` | 역할별 Tool 허용·거부 |
| tool-logger | `sinks=[LoggerSink]` | `[logger]` | 변조를 잡아내는 감사 로그(해시 체인, HMAC) |
| tool-budget | `gates=[BudgetGate]` | `[budget]` | 호출 수·비용·토큰 한도, 반복 호출 감지 |
| tool-approve | `gates=[ApprovalGate]` | `[approve]` | 사람의 승인, 서명된 승인 토큰 |
| tool-locker | `gates=[ToolLocker]` | `[locker]` | Tool 정의를 lockfile로 고정(오염된 Tool 차단) |
| tool-args | `gates=[ArgsGuard]` | `[args]` | 인자 규칙, SSRF·`../` 기본 차단 |
| agent-card-verify | `gates=[identity]` (인스턴스) | `[identity]` | MCP 서버 키와 A2A Agent Card 고정 |
| tool-delegate | `gates=[delegation]` (인스턴스) | `[delegate]` | 에이전트는 위임받은 Tool만 사용 |
| tool-policy-test | - (CI에서) | - | 권한 정책의 회귀 테스트와 diff |

모든 섹션을 주석과 함께 담고 실제로 동작을 확인한 설정 파일이 [`examples/tooljigi.full.toml`](examples/tooljigi.full.toml)에 있습니다. 섹션별 전체 설정 항목은 각 패키지의 README에 있습니다.

## 빠른 시작

```python
from tool_rbac import RBACGate          # pip install tooljigi tool-rbac
from tooljigi import Jigi

jigi = Jigi.from_file(
    "tooljigi.toml",
    gates=[RBACGate],
    principal=lambda user: {"id": user.id, "roles": user.roles},  # 사용자가 누구인지는 앱이 정함
)

@jigi.protect                       # 함수 본문이 실행되기 직전에 모든 게이트가 검사
def delete_user(user_id: str) -> None: ...

with jigi.context(current_user):    # 요청마다 한 번 (스레드·asyncio 안전)
    visible = jigi.filter(all_tools)    # 모델에게 보여줄 목록
    delete_user("u1")                   # 허용되지 않으면 ToolDenied
```

```toml
# tooljigi.toml
version = 1                        # 최상위 키는 첫 번째 [테이블]보다 위에

[jigi]
kill_switch_file = "STOP"          # 이 파일이 생기면 모든 Tool 즉시 정지

[rbac]                             # RBACGate가 읽음. tool-rbac.toml과 같은 형식
tools = ["search_docs", "get_user", "delete_user"]
# policy = "tool-rbac.toml"        # 또는 기존 정책 파일을 그대로 사용

[rbac.roles.viewer]
allow = ["search_docs", "get_*"]
```

**모든 호출에는 알려진 호출자가 필요합니다.** `jigi.context(...)` 밖에서 부른 호출(`no_context`)과, resolver가 `None`을 돌려준 호출자(`no_principal`)는 게이트와 상관없이 거부됩니다. 사용자 개념이 없는 앱은 `Jigi(..., allow_anonymous=True)`로 명시합니다. 그러면 `ctx.principal = None`으로 게이트가 판단합니다.

## 어디에 붙이나: 세 곳

tooljigi는 Tool 코드에 들어가지 않습니다. 세 곳만 한 번 건드립니다.

```toml
# ① tooljigi.toml — 규칙
version = 1

[rbac]
tools = ["search_docs", "delete_user"]

[rbac.roles.viewer]
allow = ["search_docs"]

[rbac.roles.admin]
allow = ["*"]
```

```python
# ② jigi_setup.py — Jigi를 한 번 만든다
from tool_rbac import RBACGate
from tooljigi import Jigi

jigi = Jigi.from_file("tooljigi.toml", gates=[RBACGate], principal=lambda user: {"id": user.id, "roles": user.roles})
```

```python
# ③ Tool이 실행되는 길목에 붙인다 — Tool 함수는 그대로
from tooljigi.adapters.langchain import JigiMiddleware

agent = create_agent(model, tools=[search_docs, delete_user], middleware=[JigiMiddleware(jigi)])

with jigi.context(current_user):          # 누가 요청했는지, 요청마다 한 번
    agent.invoke({"messages": [("user", "u1 사용자 삭제해 줘")]})   # viewer의 delete_user는 실행되지 않음
```

③을 붙이는 다른 방법:

```python
ToolNode(tools, **tool_node_kwargs(jigi))      # LangGraph   (tooljigi.adapters.langgraph)
mcp.add_middleware(JigiMiddleware(jigi))       # FastMCP     (tooljigi.adapters.fastmcp, 호출자는 access token에서)

@jigi.protect                                  # 프레임워크 없이: Tool 함수마다
def delete_user(user_id: str) -> None: ...
```

| 붙이는 방법 | 어디에 | 장점 | 주의 |
| --- | --- | --- | --- |
| 프레임워크 어댑터: `JigiMiddleware(jigi)`(FastMCP, LangChain), `tool_node_kwargs(jigi)`(LangGraph) | 프레임워크 설정 한 줄 | 프레임워크가 실행하는 모든 Tool을 검사. 나중에 추가한 Tool도 자동. Tool 코드는 그대로 | 프레임워크를 거친 호출만 검사합니다. 내 코드가 Tool 함수를 직접 부르면 그 호출은 검사되지 않습니다 |
| Tool 함수마다 `@jigi.protect` (또는 `jigi.execute(...)`) | Tool 함수마다 | 프레임워크 없이 어디서나. 직접 호출도 검사 | 붙이지 않은 함수는 검사되지 않습니다. 하나를 빠뜨리면 그 Tool은 통제 밖입니다 |

프레임워크가 있으면 어댑터를 쓰세요. 없으면 모든 Tool 함수에 붙이고, Tool 함수를 한 모듈에 모아 빠뜨린 것이 눈에 띄게 하세요. 권한을 바꿀 때는 `tooljigi.toml`만 고칩니다.

## 코딩 에이전트에게 맡기기

tooljigi에는 [Agent Skill](skills/add-tooljigi/SKILL.md)이 들어 있습니다. Claude Code, Codex, Cursor, GitHub Copilot, Gemini CLI 같은 에이전트가 위의 세 곳을 순서대로 붙이고, 권한 테스트까지 추가합니다.

```bash
npx skills add DavidLeeeee/tooljigi --skill add-tooljigi
```

그다음 *"이 프로젝트에 tooljigi 붙여 줘"*라고 하면 됩니다. 스킬을 못 쓰는 도구라면 아래를 붙여 넣으세요.

```text
이 프로젝트의 모든 툴 호출이 실행 직전에 검사되도록 tooljigi를 붙여 줘.
https://github.com/DavidLeeeee/tooljigi/blob/main/llms.txt 를 따를 것: 규칙은 tooljigi.toml(역할은 tool-rbac.toml),
jigi_setup.py 하나, 툴이 실행되는 곳에 한 줄, 요청마다 jigi.context(user).
역할은 모델이 아니라 우리 인증에서 가져올 것. 쓰기 전에 권한표를 먼저 보여 주고, 역할별 tool-policy-test 표도 추가해 줘.
```

## 게이트 설정 규칙

- **클래스를 등록하면** tooljigi가 그 섹션으로 게이트를 만듭니다. `gates=[RBACGate, BudgetGate]`는 `[rbac]`와 `[budget]`을 읽습니다.
- **코드에서 게이트를 직접 다뤄야 하면 인스턴스를 등록합니다.** `delegate(...)`를 부르려면 `Delegation` 객체가, 시작할 때 `refresh()`를 부르려면 `IdentityGate` 객체가 필요합니다. 이때는 같은 섹션으로 직접 만듭니다:

  ```python
  import tomllib

  with open("tooljigi.toml", "rb") as f:
      config = tomllib.load(f)
  delegation = Delegation.from_config(config["delegate"])
  identity = IdentityGate.from_config(config["identity"])
  identity.refresh()

  jigi = Jigi.from_file("tooljigi.toml", gates=[RBACGate, identity, delegation], sinks=[LoggerSink])
  ```

  인스턴스는 그대로 쓰이고, tooljigi가 섹션을 다시 적용하지 않습니다.
- **아무도 읽지 않는 섹션은 오류입니다.** `[rbca]` 같은 오타는 앱 시작 단계에서 잡힙니다. 등록하지 않는 게이트의 섹션은 지우세요.
- **경로:** `kill_switch_file`은 `tooljigi.toml` 기준이고, 게이트 섹션의 경로(`[logger] path`, `[locker] lockfile`, `[identity] known_agents`, `[rbac] policy`)는 실행 폴더 기준입니다.
- **처음 실행 전:** `tool-locker lock tools.json`으로 lockfile을 만들고, `agent-card-verify add 이름 URL --tools "접두어_*"`로 서버를 고정합니다.
- **승인:** `ApprovalGate`는 tool-budget이 한도 근처에서 낸 ask까지 모든 `ask`를 처리합니다. 승인자가 없으면 `ask`는 거부됩니다. `ask`만으로는 실행 권한이 생기지 않습니다. 어떤 게이트(예: `RBACGate`)가 허용해야 합니다.
- **버전:** tooljigi 1.0은 tool-rbac 1.1.2 이상(`RBACGate`)과 나머지 게이트 패키지의 1.0 버전과 함께 씁니다. extras(`tooljigi[all]` 등)가 맞는 버전을 설치합니다. 우회가 알려진 이전 버전의 게이트·sink를 등록하면 `Jigi(...)`가 `ConfigError`를 냅니다(`allow_old_gates=True`로 강제 실행 가능).
- **정책 변경:** tooljigi는 `tooljigi.toml`을 한 번만 읽습니다. 바꾼 정책을 적용하려면 `Jigi`를 새로 만들거나 재시작합니다(판정 캐시는 없습니다). 킬 스위치는 호출마다 읽고, tool-locker는 감지한 변경을 `reload()` 전까지 유지합니다.
- **킬 스위치:** `kill_switch_file`과 `kill_switch_env`는 항상 둘 다 확인합니다. 어느 한쪽이라도 멈추라고 하면 멈춥니다.

## 세 지점에서 통제

1. **목록:** 모델에게는 쓸 수 있는 Tool만 보입니다.
2. **실행 직전:** 모든 호출을 다시 검사합니다(`@protect`, `execute`, 어댑터). 모델이 목록에 없는 Tool을 요청해도 실행되지 않습니다. 이것이 보안 경계입니다. `check()`·`is_allowed()`·`filter()`는 판단만 하고 승인·예산 예약(`admit`)·기록을 하지 않으므로 집행에 쓰지 마세요.
3. **실행 후:** 게이트가 사용량 등을 기록하고, 감사 로그(sink)가 모든 판정을 받습니다.

## 판정 규칙

각 게이트는 `allow`(허용), `deny`(거부), `ask`(승인 필요), `modify`(인자를 바꿔 실행) 중 하나를 내거나 의견을 내지 않습니다.

- **deny > ask > modify > allow**입니다. 호출에는 `allow`(또는 `modify`)가 최소 하나 있어야 합니다. **`ask`만 있으면 거부**됩니다. `ask`는 허용된 호출에 "사람 승인"이라는 조건을 붙일 뿐, 권한을 주지 않습니다.
- **`modify`가 나오면 모든 게이트가 최종 인자로 한 번 더 검사합니다.** 앞에서 통과시킨 게이트도 실제로 실행될 인자를 다시 봅니다. 재검사에서 인자를 또 바꾸면 거부(`modify_unstable`)입니다. 승인자와 도구는 정확히 최종 인자를 받고, 게이트가 지운 인자는 사라집니다(`@protect`에서는 매개변수 기본값으로 돌아갑니다).
- 게이트 오류, 호출자 정보 없음(`allow_anonymous=True`가 아니면), 승인자 없는 ask는 모두 거부로 처리합니다.
- **사람이 승인한 뒤 모든 게이트가 실행 직전에 한 번 더 판단합니다.** 승인을 기다리는 동안 킬 스위치가 켜지거나, 역할이 회수되거나, lockfile이 바뀌면 실행되지 않습니다. 승인은 승인자가 본 인자와 승인을 요청한 게이트에만 유효합니다. 인자가 달라지거나 다른 게이트가 새로 승인을 요구하면 거부(`changed_during_approval`)입니다.
- 게이트는 호출 정보(`args`, `meta`)를 중첩된 값까지 읽기 전용으로 받습니다. `OrderedDict`, `defaultdict` 같은 모든 mapping과 list·set의 하위 클래스도 읽기 전용 사본이 됩니다. `args`는 읽기 전용 `dict`라서 `json.dumps`로 바로 해시할 수 있습니다. 도구는 게이트가 검사한 값의 복사본을 받습니다(`@protect` 포함). 그래서 검사 뒤에 다른 스레드가 원본을 바꿔도 도구에 닿지 않습니다. 복사본은 기본 타입(`dict`, `list`, `set`)이며, named tuple은 타입을 유지합니다.
- **tooljigi에는 타임아웃이 없습니다.** 끝나지 않는 게이트·승인자는 그 호출을 막아 둘 뿐 실행시키지 않습니다. 네트워크를 쓰는 게이트는 자체 타임아웃을 둡니다(패밀리 게이트는 모두 있음).
- `@protect`는 메서드의 `self`/`cls`만 게이트에서 뺍니다. 일반 함수의 첫 매개변수 이름이 `self`/`cls`여도 게이트가 검사합니다. 제너레이터 함수는 `@protect`할 수 없습니다(본문이 검사 뒤 순회할 때 실행되므로).
- 게이트의 예외 메시지와 reason에 인자 값을 넣지 마세요. 로그와 감사 sink로 갑니다. tooljigi는 게이트 예외를 ERROR에는 타입만, 내용은 DEBUG에만 남깁니다.
- 모든 판정에는 각 게이트의 답이 순서대로 담긴 `trail`이 붙습니다. 감사 로그에서 호출이 *왜* 실행됐는지 볼 수 있습니다.
- 도구 **안에서** 난 오류(중첩된 보호 호출의 거부 포함)는 그 도구의 오류로 보고합니다. 도구는 이미 실행됐으므로 "이 호출은 거부됨"으로 바꾸지 않습니다.
- sink는 `receives_results = True`일 때만 도구 결과를 받습니다(결과에 비밀 정보가 있을 수 있음). `filter()`는 숨긴 도구만 sink에 알립니다(`list_events="all"`/`"none"`으로 변경).
- `allowed` 속성만 있는 결과(0.x에서 허용)는 1.0부터 거부됩니다. tool-rbac은 `RBACGate`를 등록하세요.
- 어댑터(FastMCP, LangGraph/LangChain)는 실행 단계에서도 `ctx.meta["tool"]`에 실제로 실행될 도구를 넘깁니다. tool-locker가 실행 직전에 정의를 다시 비교합니다. FastMCP 어댑터는 클라이언트가 `tools/list`로 받는 MCP 형태를 넘기므로, `tools/list` 결과 그대로 lock을 만들면 됩니다. 버전을 지정한 호출(`_meta.fastmcp.version`)은 그 버전으로 검사하고 그 버전에 고정해 실행합니다.

## 어댑터 사용 시 주의

- **순서:** 게이트는 도구 바로 앞에 있어야 합니다. LangChain에서 `JigiMiddleware` 뒤에 Tool 호출을 감싸는 미들웨어(`ToolRetryMiddleware`, 인자 변경)가 있으면 검사 없이 재실행되거나 다른 인자로 실행됩니다. `checked_middleware([...])`가 순서가 틀리면 오류를 냅니다. FastMCP에서는 요청을 바꾸는 미들웨어 뒤에 `JigiMiddleware`를 추가합니다.
- **호출자는 앱이 정합니다.** FastMCP 기본값은 검증된 `AccessToken`입니다(토큰이 없으면 호출자 없음 → 거부). LangGraph의 `runtime.context`는 그래프를 호출한 쪽이 채우므로, LangGraph Server에서는 API 클라이언트가 보낸 값입니다. 인증 결과로 호출자를 정하세요.
- **세션:** tool-budget의 세션 한도와 반복 감지는 `ctx.session` 단위입니다. LangGraph·LangChain은 실행의 `thread_id`(또는 활성 `jigi.context`의 session)를 씁니다. FastMCP는 기본으로 세션을 넣지 않습니다(stateless 연결에서는 `session_id`가 요청마다 바뀜). 서버가 관리하는 id를 `session_from=`으로 넘기세요. 세션이 필요한데 없으면 tool-budget이 거부합니다(`budget_no_session`). 클라이언트가 세션 id를 고를 수 있다면 `user_max_*` 한도를 함께 두세요.
- **게이트는 원시 인자를 봅니다:** 프레임워크가 스키마로 검증·변환(`"10"` → `10`, 기본값 채우기)하기 전의 값입니다.
- `str(ToolDenied)`에는 게이트와 reason이 들어 있습니다. 로그에는 남기되 모델이나 최종 사용자에게 보내지 마세요(어댑터는 `deny_message`만 보냅니다).
- 오버헤드: 게이트 1~8개에서 호출당 약 15~25 µs, `RBACGate`+`ArgsGuard`+`BudgetGate` 조합에서 약 60~90 µs입니다(`benchmarks/overhead.py`).
- 게이트는 선택적으로 `admit(ctx)`를 가질 수 있습니다. 허용된 호출이 실행되기 직전에 한 번 불리며, 여기서 예약(예: 예산 차감)하고 필요하면 거부합니다. `check`는 아무것도 바꾸면 안 됩니다.

## 하지 않는 것

- 인증(사용자가 누구인지는 앱이 정합니다)
- 샌드박스(같은 프로세스 안의 통제 계층입니다. 악성 코드 격리는 샌드박스와 함께 쓰세요)
- 정책 언어(필요하면 OPA·Cedar를 게이트에서 호출하세요)

## 0.x에서 1.0으로

달라진 점은 패키지별로 [MIGRATING.md](MIGRATING.md)에 정리했습니다. 보안 수정은 최신 minor 릴리스와, 6개월 동안 그 직전 minor 릴리스에 제공됩니다([SECURITY.md](SECURITY.md)).

자세한 내용은 [영문 README](README.md)를 참고하세요.
