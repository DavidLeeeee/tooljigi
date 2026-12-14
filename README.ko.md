# tooljigi (툴지기)

**AI 에이전트의 Tool 문지기.** 툴지기 = Tool + 문지기.
권한·감사·비용·승인 같은 작은 게이트들을 엮어서, 에이전트의 모든 Tool 호출을 실행 직전에 통제합니다. FastMCP·LangGraph·LangChain에 어댑터 하나로 붙고, 런타임 의존성은 0개입니다.

```bash
pip install tooljigi                  # 코어: 표준 라이브러리만
pip install "tooljigi[fastmcp]"       # + FastMCP 미들웨어
pip install "tooljigi[langchain]"     # + LangChain create_agent 미들웨어
pip install tooljigi tool-rbac        # 게이트는 각자 별도 패키지로 설치
```

## 필요한 것만 골라 쓰기

모든 게이트 패키지는 **혼자서도** 동작합니다. 예를 들어 tool-rbac는 tooljigi 없이 쓸 수 있습니다. 여러 게이트를 함께 쓰고, 설정 파일 하나와 프레임워크 어댑터 한 벌로 관리하고 싶을 때 tooljigi를 더하면 됩니다. 쓰고 싶은 게이트를 설치하고, 등록하고, `tooljigi.toml`에 그 게이트의 섹션을 적습니다.

| 패키지 | 등록 | 섹션 | 하는 일 |
| --- | --- | --- | --- |
| tool-rbac 1.1+ | `gates=[RBACGate]` | `[rbac]` | 역할별 Tool 허용·거부 |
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
- **승인:** `ApprovalGate`는 tool-budget이 한도 근처에서 낸 ask까지 모든 `ask`를 처리합니다. 승인자가 없으면 `ask`는 거부됩니다.
- **버전:** `RBACGate`는 tool-rbac 1.1 이상, tool-locker와 tool-approve 연동은 tooljigi 0.2 이상이 필요합니다.

## 세 지점에서 통제

1. **목록:** 모델에게는 쓸 수 있는 Tool만 보입니다.
2. **실행 직전:** 모든 호출을 다시 검사합니다. 모델이 목록에 없는 Tool을 요청해도 실행되지 않습니다. 이것이 보안 경계입니다.
3. **실행 후:** 게이트가 사용량 등을 기록하고, 감사 로그(sink)가 모든 판정을 받습니다.

## 판정 규칙

각 게이트는 `allow`(허용), `deny`(거부), `ask`(승인 필요), `modify`(인자를 바꿔 실행) 중 하나를 내거나 의견을 내지 않습니다. **deny > ask > modify > allow**이고, **아무도 allow하지 않으면 거부**입니다. 게이트 오류, 호출자 정보 없음, 승인자 없는 ask는 모두 거부로 처리합니다.

## 하지 않는 것

- 인증(사용자가 누구인지는 앱이 정합니다)
- 샌드박스(같은 프로세스 안의 통제 계층입니다. 악성 코드 격리는 샌드박스와 함께 쓰세요)
- 정책 언어(필요하면 OPA·Cedar를 게이트에서 호출하세요)

자세한 내용은 [영문 README](README.md)를 참고하세요.
