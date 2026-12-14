# tooljigi (툴지기)

**AI 에이전트의 Tool 문지기.** 툴지기 = Tool + 문지기.
권한·감사·비용·승인 같은 작은 게이트들을 엮어서, 에이전트의 모든 Tool 호출을 실행 직전에 통제합니다. FastMCP·LangGraph·LangChain에 어댑터 하나로 붙고, 런타임 의존성은 0개입니다.

```bash
pip install tooljigi                  # 코어: 표준 라이브러리만
pip install "tooljigi[fastmcp]"       # + FastMCP 미들웨어
pip install "tooljigi[langchain]"     # + LangChain create_agent 미들웨어
pip install "tooljigi[rbac]"          # + tool-rbac (역할별 권한)
```

## 필요한 것만 골라 쓰기

모든 게이트 패키지는 **혼자서도** 동작합니다. 예를 들어 tool-rbac는 tooljigi 없이 쓸 수 있습니다. 여러 게이트를 함께 쓰고, 설정 파일 하나와 프레임워크 어댑터 한 벌로 관리하고 싶을 때 tooljigi를 더하면 됩니다.

게이트와 tooljigi는 서로 import하지 않습니다. 공개 규약인 [Tool Call Decision Spec](spec/decision-spec.md)으로만 연결됩니다.

## 세 지점에서 통제

1. **목록:** 모델에게는 쓸 수 있는 Tool만 보입니다.
2. **실행 직전:** 모든 호출을 다시 검사합니다. 모델이 목록에 없는 Tool을 요청해도 실행되지 않습니다. 이것이 보안 경계입니다.
3. **실행 후:** 게이트가 사용량 등을 기록하고, 감사 로그(sink)가 모든 판정을 받습니다.

## 판정 규칙

각 게이트는 `allow`(허용), `deny`(거부), `ask`(승인 필요), `modify`(인자를 바꿔 실행) 중 하나를 내거나 의견을 내지 않습니다.

**deny > ask > modify > allow**이고, **아무도 allow하지 않으면 거부**입니다. 게이트 오류, 호출자 정보 없음, 승인자 없는 ask는 모두 거부로 처리합니다.

## 예시

```python
from tooljigi import FunctionGate, Jigi

jigi = Jigi.from_file("tooljigi.toml", gates=[rbac], principal=lambda user: user.roles)

@jigi.protect
def delete_user(user_id: str) -> None: ...

with jigi.context(current_user):
    visible = jigi.filter(all_tools)   # 모델에게 보여줄 목록
    delete_user("u1")                  # 허용되지 않으면 ToolDenied
```

`tooljigi.toml`의 `[jigi]` 섹션에서 기본 허용 목록과 킬 스위치(파일이나 환경 변수로 즉시 정지)를 설정할 수 있습니다. 자세한 내용은 [영문 README](README.md)를 참고하세요.

## 하지 않는 것

- 인증(사용자가 누구인지는 앱이 정합니다)
- 샌드박스(같은 프로세스 안의 통제 계층입니다. 악성 코드 격리는 샌드박스와 함께 쓰세요)
- 정책 언어(필요하면 OPA·Cedar를 게이트에서 호출하세요)
