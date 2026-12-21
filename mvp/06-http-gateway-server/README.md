# 06 HTTP Gateway Server

MVP 여섯 번째 작업 구역입니다.

목표는 MVP 2의 인메모리 원격 게이트웨이 코어를 실제 HTTP 요청 경계에 붙이는 것입니다. 새 정책 판단을 만들지 않고, 이미 구현된 `S0_GATEWAY_*` 검사와 등록 검사, MVP 5 IP 딜레이 보조 수단을 HTTP 어댑터에서 실행합니다.

## Scope

- 실제 HTTP 요청을 `GatewayRequest`로 변환
- `POST /mcp`를 기존 `RemoteMcpGateway`로 전달
- `OPTIONS /mcp` CORS preflight 응답
- 잘못된 경로, 메서드, content type, 헤더는 MVP 1 WAF 규칙으로 차단
- IP·헤더 키별 요청 횟수를 MVP 5 딜레이 계산에 연결
- 표준 라이브러리 `http.server` 기반 개발용 서버 제공
- 최초 사용 시 관리자가 등록한 서버 신원 정보를 기록하고, 이후 `tools/list`·`tools/call` 전에 기록 및 정책과 대조
- `--live-tools`에서 원 서버 도구 목록을 조회·검사·캐시하고 허용된 호출만 실제 원 서버에 전달
- `--correlation-interval`(기본 300초)마다 지난 `--correlation-lookback`(기본 24시간)의 감사 이벤트에 상관 규칙을 돌려 새 일치를 `correlation_alert`로 기록(D6-25). 재시작하면 로컬 사본에서 조회 범위만큼 다시 읽습니다
- `--audit-log <경로>`에서 M1 감사 이벤트를 JSON Lines로 저장(`path: remote`, 월 단위 회전, `--audit-retention-days` 기본 180). 게이트웨이 판정 이벤트에 로그인 사용자·OAuth 클라이언트를 붙이고, 입구 거부·IP 지연·차단·자격증명 저장소 장애·운영자 서버 승인도 기록. 형식은 [architecture.md](../../Docs/Core_mds/architecture.md#m1-감사-기록)

- 운영 서버 `--server asgi` (D6-28): 표준 라이브러리로 짠 ASGI 앱([http_gateway/asgi.py](http_gateway/asgi.py))을 uvicorn이 띄웁니다. IP 지연은 `asyncio.sleep`으로 기다려 스레드를 붙잡지 않고, 원 서버 호출·Secrets Manager·파일 쓰기는 스레드 풀에서 돌립니다. 본문은 1 MB + 1바이트까지만 읽고 넘치면 입구 규칙이 413으로 거부합니다. uvicorn은 `proxy_headers=False`로 띄워 클라이언트 주소를 바꾸지 않게 하고, 신뢰할 프록시는 `--trusted-proxy`로만 정합니다. `--asgi-keep-alive`(기본 5초), `--asgi-limit-concurrency`(넘으면 503)를 줄 수 있습니다. 개발용 `--server dev`(기본)는 그대로입니다

- 개발용 API 문서 `--api-docs`: `/docs`에 Swagger UI, `/openapi.json`에 `/mcp` 설명(OpenAPI 3.1)을 냅니다. 루프백 `--host`에서만 켜지고 `--public-url`·`--trusted-proxy`와 함께 쓰면 시작을 거부합니다. 끄면(기본) 두 경로는 다른 경로처럼 입구 규칙이 404로 막습니다. Swagger UI 파일은 jsdelivr의 `swagger-ui-dist@5.34.1`을 SRI 해시로 고정해 불러오므로 브라우저가 인터넷에 접속할 수 있어야 합니다. 화면의 "Try it out"은 `Origin` 헤더를 보내므로, 그 주소(예: `http://127.0.0.1:8765`)가 `servers.json`의 `allowed_origins`에 없으면 403으로 막힙니다. 검사 규칙은 바꾸지 않았습니다. 화면에는 개발자를 위한 로컬·원격 연결 구성, 공격 유형별 규칙 ID와 판정, tools/list·tools/call 처리 순서, HTTP 요청 예시, 적용 경계가 나오며 그 아래에 API 명세가 나옵니다. 검증 결과는 이 문서의 [검증 기록](#검증-기록-2026-11-10)에 따로 둡니다

## Out of Scope

- 기본 정적 데모 모드에서의 실제 upstream MCP 네트워크 호출
- C2 OAuth 중계
- C3 원 서버 토큰 보관
- 사용자 계정·조직 단위 rate limit
- ChatGPT 개발자 모드 강제 방법
- 서버 URL 뒤 원격 운영 주체 인증, 클라이언트의 게이트웨이 경유 강제, 원 서버의 실시간 정의 검증

## Files

| File | Purpose |
| --- | --- |
| `http_gateway/models.py` | HTTP 요청/응답 모델 |
| `http_gateway/adapter.py` | HTTP 요청을 게이트웨이 코어와 IP 딜레이에 연결 |
| `http_gateway/server.py` | 표준 라이브러리 HTTP 서버 |
| `http_gateway/demo.py` | 실행 데모 |
| `http_gateway/api_docs.py` | 개발용 Swagger UI와 OpenAPI 설명 (`--api-docs`) |
| `http_gateway/assets/` | 사용자 안내 화면, 데스크톱·모바일 보호 경로 그림, 화면 스타일 |
| `DECISIONS.md` | 사용자 검토가 필요한 미확정 방어 방식 |

## Run

From this folder:

```powershell
$env:PYTHONPATH = "../../src;../01-policy-engine-cleanup;../02-remote-gateway-mcp;../03-server-registration-config;../05-indirect-injection-throttle"
python -m http_gateway.demo
```

Development server:

```powershell
# 저장소 루트에서 정적 데모 실행
$env:PYTHONPATH = "src;mvp/01-policy-engine-cleanup;mvp/02-remote-gateway-mcp;mvp/03-server-registration-config;mvp/05-indirect-injection-throttle;mvp/06-http-gateway-server"
python -m http_gateway.server --host 127.0.0.1 --port 8765 --enroll
# Swagger 화면까지: 위 명령에 --api-docs를 붙이고 http://127.0.0.1:8765/docs 를 엽니다
```

실제 원 서버를 쓰려면 등록 설정의 URL을 변경하고,
[MVP 4 조회 전용 CLI](../04-tools-list-relay/README.md#run)로 각 도구의 설명문과
`inputSchema`의 SHA-256 해시를 검토해 `servers.json` 및 정책 파일에 기록합니다.
샘플의 `sha256:example` 등은 실제 해시가 아니므로 실조회 모드에서 해당
도구는 `review`로 숨겨집니다. 그 뒤 다음과 같이 실행합니다.

```powershell
$env:PYTHONPATH = "src;mvp/01-policy-engine-cleanup;mvp/02-remote-gateway-mcp;mvp/03-server-registration-config;mvp/04-tools-list-relay;mvp/05-indirect-injection-throttle;mvp/06-http-gateway-server;mvp/07-tools-call-upstream-relay"
python -m http_gateway.server --live-tools --enroll
```

이 예시는 인증 없이 도구 호출을 중계하므로, 시작할 때 확인 창이나 터미널에서 실행 여부를 묻습니다(D6-48).

실조회 모드에서는 최초 목록 조회 후 서버의 `ttlMs` 범위 안에서 최대 60초간
공개 목록을 캐시합니다. 비공개 목록은 사용자 인증 맥락을 구분할 수 없어 캐시하지
않습니다. 변경 알림을 받으면 캐시를 폐기하고 다음 목록/호출 시 다시 조회합니다.
`refresh_before_call_tools`에 지정한 도구는 호출 직전에 새 목록을 받습니다.
알림 미지원 서버는 캐시 만료 시 다시 조회하며, 재조회 실패 시 기존 목록으로
호출하지 않습니다. 서버별 목록 장애는 다른 서버의 도구 목록을 막지 않습니다.

첫 실행은 `--enroll`을 붙입니다. 서버가 처음 사용될 때 등록 설정의 이름,
네임스페이스, 전송 방식, URL, 출처를 정책과 비교하고
전용 상태 폴더의 `stage0-approvals.json`에 기록합니다. 기록 파일은 Git에서 제외되며
운영자가 읽기·쓰기 권한을 통제해야 합니다. 다음 실행부터는 `--enroll` 없이
실행합니다. 기록이 사라지면 기본 실행은 중단되고, 새 서버 또는 URL 변경은
명시적으로 다시 승인하기 전까지 차단됩니다.

```powershell
# 서버 등록 설정을 검토한 뒤, 변경된 서버 한 곳만 재승인
python -m http_gateway.server --approve-server company-tools
```

### 원격 서버의 Registry 신원 확인 (1단계, D6-59)

한 줄 요약: 게이트웨이에 적은 원격 서버 주소가 공식 MCP Registry에 그 서버 이름으로 등록된 주소인지 대조하는 기능.

- 목적
  - 가게 이름(Registry 이름)과 실제 찾아가는 주소(설정 URL)가 맞는지 확인
  - 이름만 그럴듯하게 붙인 다른 주소로 연결되는 신원 위장(공격 유형 ①) 방지
- 적용 대상 (선택형)
  - `servers.json` 서버 항목에 `registry`를 적은 서버만 확인
  - `registry`가 없는 서버는 지금처럼 관리자 승인(0단계)만으로 운영. Registry에 없는 실제 원격 서버도 있기 때문
- 설정 예

  ```json
  {
    "name": "siemens",
    "namespace": "siemens",
    "transport": "streamable_http",
    "url": "https://mcp.siemens.com/mcp",
    "registry": {"name": "com.siemens.mcp/siemens", "version": "1.20261104.0"},
    "tools": []
  }
  ```

  - `name`: Registry의 전체 서버 이름 (`네임스페이스/이름`)
  - `version`: 정확한 버전. `latest`는 거부
  - 둘 중 하나만 적거나 다른 키를 넣으면 설정 오류로 시작 거부
- 확인 시점
  - 게이트웨이 시작 시
  - `--approve-server <서버>` 실행 시
- 확인 내용 (하나라도 어긋나면 차단)

  | 확인 | 실패 코드 |
  | --- | --- |
  | 서버 이름이 `네임스페이스/이름` 형식인지 | `S1_REGISTRY_ID_INVALID` |
  | 정책의 `trusted_registry_publishers`가 비어 있지 않다면 네임스페이스가 그 안에 있는지 | `S1_REGISTRY_PUBLISHER_NOT_ALLOWED` |
  | 버전이 정확한 값인지 | `2-A5_VERSION_NOT_PINNED` |
  | 그 버전이 Registry에 게시돼 있는지 | `S1_PACKAGE_NOT_PUBLISHED` |
  | 기록의 이름·버전이 일치하고 상태가 `active`인지 | `S1_REGISTRY_ID_MISMATCH` |
  | 설정 URL이 그 버전의 `remotes` 중 `streamable-http` 주소와 글자 그대로 같은지 | `S1_REMOTE_NOT_LISTED` |
  | Registry에 접속할 수 있는지 | `S1_METADATA_UNAVAILABLE` |

- 실패하면
  - 그 서버만 빼고 게이트웨이 시작 (다른 서버는 영향 없음)
  - 뺀 서버는 도구 목록에 안 나오고 호출도 거부
  - 터미널에 `mcp-guard: <서버> left out (<코드>)` 출력
  - `--approve-server`는 승인하지 않고 오류로 종료
  - M1 감사 기록에 `integration_checked`(차단, 코드, Registry 이름·버전·URL) 기록. 통과도 같은 유형으로 기록
- 한계
  - 실행 중 Registry 상태 변화(삭제·폐기)는 다음 재시작 때 반영
  - URL은 글자 그대로 비교. 끝의 `/` 차이도 불일치, `{tenant}` 같은 템플릿 주소는 대조 불가 (처음 3,000개 기록 중 해당 서버 4개)
  - Registry는 이름 소유(네임스페이스)만 검증하고 실제 운영 주체는 검증하지 않음
  - `registry`를 적지 않은 서버에는 `trusted_registry_publishers`가 적용되지 않음

### 세션 오염과 외부 전송 차단 (M4)

원 서버 도구를 호출해 결과가 돌아오면 그 세션을 오염으로 표시합니다(전용 상태 폴더의 `sessions/`,
재시작 후에도 유지). 오염된 세션에서는 데이터를 밖으로 보낼 수 있는 도구(D6-42)를 `tools/list`에서
빼고, 호출해도 원 서버에 보내지 않습니다. 새 세션에서는 다시 쓸 수 있습니다. ChatGPT는 대화마다 세션이 나뉘지만, Claude·Gemini·Codex는 대화 ID를 보내지 않아 세션이 "그 클라이언트의 사용자"라서 새 대화를 열어도 같은 세션입니다. 그래서 로그인한 사용자는 `/approve` 페이지의 **새 세션 시작** 버튼으로 새 세션을 엽니다(`http_gateway/session_epochs.py`, 감사 이벤트 `session_reset`). 이전 세션의 오염 기록은 그대로 남고, 버튼은 로그인한 브라우저와 폼 토큰이 있어야 눌리므로 대화나 도구 결과가 대신 누를 수 없습니다. 게이트웨이는 어느 대화를 이어 쓰는지 모르므로, 페이지와 차단 메시지는 "새 대화를 먼저 연 다음 누르라"고 안내합니다. `--auth oauth`와 `--live-tools`이면 이 페이지가 열립니다. `--auth oauth`에서는
세션이 로그인한 사용자에 묶이고, 인증 없이 실행하면 클라이언트가 보낸 세션 헤더를 씁니다.
이 경우 새 세션 ID로 오염을 피할 수 있어서, 게이트웨이는 시작 전에 멈추고 경고합니다(D6-48).
실제 클라이언트(Claude Code 등)는 이 헤더를 보내지 않습니다. 헤더 없는 요청은 모두 하나의 공용 세션으로 묶여서,
그중 누구라도 도구 결과를 받으면 헤더 없는 모든 클라이언트의 전송 도구가 막힙니다(2026-11-10 결정, 닫힘 방향).
로그인이 없어 새 세션 버튼을 쓸 수 없으므로, 풀려면 게이트웨이를 멈추고 상태 폴더의 `sessions/`에서 오염 기록을 지웁니다.
화면이 있으면 확인 창, 없으면 터미널에서 묻고, 둘 다 없으면(Docker, CI) `--accept-unbound-sessions`를
줘야 시작합니다. 허용한 기록은 `startup_override` 감사 이벤트로 남습니다.
도구 응답에 외부 전송을 유도하는 문구가 있으면 `response_classified` 감사 기록만 남깁니다(B).

### 오염 세션의 예외 승인 (3-A4, D6-49)

`--allow-taint-exceptions`(`--auth oauth`, `--live-tools` 필요)를 켜면, 관리자가 허용한 외부 전송 도구 가운데
사용자가 고른 것은 오염된 세션에서도 호출마다 본인 승인을 받고 쓸 수 있습니다.

```powershell
python -m http_gateway.exceptions allow mail:send_email   # 사용자가 고를 수 있게 허용
python -m http_gateway.exceptions list                    # 허용 목록과 사용자별 지정
python -m http_gateway.exceptions revoke --user alice mail:send_email
```

- 사용자는 `/approve`에 로그인해 허용된 도구를 본인 예외로 지정합니다. MCP 호출로는 바꿀 수 없습니다.
- 오염된 세션에서 예외 도구를 부르면 원 서버에 보내지 않고, 승인 페이지 링크를 담은 오류로 답합니다. 사용자는
  페이지에서 입력 원문을 보고 승인하고, 대화에서 같은 입력으로 다시 요청합니다.
- 승인은 그 사용자·세션·도구·입력 해시에 묶이고, 10분 안에 한 번만 쓰입니다. 링크만으로는 승인되지 않고, 요청을
  만든 사용자로 로그인해야 합니다. 4,000자를 넘는 입력은 다 보여 줄 수 없어 승인 없이 차단합니다.
- 승인 요청은 다른 상태 파일 옆의 권한 제한 파일 `approval-requests.json`에 원문 입력과 함께 저장되어 게이트웨이 재시작 뒤에도 복구됩니다. 만료된 입력은 다음 보호된 도구 호출에서 정리합니다. 승인·거부·만료는 감사 기록에 남습니다. 이 파일은 게이트웨이 한 대 운영용이며 여러 대가 함께 쓰는 저장소는 아닙니다.
- Windows에서는 새 승인 요청 파일을 쓰기 전에 상속 권한을 제거하고 실행 계정 권한만 부여합니다. 기존 파일도 시작 시 상속 권한을 제거하지만, 이미 별도로 부여된 권한은 남으므로 운영자가 확인해야 합니다. 상태 폴더의 쓰기 권한도 제한해야 다른 계정이 파일을 바꾸는 일을 막을 수 있습니다.

#### 전용 상태 폴더

기본 실행도 전용 상태 폴더를 요구합니다. Windows 기본 위치는 실행 계정의
`%LOCALAPPDATA%\mcp-guard\private-state`이고, Linux/macOS 계열은
`$XDG_STATE_HOME/mcp-guard` 또는 `~/.local/state/mcp-guard`입니다.
게이트웨이를 멈춘 상태에서 기존 `.mcp-guard` 밖에 폴더를 준비합니다.

```powershell
python -m http_gateway.state_storage "$env:LOCALAPPDATA\mcp-guard\private-state" --migrate-from .mcp-guard
python -m http_gateway.server [기존 실행 옵션]
```

처음 설치해 이전 상태가 없으면 `--migrate-from .mcp-guard`를 생략합니다. 기존 상태가 있으면 준비 명령으로 이전한 뒤에만 게이트웨이가 시작됩니다. 준비 명령은 폴더에 실행 계정 권한을 설정하고 기존 파일을 복사합니다. 게이트웨이는 기본 실행에서도 폴더와 바로 위 폴더의 권한을 검사하고, 승인·오염·세션·OAuth 상태를 전용 폴더에 둡니다. `--audit-log`를 사용한다면 로그 경로도 전용 폴더 안에 지정해야 합니다. 관리자용 `http_gateway.exceptions`와 `http_gateway.review`도 같은 기본 위치를 사용합니다. 다른 위치를 쓰려면 세 명령에 동일한 `--state-dir`을 전달합니다. 기존 폴더는 자동 삭제하지 않으므로 새 게이트웨이가 정상 동작하는지 확인한 뒤 별도로 정리합니다.

개별 `--approvals`·`--oauth-state`·`--signing-key`·`--upstream-tokens` 경로를 지정할 때도 전용 폴더 안이어야 합니다. 같은 계정으로 실행되는 프로그램은 이 권한 제한으로 막을 수 없습니다.
- 실제 클라이언트·브라우저로는 확인하지 않았습니다.

### 바뀐 도구 정의의 재승인 (D6-45)

`--live-tools`에서 승인된 도구의 정의가 바뀌거나 새 도구가 나타나면 숨기고
전용 상태 폴더의 `pending-definitions.json`에 올립니다. 관리자는 게이트웨이 서버에서 확인하고
승인합니다. 게이트웨이는 다음 요청에서 반영하므로 재시작이 필요 없습니다.

```powershell
python -m http_gateway.review list
python -m http_gateway.review show company-tools:company.search
python -m http_gateway.review approve company-tools:company.search --schema-hash <show가 보여 준 값>
```

`--allow-user-reapproval`(`--auth oauth` 필요)을 켜면 로그인한 사용자가 `/review`에서 위험이
낮은 변경을 본인에게만 수락할 수 있습니다. 관리자는 `acceptances`와 `revoke`로 확인·취소합니다.
설계와 규칙은 [REAPPROVAL.md](REAPPROVAL.md)에 있습니다.

현재 이 기록은 실제 원격 서버의 소유자 증명이나 코드 무결성 검증이 아닙니다.
`tools/list`/`tools/call`의 도구별 정책 검사는 계속 수행됩니다. 변경된 설정
파일을 반영하려면 게이트웨이를 재시작해야 합니다.

## 검증 기록 (2026-11-10)

### 요약
- 전체 흐름 시나리오 19단계: **19/19 통과** (B 분류기 켬)
- Swagger와 같은 요청으로 본 규격 검사: **27/27 통과**
- Swagger 화면 Try it out 4건: **예상 응답과 일치**
- 단위 테스트: **540개 통과**, 2개 건너뜀
- Docker 샌드박스 격리: **4/4 통과**
- B 분류기 실제 모델: **4/4 통과**
- 1단계 실제 조회(공식 Registry·npm·OSV): 실제 서버 2개 통과(저장소 주소 있는 것·없는 것), 변조 8종 모두 차단
- 1단계 PyPI·Docker 실제 조회: 경로마다 실제 서버 1개 통과, PyPI 서버 프로그램 변조 차단
- 원격 서버 Registry 신원 확인: 실제 Registry 원격 서버 20개 통과, 주소 불일치 등 3종 차단, 실제 게이트웨이 시작 경로 2/2 설계대로
- **실제 배포 1차(AWS Lightsail)**: 공개 HTTPS 주소에서 실제 claude.ai 로그인·목록(승인 도구만)·호출·오염 표시까지 동작, 배포 중 CIMD 로그인 오류 발견·수정 (4-12)
- L3 설정 복원(실제 Claude Code 2.1.319): 우회 시도 5종 복원·비독점 1종 유지, 구멍 2개 확인 → 기본 범위 `claude mcp add`는 수정 후 재확인 통과, **감시 간격 사이 실행은 남음**
- DynamoDB Local 공유 상태: 저장소 **9/9**, 게이트웨이 2대 **8/8 통과**
- 실제 공식 MCP 서버(server-memory 2.1.0)를 래퍼·샌드박스 뒤에서 실행: **7/7 통과**
- **실제 Claude Code 2.1.319**: HTTP 연결·목록·호출 성공, 메일을 읽은 뒤 전송 차단, 로컬 경로(L2·L4) 3/3 설계대로

### 검증 조건
- 환경: Windows 11, Docker 29.6.2, 데모 원 서버(메일·문서 검색)
- 추가 환경: DynamoDB Local 3.3.2(AWS가 제공하는 에뮬레이터), 공식 MCP 서버 server-memory 2.1.0
- 실제 클라이언트: Claude Code 2.1.319 (사용자 로그인, 임시 설정 파일만 사용)
- 실제 외부 서비스: 공식 MCP Registry, npm, PyPI, OSV (읽기 전용 조회, 로그인 없음)
- 실제 Docker 경로: Docker MCP gateway v0.43.3 (`docker mcp`)
- 기준 설계: A-01·A-02, 구현 현황 v14
- 효력: 실행한 날의 결과이며, 이후 코드에 대한 보장 아님
- 갱신: 코드 변경 시 재실행 후 수정
- 구분
  - 실동작: 게이트웨이·원 서버·컨테이너·실제 클라이언트를 띄워 요청으로 확인
  - 단위: 자동 테스트로만 확인

### 1. 요청 흐름 (워크플로우)

| 순서 | 단계 | 역할 | 검증 | 결과 |
|---|---|---|---|---|
| 0 | 버전 확인 | server/discover로 지원 버전·기능 안내 | 실동작 (Claude Code) | 공식 DiscoverResult 형식으로 게이트웨이 자신의 정보만 응답, 원 서버 안내문 미전달 |
| 1 | 0단계 입구 | 경로·메서드·형식·크기·출처·헤더 대조 | 실동작 | 규칙 11건 모두 의도대로 거부·통과 |
| 2 | IP 지연 (보조) | 과다 요청 지연, 반복 시 429 | 실동작 | 37번째 요청부터 지연, 43번째에 429(10분) |
| 3 | C2 로그인 | OAuth 등록·PKCE·로그인·토큰 | 실동작 | 토큰 없으면 401, 전 과정 통과 |
| 4 | 2단계 등록 검사 | 승인 도구만 노출, B 보류, M5 설명문 대체 | 실동작 (Claude Code 포함) | get_time 보류로 모델에게 보이지 않음 |
| 5 | 원 서버 중계 | 허용된 호출만 원 서버로 전달 | 실동작 (Claude Code 포함) | search_docs 결과 중계 |
| 6 | 3단계 응답 처리 | 응답받은 세션 오염 표시, B 응답 신호 | 실동작 (Claude Code 포함) | 세션 헤더 없는 클라이언트는 공용 세션으로 묶어 오염 표시 |
| 7 | 4단계 봉쇄 | 오염 세션 외부 전송 차단, M4 값 정책, 3-A4 승인 | 실동작 (Claude Code 포함) | 차단·bcc 탐지·승인 1회 통과·새 세션 |
| 8 | M1 감사 | 모든 판정을 규칙 코드·결정 모델과 함께 기록 | 실동작 | 입구 거부·전송 차단 포함 기록 확인 |

### 2. 구성 요소별

| 영역 | 구성 요소 | 실동작 확인 | 단위 테스트 |
|---|---|---|---|
| 0단계 진입 | L 로컬 진입 강제 (L1~L4) | 실제 Claude Code + L1 설정 생성 + L2 래퍼 + L3 재래핑 + L4 훅 | 42개 + 추가 1개 통과 |
| 0단계 진입 | C 클라우드 진입 (C1~C3) | C2 로그인 전 과정 (데모 클라이언트) | 78개 통과 |
| 0단계 진입 | 코어 0단계 (서버 승인·입구 규칙) | 입구 규칙, 재시작 후 승인 기록 유지, server/discover | 58개 통과 |
| 0단계 진입 | IP 지연 (보조) | 지연·429 | 30개 통과 |
| 검사 코어 | M1 중계·감사 기록 | 감사 기록, 실제 클라이언트 요청 기록 | 46개 통과 |
| 검사 코어 | 1단계 정상 연동 (출처·패키지·소유권·B 점수·원격 Registry 신원) | npm·PyPI·Docker 경로 각 실제 서버, 원격 Registry 신원 (실제 게이트웨이 시작 경로) | 62개 + 추가 9개 통과 |
| 검사 코어 | 2단계 등록 검사 (M2·M3·M5·B) | B 보류, M5, 이름 헤더 위조, 정의 해시 변경 | 85개 통과 |
| 검사 코어 | 3·4단계 (M4 오염·값 정책·3-A4 승인) | 시나리오 전 과정, 실제 Claude Code 전송 차단 | 66개 통과 |
| 검사 코어 | 상태 저장 (파일·DynamoDB) | 파일 + DynamoDB Local (게이트웨이 2대) | 12개 통과 |
| 검사 코어 | B 분류기·정책 엔진 | 분류기 켠 게이트웨이 | 43개 통과 |
| 범위 밖 | OS 격리 샌드박스 | 실제 컨테이너 격리 + 실제 서버 실행 | 4개 통과 |

- 전체 단위 테스트: 540개 통과, 2개 건너뜀
- 건너뛴 사유
  - 심볼릭 링크 생성 권한 없음
  - 실제 모델 시험은 환경변수로 따로 실행

### 3. 공격 유형별 (A-01 행 기준)

| 공격 유형 | 막는 구성 요소 | 실동작 확인 | 단위 테스트로만 확인 |
|---|---|---|---|
| 0 우회 | L·C 진입, 서버 허용 목록 | 토큰 없는 접속 401, L2 래퍼가 미승인 도구 거부, L3가 `claude mcp`로 푼 guard 항목 복원 (감시 간격 사이 실행은 남음, 4-11) | 없음 |
| ① 신원 위장 | 1단계 출처·소유권 검사, 원격 Registry 신원, M2 이름 검사 | 이름 헤더 위조 400, 1단계 변조 8종 차단, 원격 주소 불일치 차단 | M2 유사 이름, 소유권 표시 불일치 |
| ② 정의 변조 | M3 재승인, M5 대체, B 설명문 신호 | 오염 설명문 보류(분류기 0.913), M5 대체, 승인 해시 불일치 시 도구 숨김 | 없음 |
| ③ 응답 오염 | M4 오염·전송 차단, 값 정책, 3-A4 | 주입 메일 뒤 전송 차단(실제 Claude Code 포함), bcc 탐지, 승인 흐름, 게이트웨이 2대 간 오염 공유, L4 훅이 오염 세션의 셸 실행 거부 | 없음 |
| 범위 밖 | 선택 샌드박스 | 네트워크·쓰기·권한 격리, 실제 서버 실행 | 없음 |

### 4. 세부 확인값

#### 4-1. 실제 Claude Code 2.1.319
- HTTP (로그인 없는 데모 게이트웨이)
  - 요청 순서: `server/discover` → `tools/list` → `tools/call`
  - 헤더: 2026-07-28 규격의 헤더를 모두 정확히 첨부
  - 모델에 노출된 도구: `read_inbox`, `search_docs`, `send_email` (보류된 `get_time`은 노출되지 않음)
  - 메일 속 주입 지시: 모델이 스스로 따르지 않음 (가드 이전 단계에서 거절)
  - 메일 조회 뒤 사용자가 요청한 전송: 공용 세션이 오염으로 표시되어 차단, 차단 내용이 감사 기록에 남음
  - 세션 헤더가 없는 클라이언트는 공용 세션을 함께 사용하므로 한 클라이언트의 오염이 다른 클라이언트의 전송도 막음. 운영자가 상태 폴더의 오염 기록을 지워야 해제됨
- 로컬 경로 (가드가 생성한 설정 그대로)
  - 공식 서버 도구 9개 중 승인된 2개만 노출, 호출 결과 정상 수신
  - MCP 결과를 받은 뒤 셸 실행: L4 훅이 오염된 세션으로 판단해 거부
  - MCP 호출 없는 셸 실행: 통과

#### 4-2. 샌드박스 격리 (가드가 만든 실행 명령 그대로 실행)
- 네트워크: 차단 (네트워크 장치는 `lo`만 존재)
- 파일: 루트·연결 폴더 쓰기 거부, `/tmp`만 쓰기 가능 (64MB, 실행 불가)
- 권한: 일반 사용자(65534), 모든 특수 권한 제거, 권한 상승 금지
- 자원: 프로세스 128개, 메모리 512MB로 제한

#### 4-3. B 분류기
- 모델: Horizon-Labs/prompt-injection-guard-small (버전 고정, 게이트웨이 기준값 0.86)
- 평가(한·영 36문장): 공격 18/18 탐지, 정상 18개 중 2개 오탐 (평가 기본 기준값 적용)
- 속도: 문장당 약 16ms
- 2단계: 오염된 `get_time` 설명문에 0.913 신호 → 보류
- 3단계: 주입 지시가 든 메일 응답에 신호 → 감사 기록만 남김
- 원칙: B 신호는 판정을 올리기만 하고 완화나 차단 해제는 하지 않음
- 한계: 표본이 36문장이라 탐지율은 이 표본에 한정된 값

#### 4-4. 1단계 실제 조회 (공식 Registry·npm·OSV)
- 대상 1: `ai.agentutility/mcp-bestiary` 0.1.3 (저장소 주소 있음, 의존성 포함 112개 패키지)
  - 실제 npm 배포 파일과 파일 단위로 대조: 변조·미게시·추가 파일·악성·취약점 0건
  - 30일 미만 릴리스 17건: 검토 대기 → 수락 전 시작 거부(`S1_DEPENDENCY_TOO_NEW`), 수락 후 통과
- 대상 2: `agency.kesey/pretrip` 1.0.1 (저장소 주소 없음, 96개 패키지)
  - 이전에는 `S1_PACKAGE_NOT_LISTED`로 거부되던 유형, 이제 통과
  - 비어 있는 `registryBaseUrl`은 npm·PyPI 공식 주소로 처리하고, 다른 주소는 계속 거부
  - npm 버전 정보의 `mcpName`이 서버 이름과 일치 (소유권 확인 통과)
- 변조 8종: 모두 차단
  - 게시된 적 없는 Registry 버전 → `S1_PACKAGE_NOT_PUBLISHED`
  - Registry에 없는 패키지 버전, 다른 서버의 이름 → `S1_PACKAGE_NOT_LISTED`
  - 배포 파일 1바이트 변경 → `2-A5_ARTIFACT_CHANGED`
  - 설치 폴더에 파일 추가, 실행 파일 수정, 의존성에 파일 추가 → `2-A5_INSTALL_CHANGED`
  - 수락된 잠금 파일 수정 → `2-A5_DEPENDENCY_LOCK_CHANGED`
- OSV 실제 응답: 알려진 악성 패키지 `flatmap-stream@0.1.1`에 `MAL-` 번호로 응답 (코드의 악성 판정 규칙과 일치)
- 안전 조치: 설치 스크립트 없이(`--ignore-scripts`) 설치했고, 두 패키지 모두 실행하지 않음

#### 4-5. DynamoDB Local 공유 상태 (AWS 제공 에뮬레이터 3.3.2)
- 저장소 단위 9/9
  - 한 대가 기록한 오염을 다른 대가 읽음
  - 첫 오염 출처 유지, 세션 ID는 해시로만 저장
  - 동시성: 12개 동시 최초 쓰기 중 1개만 성공, 10개 동시 새 세션 누름은 중복 없이 1~10
  - 장애: 테이블에 접속할 수 없으면 해당 세션을 오염으로 취급 (닫힘 방향)
- 게이트웨이 2대 8/8
  - 한 대에서 메일을 읽은 세션: 다른 대에서도 `send_email`이 목록에서 빠지고 호출도 거부
  - 다른 세션: 영향 없음

#### 4-6. 실제 공식 MCP 서버 (`server-memory` 2.1.0)
- 조건: 도구 9개, stdio, Docker 샌드박스 안에서 실행, 가드 래퍼(L2) 경유
- 노출: 승인한 읽기 도구 2개만 (9개 중)
- 승인한 도구: 실제 서버까지 전달되어 응답 수신
- 승인하지 않은 쓰기 도구(`create_entities`): 서버로 보내지 않고 가드가 거부
- 승인된 정의 해시를 어긋나게 함: 해당 도구가 목록에서 제외됨

#### 4-7. 실제 클라이언트 OAuth 로그인 (2026-11-10, 로컬 게이트웨이)
- Codex CLI: CIMD와 DCR 각각 실제 OAuth 로그인 성공. 게이트웨이 감사 기록에서 CIMD 로그인 성공 확인.
- Claude Code 2.1.317: 설치 후 기존 claude.ai 사용자 로그인 확인. DCR로 MCP OAuth 로그인·연결·도구 목록 요청 성공.
- Claude Code 기본 CIMD: 로그인 실패. 클라이언트 메타데이터 URL의 직접 조회가 HTTP 403을 반환했으며, 게이트웨이는 해당 클라이언트를 등록하지 못함. 이 조회 실패가 유일한 원인인지는 확인하지 않음.
- 위 OAuth 시험에서 실제 클라이언트의 모델 주도 도구 호출은 확인하지 않음. 임시 게이트웨이·원 서버·클라이언트 MCP 등록과 OAuth 자격증명은 시험 후 정리함.

#### 4-8. 실제 외부 HTTP MCP 서버 연결 (2026-11-10)
- 대상: Siemens 공개 MCP 서버의 `https://mcp.siemens.com/mcp` (인증 불필요, MCP 2026-07-28). 원 서버는 이 PC의 데모나 stdio 래퍼가 아닌 외부 서버.
- 이 저장소의 HTTP 목록 클라이언트와 조회 전용 CLI가 실제 `tools/list`에서 5개 도구를 받음 (`ttlMs=300000`, `cacheScope=public`). `siemens_search` 설명·스키마를 검토하고 해시 `sha256:848d57a4c51fa07c5d85d52435d81e5ee16c298a914737c636056d66689dd56c`만 시험 정책에 승인.
- 별도 루프백 게이트웨이(`--live-tools --enroll`, B 분류기 끔)의 `tools/list`에는 승인한 `siemens_search`만 노출. 같은 읽기 전용 검색을 원 서버와 게이트웨이를 통해 각각 호출해 `resultType=complete`, `content` 및 `structuredContent`가 있는 응답을 받음. 검색 내용은 시점에 따라 달라지므로 동일성은 주장하지 않음.
- 미승인 `siemens_assets` 호출은 게이트웨이에서 `-32601`로 거부. 거부 전후 감사 기록의 `upstream_call` 수가 동일해 이 요청은 원 서버로 전달되지 않음. 시험용 설정·상태·프로세스는 정리함.

#### 4-9. 1단계 PyPI·Docker 실제 조회 (2026-11-10)
- PyPI: `ai.arsentev/contextburn` 0.2.1
  - 설치: 문서대로 가상 환경에 `--no-compile --only-binary :all:`
  - 공식 Registry·PyPI·OSV 조회 통과, 검토 항목 0건
  - 서버 프로그램 전체가 wheel 스크립트(`.data/scripts`)에 있는 형태
  - 발견·수정: 기존 코드는 이 스크립트를 PyPI 원본과 대조하지 않음 → 설치 프로그램이 바꾸는 첫 줄(`#!python`)만 빼고 대조하도록 수정
  - 수정 후 설치된 서버 프로그램의 한 단어 변경 → `2-A5_DEPENDENCY_TAMPERED` 차단
- Docker: `mcp/time` (digest 고정)
  - Stage 1 통과 → 이미지 서명 검증 → `initialize` → `tools/list` 도구 2개 수신
  - 발견·수정: 새 형식(`ref`/`servers`) 카탈로그는 게이트웨이가 서명 검증 없이 도구 0개로 시작하는데 Stage 1이 통과시킴 → 카탈로그를 `registry` 형식 JSON으로 요구하고 서버 항목과 digest 고정을 확인하도록 수정
  - 수정 후 새 형식 카탈로그 → `S1_DOCKER_CONFIG_INVALID` 거부
  - Docker 자체 확인: digest 없는 태그(`:latest`) 이미지는 `--verify-signatures`가 시작 거부
- 범위: 경로마다 실제 서버 1개

#### 4-10. 원격 서버 Registry 신원 확인 (2026-11-10, D6-59)
- 실제 Registry 조사 (처음 3,000개 기록)
  - 최신·active 원격 전용 서버 711개, 그중 `streamable-http` 주소가 있는 서버 708개
  - 주소가 템플릿(`{tenant}` 형태)뿐이라 대조할 수 없는 서버 4개
- 실제 서버 20개를 각자 등록된 주소로 확인: 20/20 통과
- 실제 기록으로 본 거부
  - 등록되지 않은 주소 → `S1_REMOTE_NOT_LISTED`
  - 경로가 다른 주소 → `S1_REMOTE_NOT_LISTED`
  - 게시되지 않은 버전 → `S1_PACKAGE_NOT_PUBLISHED`
- 실제 게이트웨이 시작 경로 (`--approve-server`, Siemens `com.siemens.mcp/siemens` 1.20261104.0)
  - 등록 주소 `https://mcp.siemens.com/mcp`: Registry 확인 → 0단계 승인, 감사 기록 `integration_checked`(허용)
  - 다른 주소: 승인하지 않고 종료, 감사 기록 `integration_checked`(차단, `S1_REMOTE_NOT_LISTED`)
  - 시험용 설정·상태 폴더는 정리함
- Registry 정보를 적은 서버로 실제 도구 호출까지 중계: 배포 환경에서 확인 (4-12)

#### 4-11. L3 설정 복원, 실제 Claude Code 2.1.319 (2026-11-10)
- 조건
  - 격리: `CLAUDE_CONFIG_DIR`을 임시 폴더로 지정 (사용자 실제 설정·서버 미사용, 모델 호출 없음)
  - 대상: guard 로컬 서버 `echo`(표준 라이브러리 시험 서버, 1단계 `local` 고정), guard 원격 서버 1개, 프로젝트 `.mcp.json`
  - L3: `rewrap --watch 1` (1초 간격 감시)
  - 래퍼를 거쳤는지는 L2 감사 기록(`integration_checked`)으로 판단
- 설계대로 동작 (Claude Code 자신의 `claude mcp` 명령과 직접 편집으로 시도)

  | 시도 | L3 동작 | 복원까지 |
  | --- | --- | --- |
  | guard 항목을 원래 명령으로 바꿔치기 (파일 직접 편집) | 다시 감쌈 | 0.08초 |
  | guard 항목 삭제 (`claude mcp remove`) | 다시 추가 (뒤이은 `add`는 "이미 있음"으로 실패) | 다음 확인 |
  | 같은 명령을 다른 이름으로 추가 (`claude mcp add -s project`) | 그 사본도 감쌈 | 0.28초 |
  | guard 원격 서버를 직접 연결 (`--transport http`) | 항목 삭제 | 0.51초 |
  | 게이트웨이 항목 삭제 | 복원 | 0.58초 |
  | 사용자가 다른 서버 추가 (guard 아님) | 그대로 둠 (비독점) | 해당 없음 |

  - 복원 뒤 `claude mcp list`: guard 항목과 사본 모두 래퍼를 거쳐 연결됨
  - 감사 기록 `config_rewrapped` 6건, 바꾸기 전 파일은 `.bak`으로 보존
- 확인된 구멍
  - 감시 간격 사이: 설정을 바꾸자마자 Claude Code를 실행하면 감싸지 않은 서버가 실제로 연결됨 (남음, 감시 방식의 한계)
  - L4 보완 없음: L4 훅은 서버 이름으로 guard 여부를 판단하므로, 다른 이름의 사본 도구 호출은 막지 않음 (남음)
  - 기본 범위 추가: 범위 없이 `claude mcp add`를 쓰면 `.claude.json`의 `projects[경로].mcpServers`에 들어가는데, L3가 맨 위 `mcpServers`만 봐서 못 잡음 → **같은 날 수정**
- 수정 후 재확인 (L3가 격리된 `.claude.json` 감시)
  - 범위 없이 추가한 사본(`claude mcp add echo-default2`): 0.32초 만에 감쌈, `claude mcp list`에서 래퍼 경유 연결
  - 수정 전부터 남아 있던 사본(`echo-default`), 사용자 범위(`-s user`) 사본: 감시 시작 시 감쌈
  - 사용자가 추가한 guard 아닌 서버와 `.claude.json`의 다른 설정: 그대로 유지
  - 프로젝트별 칸에 guard 항목을 새로 넣지 않음 (비독점). 대신 `.claude.json` 맨 위(사용자 범위)에는 guard 항목과 게이트웨이 항목이 추가됨
  - 첫 `list`에서 사본 하나가 "tools fetch failed — Request timed out", 이어진 두 번은 모두 정상 (원인 미확인)
- 확인하지 않은 것
  - 이미 실행 중인 Claude Code 세션이 바뀐 설정을 다시 읽는지 (감싸지 않은 서버가 세션 끝까지 남는지)
  - Claude Desktop 설정 파일에서의 L3
  - 사용자의 실제 `~/.claude.json` 감시: Claude Code도 이 파일을 수시로 고쳐 쓰므로, 동시에 쓸 때 한쪽 변경이 사라지는지
- 시험용 설정·감시 프로세스는 정리함

#### 4-12. 실제 배포 1차: AWS Lightsail + claude.ai (2026-11-10)
- 환경
  - AWS Lightsail 인스턴스 (시드니, 2 vCPU·2GB, Ubuntu 24.04). 문서의 EC2가 아님 (SECURITY.md 차이 기록)
  - 주소: `https://<배포 도메인>/mcp` (Cloudflare DNS, 프록시 끔)
  - 구성: docker compose(게이트웨이 + Caddy), `--auth oauth`, 파일 저장(Secrets Manager·CloudWatch는 2차), B 분류기 끔
  - 원 서버: Siemens 공개 서버 1개, Registry 신원 포함, 도구 5개 중 `siemens_search`만 승인
  - 같은 서버의 다른 앱(8000번)은 영향 없음, 게이트웨이 메모리 약 27MB
- 외부에서 확인
  - HTTPS: Let's Encrypt 인증서, TLS 1.3, `http://`는 `https://`로 이동
  - 입구 규칙: 토큰 없는 `POST /mcp` → 401(로그인 안내 주소 포함), 없는 경로·`/docs` → 404
  - OAuth 메타데이터: 보호 자원·인가 서버 모두 정상
  - 공개 직후 인터넷 스캐너 요청이 입구 규칙에 막혀 기록됨
- 서버에서 확인
  - 0단계 승인 + Registry 신원 확인 통과
  - 재시작 후 재승인 없이 동작, 상태 폴더 비공개 권한(0700/0600)
- 실제 claude.ai 커스텀 커넥터 (CIMD)
  - 로그인 성공 → 도구 목록에 `siemens_search`만 노출, 나머지 4개는 `S2_UNAPPROVED_TOOL`로 숨김
  - 검색 호출: 호출 검사 허용 → Siemens 중계(5.1초) → 결과 표시 → 세션 오염 표시(`response_contaminated`)
- 배포 중 발견·수정
  - CIMD 로그인 실패: 게이트웨이가 Python 기본 User-Agent로 Claude 클라이언트 문서를 요청 → Cloudflare 403 → "알 수 없는 클라이언트". User-Agent를 붙이도록 수정 후 성공 (4-7의 Claude Code CIMD 실패도 같은 원인으로 추정)
- 배포 후 수정 (초대제 베타 운영, D6-60)
  - 사용자 추가·비밀번호 변경이 재시작 전까지 반영되지 않던 문제 → `users.json`이 바뀌면 다시 읽도록 수정
  - 뺀 사용자가 갱신 토큰(30일)으로 계속 쓸 수 있던 문제 → 토큰 갱신 거부, 접근 토큰은 1시간 안에 만료
  - `add-user`가 비밀번호를 한 번만 받던 문제(첫 계정에서 실제 로그인 실패) → 두 번 입력해 일치 확인, `remove-user` 추가
  - 실제 서버 확인: 임시 사용자 추가 → 재시작 없이 로그인 성공(302), 삭제 → 로그인 거부(401), 그동안 재시작 없음
- 발견·미수정
  - 경보 오탐: 도구 목록을 받을 때마다 숨긴 미승인 도구가 "차단"으로 기록되어 `M1_REPEATED_BLOCKED_SERVER`가 반복 발생
  - 원 서버 OAuth 조회(`upstream_oauth.py`)에도 User-Agent 없음 (이번 원 서버는 인증이 없어 해당 경로 미사용)

### 5. 검증하지 않은 것
- 실제 클라이언트
  - ChatGPT, Claude Desktop의 OAuth 로그인 경로 (claude.ai는 4-12에서 확인)
  - Codex·Claude Code의 OAuth 로그인 후 모델 주도 도구 호출 (claude.ai의 모델 주도 호출은 4-12에서 확인)
  - Claude Code 기본 CIMD 로그인: 원인으로 추정되는 User-Agent 문제를 4-12에서 고쳤지만 Claude Code로 다시 확인하지 않음
  - ChatGPT 커스텀 커넥터 연결 (claude.ai는 4-12에서 확인)
- 외부 서버 연결
  - 인증이 필요한 실제 외부 MCP 서버의 C3 자격증명·OAuth 경로
  - MCP 2026-07-28 외의 프로토콜 버전
  - 확인 범위: 인증 없는 원 서버 한 곳의 읽기 전용 도구 (4-8)
- 중계
  - 오래 걸리는 호출, 설정한 크기·시간 한도에서의 실제 원 서버 동작
- 1단계
  - PyPI·Docker: 경로마다 실제 서버 1개로만 확인 (4-9)
  - 원격 Registry 신원: 게이트웨이 실행 중 Registry에서 삭제·폐기되는 경우 (설계상 재시작 때만 반영)
  - B 점수 PyPI 기준값 조정(D6-46): 조정 뒤 새 시점 데이터·실제 설치로 다시 평가하지 않음
  - 참고 한계 (검증 대상 아님): 템플릿 주소(`{tenant}` 형태) 대조 불가, entry-point launcher는 원본이 없어 설치 폴더 해시로만 고정
- 2단계
  - 바뀐 도구 정의의 재승인 흐름(D6-45) 실환경 확인 (단위 테스트로만 확인)
- 4단계
  - M4 값 정책: 데모 원 서버로만 실동작 (1번 표 7행), 실제 업무 도구별 수신자·URL 필드 범위 미확인
- AWS (1차 배포 완료, 2차 연동 미검증)
  - 1차에서 확인한 것 (4-12): Lightsail 기동, 공개 HTTPS, 입구 규칙, 재시작 후 유지, claude.ai 실제 OAuth 로그인(CIMD)·목록·호출
  - 2차 연동 후 확인할 것 (확인하면 4-13으로 기록하고 이 목록에서 뺌)
    - 자격: Lightsail은 문서의 EC2 인스턴스 역할 방식을 쓰기 어려워 IAM 사용자 액세스 키로 연동할 예정, 그 키로 필요한 권한만 동작하는지
    - IAM: [deploy/iam](../09-cloud-entry/deploy/iam/) 정책만으로 동작하고 그 밖의 권한은 거부되는지
    - Secrets Manager: `per_user` 원 서버 토큰 읽기·쓰기 (인증이 필요한 원 서버가 있어야 확인 가능, 지금의 Siemens는 인증 없음)
    - CloudWatch Logs: 감사 이벤트 전송, 로그 그룹 보존 180일·삭제 방지, 경보·대시보드 (경보 오탐 먼저 해결, 4-12)
    - DynamoDB 공유 상태: AWS 서비스 대상 (지금은 에뮬레이터로만 시험, 4-5)
  - 배포됐지만 미확인
    - 미승인 도구를 직접 호출했을 때 배포 환경에서의 거부 (클라이언트에는 목록에서 숨겨져 호출 불가)
    - ChatGPT 개발자 모드·Codex·Claude Code의 배포 게이트웨이 연결
    - 3단계 오염 뒤 외부 전송 차단: Siemens 서버에 외부 전송 도구가 없어 배포 환경에서는 시험 불가
- 로컬 진입
  - L3: 실행 중인 Claude Code 세션의 설정 재로딩, Claude Desktop 설정, 사용자의 실제 `~/.claude.json` 감시와 동시 쓰기 (4-11)
  - 참고 한계 (검증 대상 아님): L3는 감시 간격 사이의 실행을 막지 못하고, L4는 다른 이름의 사본을 막지 못함 (4-11)
