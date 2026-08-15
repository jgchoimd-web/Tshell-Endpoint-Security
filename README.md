# Tshell Endpoint Security

Tshell은 땅거북 등껍질처럼 여러 방어판을 겹쳐 파일 기반 악성코드를 탐지하고, 근거를 설명하며, 되돌릴 수 있게 격리하는 크로스 플랫폼 엔드포인트 보안 MVP입니다. Rust 에이전트와 React 대시보드를 하나의 코드베이스로 제공하며 Windows, Linux, macOS를 대상으로 합니다.

> **보호 범위:** 현재 버전은 정적 파일 검사, 사용자 공간 파일 변경 감시, 랜섬웨어성 대량 변경 경보, 격리·복원, 로컬 관리 UI를 구현합니다. 운영체제 커널의 실행 전 차단기는 아직 포함하지 않으므로 `audit-only` 또는 `degraded` 상태를 정직하게 표시합니다. 어떤 보안 제품도 모든 악성코드를 100% 막을 수는 없습니다.

![Tshell 대시보드 콘셉트](docs/design/tshell-dashboard-concept.png)

## 구현된 방어판

- SHA-256, EICAR 정확 일치(규격상 허용되는 공백 꼬리 포함), PE 서명 검증, 스크립트·확장자/매직 불일치 휴리스틱과 제한된 사용자 규칙
- 이중 확장자, 유니코드 양방향 제어문자, 공백 패딩 같은 파일명 위장 탐지
- 압축을 풀지 않고 ZIP 중앙 디렉터리의 항목 이름만 읽어 문서로 위장한 컨테이너 안의 실행 파일과 매크로 프로젝트를 확인
- 섀넌 엔트로피를 근거로 함께 보고하며, 텍스트를 표방하는 확장자에 한해서만 신호로 승격
- 파일 수·크기·깊이·총 읽기량·파일별/요청별 시간을 제한한 안전한 재귀 검사
- Windows, Linux, macOS 공통 자체 주기 스냅샷 관찰과 서로 다른 파일의 급격한 변경을 감지하는 랜섬웨어 경보
- TOCTOU 방어를 위한 원자적 이동, 해시 재검증, 실행 불가능한 중립 컨테이너를 사용하는 콘텐츠 주소 기반 격리
- 원본 위치 복원(기본 덮어쓰기 금지)과 명시적 CLI 덮어쓰기 확인
- Bearer 인증, 루프백 바인딩, Host·Origin 검증, 요청 크기·동시 검사 제한이 적용된 로컬 API
- 실제 에이전트 상태만 표시하는 반응형 한국어 대시보드

## 빠른 시작

필수 도구는 Rust 1.85 이상, Node.js 24, pnpm 11입니다.

```powershell
pnpm --dir frontend install --frozen-lockfile
pnpm --dir frontend build
cargo run -p tshell-agent -- --config config/tshell.toml serve --ui-dir frontend/dist
```

### 네이티브 창으로 실행

브라우저 없이 운영체제 창으로 대시보드를 열 수 있습니다.

```powershell
pnpm --dir frontend build
cargo run -p tshell-agent --features desktop -- --config config/tshell.toml serve --window
```

창은 운영체제가 제공하는 웹뷰(Windows WebView2, macOS WKWebView, Linux WebKitGTK)를
호스트로 사용합니다. 손으로 작성한 네이티브 위젯 UI가 아니라 기존 대시보드를 그대로
담은 것이지만, 주소창·탭·확장 프로그램이 없고 사용자의 브라우저 프로필과 분리됩니다.

보안상 브라우저 방식보다 나은 점이 있습니다. 토큰을 URL 조각이 아니라 페이지 로드
전 주입으로 전달하므로 브라우저 기록이나 세션 복원 파일에 남지 않고, 웹뷰는 루프백
출처 밖으로 이동할 수 없으며 팝업은 거부됩니다.

`desktop` 기능은 기본값이 아닙니다. Linux에서 WebKitGTK 개발 패키지를 요구하므로
기본 빌드에 넣으면 해당 패키지가 없는 환경의 `cargo test --workspace`가 깨집니다.
`--window` 없이 빌드하면 의존성 자체가 컴파일되지 않습니다.

### 브라우저로 실행

대화형 터미널에서는 에이전트가 일회성 부트스트랩 URL을 한 번 출력합니다. 그 URL을 같은 컴퓨터의 브라우저에서 여십시오. 기본 설정은 감시 경로가 비어 있어 온디맨드 검사만 가능한 `degraded` 상태입니다. 실시간 관찰이 필요하면 [config/tshell.toml](config/tshell.toml)의 `watch_paths`에 명시적인 로컬 디렉터리를 추가하십시오.

CLI에서 바로 검사할 수도 있습니다.

```powershell
cargo run -p tshell-agent -- --config config/tshell.toml scan C:\path\to\file
cargo run -p tshell-agent -- --config config/tshell.toml scan C:\path\to\folder --quarantine
cargo run -p tshell-agent -- --config config/tshell.toml quarantine list
```

### 긴급 잠금과 초기화

사고 대응용 오프 스위치입니다. 로컬 API를 닫고 관찰을 중단하며, 운영자가
명시적으로 해제할 때까지 **재시작을 거부**합니다. 표식은 파일로 남으므로
서비스 관리자가 프로세스를 되살려도 잠금이 풀리지 않습니다.

```powershell
cargo run -p tshell-agent -- --config config/tshell.toml emergency shutdown --reason "사고 조사" --by "operator"
cargo run -p tshell-agent -- --config config/tshell.toml emergency status
cargo run -p tshell-agent -- --config config/tshell.toml emergency clear --confirm
```

> **이것은 에어갭이 아닙니다.** 에이전트는 처음부터 루프백에만 바인딩하므로
> 끊을 네트워크 표면이 애초에 없었고, 사용자 공간 프로세스는 호스트를
> 물리적으로 격리할 수 없습니다. 이 명령이 보장하는 것은 "에이전트 자신의
> 로컬 API가 닫히고 재시작 후에도 닫힌 채로 유지된다"까지입니다.

초기화는 격리된 파일을 **보존**합니다. 영구 삭제는 별도의 명시적 플래그가
필요하며 되돌릴 수 없습니다.

```powershell
cargo run -p tshell-agent -- --config config/tshell.toml emergency reset --confirm
cargo run -p tshell-agent -- --config config/tshell.toml emergency reset --confirm --purge-quarantine
```

손상되어 읽을 수 없는 잠금 표식은 **잠금 상태로 간주**합니다. 파일이 깨졌다는
이유로 보호를 재개하는 것은 정확히 반대 방향의 실패이기 때문입니다.

Linux와 macOS에서는 Windows 경로 대신 해당 플랫폼의 절대 경로를 사용합니다. `--quarantine`은 EICAR 정확 일치 또는 임계치를 넘는 명시적인 고신뢰도 규칙처럼 악성으로 확정된 항목만 자동 격리합니다.

## 플랫폼 배포

악성·정상 판정은 세 플랫폼에서 동일한 번들 Rust 검사기와 로컬 규칙이
수행합니다. 현재 패키지는 Windows Defender/AMSI, macOS
XProtect/Endpoint Security, Linux fanotify/eBPF에 악성·정상 판정을
위임하거나 이들을 필수 판정 엔진으로 삼지 않습니다. 다만 파일 바이트와 변경
상태를 얻고 에이전트를 실행하려면 각 운영체제의 파일시스템 API, 주기적
스냅샷·비교에 필요한 시스템콜, 서비스 관리자를 사용해야 합니다. 이 계층은
입력과 실행 환경을 제공할 뿐 판정을 대신하지 않습니다.

현재 포터블 감시는 모두 사용자 공간의 사후 관찰 방식이며 커널 수준 실행 전
차단은 없습니다. 다음 스냅샷과 검사가 끝나기 전에 파일이 실행될 수 있고,
스냅샷 사이에 생성·삭제된 단명 파일이나 파일 접근 실패는 보호 공백을 만듭니다.

| 플랫폼 | 현재 패키지 | 판정 소유자 | 향후 선택적 이벤트/차단 어댑터 |
| --- | --- | --- | --- |
| Windows | 서명 확인 + 고정 경로 ACL + SYSTEM 예약 작업 | 자체 Rust 검사기/로컬 규칙 | ETW, Tshell AMSI provider, 서명된 미니필터 |
| Linux | 전용 사용자 + 최소 capability의 hardened systemd unit | 자체 Rust 검사기/로컬 규칙 | fanotify 권한 이벤트, 선택적 BPF LSM |
| macOS | 서명 확인 + root LaunchDaemon | 자체 Rust 검사기/로컬 규칙 | 권한을 받은 Endpoint Security System Extension |

마지막 열은 현재 패키지에 포함된 외부 판정기가 아니라, 장래에 같은 Tshell
판정을 전달하거나 집행할 수 있는 선택적 운영체제 어댑터입니다. 설치와 운영
전제는 [Windows](platform/windows/README.md),
[Linux](platform/linux/README.md), [macOS](platform/macos/README.md)
문서에 각각 정리되어 있습니다. 예제 설치기는 프로덕션 서명·권한 발급·MDM
또는 드라이버 배포 자체를 대신하지 않습니다.

## 검증

```powershell
cargo fmt --all -- --check
cargo test --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
pnpm --dir frontend lint
pnpm --dir frontend test
pnpm --dir frontend build
```

기본 기능만으로는 `enforce`와 `desktop` 코드가 한 줄도 컴파일되지 않습니다. 두
기능은 각각 실행 차단과 창 호스팅을 담당하므로 별도로 검사합니다. Linux에서
`desktop`을 빌드하려면 WebKitGTK 개발 헤더(`libwebkit2gtk-4.1-dev`,
`libgtk-3-dev`)가 필요합니다.

```bash
cargo check -p tshell-agent --features desktop --all-targets --locked
cargo test -p tshell-agent --features enforce --all-targets --locked
cargo clippy -p tshell-agent --features enforce --all-targets --locked -- -D warnings
```

CI는 Ubuntu, Windows, macOS에서 Rust 검사와 테스트를 실행하고, 같은 세 운영체제에서
선택적 기능을 따로 빌드하며, 별도로 대시보드를 검증합니다. EICAR 테스트 문자열은 실제 악성코드가 아닌 표준 무해 테스트 패턴이지만, 다른 보안 제품이 반응할 수 있으므로 격리된 테스트 디렉터리에서만 사용하십시오.

## 구조와 보안 문서

- `crates/tshell-core`: 검사, 규칙, 격리 도메인 로직
- `crates/tshell-agent`: CLI, 감시기, 상태/이벤트, 루프백 API와 SPA 제공
- `frontend`: React/Vite 관리 대시보드
- `packaging`: 세 운영체제의 포터블 배포 예제
- [아키텍처](docs/ARCHITECTURE.md), [위협 모델](docs/THREAT_MODEL.md), [보안 정책](SECURITY.md)

라이선스는 Apache-2.0입니다.
