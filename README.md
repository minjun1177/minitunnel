# minitunnel

cloudflared 스타일의 **사설(self-hosted) 리버스 터널**. Cloudflare 같은 중간 서비스를 거치지 않고, 내가 가진 공인 IP 서버로 직접 터널을 뚫는다. 기능은 **터널 하나뿐** — 오직 TCP를 실어 나른다.

- **가볍고 빠름**: Rust + Tokio. GC 없음, 릴리스 바이너리 2.4MB(정적 3.5MB), 클라이언트 상주 메모리 ~6MB.
- **실행에 아무것도 필요 없음**: Rust도, 런타임도 필요 없는 네이티브 실행 파일. `static` 빌드는 공유 라이브러리 의존성이 0이라 같은 아키텍처의 아무 리눅스에 복사만 하면 돈다.
- **리눅스 · 윈도우**: 순수 Rust 스택(tokio + rustls)이라 양쪽 모두 동작. OpenSSL·cmake 불필요.
- **다중 포트 · TCP/UDP/HTTP**: `-t`(TCP), `-u`(UDP), `-H`(HTTP + 접속자 IP 헤더)를 여러 번 줘서 동시에 노출.
- **포트 차단 우회**: 클라이언트는 **단일 아웃바운드 포트(기본 443) 위 TLS**만 사용 → HTTPS 트래픽처럼 보여 DPI/포트 차단을 우회. 직접 아웃바운드가 아예 막힌 망에서는 **프록시 경유**(`--proxy`) 지원.
- **설정 파일 · 모니터링**: TOML 설정(`--config`), 인스턴스 해시 ID, 실시간 카운터(`minitunnel status`).

---

## 동작 구조

```
                 공인 IP 서버(server)                     방화벽/NAT 뒤(client)          로컬 서비스
  외부 사용자 ──▶ :8080 (공개포트) ┐
  외부 사용자 ──▶ :2222 (공개포트) ┼── 단일 TLS 포트(:443) ◀───(아웃바운드만)─── client ──▶ 127.0.0.1:80
                                  ┘        ▲                                          ──▶ 127.0.0.1:22
                                    control + 미리 연결된 worker 풀
```

- **server**: 공인 IP를 가진 쪽. 외부 사용자가 접속하는 **공개 포트 여러 개**를 열고, 받은 트래픽을 터널로 넘긴다.
- **client**: 방화벽 뒤에 있는 쪽. 서버로 **나가는 연결만** 만든다(인바운드 포트 개방 불필요). 받은 트래픽을 로컬 서비스로 중계한다.
- **worker 풀**: client가 미리 서버에 유휴 연결 N개를 만들어 둔다. 외부 접속이 오면 TLS 핸드셰이크 없이 즉시 중계 → **저지연**.
- **풀 관리**: 유휴 worker는 아무도 읽지 않는 소켓이라 조용히 죽어도 티가 안 난다(상대 호스트 절전, NAT의 유휴 플로우 폐기 등). 그대로 두면 몇 시간 뒤 첫 방문자가 죽은 worker에 배정돼 응답 없이 기다리게 된다 — `start` 프레임 쓰기는 송신 버퍼에 들어가기만 해도 성공하기 때문이다. 그래서 서버가 직접 풀을 관리한다:
  - **생존 확인(ping/pong)**: 유휴 worker마다 20초에 한 번 ping을 보내고 5초 안에 pong이 없으면 풀에서 버린다. 왕복이 성사돼야만 살아있다고 인정하며, 덤으로 NAT 매핑도 갱신된다.
  - **최신 것부터 배정**: 방문자에게는 **가장 최근에 살아있음이 확인된** worker를 준다. 점검은 반대쪽 끝(가장 오래 확인 안 된 것)부터 하므로 배정과 점검이 서로 방해하지 않는다.
  - **수명 제한**: 5분 넘게 유휴로 남은 worker는 은퇴시키고 client가 새로 만들게 한다. 몇 시간 묵은 연결이 방문자를 맞는 일이 없다.

> 용어: **client = 패킷을 보내는 쪽**(서비스 옆), **server = 받아서 외부망으로 뿌리는 쪽**(공인 IP).

---

## 빌드

```bash
cargo build --release          # -> target/release/minitunnel
```

빌드에 필요한 패키지(우분투):

```bash
sudo apt install -y build-essential cargo
```

`build-essential`은 필수다(Rust는 링킹을 `cc`에 위임하고, TLS 백엔드 `ring`도 C 컴파일러를 쓴다).
`cmake`나 OpenSSL 헤더는 필요 없다 — `rustls`/`rcgen`을 기본값(aws-lc-rs) 대신 **`ring` 백엔드로 고정**해 뒀다.

### 어디서나 도는 단일 파일로 빌드

```bash
./build.sh static      # -> target/<이 머신의 타겟>/release/minitunnel
```

`ldd` 의존성이 전혀 없는 정적 바이너리라, 배포 대상 머신에 **Rust도, 런타임도 필요 없다**. 호스트명 해석(DNS, /etc/hosts)도 정상 동작하는 것을 확인했다. (LDAP/SSSD/mDNS 같은 특수 NSS를 쓰는 환경이면 일반 `cargo build --release` 쪽을 쓰면 된다.)

타겟은 **빌드하는 머신의 아키텍처**를 따른다(x86_64 머신이면 `x86_64-unknown-linux-gnu`, arm64 머신이면 `aarch64-unknown-linux-gnu`). 다른 아키텍처용으로 만들려면 타겟을 직접 준다 — 이때는 그 타겟의 std와 **크로스 gcc + 해당 아키텍처의 `libc.a`**가 필요하다. `build.sh`가 크로스 gcc를 링커로 자동 지정한다:

```bash
# arm64 머신에서 x86_64 바이너리 만들기
rustup target add x86_64-unknown-linux-gnu
sudo apt install -y gcc-x86-64-linux-gnu libc6-dev-amd64-cross
./build.sh static x86_64-unknown-linux-gnu

# x86_64 머신에서 arm64 바이너리 만들기
rustup target add aarch64-unknown-linux-gnu
sudo apt install -y gcc-aarch64-linux-gnu libc6-dev-arm64-cross
./build.sh static aarch64-unknown-linux-gnu
```

> 정적 glibc의 제약: `getaddrinfo`를 쓰는 정적 바이너리는 런타임에 **링크한 glibc와 같은 버전**의 공유 라이브러리를 요구한다. 같은 배포판이면 문제없고, glibc가 다른 머신으로 옮길 때는 DNS 해석이 깨질 수 있다.

### 윈도우 바이너리

```bash
./build.sh windows     # -> target/x86_64-pc-windows-gnu/release/minitunnel.exe
./build.sh all         # 리눅스 정적(amd64+arm64) + 윈도우 → dist/minitunnel-linux-{amd64,arm64}, dist/minitunnel-windows-amd64.exe
```

크로스컴파일에는 rustup이 필요하다. apt로 설치한 rustc는 **호스트 타겟 std만** 포함해서 다른 타겟을 추가할 수 없다:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"          # 이 줄을 빼먹으면 여전히 apt rustc가 잡힌다
rustup target add x86_64-pc-windows-gnu
sudo apt install -y mingw-w64
```

`all`은 리눅스 amd64/arm64를 **둘 다** 만들기 때문에, 호스트가 아닌 쪽 아키텍처의 타겟과 크로스 gcc(위 "다른 아키텍처용" 절)도 설치돼 있어야 한다.

`build.sh`는 `~/.cargo/bin`이 PATH에 없어도 rustup 툴체인을 자동으로 찾아 쓴다.
링커 설정은 `.cargo/config.toml`에 들어 있다.

생성된 `.exe`는 **윈도우 기본 시스템 DLL만** 참조한다(`KERNEL32`, `ws2_32`, `bcrypt`, `ntdll`, `msvcrt` 등).
`libgcc_s_seh-1.dll`, `libwinpthread-1.dll` 같은 mingw 런타임 DLL 의존성이 없으므로 **exe 파일 하나만 복사하면 실행된다.** (2.3MB)

---

## 사용법

### 1) 서버 (공인 IP 호스트)

```bash
# 모든 트래픽이 이 한 포트(443)로 들어온다 → HTTPS처럼 보인다
minitunnel server --listen :443 --token s3cret
```

443은 특권 포트라 root가 필요하다. 비root라면 `--listen :8443` 등 높은 포트를 쓰거나
`sudo setcap 'cap_net_bind_service=+ep' minitunnel` 을 준다.

### 2) 클라이언트 (방화벽 뒤, 서비스 옆)

```bash
# 로컬 웹(80)을 server:8080 으로, SSH(22)를 server:2222 로 노출 (다중 포트)
minitunnel client --server pub.example.com:443 --token s3cret \
    -t 8080=127.0.0.1:80 \
    -t 2222=127.0.0.1:22
```

이제 외부에서 `http://pub.example.com:8080`, `ssh -p 2222 pub.example.com` 으로 접속하면
방화벽 뒤 로컬 서비스에 연결된다.

`-t` 형식: `원격포트=로컬주소`. 로컬주소가 포트 숫자만이면 `127.0.0.1`로 간주(`-t 8080=80`).

### HTTP 접속자 IP 전달 (`-H`)

일반 `-t` 터널은 바이트를 그대로 나르기 때문에, 로컬 서비스 입장에서 접속자는 항상 `127.0.0.1`로 보인다. 실제 접속자 IP가 필요하면 `-H` 를 쓴다.

```bash
minitunnel client --server pub.example.com:443 --token s3cret \
    -H 8000=127.0.0.1:3000
```

서버가 요청마다 아래 두 헤더를 넣어준다:

| 헤더 | 값 |
|---|---|
| `X-Forwarded-For` | 표준대로 기존 체인 뒤에 접속자 IP를 덧붙임 (`198.51.100.7, 203.0.113.9`) |
| `mt-connection-ip` | 접속자 IP 단독 (`203.0.113.9`) |

**주입은 서버에서 일어난다.** 실제 접속자 IP를 아는 건 서버뿐이라서다. 클라이언트는 평소와 똑같이 동작한다.

동작 세부:

- **keep-alive 대응**: 한 연결에 요청이 여러 개 와도 매 요청마다 주입한다. 이를 위해 `Content-Length`/`chunked`를 파싱해 요청 경계를 추적한다.
- **위조 차단**: 들어온 `mt-connection-ip` 값은 **버리고 새로 쓴다.** 안 그러면 외부에서 IP를 위조해 보낼 수 있다. (`X-Forwarded-For`는 표준 관례대로 체인을 보존하지만, 앞쪽 값은 신뢰할 수 없다는 점은 동일하다.)
- **WebSocket 안전**: `Upgrade` 요청 이후로는 HTTP가 아니므로 파싱을 멈추고 그대로 통과시킨다.
- **깨뜨리지 않음**: HTTP로 파싱되지 않는 바이트가 오면 재작성을 포기하고 원본 그대로 흘려보낸다. 판단은 **첫 바이트에서 즉시** 내린다. 요청 라인으로 시작할 수 없는 바이트(TLS 레코드 `0x16`, WebSocket 프레임 `0x81` 등)는 붙잡아 두지 않고 바로 흘려보내므로, `wss://` 나 그 밖의 바이너리 프로토콜이 `-H` 포트로 들어와도 연결이 멈추지 않는다.
- **머뭇거리는 요청 헤드**: 헤드를 쓰다 만 상태로 5초가 지나면 재작성을 포기하고 모아둔 바이트를 그대로 내보낸다. 도착한 바이트를 무한정 붙잡고 있지 않는다.

**주의**: 평문 HTTP 전용이다. HTTPS(TLS)를 그대로 나르는 터널은 내용이 암호화돼 있어 헤더를 넣을 수 없으니 `-t` 를 쓰고, TLS 종단은 로컬 서비스나 앞단 리버스 프록시에서 처리해야 한다. HTTP/2 평문(h2c)도 재작성 대상이 아니라 그대로 통과한다.

### UDP

`-u` 를 쓰면 된다. TCP와 섞어서 동시에 쓸 수 있다.

```bash
minitunnel client --server pub.example.com:443 --token s3cret \
    -t 8080=127.0.0.1:80 \
    -u 5353=127.0.0.1:53 \
    -u 51820=127.0.0.1:51820
```

DNS, 게임 서버, WireGuard, syslog 같은 UDP 서비스를 그대로 노출한다.

**동작 방식**: UDP는 비연결형이라 "연결 1개 = 워커 1개"로 가면 출발 포트가 매번 바뀌는 트래픽(DNS 등)에서 워커가 폭증한다. 그래서 **UDP 포트마다 워커 연결 하나**를 잡고 그 위에 **flow ID로 데이터그램을 다중화**한다. 터널 자체는 TCP/TLS(신뢰·순서보장)이므로 길이 프리픽스로 데이터그램 경계를 보존한다.

- 서버는 외부 피어의 출발 주소마다 flow ID를 부여하고, 클라이언트는 flow마다 **별도의 로컬 소켓**을 만든다 → 로컬 서비스가 피어를 서로 구분해서 본다(상태 있는 UDP 서비스에 필요).
- flow는 포트당 최대 512개까지 추적하며, 넘치면 가장 오래 쓰지 않은 flow를 밀어낸다(메모리 상한 고정).
- 워커가 끊겨도 flow 테이블은 유지돼서 피어 식별이 이어진다.

**한계**: 터널이 TCP 위를 지나므로 데이터그램 손실이 재전송으로 바뀐다(head-of-line blocking). 손실 허용이 중요한 실시간 트래픽보다는 신뢰성이 중요한 UDP 서비스에 적합하다. 데이터그램 크기는 최대 65535바이트까지 지원한다.

서버가 죽거나 네트워크가 끊기면 클라이언트가 지수 백오프(최대 30초)로 **자동 재연결**한다.

---

## 접근 제어와 사용량 제한

네 겹이고, 서로 독립적이다. 아무것도 설정하지 않으면 지금까지와 똑같이 동작한다.

### 1) IP 화이트리스트

**터널 포트** — 누가 서버에 터널을 붙일 수 있는가. TLS 핸드셰이크 **이전**에 판정하므로, 허용되지 않은 주소는 아무 응답도 받지 못한다(스캐너에게 서버의 존재를 알리지 않는다).

```bash
minitunnel server --listen :443 --token s3cret \
    --allow 203.0.113.0/24 --allow 198.51.100.7
```

**공개 포트** — 누가 노출된 서비스에 접속할 수 있는가. 터널을 선언하는 쪽이 클라이언트이므로 클라이언트에서 지정하고, 판정은 서버가 한다.

```bash
minitunnel client --server pub.example.com:443 --token s3cret \
    -H 8080=127.0.0.1:3000 --allow-from 8080=203.0.113.0/24,198.51.100.7
```

`10.0.0.0/8`, `2001:db8::/32`, `1.2.3.4`(단일 주소 = `/32`) 모두 받는다. 듀얼스택 리스너가 IPv4 접속자를 `::ffff:1.2.3.4`로 보고해도 `10.0.0.0/8` 같은 v4 규칙에 정상적으로 걸린다. 거절 로그는 10초에 한 줄로 묶어서(그 사이 몇 건이 더 있었는지와 함께) 남기므로 스캔에 로그가 잠기지 않는다.

> UDP 공개 포트에는 아직 적용되지 않는다. 설정하면 서버가 경고 로그를 남긴다.

### 2) 간이 HTTP 인증

로컬 서비스에 로그인 기능이 없을 때, 터널 앞단에서 HTTP Basic 인증을 강제한다. `-H` 터널에만 붙는다.

```bash
minitunnel client --server pub.example.com:443 --token s3cret \
    -H 8080=127.0.0.1:3000 --http-auth 8080=alice:s3cret
```

- **비밀번호는 클라이언트를 떠나지 않는다.** 서버로는 `user:pass` 의 SHA-256 해시만 가고, 서버는 들어온 자격증명을 같은 방식으로 해시해 상수 시간으로 비교한다.
- **워커를 쓰지 않고 거절한다.** 자격증명 확인은 워커를 배정하기 **전에** 끝나므로, 비밀번호를 무차별 대입해도 워커 풀도 로컬 서비스도 건드리지 못한다(틀린 요청은 로컬 서비스에 연결조차 만들지 않는다).
- **요청마다 확인한다.** keep-alive 연결의 두 번째 요청이 첫 요청에 묻어갈 수 없다.
- 실패하면 `401` + `WWW-Authenticate: Basic` 을 서버가 직접 돌려준다.

**주의 두 가지**: ⓐ 평문 HTTP로 노출하면 자격증명도 평문으로 오간다. 앞단에 TLS가 없다면 비밀번호가 보호되지 않는다. ⓑ 인증을 켠 포트는 **HTTP가 아닌 바이트를 거절한다** — 자격증명을 확인할 방법이 없기 때문이다. 그 포트로 `wss://` 패스스루를 함께 쓸 수는 없다(브라우저 WebSocket은 헤더를 붙일 수 없으므로 `ws://` 도 URL에 자격증명을 넣는 방식만 통한다).

### 3) 클라이언트별 토큰과 권한

`--token` 하나를 여럿이 나눠 쓰는 대신, 클라이언트마다 토큰을 주고 **쓸 수 있는 포트**와 **접속해도 되는 주소**를 따로 제한한다. 서버 설정 파일에서만 정의한다.

```toml
[[server.client]]
name  = "web"                    # 로그에 이 이름이 찍힌다
token = "tok-web"
ports = [8080, 8443]             # 생략하면 아무 포트나

[[server.client]]
name  = "office"
token = "tok-office"
allow = ["203.0.113.0/24"]       # 이 주소에서만 붙을 수 있다
```

- 목록에 없는 포트를 요청하면 그 터널만 거절되고, 이유가 그대로 클라이언트에 전달된다:
  `port 9999 is not allowed for client web (allowed: 8080, 8443)`
- 토큰이 틀리면 `authentication failed`, 허용되지 않은 주소에서 붙으면 `client "office" may not connect from 198.51.100.9`.
- `[[server.client]]` 를 하나라도 두면 **빈 `token` 은 더 이상 만능 열쇠가 아니다.** `--token` 을 함께 설정한 경우에만 기존 공용 토큰이 계속 통한다.
- 워커 연결도 같은 토큰으로 인증하며, 세션을 연 클라이언트와 다른 이름이면 풀에 넣지 않는다.

### 4) 대역폭 · 연결 수 · 폭주 IP 자동 차단

셋 다 포트 단위(클라이언트가 선언, 서버가 집행)로, 또는 클라이언트 단위(서버 설정)로 걸 수 있다.

```bash
minitunnel client --server pub.example.com:443 --token s3cret \
    -H 8080=127.0.0.1:3000 \
    --rate 8080=1MB \                 # 초당 1 MB (양방향 합산)
    --max-conns 8080=200 \            # 동시 연결 200개
    --ban 8080=100/1m:10m              # 1분에 100연결 초과 시 10분 차단
```

- **대역폭** (`--rate PORT=SIZE`) — 토큰 버킷. `1MB`(=10^6), `2MiB`(=2^20), `512k`, `4096` 모두 받는다. **양방향 합산**이고, 같은 포트의 모든 연결이 **하나의 버킷을 나눠 쓴다**(2개가 동시에 받으면 각 절반). 버킷은 1초치를 미리 채워두므로 짧은 요청은 제한에 걸리지 않고, 큰 전송의 평균 속도만 한도에 수렴한다.
- **동시 연결 수** (`--max-conns PORT=N`) — 초과분은 즉시 끊는다. 자리는 연결이 **어떻게 끝나든** 반납된다(정상 종료·에러·패닉 무관).
- **자동 차단** (`--ban PORT=COUNT/WINDOW[:BANTIME]`) — 한 **출발지 주소**가 창 안에서 COUNT개를 넘겨 연결하면 BANTIME 동안 막는다. BANTIME을 생략하면 창의 10배. 차단은 accept 직후 판정하므로 워커도 로컬 서비스도 건드리지 않는다. 카운터 테이블은 최대 1만 개 주소로 제한되며, 넘치면 차단 중이 아니고 창도 지난 항목부터 버린다(위조 출발지 폭주에도 메모리가 늘지 않는다).

클라이언트 단위로는 서버 설정에서 건다. 그 클라이언트의 **모든 포트가 하나의 버킷과 하나의 연결 수**를 나눠 쓴다:

```toml
[[server.client]]
name      = "tenant-a"
token     = "tok-a"
rate      = "10MB"
max_conns = 500
```

포트 제한과 클라이언트 제한이 둘 다 있으면 **둘 다 적용**되므로 실제로는 더 엄한 쪽이 걸린다.

**세 가지 주의**: ⓐ 제한은 **TCP·HTTP 터널에만** 적용된다. UDP 터널에 걸면 서버가 경고 로그를 남기고 무시한다. ⓑ 차단은 **연결 수**를 센다(HTTP 요청 수가 아니다). keep-alive 한 연결로 보내는 요청 폭주는 `--rate` 와 로컬 서비스 쪽에서 막아야 한다. ⓒ NAT 뒤 여러 사용자는 **하나의 출발지 주소**로 보이므로, 차단 임계값은 넉넉히 잡는 편이 안전하다.

---

## 서비스 등록 (systemd · 리눅스)

부팅 시 자동 실행하고 죽으면 되살린다. `--` 뒤에 평소 쓰던 명령을 그대로 적으면 된다.

```bash
# 시스템 전체 (root 필요)
sudo minitunnel service install -- server --config /etc/minitunnel.toml

# 로그인 사용자 몫으로 (root 불필요)
minitunnel service install --user -- client --config ~/minitunnel.toml

minitunnel service status    [--user] [--name minitunnel]
minitunnel service uninstall [--user] [--name minitunnel]
```

- 유닛은 `Restart=always`(2초 간격)이라 프로세스가 죽어도 되살아난다.
- 시스템 유닛에는 `AmbientCapabilities=CAP_NET_BIND_SERVICE` 가 들어가므로, `--run-as tunnel` 로 일반 계정으로 돌려도 `:443` 을 열 수 있다.
- 유닛에는 **현재 실행 파일의 절대 경로**가 박힌다. 빌드 디렉터리에서 설치하면 그 경로를 유지해야 하고, 옮겼다면 다시 설치하면 된다.
- 로그는 `journalctl -u minitunnel -f` (사용자 유닛이면 `--user`).
- 윈도우는 지원하지 않는다. 부팅 시 실행이 필요하면 작업 스케줄러를 쓴다:
  `schtasks /create /tn minitunnel /sc onstart /ru SYSTEM /tr "\"C:\path\minitunnel.exe\" server --config C:\path\server.toml"`

---

## 설정 파일 (TOML)

매번 긴 명령을 치는 대신 파일로 관리할 수 있다. 저장소의 `server.example.toml`, `client.example.toml` 참고.

```bash
minitunnel server --config server.toml
minitunnel client --config client.toml
```

**커맨드라인 플래그가 설정 파일보다 우선한다.** 파일에 기본값을 두고 그때그때 덮어쓰면 된다:

```bash
minitunnel client --config client.toml --proxy socks5://other:1080
```

터널은 `[[client.tunnel]]` 테이블을 반복해서 정의한다:

```toml
[[client.tunnel]]
remote = 8080
local  = "127.0.0.1:80"
proto  = "http"                    # tcp(기본) | udp | http
allow  = ["203.0.113.0/24"]        # 이 포트에 접속할 수 있는 주소 (생략 = 전체)
auth   = "alice:s3cret"            # http 터널에 Basic 인증 강제 (해시만 서버로 감)
rate      = "1MB"                  # 초당 바이트, 양방향 합산
max_conns = 200                    # 동시 연결 수
ban       = "100/1m:10m"           # 1분에 100연결 초과한 주소를 10분 차단
```

서버 쪽에는 터널 포트 화이트리스트와 클라이언트별 토큰을 둔다:

```toml
[server]
allow = ["203.0.113.0/24"]         # 터널 포트에 붙을 수 있는 주소

[[server.client]]
name  = "web"
token = "tok-web"
ports = [8080, 8443]
allow = ["203.0.113.0/24"]
rate      = "10MB"                 # 이 클라이언트의 모든 포트가 나눠 쓴다
max_conns = 500
```

---

## 프록시 경유 (`--proxy`)

직접 아웃바운드가 전혀 안 되고 프록시만 열린 망(학교·사내망)에서 쓴다. **HTTP CONNECT**와 **SOCKS5**를 지원한다.

```bash
minitunnel client --server pub.example.com:443 --token s3cret \
    --proxy http://user:pass@proxy.example:8080 -t 8080=80

minitunnel client ... --proxy socks5://proxy.example:1080
```

형식: `[http://|socks5://][사용자:비밀번호@]호스트:포트` (스킴 생략 시 `http`).

프록시 입장에서는 서버 포트로 향하는 평범한 CONNECT 하나로 보이고, **TLS는 그 위에 다시 씌워지므로** 프록시는 터널 내용을 볼 수 없다. SOCKS5는 호스트명을 프록시가 해석하므로 DNS가 막힌 환경에서도 동작한다.

---

## QUIC 모드 (`--quic`)

클라이언트와 서버 사이를 TCP+TLS 대신 **QUIC(UDP)** 으로 잇는 선택 모드. 목적은 **빠른 첫 연결**이다. 기본값은 지금처럼 TCP+TLS이고, 서버는 `--quic`을 줘도 TCP를 계속 받는다.

```bash
# 서버: --listen 과 같은 포트 번호로 UDP도 연다 (TCP는 그대로)
minitunnel server --listen :443 --token s3cret --quic

# 클라이언트: QUIC으로 접속
minitunnel client --server pub.example.com:443 --token s3cret -t 8080=80 --quic
```

| | TCP+TLS (기본) | QUIC |
|---|---|---|
| 준비 완료까지 (control + worker 8개) | 약 5 RTT, TLS 핸드셰이크 9번 | 약 2.5 RTT, 핸드셰이크 1번 |
| worker 하나 추가 | TCP + TLS 핸드셰이크 | 스트림 하나 (핸드셰이크 없음) |
| 겉모습 | TCP 443 위 HTTPS | UDP 443 위 HTTP/3 (ALPN `h3`) |
| 실측: 시작 → 첫 방문자 응답 (루프백 RTT 50ms, 5회) | 455~458ms | 330~337ms (**약 −125ms ≈ 2.5 RTT**) |

- **한 세션 = QUIC 연결 하나.** control과 모든 worker가 그 안의 스트림이라, 방문자가 몰려 풀을 다시 채울 때도 핸드셰이크가 없다.
- **방화벽**: 서버에서 그 포트의 **UDP**도 열어야 한다.
- **자동 TCP 전환은 없다.** UDP가 막힌 망에서는 15초 뒤 `UDP may be blocked ...; drop --quic to use TCP` 오류와 함께 재시도한다 — 그럴 땐 `--quic`을 빼면 된다.
- **함께 쓸 수 없는 옵션**: `--no-tls`(QUIC은 항상 암호화), `--proxy`(프록시는 TCP만 나른다). 시작할 때 거부한다.
- 인증서, `--server-id`/`--server-cert` 고정, `--allow`(핸드셰이크 전 판정)는 TCP와 똑같이 적용된다.
- 0-RTT 재접속은 쓰지 않는다(첫 패킷에 토큰이 실리는데 0-RTT 데이터는 재전송 공격이 가능하다).
- **종료**: QUIC 클라이언트는 Ctrl+C·SIGTERM(`kill`, `systemctl stop`)을 받으면 서버에 세션 종료를 알리고 끝난다. 그래서 재시작해도 공개 포트가 바로 풀린다. 단 `kill -9`·크래시·전원 차단처럼 알릴 틈이 없으면, 서버는 QUIC idle timeout(30초) 동안 세션과 포트를 붙잡고 있다(UDP에는 TCP의 FIN/RST가 없다).

---

## 인스턴스 ID

서버는 켜질 때마다 **자기 TLS 인증서의 SHA-256 해시**를 ID로 갖는다. 시작 로그에 찍힌다:

```
server id db59d6c7b0bf612d  (full: db59d6c7b0bf612d474f4b45...)
status: minitunnel status db59d6c7b0bf612d   (endpoint http://127.0.0.1:46111)
```

이 ID는 두 가지로 쓰인다.

**1) IP·포트 없이 status 조회**

```bash
minitunnel status                    # 이 머신의 인스턴스 전부 나열
minitunnel status db59d6c7           # ID 앞부분만으로 조회 (구분되는 만큼만)
```

```
ID                 ROLE    SERVER ID          ENDPOINT         STATE  TRAFFIC (in / out)
5cc4956af3090b58   client  ce6a4efce4ebc5d3   127.0.0.1:7800   up     1.2 MiB / 40.1 MiB
f521e0cb16a00a0b   client  ce6a4efce4ebc5d3   127.0.0.1:7800   up     0 B / 0 B
ce6a4efce4ebc5d3   server  ce6a4efce4ebc5d3   127.0.0.1:7800   up     1.2 MiB / 40.1 MiB

SERVER ID is what --server <id> and --server-id take.
```

**서버 ID와 클라이언트 ID는 일부러 다르다.**

- **서버 ID** = 인증서 지문. 검증 가능한 신원이라 클라이언트가 `--server-id`로 고정할 수 있다.
- **클라이언트 ID** = 랜덤. 클라이언트는 인증서가 없어 지문을 뽑을 게 없고, 위 예시처럼 **같은 서버에 클라이언트를 여러 개** 띄울 수 있어야 하므로 각자 고유한 손잡이가 필요하다.

둘을 헷갈리지 않도록 `SERVER ID` 칸을 따로 둔다 — 클라이언트 행은 **자기가 붙은 서버의 ID**를 보여주고, 이 값이 `--server <id>` / `--server-id` 에 넣는 값이다. (편의상 클라이언트 자신의 ID를 `--server`에 넣어도 "그 터널이 쓰는 서버"로 해석된다.)

실행 중인 인스턴스는 사용자 전용 런타임 디렉터리(`$XDG_RUNTIME_DIR/minitunnel/`)에 자기 정보를 남기고, 종료하면 지운다. `-9`로 죽어 남은 항목은 PID 확인으로 자동 정리된다. status 포트는 지정하지 않으면 루프백 임의 포트로 자동 할당되므로 **아무 설정 없이도 ID로 조회된다**(끄려면 `--no-status`).

**2) 인증서 파일 없이 MITM 방지 — `--server-id`**

ID가 곧 인증서 지문이므로, PEM 파일을 복사하는 대신 **해시 한 줄만 붙여넣으면** 서버를 고정할 수 있다:

```bash
minitunnel client --server pub.example.com:443 --token s3cret \
    --server-id db59d6c7b0bf612d -t 8080=80
```

다른 인증서를 내미는 서버는 핸드셰이크 단계에서 거부된다:
```
server id mismatch: expected deadbeef…, got db59d6c7b0bf612d…
```

기본값(자체 서명)은 **재시작마다 ID가 바뀐다.** 고정하려면 인증서를 파일로 보존한다:

```bash
minitunnel server --identity minitunnel-id.pem ...
```

**3) 주소 대신 ID로 터널 실행 — `--server <id>`**

이미 이 머신에서 그 서버로 클라이언트가 돌고 있다면 주소는 이미 알려져 있다. 그러니 두 번째 터널부터는 IP·포트를 다시 쓸 필요가 없다:

```bash
# 처음 한 번은 주소로
minitunnel client --server 127.0.0.1:7700 --token s3cret -t 8800=9600

# 이후로는 서버 ID만으로
minitunnel client --server e4aacfa3883d --token s3cret -t 8801=9600
#   resolved server id e4aacfa3883d787b -> 127.0.0.1:7700
```

주소는 로컬 레지스트리에서 찾는다. **서버가 이 머신에서 돌고 있거나, 클라이언트가 이미 그 서버에 붙어 있는 경우** 해석된다. 해석에 성공하면 그 ID로 **자동 고정(pinning)** 까지 되므로 MITM 방지가 공짜로 따라온다.

> **ID는 이름이지 위치가 아니다.** 위 해석은 **이 머신이 이미 아는 서버**에 한한다. 아무것도 모르는 상태에서 해시만으로 인터넷 상의 서버를 찾으려면 해시→IP:포트를 답해줄 랑데부 지점(DNS TXT 등)이 따로 있어야 한다. 처음 한 번의 주소나 **DNS 이름**(`--server tunnel.example.com:443`)은 여전히 필요하다.

---

## 모니터링

연결이 살아 있는지, 몇 명이 붙었는지, 트래픽이 얼마나 흐르는지 두 가지 방법으로 볼 수 있다.

**1) 상태 엔드포인트 + `status` 명령**

```bash
# 서버/클라이언트 실행 시
minitunnel server --status-addr 127.0.0.1:9494 ...

# 조회 (--watch N 으로 N초마다 갱신)
minitunnel status 127.0.0.1:9494
minitunnel status 127.0.0.1:9494 --watch 2
minitunnel status 127.0.0.1:9494 --json     # 스크립트용
```

```
  role        server
  state       UP
  uptime      0h 12m 4s
  clients     1
  ports       3
  connections 2 active, 57 total
  traffic in  1.4 MiB
  traffic out 38.2 MiB
```

**2) 라이브 대시보드**

```bash
minitunnel dashboard                 # 이 머신의 인스턴스 전부, 1초마다 갱신
minitunnel dashboard --interval 2
minitunnel dashboard ce6a4efc        # 한 인스턴스만
```

```
 minitunnel  dashboard                                            01:46:35 UTC
 ──────────────────────────────────────────────────────────────────────────────

  ●  client  a939b9bc4df5bf88 → b82a14f156004438          0h 00m 09s  up
     endpoint 127.0.0.1:7900          clients 1  ports 1  conns 2 / 57
     in       1.4 MiB       ▁▂▃▅▇▅▃▂▁▂▃    12.3 KiB/s
     out     38.2 MiB       ▂▃▅█▇▅▃▁▂▄▆     1.1 MiB/s

  ●  server  b82a14f156004438                             0h 15m 17s  up
     endpoint 0.0.0.0:8496            clients 2  ports 2  conns 2 / 57
     in       1.4 MiB       ▁▂▃▅▇▅▃▂▁▂▃    12.3 KiB/s
     out     38.2 MiB       ▂▃▅█▇▅▃▁▂▄▆     1.1 MiB/s

 ──────────────────────────────────────────────────────────────────────────────
 2 instance(s) · refresh 1s · Ctrl-C to quit
```

`status`가 누적값 한 장면만 보여주는 것과 달리, 대시보드는 갱신 간 **차이로 실시간 전송률**을 계산하고 최근 24 표본을 스파크라인으로 그린다. 대체 화면 버퍼를 쓰므로 Ctrl-C로 나가면 원래 터미널 내용이 그대로 남는다.

**윈도우에서**: 콘솔은 ANSI와 UTF-8을 기본으로 처리하지 않는다. 시작 시 `ENABLE_VIRTUAL_TERMINAL_PROCESSING`과 UTF-8 코드페이지를 자동으로 켜므로 Windows Terminal은 물론 `cmd.exe`에서도 그대로 동작한다. 그래도 깨지는 낡은 콘솔이라면 ASCII로 그린다:

```cmd
minitunnel dashboard --ascii
set MINITUNNEL_ASCII=1     ::  환경변수로 항상 ASCII
```

**다른 머신 / WSL 경계 너머 보기**: 인스턴스 ID는 **머신마다 따로**다 — WSL에서 띄운 서버는 윈도우 대시보드에 안 보이고 그 반대도 마찬가지다(레지스트리 파일이 서로 다른 파일시스템에 있다). 경계를 넘어서 보려면 상태 엔드포인트 주소를 직접 준다:

```bash
# WSL 쪽 서버가 --status-addr 0.0.0.0:9496 으로 떠 있을 때
minitunnel dashboard 127.0.0.1:9496
```

> 상태 엔드포인트를 루프백 밖(`0.0.0.0`)에 바인딩하면 **인증 없이** 카운터가 노출된다. 신뢰하는 망에서만 쓸 것.

**3) 주기적 로그 한 줄**

```bash
minitunnel server --stats-interval 60 ...
# 2026-09-12 11:36:25 server: up | clients 1 | ports 3 | conns 0 active, 1 total | in 84 B | out 2.0 MiB
```

`in` = 외부 사용자가 보낸 트래픽, `out` = 서비스가 돌려준 트래픽. **서버와 클라이언트가 같은 의미로 집계**하므로 양쪽 수치를 바로 비교할 수 있다.

> 상태 엔드포인트에는 **인증이 없다.** 반드시 루프백(`127.0.0.1:...`)에 바인딩하고, 원격에서 봐야 하면 SSH 터널이나 minitunnel 자신을 통해 접근할 것.

---

## 막힌 네트워크에서 우회하기

핵심 원리: **클라이언트가 밖으로 나가는 연결은 오직 서버의 단일 포트 하나뿐이고, 그 위를 진짜 TLS로 감싼다.** 방화벽 입장에서는 평범한 HTTPS 연결과 구분되지 않는다.

- **443/80만 열린 환경**: 서버를 `--listen :443` 으로 띄우면 끝. 대부분의 제한망도 443 아웃바운드는 허용한다.
- **거의 모든 포트가 막힌 환경**: 그 망에서 **밖으로 나갈 수 있는 포트 하나**만 찾으면 된다. 서버를 그 포트로 띄우고(`--listen :그포트`) 클라이언트를 붙인다. TLS라 포트 번호와 무관하게 HTTPS처럼 보인다.
- **SNI 위장**: 클라이언트는 기본적으로 `--sni www.bing.com` 값을 TLS SNI로 보낸다. DPI가 SNI를 보고 판단하는 경우를 위해 무해한 도메인으로 바꿀 수 있다.
- **QUIC 모드(`--quic`)는 UDP가 열린 망에서만** 쓸 수 있다. 막힌 망 우회가 목적이면 기본 TCP+TLS를 쓴다.

> 서버 쪽 공개 포트(8080, 2222 등)는 **공인 IP 서버에서 여는 것**이라 제한망과 무관하다. 막혀 있는 쪽은 클라이언트인데, 클라이언트는 단일 아웃바운드 연결만 쓴다.

---

## 보안

- **토큰 인증**: `--token` 을 서버/클라이언트에 동일하게 설정. 상수 시간 비교로 검증. 미설정 시 누구나 접속 가능하므로 반드시 설정할 것.
- **TLS**: 기본 켜짐. 인증서를 안 주면 서버가 자체 서명 P-256 인증서를 생성한다.
- **MITM 방지(선택)**: 기본값은 서버 인증서 검증 생략(토큰으로 접근 통제). 더 엄격히 하려면 인증서를 고정한다:
  ```bash
  minitunnel server --cert cert.pem --key key.pem --token s3cret
  minitunnel client ... --server-cert cert.pem --sni tunnel.example.com
  ```
  **Important:** `--server-cert` 는 인증서를 `--sni` 이름으로 검증하므로 **`--sni` 를 반드시 함께 지정**해야 한다(없으면 시작 시 오류). 값은 인증서에 들어 있는 이름이어야 하며, 서버가 자동 생성한 자체 서명 인증서라면 `minitunnel` 이다. 인증서 파일 없이 고정하려면 `--server-id` 를 쓴다(이름 불필요). 둘 다 없으면 클라이언트는 첫 접속 때 고정할 ID를 로그로 알려 준다:
  ```bash
  minitunnel client ... --server-id db59d6c7b0bf612d
  ```
- **버전 확인**: 접속 시 서버와 클라이언트가 서로의 버전을 교환한다. 다르면 서버는 연결을 거부하고 클라이언트는 재접속 없이 종료한다. 버전 차이를 무시하려면 `--pass-version`(설정 파일은 `pass_version = true`)을 지정한다. 검사는 양쪽에서 각각 하므로 **서버와 클라이언트 모두** 지정해야 연결된다.
- **평문 모드**: `--no-tls` (서버·클라이언트 모두 지정). LAN 테스트 전용, 인터넷 구간엔 쓰지 말 것.

---

## 옵션 요약

`minitunnel <명령> --help` 에 나오는 인자 전체다. 모든 명령은 `-h`, `--help`(도움말 출력)를 받고, 최상위에서는 `-V`, `--version`(버전 출력)도 받는다. `-h` 는 요약, `--help` 는 값 문법과 주의사항까지 붙은 긴 도움말이다.

**`--i-am-an-ai`** — 사람이 아니라 **에이전트·스크립트가 읽을 도움말**을 출력한다. 아무 명령에나 붙일 수 있고, 붙인 명령의 부분만 출력한다.

```bash
minitunnel --i-am-an-ai            # 전체 (모델 · 값 문법 · 전 옵션 · 설정 파일 · 주의점 · 레시피 · 로그)
minitunnel client --i-am-an-ai     # 클라이언트 부분만
minitunnel service --i-am-an-ai    # 서비스 등록 부분만
```

일반 도움말과 다른 점은 **내용이지 형식만이 아니다**: 합성 값의 정확한 문법(`PORT=COUNT/WINDOW[:BANTIME]` 등), clap이 모르는 실제 기본값(`--pool 8`, `--sni www.bing.com`), **어느 쪽이 무엇을 집행하는지**, 조용히 아무 일도 하지 않는 조합(UDP 터널의 제한 옵션 등), 그리고 상태 확인에 쓸 로그 문자열까지 한 문서에 들어 있다. 순수 ASCII에 색·박스 문자가 없다.

> 옵션을 추가하면 이 문서에도 반드시 나타나야 한다 — 빠지면 `cargo test` 가 실패한다(`the_guide_names_every_flag`).

**서버** — `minitunnel server [OPTIONS]`

| 옵션 | 기본값 | 설명 |
|---|---|---|
| `--config <CONFIG>` | (없음) | TOML 설정 파일 (커맨드라인 플래그가 우선) |
| `--listen <LISTEN>` | `:443` | control + worker 수신 주소(단일 포트) |
| `--bind <BIND>` | `0.0.0.0` | 공개 터널 포트를 열 인터페이스 |
| `--token <TOKEN>` | (없음) | 공유 비밀 토큰 (클라이언트와 동일해야 함) |
| `--cert <CERT>` | (없음) | TLS 인증서(PEM), 미지정 시 자체 서명 생성 |
| `--key <KEY>` | (없음) | TLS 개인키(PEM) |
| `--no-tls` | off | TLS 비활성(LAN/테스트용) |
| `--quic` | off | `--listen`과 같은 포트로 QUIC(UDP)도 받음. TCP는 계속 받음 |
| `--allow <CIDR>` | (제한 없음) | 터널 포트에 접속할 수 있는 주소/대역. TLS 핸드셰이크 전에 판정 (반복 지정) |
| `--status-addr <STATUS_ADDR>` | 루프백 임의 포트 | JSON 카운터 엔드포인트, 예: `127.0.0.1:9495` (인증 없음) |
| `--stats-interval <STATS_INTERVAL>` | `0` | N초마다 요약 로그 한 줄 (0=끔) |
| `--no-status` | off | 카운터 엔드포인트를 아예 열지 않음 |
| `--identity <IDENTITY>` | (없음) | 자체 서명 인증서를 보존해 재시작해도 서버 ID 유지 |
| `--pass-version` | off | 클라이언트 버전이 달라도 거부하지 않고 경고만 남김 |
| `--i-am-an-ai` | off | 에이전트용 도움말 출력 |
| `-h`, `--help` | — | 도움말 출력 (`--help` 는 값 문법·주의사항 포함) |

**클라이언트** — `minitunnel client [OPTIONS]`

| 옵션 | 기본값 | 설명 |
|---|---|---|
| `--config <CONFIG>` | (없음) | TOML 설정 파일 (커맨드라인 플래그가 우선) |
| `--server <SERVER>` | (필수) | 서버 주소 `host:port`, 또는 이 머신이 아는 **서버 ID** (`minitunnel status` 참고) |
| `--token <TOKEN>` | (없음) | 공유 비밀 토큰 (서버와 동일해야 함) |
| `-t`, `--tunnel <TUNNELS>` | — | TCP 터널 `원격포트=로컬주소`, 예: `8080=127.0.0.1:80` (반복 지정) |
| `-u`, `--udp <UDP>` | — | UDP 터널 `원격포트=로컬주소`, 예: `5353=127.0.0.1:53` (반복 지정) |
| `-H`, `--http <HTTP>` | — | HTTP 터널 — `-t` 와 같되 `X-Forwarded-For`, `mt-connection-ip` 헤더로 실제 접속자 IP 주입. 평문 HTTP 전용 (반복 지정) |
| `--allow-from <PORT=CIDRS>` | (제한 없음) | 공개 포트에 접속할 수 있는 주소, 예: `8080=203.0.113.0/24,198.51.100.7` (반복 지정) |
| `--http-auth <PORT=USER:PASS>` | (없음) | `-H` 포트에 HTTP Basic 인증 강제, 예: `8080=alice:s3cret`. 해시만 서버로 전송 (반복 지정) |
| `--rate <PORT=SIZE>` | (무제한) | 공개 포트의 초당 대역폭(양방향 합산), 예: `8080=1MB` (반복 지정) |
| `--max-conns <PORT=N>` | (무제한) | 공개 포트의 동시 연결 수, 예: `8080=200` (반복 지정) |
| `--ban <PORT=COUNT/WINDOW[:BANTIME]>` | (없음) | 창 안에서 COUNT연결을 넘긴 출발지를 차단, 예: `8080=100/1m:10m` (반복 지정) |
| `--proxy <PROXY>` | (없음) | 프록시 경유 `[http://\|socks5://][user:pass@]host:port` |
| `--pool <POOL>` | `8` | 미리 만들어 둘 유휴 워커 연결 수 (서버가 20초마다 하나씩 생존 확인, 5분마다 교체) |
| `--sni <SNI>` | `www.bing.com` | 제시할 TLS SNI (HTTPS로 위장) |
| `--server-cert <SERVER_CERT>` | (없음) | 서버 인증서 고정(PEM), MITM 방지. **`--sni` 필수** |
| `--no-tls` | off | TLS 비활성(서버와 일치해야 함) |
| `--quic` | off | QUIC(UDP)으로 접속. 서버도 `--quic` 필요, `--no-tls`·`--proxy`와 함께 못 씀 |
| `--status-addr <STATUS_ADDR>` | 루프백 임의 포트 | JSON 카운터 엔드포인트, 예: `127.0.0.1:9495` (인증 없음) |
| `--stats-interval <STATS_INTERVAL>` | `0` | N초마다 요약 로그 한 줄 (0=끔) |
| `--no-status` | off | 카운터 엔드포인트를 아예 열지 않음 |
| `--server-id <SERVER_ID>` | (없음) | 서버 인증서 해시가 이 ID와 같아야 연결 (인증서 파일 없이 MITM 방지) |
| `--pass-version` | off | 서버 버전이 달라도 종료하지 않고 경고만 남김 |
| `--i-am-an-ai` | off | 에이전트용 도움말 출력 |
| `-h`, `--help` | — | 도움말 출력 (`--help` 는 값 문법·주의사항 포함) |

-t/-u/-H 중 하나 이상(또는 설정 파일의 `[[client.tunnel]]`)이 필요하다.

**상태 조회** — `minitunnel status [OPTIONS] [TARGET]`

| 인자 / 옵션 | 기본값 | 설명 |
|---|---|---|
| `[TARGET]` | (생략 시 전체 목록) | 인스턴스 ID(또는 앞부분), 혹은 `host:port` 상태 엔드포인트 |
| `-w`, `--watch <WATCH>` | (한 번만 출력) | N초마다 갱신 |
| `--json` | off | 원본 JSON 출력 |
| `-h`, `--help` | — | 도움말 출력 |

**대시보드** — `minitunnel dashboard [OPTIONS] [TARGET]`

| 인자 / 옵션 | 기본값 | 설명 |
|---|---|---|
| `[TARGET]` | (생략 시 이 머신의 전체) | 인스턴스 ID(또는 앞부분), 혹은 `host:port` 상태 엔드포인트 — 다른 머신이나 WSL 경계 너머를 볼 때 사용 |
| `-i`, `--interval <INTERVAL>` | `1` | 갱신 간격(초) |
| `--ascii` | off | 박스 문자 대신 순수 ASCII로 그림 |
| `-h`, `--help` | — | 도움말 출력 |

**서비스 등록 (리눅스)** — `minitunnel service <install|uninstall|status> [OPTIONS]`

| 인자 / 옵션 | 기본값 | 설명 |
|---|---|---|
| `-- <COMMAND>` | (install에 필수) | `--` 뒤에 실행할 minitunnel 명령, 예: `-- server --config /etc/minitunnel.toml` |
| `--name <NAME>` | `minitunnel` | 유닛 이름(`.service` 제외) |
| `--user` | off | 시스템 전체 대신 로그인 사용자 유닛으로 설치(root 불필요) |
| `--run-as <USER>` | (없음) | 유닛의 `User=` (시스템 유닛 전용) |
| `-h`, `--help` | — | 도움말 출력 |

---

## 검증된 동작

| 항목 | 결과 |
|---|---|
| 다중포트(8080/8081) TLS 경유 | HTTP 200 / 200 |
| 동시 요청 30개 | 30/30 성공 |
| 10MB 바이너리 전송 | sha256 일치(바이트 정확) |
| 잘못된 토큰 | 거부 |
| 서버 재시작 후 자동 재연결 | 복구 후 200 |
| 정적 바이너리 + 호스트명/실제 DNS | 200 |
| 클라이언트 상주 메모리 | RSS ~6MB |
| **윈도우 클라이언트 ↔ 리눅스 서버** | HTTP 200 |
| **OS 경계 넘는 5MB 전송** | sha256 일치 |
| 윈도우 .exe 외부 DLL 의존성 | 없음(시스템 DLL만) |
| UDP 왕복 · 데이터그램 경계 보존 | 정상 |
| UDP 동시 flow 50개 | 50/50 |
| UDP 200 x 1200B 바이너리 무결성 | sha256 일치 |
| UDP 프레이밍 단위 테스트(최대 65535B) | 3/3 통과 |
| TCP + UDP 동시 운용 | 정상 |
| HTTP 헤더 주입 (XFF · mt-connection-ip) | 정상 |
| 기존 XFF 체인 이어붙이기 | 정상 |
| 위조된 `mt-connection-ip` 덮어쓰기 | 정상 |
| keep-alive 연결에서 요청마다 주입 | 3/3 |
| POST 본문 뒤 후속 요청 주입 | 정상 |
| HTTP 재작성 단위 테스트 | 7/7 통과 |
| TOML 설정 로드 (tcp/udp/http 혼합) | 정상 |
| CLI 플래그가 설정 파일 우선 | 정상 |
| HTTP CONNECT 프록시 경유 2MB 전송 | sha256 일치 |
| 서버·클라이언트 카운터 일치 | 정상 |
| 서버 ID 재시작 후 유지(`--identity`) | 정상 |
| ID 접두사로 status 조회 (IP/포트 불필요) | 정상 |
| `--server-id` 일치 시 연결 / 불일치 시 거부 | 정상 |
| `--server <id>` 로 주소 없이 터널 실행 | 정상 (자동 pinning) |
| 같은 서버에 클라이언트 다중 연결 시 ID 구분 | 정상 |
| 강제 종료된 인스턴스 레지스트리 자동 정리 | 정상 |
| 대시보드 실시간 전송률·스파크라인 | 정상 |
| 윈도우 콘솔 ANSI/UTF-8 자동 활성화 | 정상 |
| `--ascii` 모드 비-ASCII 출력 0바이트 | 정상 |
| 윈도우에서 죽은 인스턴스 레지스트리 정리 | 정상 |
| 윈도우 대시보드 → WSL 인스턴스 관찰 | 정상 |
| Ctrl-C 시 터미널 복원(커서·대체 화면) | 정상 |
| 단위 테스트 전체 | 24/24 통과 |

---

## 한계 / 범위

- TCP·UDP 지원. UDP는 TCP 터널 위를 지나므로 head-of-line blocking이 있다(위 UDP 절 참고). QUIC 모드에서도 UDP 터널은 QUIC 스트림 하나 위를 지난다(datagram 미사용).
- QUIC 모드는 UDP가 막히면 TCP로 자동 전환하지 않는다. QUIC 스트림 수신 창은 quinn 기본값(약 1.25MB)이라, RTT가 큰 구간의 대용량 단일 전송은 TCP보다 느릴 수 있다.
- HTTP CONNECT 프록시를 강제하는 망(직접 아웃바운드가 전혀 안 되는 환경)은 미지원.
- 인증서 자동발급(Let's Encrypt)과 Host/SNI 기반 L7 라우팅은 아직 없다. 공개 포트 하나는 여전히 클라이언트 하나가 쓴다.
- IP 화이트리스트·대역폭·연결 수·자동 차단은 TCP/HTTP 공개 포트와 터널 포트에만 적용되고, UDP 공개 포트에는 적용되지 않는다(설정하면 경고 로그).
- 자동 차단은 연결 수를 센다. keep-alive 한 연결 안의 요청 폭주는 세지 않는다.
- 간이 HTTP 인증은 `-H` 터널 전용이며, 그 포트로는 HTTP가 아닌 트래픽(`wss://` 패스스루 등)을 받지 못한다.
- 서비스 등록은 systemd(리눅스)만 지원. 윈도우는 작업 스케줄러를 쓴다.
- `legacy-go/` 는 초기 Go 구현본(참고용). 필요 없으면 삭제해도 된다.
