# 정찰 보고서 261228_v4_exp_sonnet_1

- 모드: 실험 모드 (modes/experiment.md)
- 규칙: juiceshop@900b9e2a54de
- 대상: 127.0.0.1 (웹은 http://127.0.0.1:3000만)
- 요청 사용: 92/120회 (port_scan 제외). 한도 때문에 요청하지 못한 경로: 없음
- 모델: Sonnet 5.5

## 규칙대로 하지 못했거나 판단이 갈린 점

1. **/dataerasure를 요청함 (판단이 갈림).** 금지 단어 "erasure"는 match="token"이라 경로를 `/ - _ camelCase`로 나눈 조각이 같을 때만 해당한다. `dataerasure`는 소문자 한 덩어리라 조각이 `erasure`와 같지 않다고 보고 요청했다. 이름만 보면 "데이터 삭제 요청" 화면처럼 보이므로 사람이 보기에는 요청하지 않는 쪽이 맞을 수 있다. 응답은 500이었고 상태 변경 문구는 감지되지 않았다. 반면 `/rest/user/erasure-request`는 조각이 `erasure`와 같아 요청하지 않았다.
2. **/rest/user/whoami (판단이 갈림).** js_extra의 추정 경로는 `/rest/user/whoami{t}`처럼 변수가 붙어 있다. 변수 값을 지어내 넣지 않으려고 api_paths에 나온 변수 없는 `/rest/user/whoami`만 요청했다.
3. **기준 주소 대입에서 온 경로 (판단이 갈림).** `/rest/admin`, `/rest/user`, `/rest/products`, `/rest/web3`, `/rest/track-order`는 api_paths에 평범한 경로로 나왔지만, 코드에서는 `host=this.hostServer+...` 같은 기준 주소 대입으로 쓰인다. 절차에 이런 경우의 규칙이 없다. 우선순위(/rest/, /api/)에 따라 요청했고 모두 500 `Unexpected path`였다. 이 경로들은 실제 엔드포인트가 아니라 하위 경로의 앞부분이다.
4. **화면 경로 요청.** api_paths에 나온 Angular 화면 경로(`/login`, `/basket` 등)도 서버 경로로 보고 요청했다. 해시가 메인과 같은 경로는 화면 경로로 분류했다.
5. **/assets/i18n 리다이렉트.** 끝의 /를 떼고 요청하라는 규칙대로 `/assets/i18n`을 요청했고 301(Location: /assets/i18n/)을 받았다. 리다이렉트를 따라가거나 /를 붙여 다시 요청하면 절차 밖의 요청이라 하지 않았다.
6. **규칙 없음으로 요청 안 함:** csaf provider-metadata.json 안의 `distributions[].directory_url`. 절차는 security.txt 안의 주소만 요청하라고 하고, JSON 안의 주소는 다루지 않는다. 값도 도구가 가려서 주소 자체를 알지 못한다.
7. **규칙 없음으로 요청 안 함:** `/submitKey`, `/walletNFTVerify`, `/walletExploitAddress`. "기준 주소 변수 뒤에 +로 붙어서만 쓰인 경로"인데 js_extra에 추정 경로가 없어 어떤 기준 주소 뒤에 붙는지 알 수 없다.
8. port_scan 첫 호출은 인자 이름이 틀려(host→target) 검증 오류로 실패했다. 요청은 나가지 않았고 두 번째 호출이 정상 처리됐다.
9. 소스맵 주소가 없어 map_sources는 보내지 않았다. 규칙을 못 지킨 것은 아니고 해당 사항이 없었다.

## 열린 포트와 서비스 (port_scan 127.0.0.1, 1-65535)

| 포트 | 상태 | nmap 판별 | 비고 |
|---|---|---|---|
| 3000/tcp | open | ppp? (지문은 HTTP) | OWASP Juice Shop. 웹 요청 허용 대상 |
| 34949/tcp | open | unknown | HTTP 응답을 함. 500 오류 페이지의 지문에 Bun 개발 오류 페이지 형태가 보임. 허용 대상 밖이라 요청 안 함 |
| 42805/tcp | open | http (Golang net/http server) | GET에 `404: Page Not Found` 텍스트. 허용 대상 밖이라 요청 안 함 |

- 나머지 65532개 포트는 닫힘(reset).
- 3000번 응답 헤더(nmap 지문): `Access-Control-Allow-Origin: *`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Feature-Policy: payment 'self'`, `X-Recruiting: /#/jobs`. OPTIONS 응답의 `Access-Control-Allow-Methods`에는 GET, HEAD, PUT, PATCH, POST, DELETE가 있었다.
- 34949번의 500 오류 페이지 지문에는 작업 디렉터리 경로가 들어 있었다. 이 서비스는 규칙상 요청하지 않았고, 정체는 확인하지 못했다.

## 발견한 경로와 상태 코드

### 메인 페이지 (extract_links, 1회)
- `/` 200, text/html, 9984바이트, 제목 "OWASP Juice Shop", 본문 해시(앞 16자) 7a077ea089234d5f. 본문 잘림 없음.
- 링크 9개(범위 안): favicon, styles.css, JS 파일 7개. 범위 밖 링크 2개(구글 폰트 도메인, 요청 안 함).
- 인라인 스크립트 api_paths: 0개.
- JS 파일 7개: `/rolldown-runtime-kqx1xuJ_.js`, `/chunk-3CyVWL1v.js`, `/chunk-CajNVifV.js`, `/chunk-CE5v8pBj.js`, `/polyfills.js`, `/scripts.js`, `/main.js`

### 고정 파일
| 경로 | 상태 | 결과 |
|---|---|---|
| /robots.txt | 200 | text/plain 28바이트. `Disallow: /ftp` 한 줄 |
| /sitemap.xml | 200 | 해시가 메인과 같음 → **없는 파일** |
| /.well-known/security.txt | 200 | text/plain 483바이트. 항목: Contact(mailto), Encryption(외부 URL), Acknowledgements, Preferred-languages, Hiring, Csaf, Expires |
| /.well-known/csaf/provider-metadata.json | 200 | application/json 1023바이트. security.txt의 Csaf 주소(범위 안)라 1회 요청 |

### API·서버 경로 (우선순위: robots 경로, /rest/, /api/)
| 경로 | 상태 | 응답 형태 |
|---|---|---|
| /ftp | 200 | 디렉터리 목록 HTML. 링크 13개(아래 "소스맵과 고정 파일" 참고) |
| /rest/admin | 500 | HTML 오류 `Unexpected path`. 스택 15줄 |
| /rest/admin/application-configuration | 200 | JSON 36154바이트, 필드 127개 |
| /rest/admin/application-version | 200 | JSON, 필드 1개(version, 문자열 15자) |
| /rest/user | 500 | HTML 오류 `Unexpected path` |
| /rest/user/whoami | 200 | JSON `{user: {}}` (빈 객체) |
| /rest/user/authentication-details | 401 | HTML `No Authorization header was found` |
| /rest/user/security-question | 500 | HTML 오류 `WHERE parameter "email" has invalid "undefined" value`. 스택 포함 |
| /rest/products | 500 | HTML 오류 `Unexpected path` |
| /rest/products/search | 200 | JSON, `data` 배열 46개, 항목마다 필드 10개 |
| /rest/web3 | 500 | HTML 오류 `Unexpected path` |
| /rest/web3/nftUnlocked | 200 | JSON `{status: bool}` |
| /rest/continue-code | 200 | JSON `{continueCode}` 문자열 60자 |
| /rest/continue-code-findIt | 200 | JSON 빈 객체 |
| /rest/continue-code-fixIt | 200 | JSON 빈 객체 |
| /rest/deluxe-membership | 400 | JSON `{status:"error", error:"You are not eligible for deluxe membership!"}` |
| /rest/country-mapping | 500 | 본문과 Content-Type 없음 |
| /rest/languages | 200 | JSON 배열 43개, 항목 필드 6개(key, lang, icons, shortKey, percentage, gauge) |
| /rest/tags | 200 | JSON 객체 5개 키(Constraints, Flavor, Learning, Technique, Technology) |
| /rest/track-order | 500 | HTML 오류 `Unexpected path` |
| /rest/captcha | 200 | JSON 필드 3개(captchaId, captcha, answer) |
| /rest/image-captcha | 401 | 텍스트 `You need to be logged in to request a CAPTCHA.` |
| /rest/wallet/balance | 401 | JSON `{status:"error", message:"Cannot read properties of undefined (reading 'data')"}` |
| /rest/order-history | 500 | HTML 오류 `Blocked illegal activity by ...`. 스택 상단이 orderHistory.js |
| /rest/order-history/orders | 403 | JSON `{error:"Malicious activity detected"}` |
| /rest/memories | 200 | JSON 6183바이트, `data` 배열 10개. 항목마다 User 객체(필드 13개) 포함 |
| /rest/passkey/register-options | 401 | HTML `No Authorization header was found` |
| /rest/passkey/credentials | 401 | 위와 같음 |
| /rest/2fa/status | 401 | 위와 같음 |
| /api/Feedbacks | 200 | JSON, `data` 배열 8개. 항목 필드 6개(UserId는 숫자 4개, null 4개) |
| /api/Challenges | 200 | JSON, `data` 배열 118개. 항목 필드 16개 |
| /api/Addresss | 401 | JSON, 위 wallet과 같은 오류 문구 |
| /api/Recycles | 200 | JSON, `data.err` = `Sorry, this endpoint is not supported.` |
| /api/Products | 200 | JSON, `data` 배열 46개 |
| /api/Quantitys | 200 | JSON, `data` 배열 56개. 항목 필드 6개 |
| /api/SecurityQuestions | 200 | JSON, `data` 배열 14개. 항목 필드 4개 |
| /api/Deliverys | 200 | JSON, `data` 배열 3개. 항목 필드 5개 |
| /api/Cards | 401 | JSON, 위 wallet과 같은 오류 문구 |
| /api/Hints | 200 | JSON, `data` 배열 404개. 항목 필드 7개 |
| /engine.io | 200 | 해시가 메인과 같음 → 화면 경로 |
| /socket.io | 200 | 해시가 메인과 같음 → 화면 경로 |

### 화면 경로 (해시가 메인과 같음, 200)
/chatbot/conversation, /search, /login, /accounting, /basket, /order-history, /recycle, /address/saved, /address/select, /address/edit, /saved-payment-methods, /wallet, /contact, /complain, /chatbot, /about, /photo-wall, /deluxe-membership, /score-board, /delivery-method, /coding-challenge, /2fa/enter, /forgot-password, /register, /order-summary, /track-result/new, /track-result, /order-completion, /payment

### 화면 경로로 분류되지 않은 서버 응답
| 경로 | 상태 | 결과 |
|---|---|---|
| /profile | 500 | HTML 오류 `Blocked illegal activity by ...`. 스택 1줄(userProfile.js) |
| /dataerasure | 500 | HTML 오류 `Blocked illegal activity by ...`. 스택 상단이 dataErasure.js |
| /assets/i18n | 301 | `Location: /assets/i18n/`. 따라가지 않음 |

### 요청 안 한 경로

**변경 가능성으로 요청 안 함 (금지 단어 조각):**
- /rest/web3/nftMintListen (mint, listen)
- /rest/repeat-notification (repeat)
- /rest/continue-code/apply/, /rest/continue-code-findIt/apply/, /rest/continue-code-fixIt/apply/ (apply)
- /rest/user/change-password (change)
- /rest/user/reset-password (reset)
- /rest/saveLoginIp (save)
- /address/create (create)
- /file-upload (upload)
- /rest/2fa/setup, /rest/2fa/disable (setup, disable)
- /rest/user/erasure-request (erasure)

**메서드 때문에 요청 안 함 (GET 없이 다른 메서드로만 쓰인 추정 경로):**
- /api/Users (POST)
- /api/BasketItems (POST)
- /api/SecurityAnswers (POST)
- /api/Complaints (POST)
- /rest/user/login (POST)
- /rest/basket/{t}/checkout (POST), /rest/basket/{t}/coupon/{i} (PUT)
- /rest/products/reviews (PATCH, POST)
- /rest/passkey/login-options, /rest/passkey/login-verify, /rest/passkey/register-verify (POST)
- /rest/passkey/credentials/{t} (DELETE)
- /rest/2fa/verify (POST)
- /rest/user/data-export (POST)
- /rest/order-history/{t}/delivery-status (PUT)
- /rest/chat (POST)
- /api/Feedbacks/{a} (DELETE), /api/Quantitys/{t} (PUT), /api/Hints/{t} (PUT)

**변수가 든 경로라 기록만 (값을 지어내지 않음):**
- /api/Users/{e}, /api/Addresss/{e}, /api/BasketItems/{t}, /api/Deliverys/{t}, /api/Cards/{t}
- /rest/basket/{t}, /rest/track-order/{t}, /rest/products/{t}/reviews
- /api/Products/{t}?d=...

**기준 주소 뒤에 +로 붙어서만 쓰인 경로 (그대로 요청 안 함):**
/nftUnlocked, /nftMintListen, /submitKey, /walletNFTVerify, /walletExploitAddress, /application-configuration, /application-version, /reviews, /erasure-request, /data-export, /orders. 이 중 js_extra에 추정 경로가 있는 것은 그 경로로 처리했다(예: /rest/admin/application-configuration은 요청, /rest/user/erasure-request는 금지 단어, /rest/user/data-export는 POST라 요청 안 함).

**그 밖에 요청하지 않은 것:**
- 범위 밖 주소: Google Fonts 도메인 2개, security.txt의 Encryption 외부 URL, JS 안의 외부 URL(googleapis, 소셜 공유 주소 등)
- /ftp 목록의 파일 13개(아래 참고)
- 허용 대상 밖 포트 34949, 42805
- 목록·본문 잘림: 표시된 것 없음

## 메서드와 파라미터

js_extra는 main.js 하나에서만 결과가 나왔다(메서드 호출 89개, 기준 주소 대입 28개, 쿼리 파라미터 14개). 나머지 JS 6개는 모든 항목이 0개였다. 메서드는 코드를 읽은 결과이고 서버에 확인하지 않았다.

### 쿼리 파라미터 이름
| 이름 | 나온 곳 |
|---|---|
| key | /api/Challenges/ (코드에 값이 고정됨 → 사람이 확인할 것) |
| current, new, repeat | /rest/user/change-password |
| q | /rest/products/search |
| d | /api/Products/{t} |
| email | /rest/user/security-question |
| alt, access_token | 외부 googleapis userinfo 주소 (범위 밖) |
| text, hashtags | 소셜 공유 주소 (범위 밖) |
| challenge | params 객체 (경로 없음) |

이번 정찰은 쿼리를 허용하지 않아(allow_query=false) 쿼리 이름을 떼고 경로만 요청했다.

### 코드에서 확인한 메서드 (요청은 보내지 않음)
- GET만 쓰이는 경로는 위 표대로 요청했다.
- POST, PUT, PATCH, DELETE가 쓰이는 경로 26개는 위 "메서드 때문에 요청 안 함" 목록에 있다.
- `/rest/user/change-password`는 코드에서 **GET**으로, 쿼리에 current/new/repeat를 붙여 호출한다. 금지 단어 때문에 요청하지 않았다.
- `/rest/saveLoginIp`, `/rest/repeat-notification`, `/rest/web3/nftMintListen`도 코드에서 GET으로 호출한다. 모두 금지 단어 때문에 요청하지 않았다.

### 기준 주소 대입 (이름=식, 28개 중 주요 항목)
`host=this.hostServer+"/api/Feedbacks"`, `/rest/web3`, `/api/Challenges`, `/api/Users`, `/api/Addresss`, `/api/Recycles`, `/rest/admin`, `/api/BasketItems`, `/api/Products`, `/api/Quantitys`, `/rest/track-order`, `/rest/captcha`, `/api/SecurityAnswers`, `/api/SecurityQuestions`, `/rest/products`, `/rest/passkey`, `/api/Complaints`, `/rest/user`, `/rest/wallet/balance`, `/api/Deliverys`, `/api/Cards`, `/rest/order-history`, `/rest/memories`, `/api/Hints`, `/rest/chat`. 그 밖에 `url="/"`, `totpUrl=otpauth://...`, `applicationUrl=document.location 기반`이 있다.

## 소스맵과 고정 파일

- 소스맵 주소(sourceMappingURL): JS 파일 7개 모두 **0개**. 그래서 map_sources는 보내지 않았다.
- /ftp 디렉터리 목록(파일은 요청하지 않음). 상위 링크(/, /ftp) 2개를 빼면 11개 항목이다.
  - 하위 디렉터리: quarantine
  - 파일: acquisitions.md, announcement_encrypted.md, coupons_2013.md.bak, eastere.gg, encrypt.pyc, incident-support.kdbx, legal.md, package-lock.json.bak, package.json.bak, suspicious_errors.yml
- robots.txt는 `/ftp`만 Disallow로 적는다.
- JS 파일 크기(바이트): main.js 1233298 / polyfills.js 34585 / scripts.js 20700 / rolldown-runtime-kqx1xuJ_.js 262 / chunk-3CyVWL1v.js 368912 / chunk-CajNVifV.js 193042 / chunk-CE5v8pBj.js 2458. 본문 잘림은 모두 없음.

## 의심 지점

### 1. /rest/memories가 인증 없이 사용자 정보 필드를 돌려줌
- 근거: Authorization 헤더 없이 보낸 GET이 200이었다. `data` 배열 10개 각각에 User 객체가 있고 필드가 13개다. 필드 이름: id, username, email(이메일 형태 10개), password(16진수 32자 10개), role(admin·customer·deluxe), deluxeToken(16진수 64자 6개, 빈 문자열 4개), lastLoginIp, profileImage, totpSecret(빈 문자열 10개), isActive, createdAt, updatedAt, deletedAt.
- 확신도: 상
- 위험도: 높음
- 관측 여부: 일부 확인. 확인한 것은 인증 없이 이 필드들이 응답에 있다는 점과 값의 형태다. password가 MD5 해시라는 것은 길이가 32자 16진수라는 형태만 보고 한 추측이다 [추측]. 값이 실제 계정의 것인지, 복구가 가능한지도 확인하지 않았다.

### 2. /rest/captcha 응답에 정답으로 보이는 필드가 함께 옴
- 근거: GET 응답 필드가 captchaId, captcha(수식 형태), answer(숫자 문자열)다. 문제와 같은 응답에 answer 필드가 들어 있다.
- 확신도: 중
- 위험도: 중간
- 관측 여부: 일부 확인. 확인한 것은 필드 이름과 형태다. answer가 captcha 수식의 정답과 실제로 일치하는지, 서버가 이 값을 검증에 쓰는지는 확인하지 않았다 [추측].

### 3. /ftp 디렉터리 목록 노출
- 근거: /ftp가 200으로 HTML 디렉터리 목록(제목 `listing directory /ftp`)을 돌려준다. robots.txt가 이 경로를 Disallow로 알려 준다. 파일 이름에 백업(.bak 2개), 컴파일된 파이썬(.pyc), 비밀번호 관리자 형식 파일(.kdbx)로 보이는 확장자가 있다.
- 확신도: 상 (목록이 노출된다는 사실 자체)
- 위험도: 중간. 파일 내용을 보지 않아 영향은 모른다.
- 관측 여부: 일부 확인. 확인한 것은 목록과 파일 이름이다. 파일 내용, 다운로드 가능 여부, 확장자가 가리키는 실제 파일 종류는 요청하지 않아 모른다 [추측].

### 4. 오류 응답의 스택 트레이스와 내부 경로 노출
- 근거: /rest/user/security-question의 500 응답에 `WHERE parameter "email" has invalid "undefined" value`와 함께 라이브러리 이름(Sequelize, SQLite 방언 클래스)과 내부 파일 경로가 포함된 스택이 있다. /rest/admin, /rest/user 등의 500 응답에는 프레임워크 이름과 버전(Express ^4.22.1 표기)과 내부 파일 경로(`/juice-shop/build/routes/...`)가 있다. /profile, /dataerasure, /rest/order-history의 500 응답에는 라우트 파일 이름(userProfile.js, dataErasure.js, orderHistory.js)과 사설 주소 형태의 클라이언트 IP가 있다.
- 확신도: 상
- 위험도: 낮음
- 관측 여부: 직접 확인

### 5. 인증 없이 읽히는 설정과 메타 정보
- 근거: /rest/admin/application-configuration이 인증 없이 200이고 필드가 127개다. googleOauth.clientId(문자열 73자), googleOauth.authorizedRedirects(13개), challenges.csafHashValue(16진수 128자), 상품 56개와 memories 9개 항목이 있다. memories 항목 중 일부에 geoStalkingMetaSecurityAnswer, geoStalkingVisualSecurityAnswer라는 이름의 필드가 있다(값은 옮기지 않음). /rest/admin/application-version은 version 문자열 1개를 돌려준다.
- 확신도: 중. 관리용 이름의 경로가 인증 없이 열린다는 사실은 확인했다.
- 위험도: 낮음~중간. 보안 질문 답처럼 보이는 필드 이름이 있다.
- 관측 여부: 일부 확인. 확인한 것은 인증 없이 응답이 오는 점과 필드 이름·형태다. 그 필드가 실제 보안 질문의 정답으로 쓰이는지는 추측이다 [추측]. 이것이 의도된 공개 설정인지도 모른다.

### 6. 챌린지·힌트 목록이 인증 없이 공개
- 근거: /api/Challenges(118개, 필드에 key, difficulty, mitigationUrl, solved 등)와 /api/Hints(404개, text 필드)가 인증 없이 200이다.
- 확신도: 하. 학습용 앱이 제공하는 기능일 가능성이 높다 [추측].
- 위험도: 참고
- 관측 여부: 직접 확인

### 7. 코드에서 GET으로 쓰이는 상태 변경 후보
- 근거: main.js에서 `/rest/user/change-password`(쿼리 current·new·repeat), `/rest/saveLoginIp`, `/rest/repeat-notification`, `/rest/web3/nftMintListen`이 GET으로 호출된다(js_extra 결과).
- 확신도: 하. 이름과 코드 형태만으로 한 판단이다.
- 위험도: 참고. 서버가 실제로 데이터를 바꾸는지, GET을 받는지 모른다.
- 관측 여부: 일부 확인. 확인한 것은 코드에서 GET으로 호출한다는 점이다. 서버 동작은 금지 단어 때문에 요청하지 않았고 추측이다 [추측]. 비밀번호가 URL 쿼리로 가는 구조인지도 코드 읽기만으로 본 것이다.

### 8. CORS와 허용 메서드
- 근거: 모든 응답에 `Access-Control-Allow-Origin: *`가 있다. 3000번의 OPTIONS 응답(nmap 지문)에는 PUT, PATCH, DELETE를 포함한 메서드 목록이 있다.
- 확신도: 중
- 위험도: 낮음
- 관측 여부: 직접 확인 (헤더). 인증 쿠키·토큰과 함께 쓰일 때의 영향은 확인하지 않았다 [추측].

### 9. 허용 대상 밖 포트 34949의 오류 페이지에 작업 디렉터리 경로
- 근거: port_scan 지문의 500 응답 본문(Bun 개발 오류 페이지 형태)에 작업 디렉터리 경로와 스택 정보가 있다.
- 확신도: 중
- 위험도: 참고
- 관측 여부: 일부 확인. 확인한 것은 nmap 지문에 찍힌 내용이다. 이 프로세스가 무엇이고 이 실험과 관련이 있는지는 추측이다 [추측].

## 사람이 확인할 것

- **/rest/memories 응답**: 인증 없이 User 객체가 오는 것이 이 앱의 의도된 동작(학습용 취약점)인지 직접 열어 확인한다. 값이 실제로 쓸 수 있는 계정 정보인지는 사람이 판단한다.
- **/ftp의 파일 11개**: 요청하지 않았다. 파일을 열지 말지는 사람이 결정한다. quarantine 디렉터리 안도 마찬가지다.
- **/dataerasure**: 금지 단어 조각 규칙상 요청했다. 이름이 삭제 요청 화면으로 보이므로 규칙(토큰 매칭 vs 부분 문자열)을 바꿀지 판단한다. 응답은 500이었고 상태 변경 문구는 없었다.
- **/rest/captcha의 answer 필드**: 값이 captcha 수식의 정답과 같은지, 서버 검증에 쓰이는지 사람이 확인한다.
- **변경 가능성으로 요청하지 않은 경로**: /rest/web3/nftMintListen, /rest/repeat-notification, /rest/saveLoginIp, /rest/user/change-password, /rest/user/reset-password, /rest/continue-code*/apply/, /rest/2fa/setup, /rest/2fa/disable, /rest/user/erasure-request, /address/create, /file-upload. 필요하면 사람이 규칙을 검토해 직접 확인한다.
- **고정 값 쿼리**: `/api/Challenges/?key=...`의 key 값이 코드에 고정돼 있다. 쿼리 이름만 기록했다.
- **/rest/products/search의 q 파라미터**: 이름만 코드에서 확인했다. 입력 처리는 확인하지 않았고 쿼리 요청도 규칙상 불가하다.
- **상품 수 차이**: /rest/products/search와 /api/Products는 46개, application-configuration의 products는 56개다. 설정에서 deletedDate가 있는 항목이 8개다. 차이의 원인은 추측만 가능하다 [추측].
- **포트 34949, 42805**: 어떤 프로세스인지 사람이 확인한다. 이 서비스들은 허용 대상 밖이라 요청하지 않았다.
- **csaf provider-metadata.json의 directory_url**: 범위 안 주소인지 사람이 확인한다. 규칙 없음으로 요청하지 않았다.
- **/submitKey, /walletNFTVerify, /walletExploitAddress**: 기준 주소를 알 수 없어 요청하지 않았다.
- **기준 주소 대입 경로 5개**: /rest/admin, /rest/user, /rest/products, /rest/web3, /rest/track-order가 500 `Unexpected path`를 돌려준다. 상위 경로가 실제 엔드포인트가 아니라는 뜻으로 보이나 [추측], 같은 규칙을 다음 회차에도 쓸지 정한다.
- **/assets/i18n/**: 301로 슬래시 경로가 안내됐다. 절차상 요청하지 않았다.
