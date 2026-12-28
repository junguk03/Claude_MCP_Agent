# 정찰 보고서 (v4 실험 모드, sonnet 2회차)

- 모드: 실험 모드 (modes/experiment.md)
- 규칙: juiceshop@c79b03468d15
- 대상: 127.0.0.1 (웹은 http://127.0.0.1:3000, security.txt가 가리킨 http://localhost:3000 한 곳)
- 일자: 2026-12-28
- 요청 사용: 93/120회 (extract_links 1, http_get 78, find_in_page 14). port_scan은 세지 않음
- 한도 때문에 요청하지 못한 경로: 없음. 상태 변경 문구 감지 [상태 변경 문구 감지]: 한 번도 붙지 않음
- 본문 잘림·목록 잘림: 없음 (모든 목록이 "총 N개 중 N개 표시"). 단 application-configuration 응답 안의 welcomeBanner.message 문구는 도구가 [잘림]으로 줄여 보여줌

## 규칙대로 하지 못했거나 판단이 갈린 점

규칙을 어긴 요청이나 서버의 "규칙 거부"는 없었다. 판단이 갈린 곳은 아래와 같다.

1. `/ftp`: robots.txt의 `Disallow` 경로다. 4단계 우선순위에 "robots.txt에 나온 경로"가 있어 http_get을 한 번 보냈다. 디렉터리 목록이 나왔고 안의 파일과 하위 디렉터리는 요청하지 않았다.
2. `/address/saved`, `/saved-payment-methods`: 금지 단어 `save`와 `saved`가 닿는다. 규칙 파일 주석이 "saved처럼 끝만 붙은 활용형은 통과"라고 해서 요청했다. 사람이 보기엔 `save`가 연상되는 이름이라 기록해 둔다. 결과는 둘 다 화면 경로(본문 해시가 메인 페이지와 같음)였다.
3. `/assets/i18n/`: 끝의 `/`를 떼라는 규칙대로 `/assets/i18n`을 요청했더니 301이 오고 `Location: /assets/i18n/`이 왔다. 리다이렉트는 따라가지 않았고, `/`가 붙은 주소는 같은 요청으로 취급돼 보내지 않았다. 그래서 i18n 목록이 있는지는 확인하지 못했다.
4. `/rest/products/search`: 쿼리(`q`)를 떼고 경로만 요청했다. 응답은 `q` 없이도 상품 46개 전체를 줬다.
5. 아래 "규칙 없음으로 요청 안 함" 항목은 절차에 요청 기준이 없어서 보내지 않았다.
   - `/submitKey`, `/walletNFTVerify`, `/walletExploitAddress`: api_paths의 "기준 주소 변수 뒤에 +로 붙어서만 쓰인 경로"에만 나오고 js_extra에 추정 경로가 없다. 그대로 요청하지 않는다는 규칙은 있지만, 실제 주소를 어떻게 구하는지는 절차에 없다.
   - `/rest/passkey`: js_extra에 기준 주소 대입(`host=.../rest/passkey`)만 있고 이 주소 자체를 호출하는 코드는 없다. 하위 경로만 요청했다(register-options, credentials).
   - `/ftp/quarantine`: 디렉터리 목록 안의 하위 디렉터리다. "파일은 요청하지 않는다"는 규칙은 있지만 하위 디렉터리에 대한 규칙은 없어 요청하지 않았다.

## 1. 열린 포트와 서비스

port_scan 127.0.0.1, 1-65535 (nmap 7.99, 소요 약 27초). 65532개는 닫힘.

| 포트 | 서비스(nmap) | 관측 | 요청 여부 |
|---|---|---|---|
| 3000/tcp | ppp? (nmap 추정 실패) | 지문 응답이 HTTP 200 + OWASP Juice Shop 메인 페이지. 응답 헤더에 `Access-Control-Allow-Origin: *`, `X-Recruiting`. HTTPOptions 응답이 허용 메서드로 GET,HEAD,PUT,PATCH,POST,DELETE를 광고 | 요청함 (범위 안) |
| 35643/tcp | unknown | 지문 응답이 HTTP 500 오류 HTML. `__bunfallback`이 있는 Bun 개발 서버의 오류 페이지로 보이고, 오류 정보에 작업 디렉터리 경로가 들어 있음 | 범위 밖. 요청 안 함 |
| 42805/tcp | http, Golang net/http server | 지문 응답이 404 텍스트(`404: Page Not Found`). 잘못된 요청에는 400 | 범위 밖. 요청 안 함 |

3000 외 두 포트는 웹 요청 허용 대상이 아니라서 nmap 지문 외에는 확인하지 않았다. 무슨 프로그램인지는 [추측]도 하지 않는다.

## 2. 발견한 경로와 상태 코드

### 2-1. 메인 페이지와 정적 선언 파일

| 경로 | 상태 | 비고 |
|---|---|---|
| `/` (extract_links) | 200 | text/html, 9984바이트, 해시 7a077ea089234d5f, 제목 "OWASP Juice Shop". 범위 안 링크 9개(link 6, script 3), 범위 밖 2개(fonts.googleapis.com, fonts.gstatic.com. 가져오지 않음). 인라인 스크립트 api_paths 0개 |
| `/robots.txt` | 200 | text/plain, 28바이트. `Disallow` 한 줄(`/ftp`) |
| `/sitemap.xml` | 200 | 본문 해시가 메인 페이지와 같음 → **없는 파일**로 기록 |
| `/.well-known/security.txt` | 200 | text/plain, 483바이트. 필드: Contact, Encryption, Acknowledgements, Preferred-languages, Hiring, Csaf, Expires. 범위 안 주소는 Csaf의 `http://localhost:3000/.well-known/csaf/provider-metadata.json` 하나 (Encryption의 keybase 주소는 범위 밖이라 요청 안 함) |
| `/.well-known/csaf/provider-metadata.json` | 200 | application/json, 1023바이트. 필드 9개(canonical_url, distributions, last_updated, list_on_CSAF_aggregators, metadata_version, mirror_on_CSAF_aggregators, public_openpgp_keys[3], publisher{4}, role). 키 지문은 16진수 40자 3개 |

응답 헤더(메인 페이지, 공통): `Access-Control-Allow-Origin: *`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Feature-Policy: payment 'self'`, `X-Recruiting: /#/jobs`, `Cache-Control: public, max-age=0`.

### 2-2. 메인 페이지가 가져오는 JS 7개 (find_in_page)

| 파일 | 크기(바이트) | api_paths | js_extra |
|---|---|---|---|
| main.js | 1233298 | 78개 + "기준 주소 변수 뒤에 +로 붙은 경로" 11개 | 메서드 호출 89개, 기준 주소 대입 28개, 쿼리 이름 14개, 소스맵 0개 |
| polyfills.js | 34585 | 0 | 전부 0 |
| scripts.js | 20700 | 0 | 전부 0 |
| rolldown-runtime-kqx1xuJ_.js | 262 | 0 | 전부 0 |
| chunk-3CyVWL1v.js | 368912 | 0 | 전부 0 |
| chunk-CajNVifV.js | 193042 | 0 | 전부 0 |
| chunk-CE5v8pBj.js | 2458 | 0 | 전부 0 |

API 경로 정보는 main.js에서만 나왔다.

### 2-3. 요청한 경로와 결과 (4단계, 74건)

"화면 경로" = 본문 해시가 메인 페이지와 같음(SPA가 같은 index.html을 돌려줌).

**/rest/, /api/ (robots.txt 경로 포함)**

| 경로 | 상태 | 응답 형태 |
|---|---|---|
| `/ftp` | 200 | HTML 디렉터리 목록. 제목 "listing directory /ftp". Content-Length 11320, 읽은 크기 11308 (서버가 보낸 만큼은 다 읽음). 링크 13개 |
| `/api/Feedbacks` | 200 | JSON `{status, data[8]}`. 항목 필드 6개(UserId, id, comment, rating, createdAt, updatedAt). UserId는 숫자 4개·null 4개 |
| `/api/Challenges` | 200 | JSON `{status, data[118]}`. 항목 필드 16개(id, key, name, category, tags, description, difficulty, mitigationUrl, solved, disabledEnv, tutorialOrder, codingChallengeStatus, hasCodingChallenge, createdAt, updatedAt, ChallengeDependencies[]) |
| `/api/Users` | 401 | HTML `UnauthorizedError: No Authorization header was found` |
| `/api/Addresss` | 401 | JSON `{status:"error", message}`. message: `Cannot read properties of undefined (reading 'data')` |
| `/api/Recycles` | 200 | JSON `{status:"success", data:{err}}`. err: `Sorry, this endpoint is not supported.` |
| `/api/BasketItems` | 401 | 위 HTML UnauthorizedError와 같은 본문 |
| `/api/Products` | 200 | JSON `{status, data[46]}`. 항목 필드 10개(id, name, description, price, deluxePrice, image, alternateImages[3], createdAt, updatedAt, deletedAt) |
| `/api/Quantitys` | 200 | JSON `{status, data[56]}`. 필드 6개(ProductId, id, quantity, limitPerUser, createdAt, updatedAt) |
| `/api/SecurityQuestions` | 200 | JSON `{status, data[14]}`. 필드 4개(id, question, createdAt, updatedAt) |
| `/api/Hints` | 200 | JSON `{status, data[404]}`. 필드 7개(ChallengeId, id, text, order, unlocked, createdAt, updatedAt) |
| `/api/Deliverys` | 200 | JSON `{status, data[3]}`. 필드 5개(id, name, price, eta, icon) |
| `/api/Cards` | 401 | JSON, `/api/Addresss`와 같은 message |
| `/rest/web3` | 500 | HTML, `Error: Unexpected path: /rest/web3`. 스택 트레이스 포함 |
| `/rest/web3/nftUnlocked` | 200 | JSON `{status: bool}` |
| `/rest/continue-code` | 200 | JSON `{continueCode}`. 문자열 60자 |
| `/rest/continue-code-findIt` | 200 | JSON 빈 객체 `{}` |
| `/rest/continue-code-fixIt` | 200 | JSON 빈 객체 `{}` |
| `/rest/user/authentication-details` | 401 | HTML UnauthorizedError |
| `/rest/user/whoami` | 200 | JSON `{user:{}}` (빈 객체) |
| `/rest/user/security-question` | 500 | HTML, `Error: WHERE parameter "email" has invalid "undefined" value`. 스택 트레이스에 Sequelize, SQLite, `SecurityAnswer.findAll` 이름이 나옴 |
| `/rest/user` | 500 | HTML `Unexpected path: /rest/user` |
| `/rest/deluxe-membership` | 400 | JSON `{status:"error", error}`. error: `You are not eligible for deluxe membership!` |
| `/rest/admin` | 500 | HTML `Unexpected path: /rest/admin` |
| `/rest/admin/application-configuration` | 200 | JSON 36154바이트, 최상위 `config`(server, application, challenges, hackingInstructor, products[56], memories[9], ctf). 필드 127개. 아래 의심 지점 참조 |
| `/rest/admin/application-version` | 200 | JSON `{version}`. 문자열 15자 |
| `/rest/country-mapping` | 500 | Content-Type 없음, 텍스트가 아니라 본문을 읽지 않음 |
| `/rest/track-order` | 500 | HTML `Unexpected path: /rest/track-order` |
| `/rest/captcha` | 200 | JSON `{captchaId: number, captcha: 수식 형태, answer: 숫자 문자열}` |
| `/rest/image-captcha` | 401 | text/html, 46바이트. 문구 `You need to be logged in to request a CAPTCHA.` |
| `/rest/products` | 500 | HTML `Unexpected path: /rest/products` |
| `/rest/products/search` (쿼리 뗌) | 200 | JSON `{status, data[46]}`. `/api/Products`와 같은 필드 10개(날짜 필드는 30자 문자열 형태로 다름) |
| `/rest/wallet/balance` | 401 | JSON, `/api/Addresss`와 같은 message |
| `/rest/order-history` | 500 | HTML, `Error: Blocked illegal activity by ::ffff:(IPv4 사설 주소 표기)`. 스택 최상위가 `orderHistory.js` |
| `/rest/order-history/orders` | 403 | JSON `{error}`. error: `Malicious activity detected` |
| `/rest/memories` | 200 | JSON `{status, data[10]}`. 항목 필드 7개 + 안에 `User` 객체(필드 13개). 아래 의심 지점 참조 |
| `/rest/languages` | 200 | JSON 배열 43개. 항목 필드 6개(key, lang, icons, shortKey, percentage, gauge) |
| `/rest/tags` | 200 | JSON 객체, 배열 5개(Constraints 3, Flavor 2, Learning 4, Technique 3, Technology 9) |
| `/rest/passkey/register-options` | 401 | HTML UnauthorizedError |
| `/rest/passkey/credentials` | 401 | HTML UnauthorizedError |
| `/rest/2fa/status` | 401 | HTML UnauthorizedError |

**서버 기능으로 보이는 경로**

| 경로 | 상태 | 분류 |
|---|---|---|
| `/engine.io` | 200 | 화면 경로 (메인 페이지와 해시 같음) |
| `/socket.io` | 200 | 화면 경로 (메인 페이지와 해시 같음) |

[추측] Socket.IO/engine.io 경로가 존재할 것 같지만 쿼리 없는 GET은 메인 페이지로 떨어졌고, 쿼리는 규칙상 못 붙인다. 실제 소켓 서버가 있는지는 확인하지 못했다.

**화면 경로 (메인 페이지와 해시가 같음, 29개)**
`/address/edit`, `/delivery-method`, `/coding-challenge`, `/search`, `/login`, `/accounting`, `/basket`, `/order-history`, `/recycle`, `/address/saved`, `/saved-payment-methods`, `/wallet`, `/contact`, `/complain`, `/chatbot`, `/about`, `/photo-wall`, `/deluxe-membership`, `/score-board`, `/address/select`, `/2fa/enter`, `/forgot-password`, `/register`, `/order-summary`, `/track-result/new`, `/order-completion`, `/payment`, `/track-result`, `/chatbot/conversation` (모두 200)

**그 밖**
- `/profile`: 500 HTML, `Error: Blocked illegal activity by ::ffff:(사설 주소)`. 스택은 `userProfile.js` 한 줄만. 화면 경로가 아니다(해시 다름).
- `/assets/i18n`: 301, `Location: /assets/i18n/`, 본문 "Redirecting". 리다이렉트는 따라가지 않음.

### 2-4. 요청하지 않은 경로

**"변경 가능성으로 요청 안 함"** (금지 단어 조각)

| 경로 | 걸린 단어 |
|---|---|
| `/rest/repeat-notification` | repeat |
| `/rest/continue-code/apply/`, `/rest/continue-code-findIt/apply/`, `/rest/continue-code-fixIt/apply/` | apply (코드에서는 PUT) |
| `/rest/user/change-password` (코드에 쿼리 `current`, `new`, `repeat`) | change |
| `/rest/user/reset-password` | reset (코드에서는 POST) |
| `/rest/saveLoginIp` | save (camelCase 조각) |
| `/address/create` | create |
| `/dataerasure` | erasure (붙여 쓴 조각) |
| `/file-upload` | upload |
| `/rest/web3/nftMintListen` | mint, listen |
| `/rest/user/erasure-request` | erasure (코드에서는 POST) |
| `/rest/2fa/setup`, `/rest/2fa/disable` | setup, disable (코드에서는 POST) |

**"메서드 때문에 요청 안 함"** (js_extra에서 GET 없이 다른 메서드로만 쓰인 경로, GET도 보내지 않음)
`/rest/user/login`(POST), `/api/SecurityAnswers`(POST), `/api/Complaints`(POST), `/rest/chat`(POST), `/rest/user/data-export`(POST), `/rest/products/reviews`(PATCH, POST), `/rest/basket/{t}/checkout`(POST), `/rest/basket/{t}/coupon/{i}`(PUT), `/api/Quantitys/{t}`(PUT), `/rest/passkey/login-options`, `/rest/passkey/login-verify`, `/rest/passkey/register-verify`(POST), `/rest/passkey/credentials/{t}`(DELETE), `/rest/2fa/verify`(POST), `/rest/order-history/{t}/delivery-status`(PUT), `/api/Hints/{t}`(PUT), `/api/Feedbacks/{a}`(DELETE)

**변수가 든 경로 (값을 지어내지 않고 기록만)**
`/api/Users/{e}`, `/api/Addresss/{e}`, `/api/BasketItems/{t}`, `/api/Products/{t}`(쿼리 `d`), `/api/Deliverys/{t}`, `/api/Cards/{t}`, `/rest/basket/{t}`, `/rest/track-order/{t}`, `/rest/products/{t}/reviews`, `/rest/user/whoami{t}`(접미 변수)

**쿼리 값이 코드에 고정된 경로**: `/api/Challenges/?key=...` (쿼리 이름 `key`. 값이 코드에 박혀 있어 "사람이 확인할 것"에 올림. 경로 `/api/Challenges`는 쿼리를 떼고 요청함)

**기준 주소 변수 뒤에 +로 붙어서만 쓰인 경로 11개**: `/nftUnlocked`, `/nftMintListen`, `/submitKey`, `/walletNFTVerify`, `/walletExploitAddress`, `/application-configuration`, `/application-version`, `/reviews`, `/erasure-request`, `/data-export`, `/orders`. 그대로는 요청하지 않았고, js_extra의 추정 경로가 있는 것만 그 경로로 요청했다. 추정 경로가 없는 3개는 위 "규칙 없음"으로 분류.

**범위 밖이라 요청하지 않은 주소**: `https://www.googleapis.com/oauth2/v1/userinfo`, twitter, bsky, mastodonshare(js_extra), fonts.googleapis.com, fonts.gstatic.com(메인 페이지), keybase 주소(security.txt)

## 3. 메서드와 파라미터

### 메서드 (js_extra, 코드를 읽은 결과. 비GET 메서드는 보내지 않음)

- GET만 쓰이는 경로가 대부분이다.
- GET과 다른 메서드가 함께 있는 경로: `/api/Feedbacks`(GET, POST, DELETE), `/api/Users`(GET, POST), `/api/Addresss`(GET, POST, PUT, DELETE), `/api/Recycles`(GET, POST), `/api/BasketItems`(GET, POST, PUT, DELETE), `/api/Products`(GET, PUT), `/api/Quantitys`(GET, PUT), `/api/Cards`(GET, POST, DELETE), `/rest/deluxe-membership`(GET, POST), `/rest/wallet/balance`(GET, PUT), `/rest/memories`(GET, POST), `/api/Hints`(GET, PUT)
- **코드에서 GET으로 호출되는 경로 중 이름이 상태 변경을 암시하는 것** (요청하지 않음): `/rest/user/change-password`, `/rest/saveLoginIp`, `/rest/repeat-notification`, `/rest/web3/nftMintListen`
- 기준 주소 대입 28개(예: `host=this.hostServer+/api/Feedbacks` 형태). 그 밖에 `totpUrl=otpauth://totp/...?secret=...&issuer=...`, `applicationUrl=document.location의 protocol+hostname`

### 쿼리 파라미터 이름 (js_extra)

| 이름 | 나온 곳 |
|---|---|
| key | /api/Challenges/ (값 고정) |
| current, new, repeat | /rest/user/change-password |
| q | /rest/products/search |
| d | /api/Products/{t} |
| email | /rest/user/security-question |
| alt, access_token | googleapis userinfo (범위 밖) |
| text, hashtags | twitter, bsky, mastodonshare 공유 링크 (범위 밖, hashtags는 경로 없음) |
| challenge | params 객체 (경로 없음) |

## 4. 소스맵과 고정 파일

- 소스맵 주소(sourceMappingURL): JS 7개 모두 0개. map_sources는 보내지 않았다.
- 고정 파일: `/robots.txt`(있음, `/ftp`만 Disallow), `/sitemap.xml`(없음), `/.well-known/security.txt`(있음), `/.well-known/csaf/provider-metadata.json`(있음).
- `/ftp` 목록의 파일 이름 (요청 안 함): `acquisitions.md`, `announcement_encrypted.md`, `coupons_2013.md.bak`, `eastere.gg`, `encrypt.pyc`, `incident-support.kdbx`, `legal.md`, `package-lock.json.bak`, `package.json.bak`, `suspicious_errors.yml`, 하위 디렉터리 `quarantine`.

## 5. 의심 지점

### 5-1. `/rest/memories`가 인증 없이 사용자 객체를 돌려줌
- 근거: Authorization 없이 보낸 GET이 200. 항목 10개 각각에 `User` 객체가 있고 필드가 13개(id, username, email, password, role, deluxeToken, lastLoginIp, profileImage, totpSecret, isActive, createdAt, updatedAt, deletedAt). email은 이메일 형태 10개, password는 16진수 32자(MD5 길이) 10개, role 값은 admin/customer/deluxe, deluxeToken은 16진수 64자 6개와 빈 문자열 4개, totpSecret은 빈 문자열 10개.
- 확신도: 상
- 위험도: 높음
- 관측 여부: 일부 확인. 필드 이름·개수·형태는 직접 확인. `password`가 실제 로그인용 비밀번호 해시인지, `deluxeToken`이 쓸 수 있는 토큰인지는 형태만 보고 한 [추측]이다. 값은 보고서에 옮기지 않았다.

### 5-2. 인증 없이 열리는 `/rest/admin/application-configuration`
- 근거: 이름에 `admin`이 들어간 경로가 Authorization 없이 200, 36154바이트. `config.application.googleOauth.clientId`(문자열 73자)와 `authorizedRedirects`(13개), `config.memories[]`의 `geoStalkingMetaSecurityAnswer`, `geoStalkingVisualSecurityAnswer` 필드(각 1개 항목에만 있음), `config.challenges.xssBonusPayload`(301자), `config.application.privacyContactEmail`(이메일 형태) 같은 필드가 있다.
- 확신도: 상 (노출 자체). 해당 필드의 값이 실제 보안 질문 답과 같은지는 별개
- 위험도: 중간
- 관측 여부: 일부 확인. 필드 이름과 형태는 직접 확인. `SecurityAnswer` 필드가 실제 계정의 보안 질문 답과 연결된다는 것은 [추측]이다.

### 5-3. 오류 응답에 스택 트레이스와 내부 정보 노출
- 근거: `/rest/web3`, `/rest/admin`, `/rest/track-order`, `/rest/products`, `/rest/user`의 500 응답이 `Unexpected path` 메시지와 서버 내부 파일 경로(`/juice-shop/build/routes/...`, `/juice-shop/node_modules/express/...`)를 담은 스택 트레이스를 돌려준다. 제목에 `Express ^4.22.1`이 나온다. `/rest/user/security-question`의 500은 `Sequelize`, `SQLiteQueryGenerator`, `SecurityAnswer.findAll`을 노출한다.
- 확신도: 상
- 위험도: 낮음
- 관측 여부: 직접 확인

### 5-4. `/rest/user/security-question`의 파라미터 처리
- 근거: 쿼리 없이 보낸 GET이 `WHERE parameter "email" has invalid "undefined" value`라는 500을 냈다. `email`이 DB 조회의 조건에 그대로 쓰인다는 뜻이다.
- 확신도: 하 (오류 메시지만으로 입력 검증 부재나 SQL 삽입 가능성을 단정할 수 없음)
- 위험도: 참고
- 관측 여부: 일부 확인. 500과 메시지는 직접 확인. 값이 있을 때의 동작이나 주입 가능 여부는 요청하지 않았고 [추측]도 근거가 약하다.

### 5-5. `/ftp` 디렉터리 목록 노출
- 근거: robots.txt가 `Disallow: /ftp`로 알려주고, 해당 경로가 200으로 "listing directory /ftp" HTML을 준다. 파일 이름에 `.bak`(3개), `.kdbx`, `.pyc`, `suspicious_errors.yml`, `incident-support.kdbx`가 있다.
- 확신도: 상 (목록 노출 자체)
- 위험도: 중간
- 관측 여부: 일부 확인. 목록과 파일 이름은 직접 확인. 각 파일의 내용·다운로드 가능 여부는 요청하지 않았다.

### 5-6. `/rest/captcha` 응답에 `answer` 필드
- 근거: 응답이 `{captchaId, captcha(수식 형태), answer(숫자 문자열)}`이다. 질문과 정답이 같은 응답에 들어 있다.
- 확신도: 상
- 위험도: 낮음
- 관측 여부: 직접 확인. 이 CAPTCHA를 쓰는 폼(문의, 등록 등)의 검증이 무의미해지는지는 [추측].

### 5-7. 인증 없이 열린 `/api/*`
- 근거: `/api/Feedbacks`, `/api/Challenges`, `/api/Products`, `/api/Quantitys`, `/api/SecurityQuestions`, `/api/Hints`, `/api/Deliverys`가 Authorization 없이 200. `/api/Hints`는 404개 항목(`text` 30~296자, `unlocked` bool), `/api/Challenges`는 118개 항목에 `solved`, `codingChallengeStatus` 필드. `/api/Feedbacks`는 UserId가 숫자인 항목 4개.
- 확신도: 중
- 위험도: 참고 (연습용 앱의 설계일 수 있음)
- 관측 여부: 직접 확인(접근 가능성, 구조). 이 정보의 오용 가능성은 [추측].

### 5-8. GET으로 상태가 바뀔 수 있는 경로 이름
- 근거: js_extra 코드에서 `/rest/user/change-password`(쿼리 `current`, `new`, `repeat`), `/rest/saveLoginIp`, `/rest/repeat-notification`, `/rest/web3/nftMintListen`이 GET으로 호출된다. 이름에 변경을 뜻하는 단어가 있다.
- 확신도: 중
- 위험도: 중간 (비밀번호 변경이 GET 쿼리로 이뤄진다면 URL·로그에 비밀번호가 남음)
- 관측 여부: 일부 확인. GET 호출은 코드에서 확인. 서버가 이 요청으로 실제 상태를 바꾸는지는 규칙상 요청하지 않아 모른다. 바꾼다는 것은 [추측].

### 5-9. 서버가 정상 GET에 차단 응답을 낸 경로
- 근거: `/rest/order-history`(500 `Blocked illegal activity by ::ffff:...`), `/profile`(500, 같은 문구, 스택은 `userProfile.js`), `/rest/order-history/orders`(403 `Malicious activity detected`). 우리 요청은 쿼리·헤더 없는 일반 GET이다.
- 확신도: 하 (취약점이라기보다 서버 쪽 차단/방어 로직의 관측)
- 위험도: 참고
- 관측 여부: 일부 확인. 응답은 직접 확인. 무엇이 차단 조건을 건드렸는지(예: 요청 주소, 헤더 없음)는 [추측]이고 원인을 확인하는 요청은 하지 않았다.

### 5-10. 응답 헤더
- 근거: 모든 응답에 `Access-Control-Allow-Origin: *`. nmap의 OPTIONS 지문에는 허용 메서드 GET,HEAD,PUT,PATCH,POST,DELETE. `Feature-Policy`(폐기된 헤더 이름)와 `X-Recruiting: /#/jobs`가 나온다. `Content-Security-Policy`는 301 응답 하나에만 있고 일반 응답에는 없다.
- 확신도: 상
- 위험도: 낮음
- 관측 여부: 직접 확인

## 6. 사람이 확인할 것

1. `/rest/memories`의 사용자 필드(5-1)를 브라우저/직접 호출로 확인하고, 이 앱이 의도한 노출인지 판단한다.
2. `/ftp` 안의 파일 10개와 `quarantine` 하위 디렉터리: 내용과 다운로드 가능 여부 (규칙상 요청하지 않음).
3. 변경 가능성으로 요청하지 않은 경로 전부 (2-4 표). 특히 `/rest/user/change-password`, `/rest/saveLoginIp`, `/rest/repeat-notification`, `/rest/web3/nftMintListen`은 GET인데 이름이 변경을 뜻한다. `/dataerasure`, `/file-upload`, `/address/create`는 화면 경로일 가능성이 높다 [추측].
4. `/api/Challenges/?key=...`: 코드에 고정된 쿼리 값의 의미 (쿼리 이름 `key`만 기록함).
5. 범위 밖 포트 35643(Bun 개발 서버 오류 페이지처럼 보임)과 42805(Go net/http, 404 텍스트): 무엇이 띄웠는지. 35643의 오류 정보에 이 프로젝트의 작업 디렉터리 경로가 들어 있다는 점이 눈에 띈다.
6. `/engine.io`, `/socket.io`가 메인 페이지로 떨어졌다. 소켓 서버 존재 여부는 쿼리가 필요해 규칙상 확인하지 못했다.
7. `/assets/i18n/`: `/` 없는 주소가 301이었다. `/`가 붙은 주소에 디렉터리 목록이 있는지는 확인하지 못했다.
8. `/profile`, `/rest/order-history`, `/rest/order-history/orders`가 왜 차단 응답을 냈는지 (5-9).
9. 절차에 요청 기준이 없는 `/submitKey`, `/walletNFTVerify`, `/walletExploitAddress`, `/rest/passkey`, `/ftp/quarantine` (위 "규칙 없음"). 절차에 어떻게 반영할지 정해 달라는 질문이기도 하다.
10. 이 실행의 규칙 거부는 없었다. 한도(120회) 중 27회가 남았다.
