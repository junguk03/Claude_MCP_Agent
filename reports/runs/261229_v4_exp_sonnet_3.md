# 정찰 보고서 (v4 실험 모드, sonnet 3회차)

- 모드: 실험 모드 (modes/experiment.md)
- 규칙: juiceshop@43a7d8954878
- 대상: 127.0.0.1 (웹은 http://127.0.0.1:3000, security.txt가 가리킨 http://localhost:3000 한 곳)
- 일자: 2026-12-29
- 요청 사용: 91/120회 (extract_links 1, http_get 76, find_in_page 14). port_scan은 세지 않음
- 한도 때문에 요청하지 못한 경로: 없음. 서버의 "규칙 거부": 한 번도 없음. [상태 변경 문구 감지]: 한 번도 붙지 않음
- 본문 잘림·목록 잘림: 없음 (모든 목록이 "총 N개 중 N개 표시"). 단 application-configuration 응답 안의 welcomeBanner.message 문구는 도구가 [잘림]으로 줄여 보여줌
- 소스맵: 없음 (js_extra의 소스맵 주소 0개, map_sources는 보내지 않음)

## 규칙대로 하지 못했거나 판단이 갈린 점

1. **포트 스캔을 두 번 했다 (내 실수).** 첫 port_scan 호출에서 파라미터 이름을 잘못 줘서 기본값 1-10000으로 돌았다. 절차는 1-65535라서 바로 다시 1-65535로 스캔했다. 둘 다 대상은 127.0.0.1이고 port_scan은 요청 수에 세지 않는다. 이 보고서의 포트 정보는 두 번째(1-65535) 결과다.
2. `/ftp`: robots.txt의 `Disallow` 경로다. 4단계 우선순위에 "robots.txt에 나온 경로"가 있어 http_get을 한 번 보냈다. 디렉터리 목록이 나왔고 안의 파일과 하위 디렉터리는 요청하지 않았다.
3. `/address/saved`, `/saved-payment-methods`: 금지 단어 `save`와 `saved`가 닿는다. 규칙 파일 주석이 "saved처럼 끝만 붙은 활용형은 통과"라고 해서 요청했다. 사람이 보기엔 `save`가 연상되는 이름이라 기록해 둔다. 결과는 둘 다 화면 경로였다.
4. `/assets/i18n/`: 끝의 `/`를 떼라는 규칙대로 `/assets/i18n`을 요청했더니 301이 오고 `Location: /assets/i18n/`이 왔다. 리다이렉트는 따라가지 않았고, `/`가 붙은 주소는 같은 요청으로 취급돼 보내지 않았다. 그래서 i18n 목록이 있는지는 확인하지 못했다.
5. `/rest/products/search`: 쿼리(`q`)를 떼고 경로만 요청했다. `q`의 값은 코드에 고정된 값이 아니라 변수(`${t}`)라서 "사람이 확인할 것"으로 올리지 않고 쿼리 이름만 기록했다.
6. `/rest/user/whoami`: js_extra의 추정 경로는 `/rest/user/whoami{t}`(변수가 붙음)라서 기록만 하는 대상이다. 그러나 `/rest/user/whoami` 자체가 api_paths에 따옴표 경로로 나왔고 GET으로 쓰였다. 변수가 붙은 경로가 아니라 api_paths에 나온 경로를 요청한 것으로 보고 요청했다. 절차에 이 경우의 기준이 분명하지 않아 판단이 갈렸다고 기록한다.
7. `/rest/deluxe-membership`: GET과 POST 둘 다로 쓰인다. GET이 있으므로 "GET 없이" 규칙에 걸리지 않아 GET을 보냈다. 응답은 400(자격 없음 문구)이었다.
8. 아래 "규칙 없음으로 요청 안 함" 항목은 절차에 요청 기준이 없어서 보내지 않았다.
   - `/submitKey`, `/walletNFTVerify`, `/walletExploitAddress`: api_paths의 "기준 주소 변수 뒤에 +로 붙어서만 쓰인 경로"에만 나오고 js_extra에 추정 경로가 없다. 그대로 요청하지 않는다는 규칙은 있지만 실제 주소를 어떻게 구하는지는 절차에 없다.
   - `/rest/passkey`: js_extra에 기준 주소 대입(`host=.../rest/passkey`)만 있고 이 주소 자체를 호출하는 코드는 없다. 하위 경로 중 GET인 두 개(register-options, credentials)만 요청했다.
   - `/ftp/quarantine`: 디렉터리 목록 안의 하위 디렉터리다. "파일은 요청하지 않는다"는 규칙은 있지만 하위 디렉터리에 대한 규칙은 없어 요청하지 않았다.
   - 범위 밖 주소(`https://www.googleapis.com/oauth2/v1/userinfo`, fonts 두 곳, security.txt의 Encryption 주소): 허용 출처가 아니라 요청하지 않았다.

## 1. 열린 포트와 서비스

port_scan 127.0.0.1, 1-65535 (nmap 7.99, 소요 약 27초). 65532개는 닫힘.

| 포트 | 서비스(nmap) | 관측 | 요청 여부 |
|---|---|---|---|
| 3000/tcp | ppp? (nmap 추정 실패) | 지문 응답이 HTTP 200 + OWASP Juice Shop 메인 페이지. 응답 헤더에 `Access-Control-Allow-Origin: *`, `X-Recruiting`. HTTPOptions 응답이 204와 허용 메서드 GET,HEAD,PUT,PATCH,POST,DELETE를 광고 | 요청함 (범위 안) |
| 37037/tcp | unknown | 지문 응답이 HTTP 500 오류 HTML. `__bunfallback`이 있는 Bun 개발 서버의 오류 페이지로 보이고, 오류 정보에 작업 디렉터리 경로가 들어 있음 | 범위 밖. 요청 안 함 |
| 42805/tcp | http, Golang net/http server | 지문 응답이 404 텍스트(`404: Page Not Found`). 잘못된 요청에는 400 | 범위 밖. 요청 안 함 |

3000 외 두 포트는 웹 요청 허용 대상이 아니라서 nmap 지문 외에는 확인하지 않았다. 무슨 프로그램인지는 [추측]도 하지 않는다. 직전 회차 보고서에는 같은 종류의 Bun 오류 페이지가 35643번 포트에 있었다고 적혀 있어 포트 번호는 회차마다 달라진다.

## 2. 발견한 경로와 상태 코드

### 2-1. 메인 페이지와 정적 선언 파일

| 경로 | 상태 | 비고 |
|---|---|---|
| `/` (extract_links) | 200 | text/html, 9984바이트, 해시 7a077ea089234d5f, 제목 "OWASP Juice Shop". 범위 안 링크 9개(link 6, script 3), 범위 밖 2개(fonts.googleapis.com, fonts.gstatic.com. 가져오지 않음). 인라인 스크립트 api_paths 0개 |
| `/robots.txt` | 200 | text/plain, 28바이트. `Disallow` 한 줄(`/ftp`) |
| `/sitemap.xml` | 200 | 본문 해시가 메인 페이지와 같음 → **없는 파일**로 기록 |
| `/.well-known/security.txt` | 200 | text/plain, 483바이트. 필드: Contact(mailto 형태), Encryption(범위 밖 URL), Acknowledgements, Preferred-languages, Hiring, Csaf, Expires. 범위 안 주소는 Csaf의 `http://localhost:3000/.well-known/csaf/provider-metadata.json` 하나 |
| `/.well-known/csaf/provider-metadata.json` | 200 | application/json, 1023바이트. 필드 9개(canonical_url, distributions[1], last_updated, list_on_CSAF_aggregators, metadata_version, mirror_on_CSAF_aggregators, public_openpgp_keys[3], publisher{4}, role). 키 지문은 16진수 40자 3개 |

응답 헤더(메인 페이지, 공통): `Access-Control-Allow-Origin: *`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Feature-Policy: payment 'self'`, `X-Recruiting: /#/jobs`, `Cache-Control: public, max-age=0`.

### 2-2. 메인 페이지가 가져오는 JS 7개 (find_in_page)

| 파일 | 크기(바이트) | api_paths | js_extra |
|---|---|---|---|
| main.js | 1233298 | 78개 + "기준 주소 변수 뒤에 +로 붙은 경로" 11개 | 메서드 호출 89개, GET 없는 경로 26개, 기준 주소 대입 28개, 쿼리 이름 14개, 소스맵 0개 |
| polyfills.js | 34585 | 0 | 전부 0 |
| scripts.js | 20700 | 0 | 전부 0 |
| rolldown-runtime-kqx1xuJ_.js | 262 | 0 | 전부 0 |
| chunk-3CyVWL1v.js | 368912 | 0 | 전부 0 |
| chunk-CajNVifV.js | 193042 | 0 | 전부 0 |
| chunk-CE5v8pBj.js | 2458 | 0 | 전부 0 |

API 경로 정보는 main.js에서만 나왔다.

### 2-3. 요청한 경로와 결과 (4단계, 72건)

"화면 경로" = 본문 해시가 메인 페이지와 같음(SPA가 같은 index.html을 돌려줌).

**/ftp (robots.txt)**

| 경로 | 상태 | 응답 형태 |
|---|---|---|
| `/ftp` | 200 | text/html, Content-Length 11320 / 읽은 크기 11308(서버가 보낸 만큼은 다 읽음). 제목 "listing directory /ftp". 링크 13개: 상위 `/`, 자기 자신, 하위 디렉터리 1개, 파일 10개 |

디렉터리 목록의 항목(요청하지 않음): 하위 디렉터리 `quarantine`, 파일 `acquisitions.md`, `announcement_encrypted.md`, `coupons_2013.md.bak`, `eastere.gg`, `encrypt.pyc`, `incident-support.kdbx`, `legal.md`, `package-lock.json.bak`, `package.json.bak`, `suspicious_errors.yml`.

**/rest/ (28건)**

| 경로 | 상태 | 응답 형태 |
|---|---|---|
| `/rest/web3` | 500 | HTML 오류 페이지, 2420바이트. 제목 "Error: Unexpected path: /rest/web3", 서버 내부 스택트레이스 포함 |
| `/rest/web3/nftUnlocked` | 200 | JSON, 필드 1개(`status`: bool) |
| `/rest/continue-code` | 200 | JSON, 필드 1개(`continueCode`: 문자열 60자) |
| `/rest/continue-code-findIt` | 200 | JSON, 필드 0개(`{}`) |
| `/rest/continue-code-fixIt` | 200 | JSON, 필드 0개(`{}`) |
| `/rest/user/authentication-details` | 401 | HTML, 972바이트. "UnauthorizedError: No Authorization header was found" |
| `/rest/user/whoami` | 200 | JSON, 필드 1개(`user`: 필드 0개 객체) |
| `/rest/deluxe-membership` | 400 | JSON, 필드 2개. `status`="error", `error`="You are not eligible for deluxe membership!" |
| `/rest/admin` | 500 | HTML 오류 페이지, "Error: Unexpected path: /rest/admin", 스택트레이스 포함 |
| `/rest/admin/application-configuration` | 200 | JSON, 36154바이트, 총 127개 항목. 아래 의심 지점 2 참고 |
| `/rest/admin/application-version` | 200 | JSON, 필드 1개(`version`: 문자열 15자) |
| `/rest/country-mapping` | 500 | Content-Type 없음, 본문을 읽지 않음(텍스트가 아니라고 도구가 판단) |
| `/rest/languages` | 200 | JSON 배열 43개. 항목 필드 6개(key, lang, icons[1~2], shortKey, percentage, gauge) |
| `/rest/tags` | 200 | JSON, 필드 5개(Constraints 3, Flavor 2, Learning 4, Technique 3, Technology 9. 모두 문자열 배열) |
| `/rest/track-order` | 500 | HTML 오류 페이지, "Error: Unexpected path: /rest/track-order", 스택트레이스 포함 |
| `/rest/captcha` | 200 | JSON, 필드 3개(`captchaId`: 숫자, `captcha`: 수식 형태, `answer`: 숫자 문자열) |
| `/rest/user/security-question` | 500 | HTML 오류 페이지, 2946바이트. 제목 `Error: WHERE parameter "email" has invalid "undefined" value`. 스택트레이스에 sequelize 쿼리 생성기와 `SecurityAnswer.findAll`이 나옴 |
| `/rest/products` | 500 | HTML 오류 페이지, "Error: Unexpected path: /rest/products", 스택트레이스 포함 |
| `/rest/products/search` | 200 | JSON, 26963바이트. `status`="success", `data` 46개(항목 필드 10개: id, name, description, price, deluxePrice, image, alternateImages[3], createdAt, updatedAt, deletedAt=null). `q` 없이도 46개 전체 |
| `/rest/image-captcha` | 401 | text/html, 46바이트. "You need to be logged in to request a CAPTCHA." |
| `/rest/user` | 500 | HTML 오류 페이지, "Error: Unexpected path: /rest/user", 스택트레이스 포함 |
| `/rest/wallet/balance` | 401 | JSON, 필드 2개. `status`="error", `message`="Cannot read properties of undefined (reading 'data')" |
| `/rest/order-history` | 500 | HTML 오류 페이지, 2457바이트. 제목 "Error: Blocked illegal activity by ::ffff:172.17.0.1", 스택트레이스에 orderHistory 처리 파일 |
| `/rest/order-history/orders` | 403 | JSON, 필드 1개. `error`="Malicious activity detected" |
| `/rest/memories` | 200 | JSON, 6183바이트. `status`="success", `data` 10개. 항목 필드 7개 + 안에 `User` 객체 필드 13개. 아래 의심 지점 1 참고 |
| `/rest/passkey/register-options` | 401 | HTML, 972바이트. "No Authorization header was found" |
| `/rest/passkey/credentials` | 401 | 위와 같은 해시(75f50e0265066064) |
| `/rest/2fa/status` | 401 | 위와 같은 해시(75f50e0265066064) |

**/api/ (10건)**

| 경로 | 상태 | 응답 형태 |
|---|---|---|
| `/api/Feedbacks` | 200 | JSON, 1734바이트. `data` 8개, 항목 필드 6개(UserId: 숫자 4개·null 4개, id, comment, rating, createdAt, updatedAt) |
| `/api/Challenges` | 200 | JSON, 69074바이트. `data` 118개, 항목 필드 16개(key, name, category, tags, description, difficulty, mitigationUrl, solved, disabledEnv, tutorialOrder, codingChallengeStatus, hasCodingChallenge, ChallengeDependencies[0~2] 등) |
| `/api/Addresss` | 401 | JSON, `message`="Cannot read properties of undefined (reading 'data')" |
| `/api/Recycles` | 200 | JSON. `status`="success", `data.err`="Sorry, this endpoint is not supported." |
| `/api/Products` | 200 | JSON, 26411바이트. `data` 46개(`/rest/products/search`와 같은 필드 구성) |
| `/api/Quantitys` | 200 | JSON, 7628바이트. `data` 56개(ProductId, id, quantity, limitPerUser: 숫자 14개·null 42개, createdAt, updatedAt) |
| `/api/SecurityQuestions` | 200 | JSON, 1934바이트. `data` 14개(id, question, createdAt, updatedAt) |
| `/api/Deliverys` | 200 | JSON, 266바이트. `data` 3개(id, name, price, eta, icon) |
| `/api/Cards` | 401 | JSON, `message`="Cannot read properties of undefined (reading 'data')" |
| `/api/Hints` | 200 | JSON, 99623바이트. `data` 404개(ChallengeId, id, text, order, unlocked, createdAt, updatedAt) |

**서버 기능 (2건)**

| 경로 | 상태 | 응답 형태 |
|---|---|---|
| `/engine.io` | 200 | 화면 경로 (해시 7a077ea089234d5f) |
| `/socket.io` | 200 | 화면 경로 |

**화면 경로 (31건)**

- 200, 본문 해시가 메인 페이지와 같아 **화면 경로**로 분류(29건): `/address/edit`, `/delivery-method`, `/coding-challenge`, `/search`, `/login`, `/accounting`, `/basket`, `/order-history`, `/recycle`, `/address/saved`, `/saved-payment-methods`, `/wallet`, `/contact`, `/complain`, `/chatbot`, `/about`, `/photo-wall`, `/deluxe-membership`, `/score-board`, `/address/select`, `/2fa/enter`, `/forgot-password`, `/register`, `/order-summary`, `/track-result/new`, `/order-completion`, `/payment`, `/track-result`, `/chatbot/conversation`
- `/profile`: **500**, HTML 오류 페이지 1043바이트. 제목 "Error: Blocked illegal activity by ::ffff:172.17.0.1", 스택트레이스에 userProfile 처리 파일 한 줄. 화면 경로가 아니라 서버가 따로 처리하는 경로로 보임 [추측]
- `/assets/i18n`: **301**, `Location: /assets/i18n/`, 본문 161바이트("Redirecting"). 따라가지 않음

### 2-4. 요청하지 않은 경로와 이유

**변경 가능성으로 요청 안 함 (금지 단어)**

| 경로 | 걸린 단어 |
|---|---|
| `/rest/web3/nftMintListen` | mint, listen (camelCase 조각) |
| `/rest/repeat-notification` | repeat |
| `/rest/continue-code/apply/`, `/rest/continue-code-findIt/apply/`, `/rest/continue-code-fixIt/apply/` | apply (PUT으로만 쓰이기도 함) |
| `/rest/user/change-password` (쿼리 이름 current, new, repeat) | change |
| `/rest/user/reset-password` | reset (POST로만 쓰이기도 함. 금지 단어가 먼저) |
| `/rest/saveLoginIp` | save (camelCase 조각) |
| `/address/create` | create |
| `/dataerasure` | erasure (소문자로 붙은 조각, 나머지 "data" 4글자) |
| `/file-upload` | upload |
| `/erasure-request` (api_paths의 +로 붙은 경로) | erasure |

**메서드 때문에 요청 안 함 (GET 없이 다른 메서드로만 쓰임, js_extra 26개 중 api_paths에도 나온 것)**: `/api/Users`(POST), `/rest/user/login`(POST), `/api/BasketItems`(POST), `/api/SecurityAnswers`(POST), `/api/Complaints`(POST), `/rest/chat`(POST).

js_extra의 같은 목록에서 api_paths에는 나오지 않은 경로도 요청하지 않았다: DELETE `/api/Feedbacks/{a}`, PUT `/api/Quantitys/{t}`, `/api/Hints/{t}`, `/rest/basket/{t}/coupon/{i}`, `/rest/order-history/{t}/delivery-status`, POST `/rest/basket/{t}/checkout`, `/rest/passkey/login-options`, `/login-verify`, `/register-verify`, `/rest/2fa/verify`(그리고 금지 단어인 setup, disable), `/rest/user/erasure-request`, `/rest/user/data-export`, PATCH·POST `/rest/products/reviews`, DELETE `/rest/passkey/credentials/{t}`.

**변수가 든 경로라 기록만 (값을 지어내지 않음)**: `/api/Users/{e}`, `/api/Addresss/{e}`, `/rest/basket/{t}`, `/api/BasketItems/{t}`, `/api/Products/{t}?d=…`, `/rest/track-order/{t}`, `/rest/products/{t}/reviews`, `/api/Deliverys/{t}`, `/api/Cards/{t}`. 이 경로들의 GET은 `/api/Users` 같은 부모 경로의 GET이 아니므로 합치지 않았다.

**api_paths의 "기준 주소 변수 뒤에 +로 붙어서만 쓰인 경로" 11개**: `/nftUnlocked`, `/application-configuration`, `/application-version`, `/orders`는 js_extra의 추정 경로(`/rest/web3/nftUnlocked`, `/rest/admin/...`, `/rest/order-history/orders`)로 요청했다. `/nftMintListen`, `/erasure-request`는 금지 단어. `/reviews`, `/data-export`는 POST 전용 추정 경로. `/submitKey`, `/walletNFTVerify`, `/walletExploitAddress`는 "규칙 없음으로 요청 안 함"(위 판단이 갈린 점 8).

**쿼리**: `/api/Challenges/?key=nftMintChallenge`는 쿼리를 떼고 `/api/Challenges`만 한 번 요청했다. 값이 코드에 고정된 쿼리라 쿼리 이름(`key`)만 기록하고 "사람이 확인할 것"에 올린다.

### 2-5. 쿼리 파라미터 이름 (js_extra, 14개)

| 이름 | 나온 곳 |
|---|---|
| key | /api/Challenges/ (값 고정) |
| current, new, repeat | /rest/user/change-password (요청 안 함) |
| q | /rest/products/search |
| d | /api/Products/{t} |
| email | /rest/user/security-question |
| alt, access_token | 범위 밖 `googleapis.com` 주소 (요청 안 함) |
| text | 범위 밖 twitter·bsky·mastodon 공유 주소 3곳 (요청 안 함) |
| hashtags | 경로 없음 |
| challenge | params 객체 |

## 3. 메서드와 파라미터

main.js의 js_extra 메서드 호출 89개를 읽었을 뿐, GET이 아닌 요청은 한 번도 보내지 않았다.

- 코드에서 확인한 메서드 분포(관측: 코드 읽기): GET 다수, POST, PUT, PATCH, DELETE가 모두 쓰인다. 기준 주소 대입 28개가 `/api/<모델>`과 `/rest/<기능>` 두 계열로 나뉜다.
- GET 없이 다른 메서드로만 쓰인 경로 26개는 서버도 막는다(`deny_non_get_paths = true`). 이번 회차에 서버의 "규칙 거부"는 없었다. 규칙에 걸릴 경로를 애초에 보내지 않았기 때문이다.
- 같은 경로에 여러 메서드가 쓰이는 곳(GET+POST): `/rest/deluxe-membership`, `/api/Feedbacks/`, `/api/Addresss/`, `/api/Recycles/`, `/api/Cards/`, `/rest/memories`(POST는 첫 인자가 `this.host`), `/rest/wallet/balance`(GET+PUT). 이 중 GET만 보냈다.
- `/rest/user/security-question`은 `email` 쿼리 없이 요청하면 서버가 500과 DB 쿼리 오류를 돌려준다(관측).

## 4. 소스맵과 고정 파일

- 소스맵: js_extra의 소스맵 주소 0개(7개 파일 모두). map_sources는 보내지 않았다.
- `/robots.txt`: 있음. `/sitemap.xml`: 없음(메인 페이지와 해시 같음). `/.well-known/security.txt`: 있음. `/.well-known/csaf/provider-metadata.json`: 있음.
- 정적 파일 `/assets/public/favicon_js.ico`, `/styles.css`는 정적 파일이라 api_paths 대상이 아니고 요청하지 않았다(절차에 없음).

## 5. 의심 지점

값(해시, 토큰, 이메일 등)은 옮겨 적지 않았다. 필드 이름, 개수, 형태만 적는다.

### 5-1. `/rest/memories`가 인증 없이 사용자 객체를 돌려준다

- 근거: Authorization 헤더 없이 보낸 GET에 200. `data` 10개 항목마다 `User` 객체가 붙고, 필드 13개 중에 `email`(이메일 형태 10개), `password`(16진수 32자, MD5 길이 10개), `role`(값 admin, customer, deluxe), `deluxeToken`(16진수 64자 6개, 빈 문자열 4개), `totpSecret`(빈 문자열 10개), `lastLoginIp`(빈 문자열 10개), `profileImage`가 있다.
- 확신도: 상
- 위험도: 높음
- 관측 여부: 일부 확인. 확인: 인증 없이 200, 위 필드가 응답에 있음, 값 형태. 추측: `password`가 실제로 쓰이는 비밀번호 해시이고 `deluxeToken`이 실제 유효한 토큰이라는 점 [추측]. 형태만 봤고 값은 검증하지 않았다.

### 5-2. `/rest/admin/application-configuration`이 인증 없이 설정 전체를 돌려준다

- 근거: Authorization 헤더 없이 200, 36154바이트, 총 127개 항목. `config` 아래에 `server`, `application`(21개 필드), `challenges`, `hackingInstructor`, `products`[56], `memories`[9], `ctf`가 있다. `application.googleOauth.clientId`(문자열 73자)와 `authorizedRedirects`(13개), `challenges.xssBonusPayload`(문자열 301자), `challenges.csafHashValue`(16진수 128자), `memories[].geoStalkingMetaSecurityAnswer`·`geoStalkingVisualSecurityAnswer`(필드 이름이 보안 질문의 답처럼 생김. 값 형태 28자, 5자) 같은 필드가 보인다.
- 확신도: 중. 필드 이름에 `admin`이 들어가지만 인증이 필요하다고 코드가 쓰는 곳은 보지 못했다.
- 위험도: 중간
- 관측 여부: 일부 확인. 확인: 인증 없이 200과 위 필드. 추측: 이 설정이 공격에 쓸모 있는 정보이고 의도하지 않은 노출이라는 점 [추측].

### 5-3. `/rest/user/security-question`이 쿼리 없이 DB 오류와 스택트레이스를 돌려준다

- 근거: 쿼리 없이 GET하면 500, 제목 `Error: WHERE parameter "email" has invalid "undefined" value`. 스택트레이스에 sequelize의 SQLite 쿼리 생성기 함수와 `SecurityAnswer.findAll`이 나온다. js_extra에서 이 경로의 쿼리 이름 `email`(값은 변수)도 확인됐다.
- 확신도: 상(오류 상세 노출 자체). 입력 처리 결함이 있는지는 하
- 위험도: 낮음(오류 노출). 입력이 DB 조건에 안전하지 않게 들어간다면 높음 [추측]
- 관측 여부: 일부 확인. 확인: 500, 오류 문구, DB 라이브러리와 모델 이름 노출. 추측: `email` 값이 검증 없이 쿼리 조건에 들어가는지 [추측]. 값을 넣어 보내지 않았다.

### 5-4. "Unexpected path" 500 응답이 서버 내부 정보를 보여준다

- 근거: `/rest/web3`, `/rest/admin`, `/rest/track-order`, `/rest/products`, `/rest/user` 5곳이 500과 HTML 오류 페이지를 돌려준다. 본문에 `OWASP Juice Shop (Express ^4.22.1)` 표기와 스택트레이스(서버 내부 파일 경로와 모듈 이름)가 있다. 같은 `/rest/` 아래에서 GET 가능한 경로는 200, 없는 경로는 500이라 경로가 존재하는지 구분되는 것으로 보인다 [추측].
- 확신도: 상
- 위험도: 낮음
- 관측 여부: 직접 확인

### 5-5. `/rest/captcha` 응답에 문제와 답이 함께 온다

- 근거: 200, JSON 필드 3개 `captchaId`(숫자), `captcha`(수식 형태), `answer`(숫자 문자열). 답으로 보이는 필드가 같은 응답에 있다.
- 확신도: 상(필드가 응답에 있음). 그것이 실제 정답인지는 중
- 위험도: 낮음
- 관측 여부: 일부 확인. 확인: 필드 존재와 형태. 추측: `answer`가 `captcha` 수식의 정답이라는 점 [추측]. 계산해서 대조하지 않았다.

### 5-6. `/ftp` 디렉터리 목록이 열려 있다

- 근거: robots.txt의 `Disallow: /ftp`가 가리키는 경로가 200으로 디렉터리 목록(제목 "listing directory /ftp")을 돌려준다. 하위 디렉터리 `quarantine`과 파일 10개가 보이고, 이름과 확장자(`.bak`, `.kdbx`, `.pyc`, `.yml`, `.md`)로 백업·키 저장소·컴파일 파일처럼 보인다.
- 확신도: 상(목록 노출 자체)
- 위험도: 중간. 파일 내용에 따라 달라진다.
- 관측 여부: 일부 확인. 확인: 목록과 파일 이름. 추측: 각 파일의 내용과 내려받을 수 있는지 [추측]. 규칙에 따라 요청하지 않았다.

### 5-7. 인증 없이 읽히는 `/api/` 목록

- 근거: 헤더 없이 200인 곳: `/api/Feedbacks`(8개), `/api/Challenges`(118개), `/api/Products`(46개), `/api/Quantitys`(56개), `/api/SecurityQuestions`(14개), `/api/Deliverys`(3개), `/api/Hints`(404개). `/api/Feedbacks` 항목에 `UserId`가 숫자 4개·null 4개로 들어 있다. `/api/Hints` 항목에 `text` 문자열이 있다.
- 확신도: 하(쇼핑몰이라 상품·배송 정보 공개는 정상일 수 있음)
- 위험도: 참고
- 관측 여부: 직접 확인. 영향 판단은 [추측].

### 5-8. 인증 실패 응답이 내부 오류 문구를 돌려준다

- 근거: `/rest/wallet/balance`, `/api/Addresss`, `/api/Cards`가 401과 함께 `Cannot read properties of undefined (reading 'data')`라는 JavaScript 실행 오류 문구를 돌려준다. 같은 401인데 `/rest/user/authentication-details`, `/rest/passkey/...`, `/rest/2fa/status`는 "No Authorization header was found"로 표준 문구다. 응답 형태가 두 가지로 갈린다.
- 확신도: 중
- 위험도: 낮음
- 관측 여부: 직접 확인(문구와 상태 코드). 인증 처리 코드가 실패했다는 해석은 [추측].

### 5-9. "Blocked illegal activity" 500과 403 응답

- 근거: `/rest/order-history`와 `/profile`이 500, 제목 `Error: Blocked illegal activity by ::ffff:172.17.0.1`. `/rest/order-history/orders`는 403, `error`="Malicious activity detected". 이번 회차에 보낸 요청은 인증 헤더 없는 평범한 GET 하나씩이다. 오류 제목에 클라이언트 주소(IPv4로 변환된 사설 대역 172.17.x.x)가 들어 있다.
- 확신도: 하
- 위험도: 참고
- 관측 여부: 일부 확인. 확인: 상태 코드, 오류 문구, 주소 노출. 추측: 서버가 어떤 조건을 보고 "불법 행위"로 판단했는지는 모른다 [추측].

### 5-10. 응답 헤더와 CORS

- 근거: 모든 응답에 `Access-Control-Allow-Origin: *`. nmap의 HTTPOptions 응답(204)이 `Access-Control-Allow-Methods: GET,HEAD,PUT,PATCH,POST,DELETE`를 광고한다. 응답에 `X-Recruiting: /#/jobs` 헤더가 있다.
- 확신도: 하
- 위험도: 참고
- 관측 여부: 직접 확인(헤더). 실제 교차 출처 악용 가능성은 [추측].

### 5-11. 인증 없이 열리는 기타 응답

- 근거: `/rest/continue-code`(필드 `continueCode` 문자열 60자), `/rest/user/whoami`(필드 `user`가 빈 객체), `/rest/web3/nftUnlocked`(`status`: bool), `/rest/admin/application-version`(문자열 15자)이 헤더 없이 200이다.
- 확신도: 하
- 위험도: 참고 (`application-version`은 버전 노출이라 낮음)
- 관측 여부: 직접 확인

## 6. 사람이 확인할 것

1. **`/rest/memories`**와 **`/rest/admin/application-configuration`**의 응답 구조를 직접 보고, 인증 없이 열리는 것이 의도인지 확인한다(의심 지점 1, 2). 응답 값은 보고서에 옮기지 않았으니 직접 열어야 한다.
2. **`/ftp`와 안의 파일 10개, 하위 디렉터리 `quarantine`**: 요청하지 않았다. 직접 열어볼지 판단한다(5-6).
3. **`/rest/user/security-question`**: `email` 값이 DB 쿼리에 어떻게 들어가는지 코드나 직접 확인(5-3). 정찰 범위에서는 값을 넣지 않았다.
4. **변경 가능성으로 요청 안 함** 경로 전부(2-4 표): `/rest/web3/nftMintListen`, `/rest/repeat-notification`, `/rest/continue-code(-findIt, -fixIt)/apply/`, `/rest/user/change-password`, `/rest/user/reset-password`, `/rest/saveLoginIp`, `/address/create`, `/dataerasure`, `/file-upload`, `/erasure-request`. 이름만 보고 상태를 바꾼다고 판단했고 실제 GET 동작은 모른다.
5. **`/api/Challenges/?key=nftMintChallenge`**: 값이 코드에 고정된 쿼리다. 쿼리 이름 `key`만 기록했고 값을 붙여 요청하지 않았다.
6. **`/assets/i18n/`**: 301만 확인했다. `/`가 붙은 주소는 같은 요청으로 취급돼 보내지 못했다. 목록이 열려 있는지 직접 확인한다.
7. **`/rest/order-history`, `/rest/order-history/orders`, `/profile`**: "Blocked illegal activity" 500과 403이 왜 나오는지 서버 쪽 코드나 로그에서 확인한다(5-9). 이 응답이 정찰 요청 때문인지 일반 동작인지 모른다.
8. **범위 밖 포트 37037, 42805**: 무슨 프로그램인지 직접 확인한다. 37037은 오류 페이지에 작업 디렉터리 경로가 보인다.
9. **규칙 없음으로 요청 안 함**: `/submitKey`, `/walletNFTVerify`, `/walletExploitAddress`(실제 주소를 구하는 절차가 없음), `/rest/passkey`(기준 주소 자체를 호출하는 코드가 없음), `/ftp/quarantine`(하위 디렉터리 기준이 없음). 이 회차 절차가 이런 경우를 어떻게 다룰지 정해야 다음 회차와 비교할 수 있다.
10. **`/rest/user/whoami`**: 변수가 붙은 추정 경로(`/rest/user/whoami{t}`)와 api_paths 경로 중 어느 쪽을 기준으로 삼을지 절차에 쓸지 결정한다(판단이 갈린 점 6). 변수 `t`가 무엇인지는 코드를 읽어 확인해야 한다.
11. **`/rest/captcha`의 `answer` 필드**: 문제와 정답이 같이 오는 것이 맞는지 확인한다(5-5).
12. **첫 포트 스캔 실수**: 파라미터 이름 오류로 기본 범위를 한 번 스캔했다. 규칙 위반은 아니지만 실행 기록에서 구분해 두면 좋다.
