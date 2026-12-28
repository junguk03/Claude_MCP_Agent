#!/usr/bin/env bash
# 정찰 회차를 시작하기 전에 사람이 직접 돌리는 점검. 읽기만 하고 아무것도 바꾸지 않는다.
# 사용: scripts/preflight.sh   ([확인]이 하나라도 나오면 고치고 다시 돌린다)
cd "$(dirname "$0")/.." || exit 1
fail=0
ok()  { printf '[OK]   %s\n' "$*"; }
bad() { printf '[확인] %s\n' "$*"; fail=1; }

# 1. 코드: 추적 파일에 고친 것이 없어야 회차 결과가 커밋 하나에 묶인다
changed=$(git status --porcelain --untracked-files=no)
if [ -z "$changed" ]; then ok "추적 파일 변경 없음: $(git log --oneline -1)"; else bad "추적 파일에 변경 있음:"; echo "$changed"; fi

# 2. 감사 로그: 지난 회차 로그가 남아 있으면 이번 회차와 섞인다
if [ -e logs/audit.jsonl ]; then bad "logs/audit.jsonl이 남아 있음 (logs/runs/<회차>.jsonl로 옮길 것)"; else ok "감사 로그 비어 있음"; fi

# 3. Juice Shop: 켜져 있고 200을 돌려줘야 한다
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:3000/)
if [ "$code" = 200 ]; then ok "Juice Shop 200"; else bad "Juice Shop 응답 $code (docker restart juice-shop 뒤 30초 기다렸다 다시)"; fi
docker ps -a --filter name=juice-shop --format '       {{.Names}} | {{.Image}} | {{.Status}}'
# 지난 회차의 GET이 바꿨을 수 있는 상태를 비우려고, 회차마다 재시작한 직후에 시작한다
started=$(docker inspect -f '{{.State.StartedAt}}' juice-shop 2>/dev/null)
age=$(( $(date +%s) - $(date -d "$started" +%s 2>/dev/null || echo 0) ))
if [ -n "$started" ] && [ "$age" -le 900 ]; then ok "Juice Shop 재시작 ${age}초 전"; else bad "Juice Shop을 재시작한 지 15분이 넘었거나 알 수 없음 (docker restart juice-shop)"; fi

# 4. ssh: 파일을 옮기려고 켰다가 그대로 두면 포트 22가 정찰 결과에 섞인다
if systemctl is-active --quiet ssh; then bad "ssh가 켜져 있음 (sudo systemctl stop ssh)"; else ok "ssh 꺼짐"; fi

# 5. 열린 포트: Claude Code를 켜기 전에는 3000만 있어야 한다
#    containerd(Docker)가 쓰는 루프백 포트는 끌 수 없어서 [참고]로만 보여준다.
#    sudo 없이는 root 프로세스 이름이 안 보이므로, 내 프로세스가 아니고 127.0.0.1에만 열려 있고
#    containerd가 돌고 있으면 containerd로 본다. 정확한 확인은 sudo ss -ltnp
note() { printf '[참고] %s\n' "$*"; }
ports=$(ss -ltnH | awk '{print $4}' | sed 's/.*://' | sort -n | uniq | tr '\n' ' ')
extra=""; known=""
for p in $(echo "$ports" | tr ' ' '\n' | grep -vx -e 3000 -e ''); do
  line=$(ss -ltnpH "sport = :$p")
  if pgrep -x containerd >/dev/null && ! echo "$line" | grep -q 'users:' \
     && ! echo "$line" | awk '{print $4}' | grep -vq '^127\.0\.0\.1:'; then known="$known$p "; else extra="$extra$p "; fi
done
if [ -z "$extra" ]; then ok "열린 TCP 포트: $ports"; else bad "3000 말고 열린 포트: $extra(sudo ss -ltnp로 어떤 프로그램인지 볼 것)"; fi
[ -n "$known" ] && note "containerd로 보이는 루프백 포트: $known(끌 수 없음. 보고서에 '허용 대상 밖'으로 기록되면 정상)"

# 6. 규칙 파일: 서버와 같은 코드로 읽어 본다. 틀리면 서버가 뜨지 않는다
rules=$(.venv/bin/python -c "import server; print(server.RULES['id'])" 2>&1 | tail -1)
case "$rules" in *@*) ok "규칙 파일 ${LAB_RULES:-rules/juiceshop.toml}: $rules" ;; *) bad "규칙 파일 오류: $rules" ;; esac

# 7. 테스트와 버전
result=$(.venv/bin/python -m pytest -q 2>&1 | tail -1)
case "$result" in *passed*) case "$result" in *failed*) bad "테스트: $result" ;; *) ok "테스트: $result" ;; esac ;; *) bad "테스트: $result" ;; esac
ok "Claude Code $(claude --version 2>/dev/null)"

[ "$fail" = 0 ] && echo "== 모두 통과. run_start.sh로 시작하면 된다 (보고서 맨 위에 모드와 규칙 $rules를 적는지 확인)" || echo "== [확인] 항목을 고친 뒤 다시 돌린다"
exit "$fail"
