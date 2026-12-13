#!/usr/bin/env bash
# Fixed local HTTP controls. No request bodies, redirects or user-supplied targets.
set -Eeuo pipefail
export LC_ALL=C
readonly KALI=192.168.10.1 TARGET=192.168.10.60
mode=${1:-menu}
if [[ $mode == menu ]]; then
    echo 'Режим: 1 backend, 2 DetectionOnly, 3 On, 0 выход'
    read -r choice
    case "$choice" in
        1) mode=backend ;; 2) mode=DetectionOnly ;; 3) mode=On ;; 0) exit 0 ;; *) exit 2 ;;
    esac
    echo '1 backend  2 WAF  3 обычные  4 обнаружение  5 блокирование  6 отрицательные  7 все  0 выход'
    read -r pick
    [[ $pick != 0 ]] || exit 0
else
    pick=${2:-7}
fi
case "$mode" in backend) port=8088 ;; DetectionOnly|On) port=8080 ;; *) exit 2 ;; esac
case "$pick" in
    1) mode=backend; port=8088; cases=(S1) ;;
    2) [[ $mode != backend ]] || { echo 'Выбери фактический режим WAF, DetectionOnly или On.'; exit 2; }; cases=(S1) ;;
    3) cases=(S1 S2 S3 S4) ;;
    4) [[ $mode == DetectionOnly ]]; cases=(S7) ;;
    5) [[ $mode == On ]]; cases=(S7 S8) ;;
    6) cases=(S5 S6) ;;
    7)
        if [[ $mode == backend ]]; then cases=(S1 S2 S3 S4 S5 S6 S7 S8)
        else cases=(S7 S8 S1 S2 S3 S4 S5 S6); fi ;;
    8) [[ $mode == On ]]; cases=(S7) ;;
    *) exit 2 ;;
esac
route=$(ip -4 route get "$TARGET" from "$KALI")
[[ $route == *" dev vboxnet0 "* ]] || { echo 'Unexpected laboratory route'; exit 2; }
workspace=$(mktemp -d /tmp/lab03-waf-probe.XXXXXXXX)
trap 'rm -f -- "$workspace/headers"; rmdir -- "$workspace"' EXIT
run=$(date -u +%H%M%S%3N)
printf 'RUN %s %s\n' "$run" "$mode"
for id in "${cases[@]}"; do
    method=GET path=/ status=200
    opts=()
    case "$id" in
        S2) path=/lab03-waf-missing; status=404 ;;
        S3) method=HEAD; opts+=(--head) ;;
        S4) opts+=(-H 'Accept: text/html') ;;
        S5) opts+=(-H 'X-Lab03-Note: routine-check') ;;
        S6) opts+=(-H 'X-Lab03-WAF-Test: LAB03-WAF-CONTROL-NEGATIVE') ;;
        S7) opts+=(-H 'X-Lab03-WAF-Test: LAB03-WAF-CONTROL'); [[ $mode != On ]] || status=403 ;;
        S8) method=LABCHECK; opts+=(-X "$method"); status=501; [[ $mode != On ]] || status=403 ;;
    esac
    tag="waf-${run}-${id}"
    target="http://$TARGET:$port$path?lab03_case=$tag"
    if [[ $id == S4 ]]; then target+='&view=summary'; fi
    start=$(date -u +%FT%T.%3NZ)
    result=$(curl --noproxy '*' --interface "$KALI" -sS --http1.1 --connect-timeout 3 --max-time 7 \
        -H 'Host: lab03-waf.local' -H 'User-Agent: LAB03-Safe-Control/1.0' \
        "${opts[@]}" -D "$workspace/headers" -o /dev/null -w '%{http_code} %{time_total}' "$target")
    read -r code duration <<< "$result"
    tx=$(awk 'tolower($1)=="x-lab03-transaction:" {gsub(/\r/,"",$2); print $2}' "$workspace/headers" | tail -1)
    printf 'CASE %s %s %s %s %s %s %s %s %s\n' "$id" "$mode" "$start" "$method" "$status" "$code" "${tx:--}" "$tag" "$duration"
    sleep 1
done
