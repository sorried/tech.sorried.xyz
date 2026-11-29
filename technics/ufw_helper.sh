#!/usr/bin/env bash

set -o pipefail
export LC_ALL=C

if ! command -v ss >/dev/null 2>&1; then
    printf '%s\n' 'Не найдена команда ss (iproute2).' >&2
    exit 1
fi

ss_help=$(ss -h 2>&1)

ufw_run() {
    if ! command -v ufw >/dev/null 2>&1; then
        printf '%s\n' 'UFW не установлен.' >&2
        return 1
    fi
    if (( EUID == 0 )); then
        ufw "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo LC_ALL=C ufw "$@"
    else
        printf '%s\n' 'Для UFW запусти скрипт от root.' >&2
        return 1
    fi
}

sudo_ready() {
    if (( EUID != 0 )) && command -v sudo >/dev/null 2>&1; then
        sudo -v
    fi
}

confirm() {
    local answer
    printf '%s [y/N] ' "$1"
    IFS= read -r answer || return 1
    case $answer in
        [yY]|[yY][eE][sS]|да|Да|ДА|дА) return 0 ;;
        *) return 1 ;;
    esac
}

sockets() {
    local output bound
    output=$(ss -H -antu) || return 1
    if [[ $ss_help == *--bound-inactive* ]]; then
        bound=$(ss -H -Bntu) || return 1
        output+=$'\n'"$bound"
    fi
    printf '%s\n' "$output" | awk '
        $1 ~ /^(tcp|udp)$/ {
            port = $5
            sub(/^.*:/, "", port)
            if (port ~ /^[0-9]+$/ && port + 0 > 0 && port + 0 <= 65535)
                print $1, port, $2, $5
        }' | sort -k1,1 -k2,2n -k3,3 -k4,4 -u
}

show_ports() {
    local data
    data=$(sockets) || return 1
    if [[ $1 == used ]]; then
        if [[ -z $data ]]; then
            printf '%s\n' 'Занятых портов нет.'
        else
            printf '%-5s %-7s %-13s %s\n' 'Прот.' 'Порт' 'Состояние' 'Локальный адрес'
            printf '%s\n' "$data" | awk 'NF {printf "%-5s %-7s %-13s %s\n", $1, $2, $3, $4}'
        fi
    else
        printf '%s\n' "$data" | awk '
            NF {used[$1, $2] = 1}
            END {
                protocols[1] = "tcp"
                protocols[2] = "udp"
                for (i = 1; i <= 2; i++) {
                    proto = protocols[i]
                    print toupper(proto)
                    first = 0
                    count = 0
                    for (port = 1; port <= 65536; port++) {
                        if (port <= 65535 && !used[proto, port]) {
                            if (!first) first = port
                            count++
                        } else if (first) {
                            if (first == port - 1) print first
                            else print first "-" port - 1
                            first = 0
                        }
                    }
                    print "Свободных портов: " count
                }
            }'
    fi
}

listeners() {
    local ipv4 ipv6
    ipv4=$(ss -H -lntu4) || return 1
    ipv6=$(ss -H -lntu6) || return 1
    printf '%s\n%s\n' "$ipv4" "$ipv6" | awk '
        $1 ~ /^(tcp|udp)$/ {
            port = $5
            sub(/^.*:/, "", port)
            if (port !~ /^[0-9]+$/ || port + 0 < 1 || port + 0 > 65535) next
            address = $5
            sub(/:[0-9]+$/, "", address)
            interface = "-"
            if (address ~ /%/) {
                interface = address
                sub(/^.*%/, "", interface)
                sub(/%.*/, "", address)
            }
            gsub(/[][]/, "", address)
            if (address ~ /^(127\.|::1$|::ffff:127\.)/ || interface == "lo") next
            if (address ~ /^::ffff:[0-9]+\./) sub(/^::ffff:/, "", address)
            if (address == "0.0.0.0") address = "0.0.0.0/0"
            if (address == "::") address = "::/0"
            if (address == "*") address = "any"
            print $1, port, address, interface
        }' | sort -k1,1 -k2,2n -k3,3 -k4,4 -u
}

protected_rules() {
    awk '
        $1 == "ufw" && $2 ~ /^(allow|deny|reject|limit)$/ && $3 != "out" {
            port = proto = ""
            protected = $2 != "allow"
            destination = 0
            for (i = 3; i <= NF; i++) {
                if ($i == "comment") {
                    protected = 1
                    break
                }
                if ($i ~ /^log(-all)?$/) protected = 1
                if ($i == "to") destination = 1
                if ($i == "from") destination = 0
                if ($i == "proto") proto = $(i + 1)
                if (destination && $i == "port") port = $(i + 1)
            }
            i = 3
            if ($i == "in") i++
            if ($i ~ /^log(-all)?$/) i++
            if ($i ~ /^[0-9,]+(:[0-9,]+)*(\/(tcp|udp))?$/) {
                split($i, target, "/")
                port = target[1]
                proto = target[2]
            }
            if (protected && port ~ /^[0-9]+(:[0-9]+)?(,[0-9]+(:[0-9]+)?)*$/)
                print port, (proto ? proto : "any")
        }'
}

port_is_protected() {
    awk -v port="$1" -v proto="$2" '
        $2 == "any" || $2 == proto {
            n = split($1, list, ",")
            for (i = 1; i <= n; i++) {
                parts = split(list[i], range, ":")
                if (port + 0 >= range[1] + 0 && port + 0 <= range[parts] + 0) found = 1
            }
        }
        END {exit !found}'
}

change_active() {
    local data current saved protected choice index first last proto port address interface
    local failures=0
    local -a entries rule
    data=$(listeners) || return 1
    if [[ -z $data ]]; then
        printf '%s\n' 'Активных портов вне loopback нет.'
        return
    fi
    mapfile -t entries <<< "$data"
    for index in "${!entries[@]}"; do
        read -r proto port address interface <<< "${entries[index]}"
        printf '%d. %s/%s  %s' "$((index + 1))" "$port" "$proto" "$address"
        [[ $interface == - ]] || printf '  (%s)' "$interface"
        printf '\n'
    done

    first=0
    last=$((${#entries[@]} - 1))
    if [[ $1 == single ]]; then
        printf 'Номер порта (0 — отмена): '
        IFS= read -r choice || return
        [[ $choice == 0 ]] && return
        if [[ ! $choice =~ ^[1-9][0-9]{0,8}$ ]] || (( choice > ${#entries[@]} )); then
            printf '%s\n' 'Нет такого номера.'
            return
        fi
        first=$((choice - 1))
        last=$first
        confirm "Разрешить входящий трафик для ${entries[first]}?" || return
    else
        confirm 'Разрешить входящий трафик для всех портов в списке?' || return
    fi

    sudo_ready || return 1
    current=$(listeners) || return 1
    for (( index=first; index<=last; index++ )); do
        read -r proto port address interface <<< "${entries[index]}"
        if [[ $'\n'"$current"$'\n' != *$'\n'"${entries[index]}"$'\n'* ]]; then
            printf 'Пропущен %s/%s (%s): сокет больше не активен.\n' "$port" "$proto" "$address"
            continue
        fi
        saved=$(ufw_run show added) || return 1
        protected=$(protected_rules <<< "$saved") || return 1
        if port_is_protected "$port" "$proto" <<< "$protected"; then
            printf 'Пропущен %s/%s (%s): есть запрет, ограничение или правило с журналом либо комментарием.\n' "$port" "$proto" "$address"
            continue
        fi
        rule=(allow in)
        [[ $interface == - ]] || rule+=(on "$interface")
        if ! ufw_run "${rule[@]}" to "$address" port "$port" proto "$proto" </dev/null; then
            printf 'Ошибка UFW для %s/%s (%s).\n' "$port" "$proto" "$address" >&2
            ((failures++))
        fi
    done
    (( failures == 0 ))
}

show_rules() {
    local status
    status=$(ufw_run status numbered) || return 1
    printf '%s\n' "$status"
    if [[ $status == 'Status: inactive'* ]]; then
        ufw_run show added
    fi
}

unused_rules() {
    local data status
    status=$(ufw_run status numbered) || return 1
    if [[ $status == 'Status: inactive'* ]]; then
        printf '%s\n' 'UFW выключен. Сохранённые правила:'
        ufw_run show added
        return
    fi
    data=$(sockets) || return 1
    printf '%s\n' 'Входящие ALLOW с числовыми портами без локальных сокетов того же протокола и семейства IP:'
    printf '%s\n' "$data" | awk '
        FILENAME == "-" {
            if (NF) {
                if ($4 !~ /^\[/ || $4 ~ /^\[::ffff:/) used[4, $1, $2] = 1
                if ($4 ~ /^(\[|\*)/) used[6, $1, $2] = 1
            }
            next
        }
        function show_range(first, last, proto) {
            if (!found) print original
            printf "  %d", first
            if (last > first) printf "-%d", last
            print "/" proto
            found = 1
        }
        /^\[[[:space:]]*[0-9]+\][[:space:]]/ {
            original = $0
            row = original
            sub(/^\[[^]]+\][[:space:]]+/, "", row)
            if (!match(row, / +(ALLOW|DENY|REJECT|LIMIT) (IN|OUT|FWD)  +/)) next
            if (substr(row, RSTART, RLENGTH) !~ /ALLOW IN/) next
            from = substr(row, RSTART + RLENGTH)
            sub(/ +#.*/, "", from)
            to = substr(row, 1, RSTART - 1)
            split(to, target_fields, " ")
            split(from, source_fields, " ")
            port_format = "^[0-9]+(:[0-9]+)?(,[0-9]+(:[0-9]+)?)*(/(tcp|udp))?$"
            target = target_fields[1]
            if (target !~ port_format && target ~ /[.:]/) target = target_fields[2]
            if (target !~ port_format) next
            version = 4
            if (to ~ /\(v6\)/ || from ~ /\(v6\)/ ||
                (target_fields[1] != target && target_fields[1] ~ /:.*:/) ||
                (source_fields[1] !~ port_format && source_fields[1] ~ /:.*:/)) version = 6
            split(target, rule, "/")
            n = split(rule[1], ports, ",")
            found = 0
            for (i = 1; i <= n; i++) {
                parts = split(ports[i], range, ":")
                last = parts == 2 ? range[2] + 0 : range[1] + 0
                for (j = 1; j <= 2; j++) {
                    proto = j == 1 ? "tcp" : "udp"
                    if (rule[2] && rule[2] != proto) continue
                    first = 0
                    for (p = range[1] + 0; p <= last + 1; p++) {
                        if (p <= last && !used[version, proto, p]) {
                            if (!first) first = p
                        } else if (first) {
                            show_range(first, p - 1, proto)
                            first = 0
                        }
                    }
                }
            }
            if (found) any_found = 1
        }
        END {if (!any_found) print "Таких портов нет."}
    ' - <(printf '%s\n' "$status")
}

change_port() {
    local action=$1 port proto
    printf 'Порт (1–65535): '
    IFS= read -r port || return
    if [[ ! $port =~ ^[1-9][0-9]{0,4}$ ]] || (( port > 65535 )); then
        printf '%s\n' 'Неверный порт.'
        return
    fi
    printf 'Протокол (tcp или udp): '
    IFS= read -r proto || return
    if [[ $proto != tcp && $proto != udp ]]; then
        printf '%s\n' 'Неверный протокол.'
        return
    fi
    confirm "Применить ${action^^} IN для $port/$proto?" || return
    ufw_run "$action" in "$port/$proto"
}

delete_rule() {
    local status current number
    status=$(ufw_run status numbered) || return 1
    printf '%s\n' "$status"
    [[ $status == 'Status: inactive'* ]] && return
    printf 'Номер правила (0 — отмена): '
    IFS= read -r number || return
    [[ $number == 0 ]] && return
    if [[ ! $number =~ ^[1-9][0-9]{0,8}$ ]] ||
        ! awk -v number="$number" '$0 ~ ("^\\[[[:space:]]*" number "\\]") {found=1} END {exit !found}' <<< "$status"; then
        printf '%s\n' 'Нет такого правила.'
        return
    fi
    sudo_ready || return 1
    current=$(ufw_run status numbered) || return 1
    if [[ $current != "$status" ]]; then
        printf '%s\n' 'Список правил изменился. Выбери правило заново.'
        return
    fi
    ufw_run delete "$number"
}

while true; do
    printf '\n'
    printf '%s\n' \
        '1. Просмотреть используемые порты' \
        '2. Просмотреть неиспользуемые порты' \
        '3. Настроить UFW на активные порты' \
        '4. Добавить один активный порт в UFW' \
        '5. Просмотреть правила UFW' \
        '6. Найти неиспользуемые порты в правилах UFW' \
        '7. Разрешить порт' \
        '8. Запретить порт' \
        '9. Удалить правило UFW' \
        '10. Просмотреть активные порты и связанные правила UFW' \
        '0. Выход'
    printf 'Выбор: '
    IFS= read -r choice || break
    case $choice in
        1) show_ports used ;;
        2) show_ports free ;;
        3) change_active all ;;
        4) change_active single ;;
        5) show_rules ;;
        6) unused_rules ;;
        7) change_port allow ;;
        8) change_port deny ;;
        9) delete_rule ;;
        10) ufw_run show listening ;;
        0) break ;;
        *) printf '%s\n' 'Нет такого пункта.' ;;
    esac
done
