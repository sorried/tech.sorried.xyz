#!/bin/sh
set -eu

setup() {
    if [ "$(id -u)" -ne 0 ]; then
        printf '%s\n' 'нужны права root.' >&2
        exit 1
    fi
    if ! command -v systemctl >/dev/null 2>&1 || ! command -v nginx >/dev/null 2>&1; then
        printf '%s\n' 'нужны systemd и nginx.' >&2
        exit 1
    fi
    if ! command -v certbot >/dev/null 2>&1; then
        if command -v apt-get >/dev/null 2>&1; then
            apt-get update
            apt-get install -y certbot python3-certbot-nginx
        elif command -v snap >/dev/null 2>&1; then
            snap install --classic certbot
        else
            printf '%s\n' 'не найден certbot и нет apt-get или snap.' >&2
            exit 1
        fi
    fi
    nginx -t
    mkdir -p /etc/letsencrypt/renewal-hooks/deploy
    cat > /etc/letsencrypt/renewal-hooks/deploy/nginx-auto-cert.sh <<'HOOK'
#!/bin/sh
nginx -t && systemctl reload nginx
HOOK
    chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/nginx-auto-cert.sh
    if systemctl cat certbot.timer >/dev/null 2>&1; then
        systemctl disable --now certbot.timer
    fi
    if systemctl cat snap.certbot.renew.timer >/dev/null 2>&1; then
        systemctl disable --now snap.certbot.renew.timer
    fi
    cat > /etc/systemd/system/nginx-auto-cert.service <<'SERVICE'
[Unit]
Description=Renew Certbot certificates

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/nginx_auto_cert.sh --renew
SERVICE
    cat > /etc/systemd/system/nginx-auto-cert.timer <<'TIMER'
[Unit]
Description=Run Certbot renewal daily

[Timer]
OnCalendar=*-*-* 04:00:00
Persistent=true

[Install]
WantedBy=timers.target
TIMER
    systemctl daemon-reload
    systemctl enable --now nginx-auto-cert.timer
}

renew() {
    if [ "$(id -u)" -ne 0 ] || ! command -v certbot >/dev/null 2>&1; then
        printf '%s\n' 'нужны root и certbot.' >&2
        exit 1
    fi
    certbot renew --quiet
}

case "${1:-}" in
    --setup)
        setup
        exit
        ;;
    --renew)
        renew
        exit
        ;;
esac

if [ "$#" -eq 0 ]; then
    printf '%s\n' 'укажите ssh-имена или адреса вдс.' >&2
    exit 2
fi

script_path=$(readlink -f "$0")
failed=0

for host in "$@"; do
    printf '%s\n' "настраиваю $host"
    if ssh -o BatchMode=yes "$host" 'if [ "$(id -u)" -eq 0 ]; then exec install -m 0755 /dev/stdin /usr/local/sbin/nginx_auto_cert.sh; elif command -v sudo >/dev/null 2>&1; then exec sudo -n install -m 0755 /dev/stdin /usr/local/sbin/nginx_auto_cert.sh; else exit 1; fi' < "$script_path" && ssh -o BatchMode=yes "$host" 'if [ "$(id -u)" -eq 0 ]; then exec /usr/local/sbin/nginx_auto_cert.sh --setup; elif command -v sudo >/dev/null 2>&1; then exec sudo -n /usr/local/sbin/nginx_auto_cert.sh --setup; else exit 1; fi'; then
        printf '%s\n' "$host: готово"
    else
        printf '%s\n' "$host: ошибка" >&2
        failed=1
    fi
done

exit "$failed"
