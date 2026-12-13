# Развёртывание Telegram

Создайте бота через BotFather, откройте чат с ботом и получите идентификатор чата локально. Зарезервируйте окно для перезапуска Manager. На Wazuh выполните `sudo -v`, затем `read -rs LAB03_SECRET` и введите одной строкой JSON с полями token и chat_id. В той же интерактивной оболочке передайте ввод и уберите переменную.

```bash
printf '%s\n' "$LAB03_SECRET" | sudo -n bash scripts/telegram/deploy-telegram.sh
unset LAB03_SECRET
systemctl is-active wazuh-manager
```

Параметры фильтрации заданы в [шаблоне](../configs/telegram.example.json). Integrator передаёт JSON-алерт программе, отправка идёт через проверяемый TLS с конечным таймаутом. SQLite хранит отпечатки и интервалы лимитов. Проверьте штатное тестовое уведомление, отсутствующий секрет и контроль дедупликации по [инструкции тестов](08-tests.md).
