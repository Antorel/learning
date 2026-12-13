# LAB03 / AI Security Automation

Учебный стенд для аудита Linux и наблюдения за событиями IDS, SIEM и WAF. Codex работает на Windows и выполняет согласованные проверки через Kali. Ubuntu содержит Suricata, агент Wazuh и защищаемый HTTP-сервис. Wazuh Server анализирует события и отправляет отобранные уведомления в Telegram.

| Канал | Маршрут |
|---|---|
| Управление | Windows → SSH → Kali → закрытая сеть VirtualBox → гости |
| HTTP | Kali → Apache и ModSecurity :8080 → backend :8088 |
| События IDS | Suricata EVE → агент Wazuh → Manager → Indexer и Integrator |
| События WAF | Журнал ModSecurity → нормализатор → агент → Manager → Indexer и Integrator |
| Уведомления | Integrator → HTTPS → Telegram Bot API |

В эталонной серии IDS семь событий появились в Wazuh, шесть отправок принял Telegram API, одна подавлена дедупликацией. В сравнительной серии WAF все 25 HTTP-ответов соответствовали ожиданиям, три контроля в режиме On заблокированы. В заключительной проверке по шесть событий подтверждены в Manager, Indexer и Telegram API. Серии измерялись раздельно.

- [Воспроизведение стенда](documentation/01-reproduction.md)
- [Автономная демонстрация](documentation/11-demo.md)
- [Технические результаты](documentation/10-results.md)
- [Последовательность промтов](prompts/README.md)
- [Работа с секретами](SECURITY.md)

`scripts/` содержит утилиты удалённого доступа, диагностику, установку, контрольные тесты, демонстрацию и откат. `configs/` содержит шаблоны. `tests/` содержит автономные тесты, не обращающиеся к стенду.
