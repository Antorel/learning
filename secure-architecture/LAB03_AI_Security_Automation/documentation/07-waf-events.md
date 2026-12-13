# Из событий аудита WAF в SIEM

После запуска WAF выполните `sudo bash scripts/waf/deploy-waf-integration.sh ubuntu` на Ubuntu. После установки Telegram выполните `sudo bash scripts/waf/deploy-waf-integration.sh manager` на Wazuh Server. На Ubuntu проверьте `systemctl is-active lab03-waf-normalizer wazuh-agent`. Правила Manager находятся в [XML](../configs/waf-wazuh-rules.xml). Нормализатор собирает завершённую транзакцию из частей A/H/Z, выделяет контрольный идентификатор и факт интервенции, очищает запись и использует SQLite для дедупликации. Сопоставьте один и тот же контроль по ID транзакции при наличии поля, правилу, метке и времени на всех этапах.

Правило 100110 обозначает обнаружение, 100111 — перехват, 100112 — локальный контроль с действием detected или blocked. Для проверки можно выполнить `sudo /var/ossec/bin/wazuh-logtest` с обезличенной строкой нормализованного JSON. Исторический итоговый перехват по правилу 10013 зарегистрирован как 100112 с действием blocked.
