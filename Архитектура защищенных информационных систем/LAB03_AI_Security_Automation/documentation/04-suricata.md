# Suricata и Wazuh

На Ubuntu проверьте `systemctl is-active suricata wazuh-agent`, версию `suricata -V`, наличие EVE JSON и его настройки в блоке localfile Wazuh Agent. На Manager в `agent_control -l` проверьте регистрацию Ubuntu. Сопоставьте локальный SID в EVE, алерт Manager и документ Indexer по времени, источнику и контрольной метке. Обычный GET может вызвать информационное событие о баннере. Для безопасных стендовых событий предусмотрен [контрольный скрипт](../scripts/suricata/lab-alert-tests.sh).
