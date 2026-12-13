# Временный SSH

Скрипты в `scripts/ssh/` восстановлены по протоколу лабораторной работы. В PowerShell выполните `powershell -File scripts/ssh/setup-windows.ps1`. Передайте файл .pub доверенным способом. Из локального терминала Kali под своей обычной учётной записью выполните `bash scripts/ssh/setup-kali.sh /path/to/verified-key.pub`. Скрипт запускает SSH только в текущей сессии хоста. Сверьте отпечаток хоста на Windows и добавьте проверенный ключ в known_hosts штатным OpenSSH. Повторите сверку для гостей.

Возьмите [пример SSH config](../configs/ssh-config.example), заполните адрес и учётные записи локально. Проверьте `ssh lab-kali 'id; uname -r'`, `ssh lab-wazuh hostname` и `ssh lab-ubuntu hostname`. Для SCP используйте временный контрольный файл с несекретным текстом и сравните хеш до и после копирования.

Dashboard можно открыть через `ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8443:192.168.10.50:443 lab-kali` по адресу `https://127.0.0.1:8443/`. Предварительно проверьте TLS-отпечаток сертификата. Завершение команды закрывает проброс.
