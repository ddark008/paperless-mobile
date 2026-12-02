# Проверка обновления форка Paperless Mobile

Команда `scripts/check_fork.py` проверяет слияние с тегом upstream. На подготовленном эмуляторе она также запускает `flutter test` и проверяет Dex, mTLS, вход по паролю с PFX и без сертификата, загрузку и выгрузку документов.

## Перед обновлением

Укажите нужный тег и запустите из корня репозитория. Для проверки нужен Git с поддержкой `merge-tree --write-tree`.

```bash
upstream_tag=v4.5.0
git fetch upstream tag "$upstream_tag"
python3 scripts/check_fork.py --upstream-ref "$upstream_tag"
```

Скрипт сравнивает `HEAD` с тегом и создаёт результат пробного слияния во временном каталоге. Если есть конфликты, он выводит их пути и завершается с кодом `1`.

## Подготовить отдельный Android 14 AVD

Понадобятся Python 3, OpenSSL, `adb` и Flutter из [настроенного рабочего окружения](../../CONTRIBUTING.md). Используйте разблокированный AVD с образом Google APIs, на котором работает `adb root`. Для стенда создайте новые тестовые сертификаты.

```bash
device=emulator-5554
cert_dir=$(mktemp -d)
cert_script="$PWD/integration_test/fixtures/android_keychain_lab_certs.sh"
(cd "$cert_dir" && bash "$cert_script")

adb -s "$device" root
adb -s "$device" wait-for-device
adb -s "$device" shell 'mkdir -p /data/local/tmp/paperless-lab-ca &&
  cp /apex/com.android.conscrypt/cacerts/* /data/local/tmp/paperless-lab-ca/'
adb -s "$device" push "$cert_dir/$(cat "$cert_dir/hash").0" /data/local/tmp/paperless-lab-ca/
adb -s "$device" shell 'chmod 755 /data/local/tmp/paperless-lab-ca &&
  chmod 644 /data/local/tmp/paperless-lab-ca/* &&
  chcon -R u:object_r:system_file:s0 /data/local/tmp/paperless-lab-ca &&
  for pid in $(pidof zygote64) $(pidof webview_zygote); do
    nsenter --mount=/proc/$pid/ns/mnt -- mount --bind /data/local/tmp/paperless-lab-ca /apex/com.android.conscrypt/cacerts || exit
  done'
adb -s "$device" push "$cert_dir/client.pfx" /sdcard/Download/PaperlessLab.p12
```

В настройках Android откройте **Security & privacy → More security & privacy → Encryption & credentials → Install a certificate → VPN & app user certificate**. Импортируйте `PaperlessLab.p12` с паролем `fixture450` и именем `paperless-lab`. Android может попросить установить PIN.

После перезагрузки AVD повторите подключение каталога с тестовым CA к системному хранилищу. Используйте тот же каталог сертификатов, пока сертификаты действуют.

## Запустить стенд

После обновления запустите скрипт на своей ветке. Ему нужны свободные локальные TCP-порты `18443`–`18448`.

```bash
python3 scripts/check_fork.py --device "$device" --cert-dir "$cert_dir"
```

Чтобы запустить пробное слияние и тесты одной командой, добавьте `--upstream-ref "$upstream_tag"`. Скрипт сначала проверит слияние. Если конфликтов нет, он запустит тесты из текущего checkout.

Скрипт выбирает `paperless-lab` в системном диалоге и дважды завершает вход в тестовом Dex. Затем он проверяет журнал, останавливает HTTPS-сервер и удаляет созданные им перенаправления `adb reverse`. При сбое он выводит журнал сервера.
