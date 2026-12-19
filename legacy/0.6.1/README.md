# Исходники службы 0.6.1 для отката

Эта версия встроена в менеджер оформления 0.6.2. Здесь также сохранены её установщик, готовые файлы и тесты. После предусмотренного отката на 0.6.1 для обновления профиля используйте `setup.py` именно из этого каталога. Копия модуля совпадает с основным пакетом; его исходники находятся в корневом `module-source/`.

Для воспроизведения сжатого runtime на Linux с Go 1.25.14 и GNU gzip:

```sh
cd legacy/0.6.1/src
CGO_ENABLED=0 GOOS=linux GOARCH=mips GOMIPS=softfloat GOWORK=off GOTOOLCHAIN=local \
  go build -trimpath -mod=readonly -buildvcs=false -ldflags='-s -w -buildid=' -o /tmp/ts4022-legacy-wgsvc .
gzip -n -9 -c /tmp/ts4022-legacy-wgsvc > /tmp/ts4022-legacy-wgsvc.gz
sha256sum /tmp/ts4022-legacy-wgsvc.gz
```

Ожидается `a54d58d4f22359f1404c87ca14fc4b122b0c4f1338977121d9fd590e838a0935`. Основной установленный runtime проекта — 0.6.2. Для отмены оформления используйте `python3 logo.py --undo` согласно инструкции, а не замену файлов вручную.
