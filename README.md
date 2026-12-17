# DESP Messenger

Адаптивный веб-мессенджер с реальной серверной регистрацией, личными диалогами, группами, историей сообщений, вложениями, статусом присутствия и синхронизацией в реальном времени.

## Что реализовано
- Регистрация по уникальному `@нику`, имени и паролю; вход с другого устройства по тем же данным.
- Постоянный уникальный `DESP ID` формата `DESP-XXXX-XXXX-XXXX-XXXX`; ник остаётся изменяемым идентификатором для поиска.
- Реестр устройств аккаунта: отдельный UUID и отдельные ECDH/ECDSA P-256 ключевые пары для каждого браузера/устройства; приватные ключи хранятся локально в IndexedDB как неэкспортируемые CryptoKey.
- Подтверждение владения ключом устройства: сервер выдаёт одноразовый challenge, устройство подписывает контекст регистрации ECDSA, сервер проверяет подпись до сохранения ключей.
- Подключение нового устройства по QR-коду: запрос действует 5 минут, его должен одобрить уже доверенный девайс; подтверждение подписывается ECDSA-ключом доверенного устройства.
- Токены сессии привязаны к конкретному подтверждённому устройству; до подтверждения новые устройства не получают доступ к чатам и Socket.IO.
- Защита от незаметной подмены ключей уже зарегистрированного устройства: публичные ключи устройства неизменяемы через обычный повторный запрос регистрации.
- Хеширование паролей bcrypt и авторизация JWT.
- Личные диалоги и групповые комнаты.
- Хранение аккаунтов, диалогов и сообщений в SQLite.
- Обмен сообщениями в реальном времени через Socket.IO (WebSocket с fallback на polling).
- История последних 60 сообщений, непрочитанные, статус присутствия и индикатор набора текста.
- Вложения: изображения и PDF до 8 МБ.
- Профиль, аватар, «О себе», светлая/тёмная тема.
- Мобильная адаптация. Подключение работает через Wi-Fi или мобильный интернет при доступности сервера.

## Локальный запуск
Требуется Node.js 20 или новее.

```bash
npm install
```

Сгенерируйте секрет и запустите:

```bash
# Linux/macOS
export JWT_SECRET="$(openssl rand -hex 48)"
npm start
```

Windows PowerShell:

```powershell
$env:JWT_SECRET = "ВСТАВЬТЕ_СЛУЧАЙНЫЙ_СЕКРЕТ_НЕ_КОРОЧЕ_32_СИМВОЛОВ"
npm start
```

Откройте `http://localhost:3000`.

## Публикация в интернете
Чтобы DESP работал между разными телефонами и сетями, сервер нужно развернуть на публичном хостинге с HTTPS/WSS. Например, на VPS или платформе, поддерживающей Node.js.

1. Загрузите папку проекта на хостинг.
2. Выполните `npm install`.
3. Укажите переменные окружения `JWT_SECRET` (случайная строка от 32 символов), `PORT` (если требуется), `DATA_DIR` и `UPLOAD_DIR`.
4. Подключите постоянный диск для папок `data` и `uploads` — без него SQLite и файлы могут потеряться при перезапуске/пересоздании контейнера.
5. Укажите `PUBLIC_URL` как публичный HTTPS-адрес DESP, чтобы QR-коды открывали правильный домен.
6. Включите HTTPS. WebSocket должен проходить через reverse proxy; для Nginx включите `Upgrade` и `Connection` headers.
7. Запустите `npm start`.

Если используете отдельный домен фронтенда, задайте `CORS_ORIGINS` списком разрешённых origin через запятую. При раздаче фронтенда самим сервером DESP это не требуется.

## E2EE в версии 1.5.0 — первый интегрированный этап

В этой версии включён первый рабочий контур сквозного шифрования текста для личных и групповых чатов:
- Клиент шифрует текст сообщения AES-256-GCM до отправки на сервер. Серверный API принимает только пакет формата `A256GCM`, а не произвольный открытый текст.
- Контекст чата включается в AAD, поэтому пакет нельзя перенести в другой чат без ошибки проверки аутентичности.
- Ключ чата создаётся в браузере и упаковывается отдельно для каждого активного устройства участников через эфемерный ECDH P-256 + HKDF-SHA-256 + AES-GCM.
- Сервер хранит только зашифрованные конверты ключей. Доступ к ним ограничен участниками чата и конкретным подтверждённым устройством.
- При QR-подключении доверенное устройство автоматически пытается передать ключи чатов новому устройству; недоступные ключи требуют отдельного восстановления.
- Повторная публикация конвертов не перезаписывает существующие записи. Первичную установку ключа может начать создатель чата; дальнейшее добавление устройств — только устройство, уже имеющее ключ этого чата.
- История, полученная клиентом, расшифровывается локально. Ошибка расшифровки не приводит к показу сырого пакета как текста.
- В v1.6.0 добавлена клиентская E2EE-защита вложений; в v1.6.1 приватное хранение вложений отделено от публичных загрузок профиля.
- Подпись одобрения QR-подключения теперь криптографически привязывается к обоим публичным ключам нового устройства (протокол pairing v2).

### Важные ограничения E2EE 1.5.0

Это интегрированный прототип, а не прошедший независимый криптографический аудит мессенджер. Здесь используются стандартные примитивы WebCrypto, но схема управления ключами DESP пока не является реализацией Signal Protocol или MLS. Перед использованием с чувствительной перепиской необходимы независимый аудит и проверка модели угроз.

- Синхронизация ключей при QR-сопряжении выполняется доверенным устройством для чатов, ключи которых оно может открыть. Это не восстанавливает ключи, утраченные на всех устройствах.
- Если все устройства с ключом чата потеряны, сервер не может восстановить ключ. Восстановление/резервное копирование ключей ещё не реализовано.
- Ротация ключей при удалении участника, отзыве устройства или компрометации ключа ещё не реализована. Для групп это существенное ограничение.
- Существующие сообщения и файлы, созданные до включения соответствующего E2EE, не были зашифрованы задним числом. Старые сообщения помечаются как отправленные до включения E2EE. Старые зашифрованные `.enc`-вложения v1.6.0 переносятся в приватную папку при запуске; прежние открытые файлы из старых версий требуют отдельной миграции или удаления.
- Шифрование текста и содержимого вложений включено; метаданные имён файлов шифруются, но имена участников, время, размеры трафика и факт общения не скрываются.
- Долгосрочные приватные ECDH/ECDSA-ключи устройства хранятся в IndexedDB как неэкспортируемые CryptoKey. Ключи чатов должны оставаться экспортируемыми внутри клиентского криптографического контура, чтобы доверенное устройство могло упаковать их для нового устройства; поэтому XSS или вредоносный код на самом устройстве способен получить доступ к переписке. Защита от компрометации браузера не гарантируется.
- Полный запуск приложения и HTTP-интеграционные тесты в этой среде не выполнялись, поскольку npm-зависимости отсутствуют. Перед развёртыванием установите зависимости командой `npm install` и выполните `npm test`.

## Важные ограничения первой версии
- Это рабочая основа веб-мессенджера, но не аудит безопасности и не готовый к массовой коммерческой эксплуатации продукт.
- В v1.5.0 включено E2EE-шифрование текста; в v1.6.0 добавлено E2EE-шифрование новых вложений. Старые сообщения и старые открытые файлы не зашифрованы задним числом.
- Новые устройства получают ключи чатов через зашифрованные конверты от доверенного устройства во время QR-сопряжения, если это устройство может открыть соответствующий чат.
- Видеозвонки/аудиозвонки, push-уведомления, восстановление пароля, блокировки/жалобы, админ-панель и полноценные роли групп пока не реализованы.
- Для production рекомендуется PostgreSQL, резервное копирование, антивирусная проверка файлов, модерация/защита от спама и независимый аудит.


## DESP v1.6.0 — encrypted attachments

- File bytes are encrypted in the browser with AES-256-GCM before upload.
- The file encryption uses a conversation-scoped key and authenticated context (`DESP_FILE_V1`).
- The server stores only ciphertext in opaque `.enc` files and returns it only to authenticated conversation members.
- File name, MIME type and original size are encrypted as message metadata.
- Maximum encrypted attachment size is 8 MB.
- Old plaintext uploads are not migrated automatically; do not assume legacy files are E2EE-protected.

The encrypted attachment path is a prototype and has not undergone independent security review. Deploy only over HTTPS, protect the upload directory, and test with disposable accounts before production use.


## DESP v1.6.1 — private attachment storage and device key sync

- New encrypted chat attachments are stored in `PRIVATE_UPLOAD_DIR` (default `./private_uploads`), separate from publicly served profile uploads.
- The private directory is created with restrictive permissions where supported; attachment downloads require authentication and chat membership.
- Encrypted `.enc` blobs are blocked from the public `/uploads` static route. Existing v1.6.0 encrypted attachments remain downloadable through the authenticated chat file route for backward compatibility.
- Uploaded encrypted files are registered in the database, can be attached only by the uploading account to the same conversation, and are removed when their message is deleted.
- Unattached uploads older than one day are cleaned up at server startup. Upload requests are rate limited.

Set `PRIVATE_UPLOAD_DIR` to a persistent private volume in production. Do not mount or expose this directory through a web server or CDN. This hardening does not replace a security audit or production deployment review.

- After QR approval, the trusted device now attempts to distribute missing conversation-key envelopes to the newly approved device for all chats it can unlock. Chats whose keys are unavailable on the approving device are reported as skipped in the browser console; they are not silently claimed as synced.


## v1.7.0 — account recovery and device control

- Added client-side encrypted recovery backup for conversation keys. The backup uses PBKDF2-SHA-256 (310,000 iterations) and AES-256-GCM; the passphrase is never sent to the server. Export/import is available in Settings. A backup restores conversation keys only for the same DESP account; device identity private keys are not included.
- Added authenticated device revocation. Revoking another device blocks its token and active Socket.IO sessions, then rotates the key epoch in every conversation where that device had an envelope. The revoking device establishes fresh envelopes for remaining trusted devices; the revoked device cannot decrypt messages in the new epochs. The current device cannot revoke itself through this endpoint.
- Recovery backup security depends on the strength and secrecy of the user-chosen passphrase. Keep the backup file and passphrase in separate secure locations. This is not a substitute for an audited account-recovery protocol.

## DESP 1.8.0 — управление составом групп и эпохи ключей

- Создатель группы может удалить участника из информации о группе. Остальные участники не имеют права менять состав.
- Удаление участника атомарно увеличивает `key_epoch` и удаляет текущие серверные конверты ключей. Создатель при следующем открытии чата создаёт новый ключ и рассылает конверты только активным участникам и их подтверждённым устройствам.
- Каждое сообщение и зашифрованное вложение помечается эпохой ключа. API принимает новые сообщения и загрузки только от устройства с конвертом текущей эпохи; загрузка файла, начатая до смены ключа, не может быть прикреплена после ротации.
- Удалённый участник исключается из Socket.IO-комнаты на всех своих соединениях и теряет серверный доступ к истории и новым сообщениям.
- Локальные ключи предыдущих эпох сохраняются на оставшихся устройствах для чтения старой истории. Резервная копия включает сохранённые локально эпохи ключей, чтобы их можно было перенести на новое устройство.

**Ограничения:** ротация запускается создателем группы. До того как создатель откроет чат и опубликует конверты новой эпохи, остальные участники не смогут отправлять сообщения. Если локальный ключ старой эпохи потерян и не попал в резервную копию, сервер не может восстановить старую историю. Удаление участника не может стереть уже сохранённые им сообщения или ключи на его устройствах; оно блокирует доступ к истории через сервер и к сообщениям новых эпох. Добавление участников после создания группы и полноценное администрирование ролей пока не реализованы. Схема остаётся прототипом и требует интеграционных испытаний и независимого криптографического аудита.
