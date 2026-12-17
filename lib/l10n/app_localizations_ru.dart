// ignore: unused_import
import 'package:intl/intl.dart' as intl;
import 'app_localizations.dart';

// ignore_for_file: type=lint

/// The translations for Russian (`ru`).
class AppLocalizationsRu extends AppLocalizations {
  AppLocalizationsRu([String locale = 'ru']) : super(locale);

  @override
  String get noLogLinesYet =>
      'Записей пока нет. Ядро пишет их во время работы.';

  @override
  String get loggingOff =>
      'Журнал выключен. Выберите уровень, чтобы записывать журнал ядра.';

  @override
  String get saveEllipsis => 'Сохранить…';

  @override
  String get copy => 'Копировать';

  @override
  String get logLevel => 'Уровень';

  @override
  String get logNotSaved => 'Не удалось сохранить журнал.';

  @override
  String get saved => 'Сохранено';

  @override
  String get copied => 'Скопировано';

  @override
  String get logLevelNotSaved => 'Не удалось сохранить уровень журнала.';

  @override
  String get logLevelAppliesNextConnection =>
      'Уровень применится со следующего подключения.';

  @override
  String get close => 'Закрыть';

  @override
  String get logs => 'Журнал';

  @override
  String get logLevelDebug => 'Отладка';

  @override
  String get logLevelInfo => 'Информация';

  @override
  String get logLevelWarning => 'Предупреждения';

  @override
  String get logLevelError => 'Ошибки';

  @override
  String get logLevelOff => 'Выключен';

  @override
  String get issueOperationFailedRemedy =>
      'Обновите состояние и повторите попытку с выбранным сервером. Если ошибка повторяется, экспортируйте диагностику.';

  @override
  String get issueOperationFailed => 'Операция подключения не удалась.';

  @override
  String get issueCancelledRemedy => 'Ваше ручное действие имеет приоритет.';

  @override
  String get issueCancelled => 'Операция отменена.';

  @override
  String get issuePerAppTargetMissingRemedy =>
      'Выберите для него другую цель в «Маршрутизации приложений».';

  @override
  String get issuePerAppTargetMissing =>
      'Приложение в «Маршрутизации приложений» использует сервер, которого больше нет.';

  @override
  String issuePerAppTargetMissingNamed(String apps) {
    return '$apps в «Маршрутизации приложений»: сервера больше нет.';
  }

  @override
  String get issuePerAppTargetChainedRemedy =>
      'Выберите для этого приложения другой сервер в «Маршрутизации приложений».';

  @override
  String get issuePerAppTargetChained =>
      'Приложение в «Маршрутизации приложений» направлено через сервер, который подключается через другой сервер. Такой сервер не может быть целью приложения.';

  @override
  String issuePerAppTargetChainedNamed(String apps) {
    return '$apps в «Маршрутизации приложений»: сервер подключается через другой сервер, поэтому не может быть целью приложения.';
  }

  @override
  String get issueAssetsMissingRemedy =>
      'Откройте «Маршрутизацию», нажмите «Обновить данные маршрутизации» и подключитесь снова.';

  @override
  String get issueAssetsMissing => 'Нет геофайлов профиля маршрутизации.';

  @override
  String get issueMissingGeodataRemedy =>
      'Откройте «Маршрутизацию», нажмите «Обновить данные маршрутизации» и подключитесь снова. Если не поможет, исправьте профиль или ссылки на его геофайлы.';

  @override
  String get issueMissingGeodata =>
      'В геофайлах профиля маршрутизации нет кодов, нужных его правилам прокси или серверам.';

  @override
  String get issueInvalidRouteEnforcementRemedy =>
      'Замените 0.0.0.0/0 и ::/0 конкретными маршрутами или выключите принудительность. Для полного туннеля выключите принудительность и включите «Kill switch».';

  @override
  String get issueInvalidRouteEnforcement =>
      '«Принудительным маршрутам туннеля» нужны конкретные включённые маршруты, и их нельзя совмещать с «Kill switch».';

  @override
  String get issueRouteModelTooLargeRemedy =>
      'Удалите часть правил или управляемых списков и подключитесь снова.';

  @override
  String get issueRouteModelTooLarge =>
      'Профиль маршрутизации слишком большой: его правила и списки больше 8 МБ.';

  @override
  String get issueStorageUnavailableRemedy =>
      'Перезапустите Elarni и проверьте, хватает ли места на диске.';

  @override
  String get issueStorageUnavailableLinuxRemedy =>
      'Разблокируйте связку ключей и проверьте, что установлен secret-tool, затем перезапустите Elarni.';

  @override
  String get issueStorageUnavailable =>
      'Elarni не удалось прочитать или сохранить свои данные.';

  @override
  String get issueStorageBusyRemedy =>
      'Закройте другую копию или остановите её фоновую службу. Elarni повторит попытку сам.';

  @override
  String get issueStorageBusy => 'Данные Elarni заняты другой копией Elarni.';

  @override
  String get issueStorageCorruptRemedy =>
      'Сбросьте Elarni в «Настройки › Резервная копия и исправление», затем восстановите копию или снова добавьте подписки.';

  @override
  String get issueStorageCorrupt =>
      'Elarni не может прочитать свои сохранённые данные на этом компьютере.';

  @override
  String get issueBusyRemedy => 'Дождитесь её завершения и повторите попытку.';

  @override
  String get issueBusy => 'Выполняется другая операция.';

  @override
  String get issueSettingsBusyConnectingRemedy =>
      'Дождитесь подключения или сначала отключитесь, затем измените настройку.';

  @override
  String get issueSettingsBusyConnecting =>
      'Подключение ещё устанавливается, поэтому его настройки сейчас нельзя изменить.';

  @override
  String get issueVpnGuardStaleRemedy =>
      'Используйте «Исправить настройку VPN» и разрешите запрос прав администратора.';

  @override
  String get issueVpnGuardStale =>
      'DNS заблокирован аварийно завершившимся туннелем.';

  @override
  String get issueVpnGuardBusyRemedy =>
      'Отключите другого пользователя или системную службу и повторите попытку.';

  @override
  String get issueVpnGuardBusy =>
      'На этом компьютере уже подключён другой VPN Elarni.';

  @override
  String get issueVpnFirewallUnavailableRemedy =>
      'Установите nftables (команду nft) и повторите попытку.';

  @override
  String get issueVpnFirewallUnavailable =>
      'Нет инструмента межсетевого экрана для VPN.';

  @override
  String get issueWintunFailedRemedy =>
      'Причиной может быть антивирус или политика установки устройств. Переустановите Elarni или используйте режим системного прокси.';

  @override
  String get issueWintunFailed =>
      'Не удалось загрузить сетевой драйвер Windows (Wintun) или создать его сетевой адаптер.';

  @override
  String get issueDisconnectUnconfirmedRemedy =>
      'Обновите состояние перед повторным подключением или используйте «Исправить настройку VPN».';

  @override
  String get issueDisconnectUnconfirmed => 'Не удалось подтвердить отключение.';

  @override
  String get issueProviderUnavailableRemedy =>
      'Повторите попытку с выбранным сервером. Если проблема останется, используйте «Исправить настройку VPN».';

  @override
  String get issueProviderUnavailable => 'Среда VPN недоступна.';

  @override
  String get issueCheckFailedRemedy =>
      'Повторите проверку. Тайм-аут, сбой целевого адреса или проблема аутентификации могут требовать разных действий.';

  @override
  String get issueCheckFailed => 'Проверка соединения не прошла.';

  @override
  String get issueStatusUnavailableRemedy =>
      'Обновите состояние. Последнее известное состояние не подтверждает текущее подключение.';

  @override
  String get issueStatusUnavailable => 'Состояние подключения недоступно.';

  @override
  String get issuePreviousRestoredRemedy =>
      'Проверьте доступ, прежде чем пробовать другой сервер.';

  @override
  String get issuePreviousRestored =>
      'Замена не удалась; прежняя конфигурация восстановлена.';

  @override
  String get issueRecoveryRequiredRemedy =>
      'Отключитесь перед повторной попыткой. Если не получится, используйте «Исправить настройку VPN».';

  @override
  String get issueRecoveryRequired =>
      'Не удалось безопасно восстановить подключение.';

  @override
  String get issueInvalidConfigurationRemedy =>
      'Проверьте её настройки или обновите подписку.';

  @override
  String get issueInvalidConfiguration =>
      'Выбранную конфигурацию нельзя использовать.';

  @override
  String get issueInvalidRecoveryRemedy =>
      'Заново выберите текущий сервер, разрешённые резервные серверы и адреса проверки соединения.';

  @override
  String get issueInvalidRecovery =>
      'Настройки восстановления неполны или устарели.';

  @override
  String get issueMissingCredentialsRemedy =>
      'Обновите или заново импортируйте эту подписку.';

  @override
  String get issueMissingCredentials => 'Учётные данные сервера недоступны.';

  @override
  String get issueRecoveryExhaustedRemedy =>
      'Повторите попытку с выбранным сервером или проверьте разрешённые резервные серверы.';

  @override
  String get issueRecoveryExhausted =>
      'Автовосстановление не нашло рабочего доступа.';

  @override
  String get issueUnsupportedPolicyRemedy =>
      'В macOS проверкам нужен «Kill switch» в режиме «Строгий», полный туннель без исключений маршрутов и своих правил, а Xray TUN должен быть выключен. Настройки маршрутизации сохранены.';

  @override
  String get issueUnsupportedPolicy =>
      'Автоматические проверки трафика не поддерживают такую маршрутизацию.';

  @override
  String get issueConnectionFailedRemedy =>
      'Повторите попытку с этим сервером и проверьте его настройки или подписку.';

  @override
  String get issueConnectionFailed =>
      'Выбранному серверу не удалось обеспечить рабочий доступ.';

  @override
  String get issueCheckTargetFailedRemedy =>
      'Проверьте адрес проверки и настройки DNS. Это не значит, что сервер не работает.';

  @override
  String get issueCheckTargetFailed =>
      'Проверка соединения не смогла проверить целевой адрес.';

  @override
  String get issueListenerUnavailableRemedy =>
      'Закройте мешающее приложение или смените порт в настройках подключения.';

  @override
  String issueListenerPortUnavailable(int port) {
    return 'Порт $port занят или недоступен. Закройте программу, которая его использует, или выберите другой порт в «Настройки › Подключение», в разделе «Локальный прокси».';
  }

  @override
  String issueListenerPortReserved(int port) {
    return 'Windows не дала занять локальный порт $port: он входит в зарезервированный диапазон (их резервируют Hyper-V, WSL и Docker) или его держит другая программа. Выберите другой порт в «Настройки › Подключение», в разделе «Локальный прокси».';
  }

  @override
  String get issueListenerUnavailable =>
      'Порт локального прокси занят или недоступен.';

  @override
  String get issueVpnConfigurationFailedRemedy =>
      'Проверьте разрешения VPN в системных настройках и повторите попытку.';

  @override
  String get issueVpnConfigurationFailed =>
      'Системе не удалось подготовить VPN.';

  @override
  String get issuePermissionDeniedRemedy =>
      'Повторите попытку и разрешите системный запрос.';

  @override
  String get issuePermissionDenied => 'Разрешение на VPN не выдано.';

  @override
  String get savingEllipsis => 'Сохранение…';

  @override
  String get save => 'Сохранить';

  @override
  String get cancel => 'Отмена';

  @override
  String get create => 'Создать';

  @override
  String get expectedHttpStatus => 'Ожидаемый HTTP-статус';

  @override
  String get checkUrl => 'Адрес проверки';

  @override
  String get recoveryTcpFirstHelp =>
      'Когда сервер на UDP или на порту, отличном от 443, перестаёт отвечать, первыми идут резервные на TCP 443. Если проходят только серверы с российским входом, первыми идут они.';

  @override
  String get lowestLatency => 'Наименьшая задержка';

  @override
  String get connectionRecovery => 'Восстановление подключения';

  @override
  String get recoveryRestoreAutomatically =>
      'Восстанавливать подключение автоматически';

  @override
  String get recoveryStopCancels => 'Остановка всегда отменяет восстановление.';

  @override
  String get recoveryIfDrops => 'Если подключение пропадёт';

  @override
  String recoveryReconnectTo(String server) {
    return 'Переподключиться к $server';
  }

  @override
  String get recoverySelectedServer => 'Выбранный вами сервер';

  @override
  String recoveryThenTry(String server) {
    return 'Затем попробовать $server';
  }

  @override
  String get recoveryAddBackup => 'Добавить резервный сервер';

  @override
  String get recoveryIfNoneWorks =>
      'Если ни один не заработает, Elarni остановится и сообщит вам';

  @override
  String get recoveryUseFastestBackup =>
      'Использовать самый быстрый резервный сервер вместо этого порядка';

  @override
  String get recoveryHowChecked => 'Как проверяется подключение';

  @override
  String get recoveryCheckAutoSingle =>
      'Небольшой запрос к Google через подключение.';

  @override
  String get recoveryCheckAutoPair =>
      'Небольшие запросы к Google и Cloudflare через подключение. Сервер заменяется, только когда не отвечают оба.';

  @override
  String get recoveryCheckOwnAddress => 'Свой адрес';

  @override
  String recoverySecondCheckAuto(String host) {
    return 'Вторая проверка, добавлена автоматически: $host';
  }

  @override
  String recoverySecondCheckSaved(String host) {
    return 'Вторая проверка: $host';
  }

  @override
  String get recoveryRemoveBackup => 'Убрать';

  @override
  String recoveryTargetInvalid(Object number) {
    return 'Укажите правильный адрес проверки и успешный HTTP-статус для цели $number.';
  }

  @override
  String get off => 'Выкл.';

  @override
  String get proxyNeedsScheme => 'Укажите адрес socks5:// или http://.';

  @override
  String get proxyNotLocal =>
      'Используйте прокси на этом устройстве, например 127.0.0.1.';

  @override
  String get proxyNeedsPort => 'Добавьте порт прокси, например 127.0.0.1:1080.';

  @override
  String get proxyAddressOnly =>
      'Укажите только адрес и порт, без логина и пути.';

  @override
  String get proxyIsOwnPort =>
      'Это собственный порт прокси Elarni. Укажите порт другого приложения.';

  @override
  String get proxyHttpNoUdp =>
      'HTTP-прокси не передаёт UDP: UDP-трафик этого приложения (звонки, QUIC) отбрасывается.';

  @override
  String get routeEnforcementWithIncludeAll =>
      '«Принудительные маршруты туннеля» нельзя совмещать с «Включать все сети». Выключите одно из них.';

  @override
  String get routeEnforcementWithBlock =>
      '«Принудительные маршруты туннеля» нельзя совмещать с «Kill switch». Выключите одно из них.';

  @override
  String get routeEnforcementDefaultRoutes =>
      '«Принудительным маршрутам туннеля» нужны конкретные включённые маршруты. Замените 0.0.0.0/0 и ::/0 конкретными маршрутами или выключите принудительность.';

  @override
  String get providerAttentionLastReported =>
      'Нужно обратиться к провайдеру · Последние полученные данные';

  @override
  String get notDownloadedYet => 'Ещё не загружено';

  @override
  String get refreshingLastReported =>
      'Обновление · Последние полученные данные';

  @override
  String get refreshFailedLastReported =>
      'Обновление не удалось · Последние полученные данные';

  @override
  String get accountDisabledByProvider => 'Аккаунт отключён провайдером';

  @override
  String remainingSemantics(Object label, Object value) {
    return '$label, осталось: $value';
  }

  @override
  String get openProviderPage => 'Открыть страницу провайдера';

  @override
  String messageFrom(Object name) {
    return 'Сообщение от $name';
  }

  @override
  String latencyMs(Object ms) {
    return '$ms мс';
  }

  @override
  String protocolTooltip(Object protocol) {
    return 'Протокол: $protocol';
  }

  @override
  String get notProvided => 'Не указано';

  @override
  String get lessThanDayLeft => 'Осталось меньше дня';

  @override
  String get expired => 'Срок истёк';

  @override
  String get noExpiry => 'Бессрочно';

  @override
  String get dataExhausted => 'Трафик исчерпан';

  @override
  String amountLeft(Object amount) {
    return 'Осталось $amount';
  }

  @override
  String get unlimited => 'Безлимит';

  @override
  String get settings => 'Настройки';

  @override
  String get routing => 'Маршрутизация';

  @override
  String get subscriptions => 'Подписки';

  @override
  String get home => 'Главная';

  @override
  String get settingsGroupSupport => 'Поддержка';

  @override
  String get settingsGroupNetwork => 'Сеть';

  @override
  String get settingsGroupPreferences => 'Предпочтения';

  @override
  String get settingsCategory => 'Раздел настроек';

  @override
  String helpFor(Object title) {
    return 'Справка: $title';
  }

  @override
  String get importingEllipsis => 'Импорт…';

  @override
  String get importAction => 'Импорт';

  @override
  String get importScanQr => 'Сканировать QR';

  @override
  String get importFromQrImage => 'Из изображения QR';

  @override
  String get importFromClipboard => 'Вставить из буфера обмена';

  @override
  String get importFromFile => 'Из файла';

  @override
  String get liveCameraPreview => 'Изображение с камеры';

  @override
  String get scanQrCode => 'Сканировать QR-код';

  @override
  String get cameraUnavailable =>
      'Камера недоступна. Проверьте разрешения камеры и закройте другие приложения, которые её используют.';

  @override
  String get remindersUnavailable =>
      'Напоминания о подписках недоступны. Проверьте разрешения на уведомления.';

  @override
  String get appPreferencesNotSaved =>
      'Не удалось сохранить настройки приложения.';

  @override
  String get appPreferencesNotLoaded =>
      'Не удалось загрузить настройки приложения.';

  @override
  String get openElarniLink => 'Открыть ссылку Elarni?';

  @override
  String get select => 'Выбрать';

  @override
  String daysLeft(int days) {
    String _temp0 = intl.Intl.pluralLogic(
      days,
      locale: localeName,
      other: 'Осталось $days дня',
      many: 'Осталось $days дней',
      few: 'Осталось $days дня',
      one: 'Остался $days день',
    );
    return '$_temp0';
  }

  @override
  String get gibibytes => 'ГБ';

  @override
  String get mebibytes => 'МБ';

  @override
  String get kibibytes => 'КБ';

  @override
  String bytesCount(String count) {
    return '$count Б';
  }

  @override
  String get settingsGeneral => 'Общие';

  @override
  String get settingsAppearance => 'Внешний вид';

  @override
  String get settingsConnection => 'Подключение';

  @override
  String get settingsAdvanced => 'Дополнительно';

  @override
  String get settingsServerTests => 'Проверка серверов';

  @override
  String get settingsBackupAndRepair => 'Резервная копия и исправление';

  @override
  String get settingsSystemInfo => 'О системе';

  @override
  String get settingsRouteTable => 'Таблица маршрутов';

  @override
  String get usageTime => 'Время';

  @override
  String get usageData => 'Трафик';

  @override
  String get desktopStatusNotUpdated =>
      'Не удалось обновить состояние приложения.';

  @override
  String get linkAsksConnect => 'Ссылка просит Elarni подключиться.';

  @override
  String get linkAsksDisconnect => 'Ссылка просит Elarni отключиться.';

  @override
  String get linkImportsRoutingProfile =>
      'Ссылка хочет импортировать профиль маршрутизации.';

  @override
  String get linkImportsClientProfile =>
      'Ссылка хочет импортировать профиль клиента.';

  @override
  String get disconnect => 'Отключить';

  @override
  String appRoutingUses(String engine) {
    return 'Маршрутизация приложений работает через $engine. Неуказанные приложения в режиме «Только выбранные» подключаются напрямую, а в режиме обхода идут по обычной маршрутизации. Трафик, который Elarni не может связать с приложением (WSL, виртуальные машины, контейнеры, рано закрытые соединения), может быть от выбранного приложения: в режиме «Только выбранные» он идёт по обычной маршрутизации. Добавьте в список «Неопознанный трафик», чтобы выбрать, куда он пойдёт.';
  }

  @override
  String get systemWideVpn => 'Системный VPN';

  @override
  String get connectionMode => 'Режим подключения';

  @override
  String get connectionModeHelp =>
      'Системный VPN подключает все приложения; разрешение администратора запрашивается при первом подключении VPN в этом сеансе приложения. Системный прокси направляет настройку прокси этого компьютера в Elarni без разрешения администратора; через Elarni идут только приложения, которые её учитывают, например браузеры; игры, звонки и другой UDP-трафик подключаются напрямую. Только локальный прокси открывает порты ниже для приложений, которые вы настроите сами.';

  @override
  String get connectionModeServiceHelp =>
      'Системный VPN подключает все приложения; разрешение администратора запрашивается при первом подключении VPN в этом сеансе приложения, если не включено «Подключаться без разрешения администратора». Системный прокси направляет настройку прокси этого компьютера в Elarni без разрешения администратора; через Elarni идут только приложения, которые её учитывают, например браузеры; игры, звонки и другой UDP-трафик подключаются напрямую. Только локальный прокси открывает порты ниже для приложений, которые вы настроите сами.';

  @override
  String get systemProxy => 'Системный прокси';

  @override
  String get localProxyOnly => 'Только локальный прокси';

  @override
  String get systemProxyMode => 'Режим системного прокси';

  @override
  String get systemProxyListeners =>
      'В режиме системного прокси приложения на этом компьютере используют HTTP-порт без входа.';

  @override
  String get updateDraft => 'Обновить черновик';

  @override
  String get loadProfile => 'Загрузить профиль';

  @override
  String perAppProfileLoaded(Object platform) {
    return 'Профиль $platform загружен. Проверьте приложения и нажмите «Сохранить изменения», чтобы применить.';
  }

  @override
  String get backToApps => 'Назад к приложениям';

  @override
  String get backToAddApps => 'Назад к добавлению приложений';

  @override
  String get routingProfileJson => 'JSON профиля маршрутизации';

  @override
  String get executableNamesOrPaths =>
      'Имена исполняемых файлов или полные пути';

  @override
  String loadRoutingProfileHelp(Object platform) {
    return 'Загрузите профиль маршрутизации $platform в этот черновик. «Сохранить изменения» применит его.';
  }

  @override
  String get executableRulesHelp =>
      'Одно имя или путь исполняемого файла на строку, до 256. Папка, оканчивающаяся на /, включает исполняемые файлы внутри неё.';

  @override
  String routingProfileContents(Object platform) {
    return 'Профили маршрутизации содержат только режим, правила исполняемых файлов и цели приложений, кроме серверов. Делитесь ими с другим устройством $platform; пути, возможно, придётся поправить.';
  }

  @override
  String get appRoutingNotFirewall =>
      'DNS и локальные SOCKS/HTTP-слушатели сохраняют свои правила. Маршрутизация приложений — не межсетевой экран и не kill switch.';

  @override
  String get macMatchingHelp =>
      'Выбор .app включает все исполняемые файлы внутри его пакета. Остальные имена и пути учитывают регистр.';

  @override
  String get windowsMatchingHelp =>
      'Windows сравнивает имена .exe и полные пути без учёта регистра. Вспомогательные исполняемые файлы выбирайте отдельно.';

  @override
  String get linuxMatchingHelp =>
      'Linux сравнивает имена и пути исполняемых файлов с учётом регистра. Вспомогательные процессы выбирайте отдельно.';

  @override
  String get pasteRoutingProfile => 'Вставить профиль маршрутизации';

  @override
  String get editExecutableRules => 'Изменить правила исполняемых файлов';

  @override
  String get howAppRoutingWorks => 'Как работает маршрутизация приложений';

  @override
  String get done => 'Готово';

  @override
  String get chooseAppFile => 'Выбрать файл приложения';

  @override
  String get copyRoutingProfile => 'Скопировать профиль маршрутизации';

  @override
  String perAppProfileCopied(Object platform) {
    return 'Профиль $platform скопирован вместе с именами и путями приложений.';
  }

  @override
  String get profileAndExecutableTools => 'Профиль и исполняемые файлы';

  @override
  String get noMatchingApps => 'Нет подходящих приложений.';

  @override
  String get noAppsFound =>
      'Приложения не найдены. Выберите файл приложения ниже.';

  @override
  String get loadingApps => 'Загрузка приложений…';

  @override
  String get installedAndRunningApps => 'Установленные и запущенные приложения';

  @override
  String get perAppGroupApps => 'Приложения';

  @override
  String get perAppGroupRunning => 'Запущенные';

  @override
  String get perAppGroupServices => 'Службы';

  @override
  String get refreshAppList => 'Обновить список приложений';

  @override
  String get searchApps => 'Поиск приложений';

  @override
  String get addApps => 'Добавить приложения';

  @override
  String get saveChanges => 'Сохранить изменения';

  @override
  String get networkRoutes => 'Сетевые маршруты';

  @override
  String get networkRoutesHelp =>
      'Какие адреса идут в VPN, для всех приложений. Профили маршрутизации и цели приложений действуют только на трафик, который идёт в VPN.';

  @override
  String networkRoutesInMode(String mode) {
    return 'Используются только в режиме подключения «$mode».';
  }

  @override
  String get routingStepApps => 'Приложения';

  @override
  String get routingStepRules => 'Правила';

  @override
  String get routingStepOther => 'Всё остальное';

  @override
  String get routingServerRules => 'По правилам конфигурации сервера';

  @override
  String get routingManagedSection =>
      'Скачиваемые списки — после правил выше, по порядку';

  @override
  String get networkRoutesAll => 'Все адреса идут в VPN.';

  @override
  String get networkRoutesAllAddresses => 'Все адреса';

  @override
  String get perAppAllFollowRules => 'Все приложения следуют правилам ниже.';

  @override
  String get routingByRules => 'По правилам';

  @override
  String get allOtherApps => 'Все остальные приложения';

  @override
  String routingForkOnly(int count, String apps) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'Дальше идут только $apps.',
      one: 'Дальше идёт только $apps.',
    );
    return '$_temp0';
  }

  @override
  String routingForkOnlyCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'Дальше идут только $count приложений из списка.',
      few: 'Дальше идут только $count приложения из списка.',
      one: 'Дальше идёт только $count приложение из списка.',
    );
    return '$_temp0';
  }

  @override
  String get routingForkOthersStop =>
      'Остальные приложения до правил не доходят.';

  @override
  String get routingForkNone =>
      'Дальше не идёт ни одно приложение: у каждого выбранного своя цель.';

  @override
  String routingForkExcept(String apps) {
    return 'Дальше идут все приложения, кроме $apps.';
  }

  @override
  String routingForkExceptCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'Дальше идут все приложения, кроме $count выбранных.',
      one: 'Дальше идут все приложения, кроме $count выбранного.',
    );
    return '$_temp0';
  }

  @override
  String get routingForkAll => 'Дальше идут все приложения.';

  @override
  String get routingNoServer =>
      'Выберите сервер, чтобы увидеть, какие правила он использует.';

  @override
  String get routingNoProfile =>
      'Нет профиля маршрутизации: весь трафик идёт на сервер, если в конфигурации самого сервера нет правил.';

  @override
  String routingProfileOff(String name) {
    return 'Профиль «$name» выключен, его правила не действуют.';
  }

  @override
  String routingForSubscription(String subscription) {
    return 'Для «$subscription»';
  }

  @override
  String get profileInUse => 'Используется';

  @override
  String profileUsedFor(String names) {
    return 'для $names';
  }

  @override
  String get profileNotUsed => 'нигде не используется';

  @override
  String get profileTurnedOff => 'выключен';

  @override
  String get turnOffProfile => 'Выключить профиль';

  @override
  String get turnOnProfile => 'Включить профиль';

  @override
  String get profileOff => 'Выключен';

  @override
  String profileRuleCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count правил',
      few: '$count правила',
      one: '$count правило',
      zero: 'без правил',
    );
    return '$_temp0';
  }

  @override
  String routingViewing(String viewed, String subscription, String active) {
    return 'Вы смотрите «$viewed». Для «$subscription» сейчас работает «$active».';
  }

  @override
  String routingViewingNone(String viewed, String subscription) {
    return 'Вы смотрите «$viewed». У «$subscription» сейчас нет своей маршрутизации.';
  }

  @override
  String routingUseFor(String subscription) {
    return 'Использовать для «$subscription»';
  }

  @override
  String routingStopUsingFor(String subscription) {
    return 'Не использовать для «$subscription»';
  }

  @override
  String routingViewingOff(String viewed, String subscription, String active) {
    return 'Вы смотрите «$viewed». Для «$subscription» выбран «$active», но он выключен.';
  }

  @override
  String routingTurnOnAndUseFor(String subscription) {
    return 'Включить и использовать для «$subscription»';
  }

  @override
  String get routingBackToCurrent => 'Вернуться к текущему';

  @override
  String get routingViewProfileHint =>
      'Выберите профиль, чтобы увидеть его правила';

  @override
  String get routingProfileEmpty =>
      'Правил нет: все соединения идут дальше, на шаг 4.';

  @override
  String routingMore(String first, int count) {
    return '$first и ещё $count';
  }

  @override
  String routingMoreApps(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'ещё $count приложений',
      few: 'ещё $count приложения',
      one: 'ещё $count приложение',
    );
    return '$_temp0';
  }

  @override
  String routingMoreHosts(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'ещё $count имён',
      few: 'ещё $count имени',
      one: 'ещё $count имя',
    );
    return '$_temp0';
  }

  @override
  String routingManagedList(String host) {
    return 'Список с $host';
  }

  @override
  String routingEntryCount(int count) {
    final intl.NumberFormat countNumberFormat =
        intl.NumberFormat.decimalPattern(localeName);
    final String countString = countNumberFormat.format(count);

    return '$countString';
  }

  @override
  String allTldSites(String tld) {
    return 'Все сайты .$tld';
  }

  @override
  String get routingDnsFromSettings => '1.1.1.1, выбран в Настройки → DNS.';

  @override
  String get routingDnsNoProfile => 'Из конфигурации сервера, иначе 1.1.1.1.';

  @override
  String get customDns => 'Свой DNS';

  @override
  String get customDnsHelp =>
      'Ваши DNS-серверы для всех серверов и профилей маршрутизации, пока выше выбран свой DNS. Профиль маршрутизации не нужен.';

  @override
  String get customDnsScope =>
      'Используется для всех серверов и профилей маршрутизации, пока в Настройки → DNS выбран свой DNS. Сохранение выбирает его; правила и назначения профилей не меняются.';

  @override
  String get customDnsNotSet => 'Ещё не настроен';

  @override
  String get setUp => 'Настроить';

  @override
  String get routingDnsCustom => 'Свой DNS, выбран в Настройки → DNS.';

  @override
  String get editProfileDns => 'Изменить DNS профиля';

  @override
  String routingProfilesCount(int count, int enabled) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count профилей',
      few: '$count профиля',
      one: '$count профиль',
    );
    return '$_temp0, включено: $enabled';
  }

  @override
  String get localNetwork => 'Локальная сеть';

  @override
  String routingListLabel(String name, String size) {
    return '$name · $size';
  }

  @override
  String get routingSitesKind => 'сайты';

  @override
  String get routingNetworksKind => 'сети';

  @override
  String routingSitesCount(int count, String formatted) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$formatted сайтов',
      few: '$formatted сайта',
      one: '$formatted сайт',
    );
    return '$_temp0';
  }

  @override
  String routingNetworksCount(int count, String formatted) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$formatted сетей',
      few: '$formatted сети',
      one: '$formatted сеть',
    );
    return '$_temp0';
  }

  @override
  String get backToRouting => 'Назад к маршрутизации';

  @override
  String get backToSettings => 'Назад к настройкам';

  @override
  String get perAppTargetsHelp =>
      'Каждое приложение может подключаться напрямую, идти по вашим правилам маршрутизации, быть заблокированным, использовать сервер из любой подписки или локальный SOCKS5- или HTTP-прокси, например ByeByeDPI. Только трафик VPN; правила DNS и локального прокси не меняются.';

  @override
  String get perAppRoutesNarrowed =>
      'Включённые или исключённые маршруты оставляют часть адресов вне VPN. «Блокировать», сервер и локальный прокси действуют только на трафик, который идёт через VPN. Если профиль маршрутизации использует Fake DNS, соединения по имени тоже идут через VPN.';

  @override
  String get targetDirect => 'Напрямую';

  @override
  String get targetFollowRouting => 'По правилам маршрутизации';

  @override
  String get otherApps => 'Другие приложения';

  @override
  String removeApp(Object name) {
    return 'Убрать $name';
  }

  @override
  String get details => 'Подробнее';

  @override
  String get executableRule => 'Правило исполняемого файла';

  @override
  String get appBundleIncludesHelpers =>
      'Пакет приложения · со вспомогательными';

  @override
  String get noAppsSelected =>
      'Приложения не выбраны. Добавьте приложения, чтобы создать правило маршрутизации.';

  @override
  String selectedAppsCount(int count) {
    return 'Выбранные приложения · $count';
  }

  @override
  String get perAppUnsaved => 'Не сохранено:';

  @override
  String get perAppNotSavedTag => 'Не сохранено';

  @override
  String get perAppInList => 'В списке';

  @override
  String get perAppWillBeRemoved => 'Будет удалено при сохранении';

  @override
  String get perAppRestore => 'Вернуть';

  @override
  String get perAppDiscardAll => 'Отменить всё';

  @override
  String get perAppSavedMark => '✓ Сохранено';

  @override
  String perAppSummaryMode(String mode) {
    return 'режим: $mode';
  }

  @override
  String perAppSummaryTarget(String apps) {
    return 'цель у $apps';
  }

  @override
  String perAppSummaryRule(String apps) {
    return 'правило у $apps';
  }

  @override
  String perAppSummaryMore(String names, int count) {
    return '$names и ещё $count';
  }

  @override
  String get perAppSummaryList => 'список приложений';

  @override
  String get perAppSaveReconnectsApps =>
      'При сохранении приложения, чей маршрут меняется, переподключатся. Остальные связь не потеряют.';

  @override
  String get perAppSaveRestarts =>
      'При сохранении подключение перезапустится на пару секунд, открытые соединения оборвутся.';

  @override
  String get perAppLeaveTitle => 'Сохранить изменения?';

  @override
  String get perAppLeaveStay => 'Остаться';

  @override
  String get perAppLeaveDiscard => 'Не сохранять';

  @override
  String networkRouteSummaryOn(String name) {
    return '$name → вкл.';
  }

  @override
  String networkRouteSummaryOff(String name) {
    return '$name → выкл.';
  }

  @override
  String get perAppOnlySelected => 'Только выбранные';

  @override
  String get perAppBypassSelected => 'Выбранные в обход';

  @override
  String get perAppRouting => 'Маршрутизация приложений';

  @override
  String get perAppOffHelp =>
      'Все приложения идут по вашим правилам маршрутизации. Выбор приложений сохранён.';

  @override
  String perAppNeedsVpnMode(String mode) {
    return 'Маршрутизация приложений работает только в режиме подключения «$mode». То, что вы зададите здесь, сохранится и начнёт действовать, когда вы переключитесь на этот режим.';
  }

  @override
  String get perAppNeedsXrayTun =>
      'Маршрутизация приложений работает только при включённом Xray TUN. То, что вы зададите здесь, сохранится и начнёт действовать, когда вы его включите.';

  @override
  String get perAppOnlyHelp =>
      'Выбранные приложения идут по вашим правилам маршрутизации, если вы не выбрали для них другую цель. Все остальные приложения подключаются напрямую.';

  @override
  String get perAppBypassHelp =>
      'Выбранные приложения подключаются напрямую, если вы не выбрали для них другую цель. Остальные приложения идут по вашим правилам маршрутизации.';

  @override
  String get macRulesCaseSensitive =>
      'Имена и пути учитывают регистр. Путь, оканчивающийся на /, включает исполняемые файлы в этой папке.';

  @override
  String get macBundleRuleHelp =>
      'Это правило включает все исполняемые файлы внутри пакета приложения.';

  @override
  String get windowsRulesCaseInsensitive =>
      'Имена и пути исполняемых файлов не учитывают регистр. Другие вспомогательные исполняемые файлы выбирайте отдельно.';

  @override
  String get linuxRulesCaseSensitive =>
      'Имена и пути учитывают регистр. Вспомогательные исполняемые файлы выбирайте отдельно.';

  @override
  String get appListUnavailable =>
      'Список приложений недоступен. Выберите файл приложения или измените правила исполняемых файлов.';

  @override
  String get localProxyEllipsis => 'Локальный прокси…';

  @override
  String get targetMissingServer => 'Сервер не найден';

  @override
  String targetServer(Object name) {
    return 'Сервер · $name';
  }

  @override
  String serverInSubscription(String name, String subscription) {
    return '$name ($subscription)';
  }

  @override
  String serverPlace(int place) {
    return '№ $place';
  }

  @override
  String targetLocalProxy(Object address) {
    return 'Локальный прокси · $address';
  }

  @override
  String get perAppOperationFailed =>
      'Операция не удалась. Попробуйте ещё раз; черновик сохранён.';

  @override
  String get perAppLauncherRule =>
      'Snap, Flatpak и скрипты-лаунчеры запускают другую программу, поэтому их правила ничего не находят. Выберите приложение в списке приложений; Snap-приложение или скрипт сначала запустите.';

  @override
  String get useProxy => 'Использовать прокси';

  @override
  String get proxyAddress => 'Адрес прокси';

  @override
  String get localProxyHelp =>
      'SOCKS5- или HTTP-прокси другого приложения, например ByeByeDPI.';

  @override
  String get localProxy => 'Локальный прокси';

  @override
  String perAppOtherPlatformProfile(Object profilePlatform, Object platform) {
    return 'Это профиль $profilePlatform. Импортируйте профиль $platform или выберите приложения на этом устройстве.';
  }

  @override
  String get perAppUnsupportedProfile =>
      'Неподдерживаемый профиль маршрутизации приложений.';

  @override
  String get perAppProfileTooLarge => 'Профиль больше 2 МБ.';

  @override
  String get perAppUnixPathsOnWindows =>
      'Пути исполняемых файлов macOS и Unix нельзя использовать в профиле Windows. Выберите приложения на этом компьютере.';

  @override
  String get perAppMacBundlesOnLinux =>
      'Пакеты приложений macOS нельзя использовать в профиле Linux. Выберите исполняемые файлы Linux.';

  @override
  String perAppWindowsPathsElsewhere(Object platform) {
    return 'Пути исполняемых файлов Windows нельзя использовать в профиле $platform. Выберите приложения на этом устройстве.';
  }

  @override
  String perAppLinuxRulesElsewhere(Object platform) {
    return 'Правила Flatpak и AppImage называют приложения Linux и не подходят для профиля $platform.';
  }

  @override
  String perAppServiceRulesElsewhere(Object platform) {
    return 'Правила служб называют службы Windows и не подходят для профиля $platform.';
  }

  @override
  String get perAppFlatpakRule =>
      'Приложение Flatpak: и другие его программы в песочнице';

  @override
  String get perAppAppImageRule => 'AppImage: программы из этого файла образа';

  @override
  String get perAppServiceRule =>
      'Служба Windows: и службы, которые работают в том же процессе';

  @override
  String get perAppKindService => 'Служба Windows';

  @override
  String get perAppIncludeChildren => 'Включать запущенные им программы';

  @override
  String get perAppIncludeChildrenHelp =>
      'Направляет и программы, которые запускает это приложение, и запущенные ими: вспомогательные процессы, обновления, инструменты командной строки. Программа, добавленная в список отдельно, сохраняет свою цель. Браузер, который запустит приложение, тоже попадёт под правило, а уже запущенный — нет.';

  @override
  String get perAppIncludeChildrenSubtitle =>
      'Помощники, программы обновления, консольные утилиты';

  @override
  String ruleOnPlatform(String platform) {
    return 'Правило в $platform';
  }

  @override
  String get perAppWithChildren => 'вместе с запущенными им программами';

  @override
  String get perAppPresets => 'Наборы';

  @override
  String get perAppPresetSteam => 'Steam и игры';

  @override
  String get perAppPresetBrowsers => 'Браузеры';

  @override
  String get perAppPresetAdded => 'Добавлено';

  @override
  String get perAppPresetNotFound => 'Не найдено';

  @override
  String get perAppPresetWithChildren => 'Вместе с запущенными им программами';

  @override
  String get perAppPresetsHelp =>
      'Набор предлагает приложения, найденные в списке приложений, каждое с правилом, которое дает этот компьютер. Если приложение не найдено, нажмите «Выбрать файл приложения».';

  @override
  String perAppAddPresetApps(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'Добавить $count приложения',
      many: 'Добавить $count приложений',
      few: 'Добавить $count приложения',
      one: 'Добавить $count приложение',
    );
    return '$_temp0';
  }

  @override
  String perAppConnectionStartedBy(String name) {
    return 'Запущено из $name';
  }

  @override
  String get perAppAndroidPackages =>
      'Используйте имена пакетов Android, например com.example.app. Выберите приложения на этом устройстве.';

  @override
  String get perAppInvalidProfile =>
      'Укажите поддерживаемый режим и до 256 имён или путей, каждое не длиннее 1024 байт и без управляющих символов, с целями только для указанных приложений. Активному режиму нужно хотя бы одно приложение.';

  @override
  String get perAppNeedsOneApp =>
      'Добавьте хотя бы одно приложение или выберите режим «Выкл.»';

  @override
  String perAppTooManyRules(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other:
          'В списке $count имени или пути, а предел — 256. Удалите часть, чтобы сохранить.',
      many:
          'В списке $count имён или путей, а предел — 256. Удалите часть, чтобы сохранить.',
      few:
          'В списке $count имени или пути, а предел — 256. Удалите часть, чтобы сохранить.',
      one:
          'В списке $count имя или путь, а предел — 256. Удалите часть, чтобы сохранить.',
    );
    return '$_temp0';
  }

  @override
  String perAppTargetOwnPort(String app) {
    return '$app: адрес прокси — собственный порт Elarni. Укажите порт другого приложения.';
  }

  @override
  String get perAppPickerRefused =>
      'Эти файлы не удалось добавить. Выбирайте до 256 файлов программ за раз, путь каждого — не длиннее 1024 байт.';

  @override
  String perAppNotSaved(String reason) {
    return 'Не сохранено. $reason Черновик остался.';
  }

  @override
  String get perAppUnsupportedPlatform => 'Неподдерживаемая платформа профиля.';

  @override
  String get targetBlock => 'Блокировать';

  @override
  String get validateAndSave => 'Проверить и сохранить';

  @override
  String get rulesTab => 'Правила';

  @override
  String get routingAndDns => 'Маршрутизация и DNS';

  @override
  String get reduceRoutingDataHelp =>
      'Применяется при обновлении данных маршрутизации. Сохраняет полные подходящие записи и оригиналы; при сбое используются полные файлы.';

  @override
  String get reduceRoutingDataSize => 'Уменьшать размер данных маршрутизации';

  @override
  String get resolveWhenNeeded => 'Разрешать при необходимости';

  @override
  String get resolveIfNoRuleMatches =>
      'Разрешать, если ни одно правило не подошло';

  @override
  String get keepDomainNames => 'Не разрешать домены';

  @override
  String get resolveDomainsForRouting => 'Разрешать домены для маршрутизации';

  @override
  String get ruleGroupOrder => 'Порядок групп правил';

  @override
  String get profileName => 'Название профиля';

  @override
  String get directDnsDomainsHint =>
      'Один домен, суффикс domain:, имя full: или тег geosite: на строку.';

  @override
  String get domainsUsingDirectDns => 'Домены с прямым DNS';

  @override
  String get explicitDomainRulesHelp =>
      'Подходящие домены используют прямой DNS, все остальные — удалённый. Если выключено, остаётся прежний порядок с запасным вариантом. Начальное подключение DoH идёт через выбранный прокси.';

  @override
  String get useExplicitDomainRules => 'Явные правила по доменам';

  @override
  String get chooseDnsByDomain => 'Выбор DNS по домену';

  @override
  String get resolverIp => 'IP-адрес резолвера';

  @override
  String get bootstrapIp => 'IP-адрес сервера DoH';

  @override
  String get resolverType => 'Тип резолвера';

  @override
  String get remoteDns => 'Удалённый DNS';

  @override
  String get directDns => 'Прямой DNS';

  @override
  String get keepDomainIdentityHelp =>
      'Использует Fake DNS. С обычным DNS правила по доменам зависят от поддерживаемого распознавания HTTP/TLS/QUIC; для зашифрованных имён и других протоколов могут понадобиться правила по IP.';

  @override
  String get keepDomainIdentity => 'Сохранять домены для маршрутизации';

  @override
  String get ipRulesHint =>
      'Один адрес IPv4/IPv6, CIDR или цель geoip: на строку.';

  @override
  String get ipAddressesAndNetworks => 'IP-адреса и сети';

  @override
  String get domainRulesHint =>
      'Один домен или цель full:, domain:, regexp: или geosite: на строку.';

  @override
  String get domains => 'Домены';

  @override
  String get addPreset => 'Добавить набор';

  @override
  String get russianSitesPresetHelp =>
      '.ru, .рф, .su и другие домены этих сервисов';

  @override
  String get russianSitesDirect => 'Российские сайты напрямую';

  @override
  String get connectDirectly => 'Подключаться напрямую';

  @override
  String get unmatchedTraffic => 'Остальной трафик';

  @override
  String get routingChangeFailed =>
      'Не удалось изменить маршрутизацию. Сохранён последний рабочий профиль.';

  @override
  String routingIpTargetsInvalid(String field) {
    return '$field: нужны IP-адреса, правильные CIDR или ссылки geoip:.';
  }

  @override
  String routingDnsNeedsResolver(String dns) {
    return '$dns: нужны тип резолвера и IP-адрес.';
  }

  @override
  String routingDnsNeedsHttpsUrl(String dns) {
    return '$dns: нужен адрес HTTPS без учётных данных и фрагмента.';
  }

  @override
  String get domesticDns => 'Прямой DNS';

  @override
  String get directRules => 'Правила «Напрямую»';

  @override
  String get proxyRules => 'Правила «Прокси»';

  @override
  String get blockRules => 'Правила «Блокировка»';

  @override
  String get ruleGroupBlock => 'Блокировка';

  @override
  String get ruleGroupDirect => 'Напрямую';

  @override
  String get ruleGroupProxy => 'Прокси';

  @override
  String get httpsUrl => 'Адрес HTTPS';

  @override
  String get routingProfilesNotLoaded =>
      'Не удалось загрузить профили маршрутизации.';

  @override
  String get connectionStoppedUnexpectedly =>
      'Подключение неожиданно прервалось. Переподключитесь, чтобы повторить.';

  @override
  String get connectionStoppedRepair =>
      'Подключение неожиданно прервалось. Переподключитесь, чтобы повторить; если сайты останутся недоступны, используйте «Исправить настройку VPN».';

  @override
  String get connectionStoppedProxyBlocked =>
      'Подключение неожиданно прервалось. «Kill switch» оставляет системный прокси на Elarni, поэтому приложения, которые им пользуются, остаются без связи, пока вы не переподключитесь. Чтобы снять блокировку, отключитесь.';

  @override
  String get connectionStoppedBlocked =>
      'Подключение неожиданно прервалось. «Kill switch» не пропускает трафик, пока вы не переподключитесь. Блокировку снимает отключение, выход из Elarni или «Исправить настройку VPN».';

  @override
  String get windowsDnsNotRestored =>
      'Отключено, но DNS в Windows пока не удалось восстановить. Если сайты останутся недоступны, используйте «Исправить настройку VPN».';

  @override
  String get systemProxyNotRestored =>
      'Не удалось восстановить настройку системного прокси. Проверьте её в сетевых настройках системы.';

  @override
  String systemProxyNotSet(Object port) {
    return 'Не удалось настроить системный прокси. Приложения по-прежнему могут использовать HTTP-прокси 127.0.0.1:$port.';
  }

  @override
  String otherVpnBlocked(String name) {
    return '«Kill switch» блокирует $name: пока Elarni подключён, через него ничего не проходит. Чтобы пользоваться обоими, выключите «Kill switch».';
  }

  @override
  String otherVpnFullTunnel(String name) {
    return '$name забирает весь трафик, и Elarni тоже. Два VPN не могут делать это одновременно: сайты или сеть $name могут перестать открываться. Оставьте $name только его собственную сеть или отключите один из двух.';
  }

  @override
  String get systemProxyChanged =>
      'Другая программа изменила системный прокси. Elarni настроил его снова.';

  @override
  String get systemProxyTaken =>
      'Другая программа раз за разом меняет системный прокси, поэтому Elarni оставил его ей. Приложения, которые его учитывают, могут работать в обход VPN. Включите «Системный VPN» или остановите другую программу.';

  @override
  String get scheduledRefreshFailed =>
      'Не удалось выполнить плановое обновление подписки или маршрутизации.';

  @override
  String get scheduledRefreshNeedsReview =>
      'Подписка не обновилась: сеть ответила не так, как ожидалось. Elarni попробует снова через два часа; чтобы проверить её сейчас, откройте «Подписки».';

  @override
  String get perAppTargetGoneKept =>
      'Сервер, через который направлено приложение, пропал из подписки. Подключение работает с прежними настройками; выберите для этого приложения другой сервер в «Маршрутизации приложений».';

  @override
  String get perAppTargetGone =>
      'Сервер, через который направлено приложение, пропал из подписки. Выберите для этого приложения другой сервер в «Маршрутизации приложений».';

  @override
  String get perAppTargetChainedKept =>
      'Сервер, через который направлено приложение, теперь подключается через другой сервер и не может быть целью приложения. Подключение работает с прежними настройками; выберите для этого приложения другой сервер в «Маршрутизации приложений».';

  @override
  String perAppTargetChainedKeptNamed(String apps) {
    return '$apps в «Маршрутизации приложений»: сервер теперь подключается через другой сервер и не может быть целью приложения. Подключение работает с прежними настройками; выберите другой сервер в «Маршрутизации приложений».';
  }

  @override
  String get perAppTargetChained =>
      'Сервер, через который направлено приложение, теперь подключается через другой сервер и не может быть целью приложения. Выберите для этого приложения другой сервер в «Маршрутизации приложений».';

  @override
  String perAppTargetChainedNamed(String apps) {
    return '$apps в «Маршрутизации приложений»: сервер теперь подключается через другой сервер и не может быть целью приложения. Выберите другой сервер в «Маршрутизации приложений».';
  }

  @override
  String get perAppTargetUnresolved =>
      'Не удалось найти по адресу сервер, через который направлено приложение. У этого приложения нет сети, пока вы не переподключитесь или не выберете для него другой сервер в «Маршрутизации приложений».';

  @override
  String get selectedServerReplaced =>
      'Выбранного сервера больше нет в его подписке. Elarni выбрал другой сервер.';

  @override
  String get managedListMissing =>
      'Список доменов профиля маршрутизации ещё не загружен, поэтому его правила не действуют. Elarni загрузит его теперь, когда подключение установлено.';

  @override
  String get groupSelectionFailed =>
      'Не удалось выбрать сервер в группе. Восстановлен сохранённый выбор.';

  @override
  String get serverIpPreferenceNotApplied =>
      'Не удалось применить настройку IP сервера.';

  @override
  String get telegramNotOpened =>
      'Не удалось открыть Telegram. Проверьте, что он установлен.';

  @override
  String get couldNotImport =>
      'Не удалось импортировать. Используйте ссылку подписки, конфигурацию клиента или профиль маршрутизации.';

  @override
  String get selectServerFirstRoutingLink =>
      'Сначала выберите сервер. Эта ссылка маршрутизации включает свой профиль для подписки выбранного сервера.';

  @override
  String get clientLinksNotHandled =>
      'Не удалось обработать одну или несколько клиентских ссылок.';

  @override
  String get clientLinkNotImported =>
      'Не удалось импортировать клиентскую ссылку.';

  @override
  String get unsupportedProfileTryJson =>
      'Этот профиль использует неподдерживаемые настройки. Попробуйте формат Xray JSON от провайдера.';

  @override
  String get unencryptedServer =>
      'У этого сервера нет шифрования: ни TLS, ни REALITY, ни шифрования VLESS. Elarni принимает такой сервер только в частной сети.';

  @override
  String get subscriptionAddedFirstDownloadFailed =>
      'Подписка добавлена, но первая загрузка не удалась. Обновите, чтобы повторить.';

  @override
  String get subscriptionAddedUnencrypted =>
      'Подписка добавлена, но у её серверов нет шифрования: ни TLS, ни REALITY, ни шифрования VLESS. Elarni принимает такой сервер только в частной сети. Попросите у провайдера сервер с шифрованием.';

  @override
  String get subscriptionAddedUnreadable =>
      'Подписка добавлена, но Elarni не может прочитать ответ провайдера: его формат или одна из настроек не поддерживается. Попробуйте ссылку Xray JSON от провайдера или спросите провайдера.';

  @override
  String get importFileTooLarge =>
      'Файл больше, чем Elarni может импортировать.';

  @override
  String get noQrCodeInImage => 'На этом изображении не найден QR-код.';

  @override
  String get clipboardEmpty =>
      'Буфер обмена пуст. Сначала скопируйте ссылку или конфигурацию.';

  @override
  String get downloadPageNotOpened => 'Не удалось открыть страницу загрузки.';

  @override
  String get providerLinkNotOpened => 'Не удалось открыть ссылку провайдера.';

  @override
  String get continueAction => 'Продолжить';

  @override
  String get approveUnsafeSubscription => 'Одобрить небезопасную подписку?';

  @override
  String get contactProvider => 'Связаться с провайдером';

  @override
  String get vpnSetupNotRepaired => 'Не удалось исправить настройку VPN.';

  @override
  String get vpnSetupReset =>
      'Настройка VPN сброшена. Подключитесь, чтобы попробовать снова.';

  @override
  String get repair => 'Исправить';

  @override
  String get repairVpnMacBody =>
      'Останавливает подключение и удаляет сохранённую настройку VPN в macOS. «Подключить» создаст её заново с выбранным сервером и настройками.';

  @override
  String get repairVpnDesktopBody =>
      'Останавливает подключение и закрывает вспомогательный процесс туннеля. В Windows также снимает блокировку DNS, оставленную неожиданно остановившимся помощником, — для этого нужны права администратора. Следующее подключение VPN запустит новый помощник и тоже может их запросить.';

  @override
  String get repairVpnSetupQuestion => 'Исправить настройку VPN?';

  @override
  String get favoriteNotSaved =>
      'Не удалось сохранить избранное. Попробуйте ещё раз.';

  @override
  String get subscriptionsNotLoaded => 'Не удалось загрузить подписки.';

  @override
  String get hideVpnIconBody =>
      'Это меняет исключённые сетевые маршруты, а не только скрывает значок.';

  @override
  String get hideVpnIconQuestion => 'Скрыть значок VPN?';

  @override
  String settingNotApplied(Object details) {
    return 'Не удалось применить настройку. $details';
  }

  @override
  String get settingNotAppliedCheck =>
      'Не удалось применить настройку. Проверьте текущие настройки и состояние туннеля перед повторным подключением.';

  @override
  String get settingsReloaded =>
      'Настройки перезагружены. Повторите изменение.';

  @override
  String get settingsReloadedSaveAgain =>
      'Настройки перезагружены. Сохраните ещё раз.';

  @override
  String get pingFailedForNode => 'Проверка этого сервера не удалась.';

  @override
  String get pingIcmpRestoreFailed =>
      'ICMP завершён, но прежнее подключение туннеля восстановить не удалось.';

  @override
  String get pingIcmpNoReplyRestored =>
      'Нет ответа ICMP. Прежнее подключение туннеля восстановлено.';

  @override
  String get pingIcmpUnavailable =>
      'ICMP недоступен, пока подключён системный VPN. Используйте проверку TCP или HTTP.';

  @override
  String get pingDirectTcpUnsupported =>
      'Пропущено: транспорт этого сервера не поддерживает прямой TCP. Используйте проверку через прокси.';

  @override
  String get pingNeedsDisconnect =>
      'Пропущено: при подключении эта проверка не доходит до сервера. Отключитесь, чтобы проверить его.';

  @override
  String get routeTableUnreadable =>
      'Не удалось прочитать текущую таблицу маршрутов.';

  @override
  String get systemInfoUnavailable => 'Сведения о системе недоступны.';

  @override
  String get systemSettingsNotLoaded =>
      'Не удалось загрузить системные настройки.';

  @override
  String get allowWithoutLogin => 'Разрешить без логина';

  @override
  String allowWithoutLoginBody(Object ports) {
    return 'В режиме локального прокси любая программа на этом устройстве, включая вредоносные и программы других пользователей, сможет отправлять трафик через ваш сервер на $ports. Доступ из локальной сети выключится.';
  }

  @override
  String get allowAppsWithoutLogin => 'Разрешить приложениям без логина?';

  @override
  String portSingle(Object port) {
    return 'порту $port';
  }

  @override
  String portsPair(Object socks, Object http) {
    return 'портах $socks и $http';
  }

  @override
  String get tunnelSettingsNotLoaded =>
      'Не удалось загрузить настройки туннеля.';

  @override
  String get chooseWritableLocation =>
      'Выберите доступное для записи место и повторите попытку.';

  @override
  String get diagnosticsNotSaved => 'Не удалось сохранить диагностику.';

  @override
  String pingTested(int tested, int total) {
    return 'Проверено серверов: $tested из $total.';
  }

  @override
  String pingSkippedIncompatible(int count) {
    return 'Пропущено $count: не подходят для этого способа проверки.';
  }

  @override
  String pingSkippedWhileConnected(int count) {
    return 'Пропущено $count: отключитесь, чтобы проверить их.';
  }

  @override
  String get refreshFailedSentence => 'Обновление не удалось.';

  @override
  String get lastWorkingServersKept => 'Последние рабочие серверы сохранены.';

  @override
  String get catalogLimit =>
      'Elarni хранит до 1024 подписок и 256 профилей маршрутизации. Удалите лишние и повторите попытку.';

  @override
  String get dismissMessage => 'Закрыть сообщение';

  @override
  String get addSubscriptionToStart =>
      'Добавьте подписку или импортируйте профиль, чтобы начать.';

  @override
  String get noSubscriptionsYet => 'Подписок пока нет';

  @override
  String get refreshProfiles => 'Обновить профили';

  @override
  String get routeTableHelp => 'Текущие числовые маршруты IPv4 и IPv6.';

  @override
  String get serverList => 'Список серверов';

  @override
  String get runTestsThere => 'Проверки запускаются там';

  @override
  String get expectedBodyHelp =>
      'Точный текст; оставьте пустым для HTTP 204 или HEAD.';

  @override
  String get expectedResponseBody => 'Ожидаемое тело ответа';

  @override
  String get testUrl => 'Адрес для проверки';

  @override
  String get httpRequest => 'HTTP-запрос';

  @override
  String secondsTimeout(Object seconds) {
    return '$seconds с';
  }

  @override
  String get timeout => 'Тайм-аут';

  @override
  String get testMode => 'Режим проверки';

  @override
  String get httpMethod => 'Метод HTTP';

  @override
  String get testType => 'Тип проверки';

  @override
  String get refreshingEllipsis => 'Обновление…';

  @override
  String get refresh => 'Обновить';

  @override
  String get exportDiagnostics => 'Экспорт диагностики';

  @override
  String get troubleshootConnection => 'Диагностика подключения';

  @override
  String get versions => 'Версии';

  @override
  String xrayCoreVersion(Object version) {
    return 'Ядро Xray $version';
  }

  @override
  String get unavailable => 'Недоступно';

  @override
  String get physicalMemory => 'Физическая память';

  @override
  String get activeCpus => 'Активные процессоры';

  @override
  String get cpuCount => 'Число процессоров';

  @override
  String get appArchitecture => 'Архитектура приложения';

  @override
  String get operatingSystem => 'Операционная система';

  @override
  String get repairVpnSetup => 'Исправить настройку VPN';

  @override
  String get reviewRepair => 'Исправить…';

  @override
  String get connectionRepair => 'Исправление подключения';

  @override
  String get restoreBackupHelp =>
      'Отключитесь, прежде чем заменять сохранённые профили и маршрутизацию.';

  @override
  String get restoreBackup => 'Восстановить копию';

  @override
  String get restore => 'Восстановить';

  @override
  String get createEncryptedBackup => 'Создать зашифрованную копию';

  @override
  String get export => 'Экспорт';

  @override
  String get backups => 'Резервные копии';

  @override
  String get showMonitoringOnMain => 'Показывать мониторинг на главном экране';

  @override
  String get monitoring => 'Мониторинг';

  @override
  String get enableSniffing => 'Включить сниффинг';

  @override
  String get udpMaxConnections => 'Максимум UDP-соединений';

  @override
  String get tcpMaxConnections => 'Максимум TCP-соединений';

  @override
  String get connectionIdleTimeout => 'Тайм-аут простоя соединения (секунды)';

  @override
  String get xrayMemoryLimit => 'Лимит памяти Xray (МБ)';

  @override
  String get resources => 'Ресурсы';

  @override
  String get defaultMuxHelp =>
      'Импортированные настройки mux важнее. Эта настройка действует только для VLESS и не включает mux для Hysteria.';

  @override
  String get enableDefaultVlessMux => 'Включить mux для VLESS по умолчанию';

  @override
  String get tlsFingerprint => 'Отпечаток TLS';

  @override
  String get tlsFingerprintHelp =>
      'На какой браузер похоже подключение к серверу. «Как у сервера» берёт отпечаток из ссылки сервера, а если его там нет — Chrome. Выберите другой, если сеть блокирует этот. Действует для серверов с TLS и Reality поверх TCP; у Hysteria2, TUIC, ShadowQUIC и WireGuard такого отпечатка нет.';

  @override
  String get tlsFingerprintServer => 'Как у сервера';

  @override
  String get tlsFingerprintRandom => 'Случайный браузер';

  @override
  String get tlsFingerprintRandomized => 'Случайный набор';

  @override
  String fragmentationSummary(Object packets, Object length, Object interval) {
    return '$packets · $length байт · $interval мс';
  }

  @override
  String get fragmentationOptions => 'Параметры фрагментации';

  @override
  String get edit => 'Изменить';

  @override
  String get fragmentationHelp =>
      'VLESS поверх TCP или XHTTP с TLS или Reality. XHTTP поверх HTTP/3 и существующие цепочки dialer не поддерживаются. Серверы, которые не могут её использовать, подключаются без неё.';

  @override
  String get enableFragmentation => 'Включить фрагментацию';

  @override
  String get transport => 'Транспорт';

  @override
  String get resolveServerHelp =>
      'Фиксирует IP-адреса серверов до переподключения, сохраняя имена TLS и заголовки транспорта.';

  @override
  String get resolveServerBeforeConnecting =>
      'Разрешать адрес сервера перед подключением';

  @override
  String get noEnabledRoutingProfiles =>
      'Нет включённых профилей маршрутизации. Включите профиль в разделе «Маршрутизация».';

  @override
  String get editDns => 'Изменить DNS';

  @override
  String get routingProfiles => 'Профили маршрутизации';

  @override
  String get routingProfile => 'Профиль маршрутизации';

  @override
  String get providerProfile => 'Профиль провайдера';

  @override
  String get dnsSettingsHelp => 'Выберите, какой профиль задаёт настройки DNS.';

  @override
  String get dnsSettings => 'Настройки DNS';

  @override
  String get allowLanHelp =>
      'Требует аутентификации. Используйте доверенную локальную сеть: аутентификация SOCKS5 и HTTP не шифрует соединение клиента.';

  @override
  String get allowLan => 'Разрешить подключения из локальной сети (IPv4)';

  @override
  String get requireProxyAuthHelp =>
      'Оба слушателя используют сохранённые учётные данные. Отключение аутентификации отключает и доступ из локальной сети.';

  @override
  String get requireProxyAuth => 'Требовать аутентификацию SOCKS5 и HTTP';

  @override
  String get allowAppsWithoutLoginHelp =>
      'В режиме локального прокси любая программа на этом устройстве сможет использовать ваш прокси и ваш сервер. При включённом VPN слушателям всё равно нужен логин. Также отключает доступ из локальной сети.';

  @override
  String get allowAppsWithoutLoginToggle => 'Разрешить приложениям без логина';

  @override
  String get set => 'Задать';

  @override
  String get hide => 'Скрыть';

  @override
  String get show => 'Показать';

  @override
  String get notConfigured => 'Не настроено';

  @override
  String get proxyLoginHelp =>
      'Приложения, использующие SOCKS5- или HTTP-прокси, входят с этим именем пользователя и паролем.';

  @override
  String get proxyLogin => 'Логин прокси';

  @override
  String get listenersHelp =>
      'Слушатели работают, пока туннель активен на любом бэкенде. При включённом VPN они всегда требуют логин: ваши сохранённые учётные данные, если аутентификация включена, иначе случайные для каждого подключения, чтобы другие приложения не могли ими пользоваться.';

  @override
  String get socksAndHttpPorts => 'Порты SOCKS5 и HTTP';

  @override
  String get httpInbound => 'HTTP-вход';

  @override
  String get useAppDefault => 'Как в приложении';

  @override
  String get serverIpType => 'Тип IP сервера';

  @override
  String get shareLinkServers => 'Серверы из ссылок';

  @override
  String get defaultIpTypeHelp => 'Для серверов без своей настройки.';

  @override
  String get defaultIpType => 'Тип IP по умолчанию';

  @override
  String get serverAddressing => 'Адресация серверов';

  @override
  String get killSwitchMacHelp =>
      'macOS держит трафик внутри туннеля, в том числе во время переподключения. Исключения маршрутов не действуют, а устройства в локальной сети (принтеры, AirPlay, общие папки) могут не находиться или быть недоступны. Начиная с macOS 13.3 сама macOS оставляет вне туннеля push-уведомления и iMessage. Правила «Напрямую» и DNS, к которому обращаются напрямую, не работают: macOS их блокирует.';

  @override
  String get killSwitchDesktopHelp =>
      'Если VPN неожиданно остановится, ничего не уйдёт с этого устройства мимо него, пока вы не переподключитесь или не используете «Исправить настройку VPN». Отключение снимает блокировку. В режиме «Системный прокси» системный прокси остаётся на Elarni: приложения, которые им пользуются, остаются без связи, пока вы не переподключитесь или не отключитесь, а приложения, которые его не используют, не защищены. Недоступно в режиме «Только локальный прокси»; нельзя совмещать с «Принудительными маршрутами туннеля».';

  @override
  String get killSwitch => 'Kill switch';

  @override
  String get killSwitchOff => 'Выкл';

  @override
  String get killSwitchStandard => 'Стандартный';

  @override
  String get killSwitchStrict => 'Строгий';

  @override
  String get killSwitchOffLine => 'При сбое VPN трафик идёт мимо туннеля.';

  @override
  String get killSwitchStandardLine =>
      'При сбое трафик по маршрутам туннеля блокируется. Правила «Напрямую» работают.';

  @override
  String get killSwitchStrictLine =>
      'Система направляет в туннель все соединения. Исключения маршрутов не действуют.';

  @override
  String get killSwitchOffHelp =>
      'После сбоя Elarni может остановить и перезапустить туннель; в это время трафик может уходить мимо него.';

  @override
  String get killSwitchStandardHelp =>
      'Если туннель даёт сбой, его маршруты остаются на месте, а Elarni не останавливает его сам, поэтому трафик по этим маршрутам блокируется, а не уходит мимо туннеля, и система снова запускает туннель, если он пропал. Правила «Напрямую» продолжают работать. Не защищено: трафик вне маршрутов туннеля (ваши исключения маршрутов, адрес самого VPN-сервера, приложения, привязанные к сетевому интерфейсу); переподключение, которое вы начинаете сами (смена сервера, изменение настроек, «Переподключить»); время до первого запуска туннеля, после неудачного запуска или при включённом «Отключаться в режиме сна».';

  @override
  String get strictDirectWarningTitle =>
      'В строгом режиме macOS блокирует соединения «Напрямую»';

  @override
  String strictDirectWarningBody(String sources) {
    return 'Сейчас напрямую идут: $sources. Стандартный режим снимает системную блокировку, а правила «Напрямую» продолжают работать.';
  }

  @override
  String get directSourceRules => 'правила маршрутизации';

  @override
  String get directSourceDefaultRoute => 'маршрут по умолчанию';

  @override
  String get directSourcePerApp => 'правила для приложений';

  @override
  String get directSourceProfileOwn => 'собственные правила профиля провайдера';

  @override
  String directSourcePossibly(String source) {
    return '$source (возможно)';
  }

  @override
  String get switchToStandard => 'Перейти на «Стандартный»';

  @override
  String get trafficInRoutesBlockedUntilReconnect =>
      'Трафик по маршрутам туннеля заблокирован до переподключения';

  @override
  String get connectWithoutAdminApprovalHelp =>
      'Служба Elarni VPN запускает помощник VPN для этой учётной записи Windows, поэтому подключение не требует разрешения. Включение и выключение один раз запросят разрешение.';

  @override
  String get connectWithoutAdminApproval =>
      'Подключаться без разрешения администратора';

  @override
  String get connectWithoutAdminApprovalLinuxHelp =>
      'Системная служба запускает помощник VPN для этой учётной записи, поэтому подключение не спрашивает пароль. Включение и выключение один раз запросят разрешение.';

  @override
  String get accentColor => 'Цвет акцента';

  @override
  String get accentEvergreen => 'Вечнозелёный';

  @override
  String get accentBlue => 'Синий';

  @override
  String get accentTeal => 'Бирюзовый';

  @override
  String get accentPurple => 'Фиолетовый';

  @override
  String get accentOrange => 'Оранжевый';

  @override
  String get name => 'Название';

  @override
  String get dark => 'Тёмная';

  @override
  String get light => 'Светлая';

  @override
  String get followSystem => 'Как в системе';

  @override
  String get theme => 'Тема';

  @override
  String get language => 'Язык';

  @override
  String get languageName => 'Русский';

  @override
  String get feedUnreadable => 'Не удалось прочитать источник.';

  @override
  String get upToDate => 'Установлена последняя версия';

  @override
  String updateAvailable(Object version) {
    return 'Доступна версия Elarni $version';
  }

  @override
  String updateReady(String version) {
    return 'Elarni $version готова к установке';
  }

  @override
  String get updateInstall => 'Установить';

  @override
  String get updateDownloading => 'Обновление загружается…';

  @override
  String updateInstalling(String version) {
    return 'Устанавливается Elarni $version…';
  }

  @override
  String updateInstalled(String version) {
    return 'Elarni $version установлена';
  }

  @override
  String get updateRestartToUse =>
      'Перезапустите Elarni, чтобы перейти на неё.';

  @override
  String get updateRestart => 'Перезапустить';

  @override
  String get updateReconnects => 'После обновления VPN подключится снова.';

  @override
  String updateFailed(String version) {
    return 'Не удалось установить Elarni $version. Скачайте её со страницы выпуска.';
  }

  @override
  String get autoUpdate => 'Устанавливать обновления автоматически';

  @override
  String get autoUpdateHelp =>
      'Elarni загружает новую версию в фоне и проверяет её подпись. Сама она устанавливается, только когда не нужно ничего подтверждать и VPN выключен; иначе на главной появится кнопка «Установить».';

  @override
  String get updateFeedHelp =>
      'Elarni раз в день читает этот адрес и показывает на главной уведомление, если там указана более новая версия. Сама устанавливается только версия, подписанная ключом выпусков Elarni. Используйте JSON-файл с \"version\" и \"url\" или адрес API GitHub releases/latest; только https.';

  @override
  String get updateFeed => 'Источник обновлений';

  @override
  String get updates => 'Обновления';

  @override
  String get favoritesFirst => 'Сначала избранные';

  @override
  String get alphabetical => 'По алфавиту';

  @override
  String get providerOrder => 'Как у провайдера';

  @override
  String get serverOrder => 'Порядок серверов';

  @override
  String get subscriptionExpiryRemindersHelp =>
      'Раз в день, пока Elarni работает, если подписка заканчивается в ближайшие три дня.';

  @override
  String get subscriptionExpiryReminders => 'Напоминания об окончании подписок';

  @override
  String get subscriptionAutoUpdateHelp =>
      'Обновляет все подписки, пока Elarni работает. По умолчанию: 4 часа.';

  @override
  String get subscriptionAutoUpdateHours => 'Автообновление подписок (часы)';

  @override
  String get macDisconnectsWhenSleeping => 'macOS отключает VPN во время сна.';

  @override
  String disconnectsWhenSleeps(Object platform) {
    return 'Отключается, когда $platform засыпает.';
  }

  @override
  String get disconnectOnSleep => 'Отключаться в режиме сна';

  @override
  String get loginStateUnavailable => 'Состояние регистрации недоступно.';

  @override
  String get loginApprovalRequired =>
      'Нужно разрешение в настройках «Объекты входа» macOS.';

  @override
  String get launchAtLogin => 'Запускать при входе в систему';

  @override
  String get startHiddenInTray => 'Запускать свёрнутым в трей';

  @override
  String get showMenuBarIcon => 'Значок в строке меню';

  @override
  String get showMenuBarIconHelp =>
      'Значок можно убрать и перетаскиванием из строки меню с зажатой клавишей Command (⌘). Включите, чтобы вернуть его.';

  @override
  String get hideDockWhenClosed => 'Убирать из Dock при закрытии окна';

  @override
  String get hideDockWhenClosedHelp =>
      'Elarni продолжает работать в строке меню и возвращается в Dock, когда окно открывается. Если значок в строке меню тоже выключен, откройте Elarni снова из папки «Программы» или через Spotlight.';

  @override
  String get startHiddenInMenuBar => 'Запускать свёрнутым в строку меню';

  @override
  String get windowsWifiLocationHelp =>
      'Windows скрывает от Elarni имя сети Wi-Fi. Включите «Службы определения местоположения» и «Разрешить классическим приложениям доступ к расположению» в «Параметры › Конфиденциальность и защита › Расположение». До тех пор любая сеть Wi-Fi считается недоверенной.';

  @override
  String get linuxWifiNameHelp =>
      'Elarni не может прочитать имя сети Wi-Fi в этой системе: для этого нужен nmcli из NetworkManager или iw. До тех пор любая сеть Wi-Fi считается недоверенной.';

  @override
  String get noTrustedWifi => 'Нет. Подключение в любой сети Wi-Fi.';

  @override
  String get trustedWifiNetworks => 'Доверенные сети Wi-Fi';

  @override
  String get untrustedWifiMacHelp =>
      'Подключение к сети Wi-Fi не из списка доверенных включает VPN, даже если вы ещё не нажали «Подключить». Доверенные и проводные сети оставляют VPN как есть. «Отключить» приостанавливает это до следующего «Подключить».';

  @override
  String get untrustedWifiDesktopHelp =>
      'Подключение к сети Wi-Fi не из списка доверенных включает VPN. Доверенные сети, проводные и мобильные подключения, а также остановленное вами подключение остаются как есть до следующей сети.';

  @override
  String get connectOnUntrustedWifi =>
      'Подключаться в недоверенных сетях Wi-Fi';

  @override
  String get onDemandMacHelp =>
      '«По требованию» управляет автоматическим подключением, когда сеть снова доступна.';

  @override
  String get onDemand => 'По требованию';

  @override
  String get recoveryBackupsSummary => 'Только разрешённые резервные серверы.';

  @override
  String get recoveryFixedSummary =>
      'Переподключение только к выбранному серверу.';

  @override
  String get recoveryOffSummary => 'Выключено. Выбор сервера сохраняется.';

  @override
  String get none => 'Нет';

  @override
  String get excludedRoutes => 'Исключённые маршруты';

  @override
  String get includedRoutes => 'Включённые маршруты';

  @override
  String get compatibilityRouteExclusionsHelp =>
      'Добавляет исключения маршрутов, которые использует обходной способ скрытия значка. Скрытие значка VPN не проверено.';

  @override
  String get compatibilityRouteExclusions => 'Совместимые исключения маршрутов';

  @override
  String get includeAllNetworksHelp =>
      'Маршруты VPN действуют в режиме системного VPN. «Включать все сети» захватывает оба семейства IP и учитывает ваши исключения.';

  @override
  String get includeAllNetworks => 'Включать все сети';

  @override
  String get enforceRoutesMacHelp =>
      'Принудительности нужны конкретные включённые маршруты; маршруты по умолчанию, такие как 0.0.0.0/0 и ::/0, не поддерживаются. Для полного туннеля выключите принудительность и включите «Kill switch» в настройках подключения. Включённый маршрут, в который попадает ваша локальная сеть, уводит в туннель и её устройства.';

  @override
  String get enforceRoutesDesktopHelp =>
      'Маршруты VPN действуют в режиме системного VPN. Принудительность не даёт трафику обойти туннель по указанным включённым маршрутам, пока подключение активно.';

  @override
  String get enforceTunnelRoutes => 'Принудительные маршруты туннеля';

  @override
  String get memoryLimitAutomatic => 'автоматически';

  @override
  String megabytesValue(String value) {
    return '$value МБ';
  }

  @override
  String gigabytesValue(String value) {
    return '$value ГБ';
  }

  @override
  String extensionMemory(String value) {
    return 'RSS расширения: $value МБ';
  }

  @override
  String xrayHeap(String heap, String limit) {
    return 'Куча Xray: $heap МБ / $limit';
  }

  @override
  String get softLimit => '(мягкий лимит)';

  @override
  String sessionsSummary(Object tcp, Object udp) {
    return 'Сессии: $tcp TCP / $udp UDP';
  }

  @override
  String trafficSummary(Object up, Object down) {
    return 'Трафик, байт: $up отправлено / $down получено';
  }

  @override
  String packetsSummary(Object incoming, Object outgoing) {
    return 'Пакеты: $incoming входящих / $outgoing исходящих';
  }

  @override
  String listenersSummary(String scope, Object socks, String http) {
    return 'Настроено ($scope): SOCKS5 $socks; HTTP $http.';
  }

  @override
  String get listenLan => 'локальная сеть IPv4';

  @override
  String get listenLoopback => 'только это устройство';

  @override
  String get httpOff => 'выкл.';

  @override
  String get testModeDouble => 'Двойной';

  @override
  String get testModeDefault => 'Обычный';

  @override
  String get proxyHead => 'HEAD через прокси';

  @override
  String get proxyGet => 'GET через прокси';

  @override
  String get directIcmp => 'Прямой ICMP';

  @override
  String get directTcp => 'Прямой TCP';

  @override
  String get testThroughProxy => 'Через прокси';

  @override
  String get automatic => 'Автоматически';

  @override
  String get useProfile => 'Как в профиле';

  @override
  String get loginServiceNotFound =>
      'macOS не нашла это приложение как службу входа.';

  @override
  String get loginNotRegistered => 'Не зарегистрировано.';

  @override
  String get loginRegistered => 'Зарегистрировано для вашей учётной записи.';

  @override
  String get searchServers => 'Поиск серверов';

  @override
  String get filterByCountry => 'По странам';

  @override
  String get filterFavorites => 'Избранные';

  @override
  String get filterAll => 'Все';

  @override
  String get servers => 'Серверы';

  @override
  String get showAgain => 'Показать снова';

  @override
  String hiddenServersCount(int count) {
    return 'Скрытые серверы · $count';
  }

  @override
  String get noMatchingServers => 'Нет подходящих серверов';

  @override
  String get searchSettings => 'Поиск настроек';

  @override
  String get noMatchingSettings => 'Нет подходящих настроек';

  @override
  String get selectServers => 'Выбрать серверы';

  @override
  String get testAll => 'Проверить все';

  @override
  String get serverColumn => 'Сервер';

  @override
  String get latencyColumn => 'Задержка';

  @override
  String subscriptionCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count подписки',
      many: '$count подписок',
      few: '$count подписки',
      one: '$count подписка',
    );
    return '$_temp0';
  }

  @override
  String get noServersInSubscription => 'В этой подписке нет серверов';

  @override
  String get delete => 'Удалить';

  @override
  String get selectUnreachable => 'Выбрать недоступные';

  @override
  String selectedCount(int count) {
    return 'Выбрано: $count';
  }

  @override
  String get setByYourProvider => 'Задано провайдером';

  @override
  String get noCustomRouting => 'Без своей маршрутизации';

  @override
  String refreshNamed(Object name) {
    return 'Обновить «$name»';
  }

  @override
  String get rename => 'Переименовать';

  @override
  String get shareLinksFormat => 'Ссылки';

  @override
  String get originalSubscription => 'Исходная подписка';

  @override
  String get subscriptionFormat => 'Формат подписки';

  @override
  String get downloadOptions => 'Параметры загрузки';

  @override
  String get shareSubscription => 'Поделиться подпиской';

  @override
  String get accountDetails => 'Данные аккаунта';

  @override
  String get pinSubscription => 'Закрепить подписку';

  @override
  String get unpinSubscription => 'Открепить подписку';

  @override
  String get subscriptionActions => 'Действия с подпиской';

  @override
  String get testSubscriptionNodes => 'Проверить серверы этой подписки';

  @override
  String get testAllNodes => 'Проверить все серверы';

  @override
  String get useNodePingForIcmp =>
      'Для ICMP используйте кнопку «Пинг» у сервера';

  @override
  String get testing => 'Проверка…';

  @override
  String get otherLocations => 'Другие местоположения';

  @override
  String lowestLatencySemantics(int ms) {
    String _temp0 = intl.Intl.pluralLogic(
      ms,
      locale: localeName,
      other: 'Наименьшая задержка: $ms миллисекунды',
      many: 'Наименьшая задержка: $ms миллисекунд',
      few: 'Наименьшая задержка: $ms миллисекунды',
      one: 'Наименьшая задержка: $ms миллисекунда',
    );
    return '$_temp0';
  }

  @override
  String get clearSearch => 'Очистить поиск';

  @override
  String get noServersYet => 'Серверов пока нет';

  @override
  String get showAllServers => 'Показать все серверы';

  @override
  String get noFavoriteServers => 'Нет избранных серверов';

  @override
  String get onboardingStep3Proxy =>
      'Нажмите «Подключить». Через локальный прокси идут только настроенные на него приложения; чтобы подключить все приложения, включите «Системный VPN» в «Настройки › Подключение».';

  @override
  String get onboardingStep3Vpn =>
      'Нажмите «Подключить». Разрешение администратора запрашивается при первом подключении VPN в этом сеансе приложения.';

  @override
  String get onboardingStep3Mac =>
      'Нажмите «Подключить». macOS один раз попросит разрешить конфигурацию VPN.';

  @override
  String get openFile => 'Открыть файл';

  @override
  String get onboardingStep2 => 'Добавьте её здесь.';

  @override
  String get onboardingStep1 =>
      'Получите у провайдера ссылку на подписку или QR-код. У Elarni нет собственных серверов.';

  @override
  String get onboardingTitle => 'Подключитесь в три шага';

  @override
  String get serverActions => 'Действия с сервером';

  @override
  String get open => 'Открыть';

  @override
  String get openInTelegram => 'Открыть в Telegram';

  @override
  String get checkExit => 'Проверить выход';

  @override
  String get checking => 'Проверка…';

  @override
  String get serverConfig => 'Конфигурация сервера';

  @override
  String exitMismatch(Object server, Object named, Object exit) {
    return 'В названии «$server» указано: $named, но выход — $exit.';
  }

  @override
  String get addFavorite => 'Добавить в избранное';

  @override
  String get removeFavorite => 'Убрать из избранного';

  @override
  String get unknownLocation => 'Неизвестное местоположение';

  @override
  String selectNamed(Object name) {
    return 'Выбрать $name';
  }

  @override
  String get deleteServer => 'Удалить сервер';

  @override
  String get hideServer => 'Скрыть сервер';

  @override
  String get renameServer => 'Переименовать сервер';

  @override
  String get ping => 'Пинг';

  @override
  String get skipped => 'Пропущен';

  @override
  String get localProxyMode => 'Режим локального прокси';

  @override
  String get selectServerToConnect => 'Выберите сервер, чтобы подключиться.';

  @override
  String get chooseServer => 'Выберите сервер';

  @override
  String get stateConnectionFailed => 'Ошибка подключения';

  @override
  String get stateReconnecting => 'Переподключение…';

  @override
  String get stateDisconnecting => 'Отключение…';

  @override
  String get stateConnectedNoTraffic => 'Подключено · нет трафика';

  @override
  String get stateConnectedStalled => 'Подключено · передача обрывается';

  @override
  String get stateConnected => 'Подключено';

  @override
  String get stateConnecting => 'Подключение…';

  @override
  String get statePreparing => 'Подготовка…';

  @override
  String get stateReadyToConnect => 'Готово к подключению';

  @override
  String get stateDisconnected => 'Отключено';

  @override
  String get connectionStatusUnavailable => 'Состояние подключения недоступно';

  @override
  String get connect => 'Подключить';

  @override
  String get notNow => 'Не сейчас';

  @override
  String get download => 'Скачать';

  @override
  String get requireLogin => 'Требовать логин';

  @override
  String get anyProgramCanUseProxy =>
      'Им может пользоваться любая программа на этом устройстве.';

  @override
  String get localProxyWithoutLogin =>
      'Ваш локальный прокси принимает приложения без логина';

  @override
  String get liftBlock => 'Снять блокировку';

  @override
  String get reconnect => 'Переподключить';

  @override
  String get connectionStoppedUnexpectedlyShort =>
      'Подключение неожиданно прервалось.';

  @override
  String get trafficBlockedUntilReconnect =>
      'Трафик заблокирован до переподключения';

  @override
  String deleteProfileAndRulesQuestion(Object name) {
    return 'Удалить «$name» и его правила?';
  }

  @override
  String get deleteRoutingProfileQuestion => 'Удалить профиль маршрутизации?';

  @override
  String get reset => 'Сбросить';

  @override
  String replaceEditsQuestion(Object name) {
    return 'Заменить ваши изменения в «$name» версией из подписки?';
  }

  @override
  String get resetRoutingProfileQuestion => 'Сбросить профиль маршрутизации?';

  @override
  String get resetToSubscriptionVersion => 'Вернуть версию из подписки';

  @override
  String get duplicate => 'Дублировать';

  @override
  String get editJson => 'Изменить JSON';

  @override
  String get refreshRoutingData => 'Обновить данные маршрутизации';

  @override
  String get profileDetails => 'Сведения о профиле';

  @override
  String get editRoutingAndDns => 'Изменить маршрутизацию и DNS';

  @override
  String actionsFor(Object name) {
    return 'Действия для $name';
  }

  @override
  String get managedListsNeedAttention => 'Управляемые списки требуют внимания';

  @override
  String get downloadNeedsAttention => 'Загрузка требует внимания';

  @override
  String get otherProfiles => 'Другие профили';

  @override
  String get routingEmptyHelp =>
      'Создайте его кнопкой «Новый профиль» или нажмите «Импорт», чтобы добавить файл, ссылку или QR-код маршрутизации.';

  @override
  String get noRoutingProfiles => 'Нет профилей маршрутизации';

  @override
  String get deviceIdHelp =>
      'Elarni отправляет каждому провайдеру свой ID устройства, созданный из случайного ключа на этом устройстве. Провайдеры не могут связать ваши ID между собой. Переименованная подписка, изменённый интервал обновления и ваш выбор маршрутизации сохраняются после обновления.';

  @override
  String get registeredByProvider => 'Зарегистрировано · задано провайдером';

  @override
  String get loading => 'Загрузка';

  @override
  String get deviceId => 'ID устройства';

  @override
  String everyHours(int hours) {
    String _temp0 = intl.Intl.pluralLogic(
      hours,
      locale: localeName,
      other: 'Каждые $hours ч',
      one: 'Каждый $hours ч',
    );
    return '$_temp0';
  }

  @override
  String get refreshes => 'Обновление';

  @override
  String get appSetting => 'Настройка приложения';

  @override
  String get yourOverride => 'Ваше значение';

  @override
  String get updated => 'Обновлено';

  @override
  String get providerNotice => 'Сообщение провайдера';

  @override
  String get unsupportedProviderDirectives =>
      'Неподдерживаемые директивы провайдера';

  @override
  String get providerDnsNotice =>
      'DNS провайдера обращается к резолверу этого устройства вне туннеля. Для этих серверов Elarni использует собственный DNS.';

  @override
  String get serversNotAdded => 'Серверы не добавлены';

  @override
  String serversNotAddedText(int count, String kinds) {
    return '$count ($kinds). Elarni не поддерживает эти серверы; остальные добавлены.';
  }

  @override
  String get providerAsksKeepSettings =>
      'Провайдер просит не менять его настройки. Изменить их всё равно можно.';

  @override
  String get providerRouting => 'Маршрутизация провайдера';

  @override
  String get providerRoutingDisabled => 'Отключена';

  @override
  String get expires => 'Истекает';

  @override
  String get online => 'В сети';

  @override
  String get offline => 'Не в сети';

  @override
  String get providerStatus => 'Состояние провайдера';

  @override
  String updatedAgo(String when) {
    return 'Обновлено $when';
  }

  @override
  String ofTotal(String total) {
    return 'из $total';
  }

  @override
  String amountUsed(String amount) {
    return 'Использовано $amount';
  }

  @override
  String expiredDate(String date) {
    return 'Истекла $date';
  }

  @override
  String valuesFrom(String when) {
    return 'Эти данные получены $when.';
  }

  @override
  String get detailsDns => 'DNS';

  @override
  String get detailsPlan => 'Тариф';

  @override
  String get detailsNotices => 'Уведомления';

  @override
  String get detailsUpdatesDevice => 'Обновления и это устройство';

  @override
  String get statusReady => 'Готова';

  @override
  String get statusDeviceLimit => 'Достигнут лимит устройств у провайдера';

  @override
  String get statusDeviceRequired => 'Провайдер требует регистрации устройства';

  @override
  String get statusRefreshing => 'Обновляется';

  @override
  String get refreshFailed => 'Не удалось обновить';

  @override
  String get statusApprovalRequired => 'Нужно подтверждение';

  @override
  String get riskPrivateTarget =>
      'Эта подписка подключается к частной или локальной сети.';

  @override
  String get riskLoopbackTarget =>
      'Эта подписка подключается к этому компьютеру.';

  @override
  String get riskCleartextHttp =>
      'Эта подписка использует незашифрованное HTTP-подключение.';

  @override
  String subscriptionDestinations(String destinations) {
    return 'Адреса: $destinations.';
  }

  @override
  String get connectionNotChecked => 'Подключение не проверялось';

  @override
  String get trafficPassesThroughServer => 'Трафик проходит через сервер';

  @override
  String get recoveryInProgress => 'Идёт восстановление…';

  @override
  String get automaticChecksUnavailable =>
      'Автоматические проверки недоступны для этой настройки маршрутизации';

  @override
  String get automaticCheckFailed =>
      'Автоматическая проверка подключения не пройдена';

  @override
  String get latestAutomaticCheckPassed =>
      'Последняя автоматическая проверка пройдена';

  @override
  String get automaticTrafficChecksUnavailable =>
      'Автоматические проверки трафика недоступны для этой настройки маршрутизации';

  @override
  String get recoveryBackupsWithoutChecks =>
      'С правилами маршрутизации приложение само не проверяет трафик. Туннель всё равно переходит на резервный сервер с теми же правилами.';

  @override
  String serverPassedNoTraffic(Object time) {
    return 'Сервер не передавал трафик в $time. Повторная проверка каждую минуту.';
  }

  @override
  String get serverCutsTransfersOff =>
      'Подключено, но сеть этого сервера обрывает передачу данных. Страницы не загрузятся; выберите другой сервер.';

  @override
  String get connectionCheckUnavailable =>
      'Проверка подключения недоступна для этой настройки маршрутизации';

  @override
  String get checkingConnection => 'Проверка подключения…';

  @override
  String lastKnownState(Object state) {
    return 'Последнее известное состояние: $state';
  }

  @override
  String get refreshStatusToCheck =>
      'Обновите состояние, чтобы проверить подключение';

  @override
  String get whitelistModeRussianFirst =>
      'Режим белого списка: сначала серверы со входом в России';

  @override
  String staleHttpCheckAt(String time) {
    return 'Устаревшая HTTP-проверка в $time';
  }

  @override
  String connectionCheckPassedAt(String time) {
    return 'Проверка подключения пройдена в $time';
  }

  @override
  String connectionCheckFailedAt(String time) {
    return 'Проверка подключения не пройдена в $time';
  }

  @override
  String get probeTcpEndpoint => 'Узел TCP';

  @override
  String get probeIcmpEndpoint => 'Узел ICMP';

  @override
  String get probeActiveConnectionHttp => 'HTTP через активное подключение';

  @override
  String get probeProxyHttp => 'HTTP через прокси';

  @override
  String get timeUnavailable => 'время неизвестно';

  @override
  String secondsAgo(int seconds) {
    return '$seconds с назад';
  }

  @override
  String minutesAgo(int minutes) {
    return '$minutes мин назад';
  }

  @override
  String hoursAgo(int hours) {
    return '$hours ч назад';
  }

  @override
  String daysAgo(int days) {
    return '$days дн. назад';
  }

  @override
  String get stale => 'устарело';

  @override
  String connectedAt(String when) {
    return 'Подключено $when';
  }

  @override
  String get configurationChanged => 'конфигурация изменена';

  @override
  String get shortMonths =>
      'янв. февр. мар. апр. мая июн. июл. авг. сент. окт. нояб. дек.';

  @override
  String expiredOn(String date) {
    return 'истекла $date';
  }

  @override
  String expiresOn(String date) {
    return 'истекает $date';
  }

  @override
  String profileCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count профиля',
      many: '$count профилей',
      few: '$count профиля',
      one: '$count профиль',
    );
    return '$_temp0';
  }

  @override
  String get exhausted => 'Исчерпан';

  @override
  String get profileFromSubscription => 'Из подписки';

  @override
  String get profileCustom => 'Свой';

  @override
  String get profileEdited => 'Изменён';

  @override
  String youHaveVersion(String version) {
    return 'У вас версия $version. Она продолжит работать; обновитесь, когда будет удобно.';
  }

  @override
  String connectionStateSemantics(String state) {
    return 'Состояние подключения: $state';
  }

  @override
  String exitAt(String country, String ip) {
    return 'Выход: $country · $ip';
  }

  @override
  String get unknownCountry => 'неизвестная страна';

  @override
  String get checkingExit => 'Проверка выхода…';

  @override
  String get exitCheckFailed => 'Не удалось проверить выход';

  @override
  String get unsupportedTest => 'Проверка не поддерживается';

  @override
  String get testServerLatency => 'Проверить задержку сервера';

  @override
  String serverCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count сервера',
      many: '$count серверов',
      few: '$count сервера',
      one: '$count сервер',
    );
    return '$_temp0';
  }

  @override
  String providerMessageLine(String message) {
    return 'Провайдер: $message';
  }

  @override
  String get runtime => 'Среда выполнения';

  @override
  String get failureFetch => 'Ошибка загрузки';

  @override
  String get failureFetchText =>
      'Загрузка не удалась. Проверьте сеть этого устройства и повторите.';

  @override
  String get failureDns => 'Адрес не найден';

  @override
  String get failureDnsText =>
      'Не удалось определить адрес. Проверьте сеть и DNS этого устройства и повторите.';

  @override
  String get failureProviderUnreachable => 'Провайдер недоступен';

  @override
  String failureProviderUnreachableText(String provider) {
    return 'Сервер провайдера «$provider» не ответил. Возможно, ваша сеть его блокирует или он не работает. Повторите позже или попросите у провайдера зеркало.';
  }

  @override
  String get failureProviderError => 'Ошибка провайдера';

  @override
  String failureProviderErrorText(String provider) {
    return 'Сервер провайдера «$provider» сообщил об ошибке. С Elarni и этим устройством всё в порядке; повторите позже.';
  }

  @override
  String get failureRateLimited => 'Слишком много запросов';

  @override
  String failureRateLimitedText(String provider) {
    return 'Провайдер «$provider» ограничивает запросы. Elarni повторит позже; подождите, прежде чем обновлять снова.';
  }

  @override
  String get failureDenied => 'Доступ запрещён';

  @override
  String failureDeniedText(String provider) {
    return 'Провайдер «$provider» отклонил запрос. Возможно, подписка истекла, закончился трафик или достигнут лимит устройств. Свяжитесь с провайдером.';
  }

  @override
  String get failureLinkRemoved => 'Ссылка удалена';

  @override
  String failureLinkRemovedText(String provider) {
    return 'Провайдер «$provider» удалил или изменил эту ссылку. Попросите у провайдера новую.';
  }

  @override
  String get failureEncrypted => 'Зашифровано для другого приложения';

  @override
  String failureEncryptedText(String provider) {
    return 'Провайдер «$provider» зашифровал эту подписку для другого приложения, например Happ, и Elarni не может её прочитать. Попросите у провайдера ссылку без шифрования.';
  }

  @override
  String get failureUnsupported => 'Неподдерживаемое содержимое';

  @override
  String failureUnsupportedText(String provider) {
    return 'Провайдер «$provider» не прислал ничего, что Elarni может прочитать: формат или одна из настроек не поддерживается.';
  }

  @override
  String get failureUnencrypted => 'Серверы без шифрования';

  @override
  String failureUnencryptedText(String provider) {
    return 'Провайдер «$provider» прислал только серверы без TLS, REALITY и шифрования VLESS. Elarni принимает такой сервер только в частной сети.';
  }

  @override
  String failureDeviceLimitText(String provider) {
    return 'У подписки провайдера «$provider» достигнут лимит устройств. Удалите устройство в личном кабинете провайдера или свяжитесь с провайдером.';
  }

  @override
  String failureDeviceRequiredText(String provider) {
    return 'Провайдер «$provider» требует регистрации устройства. Откройте личный кабинет провайдера или свяжитесь с провайдером.';
  }

  @override
  String reductionStatus(Object status) {
    return 'Сокращение: $status';
  }

  @override
  String routingDataStatus(Object status) {
    return 'Данные маршрутизации: $status';
  }

  @override
  String get routingDataReady => 'Готовы';

  @override
  String get routingDataPending => 'Ожидание';

  @override
  String get routingDataFailed => 'Ошибка';

  @override
  String get reductionReady => 'Сокращено до используемых кодов';

  @override
  String get reductionFullFileFallback => 'Используются полные файлы';

  @override
  String get routingProfileGone => 'Этого профиля маршрутизации больше нет.';

  @override
  String get routingProfileRemoved => 'Профиль маршрутизации удалён';

  @override
  String get happRoutingJson => 'JSON маршрутизации Happ';

  @override
  String editNamed(Object name) {
    return 'Изменить «$name»';
  }

  @override
  String get deleteFailed => 'Не удалось удалить.';

  @override
  String deleteSubscriptionNamedQuestion(Object name) {
    return 'Удалить «$name» и сохранённые серверы?';
  }

  @override
  String get deleteSubscriptionQuestion => 'Удалить подписку?';

  @override
  String get showFailed => 'Не удалось показать.';

  @override
  String get hiddenServers => 'Скрытые серверы';

  @override
  String get deviceIdNotReset => 'ID устройства не сброшен.';

  @override
  String deviceIdResetHelp(Object name) {
    return 'Для «$name» это устройство станет новым. Если провайдер ограничивает число устройств, новому ID нужно свободное место, а старый может занимать место, пока провайдер «$name» его не удалит. Остальные подписки сохранят свои ID.';
  }

  @override
  String resetDeviceIdQuestion(Object name) {
    return 'Сбросить ID устройства для «$name»?';
  }

  @override
  String get hideFailed => 'Не удалось скрыть.';

  @override
  String get serversStayHidden =>
      'Они останутся скрытыми после обновлений. Вернуть их можно в «Скрытых серверах».';

  @override
  String serversRemovedFrom(Object name) {
    return 'Они будут удалены из «$name».';
  }

  @override
  String deleteCountQuestion(Object count) {
    return 'Удалить $count?';
  }

  @override
  String hideCountQuestion(Object count) {
    return 'Скрыть $count?';
  }

  @override
  String serverStaysHidden(Object name) {
    return '«$name» останется скрытым после обновлений. Вернуть его можно в «Скрытых серверах».';
  }

  @override
  String deleteNamedQuestion(Object name) {
    return 'Удалить «$name»?';
  }

  @override
  String get deleteServerQuestion => 'Удалить сервер?';

  @override
  String perAppTargetsFollowRouting(String apps) {
    return '«Маршрутизация приложений» направляет через него эти приложения: $apps. Вместо этого они пойдут по правилам маршрутизации.';
  }

  @override
  String perAppTargetsNotRestored(String apps) {
    return '«Маршрутизация приложений» не восстановлена: $apps по-прежнему идут по правилам маршрутизации. Снова выберите для них сервер в «Маршрутизации приложений».';
  }

  @override
  String get deleteSelectedRefused =>
      'Не удалось удалить. Выбранный сервер удалить нельзя: сначала выберите другой сервер.';

  @override
  String get hideSelectedRefused =>
      'Не удалось скрыть. Выбранный сервер скрыть нельзя: сначала выберите другой сервер.';

  @override
  String get deleteServersChanged =>
      'Не удалось удалить: список серверов тем временем изменился. Проверьте его и удалите ещё раз.';

  @override
  String get hideServersChanged =>
      'Не удалось скрыть: список серверов тем временем изменился. Проверьте его и скройте ещё раз.';

  @override
  String get deleteBusy =>
      'Не удалось удалить. Выполняется другая операция. Дождитесь её завершения и удалите ещё раз.';

  @override
  String get hideBusy =>
      'Не удалось скрыть. Выполняется другая операция. Дождитесь её завершения и скройте ещё раз.';

  @override
  String get deleteCancelled =>
      'Удаление прервано другим действием, ничего не удалено. Удалите ещё раз.';

  @override
  String get hideCancelled =>
      'Скрытие прервано другим действием, ничего не скрыто. Скройте ещё раз.';

  @override
  String get hideServerQuestion => 'Скрыть сервер?';

  @override
  String get configNotSaved =>
      'Конфигурация не сохранена. Нужен корректный Xray JSON для одного сервера.';

  @override
  String get copyConfigFailed => 'Не удалось скопировать конфигурацию.';

  @override
  String nextRefreshReplacesEdits(Object name) {
    return 'Следующее обновление «$name» заменит ваши правки.';
  }

  @override
  String get serverConfigUnavailable => 'Конфигурация сервера недоступна.';

  @override
  String refreshToShowConfig(Object name) {
    return 'Обновите «$name», чтобы увидеть конфигурацию этого сервера.';
  }

  @override
  String get providerHidesConfig =>
      'Провайдер скрывает конфигурацию этого сервера.';

  @override
  String get renameFailed => 'Не удалось переименовать.';

  @override
  String get emptyUsesProviderName =>
      'Оставьте пустым, чтобы использовать имя от провайдера.';

  @override
  String get renameSubscription => 'Переименовать подписку';

  @override
  String get downloadOptionsNotSaved =>
      'Не удалось сохранить параметры загрузки подписки.';

  @override
  String get checkHostsAndRanges =>
      'Проверьте имена хостов и диапазоны фрагментации.';

  @override
  String get refreshWholeHours =>
      'Обновление задаётся целыми часами от 1 до 168.';

  @override
  String get fragmentIntervalRangeHelp =>
      '0–1000 или диапазон, например 10-100';

  @override
  String get fragmentIntervalMs => 'Интервал фрагментов (мс)';

  @override
  String get fragmentLengthRangeHelp => '1–65535 или диапазон, например 80-250';

  @override
  String get fragmentLengthBytes => 'Длина фрагмента (байт)';

  @override
  String get fragmentClientHello => 'Фрагментировать TLS ClientHello';

  @override
  String get fragmentClientHelloHelp =>
      'Делит первый TLS-пакет загрузки, чтобы фильтры, которые ищут в нём имя хоста, его не нашли.';

  @override
  String get httpHostHelp =>
      'Хост провайдера для domain fronting. Только для подписок по HTTPS.';

  @override
  String get httpHost => 'HTTP Host';

  @override
  String get connectAddressHelp =>
      'Хост или IP провайдера; TLS всё равно проверяет имя хоста подписки.';

  @override
  String get connectAddress => 'Адрес подключения';

  @override
  String get userAgentHelp =>
      'Для провайдеров, которые обслуживают только знакомые им клиенты.';

  @override
  String get userAgent => 'User agent';

  @override
  String get appDefault => 'По умолчанию';

  @override
  String get sameAsLink => 'Как в ссылке';

  @override
  String get subscriptionAdvancedSubtitle =>
      'Если загрузка блокируется или фильтруется';

  @override
  String get noneSet => 'Не задано';

  @override
  String countSet(int count) {
    return 'Задано: $count';
  }

  @override
  String get fallbackHostsTokenWarning =>
      'Ссылка подписки и токен отправляются на эти хосты. Добавляйте только хосты, которые дал провайдер.';

  @override
  String get oneHostPerLine => 'По одному хосту в строке';

  @override
  String get fallbackHostsHelp =>
      'Используются по порядку, когда загрузка не удалась. По одному хосту в строке, не больше восьми, без схемы, порта и пути. Ответы HTTP 404 и 410 прекращают попытки.';

  @override
  String get fallbackHosts => 'Резервные хосты';

  @override
  String get subscriptionRefresh => 'Обновление';

  @override
  String get providerSchedule => 'Расписание провайдера';

  @override
  String get appSchedule => 'Расписание приложения';

  @override
  String everyHoursFull(int hours) {
    String _temp0 = intl.Intl.pluralLogic(
      hours,
      locale: localeName,
      other: 'Каждые $hours часа',
      many: 'Каждые $hours часов',
      few: 'Каждые $hours часа',
      one: 'Каждый $hours час',
    );
    return '$_temp0';
  }

  @override
  String get myOwn => 'Своё';

  @override
  String get hoursRange => 'Часы (1–168)';

  @override
  String get sharingUnavailable =>
      'Обмен недоступен. Обновите подписку и проверьте, разрешает ли провайдер обмен.';

  @override
  String get copyDetailsFailed => 'Не удалось скопировать данные подключения.';

  @override
  String get anyoneCanUseDetails =>
      'Любой, у кого есть этот код или скопированный текст, может использовать эти данные подключения.';

  @override
  String get configTooLargeForQr =>
      'Эта конфигурация слишком велика для QR-кода. Используйте «Копировать».';

  @override
  String get connectionQrCode => 'QR-код подключения';

  @override
  String get backupNotSaved => 'Не удалось сохранить копию.';

  @override
  String get backupNotRestored => 'Не удалось восстановить копию.';

  @override
  String get backupNotSavedCheck =>
      'Не удалось сохранить копию. Обновите подписки и проверьте, разрешает ли провайдер обмен.';

  @override
  String get restoreFailedCheck =>
      'Восстановление не удалось. Проверьте пароль и файл копии.';

  @override
  String get backupUnsupported =>
      'Этот каталог нельзя сохранить в копию: восстановление принимает не более 4096 серверов и имена до 1024 байт.';

  @override
  String get restoreRollbackFailed =>
      'Восстановление не удалось, и откат не завершён. Перезапустите Elarni.';

  @override
  String get refreshBeforeBackup =>
      'Перед созданием копии обновите все подписки.';

  @override
  String get sharingDisabledByProvider =>
      'Провайдер запретил обмен и резервное копирование.';

  @override
  String get encryptedBackupSaved => 'Зашифрованная копия сохранена.';

  @override
  String backupSavedWithoutForbidden(int count, String names) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other:
          'Копия сохранена без $count подписки, провайдеры которых запрещают резервное копирование: $names.',
      many:
          'Копия сохранена без $count подписок, провайдеры которых запрещают резервное копирование: $names.',
      few:
          'Копия сохранена без $count подписок, провайдеры которых запрещают резервное копирование: $names.',
      one:
          'Копия сохранена без $count подписки, провайдер которой запрещает резервное копирование: $names.',
    );
    return '$_temp0';
  }

  @override
  String backupSavedWithoutUnrefreshed(int count, String names) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other:
          'Копия сохранена без $count подписки, которые ещё не обновлялись: $names. Обновите их хотя бы раз перед копированием.',
      many:
          'Копия сохранена без $count подписок, которые ещё не обновлялись: $names. Обновите их хотя бы раз перед копированием.',
      few:
          'Копия сохранена без $count подписок, которые ещё не обновлялись: $names. Обновите их хотя бы раз перед копированием.',
      one:
          'Копия сохранена без $count подписки, которая ещё не обновлялась: $names. Обновите хотя бы раз перед копированием.',
    );
    return '$_temp0';
  }

  @override
  String backupAlsoWithoutUnrefreshed(int count, String names) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other:
          'Также не сохранено $count подписки, которые ещё не обновлялись: $names. Обновите их хотя бы раз перед копированием.',
      many:
          'Также не сохранено $count подписок, которые ещё не обновлялись: $names. Обновите их хотя бы раз перед копированием.',
      few:
          'Также не сохранены $count подписки, которые ещё не обновлялись: $names. Обновите их хотя бы раз перед копированием.',
      one:
          'Также не сохранена $count подписка, которая ещё не обновлялась: $names. Обновите хотя бы раз перед копированием.',
    );
    return '$_temp0';
  }

  @override
  String get backupRestored =>
      'Копия восстановлена. Перед подключением обновите подписки и данные маршрутизации.';

  @override
  String backupRestoredPerAppTargets(String apps) {
    return 'Эти приложения шли через серверы, которых нет в копии: $apps. Теперь они следуют правилам маршрутизации.';
  }

  @override
  String get resetElarni => 'Сбросить Elarni';

  @override
  String get resetElarniHelp =>
      'Сохранённые данные не удаётся прочитать. Сброс сохранит их в отдельном файле и начнёт с пустого списка.';

  @override
  String get resetElarniQuestion => 'Сбросить Elarni?';

  @override
  String get resetElarniBody =>
      'Сохранённые данные Elarni на этом компьютере не удаётся прочитать. Сброс сохранит нечитаемый файл и начнёт с пустого списка: подписки, серверы и настройки придётся восстановить из копии или добавить заново. Провайдеры, которые считают устройства, увидят этот компьютер как новое устройство.';

  @override
  String get elarniWasReset =>
      'Elarni сброшен. Восстановите копию или добавьте подписку.';

  @override
  String get chooseBackupAndRestore => 'Выбрать копию и восстановить';

  @override
  String get saveBackup => 'Сохранить копию';

  @override
  String get backupPasswordRules =>
      'Нужно не меньше 12 символов и совпадающие пароли.';

  @override
  String get confirmPassword => 'Повторите пароль';

  @override
  String get atLeast12Characters => 'Не меньше 12 символов';

  @override
  String get backupPassword => 'Пароль копии';

  @override
  String get createBackupSummary =>
      'Подписки, серверы и маршрутизация в одном файле';

  @override
  String get createBackupDetails =>
      'Также выбор в группах. Не включает подписки, провайдер которых запрещает делиться, и ни разу не обновлённые.';

  @override
  String get backupPasswordWarning =>
      'Сохраните этот пароль. Восстановить его нельзя.';

  @override
  String get restoreBackupWarning =>
      'Заменяет подписки, серверы и маршрутизацию на этом компьютере.';

  @override
  String get restoreBackupReplacesHelp =>
      'Автоматическое переключение выключается. После этого обновите подписки и загруженные данные маршрутизации. Настройки туннеля и учётные данные входа остаются на этом устройстве.';

  @override
  String get trustedWifiRules =>
      'Не больше 64 имён, каждое до 32 байт, без табуляций.';

  @override
  String get oneNetworkPerLine => 'Одно имя сети на строку';

  @override
  String get wifiConnectedNow => 'Подключена сейчас';

  @override
  String get trustWifi => 'Доверять';

  @override
  String get wifiNotTrustedHere => 'Недоверенная. VPN здесь подключается.';

  @override
  String get wifiTrustedHere => 'Доверенная. VPN здесь остаётся как есть.';

  @override
  String get oneCidrPerLine => 'Один CIDR на строку';

  @override
  String get icmpDisconnectsTunnel =>
      'Elarni отключит туннель на время проверки и затем восстановит его.';

  @override
  String get runIcmpTestQuestion => 'Запустить проверку ICMP?';

  @override
  String get credentialsNotApplied => 'Не удалось применить учётные данные.';

  @override
  String get saveAndEnable => 'Сохранить и включить';

  @override
  String get credentialRules =>
      'Каждое поле — от 1 до 255 байт, без управляющих символов; имя пользователя не может содержать двоеточие.';

  @override
  String get enterPassword => 'Введите пароль';

  @override
  String get password => 'Пароль';

  @override
  String get enterUsername => 'Введите имя пользователя';

  @override
  String get username => 'Имя пользователя';

  @override
  String get setProxyCredentials =>
      'Задайте учётные данные для подключений SOCKS5 и HTTP.';

  @override
  String get copyUsername => 'Копировать логин';

  @override
  String get copyPassword => 'Копировать пароль';

  @override
  String get proxyCredentialsStored =>
      'Хранятся в защищённом хранилище вашей учётной записи. Сохранение заменит текущие данные.';

  @override
  String get useValidRanges =>
      'Укажите корректные возрастающие диапазоны в показанных пределах.';

  @override
  String get fragmentIntervalHelp => 'Значение или диапазон от 0 до 1000';

  @override
  String get intervalMs => 'Интервал (мс)';

  @override
  String get fragmentLengthHelp => 'Значение или диапазон от 1 до 65535';

  @override
  String get fragmentPacketsHelp =>
      'tlshello или диапазон пакетов, например 1-3';

  @override
  String get fragmentPackets => 'Пакеты';

  @override
  String get feedNotSaved => 'Не удалось сохранить источник.';

  @override
  String get feedNeedsHttps =>
      'Укажите адрес https:// или оставьте поле пустым, чтобы выключить проверку.';

  @override
  String get feedEmptyTurnsOff => 'Оставьте пустым, чтобы выключить проверку.';

  @override
  String get feedAddress => 'Адрес источника';

  @override
  String get useDifferentPorts => 'Укажите разные порты от 1 до 65535.';

  @override
  String get httpPort => 'Порт HTTP';

  @override
  String get socksPort => 'Порт SOCKS5';

  @override
  String get retrySelectedServer => 'Повторить с выбранным сервером';

  @override
  String get checkConnection => 'Проверить подключение';

  @override
  String get refreshStatus => 'Обновить состояние';

  @override
  String get diagnosticsContents =>
      'Диагностика содержит состояние подключения и некоторые счётчики работы. Учётные данные, адреса подписок и посещаемые адреса не включаются. Ничего не отправляется.';

  @override
  String get recoveryTriesAllowedBackups =>
      'Пробуются только разрешённые вами резервные серверы.';

  @override
  String get recoveryStaysOnServer =>
      'Восстановление остаётся на выбранном сервере.';

  @override
  String get passingCheckScope =>
      'Успешная проверка подтверждает одну цель в момент проверки. Она не подтверждает работу каждого приложения или сайта.';

  @override
  String connectionStateLine(Object state) {
    return 'Подключение: $state';
  }

  @override
  String get connectionTroubleshooting => 'Диагностика подключения';

  @override
  String get subscriptionProfile => 'Профиль из подписки';

  @override
  String get customProfile => 'Свой профиль';

  @override
  String get originalVersion => 'Исходная версия';

  @override
  String skippedGeodata(String codes) {
    return 'Правила «Напрямую», «Блокировать» и прямого DNS пропускают коды, которых нет в геофайлах: $codes.';
  }

  @override
  String geofileDetails(String bytes, String original, String updated) {
    return '$bytes · исходный размер $original\nОбновлено $updated';
  }

  @override
  String get unknown => 'Неизвестно';

  @override
  String managedListsError(String error) {
    return 'Управляемые списки: $error';
  }

  @override
  String get diagnosticsSection => 'Диагностика';

  @override
  String get recordConnectionDiagnostics =>
      'Записывать диагностику подключения';

  @override
  String get recordConnectionDiagnosticsHelp =>
      'Пока есть подключение, записывает время соединений, объёмы трафика и ошибки, чтобы проблему можно было отследить. Без сайтов, адресов, учётных данных и содержимого. Почти не нагружает процессор; изменение переподключает.';

  @override
  String get markAction => 'Отметить';

  @override
  String get markProblemNow => 'Отметить проблему сейчас';

  @override
  String get markProblemNowHelp => 'Также на главном экране во время записи.';

  @override
  String get saveRecordingAsZip => 'Сохранить запись в ZIP';

  @override
  String problemMarkedAt(String time) {
    return 'Проблема отмечена в $time. Когда закончите, экспортируйте запись.';
  }

  @override
  String get markNotSaved => 'Не удалось сохранить отметку.';

  @override
  String get recordingSaved => 'Запись сохранена.';

  @override
  String get recordingEmpty =>
      'Пока ничего не записано. Включите «Записывать диагностику подключения», воспроизведите проблему и экспортируйте запись.';

  @override
  String get recordingNotSaved =>
      'Не удалось сохранить запись. Выберите место, доступное для записи, и повторите.';

  @override
  String get recordingConnectionDiagnostics =>
      'Идёт запись диагностики подключения';

  @override
  String get markProblem => 'Отметить проблему';

  @override
  String get perAppUnknownOwner => 'Неопознанный трафик';

  @override
  String get perAppUnknownOwnerHelp =>
      'Трафик без приложения: WSL, виртуальные машины, закрытые соединения';

  @override
  String perAppRunningNow(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'запущено $count программы',
      many: 'запущено $count программ',
      few: 'запущено $count программы',
      one: 'запущена 1 программа',
    );
    return '$_temp0';
  }

  @override
  String get perAppNotRunning => 'Сейчас не запущено';

  @override
  String get perAppWarningMissing => 'Не найдено на этом компьютере.';

  @override
  String get perAppWarningFolder =>
      'Это папка. Правило для папки заканчивается разделителем и охватывает программы внутри.';

  @override
  String get perAppWarningNotFolder => 'Это файл, а не папка.';

  @override
  String get perAppWarningScript =>
      'Скрипт: запускается его интерпретатор, а не сам скрипт. Добавьте программу, которую он запускает.';

  @override
  String get perAppWarningSymlink =>
      'Ссылка: программа запускается как файл, на который она указывает.';

  @override
  String get perAppWarningCase =>
      'Регистр букв отличается от файла на диске, а правила его учитывают.';

  @override
  String get perAppWarningLauncher =>
      'Ярлык или загрузчик: он запускает другую программу, которой это правило не соответствует.';

  @override
  String get perAppWarningWsl =>
      'Программы Linux в WSL отправляют трафик не от имени этой программы, поэтому правило их не ловит. Их трафик попадает в строку «Неопознанный трафик».';

  @override
  String get perAppWarningBundleName =>
      'Имя без пути соответствует файлу программы, а не пакету приложения. Выберите приложение из списка.';

  @override
  String get perAppWarningMoved =>
      'Здесь не найдено. Та же программа теперь запускается из другой папки.';

  @override
  String get perAppWarningUnknown =>
      'Это правило может не соответствовать ни одной программе.';

  @override
  String perAppSuggestedRule(String rule) {
    return 'Предлагаемое правило: $rule';
  }

  @override
  String get perAppUseSuggested => 'Использовать';

  @override
  String perAppAlsoMatches(String path) {
    return 'Также соответствует $path';
  }

  @override
  String perAppAlsoMatchesMore(String path, int count) {
    return 'Также соответствует $path и ещё $count';
  }

  @override
  String get perAppOnlyThisVersion => 'Только эта версия';

  @override
  String get perAppFollowUpdates => 'Следовать за обновлениями';

  @override
  String get perAppFollowUpdatesHelp =>
      'Правило соответствует и другим версиям этого приложения. Выключено: только этот точный путь.';

  @override
  String perAppMatchesNow(String paths) {
    return 'Сейчас соответствует: $paths';
  }

  @override
  String get perAppConnections => 'Недавние подключения';

  @override
  String get perAppConnectionsHelp =>
      'Подключения, которые приложения открыли, пока Elarni подключён, — сначала новые, и куда ушло каждое. Здесь видно, какая программа стоит за трафиком приложения, например вспомогательный процесс или программа обновления, и её можно добавить. Хранится в памяти до отключения.';

  @override
  String get perAppConnectionsDisconnected =>
      'Подключитесь, чтобы увидеть, какие приложения открывают подключения и куда они идут.';

  @override
  String get perAppConnectionsOff =>
      'Маршрутизация по приложениям выключена, поэтому приложения не определяются. Включите её и сохраните.';

  @override
  String get perAppConnectionsNotApplied =>
      'Маршрутизация приложений сейчас не действует, поэтому приложения не названы.';

  @override
  String get perAppConnectionsEmpty => 'Подключений пока нет.';

  @override
  String get perAppConnectionsSearch => 'Поиск по приложениям и адресам';

  @override
  String get perAppConnectionNoApp => 'Приложение не определялось';

  @override
  String get perAppConnectionDirect => 'Напрямую';

  @override
  String get perAppConnectionProxy => 'Через сервер';

  @override
  String perAppConnectionServer(String name) {
    return 'Через $name';
  }

  @override
  String perAppConnectionLocalProxy(String address) {
    return 'Через прокси $address';
  }

  @override
  String get perAppConnectionBlocked => 'Заблокировано';

  @override
  String get perAppConnectionDns => 'DNS';

  @override
  String get perAppConnectionRouting => 'Маршрутизация';

  @override
  String get perAppConnectionListed => 'Правило приложения';

  @override
  String get perAppConnectionNotListed => 'Не в списке';

  @override
  String get perAppConnectionAdd => 'Добавить в список';

  @override
  String get perAppConnectionServiceHost =>
      'Общий хост служб Windows. Добавьте саму службу через «Добавить приложения».';

  @override
  String perAppConnectionAdded(String name) {
    return '$name добавлено. Сохраните изменения, чтобы применить.';
  }

  @override
  String get perAppConnectionOpenedReset =>
      'Открыто до подключения Elarni · Закрыто, приложение переподключится по правилам приложений';

  @override
  String get perAppConnectionOpenedKept =>
      'Открыто до подключения Elarni · Идёт мимо правил приложений, пока приложение не переподключится';

  @override
  String perAppConnectionsRestart(String apps) {
    return 'Перезапустите $apps: их подключения, открытые до подключения Elarni, идут мимо правил приложений, пока они не переподключатся.';
  }

  @override
  String trafficRates(String download, String upload) {
    return '↓ $download/с · ↑ $upload/с';
  }

  @override
  String kilobytesValue(String value) {
    return '$value КБ';
  }

  @override
  String bytesValue(String value) {
    return '$value Б';
  }

  @override
  String get geoipUrl => 'Адрес GeoIP';

  @override
  String get geositeUrl => 'Адрес GeoSite';

  @override
  String get managedDomainLists => 'Управляемые списки доменов';

  @override
  String get managedDomainListsHelp =>
      'Используйте надёжный публичный HTTPS-источник: по одному домену на строку, файл hosts или поддерживаемые правила доменов. Список для DNS выбирает домены для прямого DNS. Адреса из частных сетей отклоняются.';

  @override
  String get listUrl => 'Адрес списка';

  @override
  String get useDomainsFor => 'Использовать домены для';

  @override
  String get managedMatch => 'Совпадение';

  @override
  String get exactDomains => 'Точные домены';

  @override
  String get includeSubdomains => 'С поддоменами';

  @override
  String get removeList => 'Удалить список';

  @override
  String get addDomainList => 'Добавить список доменов';

  @override
  String get staticDnsHosts => 'Статические DNS-хосты';

  @override
  String get hostname => 'Имя хоста';

  @override
  String get ipv4OrIpv6Address => 'Адрес IPv4 или IPv6';

  @override
  String get removeHost => 'Удалить хост';

  @override
  String get addDnsHost => 'Добавить DNS-хост';

  @override
  String get dnsHostsInvalid =>
      'Укажите для каждого DNS-хоста уникальное имя и IP-адрес.';

  @override
  String get shareServer => 'Поделиться сервером';

  @override
  String get refreshAllSubscriptions => 'Обновить все подписки';

  @override
  String get sortServers => 'Сортировка';

  @override
  String get serverLocation => 'Местоположение';

  @override
  String get allLocations => 'Все местоположения';

  @override
  String get shareRoutingProfile => 'Поделиться профилем маршрутизации';

  @override
  String get useLastSuccessfulServer => 'Последний успешный сервер';

  @override
  String get licensesAndNotices => 'Лицензии и уведомления';

  @override
  String get cancelTests => 'Отменить проверки';

  @override
  String get refreshLists => 'Обновить списки';

  @override
  String get saveToFile => 'Сохранить в файл…';

  @override
  String get saveQrImage => 'Сохранить QR-код…';

  @override
  String get exportJson => 'Экспорт JSON…';

  @override
  String get fileSaved => 'Файл сохранён.';

  @override
  String get fileNotSaved =>
      'Не удалось сохранить файл. Выберите место, доступное для записи, и повторите.';

  @override
  String get share => 'Поделиться';

  @override
  String get shareServers => 'Поделиться серверами';

  @override
  String serverHasNoShareLink(Object name) {
    return 'У сервера «$name» нет ссылки, которая сохранила бы все его настройки. Поделитесь им через «Поделиться сервером» в его меню.';
  }

  @override
  String ruleSiteList(String size, String examples) {
    return 'Список из файла сайтов профиля: $size, например $examples.';
  }

  @override
  String ruleSiteListSize(String size) {
    return 'Список из файла сайтов профиля: $size.';
  }

  @override
  String ruleNetworkList(String size, String examples) {
    return 'Список из файла сетей профиля: $size, например $examples.';
  }

  @override
  String ruleNetworkListSize(String size) {
    return 'Список из файла сетей профиля: $size.';
  }

  @override
  String ruleListMissing(String code) {
    return 'В файле профиля нет списка $code, поэтому это правило ничего не выбирает.';
  }

  @override
  String get ruleSiteListNotRead =>
      'Список из файла сайтов профиля; файл ещё не загружен.';

  @override
  String get ruleNetworkListNotRead =>
      'Список из файла сетей профиля; файл ещё не загружен.';

  @override
  String get ruleOutsideList => 'Все адреса вне этого списка.';

  @override
  String ruleExtFile(String file) {
    return 'Список из файла $file.';
  }

  @override
  String ruleNotNetwork(String network) {
    return 'Все адреса вне $network.';
  }

  @override
  String ruleNetwork(String network) {
    return 'Адреса из сети $network.';
  }

  @override
  String ruleAddress(String address) {
    return 'Адрес $address.';
  }

  @override
  String ruleRegexp(String pattern) {
    return 'Имена, подходящие под шаблон $pattern.';
  }

  @override
  String ruleTld(String tld) {
    return 'Все имена, оканчивающиеся на .$tld.';
  }

  @override
  String ruleDomain(String domain) {
    return '$domain и его поддомены.';
  }

  @override
  String ruleFull(String domain) {
    return 'Только $domain, без поддоменов.';
  }

  @override
  String ruleKeyword(String text) {
    return 'Имена, в которых есть «$text».';
  }

  @override
  String ruleDotless(String text) {
    return 'Имена без точки, в которых есть «$text».';
  }

  @override
  String rulePlain(String text) {
    return 'Имена, в которых есть «$text»: например, www.$text, но и $text.example.net.';
  }

  @override
  String rulePlainHint(String text) {
    return 'Чтобы выбрать только сайт и его поддомены, используйте domain:$text.';
  }

  @override
  String ruleInvalidAddress(String rule) {
    return '$rule — не адрес, не сеть и не список geoip:.';
  }

  @override
  String get routingListLimit =>
      'В профиль больше не помещаются загружаемые списки.';

  @override
  String get routingLanesHint =>
      'Проверяются сверху вниз; решает первая подходящая группа. Перетащите группу, чтобы изменить порядок.';

  @override
  String get dragToReorder =>
      'Перетащите или выберите и нажмите ↑ ↓, чтобы изменить порядок';

  @override
  String get moveGroupUp => 'Выше';

  @override
  String get moveGroupDown => 'Ниже';

  @override
  String routingRuleCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count правил',
      few: '$count правила',
      one: '$count правило',
      zero: 'Нет правил',
    );
    return '$_temp0';
  }

  @override
  String get showRules => 'Показать правилами';

  @override
  String get editAsText => 'Изменить текстом';

  @override
  String get routingContains => 'содержит';

  @override
  String get routingDownloadedList => 'загружаемый список';

  @override
  String routingMoreRules(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'ещё $count',
      few: 'ещё $count',
      one: 'ещё $count',
    );
    return '$_temp0';
  }

  @override
  String ruleManaged(String url, String match) {
    return 'Список, загружаемый с $url ($match).';
  }

  @override
  String useRule(String rule) {
    return 'Использовать $rule';
  }

  @override
  String get addRuleHint => 'Добавьте сайт, адрес или список…';

  @override
  String get addRule => 'Добавить';

  @override
  String get addList => 'Добавить список';

  @override
  String addListTo(String group) {
    return 'Добавить список в «$group»';
  }

  @override
  String get listSectionSites => 'Сайты';

  @override
  String get listSectionNetworks => 'Сети';

  @override
  String inGroup(String group) {
    return 'в «$group»';
  }

  @override
  String get searchLists => 'Поиск списков';

  @override
  String get listsNotRead =>
      'Файлы списков профиля ещё не загружены. Введите список как geosite:имя или geoip:имя.';

  @override
  String removeRule(String rule) {
    return 'Удалить $rule';
  }

  @override
  String get checkASite => 'Проверить сайт';

  @override
  String get checkHint => 'Сайт или адрес';

  @override
  String get checkNoRule =>
      'Ни одно правило его не выбирает, поэтому он идёт туда же, куда всё остальное.';

  @override
  String checkBy(String rule) {
    return 'по правилу $rule';
  }

  @override
  String checkAlso(String rule, String group, String winner) {
    return '$rule в «$group» тоже его выбирает, но «$winner» проверяется раньше.';
  }

  @override
  String get checkAddressNext =>
      'Ни одно правило сайтов его не выбирает, поэтому дальше Xray проверяет его адрес по правилам сетей. Введите адрес, чтобы проверить это.';

  @override
  String get checkAddressFirst =>
      'Правила сетей выше сначала проверяются по его адресу. Введите адрес, чтобы проверить их.';

  @override
  String get checkReading => 'Чтение списков…';

  @override
  String get checkUnreadable =>
      'Правила в этом виде не удаётся прочитать, поэтому проверка не выполняется.';

  @override
  String checkUnchecked(String rules) {
    return 'Не проверены, их содержимое не прочитано: $rules';
  }

  @override
  String get checkInvalid => 'Введите имя сайта или адрес.';

  @override
  String get routingCheckHintApps => 'Проверить сайт, адрес или приложение';

  @override
  String get checkInvalidApps =>
      'Введите сайт, адрес или приложение из списка «Приложения».';

  @override
  String checkAppListed(String app) {
    return '$app в списке приложений.';
  }

  @override
  String checkAppFollows(String app) {
    return '$app в списке приложений и следует правилам: его соединения идут дальше, на шаг 3.';
  }

  @override
  String get checkAppTypeSite =>
      'Чтобы узнать, куда пойдёт сайт, введите его имя.';

  @override
  String checkNotListedOwn(String name) {
    return '«$name» нет в списке приложений, а другие приложения идут так.';
  }

  @override
  String checkNoNamedRules(String name) {
    return 'Ни в одном правиле нет «$name» в имени.';
  }

  @override
  String checkNothingNamed(String name) {
    return 'Ни в списке приложений, ни в правилах нет «$name».';
  }

  @override
  String checkAppOff(String app, String mode) {
    return '$app в списке приложений, но маршрутизация приложений работает только в режиме подключения «$mode».';
  }

  @override
  String changeAdded(String rule, String group) {
    return '$rule, в «$group»';
  }

  @override
  String changeMoved(String rule, String from, String to) {
    return '$rule: из «$from» в «$to»';
  }

  @override
  String changeRemoved(String rule, String group) {
    return '$rule, из «$group»';
  }

  @override
  String changeSetting(String setting) {
    return 'Изменено: $setting';
  }

  @override
  String changeOrder(String order) {
    return 'Порядок: $order';
  }

  @override
  String get changeManagedOrder => 'Изменён порядок загружаемых списков';

  @override
  String changeFallback(String choice) {
    return 'Всё остальное: $choice';
  }

  @override
  String routingChanges(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count изменений',
      few: '$count изменения',
      one: '$count изменение',
      zero: 'Изменений нет',
    );
    return '$_temp0';
  }

  @override
  String get discardRoutingChanges => 'Не сохранять изменения?';

  @override
  String discardRoutingChangesMessage(String name) {
    return 'Изменения в «$name» ещё не сохранены.';
  }

  @override
  String get discard => 'Не сохранять';

  @override
  String get routingDnsLookups => 'Запросы';

  @override
  String get routingDnsSecond =>
      'Если первый не ответил или отвечает дольше 2 с';

  @override
  String get routingDnsNoSites =>
      'Ни для каких сайтов: список сайтов для него пуст';

  @override
  String routingDnsFor(String names) {
    return 'Для: $names';
  }

  @override
  String get routingDnsFixed => 'Хосты';

  @override
  String get routingDnsFake => 'Fake DNS';

  @override
  String get fakeDnsHelp =>
      'Приложения получают подставные адреса, поэтому правила всегда видят имя сайта.';

  @override
  String get switchOn => 'Вкл.';

  @override
  String get remove => 'Удалить';

  @override
  String get routingNetworkAsIs =>
      'Сетевые списки срабатывают только для соединений по адресу';

  @override
  String get routingNetworkIfNoMatch =>
      'Если ни одно правило не сработало по имени сайта, его адрес проверяется по сетевым спискам';

  @override
  String get routingNetworkOnDemand =>
      'Адрес сайта ищется, когда очередь доходит до сетевого списка';

  @override
  String routingNetworkHelp(String setting, String tab) {
    return 'Задаётся настройкой «$setting» на вкладке «$tab» профиля.';
  }

  @override
  String overlapSites(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count сайтов раньше уходят в другую группу:',
      few: '$count сайта раньше уходят в другую группу:',
      one: '$count сайт раньше уходит в другую группу:',
    );
    return '$_temp0';
  }

  @override
  String overlapNetworks(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count сетей раньше уходят в другую группу:',
      few: '$count сети раньше уходят в другую группу:',
      one: '$count сеть раньше уходит в другую группу:',
    );
    return '$_temp0';
  }

  @override
  String get overlapNever => 'Не действует: группа выше забирает всё.';

  @override
  String get overlapNeverShort => 'не действует';

  @override
  String overlapMore(int count) {
    return 'и ещё $count';
  }

  @override
  String overlapExample(String item, String group, String rule) {
    return '$item → $group, по правилу $rule';
  }

  @override
  String overlapLabel(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count раньше уходят в другую группу',
      few: '$count раньше уходят в другую группу',
      one: '$count раньше уходит в другую группу',
    );
    return '$_temp0';
  }

  @override
  String get undoChange => 'Отменить';

  @override
  String get dnsLookupsHint => 'опрашиваются по порядку';

  @override
  String get dnsAskedFirst => 'Опрашивается первым';

  @override
  String get dnsAskedForSites => 'Опрашивается только для этих сайтов';

  @override
  String get dnsTypeDoh => 'DoH';

  @override
  String get dnsTypeUdp => 'UDP';

  @override
  String get dnsLookupsGo => 'его запросы идут';

  @override
  String get dnsOnlySomeSites => 'Только для некоторых сайтов';

  @override
  String get dnsOnlySomeSitesHelp =>
      'Вкл.: он отвечает только для этих сайтов и своих DNS-списков, и следующие для них не опрашиваются. Выкл.: он опрашивается для всех остальных сайтов по очереди.';

  @override
  String get dnsAddSiteHint => 'Добавьте сайт или список…';

  @override
  String get dnsFixedAddresses => 'Постоянные адреса';

  @override
  String get dnsFixedHint => 'отвечаются без запроса';

  @override
  String get dnsHostSite => 'Сайт';

  @override
  String get dnsHostAddress => 'Адрес';

  @override
  String get networkListsTitle => 'Сетевые списки';

  @override
  String get networkListsHelp =>
      'Сетевые списки (списки geoip:, адреса и сети) проверяют адрес соединения. У имени сайта адреса нет, пока его не найдут; здесь задаётся, когда это происходит.';

  @override
  String get strategyAsIs => 'Только соединения по адресу';

  @override
  String get strategyIfNoMatch =>
      'Ещё и адрес сайта, если ни одно правило не сработало по имени';

  @override
  String get strategyIfNoMatchNote => 'Ищет адрес каждого такого сайта';

  @override
  String get strategyOnDemand =>
      'Адрес сайта, найденный, когда очередь доходит до сетевого списка';

  @override
  String get listFilesTitle => 'Файлы списков';

  @override
  String get downloadedLists => 'Скачиваемые списки доменов';

  @override
  String get downloadedListsNone =>
      'Нет. Список по ссылке добавляет свои сайты в группу.';

  @override
  String get sitesGoTo => 'Сайты идут в';

  @override
  String checkStopsAt(int step) {
    return 'Останавливается на шаге $step:';
  }

  @override
  String checkMayStopAt(int step) {
    return 'Может остановиться на шаге $step:';
  }

  @override
  String get checkMayBe => 'Возможно:';

  @override
  String checkNamedRule(int step) {
    return 'Подходящее правило на шаге $step:';
  }

  @override
  String get checkNamedRuleOverridden =>
      'Правила выше перехватывают его полностью.';

  @override
  String get checkNamedRulePartial =>
      'Правила выше перехватывают часть адресов.';

  @override
  String routingOutside(String name) {
    return 'Кроме: $name';
  }

  @override
  String get checkOutsideVpn => 'этот адрес не идёт в VPN.';

  @override
  String get checkStopsNoRule => 'ни одно правило его не выбирает.';

  @override
  String get checkOnlyListedApps =>
      'Правила проходят только приложения из списка; остальные идут напрямую.';

  @override
  String get clearCheck => 'Очистить';

  @override
  String get noMatchingLists => 'Подходящих списков нет.';

  @override
  String get recoverySelectServerFirst => 'Сначала выберите сервер.';

  @override
  String get autoUpdateNeedsFeed =>
      'Укажите адрес ленты обновлений выше, чтобы включить автообновление.';

  @override
  String get enterSubscriptionUrl => 'Ввести адрес подписки';

  @override
  String get subscriptionUrlLabel => 'Адрес подписки';

  @override
  String get addSubscriptionAction => 'Добавить';

  @override
  String get enterSubscriptionLink =>
      'Введите ссылку на подписку, которую дал провайдер.';

  @override
  String get notSubscriptionLink =>
      'Это не ссылка на подписку. Ссылка без пути — это HTTP-прокси, а ссылку на сервер добавьте через «Импорт».';

  @override
  String get invalidSubscriptionUrl =>
      'Это неверная ссылка. Используйте адрес https:// или http://, который дал провайдер.';

  @override
  String get newRoutingProfile => 'Новый профиль';

  @override
  String get newServer => 'Новый сервер';

  @override
  String get newServerHelp =>
      'Введите данные своего сервера или сервера, который дал провайдер. Ничего не загружается.';

  @override
  String get serverFormFields => 'Поля';

  @override
  String get serverFormAdvanced => 'Дополнительно';

  @override
  String get serverName => 'Название';

  @override
  String get serverProtocol => 'Протокол';

  @override
  String get serverHost => 'Адрес';

  @override
  String get serverPort => 'Порт';

  @override
  String get serverUsername => 'Имя пользователя';

  @override
  String get serverPassword => 'Пароль';

  @override
  String get serverUuid => 'UUID';

  @override
  String get serverFlow => 'Flow';

  @override
  String get serverTransport => 'Транспорт';

  @override
  String get serverPath => 'Путь';

  @override
  String get serverHostHeader => 'Заголовок Host';

  @override
  String get serverServiceName => 'Имя сервиса';

  @override
  String get serverSecurity => 'Безопасность';

  @override
  String get serverSni => 'Имя сервера (SNI)';

  @override
  String get serverFingerprint => 'Отпечаток';

  @override
  String get serverPublicKey => 'Открытый ключ';

  @override
  String get serverShortId => 'Short ID';

  @override
  String get serverCipher => 'Шифр';

  @override
  String get serverNone => 'Нет';

  @override
  String get serverConfigLabel => 'Ссылка на сервер или конфигурация Xray';

  @override
  String get serverFieldRequired => 'Обязательное поле';

  @override
  String get serverFieldInvalid => 'Проверьте значение';

  @override
  String get serverPortInvalid => 'Укажите порт от 1 до 65535';

  @override
  String get serverNotUsable =>
      'С такими настройками Elarni не может использовать сервер.';

  @override
  String get serverConfigInvalid =>
      'Введите одну ссылку на сервер или одну конфигурацию Xray с одним сервером. Ссылку на подписку добавьте через «Ввести адрес подписки».';

  @override
  String get routingDnsLater =>
      'Если предыдущие не ответили или отвечают дольше 2 с';

  @override
  String get dnsAskedForOthers => 'Опрашивается для всех остальных сайтов';

  @override
  String dnsResolverNumber(int number) {
    return 'Резолвер $number';
  }

  @override
  String get dnsMoveUp => 'Выше';

  @override
  String get dnsMoveDown => 'Ниже';

  @override
  String get dnsKeepOneGeneral =>
      'Нужен резолвер для всех остальных сайтов: добавьте другой, прежде чем удалить этот или оставить ему только некоторые сайты.';

  @override
  String get dnsMoveListsFirst =>
      'Сначала передайте его DNS-списки другому резолверу или удалите их в разделе «Дополнительно».';

  @override
  String get dnsRemoveResolver => 'Удалить резолвер';

  @override
  String dnsListAnsweredBy(int number) {
    return 'Отвечает резолвер $number';
  }

  @override
  String get dnsListOnlyHere =>
      'Отвечает этот резолвер: у других нет своих сайтов';

  @override
  String get dnsListMove => 'Выберите резолвер для этого списка';

  @override
  String dnsNameInvalid(String name) {
    return '«$name» — не имя сайта: укажите имя вроде nas.home.arpa или *.internal.lan.';
  }

  @override
  String get dnsSystemTitle => 'Системный DNS';

  @override
  String get dnsSystemRemove => 'Убрать системный DNS';

  @override
  String get dnsSystemOnly =>
      'Только эти домены · DNS идёт напрямую в вашу сеть';

  @override
  String get dnsSystemFallback =>
      'Если сеть не ответит, имя может увидеть следующий резолвер.';

  @override
  String get dnsSystemEncryptedProtected =>
      'Windows шифрует DNS в этой сети, а Kill switch, «Включать все сети» или «Принудительные маршруты туннеля» блокируют его вне VPN: пока они включены, эти имена спрашиваются у резолверов ниже. Список сохраняется.';

  @override
  String get dnsSystemEncryptedNoNative =>
      'Windows шифрует DNS в этой сети, а эта версия Windows не принимает запросы от VPN: эти имена спрашиваются у резолверов ниже. Список сохраняется.';

  @override
  String get dnsSystemNoNetwork =>
      'Сейчас у вашей сети нет DNS-сервера: эти имена спрашиваются у резолверов ниже. Список сохраняется.';

  @override
  String get dnsSystemStrict =>
      'Строгий kill switch не пускает запросы в вашу сеть: пока не выбран «Стандартный» или «Выкл», эти имена спрашиваются у резолверов ниже. Список сохраняется.';

  @override
  String get dnsSystemAddHint => 'Добавьте имя, например *.internal.lan';

  @override
  String get dnsSystemNeedsName => 'Для системного DNS нужно хотя бы одно имя.';

  @override
  String dnsSystemTooMany(int count) {
    return 'Для системного DNS — не больше $count имён.';
  }

  @override
  String get dnsAddResolver => 'Резолвер';

  @override
  String get dnsAddLookup => 'Добавить запрос';

  @override
  String get dnsListsNeedSites =>
      'DNS-списки использует только резолвер, который отвечает для некоторых сайтов.';

  @override
  String get dnsHostNameHint => 'example.com или *.internal.lan';

  @override
  String checkDnsFixed(String address, String name) {
    return 'DNS: $address из постоянного адреса $name, без запроса.';
  }

  @override
  String checkDnsSystem(String name, String resolvers) {
    return 'DNS: сначала ваша сеть ($name), затем $resolvers.';
  }

  @override
  String checkDnsResolvers(String resolvers) {
    return 'DNS: $resolvers.';
  }

  @override
  String get checkDnsFake => 'Приложения сначала получают адрес Fake DNS.';

  @override
  String get checkDnsUncertain =>
      'Ещё не прочитанный список может это изменить.';

  @override
  String get trayShowElarni => 'Показать Elarni';

  @override
  String get trayQuitElarni => 'Выйти из Elarni';

  @override
  String get trayStateDisconnected => 'отключено';

  @override
  String get trayStatePreparing => 'подготовка';

  @override
  String get trayStatePrepared => 'подготовлено';

  @override
  String get trayStateConnecting => 'подключение';

  @override
  String get trayStateConnected => 'подключено';

  @override
  String get trayStateDisconnecting => 'отключение';

  @override
  String get trayStateReasserting => 'восстановление связи';

  @override
  String get trayStateReconnecting => 'переподключение';

  @override
  String get trayStateInvalid => 'требуется настройка';

  @override
  String get trayStateFailed => 'ошибка подключения';

  @override
  String get trayStateConnectedNoTraffic => 'подключено, нет трафика';

  @override
  String get trayStateConnectedTransfersCutOff =>
      'подключено, передача обрывается';

  @override
  String get expiryReminderTitle => 'Подписка скоро закончится';

  @override
  String expiryReminderBody(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other:
          '$count подписки заканчиваются в ближайшие три дня. Откройте Elarni, чтобы узнать подробности.',
      many:
          '$count подписок заканчиваются в ближайшие три дня. Откройте Elarni, чтобы узнать подробности.',
      few:
          '$count подписки заканчиваются в ближайшие три дня. Откройте Elarni, чтобы узнать подробности.',
      one:
          '$count подписка заканчивается в ближайшие три дня. Откройте Elarni, чтобы узнать подробности.',
    );
    return '$_temp0';
  }

  @override
  String get policyDefaultProxy => 'Прокси по умолчанию';

  @override
  String get policyTargetServer => 'Сервер';

  @override
  String get policyTargetServerGroup => 'Группа серверов';

  @override
  String get policyServerGroups => 'Группы серверов';

  @override
  String get policyStrategySelect => 'Ручной выбор';

  @override
  String get policyStrategyFallback => 'Резерв по порядку';

  @override
  String get policyStrategyUrlTest => 'Быстрейший доступный';

  @override
  String get policyActiveServer => 'Активный сервер';

  @override
  String get policyNoAvailableServers => 'Нет доступных серверов';

  @override
  String get policyTrafficIsBlocked => 'Трафик заблокирован';

  @override
  String get policyChooseReplacement => 'Выбрать замену';

  @override
  String get policyUsingPreviousConfiguration =>
      'Используется предыдущая конфигурация';

  @override
  String get policyConfirmServerChange => 'Подтвердить замену сервера';

  @override
  String get policyManageGroups => 'Управление группами серверов';

  @override
  String get policyNewGroup => 'Новая группа серверов';

  @override
  String get policyEditGroup => 'Изменить группу серверов';

  @override
  String get policyGroupName => 'Название группы';

  @override
  String get policyGroupNameHint => 'Медиа, Офис, …';

  @override
  String get policyGroupNameInvalid =>
      'Укажите название группы длиной до 128 байт UTF-8 без управляющих символов.';

  @override
  String policyGroupNameBytes(int used, int limit) {
    return '$used / $limit байт';
  }

  @override
  String get policyGroupStrategy => 'Стратегия выбора';

  @override
  String get policyGroupMembers => 'Серверы';

  @override
  String get policyGroupAddServer => 'Добавить сервер';

  @override
  String get policyGroupEmptyError =>
      'Добавьте в группу хотя бы один подходящий сервер.';

  @override
  String get policyGroupNeedsSelection =>
      'Выберите активный сервер для ручного выбора.';

  @override
  String get policyGroupLastMemberWarning =>
      'В группе должен оставаться хотя бы один сервер. Удалите группу, если она больше не нужна.';

  @override
  String policyGroupLinkedProfiles(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'Используется в $count профилях маршрутизации',
      few: 'Используется в $count профилях маршрутизации',
      one: 'Используется в $count профиле маршрутизации',
      zero: 'Не используется профилями маршрутизации',
    );
    return '$_temp0';
  }

  @override
  String policyGroupMemberCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count серверов',
      few: '$count сервера',
      one: '$count сервер',
    );
    return '$_temp0';
  }

  @override
  String policyGroupBlockedBanner(String name) {
    return 'У «$name» нет доступных серверов. Трафик заблокирован.';
  }

  @override
  String get policyGroupNoneYet =>
      'Групп серверов пока нет. Создайте группу для ручного выбора, резерва по порядку или выбора самого быстрого сервера.';

  @override
  String get policyPickServer => 'Выбрать сервер';

  @override
  String get policyEmptyCatalog =>
      'В каталоге пока нет серверов. Сначала добавьте подписку или сервер.';

  @override
  String get policyNoMatchingServers => 'Подходящие серверы не найдены.';

  @override
  String get policyServerDisabledChained =>
      'Недоступен: сервер в цепочке (dialer proxy, ECH sockopt или split-HTTP download proxy).';

  @override
  String get policyServerDisabledAmbiguous =>
      'Недоступен: профиль с несколькими исходящими подключениями или балансировщиком нельзя выбрать напрямую.';

  @override
  String get policyServerDisabledHidden => 'Недоступен: скрытый сервер.';

  @override
  String get policyServerDisabledIneligible =>
      'Недоступен: тип сервера не подходит для маршрутизации по правилам.';

  @override
  String get policyServerDisabledIdentityChanged =>
      'Недоступен: параметры сервера изменились и требуют подтверждения.';

  @override
  String get policyServerAlreadyInGroup => 'Уже в этой группе.';

  @override
  String get policyAddCustomRule => 'Добавить своё правило';

  @override
  String get policyEditCustomRule => 'Изменить своё правило';

  @override
  String get policyCustomRuleTitle => 'Своё правило';

  @override
  String get policyCustomRuleMatchersHint =>
      'Домены, geosite:…, IP, CIDR или geoip:…';

  @override
  String get policyCustomRuleNeedsMatcher =>
      'Добавьте хотя бы один корректный домен, geosite, IP, CIDR или geoip.';

  @override
  String get policyDestination => 'Назначение';

  @override
  String get policyChangeDestination => 'Изменить назначение';

  @override
  String get policyRedo => 'Повторить';

  @override
  String policyPendingChanges(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count несохранённых изменений',
      few: '$count несохранённых изменения',
      one: '$count несохранённое изменение',
    );
    return '$_temp0';
  }

  @override
  String policyChangeCustomAdded(String target) {
    return 'Своё правило → $target';
  }

  @override
  String policyChangeCustomRemoved(String target) {
    return 'Своё правило ($target)';
  }

  @override
  String policyChangeTargetChanged(String rule, String from, String to) {
    return '$rule: $from → $to';
  }

  @override
  String get policyChangeRuleOrder => 'Порядок правил изменён';

  @override
  String get policyReasonMissing => 'Сервер отсутствует';

  @override
  String get policyReasonIdentityChanged => 'Параметры сервера изменились';

  @override
  String get policyReasonUnsupportedChain =>
      'Неподдерживаемая цепочка серверов';

  @override
  String get policyReasonExcluded => 'Исключённый сервер';

  @override
  String get policyTargetMissingServer => 'Отсутствующий сервер';

  @override
  String get policyTargetMissingGroup => 'Отсутствующая группа серверов';

  @override
  String get policyRepairTitle => 'Исправить цели маршрутизации';

  @override
  String get policyRepairAction => 'Исправить';

  @override
  String policyRepairSummary(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count целей требуют внимания',
      few: '$count цели требуют внимания',
      one: '$count цель требует внимания',
    );
    return '$_temp0';
  }

  @override
  String get policyRepairKeepBlocked => 'Блокировать подходящий трафик';

  @override
  String policyRepairConfirmCandidate(String name) {
    return 'Подтвердить замену сервера на $name';
  }

  @override
  String get policyRepairNoPending => 'Все цели маршрутизации исправны.';

  @override
  String get policyImpactTitle => 'Затронутые правила маршрутизации';

  @override
  String get policyImpactSummary =>
      'Это изменение затрагивает сохранённые правила маршрутизации или группы серверов.';

  @override
  String policyImpactAffectedProfiles(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'Затронуто $count профилей маршрутизации',
      few: 'Затронуто $count профиля маршрутизации',
      one: 'Затронут $count профиль маршрутизации',
    );
    return '$_temp0';
  }

  @override
  String policyImpactAffectedGroups(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'Затронуто $count групп серверов',
      few: 'Затронуты $count группы серверов',
      one: 'Затронута $count группа серверов',
    );
    return '$_temp0';
  }

  @override
  String policyImpactGroupContinues(String name) {
    return '$name: продолжит работу с оставшимися серверами';
  }

  @override
  String policyImpactGroupSelectedLost(String name) {
    return '$name: активный сервер потерян (трафик будет заблокирован до исправления)';
  }

  @override
  String policyImpactGroupEmpty(String name) {
    return '$name: станет пустой (трафик будет заблокирован до исправления)';
  }

  @override
  String policyImpactProfileLine(String name, int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count правил',
      few: '$count правила',
      one: '$count правило',
    );
    return '$name ($_temp0)';
  }

  @override
  String get policyImpactChooseResolution =>
      'Выберите, что сделать с затронутыми правилами:';

  @override
  String get policyImpactResolutionBlock => 'Блокировать подходящий трафик';

  @override
  String get policyImpactResolutionReplace => 'Выбрать замену';

  @override
  String policyImpactReplacementSelected(String name) {
    return 'Замена: $name';
  }

  @override
  String get policyExportConsentTitle =>
      'Экспорт переносимого профиля маршрутизации';

  @override
  String get policyExportConsentIntro =>
      'Публичный экспорт удаляет локальные серверы, группы серверов, названия и приватные метаданные. Сохранённый профиль не изменяется.';

  @override
  String policyExportDowngradeServers(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other:
          '$count правил с выбранным сервером будут экспортированы как «Блокировать».',
      few:
          '$count правила с выбранным сервером будут экспортированы как «Блокировать».',
      one:
          '$count правило с выбранным сервером будет экспортировано как «Блокировать».',
    );
    return '$_temp0';
  }

  @override
  String policyExportDowngradeGroups(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other:
          '$count правил с группой серверов будут экспортированы как «Блокировать».',
      few:
          '$count правила с группой серверов будут экспортированы как «Блокировать».',
      one:
          '$count правило с группой серверов будет экспортировано как «Блокировать».',
    );
    return '$_temp0';
  }

  @override
  String policyExportDowngradeUnavailable(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other:
          '$count недоступных правил будут экспортированы как «Блокировать».',
      few: '$count недоступных правила будут экспортированы как «Блокировать».',
      one: '$count недоступное правило будет экспортировано как «Блокировать».',
    );
    return '$_temp0';
  }

  @override
  String policyExportDowngradeManaged(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count правил загруженных списков',
      few: '$count правила загруженных списков',
      one: '$count правило загруженного списка',
    );
    return 'В том числе $_temp0.';
  }

  @override
  String get policyExportAcceptLoss =>
      'Я понимаю, что правила с локальными серверами и группами будут экспортированы как «Блокировать».';

  @override
  String policyExportAcceptSnapshot(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other:
          'Включить статический снимок $count загруженных списков в экспортируемый профиль.',
      few:
          'Включить статический снимок $count загруженных списков в экспортируемый профиль.',
      one:
          'Включить статический снимок $count загруженного списка в экспортируемый профиль.',
    );
    return '$_temp0';
  }

  @override
  String get policyExportContinue => 'Экспортировать';

  @override
  String policyResetPreviewDetails(String name, int custom, int managed) {
    String _temp0 = intl.Intl.pluralLogic(
      custom,
      locale: localeName,
      other: '$custom своих правил',
      few: '$custom своих правила',
      one: '$custom своё правило',
      zero: '0 своих правил',
    );
    String _temp1 = intl.Intl.pluralLogic(
      managed,
      locale: localeName,
      other: '$managed локальных привязок списков',
      few: '$managed локальные привязки списков',
      one: '$managed локальную привязку списка',
      zero: '0 локальных привязок списков',
    );
    return 'Сброс «$name» удалит $_temp0 и $_temp1.';
  }

  @override
  String get policyRawEditNotice =>
      'Редактирование JSON относится только к переносимому профилю Happ. Локальные правила с серверами и группами хранятся отдельно.';

  @override
  String get policyRawEditDiscardTitle =>
      'Удалить локальные правила маршрутизации?';

  @override
  String policyRawEditDiscardBody(String name) {
    return 'Изменения JSON конфликтуют с локальными правилами серверов или групп в «$name». Сохранить и удалить локальные правила?';
  }

  @override
  String get policyRawEditDiscardAction => 'Удалить локальные правила';

  @override
  String get policyReload => 'Обновить';

  @override
  String get policyErrorBudgetExceeded =>
      'Превышен лимит политики маршрутизации. Уменьшите число групп, серверов или правил и повторите попытку.';

  @override
  String get policyErrorRevisionConflict =>
      'Конфигурация маршрутизации была изменена в другом месте. Обновите данные перед сохранением.';

  @override
  String get policyErrorDnsConflict =>
      'Выбранный транспорт сервера несовместим с DNS-резолвером только по UDP. Сначала настройте резолвер DoH или TCP.';

  @override
  String get policyErrorGroupInUse =>
      'Эта группа серверов всё ещё используется в правилах маршрутизации. Выберите замену или заблокируйте эти правила перед удалением.';

  @override
  String get policyErrorExportNotRepresentable =>
      'Этот профиль маршрутизации нельзя безопасно экспортировать в переносимый формат Happ без изменения порядка правил или утечки приватных данных.';

  @override
  String get policyErrorTargetChained =>
      'Серверы в цепочке нельзя использовать в правилах маршрутизации и группах серверов.';

  @override
  String get policyErrorTargetAmbiguous =>
      'Профили с неоднозначными исходящими подключениями нельзя использовать в правилах маршрутизации и группах серверов.';

  @override
  String get policyErrorReferenceMissing =>
      'Один или несколько указанных серверов или групп отсутствуют или скрыты.';

  @override
  String get policyErrorIdentityChanged =>
      'Параметры выбранного сервера изменились: подтвердите или замените его перед сохранением.';

  @override
  String get policyErrorMemberUnavailable =>
      'Выбранный участник группы недоступен.';

  @override
  String get policyErrorStrategyUnsupported =>
      'Эта стратегия выбора группы не поддерживается.';

  @override
  String get policyErrorGroupCycle =>
      'Группы серверов не могут ссылаться друг на друга циклически.';

  @override
  String get policyErrorAssetsMissing =>
      'Отсутствуют необходимые списки маршрутизации или геоданные. Обновите их и повторите попытку.';

  @override
  String get policyErrorRuntimeUnsupported =>
      'Эта версия среды выполнения не поддерживает выбранную функцию политики маршрутизации.';

  @override
  String get policyErrorAutoGroupImportDisabled =>
      'Импорт автоматических групп Clash/Mihomo (fallback или url-test) отключён в этой сборке.';

  @override
  String get policyErrorInvalid =>
      'Параметры политики маршрутизации или группы некорректны. Проверьте данные и повторите попытку.';

  @override
  String get policyErrorSessionChanged =>
      'Активная сессия туннеля изменилась. Обновите данные и повторите попытку.';

  @override
  String connectionPolicyGroupExit(String group, String server) {
    return '$group → $server';
  }

  @override
  String connectionPolicyGroupBlocked(String group) {
    return '$group · Заблокировано';
  }

  @override
  String connectionPolicyServerBlocked(String server) {
    return '$server · Заблокировано';
  }

  @override
  String get policyConnectionHistoricalUnavailable =>
      'Предыдущий маршрут (недоступен)';

  @override
  String get policyLiveSnapshotStale =>
      'Статус групп серверов может быть устаревшим. Обновите данные перед изменением выбора.';

  @override
  String get policyLiveSnapshotUnknown =>
      'Статус групп серверов недоступен или нечитаем. Управление в реальном времени отключено.';

  @override
  String get policyLiveUsingPreviousDetail =>
      'Новые изменения маршрутизации ещё не применены в работающем туннеле. Переключение групп приостановлено до применения.';

  @override
  String get policyLivePreviewDisabled =>
      'Просмотр другого профиля. Управление группами доступно только для назначенного профиля.';

  @override
  String get policyLiveCheckNow => 'Проверить сейчас';

  @override
  String get policyLiveChecking => 'Проверка…';

  @override
  String get policyLiveStateReady => 'Готово';

  @override
  String get policyLiveStateDegraded => 'Деградация';

  @override
  String get policyLiveStateChecking => 'Проверка';

  @override
  String get policyLiveStateBlocked => 'Заблокировано';

  @override
  String get policyLiveStateInactive => 'Неактивно';

  @override
  String get policyLiveStateUnknown => 'Неизвестно';

  @override
  String get policyMemberStateActive => 'Активен';

  @override
  String get policyMemberStateAvailable => 'Доступен';

  @override
  String get policyMemberStateUnavailable => 'Недоступен';

  @override
  String policyLiveLatencyMs(int ms) {
    return '$ms мс';
  }

  @override
  String get policyRuleOriginBuiltin => 'Встроенное';

  @override
  String get policyRuleOriginCustom => 'Своё';

  @override
  String get policyRuleOriginManaged => 'Загруженный список';

  @override
  String policyOverlapConflict(String rule) {
    return 'Конфликтует с более ранним правилом ($rule) с другим назначением.';
  }

  @override
  String policyOverlapShadowed(String rule) {
    return 'Частично или полностью перекрыто более ранним правилом ($rule).';
  }

  @override
  String policyOverlapDuplicate(String rule) {
    return 'Дублирует более раннее правило ($rule) с тем же назначением.';
  }

  @override
  String policyCheckAlsoMatches(String summary) {
    return 'Также совпадает с последующими правилами: $summary';
  }

  @override
  String get policyCheckPerAppOverlapBypass =>
      'Приложения со своим назначением в «Приложения» останавливаются на шаге 2 до правил для сайтов.';

  @override
  String get policyCheckPerAppOverlapProxyOnly =>
      'Приложения из списка со своим назначением останавливаются на шаге 2; остальные выбранные следуют этому правилу.';

  @override
  String get policyCheckSiteErrorKept =>
      'Не удалось прочитать правила для сайтов, поэтому проверен только шаг 2 (Приложения).';

  @override
  String policyDnsPathFixed(String name, String address) {
    return 'DNS: фиксированный адрес $address для $name.';
  }

  @override
  String get policyDnsPathFake => 'DNS: локальный ответ FakeDNS.';

  @override
  String policyDnsPathPinned(String target) {
    return 'DNS: закреплён через $target.';
  }

  @override
  String get policyDnsPathPreliminary =>
      'DNS: предварительный удалённый DNS-запрос до маршрутизации.';

  @override
  String get policyDnsPathBlocked => 'DNS: заблокировано политикой.';

  @override
  String policyDnsSystemSuppressed(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other:
          '$count доменов системного DNS подавлено ради защищённой маршрутизации',
      few:
          '$count домена системного DNS подавлены ради защищённой маршрутизации',
      one: '$count домен системного DNS подавлен ради защищённой маршрутизации',
    );
    return '$_temp0';
  }

  @override
  String get policyDnsPreliminaryNote =>
      'Некоторые правила могут вызывать предварительный удалённый DNS-запрос.';

  @override
  String get directSourcesUserLabel =>
      'Ваши правила маршрутизации и приложений';

  @override
  String get directSourcesProfileOwnLabel =>
      'Собственные Direct-маршруты профиля провайдера';

  @override
  String get directSourcesPossibleLoopbackNote =>
      'Включает возможные косвенные пути (например, повторный вход через loopback профиля, непрочитанные списки или альтернативный выбор группы).';

  @override
  String get directSourcesStandardTitle =>
      'Прямой трафик разрешён в стандартном режиме';

  @override
  String directSourcesStandardBody(String sources) {
    return 'Напрямую идёт: $sources. В стандартном режиме эти маршруты работают; строгий режим заблокирует их.';
  }

  @override
  String policyGroupBlockedShort(String name) {
    return '$name · Трафик заблокирован';
  }

  @override
  String policyLiveActiveLabel(String server) {
    return 'Активный сервер: $server';
  }

  @override
  String policyLiveSavedChoice(String server) {
    return 'Сохранённый выбор: $server';
  }

  @override
  String get policyLiveRefresh => 'Обновить';
}
