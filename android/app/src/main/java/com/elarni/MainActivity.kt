package com.elarni

import android.Manifest
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings as AndroidSettings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.snapshots.SnapshotStateMap
import androidx.compose.runtime.setValue
import androidx.core.content.FileProvider
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

class InteractionModel : ViewModel() {
    var incoming by mutableStateOf<String?>(null)
    // ACTION_VIEW and ACTION_SEND inputs come from web pages and other apps; AppUI asks about them first.
    var linkImport by mutableStateOf<Pair<String, ImportQuestion>?>(null)
    var linkConnect by mutableStateOf(false)
    var linkStop by mutableStateOf(false)
    var restore by mutableStateOf<String?>(null)
    var perAppImport by mutableStateOf<String?>(null)
    var fileAction = "import"
    var export: ByteArray? = null
    /** What to say once [export] is saved, instead of "File saved." */
    var exportNotice: String? = null
    var camera: Uri? = null
    var share by mutableStateOf<JSONObject?>(null)
    var dismissEditor by mutableStateOf(false)
    var notice by mutableStateOf<String?>(null)
    var importDestination by mutableStateOf<String?>(null)
    /** The link Enter subscription URL holds while its dialog is open, null while closed: in memory only, gone with the dialog. */
    var subscriptionURL by mutableStateOf<String?>(null)
    /** Set while the typed link's add runs, and the reason a refused link stays under the field: both live here beside the
     *  link, so a dialog recreated with its activity, as after a rotation, keeps Add disabled and the reason shown. */
    var subscriptionURLPending by mutableStateOf(false)
    var subscriptionURLError by mutableStateOf<String?>(null)
    /** Opens Enter subscription URL with an empty field. */
    fun openSubscriptionURL() { subscriptionURL = ""; subscriptionURLError = null }
    /** New server's draft by field name while its dialog is open, null while closed; with it the running add and the field
     *  the core named to fix ([newServerField]) or the import's reason ([newServerMessage]), so a recreated dialog keeps
     *  them. In memory only: typed secrets go with the dialog. */
    var newServer by mutableStateOf<Map<String, String>?>(null)
    var newServerPending by mutableStateOf(false)
    var newServerField by mutableStateOf<String?>(null)
    var newServerMessage by mutableStateOf<String?>(null)
    /** Opens New server on a blank VLESS form. */
    fun openNewServer() {
        newServer = mapOf("protocol" to "vless", "method" to "2022-blake3-aes-128-gcm", "transport" to "tcp", "security" to "tls")
        newServerField = null; newServerMessage = null
    }
    var importing = false
    var importSources = emptyList<String>()
    var importRoutes = emptyList<String>()
    var reviewingEditor = false
    /** Set while the open editor has unsaved edits: saves them for the move the user asked for. */
    var leaveSave: ((String) -> Unit)? = null
    /** The open routing editor's Save, which the top bar's Save calls. */
    var editorSave: (() -> Unit)? = null
    /** The move a draft save was started for ("back", "top", "tab <page>", "open <detail> <id>"); AppUI runs it once the draft is stored. */
    var leaveAfterSave: String? = null
    var leave by mutableStateOf<String?>(null)
    /** "saving" from a flipped switch until its save ends, then "saved" for a moment; the top bar shows it. */
    var saveStatus by mutableStateOf("")
    var lastErrorEvent = -1L
    var lastUnresolvedNoticeEvent = 0L
    /** The state's event when this screen first showed it; an event from before shows only while its error stands
     *  ([Repository.eventMessage]). */
    var openedEvent: Long? = null
    var consentGeneration: Long? = null
    private val drafts = mutableMapOf<String, MutableState<String>>()
    private val fieldDrafts = mutableMapOf<String, SnapshotStateMap<String, String>>()
    fun draft(key: String, initial: () -> String): MutableState<String> = drafts.getOrPut(key) { mutableStateOf(initial()) }
    fun fields(key: String, initial: () -> Map<String, String>): SnapshotStateMap<String, String> = fieldDrafts.getOrPut(key) { mutableStateMapOf<String, String>().apply { putAll(initial()) } }
    fun discardDrafts() { drafts.clear(); fieldDrafts.clear(); reviewingEditor = false; leaveAfterSave = null; if (saveStatus == "saving") saveStatus = "" }
    fun discardDrafts(prefixes: List<String>) {
        drafts.keys.removeAll { key -> prefixes.any(key::startsWith) }
        fieldDrafts.keys.removeAll { key -> prefixes.any(key::startsWith) }
        reviewingEditor = false; leaveAfterSave = null
        // A switch still waiting out its pause went with the draft.
        if (saveStatus == "saving") saveStatus = ""
    }
}

/** HyperOS/MIUI's and MagicOS's own permission to read the installed apps, which the manifest declares. */
private const val INSTALLED_APPS = "com.android.permission.GET_INSTALLED_APPS"

class MainActivity : ComponentActivity() {
    private var secureWindowCount = 0
    fun acquireSecureWindow() {
        if (secureWindowCount++ == 0) window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
    }
    fun releaseSecureWindow() {
        if (secureWindowCount > 0 && --secureWindowCount == 0) window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
    }
    private val app get() = application as ElarniApplication
    val repository get() = app.repository
    lateinit var interaction: InteractionModel
        private set
    private val vpnConsent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val generation = interaction.consentGeneration; interaction.consentGeneration = null
        if (generation != null && repository.isCurrentRequest(generation)) {
            if (result.resultCode == RESULT_OK) connect(generation) else repository.report(AppFailure("vpn_consent_required"))
        }
    }
    private val notifications = registerForActivityResult(ActivityResultContracts.RequestPermission()) { /* The foreground connection remains accessible in Android's active-apps UI. */ }
    // Each answer to the reminders' notification request makes Settings check the notifications again.
    var notificationAnswers by mutableIntStateOf(0)
    private val reminderNotifications = registerForActivityResult(ActivityResultContracts.RequestPermission()) { notificationAnswers++ }
    /** Android 13 and later show an app's notifications only once it may post them. */
    fun notificationsDenied() = Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED
    fun askNotifications() = reminderNotifications.launch(Manifest.permission.POST_NOTIFICATIONS)
    // After a final no, Android shows no dialog, and notifications turned off in its settings stay off with the permission; only those settings turn them on.
    fun allowNotifications() {
        if (notificationsDenied() && (notificationAnswers == 0 || shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS))) askNotifications()
        else try { startActivity(Intent(AndroidSettings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(AndroidSettings.EXTRA_APP_PACKAGE, packageName)) }
        catch (_: ActivityNotFoundException) { appSettings() }
    }
    private val openFile = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri -> if (uri != null) read(uri, interaction.fileAction) }
    private val createFile = registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val bytes = interaction.export; interaction.export = null
        val notice = interaction.exportNotice; interaction.exportNotice = null
        if (uri != null && bytes != null) repository.scope.launch {
            try {
                contentResolver.openOutputStream(uri, "wt")?.use { it.write(bytes) } ?: throw AppFailure("file_unavailable")
                withContext(Dispatchers.Main) { interaction.notice = notice ?: tr(R.string.file_saved) }
            }
            catch (_: Exception) { repository.report(AppFailure("file_unavailable")) }
        }
        else if (uri != null) repository.report(AppFailure("export_expired"))
    }
    // Each answer to the camera permission makes the QR screen check it again.
    var cameraAnswers by mutableIntStateOf(0)
    private val cameraPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { cameraAnswers++ }
    fun cameraAllowed() = checkSelfPermission(Manifest.permission.CAMERA) == android.content.pm.PackageManager.PERMISSION_GRANTED
    // After a final no, Android shows no dialog; only the app's settings can turn the camera on.
    fun allowCamera() = if (cameraAnswers > 0 && !shouldShowRequestPermissionRationale(Manifest.permission.CAMERA)) appSettings() else cameraPermission.launch(Manifest.permission.CAMERA)
    // Each answer to a location request makes Settings check the Wi-Fi rule's access again.
    var wifiAnswers by mutableIntStateOf(0)
    private val backgroundLocation = registerForActivityResult(ActivityResultContracts.RequestPermission()) { wifiAnswers++ }
    // Android grants location while in use first; all the time is a second request, answered on Android's own screen.
    private val location = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { granted ->
        wifiAnswers++
        if (granted[Manifest.permission.ACCESS_FINE_LOCATION] == true) backgroundLocation.launch(Manifest.permission.ACCESS_BACKGROUND_LOCATION)
    }
    fun allowWiFiNames() {
        val fine = checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == android.content.pm.PackageManager.PERMISSION_GRANTED
        when {
            !getSystemService(android.location.LocationManager::class.java).isLocationEnabled -> systemScreen(Intent(android.provider.Settings.ACTION_LOCATION_SOURCE_SETTINGS))
            // After a final no, Android shows no dialog; only the app's settings can allow it.
            wifiAnswers > 0 && !shouldShowRequestPermissionRationale(if (fine) Manifest.permission.ACCESS_BACKGROUND_LOCATION else Manifest.permission.ACCESS_FINE_LOCATION) -> appSettings()
            fine -> backgroundLocation.launch(Manifest.permission.ACCESS_BACKGROUND_LOCATION)
            else -> location.launch(arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION))
        }
    }
    private val camera = registerForActivityResult(ActivityResultContracts.TakePicture()) { success ->
        val uri = interaction.camera; interaction.camera = null
        if (success && uri != null) read(uri, "qr")
    }
    // An update installs by itself only while no screen of the app shows.
    override fun onStart() { super.onStart(); UpdateCheck.foreground = true }
    override fun onStop() { UpdateCheck.foreground = false; super.onStop() }
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        interaction = ViewModelProvider(this)[InteractionModel::class.java]
        // The system may end the process while a picker or the camera is open; the ViewModel is new then.
        savedInstanceState?.let { saved ->
            saved.getString("fileAction")?.let { interaction.fileAction = it }
            if (interaction.camera == null) interaction.camera = saved.getString("camera")?.let(Uri::parse)
        }
        setContent { ElarniUI(this) }
        if (savedInstanceState == null) receive(intent)
        repository.scope.launch { repository.awaitReady(); repository.maintenance() }
    }
    // Home's speed line needs the counters only while the app is in front.
    override fun onResume() { super.onResume(); repository.inFront = true }
    override fun onPause() { repository.inFront = false; super.onPause() }
    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString("fileAction", interaction.fileAction)
        interaction.camera?.let { outState.putString("camera", it.toString()) }
    }
    override fun onNewIntent(intent: Intent) { super.onNewIntent(intent); setIntent(intent); receive(intent) }
    private fun receive(intent: Intent) {
        // Recents reopens a task with the Intent that first opened it, which asks for nothing new.
        if (intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0) return
        if (intent.action == ACTION_OPEN_CONNECT) {
            val token = runCatching { intent.getStringExtra(EXTRA_CONNECT_TOKEN) }.getOrNull()
            when (openConnectOutcome(internalConnectToken(this), intent.action, token)) {
                OpenConnectOutcome.CONNECT -> connect()
                OpenConnectOutcome.CONFIRM -> interaction.linkConnect = true
                OpenConnectOutcome.IGNORE -> {}
            }
            return
        }
        if (intent.action == Intent.ACTION_VIEW) intent.dataString?.let { link ->
            when (classifyViewLink(link, repository.state.value.controlConnection)) {
                ViewLinkAction.CONNECT -> interaction.linkConnect = true
                ViewLinkAction.DISCONNECT -> interaction.linkStop = true
                ViewLinkAction.STATUS -> interaction.notice = tr(R.string.connection, repository.state.value.connection)
                ViewLinkAction.IMPORT -> ask(link)
            }
        }
        if (intent.action == Intent.ACTION_SEND) {
            var text: String? = null; var stream: Uri? = null
            // Any app may send this; an extra that is no Uri is ignored, not cast, and so are extras of a class this app lacks, which throw.
            @Suppress("DEPRECATION") runCatching { text = intent.getStringExtra(Intent.EXTRA_TEXT); stream = intent.extras?.get(Intent.EXTRA_STREAM) as? Uri }
            // Externally supplied ACTION_SEND payloads require the same confirmation dialog as ACTION_VIEW.
            text?.let(::ask)
            stream?.let { read(it, if (intent.type?.startsWith("image/") == true) "qr" else "import", confirm = true) }
        }
    }
    private var asking: Job? = null
    /** Asks before [text] adds anything, naming what and from which address. A text that adds nothing is reported instead. */
    private fun ask(text: String) {
        asking?.cancel()
        asking = repository.scope.launch {
            try {
                val question = ImportQuestion.of(text)
                withContext(Dispatchers.Main) { interaction.linkImport = text to question }
            } catch (error: AppFailure) { repository.report(error) }
        }
    }
    fun connect(generation: Long = repository.beginConnectionRequest()) {
        repository.scope.launch {
            repository.awaitReady()
            withContext(Dispatchers.Main) {
                if (!repository.isCurrentRequest(generation)) return@withContext
                val catalog = Catalog(repository.state.value.catalog)
                val problem = connectPreflightError(repository.catalogError, catalog)
                if (problem != null) { repository.report(AppFailure(problem)); return@withContext }
                val vpn = catalog.settings.optBoolean("xrayTunEnabled", true)
                val consent = if (vpn) VpnService.prepare(this@MainActivity) else null
                if (consent != null) {
                    interaction.consentGeneration = generation
                    try { vpnConsent.launch(consent) }
                    catch (_: ActivityNotFoundException) { interaction.consentGeneration = null; repository.report(AppFailure("system_screen_unavailable")) }
                }
                else {
                    if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED) notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
                    repository.scope.launch { try { repository.requestConnect(generation = generation) } catch (error: Exception) { if (error !is AppFailure || error.code != "cancelled") repository.report(error) } }
                }
            }
        }
    }
    /** [failed] gets the failure, whose [AppFailure.source] names a subscription an import kept with its failed first download. */
    fun run(command: String, args: JSONObject = JSONObject(), failed: (AppFailure?) -> Unit = {}, done: (JSONObject) -> Unit = {}) {
        // Only an approval continues an import; an import whose review vanished must not move a later save.
        if (command !in listOf("import", "addSubscription", "approveSource", "approveResource")) interaction.importing = false
        if (command == "import" || command == "addSubscription") {
            val current = Catalog(repository.state.value.catalog)
            interaction.importing = true
            interaction.importSources = sourcesSnapshot(current)
            interaction.importRoutes = routingSnapshot(current)
        }
        val work: suspend (ended: () -> Boolean) -> Unit = { ended ->
            try {
                val result = if (command == "ping") repository.ping(args) else repository.execute(command, args, ended)
                withContext(Dispatchers.Main) {
                    if (command == "reject") { interaction.reviewingEditor = false; interaction.leaveAfterSave = null; interaction.importing = false }
                    if (interaction.importing && result.optBoolean("saved")) {
                        val current = Catalog(repository.state.value.catalog)
                        interaction.importDestination = postImportTab(
                            interaction.importSources,
                            sourcesSnapshot(current),
                            interaction.importRoutes,
                            routingSnapshot(current),
                        )
                        interaction.importing = false
                    }
                    if (interaction.reviewingEditor && result.optBoolean("saved")) {
                        interaction.reviewingEditor = false
                        // Saved for a move: AppUI closes the editor and goes where the user was heading.
                        val move = interaction.leaveAfterSave; interaction.leaveAfterSave = null
                        if (move != null) interaction.leave = move else interaction.dismissEditor = true
                    }
                    if (result.optBoolean("reconnectAfterReview")) interaction.notice = tr(R.string.destination_approved_tap_connect)
                    resultNotice(result)?.let { interaction.notice = it }
                    done(result)
                }
            }
            catch (error: Exception) {
                // Keep continuation flags only while an approval warning remains active.
                withContext(Dispatchers.Main) {
                    if (command !in listOf("approveSource", "approveResource") || repository.state.value.approval == null) {
                        interaction.reviewingEditor = false; interaction.leaveAfterSave = null; interaction.importing = false
                    }
                    // A subscription the import added whose first download failed opens with its error, Refresh and Download options.
                    (error as? AppFailure)?.source?.let { interaction.leave = "open source $it" }
                    failed(error as? AppFailure)
                }
            }
        }
        if (command == "refresh") repository.subscriptionUpdate(work) else repository.scope.launch { work { false } }
    }
    private var refreshPass: kotlinx.coroutines.Job? = null
    /** Refreshes in turn as one update. It stops at a review, which a later refresh would clear or replace before the
     *  user sees it, and at a Cancel, which ends the update and not only the download it interrupted. A second call
     *  while a pass runs (two taps before the button turns off, a pull during it) gets that pass, not a second one. */
    @Synchronized fun refreshAll(ids: List<String>): kotlinx.coroutines.Job = refreshPass?.takeIf { it.isActive } ?:
        repository.subscriptionUpdate { ended ->
            for (id in ids) {
                if (ended() || repository.state.value.approval != null) break
                try {
                    resultNotice(repository.execute("refresh", obj("id" to id), ended))?.let { withContext(Dispatchers.Main) { interaction.notice = it } }
                } catch (_: AppFailure) { }
            }
        }.also { refreshPass = it }
    /** What a refresh or restore that applied did beside it, as one notice: a second notice would replace the first before
     *  it shows. A refresh replaced the selected server, or took an app's server; a restore found no server for an app. */
    private fun resultNotice(result: JSONObject): String? = listOfNotNull(
        tr(R.string.selected_server_replaced).takeIf { result.optBoolean("selectedServerReplaced") },
        result.strings("perAppTargetsLeft").takeIf { it.isNotEmpty() }?.let { appsText(R.plurals.per_app_target_server_left, it) },
        result.strings("perAppTargetsChained").takeIf { it.isNotEmpty() }?.let { appsText(R.plurals.per_app_target_server_chained, it) },
        result.strings("perAppTargetsRouted").takeIf { it.isNotEmpty() }?.let { appsText(R.plurals.backup_restored_per_app_targets, it) },
    ).joinToString(" ").ifEmpty { null }
    /** Saves an editor's draft and closes the editor, or with [move] makes that move, once the draft is stored. */
    fun saveReviewed(command: String, args: JSONObject, move: String? = null) {
        interaction.reviewingEditor = true; interaction.leaveAfterSave = move
        run(command, args)
    }
    /** A save the top bar reports: "Saving…", then "Saved". */
    fun runShown(command: String, args: JSONObject, failed: () -> Unit = {}, done: (JSONObject) -> Unit = {}) {
        interaction.saveStatus = "saving"
        // A save that stopped at a review is not stored yet.
        run(command, args, { interaction.saveStatus = ""; failed() }) { if (it.optBoolean("saved")) { interaction.saveStatus = "saved"; done(it) } else interaction.saveStatus = "" }
    }
    // The VPN excludes this app (Platform.kt), so while connected, test cores, direct TCP and ICMP
    // reach other servers outside the tunnel; only the selected server's proxy test uses the tunnel.
    fun testServers(ids: List<String>, sourceId: String = "") =
        run("ping", Settings.probeArgs(Catalog(repository.state.value.catalog).settings, ids).put("sourceId", sourceId))
    fun checkExit(id: String) = run("ping", Settings.exitArgs(id))
    fun paste() {
        val text = getSystemService(ClipboardManager::class.java).primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()
        if (text.isNullOrBlank()) interaction.notice = tr(R.string.the_clipboard_is_empty_copy_a)
        else interaction.incoming = text
    }
    // A device without Android's document picker (some TV boxes) has no app for these; the launch throws instead.
    fun pick(action: String) {
        interaction.fileAction = action
        try { openFile.launch(if (action == "qr") arrayOf("image/*") else arrayOf("*/*")) }
        catch (_: ActivityNotFoundException) { repository.report(AppFailure("picker_unavailable")) }
    }
    /** Asks where to save [InteractionModel.export] as [name]. */
    private fun createDocument(name: String) {
        try { createFile.launch(name) }
        catch (_: ActivityNotFoundException) { interaction.export = null; interaction.exportNotice = null; repository.report(AppFailure("picker_unavailable")) }
    }
    fun photographQR() {
        try {
            val file = File(cacheDir, "shared").apply { mkdirs() }.resolve("camera-qr.jpg")
            val uri = FileProvider.getUriForFile(this, "$packageName.files", file)
            interaction.camera = uri; camera.launch(uri)
        } catch (_: Exception) { repository.report(AppFailure("camera_unavailable")) }
    }
    private fun read(uri: Uri, action: String, confirm: Boolean = false) {
        repository.scope.launch {
            try {
                val limit = (if (action == "restore") 12 else if (action == "qr") 8 else 4) * 1024 * 1024
                val bytes = contentResolver.openInputStream(uri)?.use { it.readBounded(limit) } ?: throw AppFailure("file_unavailable")
                val text = if (action == "qr") Native.qr(bytes) else Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()
                withContext(Dispatchers.Main) {
                    when (importDestination(action, confirm)) {
                        ImportDestination.RESTORE -> interaction.restore = text
                        ImportDestination.PER_APP -> interaction.perAppImport = text
                        ImportDestination.CONFIRM -> ask(text)
                        ImportDestination.DIRECT -> interaction.incoming = text
                    }
                }
            } catch (error: Exception) { repository.report(if (error is AppFailure) error else AppFailure("file_unavailable")) }
        }
    }
    fun save(text: String, name: String, notice: String? = null) { interaction.export = text.toByteArray(Charsets.UTF_8); interaction.exportNotice = notice; createDocument(name) }
    // Outside the repository lock, so a mark lands while a connect is stuck.
    fun markRecording() {
        repository.scope.launch {
            try {
                repository.engine.markRecording()
                val time = java.time.LocalTime.now().withNano(0)
                withContext(Dispatchers.Main) { interaction.notice = tr(R.string.problem_marked_at, time.toString()) }
            } catch (error: Exception) { repository.report(if (error is AppFailure) error else AppFailure("recording_failed")) }
        }
    }
    fun saveRecording() {
        repository.scope.launch {
            try {
                val bytes = repository.engine.exportRecording()
                withContext(Dispatchers.Main) { interaction.export = bytes; interaction.exportNotice = null; createDocument("elarni-recording.zip") }
            } catch (error: Exception) { repository.report(if (error is AppFailure) error else AppFailure("recording_failed")) }
        }
    }
    fun copy(text: String, sensitive: Boolean = false) { getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("Elarni", text).apply {
        // Android 13 and later then keep the text out of the clipboard preview.
        if (sensitive) description.extras = android.os.PersistableBundle().apply { putBoolean("android.content.extra.IS_SENSITIVE", true) }
    }) }
    fun shareText(text: String) = systemScreen(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text), tr(R.string.share_profile)))
    fun shareQR(png: String) = shareFile("profile-qr.png", "image/png", tr(R.string.share_qr_code)) { android.util.Base64.decode(png, android.util.Base64.DEFAULT) }
    fun shareFile(name: String, type: String, title: String, content: () -> ByteArray) {
        try {
            val file = File(cacheDir, "shared").apply { mkdirs() }.resolve(name)
            file.writeBytes(content())
            val uri = FileProvider.getUriForFile(this, "$packageName.files", file)
            startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType(type).putExtra(Intent.EXTRA_STREAM, uri).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION), title))
        } catch (_: Exception) { repository.report(AppFailure("file_unavailable")) }
    }
    fun openURL(url: String, telegram: Boolean = false) {
        try {
            // A link that only opens, a provider's support page say, may have a fragment (D-9c).
            if (!UpdateCheck.canOpenBrowserUrl(url, telegram = telegram)) throw AppFailure("invalid_target")
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (_: Exception) { repository.report(AppFailure("link_unavailable")) }
    }
    // Builds for TVs and some vendors leave out screens of Android's own, such as its VPN settings.
    private fun systemScreen(intent: Intent) {
        try { startActivity(intent) } catch (_: ActivityNotFoundException) { repository.report(AppFailure("system_screen_unavailable")) }
    }
    fun vpnSettings() = systemScreen(Intent(AndroidSettings.ACTION_VPN_SETTINGS))
    fun networkSettings() = systemScreen(Intent(AndroidSettings.ACTION_WIRELESS_SETTINGS))
    fun appSettings() = systemScreen(Intent(AndroidSettings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")))
    /** Xiaomi's and Honor's systems show an app no other installed apps until their own permission allows it, which the
     *  app's page in Android's settings grants; other systems have no such permission. */
    fun installedAppsHidden(): Boolean = runCatching { packageManager.getPermissionInfo(INSTALLED_APPS, 0) }.isSuccess &&
        checkSelfPermission(INSTALLED_APPS) != android.content.pm.PackageManager.PERMISSION_GRANTED
    fun batteryExempt(): Boolean = getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(packageName)
    // Some builds drop Android's dialog or its list; the app's own page still reaches the battery setting.
    fun allowBackground() {
        for (intent in listOf(Intent(AndroidSettings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName")), Intent(AndroidSettings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)))
            try { startActivity(intent); return } catch (_: ActivityNotFoundException) { }
        appSettings()
    }
    fun resetApp() { repository.scope.launch { repository.reset() } }

    internal enum class ImportDestination { DIRECT, CONFIRM, RESTORE, PER_APP }
    companion object {
        internal fun importDestination(action: String, confirm: Boolean): ImportDestination = when {
            action == "restore" -> ImportDestination.RESTORE
            action == "perApp" -> ImportDestination.PER_APP
            confirm -> ImportDestination.CONFIRM
            else -> ImportDestination.DIRECT
        }

        internal fun sourcesSnapshot(catalog: Catalog): List<String> =
            catalog.sources.map { it.string("id") + ":" + it.optDouble("lastSuccessfulFetch", 0.0) } +
                catalog.nodes.map { it.string("configurationRevision", it.string("id")) }

        internal fun routingSnapshot(catalog: Catalog): List<String> =
            catalog.routes.map { route ->
                listOf(
                    route.string("id"),
                    route.string("name"),
                    route.optBoolean("enabled", true).toString(),
                    route.optBoolean("edited").toString(),
                    Catalog.canonical(route.mapObject("profile")),
                    route.optDouble("nextManagedRefreshAt", 0.0).toString(),
                ).joinToString(":")
            } + listOf("assignments:" + Catalog.canonical(catalog.assignments))

        /** Jumps to Routing only when an import changed routing profiles/assignments without changing subscriptions or servers. */
        internal fun postImportTab(
            beforeSources: List<String>,
            afterSources: List<String>,
            beforeRouting: List<String>,
            afterRouting: List<String>,
        ): String = if (afterSources == beforeSources && afterRouting != beforeRouting) "routing" else "home"
    }
}
