package de.astubenbord.paperless_mobile

import android.security.KeyChain
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterFragmentActivity() {
    private lateinit var authentication: MethodChannel
    private lateinit var transport: KeyChainHttpTransport
    private var webLogin: PaperlessWebLogin? = null
    private var choosing = false

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val messenger = flutterEngine.dartExecutor.binaryMessenger
        transport = KeyChainHttpTransport(applicationContext, messenger)
        authentication = MethodChannel(messenger, "paperless_mobile/android_auth")
        authentication.setMethodCallHandler { call, result ->
            when (call.method) {
                "chooseKeyChain" -> {
                    val origin = HttpsOrigin.parse(call.argument<String>("origin"))
                    if (origin == null || choosing) {
                        result.error("keychain_unavailable", null, null)
                    } else {
                        choosing = true
                        try {
                            KeyChain.choosePrivateKeyAlias(this, { alias ->
                                runOnUiThread {
                                    choosing = false
                                    result.success(alias)
                                }
                            }, null, null, origin.host, origin.port, call.argument("alias"))
                        } catch (_: RuntimeException) {
                            choosing = false
                            result.error("keychain_unavailable", null, null)
                        }
                    }
                }
                "webLogin" -> {
                    if (webLogin != null) {
                        result.error("web_login_failed", null, null)
                    } else {
                        val login = PaperlessWebLogin(this) { token, error ->
                            webLogin = null
                            if (error == null) result.success(token) else result.error(error, null, null)
                        }
                        webLogin = login
                        login.start(call)
                    }
                }
                else -> result.notImplemented()
            }
        }
    }

    override fun cleanUpFlutterEngine(flutterEngine: FlutterEngine) {
        webLogin?.finish()
        authentication.setMethodCallHandler(null)
        transport.dispose()
        super.cleanUpFlutterEngine(flutterEngine)
    }
}
