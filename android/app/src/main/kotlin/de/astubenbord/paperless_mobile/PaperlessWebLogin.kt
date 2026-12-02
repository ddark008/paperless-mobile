package de.astubenbord.paperless_mobile

import android.app.Dialog
import android.graphics.Bitmap
import android.net.Uri
import android.net.http.SslError
import android.view.ViewGroup
import android.webkit.ClientCertRequest
import android.webkit.CookieManager
import android.webkit.RenderProcessGoneDetail
import android.webkit.SslErrorHandler
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebStorage
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
import io.flutter.plugin.common.MethodCall
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import org.json.JSONObject
import java.io.ByteArrayInputStream

internal class PaperlessWebLogin(
    private val activity: MainActivity,
    private val complete: (token: String?, error: String?) -> Unit,
) {
    private var dialog: Dialog? = null
    private var webView: WebView? = null
    private var finished = false

    fun start(call: MethodCall) {
        val address = call.argument<String>("server")?.toHttpUrlOrNull()
        val paperless = HttpsOrigin.parse(address?.toString())
        val providerPath = call.argument<String>("providerPath")
        val alias = call.argument<String>("alias")
        val bytes = call.argument<ByteArray>("pkcs12")
        val selectedOrigin = HttpsOrigin.parse(call.argument<String>("keyChainOrigin"))
        if (address == null || paperless == null || address.query != null || address.fragment != null ||
            (alias != null && selectedOrigin != paperless)
        ) {
            finish(error = if (alias != null && selectedOrigin != paperless) "keychain_origin" else "web_login_failed")
            return
        }
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
            finish(error = "webview_update")
            return
        }
        Thread {
            try {
                val identity = ClientIdentity.load(
                    activity.applicationContext, alias, bytes, call.argument("passphrase"),
                )
                activity.runOnUiThread {
                    if (!finished) {
                        try {
                            open(address.toString(), paperless, providerPath, identity)
                        } catch (_: Exception) {
                            finish(error = "web_login_failed")
                        }
                    }
                }
            } catch (_: MissingKeyChainGrant) {
                activity.runOnUiThread { finish(error = "keychain_unavailable") }
            } catch (_: Exception) {
                activity.runOnUiThread { finish(error = "web_login_failed") }
            }
        }.start()
    }

    private fun open(
        address: String,
        paperless: HttpsOrigin,
        providerPath: String?,
        identity: ClientIdentity?,
    ) {
        val view = WebView(activity)
        webView = view
        val bridge = "PaperlessWebLogin"
        val origin = JSONObject.quote(paperless.url.toString().trimEnd('/'))
        val root = address.trimEnd('/')
        val loginPage = "$root/accounts/login/"
        val loginPath = Uri.parse(loginPage).encodedPath
        val script = tokenScript(origin, JSONObject.quote("$root/api/profile/"))
        view.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            cacheMode = WebSettings.LOAD_NO_CACHE
        }
        CookieManager.getInstance().setAcceptThirdPartyCookies(view, false)
        WebViewCompat.addWebMessageListener(
            view, bridge, setOf(paperless.url.toString().trimEnd('/')),
        ) { source, message, origin, isMainFrame, _ ->
            if (isMainFrame && paperless.matches(origin.toString()) && paperless.matches(source.url)) {
                val token = message.data
                if (token == "fetch_failed") {
                    finish(error = "web_login_failed")
                } else if (token != null && token.matches(Regex("[0-9a-f]{40}"))) {
                    finish(token)
                }
            }
        }
        view.webViewClient = object : WebViewClient() {
            private var submitted = false

            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                val blocked = request.isForMainFrame && request.url.scheme != "https"
                if (blocked) view.post { finish(error = "web_login_failed") }
                return blocked
            }

            override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? {
                if (request.url.scheme != "http") return null
                if (request.isForMainFrame) {
                    activity.runOnUiThread { finish(error = "web_login_failed") }
                }
                return WebResourceResponse(
                    "text/plain", "UTF-8", 403, "Forbidden", emptyMap(),
                    ByteArrayInputStream(byteArrayOf()),
                )
            }

            override fun onPageStarted(view: WebView, url: String, favicon: Bitmap?) {
                if (Uri.parse(url).scheme != "https") {
                    view.stopLoading()
                    view.post { finish(error = "web_login_failed") }
                }
            }

            override fun onReceivedClientCertRequest(view: WebView, request: ClientCertRequest) {
                // Chromium verifies server trust and hostname before requesting a client key.
                if (!finished && identity != null) {
                    request.proceed(identity.key, identity.chain)
                } else {
                    request.ignore()
                }
            }

            override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
                handler.cancel()
            }

            override fun onReceivedError(view: WebView, request: WebResourceRequest, error: WebResourceError) {
                if (request.isForMainFrame) finish(error = "web_login_failed")
            }

            override fun onRenderProcessGone(view: WebView, detail: RenderProcessGoneDetail): Boolean {
                finish(error = "web_login_failed")
                return true
            }

            override fun onPageFinished(view: WebView, url: String) {
                if (!finished && paperless.matches(url) && paperless.matches(view.url)) {
                    if (providerPath != null && Uri.parse(url).encodedPath == loginPath) {
                        if (!submitted) {
                            submitted = true
                            view.evaluateJavascript(
                                providerScript(origin, JSONObject.quote(loginPath), JSONObject.quote(providerPath)),
                                null,
                            )
                        }
                    } else {
                        view.evaluateJavascript(script, null)
                    }
                }
            }
        }

        val loginDialog = Dialog(activity)
        dialog = loginDialog
        loginDialog.setContentView(view)
        loginDialog.setOnDismissListener { finish() }
        loginDialog.show()
        loginDialog.window?.setLayout(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)

        // This app's sign-in WebView is its only WebView. Start with no previous login or TLS choice.
        CookieManager.getInstance().removeAllCookies {
            if (!finished) {
                WebStorage.getInstance().deleteAllData()
                view.clearCache(true)
                WebView.clearClientCertPreferences {
                    if (!finished) view.loadUrl(if (providerPath == null) address else loginPage)
                }
            }
        }
    }

    fun finish(token: String? = null, error: String? = null) {
        if (finished) return
        finished = true
        dialog?.setOnDismissListener(null)
        dialog?.dismiss()
        webView?.let { view ->
            view.stopLoading()
            (view.parent as? ViewGroup)?.removeView(view)
            view.destroy()
            WebStorage.getInstance().deleteAllData()
            CookieManager.getInstance().removeAllCookies {
                CookieManager.getInstance().flush()
                WebView.clearClientCertPreferences { complete(token, error) }
            }
        } ?: complete(token, error)
    }

    private fun providerScript(origin: String, loginPath: String, providerPath: String) = """
        (() => {
          if (location.origin !== $origin || location.pathname !== $loginPath) return;
          for (const form of document.querySelectorAll('form[action]')) {
            if (form.method !== 'post') continue;
            let action;
            try { action = new URL(form.action); } catch (_) { continue; }
            if (action.origin === $origin && action.pathname === $providerPath) {
              HTMLFormElement.prototype.submit.call(form);
              return;
            }
          }
        })();
    """.trimIndent()

    private fun tokenScript(origin: String, profile: String) = """
        (async () => {
          if (location.origin !== $origin || !window.PaperlessWebLogin ||
              window.paperlessProfileCheck) return;
          window.paperlessProfileCheck = true;
          const profile = $profile;
          const options = {
            credentials: 'same-origin', redirect: 'error', cache: 'no-store',
            headers: { Accept: 'application/json' }
          };
          try {
            const response = await fetch(profile, options);
            if (!response.ok) return;
            const data = await response.json();
            if (typeof data.auth_token === 'string' && data.auth_token.length) {
              window.PaperlessWebLogin.postMessage(data.auth_token);
              return;
            }
            if (!Object.prototype.hasOwnProperty.call(data, 'auth_token')) return;
            const cookies = document.cookie.split(';').map(cookie => cookie.trim());
            const prefixed = cookies.filter(cookie => /^[^=]*csrftoken=/.test(cookie));
            const csrf = cookies.find(cookie => cookie.startsWith('csrftoken=')) ??
              (prefixed.length === 1 ? prefixed[0] : null);
            const csrfValue = csrf?.slice(csrf.indexOf('=') + 1) ??
              document.querySelector('input[name=csrfmiddlewaretoken]')?.value;
            if (!csrfValue) throw new Error();
            const marker = 'paperless-mobile:' + profile;
            if (sessionStorage.getItem(marker)) return;
            sessionStorage.setItem(marker, 'created');
            const created = await fetch(profile + 'generate_auth_token/', {
              ...options, method: 'POST',
              headers: { ...options.headers, 'X-CSRFToken': csrfValue }
            });
            if (!created.ok) throw new Error();
            window.PaperlessWebLogin.postMessage(await created.json());
          } catch (_) {
            if (location.origin === $origin) window.PaperlessWebLogin.postMessage('fetch_failed');
          }
        })();
    """.trimIndent()
}
