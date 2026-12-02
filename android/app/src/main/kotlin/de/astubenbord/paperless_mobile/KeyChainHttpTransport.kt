package de.astubenbord.paperless_mobile

import android.content.Context
import android.os.Handler
import android.os.Looper
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import okhttp3.Call
import okhttp3.ConnectionPool
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.Response
import okio.BufferedSink
import java.io.IOException
import java.net.Proxy
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.security.KeyStore
import java.security.Principal
import java.security.cert.X509Certificate
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedKeyManager
import javax.net.ssl.X509TrustManager

internal class KeyChainHttpTransport(private val context: Context, messenger: BinaryMessenger) {
    private val channel = MethodChannel(messenger, "paperless_mobile/keychain_http")
    private val mainThread = Handler(Looper.getMainLooper())
    private val requests = ConcurrentHashMap<Int, Exchange>()
    private val executor = Executors.newCachedThreadPool()
    private val transport = OkHttpClient.Builder()
        .connectionPool(ConnectionPool(0, 1, TimeUnit.SECONDS))
        .followRedirects(false)
        .retryOnConnectionFailure(false)
        .proxy(Proxy.NO_PROXY)
        .build()

    init {
        channel.setMethodCallHandler { call, result ->
            when (call.method) {
                "start" -> {
                    val id = requireNotNull(call.argument<Int>("id"))
                    val exchange = Exchange()
                    check(requests.putIfAbsent(id, exchange) == null)
                    dispatch(result) {
                        try {
                            start(call, id, exchange)
                        } catch (error: Exception) {
                            requests.remove(id, exchange)
                            exchange.cancel()
                            exchange.closeResponse()
                            throw error
                        }
                    }
                }
                "read" -> dispatch(result) { requests[call.arguments<Int>()]?.read() }
                "close" -> {
                    requests.remove(call.arguments<Int>())?.let(::release)
                    result.success(null)
                }
                else -> result.notImplemented()
            }
        }
    }

    private fun dispatch(result: MethodChannel.Result, operation: () -> Any?) {
        executor.execute {
            try {
                result.success(operation())
            } catch (_: MissingKeyChainGrant) {
                result.error("keychain_unavailable", null, null)
            } catch (_: SocketTimeoutException) {
                result.error("timeout", null, null)
            } catch (_: UnknownHostException) {
                result.error("unknown_host", null, null)
            } catch (_: SSLException) {
                result.error("tls_failed", null, null)
            } catch (_: Exception) {
                result.error("transport_failed", null, null)
            }
        }
    }

    fun dispose() {
        channel.setMethodCallHandler(null)
        requests.values.forEach(::release)
        requests.clear()
        executor.shutdown()
    }

    private fun release(exchange: Exchange) {
        exchange.cancel()
        executor.execute(exchange::closeResponse)
    }

    private fun start(call: MethodCall, id: Int, exchange: Exchange): Map<String, Any> {
        val origin = requireNotNull(HttpsOrigin.parse(call.argument<String>("origin")))
        val address = requireNotNull(call.argument<String>("url")).toHttpUrl()
        require(origin.matches(address))
        val identity = ClientIdentity.load(
            context, call.argument("alias"), call.argument("pkcs12"), call.argument("passphrase"),
        )
        val client = clientFor(origin, identity, call)
        val headers = call.argument<Map<String, List<String>>>("headers").orEmpty()
        val method = requireNotNull(call.argument<String>("method"))
        val hasBody = call.argument<Boolean>("upload") == true
        val body = if (hasBody || method in setOf("POST", "PUT", "PATCH")) {
            val length = if (hasBody) {
                headers.entries.firstOrNull { it.key.equals("content-length", true) }
                    ?.value?.singleOrNull()?.toLongOrNull() ?: -1
            } else 0
            requestBody(exchange, id, hasBody, length, call.timeout("sendTimeout"))
        } else null
        val initial = Request.Builder().url(address).method(method, body).apply {
            headers.forEach { (name, values) ->
                require(!name.equals("host", true))
                values.forEach { addHeader(name, it) }
            }
        }.build()
        val redirects = mutableListOf<List<Any>>()
        var request = initial
        val maxRedirects = call.argument<Int>("maxRedirects") ?: 0
        while (true) {
            val response = exchange.execute(client.newCall(request))
            val redirect = response.header("Location")?.let(request.url::resolve)
            val toGet = response.code == 303 && request.method == "POST"
            val follow = response.isRedirect && maxRedirects > 0 &&
                (toGet || request.method == "GET" || request.method == "HEAD")
            if (!follow || !origin.matches(redirect)) {
                return mapOf(
                    "status" to response.code,
                    "message" to response.message,
                    "headers" to response.headers.toMultimap().mapKeys { it.key.lowercase() },
                    "redirect" to (response.isRedirect || redirects.isNotEmpty()),
                    "redirects" to redirects,
                )
            }
            exchange.closeResponse()
            if (redirects.size == maxRedirects) throw IOException("Too many redirects")
            val target = requireNotNull(redirect)
            redirects.add(listOf(response.code, request.method, target.toString()))
            request = request.newBuilder().url(target).apply {
                if (toGet) {
                    get()
                    removeHeader("Content-Length")
                    removeHeader("Content-Type")
                    removeHeader("Transfer-Encoding")
                }
            }.build()
        }
    }

    private fun clientFor(origin: HttpsOrigin, identity: ClientIdentity?, call: MethodCall): OkHttpClient {
        val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(null as KeyStore?)
        }.trustManagers.filterIsInstance<X509TrustManager>().single()
        val keyManager = object : X509ExtendedKeyManager() {
            override fun chooseClientAlias(types: Array<out String>, issuers: Array<out Principal>?, socket: Socket?): String? {
                if (identity == null) return null
                val host = (socket as? SSLSocket)?.handshakeSession?.peerHost
                val usable = types.any { it.substringBefore('_').equals(identity.key.algorithm, true) }
                return "client".takeIf { host.equals(origin.host, true) && socket?.port == origin.port && usable }
            }
            override fun getPrivateKey(alias: String?) = identity?.key?.takeIf { alias == "client" }
            override fun getCertificateChain(alias: String?) = identity?.chain?.takeIf { alias == "client" }
            override fun getClientAliases(type: String?, issuers: Array<out Principal>?) = null
            override fun getServerAliases(type: String?, issuers: Array<out Principal>?) = null
            override fun chooseServerAlias(type: String?, issuers: Array<out Principal>?, socket: Socket?) = null
        }
        // Use a fresh TLS context so a previous session cannot bypass a new KeyChain grant.
        val sslContext = SSLContext.getInstance("TLS").apply {
            init(arrayOf(keyManager), arrayOf(trust), null)
        }
        return transport.newBuilder()
            .sslSocketFactory(VerifiedSocketFactory(sslContext.socketFactory, origin), trust)
            .connectTimeout(call.timeout("connectTimeout", 10_000), TimeUnit.MILLISECONDS)
            .writeTimeout(call.timeout("sendTimeout"), TimeUnit.MILLISECONDS)
            .readTimeout(call.timeout("receiveTimeout"), TimeUnit.MILLISECONDS)
            .build()
    }

    private fun MethodCall.timeout(key: String, default: Long = 0): Long =
        argument<Number>(key)?.toLong() ?: default

    private fun requestBody(
        exchange: Exchange,
        id: Int,
        hasBody: Boolean,
        length: Long,
        timeout: Long,
    ) = object : RequestBody() {
        override fun contentType() = null
        override fun contentLength() = length
        override fun isOneShot() = true

        override fun writeTo(sink: BufferedSink) {
            if (!hasBody) return
            while (true) {
                val data = exchange.upload(timeout) { chunk ->
                    mainThread.post {
                        if (chunk.isDone) return@post
                        channel.invokeMethod("upload", id, object : MethodChannel.Result {
                            override fun success(result: Any?) {
                                chunk.complete(result as ByteArray?)
                            }
                            override fun error(code: String, message: String?, details: Any?) {
                                chunk.completeExceptionally(IOException("Upload failed"))
                            }
                            override fun notImplemented() {
                                chunk.completeExceptionally(IOException("Upload unavailable"))
                            }
                        })
                    }
                } ?: return
                sink.write(data)
            }
        }
    }

    private class Exchange {
        private val bodyLock = Any()
        private var call: Call? = null
        private var response: Response? = null
        private var upload: CompletableFuture<ByteArray?>? = null
        private var closed = false

        fun execute(next: Call): Response {
            synchronized(this) {
                if (closed) throw IOException("Request closed")
                call = next
            }
            val received = next.execute()
            synchronized(this) {
                if (closed) {
                    received.close()
                    throw IOException("Request closed")
                }
                response = received
            }
            return received
        }

        fun read(): ByteArray? = synchronized(bodyLock) {
            val source = synchronized(this) { if (closed) null else response?.body?.source() }
            if (source == null || source.exhausted()) null
            else source.readByteArray(minOf(source.buffer.size, 64L * 1024))
        }

        fun upload(timeout: Long, request: (CompletableFuture<ByteArray?>) -> Unit): ByteArray? {
            val next = CompletableFuture<ByteArray?>()
            synchronized(this) {
                if (closed) throw IOException("Request closed")
                upload = next
            }
            request(next)
            try {
                return if (timeout > 0) next.get(timeout, TimeUnit.MILLISECONDS) else next.get()
            } catch (_: TimeoutException) {
                throw SocketTimeoutException("Timed out waiting for upload data")
            }
        }

        @Synchronized
        fun cancel() {
            closed = true
            call?.cancel()
            upload?.completeExceptionally(IOException("Request closed"))
        }

        fun closeResponse() = synchronized(bodyLock) {
            synchronized(this) { response }?.close()
        }
    }
}

// OkHttp's final hostname check happens after TLS. Enable Conscrypt's check inside the handshake.
private class VerifiedSocketFactory(
    private val delegate: SSLSocketFactory,
    private val origin: HttpsOrigin,
) : SSLSocketFactory() {
    override fun getDefaultCipherSuites() = delegate.defaultCipherSuites
    override fun getSupportedCipherSuites() = delegate.supportedCipherSuites

    override fun createSocket(socket: Socket, host: String, port: Int, autoClose: Boolean): Socket {
        require(host == origin.host && port == origin.port)
        return (delegate.createSocket(socket, host, port, autoClose) as SSLSocket).apply {
            sslParameters = sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
            check(sslParameters.endpointIdentificationAlgorithm == "HTTPS")
        }
    }

    override fun createSocket() = throw UnsupportedOperationException()
    override fun createSocket(host: String, port: Int) = throw UnsupportedOperationException()
    override fun createSocket(host: String, port: Int, local: java.net.InetAddress, localPort: Int) =
        throw UnsupportedOperationException()
    override fun createSocket(host: java.net.InetAddress, port: Int) = throw UnsupportedOperationException()
    override fun createSocket(host: java.net.InetAddress, port: Int, local: java.net.InetAddress, localPort: Int) =
        throw UnsupportedOperationException()
}
