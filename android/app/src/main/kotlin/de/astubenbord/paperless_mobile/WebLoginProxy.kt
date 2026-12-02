package de.astubenbord.paperless_mobile

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException

/** Restricts WebView's destinations without handling TLS or HTTP bodies. */
internal class WebLoginProxy(private val origins: Set<HttpsOrigin>) : Closeable {
    private val server = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
    private val workers = Executors.newCachedThreadPool()
    private val connections = ConcurrentHashMap.newKeySet<Socket>()
    val address = "127.0.0.1:${server.localPort}"

    init {
        workers.execute {
            while (!server.isClosed) {
                val client = try {
                    server.accept()
                } catch (_: IOException) {
                    break
                }
                if (!track(client)) break
                try {
                    workers.execute { connect(client) }
                } catch (_: RejectedExecutionException) {
                    release(client)
                    break
                }
            }
        }
    }

    private fun connect(client: Socket) {
        var remote: Socket? = null
        try {
            client.soTimeout = 5000
            val input = BufferedInputStream(client.getInputStream())
            val target = readConnectTarget(input)
            val origin = origins.firstOrNull { it.authority.equals(target, ignoreCase = true) }
            if (origin == null) {
                client.getOutputStream().write(
                    "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray(),
                )
                return
            }
            val upstream = Socket(Proxy.NO_PROXY)
            remote = upstream
            if (!track(upstream)) return
            upstream.connect(InetSocketAddress(origin.host, origin.port), 10_000)
            client.getOutputStream().write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray())
            client.soTimeout = 0
            workers.execute {
                try {
                    input.copyTo(upstream.getOutputStream())
                    upstream.shutdownOutput()
                } catch (_: IOException) {
                    release(upstream)
                }
            }
            upstream.getInputStream().copyTo(client.getOutputStream())
        } catch (_: IOException) {
            // Socket failure ends this tunnel and is reported by WebView.
        } catch (_: RejectedExecutionException) {
            // The login was closed while the connection was starting.
        } finally {
            remote?.let(::release)
            release(client)
        }
    }

    private fun readConnectTarget(input: BufferedInputStream): String? {
        val headers = ByteArrayOutputStream()
        var suffix = 0
        repeat(8192) {
            val byte = input.read()
            if (byte < 0) return null
            headers.write(byte)
            suffix = (suffix shl 8) or byte
            if (suffix == 0x0d0a0d0a) {
                val request = headers.toString("US-ASCII").substringBefore("\r\n").split(' ')
                return if (request.size == 3 && request[0] == "CONNECT" &&
                    request[2] in setOf("HTTP/1.0", "HTTP/1.1")
                ) request[1] else null
            }
        }
        return null
    }

    private fun track(socket: Socket): Boolean {
        connections.add(socket)
        if (!server.isClosed) return true
        release(socket)
        return false
    }

    private fun release(socket: Socket) {
        connections.remove(socket)
        closeQuietly(socket)
    }

    override fun close() {
        closeQuietly(server)
        connections.forEach(::release)
        workers.shutdownNow()
    }

    private fun closeQuietly(connection: Closeable) {
        try {
            connection.close()
        } catch (_: IOException) {
            // Closing can race with the other end of the tunnel.
        }
    }
}
