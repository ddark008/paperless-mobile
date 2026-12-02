package de.astubenbord.paperless_mobile

import android.content.Context
import android.security.KeyChain
import android.security.KeyChainException
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.io.ByteArrayInputStream
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate

internal data class HttpsOrigin(val host: String, val port: Int) {
    val authority: String
        get() = if (':' in host) "[$host]:$port" else "$host:$port"

    val url: HttpUrl
        get() = HttpUrl.Builder().scheme("https").host(host).port(port).build()

    fun matches(address: HttpUrl?): Boolean =
        address != null && address.isHttps && address.host == host && address.port == port &&
            address.username.isEmpty() && address.password.isEmpty()

    fun matches(address: String?): Boolean = matches(address?.toHttpUrlOrNull())

    companion object {
        fun parse(address: String?): HttpsOrigin? {
            val url = address?.toHttpUrlOrNull() ?: return null
            val origin = HttpsOrigin(url.host, url.port)
            return origin.takeIf { it.matches(url) }
        }
    }
}

internal class MissingKeyChainGrant : Exception()

internal class ClientIdentity(val key: PrivateKey, val chain: Array<X509Certificate>) {
    companion object {
        fun fromKeyChain(context: Context, alias: String): ClientIdentity {
            try {
                val key = KeyChain.getPrivateKey(context, alias) ?: throw MissingKeyChainGrant()
                val chain = KeyChain.getCertificateChain(context, alias) ?: throw MissingKeyChainGrant()
                if (chain.isEmpty()) throw MissingKeyChainGrant()
                return ClientIdentity(key, chain)
            } catch (_: KeyChainException) {
                throw MissingKeyChainGrant()
            } catch (_: SecurityException) {
                throw MissingKeyChainGrant()
            }
        }

        fun fromPkcs12(bytes: ByteArray, passphrase: String?): ClientIdentity {
            val password = passphrase.orEmpty().toCharArray()
            try {
                val store = KeyStore.getInstance("PKCS12")
                ByteArrayInputStream(bytes).use { store.load(it, password) }
                val alias = store.aliases().toList().first { store.isKeyEntry(it) }
                return ClientIdentity(
                    store.getKey(alias, password) as PrivateKey,
                    store.getCertificateChain(alias).map { it as X509Certificate }.toTypedArray(),
                )
            } finally {
                password.fill('\u0000')
            }
        }

        fun load(context: Context, alias: String?, bytes: ByteArray?, passphrase: String?): ClientIdentity? =
            when {
                alias != null -> fromKeyChain(context, alias)
                bytes != null -> fromPkcs12(bytes, passphrase)
                else -> null
            }
    }
}
