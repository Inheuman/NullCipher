package com.ironvault.app

import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

class WebAuthnException(message: String) : Exception(message)

/**
 * Minimal, dependency-free WebAuthn/FIDO2 implementation used by the Credential Manager
 * passkey provider (API 34+). Pure Kotlin over java.security, so every piece is unit-testable:
 *
 *  - a tiny CBOR encoder (the subset WebAuthn needs: ints, byte/text strings, maps)
 *  - COSE_Key (EC2 / P-256 / ES256) construction
 *  - authenticator data (rpIdHash, flags, signCount, attested credential data)
 *  - "none" attestation objects
 *  - ES256 signatures in the raw r||s (64-byte) form WebAuthn requires
 *  - parsing of the WebAuthn creation/request JSON and building of the response JSON
 *
 * Private keys are generated OUTSIDE any hardware keystore and live INSIDE the encrypted
 * vault (like Bitwarden's "no attestation" passkeys). User verification is performed by
 * the app itself: the provider activity requires the vault to be unlocked first, so the
 * UV flag is set only on a freshly unlocked session.
 */
object WebAuthn {

    const val ALG_ES256 = -7L

    // flag bits of the authenticator data
    private const val FLAG_UP = 0x01
    private const val FLAG_UV = 0x04
    private const val FLAG_AT = 0x40

    // ---- base64url (WebAuthn's encoding everywhere) ----

    fun b64uEncode(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun b64uDecode(text: String): ByteArray = try {
        Base64.getUrlDecoder().decode(text.trim())
    } catch (e: IllegalArgumentException) {
        // tolerate standard base64 as well (some RPs send padded strings)
        try {
            Base64.getDecoder().decode(text.trim())
        } catch (e2: IllegalArgumentException) {
            throw WebAuthnException("invalid base64url: ${e2.message}")
        }
    }

    fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    fun rpIdHash(rpId: String): ByteArray = sha256(rpId.trim().lowercase().toByteArray(Charsets.UTF_8))

    // ---- CBOR (RFC 8949) - the subset WebAuthn uses ----

    sealed class Cbor {
        data class UInt(val v: Long) : Cbor()
        data class NInt(val v: Long) : Cbor() // negative: encodes -(v+1), v >= 0
        data class Bytes(val b: ByteArray) : Cbor()
        data class Text(val s: String) : Cbor()
        data class Map(val entries: List<Pair<Cbor, Cbor>>) : Cbor()
    }

    fun cborEncode(v: Cbor): ByteArray = when (v) {
        is Cbor.UInt -> head(0, v.v)
        is Cbor.NInt -> head(1, v.v)
        is Cbor.Bytes -> head(2, v.b.size.toLong()) + v.b
        is Cbor.Text -> {
            val raw = v.s.toByteArray(Charsets.UTF_8)
            head(3, raw.size.toLong()) + raw
        }
        is Cbor.Map -> {
            var out = head(5, v.entries.size.toLong())
            for ((k, value) in v.entries) {
                out += cborEncode(k)
                out += cborEncode(value)
            }
            out
        }
    }

    /** Encodes the CBOR "head": major type + value/length in minimal form. */
    private fun head(major: Int, value: Long): ByteArray {
        val m = major shl 5
        return when {
            value < 24 -> byteArrayOf((m or value.toInt()).toByte())
            value <= 0xFF -> byteArrayOf((m or 24).toByte(), value.toByte())
            value <= 0xFFFF -> byteArrayOf(
                (m or 25).toByte(),
                (value shr 8).toByte(), value.toByte()
            )
            value <= 0xFFFFFFFFL -> byteArrayOf(
                (m or 26).toByte(),
                (value shr 24).toByte(), (value shr 16).toByte(),
                (value shr 8).toByte(), value.toByte()
            )
            else -> byteArrayOf(
                (m or 27).toByte(),
                (value shr 56).toByte(), (value shr 48).toByte(),
                (value shr 40).toByte(), (value shr 32).toByte(),
                (value shr 24).toByte(), (value shr 16).toByte(),
                (value shr 8).toByte(), value.toByte()
            )
        }
    }

    // ---- ES256 keys ----

    /** Generates a fresh P-256 key pair (software key; stored encrypted inside the vault). */
    fun generateKeyPair(): KeyPair {
        val gen = KeyPairGenerator.getInstance("EC")
        gen.initialize(ECGenParameterSpec("secp256r1"))
        return gen.generateKeyPair()
    }

    fun privateKeyPkcs8(pair: KeyPair): ByteArray = pair.private.encoded

    fun loadPrivateKey(pkcs8: ByteArray): PrivateKey = try {
        KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pkcs8))
    } catch (e: Exception) {
        throw WebAuthnException("bad private key: ${e.message}")
    }

    private fun loadPublicKey(x509: ByteArray): PublicKey = try {
        KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(x509))
    } catch (e: Exception) {
        throw WebAuthnException("bad public key: ${e.message}")
    }

    /** Uncompressed EC point (x, y), each exactly 32 bytes big-endian. */
    fun pointOf(key: ECPublicKey): Pair<ByteArray, ByteArray> {
        val w = key.w
        val x = trimLeadingZeros(w.affineX.toByteArray()).let { padLeft(it, 32) }
        val y = trimLeadingZeros(w.affineY.toByteArray()).let { padLeft(it, 32) }
        return x to y
    }

    private fun trimLeadingZeros(b: ByteArray): ByteArray {
        var i = 0
        while (i < b.size - 1 && b[i].toInt() == 0) i++
        return b.copyOfRange(i, b.size)
    }

    private fun padLeft(b: ByteArray, len: Int): ByteArray =
        if (b.size >= len) b.copyOfRange(b.size - len, b.size)
        else ByteArray(len - b.size) + b

    /** COSE_Key (map) for an EC2/P-256/ES256 public key: {1:2, 3:-7, -1:1, -2:x, -3:y}. */
    fun coseKeyForP256(x: ByteArray, y: ByteArray): ByteArray = cborEncode(
        Cbor.Map(listOf(
            Cbor.UInt(1) to Cbor.UInt(2),      // kty: EC2
            Cbor.UInt(3) to Cbor.NInt(6),      // alg: ES256 (-(6+1) = -7)
            Cbor.NInt(0) to Cbor.UInt(1),      // crv: P-256 (-(-0+1) = -1)
            Cbor.NInt(1) to Cbor.Bytes(x),     // x  (-2)
            Cbor.NInt(2) to Cbor.Bytes(y),     // y  (-3)
        ))
    )

    fun coseKeyFor(publicKey: PublicKey): ByteArray {
        val (x, y) = pointOf(publicKey as ECPublicKey)
        return coseKeyForP256(x, y)
    }

    // ---- signatures (raw 64-byte r||s, as WebAuthn requires) ----

    fun signEs256(pkcs8: ByteArray, data: ByteArray): ByteArray {
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(loadPrivateKey(pkcs8))
        sig.update(data)
        return derToRaw(sig.sign())
    }

    fun verifyEs256(x509: ByteArray, data: ByteArray, rawSig: ByteArray): Boolean = try {
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initVerify(loadPublicKey(x509))
        sig.update(data)
        sig.verify(rawToDer(rawSig))
    } catch (e: Exception) {
        false
    }

    /** DER SEQUENCE{r INTEGER, s INTEGER} -> 64-byte r||s. */
    fun derToRaw(der: ByteArray): ByteArray {
        var i = 0
        if (der[i++] != 0x30.toByte()) throw WebAuthnException("bad DER")
        var len = der[i++].toInt() and 0xFF
        if (len and 0x80 != 0) {
            val n = len and 0x7F
            len = 0
            repeat(n) { len = (len shl 8) or (der[i++].toInt() and 0xFF) }
        }
        fun readInt(): ByteArray {
            if (der[i++] != 0x02.toByte()) throw WebAuthnException("bad DER int")
            val l = der[i++].toInt() and 0xFF
            val v = der.copyOfRange(i, i + l)
            i += l
            return v
        }
        val r = trimLeadingZeros(readInt()).let { padLeft(it, 32) }
        val s = trimLeadingZeros(readInt()).let { padLeft(it, 32) }
        return r + s
    }

    /** 64-byte r||s -> DER SEQUENCE. */
    fun rawToDer(raw: ByteArray): ByteArray {
        if (raw.size != 64) throw WebAuthnException("raw signature must be 64 bytes")
        fun asInt(v: ByteArray): ByteArray {
            var start = 0
            while (start < v.size - 1 && v[start].toInt() == 0) start++
            val trimmed = v.copyOfRange(start, v.size)
            val addLeading = (trimmed[0].toInt() and 0x80) != 0
            return byteArrayOf(0x02, (trimmed.size + if (addLeading) 1 else 0).toByte()) +
                (if (addLeading) byteArrayOf(0) else byteArrayOf()) + trimmed
        }
        val r = asInt(raw.copyOfRange(0, 32))
        val s = asInt(raw.copyOfRange(32, 64))
        return byteArrayOf(0x30, (r.size + s.size).toByte()) + r + s
    }

    // ---- authenticator data ----

    /**
     * Registration authenticator data: rpIdHash || flags || signCount || aaguid ||
     * credIdLen || credId || COSE key. AAGUID is 16 zero bytes (no vendor).
     */
    fun authDataRegistration(rpId: String, userVerified: Boolean, credId: ByteArray, coseKey: ByteArray): ByteArray {
        val flags = FLAG_UP or FLAG_AT or (if (userVerified) FLAG_UV else 0)
        val out = ByteArray(32 + 1 + 4 + 16 + 2 + credId.size + coseKey.size)
        rpIdHash(rpId).copyInto(out, 0)
        out[32] = flags.toByte()
        // signCount starts at 0 (bytes 33..36 stay zero)
        // aaguid = 16 zero bytes (37..52)
        val len = credId.size
        out[53] = (len shr 8).toByte()
        out[54] = len.toByte()
        credId.copyInto(out, 55)
        coseKey.copyInto(out, 55 + len)
        return out
    }

    /** Assertion authenticator data: rpIdHash || flags || signCount (big-endian). */
    fun authDataAssertion(rpId: String, userVerified: Boolean, signCount: Int): ByteArray {
        val flags = FLAG_UP or (if (userVerified) FLAG_UV else 0)
        val out = ByteArray(32 + 1 + 4)
        rpIdHash(rpId).copyInto(out, 0)
        out[32] = flags.toByte()
        out[33] = (signCount shr 24).toByte()
        out[34] = (signCount shr 16).toByte()
        out[35] = (signCount shr 8).toByte()
        out[36] = signCount.toByte()
        return out
    }

    /** The "none" attestation object: {"fmt":"none","attStmt":{},"authData": bytes}. */
    fun attestationObject(authData: ByteArray): ByteArray = cborEncode(
        Cbor.Map(listOf(
            Cbor.Text("fmt") to Cbor.Text("none"),
            Cbor.Text("attStmt") to Cbor.Map(emptyList()),
            Cbor.Text("authData") to Cbor.Bytes(authData),
        ))
    )

    private fun int32(v: Int): ByteArray = byteArrayOf(
        (v shr 24).toByte(), (v shr 16).toByte(), (v shr 8).toByte(), v.toByte()
    )

    // ---- client data ----

    /** clientDataJSON for flows where the client did not provide a hash (native apps). */
    fun clientDataJson(type: String, challenge: ByteArray, origin: String): String =
        JSONObject()
            .put("type", type)
            .put("challenge", b64uEncode(challenge))
            .put("origin", origin)
            .put("crossOrigin", false)
            .toString()

    // ---- request JSON parsing ----

    /** Parsed `navigator.credentials.create()` options (the provider's requestJson). */
    class CreationOptions(
        val rpId: String,
        val rpName: String,
        val userId: ByteArray,
        val userName: String,
        val userDisplayName: String,
        val challenge: ByteArray,
        val excludedCredentialIds: List<ByteArray>,
    ) {
        companion object {
            fun parse(json: String): CreationOptions {
                val o = try {
                    JSONObject(json)
                } catch (e: Exception) {
                    throw WebAuthnException("requestJson is not valid JSON")
                }
                val rp = o.optJSONObject("rp") ?: throw WebAuthnException("missing rp")
                val rpId = rp.optString("id", "").trim()
                if (rpId.isEmpty()) throw WebAuthnException("missing rp.id")
                val user = o.optJSONObject("user") ?: throw WebAuthnException("missing user")
                val userIdRaw = user.optString("id", "")
                val userId = if (userIdRaw.isEmpty()) sha256("ironvault-user-${user.optString("name")}".toByteArray())
                else b64uDecode(userIdRaw)
                val challenge = b64uDecode(
                    o.optString("challenge", "").ifEmpty { throw WebAuthnException("missing challenge") }
                )
                if (challenge.isEmpty()) throw WebAuthnException("empty challenge")

                // only ES256 is implemented; refuse politely otherwise
                val params = o.optJSONArray("pubKeyCredParams")
                if (params != null && params.length() > 0) {
                    var ok = false
                    for (i in 0 until params.length()) {
                        val p = params.optJSONObject(i) ?: continue
                        if (p.optString("type") == "public-key" && p.optLong("alg") == ALG_ES256) ok = true
                    }
                    if (!ok) throw WebAuthnException("only ES256 passkeys are supported")
                }
                val excluded = mutableListOf<ByteArray>()
                o.optJSONArray("excludeCredentials")?.let { arr ->
                    for (i in 0 until arr.length()) {
                        val c = arr.optJSONObject(i) ?: continue
                        val id = c.optString("id", "")
                        if (id.isNotEmpty()) runCatching { excluded.add(b64uDecode(id)) }
                    }
                }
                return CreationOptions(
                    rpId = rpId,
                    rpName = rp.optString("name", rpId),
                    userId = userId,
                    userName = user.optString("name", ""),
                    userDisplayName = user.optString("displayName", user.optString("name", "")),
                    challenge = challenge,
                    excludedCredentialIds = excluded,
                )
            }
        }
    }

    /** Parsed `navigator.credentials.get()` options. */
    class RequestOptions(
        val rpId: String,
        val challenge: ByteArray,
        val allowedCredentialIds: List<ByteArray>,
        val userVerification: String,
    ) {
        companion object {
            fun parse(json: String): RequestOptions {
                val o = try {
                    JSONObject(json)
                } catch (e: Exception) {
                    throw WebAuthnException("requestJson is not valid JSON")
                }
                val rpId = o.optString("rpId", "").trim()
                if (rpId.isEmpty()) throw WebAuthnException("missing rpId")
                val challenge = b64uDecode(
                    o.optString("challenge", "").ifEmpty { throw WebAuthnException("missing challenge") }
                )
                val allowed = mutableListOf<ByteArray>()
                o.optJSONArray("allowCredentials")?.let { arr ->
                    for (i in 0 until arr.length()) {
                        val c = arr.optJSONObject(i) ?: continue
                        val id = c.optString("id", "")
                        if (id.isNotEmpty()) runCatching { allowed.add(b64uDecode(id)) }
                    }
                }
                return RequestOptions(
                    rpId = rpId,
                    challenge = challenge,
                    allowedCredentialIds = allowed,
                    userVerification = o.optString("userVerification", "preferred"),
                )
            }
        }
    }

    // ---- response JSON (what Create/GetPublicKeyCredentialResponse carry) ----

    fun creationResponseJson(
        credId: ByteArray,
        clientDataJsonText: String,
        attObj: ByteArray,
        coseKey: ByteArray,
    ): String {
        val id = b64uEncode(credId)
        return JSONObject()
            .put("id", id)
            .put("rawId", id)
            .put("type", "public-key")
            .put("authenticatorAttachment", "platform")
            .put("response", JSONObject()
                .put("clientDataJSON", b64uEncode(clientDataJsonText.toByteArray(Charsets.UTF_8)))
                .put("attestationObject", b64uEncode(attObj))
                .put("publicKey", b64uEncode(coseKey))
                .put("publicKeyAlgorithm", ALG_ES256)
                .put("transports", JSONArray().put("internal")))
            .toString()
    }

    fun assertionResponseJson(
        credId: ByteArray,
        authData: ByteArray,
        clientDataJsonText: String,
        signature: ByteArray,
        userHandle: ByteArray,
    ): String {
        val id = b64uEncode(credId)
        return JSONObject()
            .put("id", id)
            .put("rawId", id)
            .put("type", "public-key")
            .put("authenticatorAttachment", "platform")
            .put("response", JSONObject()
                .put("authenticatorData", b64uEncode(authData))
                .put("clientDataJSON", b64uEncode(clientDataJsonText.toByteArray(Charsets.UTF_8)))
                .put("signature", b64uEncode(signature))
                .put("userHandle", b64uEncode(userHandle)))
            .toString()
    }
}
