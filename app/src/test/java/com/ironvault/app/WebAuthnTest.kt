package com.ironvault.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** CBOR, COSE keys, authenticator data, ES256 signatures and JSON handling. */
class WebAuthnTest {

    // ---- CBOR vectors (RFC 8949 appendix A) ----

    @Test
    fun cborIntegerVectors() {
        assertEquals("00", WebAuthn.cborEncode(WebAuthn.Cbor.UInt(0)).hex())
        assertEquals("17", WebAuthn.cborEncode(WebAuthn.Cbor.UInt(23)).hex())
        assertEquals("1818", WebAuthn.cborEncode(WebAuthn.Cbor.UInt(24)).hex())
        assertEquals("1903e8", WebAuthn.cborEncode(WebAuthn.Cbor.UInt(1000)).hex())
        assertEquals("1a000f4240", WebAuthn.cborEncode(WebAuthn.Cbor.UInt(1000000)).hex())
        assertEquals("20", WebAuthn.cborEncode(WebAuthn.Cbor.NInt(0)).hex()) // -1
        assertEquals("3863", WebAuthn.cborEncode(WebAuthn.Cbor.NInt(99)).hex()) // -100
    }

    @Test
    fun cborStringAndMapVectors() {
        // "IETF" -> 0x64 49 45 54 46
        assertEquals("64494554 46".replace(" ", ""), WebAuthn.cborEncode(WebAuthn.Cbor.Text("IETF")).hex())
        // h'01020304' -> 0x44 01020304
        assertEquals("4401020304", WebAuthn.cborEncode(WebAuthn.Cbor.Bytes(byteArrayOf(1, 2, 3, 4))).hex())
        // {1: 2, -1: 3} -> 0xa2 01 02 20 03
        assertEquals(
            "a201022003",
            WebAuthn.cborEncode(WebAuthn.Cbor.Map(listOf(
                WebAuthn.Cbor.UInt(1) to WebAuthn.Cbor.UInt(2),
                WebAuthn.Cbor.NInt(0) to WebAuthn.Cbor.UInt(3),
            ))).hex(),
        )
    }

    private fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }

    // ---- COSE key ----

    @Test
    fun coseKeyHasWebAuthnShape() {
        val kp = WebAuthn.generateKeyPair()
        val (x, y) = WebAuthn.pointOf(kp.public as java.security.interfaces.ECPublicKey)
        assertEquals(32, x.size)
        assertEquals(32, y.size)
        val cose = WebAuthn.coseKeyForP256(x, y)
        // {1:2, 3:-7, -1:1, -2:x, -3:y} in COSE canonical key order
        // 0xa5 (5-entry map), then key 1 = 01, value 2 = 02 (kty EC2),
        // key 3 = 03, value 26 = alg ES256 (NInt(6)), key -1 = 20, value 1 (crv P-256),
        // key -2 = 21 + bytes(58 20) x, key -3 = 22 + bytes(58 20) y
        assertEquals(0xa5.toByte(), cose[0])
        assertEquals(0x01.toByte(), cose[1])
        assertEquals(0x02.toByte(), cose[2])
        assertEquals(0x03.toByte(), cose[3])
        assertEquals(0x26.toByte(), cose[4])
        assertEquals(0x20.toByte(), cose[5])
        assertEquals(0x01.toByte(), cose[6])
        assertEquals(0x21.toByte(), cose[7])
        assertEquals(0x58.toByte(), cose[8])
        assertEquals(0x20.toByte(), cose[9])
        assertArrayEquals(x, cose.copyOfRange(10, 42))
        assertEquals(0x22.toByte(), cose[42])
        assertEquals(0x58.toByte(), cose[43])
        assertEquals(0x20.toByte(), cose[44])
        assertArrayEquals(y, cose.copyOfRange(45, 77))
        assertEquals(77, cose.size)
    }

    // ---- authenticator data / attestation ----

    @Test
    fun authDataRegistrationMatchesLayout() {
        val rpId = "site.example.com"
        val credId = ByteArray(32) { it.toByte() }
        val cose = ByteArray(77) { 7 }
        val ad = WebAuthn.authDataRegistration(rpId, userVerified = true, credId = credId, coseKey = cose)
        assertEquals(37 + 18 + 32 + 77, ad.size) // hash+flags+count + aaguid+len + credId + cose
        assertArrayEquals(WebAuthn.rpIdHash(rpId), ad.copyOfRange(0, 32))
        // flags: UP | UV | AT = 0x45
        assertEquals(0x45, ad[32].toInt() and 0xFF)
        // signCount 0
        assertEquals(0, ad[33].toInt() or ad[34].toInt() or ad[35].toInt() or ad[36].toInt())
        // aaguid zeros
        assertTrue(ad.copyOfRange(37, 53).all { it.toInt() == 0 })
        // credIdLen = 32 big-endian
        assertEquals(32, ((ad[53].toInt() and 0xFF) shl 8) or (ad[54].toInt() and 0xFF))
        assertArrayEquals(credId, ad.copyOfRange(55, 87))
        assertArrayEquals(cose, ad.copyOfRange(87, ad.size))
    }

    @Test
    fun authDataAssertionCounterIncrements() {
        val ad0 = WebAuthn.authDataAssertion("x.org", true, 0)
        val ad1 = WebAuthn.authDataAssertion("x.org", true, 7)
        assertEquals(WebAuthn.rpIdHash("x.org").toList(), ad0.take(32))
        assertEquals(0x05, ad0[32].toInt() and 0xFF) // UP | UV
        assertEquals(7, (ad1[33].toInt() and 0xFF) shl 24 or (ad1[34].toInt() and 0xFF) shl 16 or
            (ad1[35].toInt() and 0xFF) shl 8 or (ad1[36].toInt() and 0xFF))
        assertEquals(37, ad1.size)
    }

    @Test
    fun attestationObjectCarriesAuthData() {
        val ad = WebAuthn.authDataRegistration("x.org", false, ByteArray(32), ByteArray(77))
        val att = WebAuthn.attestationObject(ad)
        val text = att.toString(Charsets.ISO_8859_1)
        assertTrue(text.contains("fmt"))
        assertTrue(text.contains("none"))
        assertTrue(text.contains("authData"))
        assertTrue(att.size > ad.size)
    }

    // ---- ES256 ----

    @Test
    fun signAndVerifyRoundTrip() {
        val kp = WebAuthn.generateKeyPair()
        val pkcs8 = WebAuthn.privateKeyPkcs8(kp)
        val data = "authenticator data + client data hash".toByteArray()
        val sig = WebAuthn.signEs256(pkcs8, data)
        assertEquals(64, sig.size)
        val x509 = kp.public.encoded
        assertTrue(WebAuthn.verifyEs256(x509, data, sig))
        assertFalse(WebAuthn.verifyEs256(x509, "tampered".toByteArray(), sig))
    }

    @Test
    fun derAndRawConversionsRoundTrip() {
        val kp = WebAuthn.generateKeyPair()
        val data = ByteArray(64) { it.toByte() }
        val der = java.security.Signature.getInstance("SHA256withECDSA").let {
            it.initSign(WebAuthn.loadPrivateKey(WebAuthn.privateKeyPkcs8(kp)))
            it.update(data)
            it.sign()
        }
        val raw = WebAuthn.derToRaw(der)
        assertEquals(64, raw.size)
        val backToDer = WebAuthn.rawToDer(raw)
        // DER encoding of the same r/s is unique for our keys
        val again = WebAuthn.derToRaw(backToDer)
        assertArrayEquals(raw, again)
        assertTrue(WebAuthn.verifyEs256(kp.public.encoded, data, raw))
    }

    // ---- request/response JSON ----

    @Test
    fun creationOptionsParse() {
        val userId = WebAuthn.b64uEncode(byteArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8))
        val json = """
            {"rp":{"id":"example.com","name":"Example"},
             "user":{"id":"$userId","name":"u@x.org","displayName":"User"},
             "challenge":"dGVzdA","pubKeyCredParams":[{"type":"public-key","alg":-7}],
             "excludeCredentials":[{"type":"public-key","id":"aGVsbG8"}]}
        """.trimIndent()
        val o = WebAuthn.CreationOptions.parse(json)
        assertEquals("example.com", o.rpId)
        assertEquals("Example", o.rpName)
        assertArrayEquals(byteArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8), o.userId)
        assertEquals("u@x.org", o.userName)
        assertArrayEquals("test".toByteArray(), o.challenge)
        assertEquals(1, o.excludedCredentialIds.size)
    }

    @Test
    fun creationOptionsRejectNonEs256() {
        val json = """{"rp":{"id":"x.org"},"user":{"id":"AA","name":"u"},"challenge":"AA",
            "pubKeyCredParams":[{"type":"public-key","alg":-257}]}"""
        try {
            WebAuthn.CreationOptions.parse(json)
            throw AssertionError("expected WebAuthnException")
        } catch (e: WebAuthnException) {
            assertTrue(e.message!!.contains("ES256"))
        }
    }

    @Test
    fun requestOptionsParse() {
        val o = WebAuthn.RequestOptions.parse(
            """{"rpId":"example.com","challenge":"dGVzdA","userVerification":"required",
                "allowCredentials":[{"type":"public-key","id":"aGVsbG8"}]}"""
        )
        assertEquals("example.com", o.rpId)
        assertEquals("required", o.userVerification)
        assertEquals(1, o.allowedCredentialIds.size)
    }

    @Test
    fun creationResponseJsonHasRequiredFields() {
        val json = WebAuthn.creationResponseJson(
            credId = ByteArray(32) { 1 },
            clientDataJsonText = WebAuthn.clientDataJson("webauthn.create", ByteArray(32) { 2 }, "https://x.org"),
            attObj = WebAuthn.attestationObject(ByteArray(10) { 3 }),
            coseKey = ByteArray(10) { 4 },
        )
        val o = org.json.JSONObject(json)
        assertEquals("public-key", o.getString("type"))
        assertEquals(o.getString("id"), o.getString("rawId"))
        val resp = o.getJSONObject("response")
        assertTrue(resp.getString("attestationObject").isNotEmpty())
        assertEquals(-7, resp.getInt("publicKeyAlgorithm"))
        assertEquals("internal", resp.getJSONArray("transports").getString(0))
        val clientData = org.json.JSONObject(
            String(WebAuthn.b64uDecode(resp.getString("clientDataJSON")), Charsets.UTF_8)
        )
        assertEquals("webauthn.create", clientData.getString("type"))
    }

    @Test
    fun assertionResponseJsonHasRequiredFields() {
        val json = WebAuthn.assertionResponseJson(
            credId = ByteArray(32) { 1 },
            authData = WebAuthn.authDataAssertion("x.org", true, 3),
            clientDataJsonText = WebAuthn.clientDataJson("webauthn.get", ByteArray(32) { 5 }, "https://x.org"),
            signature = ByteArray(64) { 6 },
            userHandle = byteArrayOf(1, 2, 3),
        )
        val resp = org.json.JSONObject(json).getJSONObject("response")
        assertEquals(64, WebAuthn.b64uDecode(resp.getString("signature")).size)
        assertArrayEquals(WebAuthn.rpIdHash("x.org"), WebAuthn.b64uDecode(resp.getString("authenticatorData")).copyOfRange(0, 32))
        assertArrayEquals(byteArrayOf(1, 2, 3), WebAuthn.b64uDecode(resp.getString("userHandle")))
    }

    @Test
    fun base64urlRoundTrip() {
        val data = ByteArray(255) { it.toByte() }
        assertArrayEquals(data, WebAuthn.b64uDecode(WebAuthn.b64uEncode(data)))
        assertFalse(WebAuthn.b64uEncode(data).contains('+'))
        assertFalse(WebAuthn.b64uEncode(data).contains('/'))
    }

    @Test
    fun fullRegistrationAndAssertionFlow() {
        // end-to-end: generate, register, then assert with a bumped counter
        val rpId = "example.com"
        val kp = WebAuthn.generateKeyPair()
        val pkcs8 = WebAuthn.privateKeyPkcs8(kp)
        val cose = WebAuthn.coseKeyFor(kp.public)
        val credId = WebAuthn.sha256("cred-id".toByteArray())

        val clientCreate = WebAuthn.clientDataJson("webauthn.create", "chal-1".toByteArray(), "https://example.com")
        val authData = WebAuthn.authDataRegistration(rpId, true, credId, cose)
        val att = WebAuthn.attestationObject(authData)
        val regJson = WebAuthn.creationResponseJson(credId, clientCreate, att, cose)
        assertTrue(org.json.JSONObject(regJson).has("id"))

        val clientGet = WebAuthn.clientDataJson("webauthn.get", "chal-2".toByteArray(), "https://example.com")
        val assertionData = WebAuthn.authDataAssertion(rpId, true, 1)
        val toSign = assertionData + WebAuthn.sha256(clientGet.toByteArray(Charsets.UTF_8))
        val sig = WebAuthn.signEs256(pkcs8, toSign)
        val getJson = WebAuthn.assertionResponseJson(credId, assertionData, clientGet, sig, byteArrayOf(1, 2))
        val resp = org.json.JSONObject(getJson).getJSONObject("response")
        // verify the signature the RP would verify
        assertTrue(WebAuthn.verifyEs256(kp.public.encoded, toSign, WebAuthn.b64uDecode(resp.getString("signature"))))
    }
}
