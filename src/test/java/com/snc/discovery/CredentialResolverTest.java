/*
 * Copyright IBM Corp. 2021, 2026
 * SPDX-License-Identifier: MPL-2.0
 */

package com.snc.discovery;

import com.github.tomakehurst.wiremock.junit.WireMockRule;
import org.junit.Assert;
import org.junit.Rule;
import org.junit.Test;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

import static com.github.tomakehurst.wiremock.client.WireMock.*;

public class CredentialResolverTest {
    @Rule
    public WireMockRule wireMockRule = new WireMockRule();

    private Map setupAndResolve(String path, String json) throws IOException {
        stubFor(get("/v1/" + path)
            .withHeader("accept", containing("application/json"))
            .willReturn(ok()
                .withHeader("Content-Type", "application/json")
                .withBody(json)));

        CredentialResolver cr = new CredentialResolver(CredentialResolverTest::testProperty);
        HashMap<String, String> input = new HashMap<>();
        input.put(CredentialResolver.ARG_ID, path);
        return cr.resolve(input);
    }

    private Map setupAndResolvePostRequest(String path, String requestJson, String json) throws IOException {
        // The resolver must strip the ?user= query before calling Vault, so the stub
        // is registered against the bare path. A stray query string will not match.
        int q = path.indexOf('?');
        String vaultPath = q == -1 ? path : path.substring(0, q);

        stubFor(post(urlEqualTo("/v1/" + vaultPath))
            .withHeader("accept", containing("application/json"))
            .withRequestBody(equalToJson(requestJson))
            .willReturn(ok()
                .withHeader("Content-Type", "application/json")
                .withHeader("Connection", "close")
                .withBody(json)));

        CredentialResolver cr = new CredentialResolver(CredentialResolverTest::testProperty);
        HashMap<String, String> input = new HashMap<>();
        input.put(CredentialResolver.ARG_ID, path);
        return cr.resolve(input);
    }
    private static String testProperty(String p) {
        HashMap<String, String> properties = new HashMap<>();
        properties.put(CredentialResolver.PROP_ADDRESS, "http://localhost:8080");

        return properties.get(p);
    }

    @Test
    public void testNoVaultAddressSpecified() {
        CredentialResolver cr = new CredentialResolver((prop) -> null);
        Exception exception = Assert.assertThrows(RuntimeException.class, () -> cr.resolve(new HashMap<>()));
        Assert.assertTrue(exception.getMessage().contains(String.format("MID server property %s is empty but required", CredentialResolver.PROP_ADDRESS)));
    }

    @Test
    public void testNoData() {
        stubFor(get("/v1/no-data")
            .withHeader("accept", containing("application/json"))
            .willReturn(ok()
                .withHeader("Content-Type", "application/json")
                .withBody("{}")));

        CredentialResolver cr = new CredentialResolver(CredentialResolverTest::testProperty);
        HashMap<String, String> input = new HashMap<>();
        input.put(CredentialResolver.ARG_ID, "no-data");

        Exception exception = Assert.assertThrows(RuntimeException.class, () -> cr.resolve(input));
        Assert.assertTrue(exception.getMessage().contains("No data found"));
    }

    @Test
    public void testResolveKvV2() throws IOException {
        Map result = setupAndResolve("secret/data/ssh", "{'data':{'data':{'username':'ssh-user','private_key':'my_very_private_key'}}}");

        Assert.assertEquals("ssh-user", result.get(CredentialResolver.VAL_USER));
        Assert.assertEquals("my_very_private_key", result.get(CredentialResolver.VAL_PKEY));
        Assert.assertEquals(2, result.size());
    }

    @Test
    public void testResolveSshEngine() throws IOException {
        Map result = setupAndResolvePostRequest("mount-path/issue/role-name?user=ssh-user", "{\"valid_principals\":\"ssh-user\"}", "{'data':{'signed_key':'my_signed_public_key','private_key':'my_very_private_key'}}");

        Assert.assertEquals("ssh-user", result.get(CredentialResolver.VAL_USER));
        Assert.assertEquals("my_signed_public_key", result.get(CredentialResolver.VAL_SSHCERT));
        Assert.assertEquals("my_very_private_key", result.get(CredentialResolver.VAL_PKEY));
        Assert.assertEquals(3, result.size());
    }

    @Test
    public void testResolveSshEngineWithoutUser() throws IOException {
        Map result = setupAndResolvePostRequest("mount-path/issue/role-name", "{}", "{'data':{'signed_key':'my_signed_public_key','private_key':'my_very_private_key'}}");

        Assert.assertEquals("my_signed_public_key", result.get(CredentialResolver.VAL_SSHCERT));
        Assert.assertEquals("my_very_private_key", result.get(CredentialResolver.VAL_PKEY));
        Assert.assertNull(result.get(CredentialResolver.VAL_USER));
        Assert.assertEquals(2, result.size());
    }

    @Test
    public void testResolveSshEngineDoesNotInjectExtraFields() throws IOException {
        // A quote in the user query param must not close the JSON string and add
        // new fields (e.g. ttl) to the issue request.
        Map result = setupAndResolvePostRequest(
            "mount-path/issue/role-name?user=bob%22%2C%22ttl%22%3A%22999h",
            "{\"valid_principals\":\"bob\\\",\\\"ttl\\\":\\\"999h\"}",
            "{'data':{'signed_key':'my_signed_public_key','private_key':'my_very_private_key'}}");

        Assert.assertEquals("bob\",\"ttl\":\"999h", result.get(CredentialResolver.VAL_USER));
    }

    @Test
    public void testResolveSshEngineEscapesBackslashInUser() throws IOException {
        // Domain-style principals contain a backslash, which must be escaped to
        // produce valid JSON.
        Map result = setupAndResolvePostRequest(
            "mount-path/issue/role-name?user=dom%5Cuser",
            "{\"valid_principals\":\"dom\\\\user\"}",
            "{'data':{'signed_key':'my_signed_public_key','private_key':'my_very_private_key'}}");

        Assert.assertEquals("dom\\user", result.get(CredentialResolver.VAL_USER));
        Assert.assertEquals("my_signed_public_key", result.get(CredentialResolver.VAL_SSHCERT));
    }

    @Test
    public void testResolveSshEngineStripsQueryFromVaultUrl() throws IOException {
        // The ?user= param is resolver-only and must not be forwarded to Vault,
        // where it would appear in cleartext in the audit log's request_uri.
        Map result = setupAndResolvePostRequest(
            "mount-path/issue/role-name?user=ssh-user",
            "{\"valid_principals\":\"ssh-user\"}",
            "{'data':{'signed_key':'my_signed_public_key','private_key':'my_very_private_key'}}");

        Assert.assertEquals("ssh-user", result.get(CredentialResolver.VAL_USER));
        verify(postRequestedFor(urlEqualTo("/v1/mount-path/issue/role-name")));
        verify(0, postRequestedFor(urlMatching(".*[?].*")));
    }

    @Test
    public void testResolveBasic() throws IOException {
        Map result = setupAndResolve("kv/user", "{'data':{'username':'my-user','password':'my-password'}}");

        Assert.assertEquals("my-user", result.get(CredentialResolver.VAL_USER));
        Assert.assertEquals("my-password", result.get(CredentialResolver.VAL_PSWD));
        Assert.assertEquals(2, result.size());
    }

    @Test
    public void testResolveSshWithPasswordAndPassphrase() throws IOException {
        Map result = setupAndResolve("kv/ssh-with-passphrase", "{'data':{'username':'ssh-user','password':'ssh-password','private_key':'ssh-private-key','passphrase':'ssh-passphrase'}}");

        Assert.assertEquals("ssh-user", result.get(CredentialResolver.VAL_USER));
        Assert.assertEquals("ssh-password", result.get(CredentialResolver.VAL_PSWD));
        Assert.assertEquals("ssh-private-key", result.get(CredentialResolver.VAL_PKEY));
        Assert.assertEquals("ssh-passphrase", result.get(CredentialResolver.VAL_PASSPHRASE));
        Assert.assertEquals(4, result.size());
    }

    @Test
    public void testResolveActiveDirectoryFields() throws IOException {
        Map result = setupAndResolve("ad/ad-user", "{'data':{'username':'my-user','password':'my-password','current_password':'my-current-password'}}");

        Assert.assertEquals("my-user", result.get(CredentialResolver.VAL_USER));
        Assert.assertEquals("my-current-password", result.get(CredentialResolver.VAL_PSWD));
        Assert.assertEquals(2, result.size());
    }

    @Test
    public void testResolveBearerTokenFields() throws IOException {
        Map result = setupAndResolve("kv/bearer_token", "{'data':{'bearer_token':'the-bearertoken'}}");

	Assert.assertEquals("the-bearertoken", result.get(CredentialResolver.VAL_BEARER));
        Assert.assertEquals(1, result.size());
    }

    @Test
    public void testResolveAwsFields() throws IOException {
        Map result = setupAndResolve("aws/aws-user", "{'data':{'username':'aws-user','password':'aws-password','current_password':'aws-current-password','access_key':'aws-access-key','secret_key':'aws-secret-key'}}");

        Assert.assertEquals("aws-access-key", result.get(CredentialResolver.VAL_USER));
        Assert.assertEquals("aws-secret-key", result.get(CredentialResolver.VAL_PSWD));
        Assert.assertEquals(2, result.size());
    }

    @Test
    public void testResolveSnmpV3Fields() throws IOException {
        Map result = setupAndResolve("kv/snmpv3-creds", "{'data':{'username':'snmpv3-user','authprotocol':'the-authprotocol','authkey':'the-authkey','privprotocol':'the-privprotocol','privkey':'the-privkey'}}");

        Assert.assertEquals("snmpv3-user", result.get(CredentialResolver.VAL_USER));
        Assert.assertEquals("the-authprotocol", result.get(CredentialResolver.VAL_AUTHPROTO));
        Assert.assertEquals("the-authkey", result.get(CredentialResolver.VAL_AUTHKEY));
        Assert.assertEquals("the-privprotocol", result.get(CredentialResolver.VAL_PRIVPROTO));
        Assert.assertEquals("the-privkey", result.get(CredentialResolver.VAL_PRIVKEY));
        Assert.assertEquals(5, result.size());
    }

    @Test
    public void testResolveSnmpV3FieldsWithContextName() throws IOException {
        Map result = setupAndResolve("kv/snmpv3-creds-with-contextname", "{'data':{'username':'snmpv3-user','authprotocol':'the-authprotocol','authkey':'the-authkey','privprotocol':'the-privprotocol','privkey':'the-privkey','contextname':'the-contextname'}}");

        Assert.assertEquals("snmpv3-user", result.get(CredentialResolver.VAL_USER));
        Assert.assertEquals("the-authprotocol", result.get(CredentialResolver.VAL_AUTHPROTO));
        Assert.assertEquals("the-authkey", result.get(CredentialResolver.VAL_AUTHKEY));
        Assert.assertEquals("the-privprotocol", result.get(CredentialResolver.VAL_PRIVPROTO));
        Assert.assertEquals("the-privkey", result.get(CredentialResolver.VAL_PRIVKEY));
        Assert.assertEquals("the-contextname", result.get(CredentialResolver.VAL_CONTEXTNAME));
        Assert.assertEquals(6, result.size());
    }

    @Test
    public void testValidateResultFullyPopulated() {
        CredentialResolver cr = new CredentialResolver(prop -> "");
        HashMap<String, String> input = new HashMap<>();
        input.put(CredentialResolver.VAL_USER, "");
        input.put(CredentialResolver.VAL_PSWD, "");
        input.put(CredentialResolver.VAL_PKEY, "");
        input.put(CredentialResolver.VAL_SSHCERT, "");
        input.put(CredentialResolver.VAL_PASSPHRASE, "");
        input.put(CredentialResolver.VAL_AUTHPROTO, "");
        input.put(CredentialResolver.VAL_AUTHKEY, "");
        input.put(CredentialResolver.VAL_PRIVPROTO, "");
        input.put(CredentialResolver.VAL_PRIVKEY, "");
        input.put(CredentialResolver.VAL_BEARER, "");
        input.put(CredentialResolver.VAL_SECRET_KEY, "");
        input.put(CredentialResolver.VAL_EMAIL, "");
        for (CredentialResolver.CredentialType type : CredentialResolver.CredentialType.values()) {
            // No validation errors expected
            cr.validateResult(input, type);
        }

        cr.validateResult(input, null);
    }

    @Test
    public void testValidateResultEmpty() {
        CredentialResolver cr = new CredentialResolver(prop -> "");
        HashMap<String, String> input = new HashMap<>();
        for (CredentialResolver.CredentialType type : CredentialResolver.CredentialType.values()) {
            // All types should error for empty input
            Assert.assertThrows(RuntimeException.class, () -> cr.validateResult(input, type));
        }

        // null type only validates non-empty
        Assert.assertThrows(RuntimeException.class, () -> cr.validateResult(input, null));
        input.put("FOO_KEY", "");
        // Now that there is some data in the input, no further validation should take place.
        cr.validateResult(input, null);
    }

    @Test
    public void testValidateResultMinimallyPopulated() {
        CredentialResolver cr = new CredentialResolver(prop -> "");
        for (CredentialResolver.CredentialType type : CredentialResolver.CredentialType.values()) {
            HashMap<String, String> input = new HashMap<>();
            for (String expected : type.expectedFields()) {
                input.put(expected, "");
            }
            // No validation errors expected
            cr.validateResult(input, type);
        }
    }

    private Map resolveTyped(String id, String type, String vaultPath, String json) throws IOException {
        stubFor(get(urlEqualTo("/v1/" + vaultPath))
            .withHeader("accept", containing("application/json"))
            .willReturn(ok()
                .withHeader("Content-Type", "application/json")
                .withHeader("Connection", "close")
                .withBody(json)));

        CredentialResolver cr = new CredentialResolver(CredentialResolverTest::testProperty);
        HashMap<String, String> input = new HashMap<>();
        input.put(CredentialResolver.ARG_ID, id);
        input.put(CredentialResolver.ARG_TYPE, type);
        return cr.resolve(input);
    }

    private static final String GCP_EMAIL = "snow@my-project.iam.gserviceaccount.com";
    // A real RSA key, so the tests can load the output the way the MID's GoogleApiCommand does.
    private static final String GCP_KEY_BODY = generatePkcs8KeyBase64();
    private static final String GCP_PRIVATE_KEY = toPem(GCP_KEY_BODY);

    private static String generatePkcs8KeyBase64() {
        try {
            java.security.KeyPairGenerator gen = java.security.KeyPairGenerator.getInstance("RSA");
            gen.initialize(2048);
            return java.util.Base64.getEncoder().encodeToString(gen.generateKeyPair().getPrivate().getEncoded());
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // Same layout as Google's key file private_key: 64-character lines, trailing newline.
    private static String toPem(String body) {
        StringBuilder pem = new StringBuilder("-----BEGIN PRIVATE KEY-----\n");
        for (int i = 0; i < body.length(); i += 64) {
            pem.append(body, i, Math.min(i + 64, body.length())).append('\n');
        }
        return pem.append("-----END PRIVATE KEY-----\n").toString();
    }

    // What GoogleApiCommand.getSigningKey does with secret_key.
    private static void assertMidCanLoadKey(Object secretKey) throws Exception {
        java.security.spec.PKCS8EncodedKeySpec spec =
            new java.security.spec.PKCS8EncodedKeySpec(java.util.Base64.getDecoder().decode((String) secretKey));
        Assert.assertNotNull(java.security.KeyFactory.getInstance("RSA").generatePrivate(spec));
    }

    // Mimics the Google service account key file the GCP secrets engine returns base64-encoded.
    private static String gcpKeyFileBase64() {
        com.google.gson.JsonObject keyFile = new com.google.gson.JsonObject();
        keyFile.addProperty("type", "service_account");
        keyFile.addProperty("project_id", "my-project");
        keyFile.addProperty("private_key_id", "abc123");
        keyFile.addProperty("private_key", GCP_PRIVATE_KEY);
        keyFile.addProperty("client_email", GCP_EMAIL);
        return java.util.Base64.getEncoder().encodeToString(
            keyFile.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    private static String gcpKeyResponse() {
        return "{'lease_id':'gcp/roleset/my-roleset/key/abc','renewable':true,'lease_duration':3600,"
            + "'data':{'private_key_data':'" + gcpKeyFileBase64() + "',"
            + "'key_algorithm':'KEY_ALG_RSA_2048','key_type':'TYPE_GOOGLE_CREDENTIALS_FILE'}}";
    }

    @Test
    public void testResolveGcpRolesetKey() throws Exception {
        Map result = resolveTyped("gcp/roleset/my-roleset/key", "gcp", "gcp/roleset/my-roleset/key", gcpKeyResponse());

        Assert.assertEquals(GCP_EMAIL, result.get(CredentialResolver.VAL_EMAIL));
        Assert.assertEquals(GCP_KEY_BODY, result.get(CredentialResolver.VAL_SECRET_KEY));
        assertMidCanLoadKey(result.get(CredentialResolver.VAL_SECRET_KEY));
        Assert.assertEquals(2, result.size());
    }

    @Test
    public void testResolveGcpStaticAccountKey() throws Exception {
        Map result = resolveTyped("gcp/static-account/my-account/key", "gcp", "gcp/static-account/my-account/key",
            gcpKeyResponse());

        Assert.assertEquals(GCP_EMAIL, result.get(CredentialResolver.VAL_EMAIL));
        Assert.assertEquals(GCP_KEY_BODY, result.get(CredentialResolver.VAL_SECRET_KEY));
        assertMidCanLoadKey(result.get(CredentialResolver.VAL_SECRET_KEY));
    }

    @Test
    public void testResolveGcpGoogleCloudType() throws IOException {
        // The instance's "Google Cloud Credentials" type is google_cloud
        Map result = resolveTyped("gcp/static-account/my-account/key", "google_cloud", "gcp/static-account/my-account/key",
            gcpKeyResponse());

        Assert.assertEquals(GCP_EMAIL, result.get(CredentialResolver.VAL_EMAIL));
        Assert.assertEquals(GCP_KEY_BODY, result.get(CredentialResolver.VAL_SECRET_KEY));
        Assert.assertEquals(2, result.size());
    }

    @Test
    public void testResolveGcpDoesNotOutputGenericKeys() throws IOException {
        Map result = resolveTyped("gcp/roleset/my-roleset/key", "gcp", "gcp/roleset/my-roleset/key", gcpKeyResponse());

        Assert.assertNull(result.get(CredentialResolver.VAL_USER));
        Assert.assertNull(result.get(CredentialResolver.VAL_PSWD));
        Assert.assertNull(result.get(CredentialResolver.VAL_PKEY));
    }

    @Test
    public void testResolveGcpFromKvV2KeyFileFields() throws IOException {
        Map result = resolveTyped("secret/data/gcp", "gcp", "secret/data/gcp",
            "{'data':{'data':{'client_email':'" + GCP_EMAIL + "','private_key':'the-key'}}}");

        Assert.assertEquals(GCP_EMAIL, result.get(CredentialResolver.VAL_EMAIL));
        Assert.assertEquals("the-key", result.get(CredentialResolver.VAL_SECRET_KEY));
        Assert.assertEquals(2, result.size());
    }

    @Test
    public void testResolveGcpFromKvMidFieldNames() throws IOException {
        Map result = resolveTyped("kv/gcp", "gcp", "kv/gcp",
            "{'data':{'email':'" + GCP_EMAIL + "','secret_key':'the-key'}}");

        Assert.assertEquals(GCP_EMAIL, result.get(CredentialResolver.VAL_EMAIL));
        Assert.assertEquals("the-key", result.get(CredentialResolver.VAL_SECRET_KEY));
    }

    @Test
    public void testResolveGcpKvPemWithEscapedNewlines() throws Exception {
        // A key pasted from the JSON key file as text keeps its "\n" escapes literally.
        String escaped = GCP_PRIVATE_KEY.replace("\n", "\\\\n");
        Map result = resolveTyped("kv/gcp", "gcp", "kv/gcp",
            "{'data':{'email':'" + GCP_EMAIL + "','private_key':'" + escaped + "'}}");

        Assert.assertEquals(GCP_KEY_BODY, result.get(CredentialResolver.VAL_SECRET_KEY));
        assertMidCanLoadKey(result.get(CredentialResolver.VAL_SECRET_KEY));
    }

    @Test
    public void testResolveGcpKvPemWithEscapedCrlf() throws Exception {
        // A key saved with Windows line endings as text keeps its "\r\n" escapes literally.
        String escaped = GCP_PRIVATE_KEY.replace("\n", "\\\\r\\\\n");
        Map result = resolveTyped("kv/gcp", "gcp", "kv/gcp",
            "{'data':{'email':'" + GCP_EMAIL + "','private_key':'" + escaped + "'}}");

        Assert.assertEquals(GCP_KEY_BODY, result.get(CredentialResolver.VAL_SECRET_KEY));
        assertMidCanLoadKey(result.get(CredentialResolver.VAL_SECRET_KEY));
    }

    @Test
    public void testPemToBase64Body() {
        Assert.assertEquals(GCP_KEY_BODY, CredentialResolver.pemToBase64Body(GCP_PRIVATE_KEY));
        Assert.assertEquals(GCP_KEY_BODY, CredentialResolver.pemToBase64Body(GCP_PRIVATE_KEY.replace("\n", "\r\n")));
        Assert.assertEquals(GCP_KEY_BODY, CredentialResolver.pemToBase64Body(GCP_PRIVATE_KEY.replace("\n", "\\r\\n")));
        Assert.assertEquals(GCP_KEY_BODY, CredentialResolver.pemToBase64Body(GCP_KEY_BODY));
    }

    @Test
    public void testResolveGcpNonJsonKeyData() {
        // e.g. key_type TYPE_PKCS12_FILE: base64, but not a JSON key file
        String p12 = java.util.Base64.getEncoder().encodeToString(new byte[]{0x30, (byte) 0x82, 0x01, 0x02});
        Exception exception = Assert.assertThrows(RuntimeException.class, () -> resolveTyped(
            "gcp/roleset/my-roleset/key", "gcp", "gcp/roleset/my-roleset/key",
            "{'data':{'private_key_data':'" + p12 + "','key_type':'TYPE_PKCS12_FILE'}}"));
        Assert.assertTrue(exception.getMessage().contains("TYPE_GOOGLE_CREDENTIALS_FILE"));
    }

    @Test
    public void testResolveGcpMissingEmail() {
        Exception exception = Assert.assertThrows(RuntimeException.class, () -> resolveTyped(
            "kv/gcp", "gcp", "kv/gcp", "{'data':{'private_key':'the-key'}}"));
        Assert.assertTrue(exception.getMessage().contains("Expected 'email' field for credential type gcp"));
    }
}
