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

    @Test
    public void testResolveAzureDynamicCreds() throws IOException {
        Map result = resolveTyped("azure/creds/my-role?tenant_id=my-tenant", "azure", "azure/creds/my-role",
            "{'data':{'client_id':'my-client-id','client_secret':'my-client-secret'}}");

        Assert.assertEquals("my-client-id", result.get(CredentialResolver.VAL_CLIENT_ID));
        Assert.assertEquals("my-client-secret", result.get(CredentialResolver.VAL_SECRET_KEY));
        Assert.assertEquals("my-tenant", result.get(CredentialResolver.VAL_TENANT_ID));
        Assert.assertEquals(3, result.size());
        verify(0, getRequestedFor(urlMatching(".*[?].*")));
    }

    @Test
    public void testResolveAzureStaticRole() throws IOException {
        Map result = resolveTyped("azure/static-creds/my-role?tenant_id=my-tenant", "azure", "azure/static-creds/my-role",
            "{'data':{'client_id':'my-client-id','client_secret':'my-client-secret','metadata':{'a':'b'}}}");

        Assert.assertEquals("my-client-id", result.get(CredentialResolver.VAL_CLIENT_ID));
        Assert.assertEquals("my-client-secret", result.get(CredentialResolver.VAL_SECRET_KEY));
        Assert.assertEquals("my-tenant", result.get(CredentialResolver.VAL_TENANT_ID));
        Assert.assertEquals(3, result.size());
    }

    @Test
    public void testResolveAzureFromKvV2() throws IOException {
        Map result = resolveTyped("secret/data/azure", "azure", "secret/data/azure",
            "{'data':{'data':{'client_id':'my-client-id','secret_key':'my-secret','tenant_id':'kv-tenant'}}}");

        Assert.assertEquals("my-client-id", result.get(CredentialResolver.VAL_CLIENT_ID));
        Assert.assertEquals("my-secret", result.get(CredentialResolver.VAL_SECRET_KEY));
        Assert.assertEquals("kv-tenant", result.get(CredentialResolver.VAL_TENANT_ID));
    }

    @Test
    public void testResolveAzureSshCertType() throws IOException {
        Map result = resolveTyped("azure/creds/my-role?tenant_id=my-tenant", "azure_ssh_cert", "azure/creds/my-role",
            "{'data':{'client_id':'my-client-id','client_secret':'my-client-secret'}}");

        Assert.assertEquals("my-client-id", result.get(CredentialResolver.VAL_CLIENT_ID));
        Assert.assertEquals("my-tenant", result.get(CredentialResolver.VAL_TENANT_ID));
    }

    @Test
    public void testResolveAzureDoesNotOutputAwsKeys() throws IOException {
        Map result = resolveTyped("azure/creds/my-role?tenant_id=my-tenant", "azure", "azure/creds/my-role",
            "{'data':{'client_id':'my-client-id','client_secret':'my-client-secret'}}");

        Assert.assertNull(result.get(CredentialResolver.VAL_USER));
        Assert.assertNull(result.get(CredentialResolver.VAL_PSWD));
    }

    private void stubAzureConfig(String configPath, String json) {
        stubFor(get(urlEqualTo("/v1/" + configPath))
            .willReturn(ok()
                .withHeader("Content-Type", "application/json")
                .withHeader("Connection", "close")
                .withBody(json)));
    }

    // Stubs Vault's answer to which secrets engine serves the path.
    private void stubMountType(String path, String mountPath, String type) {
        stubFor(get(urlEqualTo("/v1/sys/internal/ui/mounts/" + path))
            .willReturn(ok()
                .withHeader("Content-Type", "application/json")
                .withHeader("Connection", "close")
                .withBody("{'data':{'path':'" + mountPath + "/','type':'" + type + "'}}")));
    }

    @Test
    public void testResolveAzureTenantFromConfig() throws IOException {
        stubMountType("azure/creds/my-role", "azure", "azure");
        stubAzureConfig("azure/config", "{'data':{'tenant_id':'config-tenant','subscription_id':'sub'}}");
        Map result = resolveTyped("azure/creds/my-role", "azure", "azure/creds/my-role",
            "{'data':{'client_id':'my-client-id','client_secret':'my-client-secret'}}");

        Assert.assertEquals("config-tenant", result.get(CredentialResolver.VAL_TENANT_ID));
        Assert.assertEquals("my-client-id", result.get(CredentialResolver.VAL_CLIENT_ID));
        Assert.assertEquals("my-client-secret", result.get(CredentialResolver.VAL_SECRET_KEY));
        Assert.assertEquals(3, result.size());
        verify(1, getRequestedFor(urlEqualTo("/v1/sys/internal/ui/mounts/azure/creds/my-role")));
        verify(1, getRequestedFor(urlEqualTo("/v1/azure/config")));
    }

    @Test
    public void testResolveAzureStaticRoleTenantFromConfig() throws IOException {
        stubMountType("azure/static-creds/my-role", "azure", "azure");
        stubAzureConfig("azure/config", "{'data':{'tenant_id':'config-tenant'}}");
        Map result = resolveTyped("azure/static-creds/my-role", "azure", "azure/static-creds/my-role",
            "{'data':{'client_id':'my-client-id','client_secret':'my-client-secret'}}");

        Assert.assertEquals("config-tenant", result.get(CredentialResolver.VAL_TENANT_ID));
    }

    @Test
    public void testResolveAzureNestedMountReadsConfigFromSameMount() throws IOException {
        stubMountType("team/azure/creds/my-role", "team/azure", "azure");
        stubAzureConfig("team/azure/config", "{'data':{'tenant_id':'nested-tenant'}}");
        Map result = resolveTyped("team/azure/creds/my-role", "azure", "team/azure/creds/my-role",
            "{'data':{'client_id':'my-client-id','client_secret':'my-client-secret'}}");

        Assert.assertEquals("nested-tenant", result.get(CredentialResolver.VAL_TENANT_ID));
        verify(1, getRequestedFor(urlEqualTo("/v1/team/azure/config")));
    }

    @Test
    public void testResolveAzureOverrideSkipsConfigRead() throws IOException {
        stubAzureConfig("azure/config", "{'data':{'tenant_id':'config-tenant'}}");
        Map result = resolveTyped("azure/creds/my-role?tenant_id=override-tenant", "azure", "azure/creds/my-role",
            "{'data':{'client_id':'my-client-id','client_secret':'my-client-secret'}}");

        Assert.assertEquals("override-tenant", result.get(CredentialResolver.VAL_TENANT_ID));
        verify(0, getRequestedFor(urlMatching("/v1/sys/internal/ui/mounts/.*")));
        verify(0, getRequestedFor(urlEqualTo("/v1/azure/config")));
    }

    @Test
    public void testResolveAzureBlankOverrideIsRejected() {
        for (String id : new String[]{"azure/creds/my-role?tenant_id=", "azure/creds/my-role?tenant_id=%20%20"}) {
            Exception exception = Assert.assertThrows(RuntimeException.class, () -> resolveTyped(
                id, "azure", "azure/creds/my-role",
                "{'data':{'client_id':'my-client-id','client_secret':'my-client-secret'}}"));
            Assert.assertTrue(exception.getMessage().contains("Expected a non-empty 'tenant_id' query parameter"));
        }
        // Rejected before any Vault request, so no dynamic credential is issued.
        verify(0, getRequestedFor(anyUrl()));
    }

    @Test
    public void testResolveAzureBlankTenantInSecretIsRejected() {
        Exception exception = Assert.assertThrows(RuntimeException.class, () -> resolveTyped(
            "secret/data/azure", "azure", "secret/data/azure",
            "{'data':{'data':{'client_id':'my-client-id','secret_key':'my-secret','tenant_id':' '}}}"));
        Assert.assertTrue(exception.getMessage().contains("Expected 'tenant_id' field for credential type azure"));
    }

    @Test
    public void testResolveAzureNonEnginePathDoesNotReadConfig() throws IOException {
        resolveTyped("secret/data/azure", "azure", "secret/data/azure",
            "{'data':{'data':{'client_id':'my-client-id','secret_key':'my-secret','tenant_id':'kv-tenant'}}}");

        verify(1, getRequestedFor(anyUrl()));
    }

    @Test
    public void testResolveAzureKvPathWithCredsSegmentDoesNotReadConfig() throws IOException {
        // A KV key named like an Azure engine path must not trigger a read of secret/data/config.
        stubMountType("secret/data/creds/my-app", "secret", "kv");
        Map result = resolveTyped("secret/data/creds/my-app", "azure", "secret/data/creds/my-app",
            "{'data':{'data':{'client_id':'my-client-id','secret_key':'my-secret','tenant_id':'kv-tenant'}}}");

        Assert.assertEquals("my-client-id", result.get(CredentialResolver.VAL_CLIENT_ID));
        Assert.assertEquals("my-secret", result.get(CredentialResolver.VAL_SECRET_KEY));
        Assert.assertEquals("kv-tenant", result.get(CredentialResolver.VAL_TENANT_ID));
        verify(0, getRequestedFor(urlEqualTo("/v1/secret/data/config")));
    }

    @Test
    public void testResolveAzureMountLookupFailureDoesNotReadCreds() {
        stubFor(get(urlEqualTo("/v1/sys/internal/ui/mounts/azure/creds/my-role"))
            .willReturn(aResponse().withStatus(403)
                .withHeader("Content-Type", "application/json")
                .withHeader("Connection", "close")
                .withBody("{\"errors\":[\"permission denied\"]}")));

        Exception exception = Assert.assertThrows(IOException.class, () -> resolveTyped(
            "azure/creds/my-role", "azure", "azure/creds/my-role",
            "{'data':{'client_id':'my-client-id','client_secret':'my-client-secret'}}"));
        Assert.assertTrue(exception.getMessage().contains("Failed to look up the secrets engine for azure/creds/my-role"));
        verify(0, getRequestedFor(urlEqualTo("/v1/azure/config")));
        verify(0, getRequestedFor(urlEqualTo("/v1/azure/creds/my-role")));
    }

    @Test
    public void testResolveAzureConfigReadFailureDoesNotReadCreds() {
        stubMountType("azure/creds/my-role", "azure", "azure");
        stubFor(get(urlEqualTo("/v1/azure/config"))
            .willReturn(aResponse().withStatus(403)
                .withHeader("Content-Type", "application/json")
                .withHeader("Connection", "close")
                .withBody("{\"errors\":[\"permission denied\"]}")));

        Exception exception = Assert.assertThrows(IOException.class, () -> resolveTyped(
            "azure/creds/my-role", "azure", "azure/creds/my-role",
            "{'data':{'client_id':'my-client-id','client_secret':'my-client-secret'}}"));
        Assert.assertTrue(exception.getMessage().contains("Failed to read Azure tenant_id from azure/config"));
        Assert.assertTrue(exception.getMessage().contains("permission denied"));
        verify(0, getRequestedFor(urlEqualTo("/v1/azure/creds/my-role")));
    }

    @Test
    public void testResolveAzureConfigWithoutTenantId() {
        stubMountType("azure/creds/my-role", "azure", "azure");
        stubAzureConfig("azure/config", "{'data':{'subscription_id':'sub'}}");
        Exception exception = Assert.assertThrows(RuntimeException.class, () -> resolveTyped(
            "azure/creds/my-role", "azure", "azure/creds/my-role",
            "{'data':{'client_id':'my-client-id','client_secret':'my-client-secret'}}"));
        Assert.assertTrue(exception.getMessage().contains("Expected 'tenant_id' field for credential type azure"));
        Assert.assertTrue(exception.getMessage().contains("in config azure/config"));
        verify(0, getRequestedFor(urlEqualTo("/v1/azure/creds/my-role")));
    }

    @Test
    public void testResolveAzureConfigWithEmptyTenantId() {
        // An Azure mount with no tenant configured returns tenant_id as an empty string.
        stubMountType("azure/creds/my-role", "azure", "azure");
        stubAzureConfig("azure/config", "{'data':{'subscription_id':'sub','tenant_id':''}}");
        Exception exception = Assert.assertThrows(RuntimeException.class, () -> resolveTyped(
            "azure/creds/my-role", "azure", "azure/creds/my-role",
            "{'data':{'client_id':'my-client-id','client_secret':'my-client-secret'}}"));
        Assert.assertTrue(exception.getMessage().contains("in config azure/config"));
        verify(0, getRequestedFor(urlEqualTo("/v1/azure/creds/my-role")));
    }

    @Test
    public void testResolveAzureMissingSecret() {
        Exception exception = Assert.assertThrows(RuntimeException.class, () -> resolveTyped(
            "azure/creds/my-role?tenant_id=my-tenant", "azure", "azure/creds/my-role",
            "{'data':{'client_id':'my-client-id'}}"));
        Assert.assertTrue(exception.getMessage().contains("Expected 'secret_key' field for credential type azure"));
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
        input.put(CredentialResolver.VAL_CLIENT_ID, "");
        input.put(CredentialResolver.VAL_SECRET_KEY, "");
        input.put(CredentialResolver.VAL_TENANT_ID, "");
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
}
