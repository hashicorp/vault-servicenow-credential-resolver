/*
 * Copyright IBM Corp. 2021, 2026
 * SPDX-License-Identifier: MPL-2.0
 */

package com.snc.discovery.integration;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.snc.discovery.CredentialResolver;
import okhttp3.tls.HeldCertificate;
import org.apache.http.client.HttpResponseException;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.client.methods.HttpPut;
import org.apache.http.entity.StringEntity;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.testcontainers.containers.Network;
import org.apache.commons.io.FileUtils;

import javax.net.ssl.SSLHandshakeException;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Scanner;
import java.util.regex.Pattern;

import static org.junit.Assert.*;

public class CredentialResolverTest {
    private static final String VAULT_IMAGE = "hashicorp/vault:2.0.4";
    private static final Gson gson = new Gson();
    private static final Network network = Network.newNetwork();

    private static VaultContainer vault;
    private static VaultAgentContainer agent;
    
    @ClassRule
    public static final TemporaryFolder tempFolder = new TemporaryFolder();

    private static String certPem;

    private static final String GCP_EMAIL = "snow@my-project.iam.gserviceaccount.com";
    private static String gcpKeyBody;

    @BeforeClass
    public static void setupClass() throws IOException {
        // Start vault container
        vault = new VaultContainer(VAULT_IMAGE, network);
        vault.start();
        
        // Create secret material
        put("secret/data/ssh", "{\"data\":{\"username\":\"ssh-user\",\"private_key\":\"foo\"}}");

        // Setup ssh secrets engine for dynamic SSH certificates
        put("sys/mounts/ssh", "{\"type\":\"ssh\"}");
        put("ssh/config/ca", "{\"generate_signing_key\":true}");
        put("ssh/roles/cert-role", "{\"key_type\":\"ca\",\"allow_user_certificates\":true," +
            "\"allowed_users\":\"ssh-user\",\"default_user\":\"ssh-user\",\"ttl\":\"5m\"}");

        // The GCP secrets engine needs real Google credentials, so a KV v1 mount at gcp/ stands in
        // for it, returning the same private_key_data shape as gcp/static-account/<name>/key.
        gcpKeyBody = generatePkcs8KeyBase64();
        JsonObject gcpKeyFile = new JsonObject();
        gcpKeyFile.addProperty("type", "service_account");
        gcpKeyFile.addProperty("client_email", GCP_EMAIL);
        gcpKeyFile.addProperty("private_key", toPem(gcpKeyBody));
        JsonObject gcpKey = new JsonObject();
        gcpKey.addProperty("private_key_data",
            Base64.getEncoder().encodeToString(gson.toJson(gcpKeyFile).getBytes(StandardCharsets.UTF_8)));
        gcpKey.addProperty("key_algorithm", "KEY_ALG_RSA_2048");
        gcpKey.addProperty("key_type", "TYPE_GOOGLE_CREDENTIALS_FILE");
        put("sys/mounts/gcp", "{\"type\":\"kv\",\"options\":{\"version\":\"1\"}}");
        put("gcp/static-account/snow/key", gson.toJson(gcpKey));

        // A key file's fields stored directly in KV v2
        JsonObject gcpKv = new JsonObject();
        gcpKv.addProperty("client_email", GCP_EMAIL);
        gcpKv.addProperty("private_key", toPem(gcpKeyBody));
        JsonObject gcpKvData = new JsonObject();
        gcpKvData.add("data", gcpKv);
        put("secret/data/gcp", gson.toJson(gcpKvData));

        // Create policy
        JsonObject policyJson = new JsonObject();
        policyJson.addProperty("policy", readResource("policy.hcl"));
        put("sys/policies/acl/all-kv", gson.toJson(policyJson));

        // Setup approle auth for vault agent to use
        put("sys/auth/approle", "{\"type\":\"approle\"}");
        put("auth/approle/role/role1", "{\"bind_secret_id\":\"true\",\"token_policies\":\"all-kv\"}");

        // Fetch approle login details
        JsonObject response = get("auth/approle/role/role1/role-id");
        String roleId = response.getAsJsonObject("data").get("role_id").getAsString();
        response = put("auth/approle/role/role1/secret-id", null);
        String secretId = response.getAsJsonObject("data").get("secret_id").getAsString();

        // Write approle login details to files
        tempFolder.create();
        File roleIdFile = tempFolder.newFile("role_id");
        File secretIdFile = tempFolder.newFile("secret_id");
        FileUtils.writeStringToFile(roleIdFile, roleId, Charset.defaultCharset());
        FileUtils.writeStringToFile(secretIdFile, secretId, "UTF-8");

        // Generate agent key material
        String localhost = InetAddress.getByName("localhost").getCanonicalHostName();
        HeldCertificate localhostCertificate = new HeldCertificate.Builder()
            .addSubjectAlternativeName(localhost)
            .build();
        certPem = localhostCertificate.certificatePem();
        String keyPem = localhostCertificate.privateKeyPkcs8Pem();
        File certFile = tempFolder.newFile("agent-cert.pem");
        File keyFile = tempFolder.newFile("agent-key.pem");
        FileUtils.writeStringToFile(certFile, certPem, Charset.defaultCharset());
        FileUtils.writeStringToFile(keyFile, keyPem, Charset.defaultCharset());

        // Start vault agent, and mount in approle login details
        agent = new VaultAgentContainer(
            VAULT_IMAGE, network,
            roleIdFile.toPath(), secretIdFile.toPath(),
            certFile.toPath(), keyFile.toPath());
        agent.start();
    }

    @Test
    public void testHappyPath() throws IOException {
        CredentialResolver cr = new CredentialResolver(properties(agent.getAddress(), null, null)::get);
        HashMap<String, String> input = new HashMap<>();
        input.put(CredentialResolver.ARG_ID, "secret/data/ssh");
        input.put(CredentialResolver.ARG_TYPE, "ssh_private_key");
        Map result = cr.resolve(input);
        assertEquals("ssh-user", result.get(CredentialResolver.VAL_USER));
        assertEquals("foo", result.get(CredentialResolver.VAL_PKEY));
    }

    @Test
    public void testQueryVaultDirectlyFails() {
        CredentialResolver cr = new CredentialResolver(properties(vault.getAddress(), null, null)::get);
        HashMap<String, String> input = new HashMap<>();
        input.put(CredentialResolver.ARG_ID, "secret/data/ssh");
        HttpResponseException e = assertThrows(HttpResponseException.class, () -> cr.resolve(input));
        assertErrorContains(e, "status code: 403.+");
    }

    @Test
    public void test404() {
        CredentialResolver cr = new CredentialResolver(properties(agent.getAddress(), null, null)::get);
        HashMap<String, String> input = new HashMap<>();
        input.put(CredentialResolver.ARG_ID, "secret/data/not-there");
        HttpResponseException e = assertThrows(HttpResponseException.class, () -> cr.resolve(input));
        assertErrorContains(e, "404");
    }

    @Test
    public void testBadSecretPath() {
        CredentialResolver cr = new CredentialResolver(properties(agent.getAddress(), null, null)::get);
        HashMap<String, String> input = new HashMap<>();
        input.put(CredentialResolver.ARG_ID, "secret/bad-path");
        HttpResponseException e = assertThrows(HttpResponseException.class, () -> cr.resolve(input));
        assertErrorContains(e, "404.*warnings.*invalid path");
    }

    @Test
    public void testDefaultTLS() {
        CredentialResolver cr = new CredentialResolver(properties(agent.getTLSAddress(), null, null)::get);
        HashMap<String, String> input = new HashMap<>();
        input.put(CredentialResolver.ARG_ID, "secret/data/ssh");
        SSLHandshakeException e = assertThrows(SSLHandshakeException.class, () -> cr.resolve(input));
        assertErrorContains(e, ".*unable to find valid certification path to requested target");
    }

    @Test
    public void testSkipTLS() throws IOException {
        CredentialResolver cr = new CredentialResolver(properties(agent.getTLSAddress(), null, true)::get);
        HashMap<String, String> input = new HashMap<>();
        input.put(CredentialResolver.ARG_ID, "secret/data/ssh");
        input.put(CredentialResolver.ARG_TYPE, "ssh_private_key");
        Map result = cr.resolve(input);
        assertEquals("ssh-user", result.get(CredentialResolver.VAL_USER));
        assertEquals("foo", result.get(CredentialResolver.VAL_PKEY));
    }

    @Test
    public void testCustomCA() throws IOException {
        CredentialResolver cr = new CredentialResolver(properties(agent.getTLSAddress(), certPem, false)::get);
        HashMap<String, String> input = new HashMap<>();
        input.put(CredentialResolver.ARG_ID, "secret/data/ssh");
        input.put(CredentialResolver.ARG_TYPE, "ssh_private_key");
        Map result = cr.resolve(input);
        assertEquals("ssh-user", result.get(CredentialResolver.VAL_USER));
        assertEquals("foo", result.get(CredentialResolver.VAL_PKEY));
    }

    @Test
    public void testSshCertificateIssue() throws IOException {
        CredentialResolver cr = new CredentialResolver(properties(agent.getAddress(), null, null)::get);
        HashMap<String, String> input = new HashMap<>();
        // ServiceNow classifies dynamic SSH certificate credentials as ssh_private_key.
        input.put(CredentialResolver.ARG_ID, "ssh/issue/cert-role?user=ssh-user");
        input.put(CredentialResolver.ARG_TYPE, "ssh_private_key");
        Map result = cr.resolve(input);

        assertEquals("ssh-user", result.get(CredentialResolver.VAL_USER));
        assertNotNull(result.get(CredentialResolver.VAL_PKEY));
        String cert = (String) result.get(CredentialResolver.VAL_SSHCERT);
        assertNotNull(cert);
        assertTrue("Expected an SSH certificate but got: " + cert, cert.contains("-cert-v01@openssh.com"));
    }

    @Test
    public void testSshCertificateWithoutUserFailsValidation() {
        CredentialResolver cr = new CredentialResolver(properties(agent.getAddress(), null, null)::get);
        HashMap<String, String> input = new HashMap<>();
        // Vault issues the certificate using the role's default_user, but returns no
        // username, so the ?user= param is required to satisfy ServiceNow's type.
        input.put(CredentialResolver.ARG_ID, "ssh/issue/cert-role");
        input.put(CredentialResolver.ARG_TYPE, "ssh_private_key");
        RuntimeException e = assertThrows(RuntimeException.class, () -> cr.resolve(input));
        assertErrorContains(e, "expected 'user' field for credential type ssh_private_key");
    }

    @Test
    public void testSshCertificateRejectsInjectedParameters() {
        CredentialResolver cr = new CredentialResolver(properties(agent.getAddress(), null, null)::get);
        HashMap<String, String> input = new HashMap<>();
        // A quote in the user param must stay inside the valid_principals string
        // rather than adding a ttl field to the issue request.
        input.put(CredentialResolver.ARG_ID, "ssh/issue/cert-role?user=ssh-user%22%2C%22ttl%22%3A%22999h");
        input.put(CredentialResolver.ARG_TYPE, "ssh_private_key");
        HttpResponseException e = assertThrows(HttpResponseException.class, () -> cr.resolve(input));
        assertErrorContains(e, "is not a valid value for valid_principals");
    }

    @Test
    public void testGcpServiceAccountKey() throws Exception {
        CredentialResolver cr = new CredentialResolver(properties(agent.getAddress(), null, null)::get);
        HashMap<String, String> input = new HashMap<>();
        input.put(CredentialResolver.ARG_ID, "gcp/static-account/snow/key");
        input.put(CredentialResolver.ARG_TYPE, "gcp");
        Map result = cr.resolve(input);

        assertEquals(GCP_EMAIL, result.get(CredentialResolver.VAL_EMAIL));
        assertEquals(gcpKeyBody, result.get(CredentialResolver.VAL_SECRET_KEY));
        assertMidCanLoadKey((String) result.get(CredentialResolver.VAL_SECRET_KEY));
        assertEquals(2, result.size());
    }

    @Test
    public void testGcpKeyFieldsFromKv() throws Exception {
        CredentialResolver cr = new CredentialResolver(properties(agent.getAddress(), null, null)::get);
        HashMap<String, String> input = new HashMap<>();
        // The instance's "Google Cloud Credentials" type is google_cloud
        input.put(CredentialResolver.ARG_ID, "secret/data/gcp");
        input.put(CredentialResolver.ARG_TYPE, "google_cloud");
        Map result = cr.resolve(input);

        assertEquals(GCP_EMAIL, result.get(CredentialResolver.VAL_EMAIL));
        assertMidCanLoadKey((String) result.get(CredentialResolver.VAL_SECRET_KEY));
    }

    // What the MID's GoogleApiCommand.getSigningKey does with secret_key.
    private static void assertMidCanLoadKey(String secretKey) throws Exception {
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(Base64.getDecoder().decode(secretKey));
        assertNotNull(KeyFactory.getInstance("RSA").generatePrivate(spec));
    }

    private static String generatePkcs8KeyBase64() {
        try {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
            gen.initialize(2048);
            return Base64.getEncoder().encodeToString(gen.generateKeyPair().getPrivate().getEncoded());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // Same layout as a Google key file's private_key: 64-character lines, trailing newline.
    private static String toPem(String body) {
        StringBuilder pem = new StringBuilder("-----BEGIN PRIVATE KEY-----\n");
        for (int i = 0; i < body.length(); i += 64) {
            pem.append(body, i, Math.min(i + 64, body.length())).append('\n');
        }
        return pem.append("-----END PRIVATE KEY-----\n").toString();
    }

    private static void assertErrorContains(Exception e, String s) {
        assertTrue(String.format("Expected '%s' message but got: %s", s, e.getMessage()), Pattern.matches(".*" + s.toLowerCase()  + ".*", e.getMessage().toLowerCase()));
    }

    private static JsonObject get(String path) throws IOException {
        HttpGet get = new HttpGet(url(path));
        get.setHeader("X-Vault-Token", "root");
        return gson.fromJson(CredentialResolver.send(get, "", false), JsonObject.class);
    }

    private static JsonObject put(String path, String data) throws IOException {
        HttpPut put = new HttpPut(url(path));
        if (data != null) {
            put.setEntity(new StringEntity(data));
        }
        put.setHeader("X-Vault-Token", "root");
        return gson.fromJson(CredentialResolver.send(put, "", false), JsonObject.class);
    }

    private static String url(String path) {
        return String.format("%s/v1/%s", vault.getAddress(), path);
    }

    private static String readResource(String path) {
        InputStream policyResource = Thread.currentThread().getContextClassLoader().getResourceAsStream(path);
        assertNotNull(policyResource);
        return new Scanner(policyResource, "UTF-8").useDelimiter("\\A").next();
    }

    private static HashMap<String, String> properties(String address, String ca, Boolean skipTLS) {
        HashMap<String, String> props = new HashMap<>();
        if (address != null) {
            props.put(CredentialResolver.PROP_ADDRESS, address);
        }
        if (ca != null) {
            props.put(CredentialResolver.PROP_CA, ca);
        }
        if (skipTLS != null) {
            props.put(CredentialResolver.PROP_TLS_SKIP_VERIFY, skipTLS.toString());
        }

        return props;
    }

    @AfterClass
    public static void tearDownClass() {
        if (agent != null) {
            agent.stop();
        }
        if (vault != null) {
            vault.stop();
        }
        if (network != null) {
            network.close();
        }
    }
}
