/*
 * Copyright IBM Corp. 2021, 2026
 * SPDX-License-Identifier: MPL-2.0
 */

package com.snc.discovery;

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import org.apache.http.client.HttpResponseException;
import com.service_now.mid.services.Config;
import org.apache.http.NameValuePair;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClients;
import org.apache.http.conn.ssl.SSLConnectionSocketFactory;
import org.apache.http.client.methods.*;
import org.apache.http.client.utils.URLEncodedUtils;
import org.apache.http.entity.StringEntity;
import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.lang.reflect.Method;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class CredentialResolver {
    private static final CloseableHttpClient defaultHTTPClient = HttpClients.createDefault();
    private static final Gson gson = new Gson();
    private static final String SSH_CERT_ISSUE_PATH = "/issue/";
    private final Function<String, String> getProperty;

    public CredentialResolver() {
        getProperty = prop -> {
            try {
                // Use reflection to avoid IConfig interface resolution issue at compile time
                Method getMethod = Config.class.getMethod("get");
                Object config = getMethod.invoke(null);
                Method getPropertyMethod = config.getClass().getMethod("getProperty", String.class);
                return (String) getPropertyMethod.invoke(config, prop);
            } catch (Exception e) {
                throw new RuntimeException("Failed to get property: " + prop, e);
            }
        };
    }

    public CredentialResolver(Function<String, String> getProperty) {
        this.getProperty = getProperty;
    }

    // Populated keys on resolve's input `Map args`
    public static final String ARG_ID = "id"; // the string identifier as configured on the ServiceNow instance
    public static final String ARG_IP = "ip"; // a dotted-form string IPv4 address (like "10.22.231.12") of the target system
    public static final String ARG_TYPE = "type"; // the string type (ssh, snmp, etc.) of credential
    public static final String ARG_MID = "mid"; // the MID server making the request

    // Keys that may optionally be populated on resolve's output Map
    public static final String VAL_USER = "user"; // the string username for the credential
    public static final String VAL_PSWD = "pswd"; // the string password for the credential
    public static final String VAL_PASSPHRASE = "passphrase"; // the string pass phrase for the credential
    public static final String VAL_PKEY = "pkey"; // the string private key for the credential
    public static final String VAL_SSHCERT = "sshcert"; // the string signed SSH-certificate for the credential
    public static final String VAL_AUTHPROTO = "authprotocol"; // the string authentication protocol for the credential
    public static final String VAL_AUTHKEY = "authkey"; // the string authentication key for the credential
    public static final String VAL_PRIVPROTO = "privprotocol"; // the string privacy protocol for the credential
    public static final String VAL_PRIVKEY = "privkey"; // the string privacy key for the credential
    public static final String VAL_CONTEXTNAME = "contextname"; // the string context name for the credential
    public static final String VAL_BEARER = "bearer_token"; // the string bearer token for the credential
    public static final String VAL_CLIENT_ID = "client_id"; // the string Azure application (client) ID for the credential
    public static final String VAL_SECRET_KEY = "secret_key"; // the string Azure client secret for the credential
    public static final String VAL_TENANT_ID = "tenant_id"; // the string Azure tenant ID for the credential
    public static final String PROP_ADDRESS = "mid.external_credentials.vault.address"; // The address of Vault Agent, as resolvable from the MID server
    public static final String PROP_CA = "mid.external_credentials.vault.ca"; // The custom CA to trust in PEM format
    public static final String PROP_TLS_SKIP_VERIFY = "mid.external_credentials.vault.tls_skip_verify"; // Whether to skip TLS verification

    /**
     * Resolve a credential.
     */
    public Map resolve(Map args) throws IOException {
        String vaultAddress = getProperty.apply(PROP_ADDRESS);
        String vaultCA = getProperty.apply(PROP_CA);
        String tlsSkipVerifyRaw = getProperty.apply(PROP_TLS_SKIP_VERIFY);

        if (vaultAddress == null || vaultAddress.equals("")) {
            throw new RuntimeException(String.format("MID server property %s is empty but required", PROP_ADDRESS));
        }

        boolean tlsSkipVerify = false;
        if (tlsSkipVerifyRaw != null && !tlsSkipVerifyRaw.equals("")) {
            tlsSkipVerify = Boolean.parseBoolean(tlsSkipVerifyRaw);
        }

        String id = (String) args.get(ARG_ID);

        CredentialType type = lookupByName((String) args.get(ARG_TYPE));

        // The tenant is resolved before the credentials are read, so a failed config read
        // never leaves behind a newly issued dynamic secret.
        String tenant = null;
        String tenantSource = null;
        if (isAzure(type)) {
            tenant = extractQueryParam(id, VAL_TENANT_ID);
            tenantSource = "credential id";
            if (tenant != null && tenant.trim().isEmpty()) {
                throw new RuntimeException(
                    "Expected a non-empty 'tenant_id' query parameter in the Credential ID. " +
                    "Set ?tenant_id=<tenant> or remove it to read the tenant from the Azure secrets engine config");
            }
            if (tenant == null) {
                tenant = readAzureTenantFromConfig(id, vaultAddress, vaultCA, tlsSkipVerify);
                tenantSource = "azure config";
            }
        }

        String body = send(buildRequestBase(id, vaultAddress, type), vaultCA, tlsSkipVerify);
        System.err.println("Successfully queried Vault for credential id: "+id);

        Map<String, String> result = isAzure(type) ? extractAzureKeys(body, tenant, tenantSource) : extractKeys(body);
        // Hack to allow configuration of the principal for ssh-certificates within ServiceNow
        if (id.contains(SSH_CERT_ISSUE_PATH)) {
            String user = extractQueryParam(id, VAL_USER);
            if (user != null) {
                result.put(VAL_USER, user);
            }
        }

        validateResult(result, type);
        return result;
    }

    private HttpRequestBase buildRequestBase(String id, String vaultAddress, CredentialType type) {
        if (isAzure(type)) {
            // ?tenant_id= is consumed by the resolver only, so it is stripped from the Vault URL.
            return new HttpGet(vaultAddress + "/v1/" + stripQuery(id));
        }

        if (id.contains(SSH_CERT_ISSUE_PATH)) {
            // The ?user= param is consumed by the resolver only, so it is stripped
            // from the Vault URL to keep it out of Vault's audit log request_uri.
            HttpEntityEnclosingRequestBase post = new HttpPost(vaultAddress + "/v1/" + stripQuery(id));
            // Extract valid_principals from the ?user= query param so Vault knows
            // which principal to issue the certificate for.
            String principal = extractQueryParam(id, VAL_USER);
            JsonObject payload = new JsonObject();
            if (principal != null) {
                payload.addProperty("valid_principals", principal);
            }
            post.setEntity(new StringEntity(gson.toJson(payload), StandardCharsets.UTF_8));
            return post;
        }

        return new HttpGet(vaultAddress + "/v1/" + id);
    }

    // Removes any query string from a Credential ID.
    private static String stripQuery(String id) {
        int q = id.indexOf('?');
        return q == -1 ? id : id.substring(0, q);
    }

    // Parses a query parameter out of a Credential ID, or null if absent.
    private static String extractQueryParam(String id, String name) {
        try {
            List<NameValuePair> params = URLEncodedUtils.parse(new URI(id), StandardCharsets.UTF_8);
            for (NameValuePair param : params) {
                if (param.getName().equals(name)) {
                    return param.getValue();
                }
            }
            return null;
        } catch (URISyntaxException e) {
            throw new RuntimeException(e);
        }
    }

    /**
     * Return the ServiceNow API version supported by this class.
     */
    public String getVersion() {
        return "1.0";
    }

    public static String send(HttpUriRequest req, String vaultCA, boolean tlsSkipVerify) throws IOException {
        SSLContext sslContext;
        try {
            TLSConfig tlsConfig = new TLSConfig().verify(!tlsSkipVerify);
            if (vaultCA != null && !vaultCA.equals("")) {
                tlsConfig = tlsConfig.pemUTF8(vaultCA);
            }
            sslContext = tlsConfig.build().getSslContext();
        } catch (TLSConfig.TLSException e) {
            throw new RuntimeException("Failed to configure SSL context: " + e);
        }

        CloseableHttpClient httpClient;
        if (sslContext != null) {
            SSLConnectionSocketFactory sslsf = new SSLConnectionSocketFactory(
                sslContext,
                null,
                null,
                SSLConnectionSocketFactory.getDefaultHostnameVerifier());
            httpClient = HttpClients.custom()
                .setSSLSocketFactory(sslsf)
                .build();
        } else {
            httpClient = defaultHTTPClient;
        }

        String body = null;
        req.setHeader("accept", "application/json");
        req.setHeader("X-Vault-Request", "true");
        try (CloseableHttpResponse response = httpClient.execute(req)) {
            if (response.getEntity() != null) {
                Scanner s = new Scanner(response.getEntity().getContent()).useDelimiter("\\A");
                body = s.hasNext() ? s.next() : "";
            }

            int status = response.getStatusLine().getStatusCode();
            if (status < 200 || status >= 300) {
                String message = String.format("Failed to query Vault URL: %s.", req.getURI());
                // Try to parse the error as a Vault error and extract relevant fields.
                try {
                    VaultError json = gson.fromJson(body, VaultError.class);
                    if (json != null) {
                        final String[] errors = json.getErrors();
                        if (errors != null && errors.length > 0) {
                            message += String.format(" Errors: %s.", Arrays.toString(errors));
                        }
                        final String[] warnings = json.getWarnings();
                        if (warnings != null && warnings.length > 0) {
                            message += String.format(" Warnings: %s.", Arrays.toString(warnings));
                        }
                    }
                } catch (Exception e) {
                    // Failed to parse the body as a Vault error, just include the body.
                    message += "\n\n" + body;
                }

                throw new HttpResponseException(status, message);
            }
        }

        return body;
    }

    private static boolean isAzure(CredentialType type) {
        return type == CredentialType.azure || type == CredentialType.azure_ssh_cert;
    }

    private JsonObject extractData(String vaultResponse) {
        VaultSecret secret = gson.fromJson(vaultResponse, VaultSecret.class);
        JsonObject data = secret.getData();

        if (data == null) {
            throw new RuntimeException("No data found in Vault secret");
        }

        // Check for embedded "data" object to handle kv-v2.
        if (data.has("data")) {
            try {
                data = data.get("data").getAsJsonObject();
            } catch (IllegalStateException e) {
                // If it's not a JsonObject, then it's not kv-v2 and we use the top-level "Data" field.
            }
        }

        return data;
    }

    // Matches the creds and static-creds paths of an Azure secrets engine mount, capturing the mount path.
    // A KV path can match too (e.g. secret/data/creds/my-app), so the mount type is checked before use.
    private static final Pattern AZURE_ENGINE_PATH = Pattern.compile("^(.+)/(?:static-creds|creds)/[^/]+/?$");

    // azure/creds and azure/static-creds return client_id and client_secret but not tenant_id.
    // The tenant is read from the mount's config endpoint, unless the Credential ID supplies it
    // with ?tenant_id=. Paths outside an Azure engine mount (e.g. KV) have no config to read.
    private String readAzureTenantFromConfig(String id, String vaultAddress, String vaultCA, boolean tlsSkipVerify) throws IOException {
        String path = stripQuery(id);
        Matcher matcher = AZURE_ENGINE_PATH.matcher(path);
        if (!matcher.matches() || !isAzureMount(path, vaultAddress, vaultCA, tlsSkipVerify)) {
            return null;
        }

        String configPath = matcher.group(1) + "/config";
        String body;
        try {
            body = send(new HttpGet(vaultAddress + "/v1/" + configPath), vaultCA, tlsSkipVerify);
        } catch (HttpResponseException e) {
            throw new HttpResponseException(e.getStatusCode(),
                String.format("Failed to read Azure tenant_id from %s: %s", configPath, e.getMessage()));
        }
        System.err.println("Successfully queried Vault for Azure config: " + configPath);

        // Rejected here, so no dynamic credential is issued that would then fail validation.
        String tenant = valueAndSourceFromData(extractData(body), VAL_TENANT_ID).value;
        if (tenant == null || tenant.trim().isEmpty()) {
            throw new RuntimeException(String.format(
                "Expected 'tenant_id' field for credential type azure or azure_ssh_cert in config %s. " +
                "Set tenant_id on the Azure secrets engine config or add ?tenant_id=<tenant> to the Credential ID", configPath));
        }
        return tenant;
    }

    // Asks Vault which secrets engine serves the path. Vault answers this for any token
    // with a capability on the path, so no extra policy is needed.
    private boolean isAzureMount(String path, String vaultAddress, String vaultCA, boolean tlsSkipVerify) throws IOException {
        String lookupPath = "sys/internal/ui/mounts/" + path;
        String body;
        try {
            body = send(new HttpGet(vaultAddress + "/v1/" + lookupPath), vaultCA, tlsSkipVerify);
        } catch (HttpResponseException e) {
            throw new HttpResponseException(e.getStatusCode(),
                String.format("Failed to look up the secrets engine for %s: %s", path, e.getMessage()));
        }

        JsonObject response = gson.fromJson(body, JsonObject.class);
        JsonElement data = response == null ? null : response.get("data");
        JsonElement type = data != null && data.isJsonObject() ? data.getAsJsonObject().get("type") : null;
        return type != null && !type.isJsonNull() && "azure".equals(type.getAsString());
    }

    // Azure's MID credential keys are used as is (the MID does not translate them).
    // The tenant comes from the Credential ID or the Azure config; failing both, from the secret itself.
    private Map<String, String> extractAzureKeys(String vaultResponse, String tenant, String tenantSource) {
        JsonObject data = extractData(vaultResponse);

        ValueAndSource clientId = valueAndSourceFromData(data, VAL_CLIENT_ID);
        ValueAndSource secretKey = valueAndSourceFromData(data, "client_secret", "secret_key");
        ValueAndSource tenantId = valueAndSourceFromData(data, VAL_TENANT_ID);
        if (tenant == null) {
            tenant = tenantId.value;
            tenantSource = tenantId.source;
        }

        System.err.printf("Setting values from fields %s=%s, %s=%s, %s=%s%n",
                VAL_CLIENT_ID, clientId.source,
                VAL_SECRET_KEY, secretKey.source,
                VAL_TENANT_ID, tenantSource);

        HashMap<String, String> result = new HashMap<>();
        if (clientId.value != null) {
            result.put(VAL_CLIENT_ID, clientId.value);
        }
        if (secretKey.value != null) {
            result.put(VAL_SECRET_KEY, secretKey.value);
        }
        // A blank tenant from the secret is left out, so validation reports it as missing.
        if (tenant != null && !tenant.trim().isEmpty()) {
            result.put(VAL_TENANT_ID, tenant);
        }
        return result;
    }

    private Map<String, String> extractKeys(String vaultResponse) {
        JsonObject data = extractData(vaultResponse);

        // access_key for AWS secret engine
        ValueAndSource username = valueAndSourceFromData(data, "access_key", "username");
        // secret_key for AWS secret engine, current_password for AD secret engine
        ValueAndSource password = valueAndSourceFromData(data, "secret_key", "current_password", "password");
        ValueAndSource privateKey = valueAndSourceFromData(data, "private_key");
        ValueAndSource passphrase = valueAndSourceFromData(data, VAL_PASSPHRASE);
        ValueAndSource sshCertificate = valueAndSourceFromData(data, "signed_key");
        ValueAndSource authprotocol = valueAndSourceFromData(data, VAL_AUTHPROTO);
        ValueAndSource authkey = valueAndSourceFromData(data, VAL_AUTHKEY);
        ValueAndSource privprotocol = valueAndSourceFromData(data, VAL_PRIVPROTO);
        ValueAndSource privkey = valueAndSourceFromData(data, VAL_PRIVKEY);
        ValueAndSource bearer = valueAndSourceFromData(data, VAL_BEARER);
        ValueAndSource contextname = valueAndSourceFromData(data, VAL_CONTEXTNAME);

        System.err.printf("Setting values from fields %s=%s, %s=%s, %s=%s, %s=%s, %s=%s, %s=%s, %s=%s, %s=%s, %s=%s, %s=%s, %s=%s%n",
                VAL_USER, username.source,
                VAL_PSWD, password.source,
                VAL_PKEY, privateKey.source,
                VAL_PASSPHRASE, passphrase.source,
                VAL_AUTHPROTO, authprotocol.source,
                VAL_SSHCERT, sshCertificate.source,
                VAL_AUTHKEY, authkey.source,
                VAL_PRIVPROTO, privprotocol.source,
                VAL_PRIVKEY, privkey.source,
                VAL_BEARER, bearer.source,
                VAL_CONTEXTNAME, contextname.source);

        HashMap<String, String> result = new HashMap<>();
        if (username.value != null) {
            result.put(VAL_USER, username.value);
        }
        if (password.value != null) {
            result.put(VAL_PSWD, password.value);
        }
        if (privateKey.value != null) {
            result.put(VAL_PKEY, privateKey.value);
        }
        if (sshCertificate.value != null) {
            result.put(VAL_SSHCERT, sshCertificate.value);
        }
        if (passphrase.value != null) {
            result.put(VAL_PASSPHRASE, passphrase.value);
        }
        if (authprotocol.value != null) {
            result.put(VAL_AUTHPROTO, authprotocol.value);
        }
        if (authkey.value != null) {
            result.put(VAL_AUTHKEY, authkey.value);
        }
        if (privprotocol.value != null) {
            result.put(VAL_PRIVPROTO, privprotocol.value);
        }
        if (privkey.value != null) {
            result.put(VAL_PRIVKEY, privkey.value);
        }
        if (bearer.value != null) {
            result.put(VAL_BEARER, bearer.value);
        }
        if (contextname.value != null) {
            result.put(VAL_CONTEXTNAME, contextname.value);
        }

        return result;
    }

    public void validateResult(Map<String, String> result, CredentialType type) {
        if (result.size() == 0) {
            throw new RuntimeException("No fields to extract from Vault secret");
        }

        if (type == null) {
            return;
        }

        for (String expected : type.expectedFields()) {
            if (!result.containsKey(expected)) {
                throw new RuntimeException(String.format("Expected '%s' field for credential type %s", expected, type.name()));
            }
        }
    }

    private static final Map<String, CredentialType> nameIndex = new HashMap<>(CredentialType.values().length);
    static {
        for (CredentialType type : CredentialType.values()) {
            nameIndex.put(type.name(), type);
        }
    }
    private static CredentialType lookupByName(String name) {
        return nameIndex.get(name);
    }

    enum CredentialType {
        basic                               (new String[]{VAL_USER, VAL_PSWD}),
        windows                             (new String[]{VAL_USER, VAL_PSWD}),
        ssh_password                        (new String[]{VAL_USER, VAL_PSWD}),
        vmware                              (new String[]{VAL_USER, VAL_PSWD}),
        jdbc                                (new String[]{VAL_USER, VAL_PSWD}),
        jms                                 (new String[]{VAL_USER, VAL_PSWD}),
        aws                                 (new String[]{VAL_USER, VAL_PSWD}),
        ssh_private_key                     (new String[]{VAL_USER, VAL_PKEY}),
        ssh_certificate                     (new String[]{VAL_USER, VAL_PKEY, VAL_SSHCERT}),
        sn_cfg_ansible                      (new String[]{VAL_USER, VAL_PKEY}),
        sn_disco_certmgmt_certificate_ca    (new String[]{VAL_USER, VAL_PKEY}),
        cfg_chef_credentials                (new String[]{VAL_USER, VAL_PKEY}),
        infoblox                            (new String[]{VAL_USER, VAL_PKEY}),
        api_key                             (new String[]{VAL_USER, VAL_PKEY}),
        snmpv3                              (new String[]{VAL_USER, VAL_AUTHPROTO, VAL_AUTHKEY, VAL_PRIVPROTO, VAL_PRIVKEY, VAL_CONTEXTNAME}),
        bearer                              (new String[]{VAL_BEARER}),
        azure                               (new String[]{VAL_CLIENT_ID, VAL_SECRET_KEY, VAL_TENANT_ID}),
        azure_ssh_cert                      (new String[]{VAL_CLIENT_ID, VAL_SECRET_KEY, VAL_TENANT_ID});
        private final String[] expectedFields;

        CredentialType(String[] expectedFields) {
            this.expectedFields = expectedFields;
        }

        public String[] expectedFields() {
            if (snmpv3.equals(this)) {
                return new String[]{VAL_USER, VAL_AUTHPROTO, VAL_AUTHKEY, VAL_PRIVPROTO, VAL_PRIVKEY};
            }
            return expectedFields;
        }
    }

    // Metadata class to help report which fields keys were extracted from.
    private static class ValueAndSource {
        private final String value;
        private final String source;

        ValueAndSource(String value, String source) {
            this.value = value;
            this.source = source;
        }
    }

    // The first key that exists in data will be extracted and returned.
    private ValueAndSource valueAndSourceFromData(JsonObject data, String ...keys) {
        for (String key : keys) {
            if (data.has(key)) {
                return new ValueAndSource(data.get(key).getAsString(), key);
            }
        }

        return new ValueAndSource(null, null);
    }
}
