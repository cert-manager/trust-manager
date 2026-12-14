# Cryptographic mechanisms in trust-manager

Read this reference at the Git tag you deploy. For configuration examples, see the
[usage guide](https://cert-manager.io/docs/trust/trust-manager/) and the
[installation guide](https://cert-manager.io/docs/trust/trust-manager/installation/).

## Trust bundles

The [controller][sources] parses certificates and can filter out expired or non-CA
certificates. The [PEM parser][pool] rejects private-key blocks and any other block
type except `CERTIFICATE`. Applications perform TLS or mutual TLS (mTLS) peer
verification using the distributed trust anchors. The controller does no peer
verification on their behalf.

| Material | Source and destination | Algorithm | Purpose |
| --- | --- | --- | --- |
| PEM-encoded X.509 certificates | [ConfigMaps and Secrets in the trust namespace, inline PEM or packaged default CAs][sources] to ConfigMaps or enabled Secret targets in [selected namespaces][reconcile] | Each input certificate retains its public key and signature algorithms | Supply trust anchors to applications |
| [Certificate fingerprint][pool] | DER certificate to in-memory pool key | SHA-256 | Deduplicate identical certificates |
| [Trust store alias][encoder] | DER certificate and subject to JKS alias or PKCS#12 friendly name | First 8 hex digits of SHA-256 of the DER, followed by the subject | Distinguish certificates with the same subject |
| [Default CA package ID](../pkg/fspkg/package.go) | Packaged PEM to [Bundle status][reconcile] (`defaultCAVersion`) | Package name and version plus the first 8 bytes of SHA-256 in hex | Identify the package contents in use |
| [Target hash][target] | Bundle PEM, store passwords, PKCS#12 profile, target annotations and labels to the target's `trust.cert-manager.io/hash` annotation | SHA-256 | Detect changes that require a target update |

These hashes do not authenticate the source.

## Optional trust stores

The [encoders][encoder] write certificates only. The [target writer][target] puts
the binary store in ConfigMap `binaryData` or Secret `data` under the configured key.

In both APIs, an empty password (the default) overrides every PKCS#12 profile,
including `Modern2023`. With a nonempty password and no profile,
[v1alpha1 Bundle][v1] defaults to `LegacyRC2` and [v1alpha2 ClusterBundle][v2]
defaults to `LegacyDES`. [API conversion](../pkg/apis/trust/v1alpha1/conversion.go)
preserves the source API's default by setting the profile explicitly.

| Material | Source and destination | Algorithm | Purpose |
| --- | --- | --- | --- |
| [JKS][v1] (deprecated, v1alpha1 only) | Bundle certificates to Java trusted certificate entries | Password-based SHA-1 digest | Check store integrity |
| [Passwordless PKCS#12][encoder] | Bundle certificates to a PKCS#12 store with an empty password | No encryption or message authentication code (MAC) | Load trust anchors without a password |
| [PKCS#12 `LegacyRC2`][encoder] | Bundle certificates to a password-protected store | 40-bit RC2-CBC and HMAC-SHA-1 | Encrypt certificates and check integrity for legacy readers |
| [PKCS#12 `LegacyDES`][encoder] | Bundle certificates to a password-protected store | 3DES-CBC and HMAC-SHA-1 | Support legacy readers without RC2 |
| [PKCS#12 `Modern2023`][encoder] | Bundle certificates to a password-protected store | PBKDF2-HMAC-SHA-256 for the encryption key, AES-256-CBC and HMAC-SHA-256 | Encrypt certificates and check store integrity |

[go.mod](../go.mod) pins the [JKS writer](https://github.com/pavlo-v-chernykh/keystore-go/blob/v4.5.0/keystore.go)
and the PKCS#12 [profiles](https://github.com/SSLMate/go-pkcs12/blob/v0.7.4/pkcs12.go),
[encryption](https://github.com/SSLMate/go-pkcs12/blob/v0.7.4/crypto.go) and
[MAC implementation](https://github.com/SSLMate/go-pkcs12/blob/v0.7.4/mac.go).

## Webhook and Kubernetes API connections

The webhook's serving credentials are separate from distributed bundles.

| Material | Source and destination | Algorithm | Purpose |
| --- | --- | --- | --- |
| Webhook serving certificate and private key | From [cert-manager][certificate] by default or [Helm][webhook] when `app.webhook.tls.helmCert.enabled` is true, via the TLS Secret [mounted at `/tls`][deployment] (`tls.crt` and `tls.key`) | X.509 via a cert-manager SelfSigned Issuer or Helm's `genCA` and `genSignedCert` | Authenticate the webhook to the API server over TLS |
| Webhook CA certificate | cert-manager's cainjector populates [`clientConfig.caBundle`][webhook] from the TLS Secret, or Helm sets it directly | X.509 certificate validation | Let the API server verify the webhook's serving certificate |
| [Kubernetes client credentials](../cmd/trust-manager/app/options/options.go) | Client configuration (typically the [pod's service account][deployment]) to the API server | HTTPS with client-configured authentication, typically a bearer token | Authenticate outbound controller requests |

[`GetTLSOptions`](../cmd/trust-manager/app/app.go) applies the [chart values](../deploy/charts/trust-manager/values.yaml)
`app.minTLSVersion`, `app.cipherSuites` (TLS 1.2) and `app.curvePreferences`
(key exchange) to the webhook server only. The outbound Kubernetes client uses
its own REST configuration. Negotiated algorithms depend on the Go runtime,
configuration and peer.

[sources]: ../pkg/bundle/internal/source/source.go
[pool]: ../pkg/util/cert_pool.go
[reconcile]: ../pkg/bundle/bundle.go
[target]: ../pkg/bundle/internal/target/target.go
[encoder]: ../pkg/bundle/internal/truststore/types.go
[v1]: ../pkg/apis/trust/v1alpha1/types_bundle.go
[v2]: ../pkg/apis/trustmanager/v1alpha2/types_cluster_bundle.go
[certificate]: ../deploy/charts/trust-manager/templates/certificate.yaml
[webhook]: ../deploy/charts/trust-manager/templates/webhook.yaml
[deployment]: ../deploy/charts/trust-manager/templates/deployment.yaml
