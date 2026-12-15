---
title: Ingress TLS
description: Choose and operate HTTPS certificates for Lampyr Services.
---

# Ingress TLS

Lampyr enables HTTPS for every public Knative Service. Each Service gets a
certificate for its exact hostname. Lampyr does not share one wildcard
certificate between Services.

```text
HTTPS clients
     |
     | app.default.DOMAIN or api.default.DOMAIN
     v
  Kourier
     |
     +-----------------------+
     | routes by hostname    |
     v                       v
Knative Service app    Knative Service api

     Kourier also uses the exact TLS Secret for each hostname:

Knative external TLS ---> app Certificate ---+
                         api Certificate ---+ |
                                            v v
                              selected ClusterIssuer
                                            |
                                            v
                                       cert-manager
                                            |
                         app TLS Secret ----+---- api TLS Secret
                                  \                 /
                                   +----> Kourier <-+
```

Knative creates the `Certificate` in the Service namespace. cert-manager uses
the selected issuer to create its TLS `Secret`. Kourier terminates HTTPS and
routes the request to the Service. Lampyr records the identities of generated
Secrets so Service deletion, certificate replacement, and uninstall can remove
old generations without claiming customer-owned Secrets.

## Choose a TLS mode

| Mode | Use it when | Trust |
|---|---|---|
| `selfSigned` | Local development or a private test cluster | Clients must explicitly trust the generated certificate. This is the default. |
| `acme` | The Service has a public domain and should use a publicly trusted certificate | cert-manager validates each hostname with HTTP-01 through Kourier. |
| `issuer` | The cluster already has an approved cert-manager `ClusterIssuer` | Trust depends on that issuer. |

On a new installation, omitting `ingress.tls` selects `selfSigned`:

```yaml
domain: localhost
```

For ACME, configure a public domain and contact email:

```yaml
domain: services.example.com
ingress:
  tls:
    mode: acme
    email: platform@example.com
```

Lampyr supplies the HTTP-01 solver. cert-manager receives no DNS credentials.
The ingress provider must arrange for each Service hostname to reach Kourier.
On Azure, `acme` requires `azureDnsZoneResourceId`; `issuer` may omit it when
the public ingress address and DNS records are managed externally
(`selfSigned` must omit it).
Reconciliation preserves omitted ingress fields. To stop managing a zone
configured by an earlier installation, set `azureDnsZoneResourceId: null`;
simply omitting the field keeps the saved zone. Set the TLS mode explicitly
when changing modes. With no replacement `service` block, setting the zone to
`null` also clears the saved `ingress.service`; restate any custom Service
annotations or address settings in the same update.

To use an existing issuer:

```yaml
domain: services.example.com
ingress:
  tls:
    mode: issuer
    issuerRef:
      name: corporate-ca
      kind: ClusterIssuer
      group: cert-manager.io
```

Only cert-manager `ClusterIssuer` resources are supported. Lampyr waits for the
selected issuer and, for each existing public Service, a current-generation
certificate matching the configured domain before installation reports ready.

## Kind defaults

Kind uses:

```text
domain       localhost
TLS mode     selfSigned
HTTP         a dynamic 127.0.0.1 port
HTTPS        a dynamic 127.0.0.1 port
```

For a Service named `app`, `ly deploy` prints a URL such as:

```text
https://app.default.localhost:PORT
```

Use the printed URL. For a local smoke test, `curl -k` accepts the self-signed
certificate:

```bash
curl -k https://app.default.localhost:PRINTED_PORT/test
```

`-k` disables certificate verification and is suitable only for this local
self-signed setup. Set `httpPort` and `httpsPort` in the Kind provider
configuration when fixed ports are needed.

## Azure routing

On Azure, Lampyr can create a stable public IP and wildcard A records. The
wildcard records route present and future Service names to Kourier; they do not
change certificate scope. In ACME mode, cert-manager issues one exact
certificate per Service through HTTP-01. An existing `ClusterIssuer` uses its
own configured issuance mechanism.

See the [AKS walkthrough](cluster-aks.md) for the Azure DNS configuration and
the [Kind guide](cluster-kind.md) for the local workflow.
