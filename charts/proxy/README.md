# TAXII Proxy Helm chart

Notes for installing this chart on different kinds of cluster.

## What you must provide

Some settings have no default, because they are different for every install. Set them in your own values file before installing.

### Image address

The chart does not know where your TAXII proxy image is stored. Give its address, without the version at the end:

```yaml
image:
  repository: registry.example.com/taxii/proxy
```

The version is set separately with `image.tag`. Change it if your registry holds a different version from the default.

### Hostname

Set `host` to the address the proxy is reached at, for example `taxii-proxy.example.com`. The hostname must already point at your cluster in DNS. The chart does not create DNS records.

`ingress.host` is the old name for `host`. It still works when `host` is empty.

### Passwords

The pod reads its passwords from a Secret named `taxii-proxy-secrets`. Either create that Secret yourself, or let the chart create it:

```yaml
secrets:
  create: true
  clientPassword: "..."
  taxiiPassword: "..."
```

## Choosing how the proxy is reached

`expose.type` selects what the chart creates to make the proxy reachable from outside the cluster.

| `expose.type` | What is created | Use it on |
|---|---|---|
| `route` (default) | An OpenShift Route | OpenShift |
| `ingress` | An Ingress | Clusters with an ingress controller |
| `gateway` | An HTTPRoute | Clusters with the Gateway API |

### Ingress

```yaml
expose:
  type: ingress
  ingress:
    className: nginx
    tls:
      enabled: true
```

Leave `className` empty to use the cluster's default ingress class.

With `tls.enabled`, the Ingress uses a TLS Secret that must already exist. The chart does not create it. Its name is set with `tlsSecretName` (default `taxii-proxy-tls`).

### Gateway

```yaml
expose:
  type: gateway
  gateway:
    name: my-gateway
    namespace: gateway-system
```

The Gateway must already exist, and must allow routes from the namespace this chart is installed in. Leave `namespace` empty if the Gateway is in the same namespace as the chart. TLS is set up on the Gateway, not in this chart.

## Service type

The proxy has a Kubernetes Service, which is how other things inside the cluster find it. `service.type` sets its type.

| `service.type` | What it does |
|---|---|
| `NodePort` (default) | Reachable inside the cluster, and also on a port opened on every node |
| `ClusterIP` | Reachable only inside the cluster |

```yaml
service:
  type: ClusterIP
```

`ClusterIP` is enough when the proxy is reached through an OpenShift Route, and with most ingress controllers. A few ingress controllers need `NodePort`. Check the documentation for yours.

## Storage

The proxy keeps its SQLite database on one disk. It uses the cluster's default storage class unless you name another.

```yaml
dataStorageSize: 10Gi
storageClassName: fast-ssd
```

Most storage classes cannot shrink a disk, and many cannot grow one, so choose the size before the first install.

## Ingress: request size

TAXII clients send STIX bundles in the request body, and these can be large. An ingress controller in front of the proxy may allow less than the TAXII server behind it does, in which case large bundles are rejected before they reach it.

For the ingress-nginx controller, the default limit is 1 MB. Raise it with an annotation:

```yaml
expose:
  type: ingress
  ingress:
    annotations:
      nginx.ingress.kubernetes.io/proxy-body-size: 50m
```

Other ingress controllers use different annotations for the same limit. Check the documentation for yours.
