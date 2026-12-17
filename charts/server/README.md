# TAXII Server Helm chart

Notes for installing this chart on different kinds of cluster.

## What you must provide

Some settings have no default, because they are different for every install. Set them in your own values file before installing.

### Image addresses

The chart does not know where your TAXII images are stored. Give the address of each one, without the version at the end:

```yaml
server:
  image:
    repository: registry.example.com/taxii/server
validator:
  image:
    repository: registry.example.com/taxii/stix2-validator
```

The version is set separately with `image.tag`, for example `server.image.tag`. Change it if your registry holds a different version from the default.

### Hostnames

| Setting | What it is for | Example |
|---|---|---|
| `server.host` | The TAXII server | `taxii.example.com` |
| `dashboard.host` | OpenSearch Dashboards, when enabled | `dashboards.example.com` |

Each hostname must already point at your cluster in DNS. The chart does not create DNS records.

`ingress.host` is the old name for `server.host`. It still works when `server.host` is empty.

### OpenSearch Dashboards (optional)

OpenSearch Dashboards is a web interface for looking at the database. It is not installed unless you turn it on:

```yaml
dashboard:
  enabled: true
  host: dashboards.example.com
```

### Passwords

The pods read their passwords from a Secret named `taxii-server-secrets`. Either create that Secret yourself, or let the chart create it:

```yaml
secrets:
  create: true
  opensearchPassword: "..."
  taxiiPassword: "..."
```

## Choosing how the server is reached

`expose.type` selects what the chart creates to make the TAXII server reachable from outside the cluster. It applies to OpenSearch Dashboards too, when that is enabled.

| `expose.type` | What is created | Use it on |
|---|---|---|
| `route` (default) | OpenShift Routes | OpenShift |
| `ingress` | Ingresses | Clusters with an ingress controller |
| `gateway` | HTTPRoutes | Clusters with the Gateway API |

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

With `tls.enabled`, each Ingress uses a TLS Secret that must already exist. The chart does not create it. The Secret names are set with `server.tlsSecretName` (default `taxii-server-tls`) and, if Dashboards is enabled, `dashboard.tlsSecretName` (default `dashboard-tls`).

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

The TAXII server has a Kubernetes Service, which is how other things inside the cluster find it. OpenSearch Dashboards has one too, when it is enabled. Each has its own setting for the type:

| Setting | What it is for |
|---|---|
| `server.type` | The TAXII server |
| `dashboard.type` | OpenSearch Dashboards, when enabled |

Both accept the same values:

| Value | What it does |
|---|---|
| `NodePort` (default) | Reachable inside the cluster, and also on a port opened on every node |
| `ClusterIP` | Reachable only inside the cluster |

```yaml
server:
  type: ClusterIP
dashboard:
  type: ClusterIP
```

`ClusterIP` is enough when the server is reached through an OpenShift Route, and with most ingress controllers. A few ingress controllers need `NodePort`. Check the documentation for yours.

The database Service is always `ClusterIP`.

## Storage

The chart asks for three disks. Each one uses the cluster's default storage class unless you name another.

| Setting | Default | What it holds |
|---|---|---|
| `opensearch.dataStorageSize` | `50Gi` | The database |
| `opensearch.snapshotStorageSize` | `10Gi` | Database snapshots |
| `server.schemaStorageSize` | `10Gi` | STIX schemas |

```yaml
opensearch:
  storageClassName: fast-ssd
server:
  storageClassName: fast-ssd
```

Most storage classes cannot shrink a disk, and many cannot grow one, so choose the sizes before the first install.

## Plain Kubernetes: database disk permissions

On OpenShift, leave `podSecurityContext` empty. OpenShift assigns the user and group for each pod and makes the database's disks writable for it.

On other Kubernetes clusters, the database can fail at startup with a "permission denied" error on its data folder. OpenSearch runs as user 1000, so set `fsGroup` for it:

```yaml
opensearch:
  podSecurityContext:
    fsGroup: 1000
```

Some storage classes do not need this.

## Ingress: request size

TAXII clients send STIX bundles in the request body, and these can be large. An ingress controller in front of the server may allow less than the server does, in which case large bundles are rejected before they reach it.

For the ingress-nginx controller, the default limit is 1 MB. Raise it with an annotation:

```yaml
expose:
  type: ingress
  ingress:
    annotations:
      nginx.ingress.kubernetes.io/proxy-body-size: 50m
```

Set it at least as high as the `max_content_length` your API roots advertise. Other ingress controllers use different annotations for the same limit. Check the documentation for yours.

Annotations apply to every Ingress the chart creates.

## Github mirroring

The TAXII server by default will mirror publicly available STIX objects and schemas from several GitHub repositories. These can be removed by overriding the server.mirrors and server.schemaMirrors configurations with blank values. 

```yaml
server:
  mirrors: []
  schemaMirrors: []
```

Due to the size of the repositories, if they are to be mirrored, provide a Github API token in the secrets.githubToken configuration.

The repositories from which objects are mirrored are:
- https://github.com/oasis-open/cti-stix-common-objects.git
- https://github.com/opencybersecurityalliance/oca-iob.git
- https://github.com/mitre-attack/attack-stix-data.git
- https://github.com/MBCProject/mbc-stix2.1.git
