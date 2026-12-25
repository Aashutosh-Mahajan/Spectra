---
id: infra
name: Infrastructure
order: 9
hue: "#6f86ff"
summary: Containers, Kubernetes, cloud resources, web servers and runtime settings
kinds: [infra, config]
always: [infra]
langs: [dockerfile, terraform, bicep, yaml, json, toml, ini, conf, properties, xml, shell, python, javascript]
strong: '(?i)\b(?:FROM\s+\S+|securityContext|privileged|hostPath|hostNetwork|ClusterRole\w*|ServiceAccount|LoadBalancer|Ingress|NetworkPolicy|aws_\w+|google_\w+|azurerm_\w+|iam\w*|security_group|bucket|cidr\w*|listen\s+\d+|proxy_pass|server_name|ports:|volumes:|DEBUG|ALLOWED_HOSTS|CORS\w*)\b'
weak: '(?i)\b(?:image|user|expose|env\w*|password|secret\w*|port|host|public|0\.0\.0\.0|root|tls|ssl|timeout|replicas|resources|limits)\b'
paths: '(?i)(docker|compose|k8s|kubernetes|helm|chart|terraform|infra|deploy|nginx|caddy|traefik|ansible|settings|config|\.tf$|serverless|cloudformation)'
---
## Mission
Find deployment settings that expose the system or turn a small bug into a large one.

## Procedure
1. Draw the path from the internet to each component: what listens, on which interface, behind which proxy, with which login?
2. Follow credentials: how does each service get its secrets, and who else can read them (image layers, build args, plain environment in manifests, state files, logs)?
3. Ask what a compromised container or function could do next: user, capabilities, mounts, service account, instance role, network access to the metadata address and to other services.
4. Compare environments. A safe default in code can be undone by an override in compose, a values file or a settings module, and a development setting can reach production.
5. Check that proxy and application agree: forwarded headers, path normalisation, body limits, timeouts, which side ends TLS.
6. Look at what is missing: health checks, resource limits, backups, encryption at rest, log retention.

## Patterns
### dockerfile
- Last stage runs as root; secrets in `ARG`, `ENV` or a copied file that a later layer deletes; `COPY . .` without a `.dockerignore`; build tools in the final image; `ADD` with a URL.
### yaml
- Kubernetes: `privileged`, `hostPath`, `hostNetwork`, `allowPrivilegeEscalation`, missing `runAsNonRoot`, service account token mounted where unused, wildcards in roles, `cluster-admin` bindings, secrets in ConfigMaps, no NetworkPolicy in a shared cluster, no memory limit.
- Compose: database ports published on all interfaces, the Docker socket mounted, default passwords, `network_mode: host`.
- Ansible: `no_log` missing on tasks with secrets, `validate_certs: false`.
### terraform
- `0.0.0.0/0` on admin or database ports, public buckets, `"*"` actions with `"*"` resources, `iam:PassRole` without a condition, trust policies open to any account, no encryption, state in a shared local file, metadata service v1 allowed.
### conf
- nginx: `alias` without a trailing slash, `proxy_pass` with `$uri` or user parts, `add_header` lost in nested blocks, `merge_slashes off`, `if` in `location`, `X-Forwarded-For` trusted from anyone, missing limits on body size and rate.
### python
- `DEBUG = True`, `ALLOWED_HOSTS = ["*"]`, cookies without `Secure`, admin or docs routes public in production settings.
### javascript
- `trust proxy` set to `true`, missing production error handler, source maps published, metrics or admin routes on the public port.

## Not findings
- Local development files that are clearly never deployed; check names, overrides and the deploy scripts first.
- Hardening tips without a consequence in this system. Say what the missing setting makes possible.
- Ports 80 and 443 open to the internet on a web server.

## Proof
The setting, what it exposes or allows, and the next step an attacker takes from there in this setup.

## Severity
- Database or admin interface open to the internet with a weak or default password: `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (9.8)
- Container that can take over its host: `AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H` (8.8)
- Missing hardening that only matters after another bug: medium or low

## CWE
excess privilege 250, wrong permissions 732, wide-open role 269, exposed service 668, default credential 1392, secret in configuration 538, no encryption 311, debug code 489, unlimited resources 770
