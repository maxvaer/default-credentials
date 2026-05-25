# default-credentials

Community-maintained dataset of public default credentials for pentesters and CTF players.

## Contributing

1. Add or edit a file under `data/<slug>.yml`.
2. One file per product. The `slug` field must match the filename (without extension).
3. The schema lives at `schema/product.schema.json` and is enforced in CI on every PR.
4. Only **public defaults** belong here — vendor/sample/appliance/lab credentials. Do not submit leaked, stolen, or customer-specific secrets.

## Consumers

The app at https://github.com/maxvaer/default-credentials-app reads this repo at build time and exposes a searchable web UI plus a JSON API.

## Schema (high level)

```yaml
product: Apache Tomcat
vendor: Apache
slug: apache-tomcat
aliases: [tomcat]
category: web-app
credentials:
  - username: admin
    password: admin
    versions: ["<=6.x"]
    role: manager-gui
    service: http
    port: 8080
    notes: Optional context.
    source: https://...   # optional
sources:
  - https://...           # optional, product-level
```

See `schema/product.schema.json` for the full definition.
