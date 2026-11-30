# BreachSpider in n8n

The hosted MCP server uses OAuth sign-in, so in n8n call the REST API with an **HTTP Request** node:

- Method `POST`, URL `https://breachspider.com/api/v1/assets/correlate-cves`
- Authentication: Generic credential, Header Auth, name `Authorization`, value `Bearer bs_live_...` (key from
  https://breachspider.com/developers)
- Body (JSON): `{"assets": [{"asset_id": "{{$json.asset_id}}", "vendor": "{{$json.vendor}}", "product": "{{$json.product}}", "version": "{{$json.version}}"}]}`

Up to 25 devices per call on a trial key. Use a neutral `asset_id`; never send host names, IP or MAC addresses or
serial numbers. For repeat checks, store each result's `result_hash` and call
`POST /api/v1/assets/correlate-cves/check`, which says whether each result changed.

The OpenAPI description at https://breachspider.com/openapi.json lists every public operation.
