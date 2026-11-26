# HCG UEM configuration (`hcg.uem.config/1`)

| File | Purpose |
|---|---|
| `development.example.json` | Local development. Static development tokens and grants (`hcgConnect.mode = "development"`), refused in any other environment. Feature keys are **PROPOSED** names (`hcg.uem` / `uem.*`) that are not registered in central App Access. |
| `production.example.json` | Production shape. HCG Connect JWKS verification, **no trusted clients and no feature mappings**, so every signed-in request is refused (`hcg_connect_not_configured`) and every administrative operation is refused (`permission_not_configured`) until the founder issues an HCG UEM client and registers the HCG UEM features centrally. This is deliberate: HCG UEM fails closed. |

Neither file contains a secret. HCG Connect is a public OAuth issuer; the Ecosystem API is called with each caller's own
access token. Development tokens such as `dev-admin-a` are not secrets and only work in development mode.

Development identities (all in organisation `00000000-0000-4000-8000-0000000000c0`):

| Token | Subject | Grants |
|---|---|---|
| `dev-founder` | `…f001` | none (no founder bypass — grant explicitly to test) |
| `dev-admin-a` | `…a001` | every proposed `uem.*` admin feature |
| `dev-admin-b` | `…b001` | every proposed `uem.*` admin feature (the independent approver) |
| `dev-employee` | `…e001` | none |
