# complianceiq-vendor-risk-mcp

MCP server for **third-party vendor risk management**. Score vendors, classify them into tiers, generate due-diligence questionnaires, and produce ongoing-monitoring plans aligned to **SOC 2, ISO 27001, HIPAA, GDPR, and PCI-DSS**.

Built and maintained by [ComplianceIQ](https://complianceiq.site).

## Why

Most compliance programs fail at third-party risk: ad-hoc questionnaires, missing artifacts, no consistent tiering, no ongoing monitoring. This MCP server gives every LLM-driven workflow a repeatable, framework-aligned vendor-risk model.

## Install

```bash
npx -y complianceiq-vendor-risk-mcp
```

Or add to your MCP client config:

```json
{
  "mcpServers": {
    "complianceiq-vendor-risk": {
      "command": "npx",
      "args": ["-y", "complianceiq-vendor-risk-mcp"]
    }
  }
}
```

## Tools

| Tool | Purpose |
|------|---------|
| `assess_vendor` | Inherent + residual risk score, driver breakdown, tier, and recommendations |
| `tier_vendor` | Returns required controls, contract clauses, and review cadence for a tier |
| `vendor_questionnaire` | SIG-Lite questionnaire tailored to tier and frameworks |
| `due_diligence_checklist` | Required + optional artifacts with pass criteria |
| `ongoing_monitoring_plan` | KPIs, automated signals, and re-assessment triggers |

## Example

```text
assess_vendor:
  vendorName: "Acme Payments Inc"
  vendorType: payment-processor
  dataAccess: regulated
  geography: us
  hasCertification: true
  hasMFA: true
  hasIRPlan: true
  hasBCDR: true
  hasCyberInsurance: true
  annualSpend: 120000
  userCount: 50
```

Returns a full risk report with tier classification, control requirements, and contract clauses.

## License

MIT — Crawde
