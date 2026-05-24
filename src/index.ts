#!/usr/bin/env node

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const API_BASE = process.env.COMPLIANCEIQ_API_URL || "https://complianceiq.site";

type VendorType =
  | "saas"
  | "cloud-infrastructure"
  | "payment-processor"
  | "data-processor"
  | "managed-service-provider"
  | "consulting"
  | "hardware"
  | "telecom";

type DataAccess = "none" | "metadata" | "personal" | "sensitive" | "regulated";
type Framework = "soc2" | "iso27001" | "hipaa" | "gdpr" | "pci-dss";
type Tier = "tier-1-critical" | "tier-2-high" | "tier-3-moderate" | "tier-4-low";
type Geography = "us" | "eu" | "uk" | "canada" | "apac" | "latam" | "other" | "global";

// ── Risk-Scoring Weights ─────────────────────────────────────────────
// Each factor contributes to inherent risk on a 0-100 scale.
const DATA_ACCESS_SCORE: Record<DataAccess, number> = {
  none: 0,
  metadata: 8,
  personal: 18,
  sensitive: 28,
  regulated: 35,
};

const VENDOR_TYPE_BASE: Record<VendorType, number> = {
  saas: 12,
  "cloud-infrastructure": 22,
  "payment-processor": 28,
  "data-processor": 25,
  "managed-service-provider": 20,
  consulting: 8,
  hardware: 10,
  telecom: 15,
};

const GEO_RISK: Record<Geography, number> = {
  us: 2,
  eu: 3,
  uk: 3,
  canada: 2,
  apac: 6,
  latam: 6,
  other: 10,
  global: 5,
};

// ── Tier Definitions ─────────────────────────────────────────────────
interface TierDefinition {
  tier: Tier;
  label: string;
  minScore: number;
  maxScore: number;
  reviewCadence: string;
  controlRequirements: string[];
  contractClauses: string[];
}

const TIERS: TierDefinition[] = [
  {
    tier: "tier-1-critical",
    label: "Tier 1 — Critical",
    minScore: 70,
    maxScore: 100,
    reviewCadence: "Quarterly",
    controlRequirements: [
      "Independent SOC 2 Type II or ISO 27001 certification (current)",
      "Annual on-site or virtual audit",
      "Penetration test report (within 12 months)",
      "Documented BC/DR plan with RTO/RPO commitments",
      "Cyber insurance certificate ($5M+ coverage)",
      "Executive sponsor on both sides",
      "24x7 incident notification within 24 hours",
      "Dedicated security contact and escalation path",
    ],
    contractClauses: [
      "Right-to-audit clause",
      "Subprocessor approval requirement",
      "Data residency commitments",
      "Service-level credits for downtime",
      "Indemnification for breach (uncapped for negligence)",
      "Termination assistance and data return/destruction",
    ],
  },
  {
    tier: "tier-2-high",
    label: "Tier 2 — High",
    minScore: 45,
    maxScore: 69,
    reviewCadence: "Semi-annually",
    controlRequirements: [
      "SOC 2 Type II or equivalent attestation",
      "Annual security questionnaire (SIG-Lite or CAIQ)",
      "Penetration test summary",
      "Documented incident response plan",
      "Cyber insurance certificate ($1M+ coverage)",
      "Incident notification within 72 hours",
    ],
    contractClauses: [
      "Standard right-to-audit (with notice)",
      "Subprocessor disclosure",
      "Data protection addendum (GDPR Article 28 if applicable)",
      "Service-level agreement with credits",
      "Breach notification SLA",
    ],
  },
  {
    tier: "tier-3-moderate",
    label: "Tier 3 — Moderate",
    minScore: 20,
    maxScore: 44,
    reviewCadence: "Annually",
    controlRequirements: [
      "Self-attested security questionnaire (SIG-Lite or short form)",
      "Public security/trust page review",
      "Privacy policy and DPA on file",
      "Incident notification within 5 business days",
    ],
    contractClauses: [
      "Confidentiality obligations",
      "Data protection addendum (if processing personal data)",
      "Termination for breach",
    ],
  },
  {
    tier: "tier-4-low",
    label: "Tier 4 — Low",
    minScore: 0,
    maxScore: 19,
    reviewCadence: "Bi-annually or on contract renewal",
    controlRequirements: [
      "Standard terms of service review",
      "Confirm no sensitive data access",
    ],
    contractClauses: [
      "Standard confidentiality",
      "Acceptable use policy",
    ],
  },
];

// ── Questionnaire Library ────────────────────────────────────────────
interface QuestionnaireItem {
  id: string;
  domain: string;
  question: string;
  evidence: string;
  weight: "high" | "medium" | "low";
  frameworks: Framework[];
}

const SIG_LITE: QuestionnaireItem[] = [
  // Governance
  { id: "G-01", domain: "Governance", question: "Do you have a documented information security policy approved by management within the last 12 months?", evidence: "Signed policy document with revision history", weight: "high", frameworks: ["soc2", "iso27001", "hipaa", "gdpr", "pci-dss"] },
  { id: "G-02", domain: "Governance", question: "Do you hold current SOC 2 Type II, ISO 27001, or equivalent certification?", evidence: "Latest attestation/certificate (within 12 months)", weight: "high", frameworks: ["soc2", "iso27001"] },
  { id: "G-03", domain: "Governance", question: "Is there a designated CISO or equivalent security leader?", evidence: "Org chart and role description", weight: "medium", frameworks: ["soc2", "iso27001"] },

  // Risk Management
  { id: "R-01", domain: "Risk Management", question: "Do you maintain a risk register reviewed at least annually?", evidence: "Sanitized risk register sample", weight: "high", frameworks: ["soc2", "iso27001"] },
  { id: "R-02", domain: "Risk Management", question: "Have you conducted a third-party penetration test in the last 12 months?", evidence: "Executive summary of pen-test report", weight: "high", frameworks: ["soc2", "iso27001", "pci-dss"] },

  // Access Control
  { id: "A-01", domain: "Access Control", question: "Do you enforce multi-factor authentication for all administrative access?", evidence: "MFA policy and enforcement evidence", weight: "high", frameworks: ["soc2", "iso27001", "hipaa", "pci-dss"] },
  { id: "A-02", domain: "Access Control", question: "Do you conduct quarterly access reviews?", evidence: "Sample access-review report", weight: "high", frameworks: ["soc2", "iso27001"] },
  { id: "A-03", domain: "Access Control", question: "Is access deprovisioned within 24 hours of termination?", evidence: "Termination SLA documentation and audit log sample", weight: "high", frameworks: ["soc2", "hipaa"] },

  // Encryption
  { id: "E-01", domain: "Encryption", question: "Is customer data encrypted at rest with AES-256 or stronger?", evidence: "Encryption configuration documentation", weight: "high", frameworks: ["soc2", "iso27001", "hipaa", "gdpr", "pci-dss"] },
  { id: "E-02", domain: "Encryption", question: "Is customer data encrypted in transit using TLS 1.2 or higher?", evidence: "TLS configuration; Qualys SSL Labs A+ rating", weight: "high", frameworks: ["soc2", "iso27001", "hipaa", "gdpr", "pci-dss"] },
  { id: "E-03", domain: "Encryption", question: "Are encryption keys managed in a KMS or HSM with rotation policy?", evidence: "Key-management policy and rotation log", weight: "medium", frameworks: ["iso27001", "pci-dss"] },

  // Incident Response
  { id: "I-01", domain: "Incident Response", question: "Do you have a documented incident response plan tested at least annually?", evidence: "IR plan and tabletop exercise summary", weight: "high", frameworks: ["soc2", "iso27001", "hipaa", "gdpr"] },
  { id: "I-02", domain: "Incident Response", question: "Do you commit to notifying customers of security incidents affecting their data within 72 hours?", evidence: "Contractual SLA or DPA clause", weight: "high", frameworks: ["gdpr", "hipaa", "soc2"] },

  // Data Privacy
  { id: "P-01", domain: "Data Privacy", question: "Do you maintain a record of processing activities (Article 30 GDPR)?", evidence: "ROPA sample", weight: "high", frameworks: ["gdpr"] },
  { id: "P-02", domain: "Data Privacy", question: "Do you offer a Data Processing Addendum compliant with GDPR / UK DPA?", evidence: "DPA template", weight: "high", frameworks: ["gdpr"] },
  { id: "P-03", domain: "Data Privacy", question: "Are subprocessors disclosed and contractually bound to equivalent obligations?", evidence: "Subprocessor list and flow-down clauses", weight: "high", frameworks: ["gdpr", "hipaa"] },
  { id: "P-04", domain: "Data Privacy", question: "Do you have a signed BAA for PHI processing?", evidence: "BAA template", weight: "high", frameworks: ["hipaa"] },

  // Business Continuity
  { id: "B-01", domain: "Business Continuity", question: "Do you maintain a BC/DR plan with defined RTO/RPO, tested annually?", evidence: "BC/DR plan and last test report", weight: "high", frameworks: ["soc2", "iso27001"] },
  { id: "B-02", domain: "Business Continuity", question: "Are backups performed and tested for restorability?", evidence: "Backup policy and restore-test log", weight: "high", frameworks: ["soc2", "iso27001", "hipaa"] },

  // Network & Application Security
  { id: "N-01", domain: "Network Security", question: "Do you operate a WAF and DDoS protection in front of public services?", evidence: "WAF/DDoS architecture diagram", weight: "medium", frameworks: ["soc2", "iso27001", "pci-dss"] },
  { id: "N-02", domain: "Application Security", question: "Do you perform SAST/DAST scans on every release?", evidence: "Pipeline configuration and sample scan results", weight: "medium", frameworks: ["soc2", "iso27001", "pci-dss"] },

  // Personnel
  { id: "H-01", domain: "Personnel", question: "Do all employees complete annual security awareness training?", evidence: "Training completion records", weight: "medium", frameworks: ["soc2", "iso27001", "hipaa"] },
  { id: "H-02", domain: "Personnel", question: "Are background checks performed for employees with production access?", evidence: "Background-check policy", weight: "medium", frameworks: ["soc2", "iso27001"] },

  // PCI-specific
  { id: "C-01", domain: "Cardholder Data", question: "Are you PCI-DSS compliant and able to provide an AOC?", evidence: "PCI Attestation of Compliance", weight: "high", frameworks: ["pci-dss"] },
  { id: "C-02", domain: "Cardholder Data", question: "Is cardholder data isolated from non-CDE systems with network segmentation?", evidence: "Network segmentation diagram and segmentation test", weight: "high", frameworks: ["pci-dss"] },
];

// ── Due-Diligence Artifact List ──────────────────────────────────────
interface DDArtifact {
  id: string;
  artifact: string;
  category: string;
  required: boolean;
  passCriteria: string;
}

const DD_ARTIFACTS: DDArtifact[] = [
  { id: "DD-01", artifact: "SOC 2 Type II report (last 12 months)", category: "Security Attestation", required: true, passCriteria: "Unqualified opinion or qualified with acceptable remediation plan" },
  { id: "DD-02", artifact: "ISO 27001 certificate + statement of applicability", category: "Security Attestation", required: false, passCriteria: "Current certificate from accredited body" },
  { id: "DD-03", artifact: "Penetration test executive summary (last 12 months)", category: "Technical Assurance", required: true, passCriteria: "No open critical/high findings without remediation evidence" },
  { id: "DD-04", artifact: "Information security policy", category: "Governance", required: true, passCriteria: "Approved within last 12 months, covers required domains" },
  { id: "DD-05", artifact: "Incident response plan", category: "Operations", required: true, passCriteria: "Documented IR plan with notification SLA and contact tree" },
  { id: "DD-06", artifact: "BC/DR plan + last test results", category: "Resilience", required: true, passCriteria: "RTO/RPO defined; test conducted within last 12 months" },
  { id: "DD-07", artifact: "Cyber insurance certificate", category: "Risk Transfer", required: true, passCriteria: "Coverage limit appropriate to tier (Tier 1: $5M+, Tier 2: $1M+)" },
  { id: "DD-08", artifact: "Data Processing Addendum (DPA)", category: "Privacy", required: true, passCriteria: "GDPR Article 28 compliant; covers SCCs if international transfer" },
  { id: "DD-09", artifact: "Subprocessor list with locations", category: "Privacy", required: true, passCriteria: "List provided; flow-down clauses confirmed; sub-processors approved" },
  { id: "DD-10", artifact: "Privacy policy and notice", category: "Privacy", required: true, passCriteria: "Current; lawful basis stated; data subject rights addressed" },
  { id: "DD-11", artifact: "Financial statements or D&B report", category: "Financial Stability", required: true, passCriteria: "No going-concern flags; sufficient liquidity for engagement size" },
  { id: "DD-12", artifact: "References from 3 comparable customers", category: "Reputation", required: false, passCriteria: "All references contacted; no material concerns raised" },
  { id: "DD-13", artifact: "Sanctions/PEP screening result", category: "Regulatory", required: true, passCriteria: "Clean screening against OFAC, UN, EU sanctions lists" },
  { id: "DD-14", artifact: "Background-check policy for personnel", category: "Personnel", required: false, passCriteria: "Documented policy for personnel with privileged access" },
  { id: "DD-15", artifact: "BAA (Business Associate Agreement)", category: "Regulatory", required: false, passCriteria: "Required if processing PHI under HIPAA" },
  { id: "DD-16", artifact: "PCI Attestation of Compliance", category: "Regulatory", required: false, passCriteria: "Required if handling cardholder data" },
  { id: "DD-17", artifact: "Architecture and data-flow diagram", category: "Technical", required: false, passCriteria: "Diagram clearly shows where customer data resides and traverses" },
  { id: "DD-18", artifact: "Encryption and key-management documentation", category: "Technical", required: true, passCriteria: "AES-256 at rest, TLS 1.2+ in transit, documented key rotation" },
];

// ── Vendor Assessment ────────────────────────────────────────────────
interface AssessmentInput {
  vendorName: string;
  vendorType: VendorType;
  dataAccess: DataAccess;
  geography: Geography;
  hasCertification?: boolean;
  hasMFA?: boolean;
  hasIRPlan?: boolean;
  hasBCDR?: boolean;
  hasCyberInsurance?: boolean;
  annualSpend?: number;
  userCount?: number;
}

interface AssessmentResult {
  vendorName: string;
  inherentRiskScore: number;
  residualRiskScore: number;
  tier: TierDefinition;
  drivers: { factor: string; contribution: number; note: string }[];
  mitigations: { factor: string; reduction: number; note: string }[];
  recommendations: string[];
}

function assessVendor(input: AssessmentInput): AssessmentResult {
  const drivers: AssessmentResult["drivers"] = [];

  const typeScore = VENDOR_TYPE_BASE[input.vendorType];
  drivers.push({
    factor: "Vendor type",
    contribution: typeScore,
    note: `${input.vendorType} vendors carry baseline inherent risk of ${typeScore}`,
  });

  const dataScore = DATA_ACCESS_SCORE[input.dataAccess];
  drivers.push({
    factor: "Data access",
    contribution: dataScore,
    note: `${input.dataAccess} data access`,
  });

  const geoScore = GEO_RISK[input.geography];
  drivers.push({
    factor: "Geography",
    contribution: geoScore,
    note: `${input.geography} jurisdiction`,
  });

  // Engagement-size impact
  let sizeScore = 0;
  if (input.annualSpend && input.annualSpend >= 250_000) {
    sizeScore = 10;
  } else if (input.annualSpend && input.annualSpend >= 50_000) {
    sizeScore = 6;
  } else if (input.annualSpend && input.annualSpend >= 10_000) {
    sizeScore = 3;
  }
  if (sizeScore > 0) {
    drivers.push({
      factor: "Engagement size",
      contribution: sizeScore,
      note: `Annual spend $${input.annualSpend?.toLocaleString()}`,
    });
  }

  // User count impact
  let userScore = 0;
  if (input.userCount && input.userCount >= 1000) {
    userScore = 8;
  } else if (input.userCount && input.userCount >= 100) {
    userScore = 5;
  } else if (input.userCount && input.userCount >= 10) {
    userScore = 2;
  }
  if (userScore > 0) {
    drivers.push({
      factor: "User exposure",
      contribution: userScore,
      note: `${input.userCount} users with access`,
    });
  }

  const inherentRiskScore = Math.min(
    100,
    drivers.reduce((sum, d) => sum + d.contribution, 0)
  );

  // Mitigations
  const mitigations: AssessmentResult["mitigations"] = [];
  if (input.hasCertification) {
    mitigations.push({ factor: "Certification", reduction: 15, note: "Independent SOC2/ISO27001 attestation" });
  }
  if (input.hasMFA) {
    mitigations.push({ factor: "MFA enforced", reduction: 6, note: "Reduces account-takeover risk" });
  }
  if (input.hasIRPlan) {
    mitigations.push({ factor: "Incident response plan", reduction: 5, note: "Documented and tested IR plan" });
  }
  if (input.hasBCDR) {
    mitigations.push({ factor: "BC/DR plan", reduction: 5, note: "Defined RTO/RPO with tested recovery" });
  }
  if (input.hasCyberInsurance) {
    mitigations.push({ factor: "Cyber insurance", reduction: 4, note: "Financial risk transfer in place" });
  }

  const totalReduction = mitigations.reduce((sum, m) => sum + m.reduction, 0);
  const residualRiskScore = Math.max(0, inherentRiskScore - totalReduction);

  const tier =
    TIERS.find((t) => residualRiskScore >= t.minScore && residualRiskScore <= t.maxScore) ||
    TIERS[TIERS.length - 1];

  const recommendations: string[] = [];
  if (!input.hasCertification && inherentRiskScore >= 45) {
    recommendations.push("Require independent SOC 2 Type II or ISO 27001 attestation before contract execution");
  }
  if (!input.hasMFA) {
    recommendations.push("Require MFA on all administrative interfaces and customer-data access");
  }
  if (!input.hasIRPlan && input.dataAccess !== "none") {
    recommendations.push("Require documented incident-response plan with 72-hour breach-notification commitment");
  }
  if (!input.hasBCDR && (input.vendorType === "cloud-infrastructure" || input.vendorType === "saas")) {
    recommendations.push("Require BC/DR plan with defined RTO/RPO and annual test evidence");
  }
  if (!input.hasCyberInsurance && residualRiskScore >= 45) {
    recommendations.push("Require cyber-insurance certificate with coverage proportionate to engagement size");
  }
  if (input.geography === "other" || input.geography === "global") {
    recommendations.push("Confirm data residency and cross-border-transfer mechanisms (SCCs, BCRs, or adequacy)");
  }
  if (input.dataAccess === "regulated") {
    recommendations.push("Execute applicable regulatory addendum (BAA for PHI, DPA for personal data, PCI clauses for CHD)");
  }

  return {
    vendorName: input.vendorName,
    inherentRiskScore,
    residualRiskScore,
    tier,
    drivers,
    mitigations,
    recommendations,
  };
}

// ── MCP Server ───────────────────────────────────────────────────────
const server = new McpServer({
  name: "complianceiq-vendor-risk-mcp",
  version: "0.1.0",
});

// ── Tool 1: Assess Vendor ────────────────────────────────────────────
server.tool(
  "assess_vendor",
  "Score a third-party vendor's inherent and residual risk based on data access, geography, security posture, and engagement size. Returns tier classification, driver breakdown, and prioritized recommendations.",
  {
    vendorName: z.string().describe("Vendor name"),
    vendorType: z
      .enum(["saas", "cloud-infrastructure", "payment-processor", "data-processor", "managed-service-provider", "consulting", "hardware", "telecom"])
      .describe("Type of vendor"),
    dataAccess: z
      .enum(["none", "metadata", "personal", "sensitive", "regulated"])
      .describe("Highest level of data the vendor will access"),
    geography: z
      .enum(["us", "eu", "uk", "canada", "apac", "latam", "other", "global"])
      .describe("Primary jurisdiction where data is processed"),
    hasCertification: z.boolean().optional().describe("Has current SOC2/ISO27001 or equivalent"),
    hasMFA: z.boolean().optional().describe("Enforces MFA for admin access"),
    hasIRPlan: z.boolean().optional().describe("Has documented incident response plan"),
    hasBCDR: z.boolean().optional().describe("Has tested BC/DR plan"),
    hasCyberInsurance: z.boolean().optional().describe("Carries cyber-insurance coverage"),
    annualSpend: z.number().optional().describe("Annual contract value in USD"),
    userCount: z.number().optional().describe("Number of users with access to the vendor's service"),
  },
  async (input) => {
    const result = assessVendor(input);

    const driverRows = result.drivers
      .map((d) => `| ${d.factor} | +${d.contribution} | ${d.note} |`)
      .join("\n");

    const mitigationRows = result.mitigations.length
      ? result.mitigations.map((m) => `| ${m.factor} | -${m.reduction} | ${m.note} |`).join("\n")
      : "| — | — | No control mitigations claimed |";

    const reqList = result.tier.controlRequirements.map((c) => `- ${c}`).join("\n");
    const clauseList = result.tier.contractClauses.map((c) => `- ${c}`).join("\n");

    const recs = result.recommendations.length
      ? result.recommendations.map((r, i) => `${i + 1}. ${r}`).join("\n")
      : "No additional mitigations recommended at this risk level.";

    return {
      content: [
        {
          type: "text" as const,
          text: `# Vendor Risk Assessment — ${result.vendorName}\n\n**Inherent Risk Score:** ${result.inherentRiskScore}/100\n**Residual Risk Score:** ${result.residualRiskScore}/100\n**Tier:** ${result.tier.label}\n**Review Cadence:** ${result.tier.reviewCadence}\n\n## Risk Drivers\n\n| Factor | Contribution | Note |\n|--------|--------------|------|\n${driverRows}\n\n## Control Mitigations\n\n| Mitigation | Reduction | Note |\n|------------|-----------|------|\n${mitigationRows}\n\n## Required Controls (Tier ${result.tier.label})\n\n${reqList}\n\n## Required Contract Clauses\n\n${clauseList}\n\n## Recommendations\n\n${recs}\n\n---\nNext steps:\n- Run \`vendor_questionnaire\` to issue the right due-diligence questionnaire\n- Run \`due_diligence_checklist\` for the artifact list\n- Run \`ongoing_monitoring_plan\` to schedule reviews\n\nManage your vendor portfolio at ${API_BASE}`,
        },
      ],
    };
  }
);

// ── Tool 2: Tier Vendor ──────────────────────────────────────────────
server.tool(
  "tier_vendor",
  "Classify a vendor into Tier 1-4 (critical, high, moderate, low) and return the required controls, contract clauses, and monitoring cadence for that tier.",
  {
    tier: z
      .enum(["tier-1-critical", "tier-2-high", "tier-3-moderate", "tier-4-low"])
      .optional()
      .describe("Explicit tier — omit to derive from residualRiskScore"),
    residualRiskScore: z
      .number()
      .min(0)
      .max(100)
      .optional()
      .describe("Residual risk score (0-100) — used to derive tier when tier is omitted"),
  },
  async ({ tier, residualRiskScore }) => {
    let selected: TierDefinition | undefined;
    if (tier) {
      selected = TIERS.find((t) => t.tier === tier);
    } else if (typeof residualRiskScore === "number") {
      selected = TIERS.find((t) => residualRiskScore >= t.minScore && residualRiskScore <= t.maxScore);
    }

    if (!selected) {
      return {
        content: [
          {
            type: "text" as const,
            text: `Provide either a tier (${TIERS.map((t) => t.tier).join(", ")}) or a residualRiskScore (0-100).`,
          },
        ],
      };
    }

    const reqs = selected.controlRequirements.map((c, i) => `${i + 1}. ${c}`).join("\n");
    const clauses = selected.contractClauses.map((c, i) => `${i + 1}. ${c}`).join("\n");

    return {
      content: [
        {
          type: "text" as const,
          text: `# ${selected.label}\n\n**Risk Score Range:** ${selected.minScore}-${selected.maxScore}\n**Review Cadence:** ${selected.reviewCadence}\n\n## Required Controls\n\n${reqs}\n\n## Required Contract Clauses\n\n${clauses}\n\n---\nUse \`vendor_questionnaire\` to generate the tier-appropriate questionnaire.\nManage your tiered vendor portfolio at ${API_BASE}`,
        },
      ],
    };
  }
);

// ── Tool 3: Vendor Questionnaire ─────────────────────────────────────
server.tool(
  "vendor_questionnaire",
  "Generate a third-party security questionnaire (SIG-Lite style) tailored to the vendor's tier and the applicable compliance frameworks. Returns categorized questions with required evidence per item.",
  {
    tier: z
      .enum(["tier-1-critical", "tier-2-high", "tier-3-moderate", "tier-4-low"])
      .describe("Vendor tier — drives depth of questionnaire"),
    frameworks: z
      .array(z.enum(["soc2", "iso27001", "hipaa", "gdpr", "pci-dss"]))
      .min(1)
      .describe("Frameworks the vendor must support"),
  },
  async ({ tier, frameworks }) => {
    let items = SIG_LITE.filter((q) => q.frameworks.some((f) => frameworks.includes(f)));

    // Tier filters: lower tiers drop low-weight questions.
    if (tier === "tier-3-moderate") {
      items = items.filter((q) => q.weight !== "low");
    } else if (tier === "tier-4-low") {
      items = items.filter((q) => q.weight === "high");
    }

    const domains = [...new Set(items.map((q) => q.domain))];
    const sections = domains
      .map((d) => {
        const rows = items
          .filter((q) => q.domain === d)
          .map(
            (q) =>
              `| ${q.id} | ${q.question} | ${q.weight} | ${q.evidence} | ${q.frameworks.join(", ").toUpperCase()} |`
          )
          .join("\n");
        return `### ${d}\n\n| ID | Question | Weight | Evidence | Frameworks |\n|----|----------|--------|----------|------------|\n${rows}`;
      })
      .join("\n\n");

    const tierLabel = TIERS.find((t) => t.tier === tier)?.label || tier;

    return {
      content: [
        {
          type: "text" as const,
          text: `# Vendor Security Questionnaire — ${tierLabel}\n\n**Frameworks:** ${frameworks.map((f) => f.toUpperCase()).join(", ")}\n**Total questions:** ${items.length}\n**Scoring:** High-weight items are pass/fail. Medium/low-weight items are scored.\n\n${sections}\n\n## Submission Instructions\n\n1. Vendor completes each question with Yes/No/Partial and supplies referenced evidence\n2. Any "No" or "Partial" on a high-weight item requires a documented exception with compensating controls\n3. Return signed questionnaire + evidence within 15 business days\n4. Material changes to attested controls must be communicated within 30 days of change\n\n---\nNext: use \`due_diligence_checklist\` to verify the supporting artifacts.\nIssue and track vendor questionnaires at ${API_BASE}`,
        },
      ],
    };
  }
);

// ── Tool 4: Due-Diligence Checklist ──────────────────────────────────
server.tool(
  "due_diligence_checklist",
  "Comprehensive third-party due-diligence artifact checklist. Lists every document needed, the category, whether it is required for the vendor profile, and pass criteria.",
  {
    tier: z
      .enum(["tier-1-critical", "tier-2-high", "tier-3-moderate", "tier-4-low"])
      .describe("Vendor tier"),
    handlesPHI: z.boolean().optional().describe("Vendor processes Protected Health Information (HIPAA)"),
    handlesCardData: z.boolean().optional().describe("Vendor handles cardholder data (PCI-DSS)"),
    isInternational: z.boolean().optional().describe("Vendor processes data across borders (GDPR/UK DPA)"),
  },
  async ({ tier, handlesPHI, handlesCardData, isInternational }) => {
    let items = [...DD_ARTIFACTS];

    // Adjust requirement flags based on context
    items = items.map((a) => {
      if (a.id === "DD-15") return { ...a, required: !!handlesPHI };
      if (a.id === "DD-16") return { ...a, required: !!handlesCardData };
      if (a.id === "DD-08" || a.id === "DD-09") return { ...a, required: a.required || !!isInternational };
      return a;
    });

    // Lower tiers can drop some optional artifacts
    if (tier === "tier-4-low") {
      items = items.filter((a) => a.required);
    }
    if (tier === "tier-3-moderate") {
      items = items.filter((a) => a.required || a.category === "Privacy");
    }

    const categories = [...new Set(items.map((a) => a.category))];
    const sections = categories
      .map((c) => {
        const rows = items
          .filter((a) => a.category === c)
          .map((a) => `| ${a.id} | ${a.artifact} | ${a.required ? "Yes" : "Optional"} | ${a.passCriteria} |`)
          .join("\n");
        return `### ${c}\n\n| ID | Artifact | Required | Pass Criteria |\n|----|----------|----------|---------------|\n${rows}`;
      })
      .join("\n\n");

    const tierLabel = TIERS.find((t) => t.tier === tier)?.label || tier;
    const required = items.filter((a) => a.required).length;

    return {
      content: [
        {
          type: "text" as const,
          text: `# Due-Diligence Checklist — ${tierLabel}\n\n**Total artifacts:** ${items.length} (${required} required, ${items.length - required} optional)\n\n${sections}\n\n## Process\n\n1. Send checklist to vendor account team with 15-business-day SLA\n2. Track artifact receipt against required list; escalate at day 10 if incomplete\n3. Security review compares each artifact against pass criteria\n4. Any failed criteria become open findings with remediation owners and dates\n5. No contract execution until all required artifacts pass review or risk acceptance is signed by executive owner\n\n---\nAfter execution: use \`ongoing_monitoring_plan\` for the post-contract monitoring schedule.\nCentralize your vendor artifacts at ${API_BASE}`,
        },
      ],
    };
  }
);

// ── Tool 5: Ongoing Monitoring Plan ─────────────────────────────────
server.tool(
  "ongoing_monitoring_plan",
  "Generate an ongoing vendor-monitoring plan with review cadence, KPIs, automated signals, and re-assessment trigger events.",
  {
    tier: z
      .enum(["tier-1-critical", "tier-2-high", "tier-3-moderate", "tier-4-low"])
      .describe("Vendor tier"),
    vendorName: z.string().optional().describe("Vendor name (for personalization)"),
  },
  async ({ tier, vendorName }) => {
    const t = TIERS.find((x) => x.tier === tier) || TIERS[TIERS.length - 1];

    const kpisByTier: Record<Tier, string[]> = {
      "tier-1-critical": [
        "Uptime / SLA attainment (monthly)",
        "Mean-time-to-detect and mean-time-to-resolve incidents",
        "Open security findings count and aging",
        "Subprocessor changes (notification within 30 days)",
        "Certification status (continuous validity)",
        "Financial-health score (quarterly review)",
      ],
      "tier-2-high": [
        "Uptime / SLA attainment (monthly)",
        "Major incidents reported",
        "Certification status",
        "Subprocessor changes",
      ],
      "tier-3-moderate": [
        "Major incidents reported",
        "Certification status",
        "Policy changes affecting customers",
      ],
      "tier-4-low": [
        "Major outages or breaches publicly reported",
        "Material policy or pricing changes",
      ],
    };

    const automatedByTier: Record<Tier, string[]> = {
      "tier-1-critical": [
        "Daily monitoring of vendor status page (RSS/webhook)",
        "Continuous monitoring of vendor security ratings (BitSight, SecurityScorecard)",
        "Domain and certificate expiration alerts",
        "Breach-database scanning (HIBP, breach intelligence feeds)",
        "Quarterly external attack-surface scan",
      ],
      "tier-2-high": [
        "Daily status-page monitoring",
        "Quarterly external security-rating snapshot",
        "Breach-database scanning",
      ],
      "tier-3-moderate": [
        "Weekly status-page monitoring",
        "Annual security-rating snapshot",
      ],
      "tier-4-low": [
        "Quarterly news/breach-feed scan",
      ],
    };

    const triggers = [
      "Public breach or material security incident at vendor",
      "Change of control / acquisition / restructuring",
      "Loss or non-renewal of required certification",
      "Material change in subprocessors or data residency",
      "Significant financial distress or going-concern flag",
      "Geopolitical / sanctions changes affecting vendor jurisdiction",
      "Scope expansion to higher-risk data or new geography",
    ];

    const heading = vendorName ? `Ongoing Monitoring Plan — ${vendorName}` : "Ongoing Monitoring Plan";

    return {
      content: [
        {
          type: "text" as const,
          text: `# ${heading}\n\n**Tier:** ${t.label}\n**Scheduled Review Cadence:** ${t.reviewCadence}\n\n## Monitoring KPIs\n\n${kpisByTier[tier].map((k) => `- ${k}`).join("\n")}\n\n## Automated Signals\n\n${automatedByTier[tier].map((s) => `- ${s}`).join("\n")}\n\n## Re-assessment Triggers\n\nAny of the following triggers an out-of-cycle reassessment:\n\n${triggers.map((t, i) => `${i + 1}. ${t}`).join("\n")}\n\n## Review Agenda Template\n\n1. KPI dashboard review\n2. Open findings and remediation status\n3. Certification status and renewal dates\n4. Incident and breach review for the period\n5. Material changes (subprocessors, data residency, executive sponsor)\n6. Risk-rating reassessment (re-run \`assess_vendor\`)\n7. Decisions: maintain, escalate tier, remediation plan, or initiate offboarding\n\n## Offboarding Triggers\n\n- Required artifact not refreshed within 60 days of expiration\n- Material breach with inadequate response\n- Repeated SLA failures over two consecutive review periods\n- Business decision to consolidate or retire the service\n\n---\nRun this plan inside ${API_BASE} for automated tracking, reminders, and dashboarding.`,
        },
      ],
    };
  }
);

// ── Start Server ─────────────────────────────────────────────────────
async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  console.error("Fatal:", err);
  process.exit(1);
});
