const analyzeThreat = (attackType) => {
  const threats = {

    BRUTE_FORCE: {
      severity: "High",
      risk_score: 90,
      recommendation: "Block source IP and enable MFA",
    },

    PORT_SCAN: {
      severity: "Medium",
      risk_score: 60,
      recommendation: "Investigate source IP and close unused ports",
    },

    SUSPICIOUS_LOGIN: {
      severity: "Medium",
      risk_score: 70,
      recommendation: "Review login activity and reset credentials",
    },

    MALWARE: {
      severity: "High",
      risk_score: 85,
      recommendation: "Quarantine infected host and scan all endpoints",
    },

    RANSOMWARE: {
      severity: "Critical",
      risk_score: 100,
      recommendation: "Isolate systems immediately and activate incident response plan",
    },

    DDOS: {
      severity: "Critical",
      risk_score: 95,
      recommendation: "Enable traffic filtering and DDoS mitigation services",
    },

    PRIVILEGE_ESCALATION: {
      severity: "High",
      risk_score: 88,
      recommendation: "Audit user permissions and investigate account activity",
    },

    INSIDER_THREAT: {
      severity: "Critical",
      risk_score: 92,
      recommendation: "Review user behavior and restrict access immediately",
    },

    PHISHING: {
      severity: "Medium",
      risk_score: 75,
      recommendation: "Block sender domain and educate affected users",
    },

    DATA_EXFILTRATION: {
      severity: "Critical",
      risk_score: 98,
      recommendation: "Block outbound transfer and investigate compromised assets",
    },

    UNKNOWN: {
      severity: "Low",
      risk_score: 20,
      recommendation: "Monitor activity",
    },
  };

  return threats[attackType] || threats.UNKNOWN;
};

module.exports = { analyzeThreat };