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

    UNKNOWN: {
      severity: "Low",
      risk_score: 20,
      recommendation: "Monitor activity",
    },
  };

  return threats[attackType] || threats.UNKNOWN;
};

module.exports = { analyzeThreat };