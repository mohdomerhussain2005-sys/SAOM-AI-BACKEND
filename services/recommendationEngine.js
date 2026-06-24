const getRecommendation = (attackType) => {
  const recommendations = {

    BRUTE_FORCE:
      "Block source IP, enable MFA, and review failed login attempts.",

    PORT_SCAN:
      "Investigate source IP and close unnecessary open ports.",

    SUSPICIOUS_LOGIN:
      "Review login history and reset affected credentials.",

    MALWARE:
      "Quarantine infected system and run endpoint scans.",

    RANSOMWARE:
      "Isolate affected devices and activate incident response procedures.",

    DDOS:
      "Enable traffic filtering and DDoS mitigation services.",

    PRIVILEGE_ESCALATION:
      "Review permissions and investigate account activity.",

    INSIDER_THREAT:
      "Restrict access and investigate suspicious user behavior.",

    PHISHING:
      "Block sender, remove malicious emails, and notify users.",

    DATA_EXFILTRATION:
      "Stop outbound transfers and investigate compromised systems."
  };

  return (
    recommendations[attackType] ||
    "Monitor activity and investigate further."
  );
};

module.exports = { getRecommendation };