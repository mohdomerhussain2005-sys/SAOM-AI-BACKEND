const scanEnvironment = (simulateThreats = true) => {

  if (!simulateThreats) {
    return {
      assets_scanned: 10,
      threats_found: 0,
      status: "SECURE",
      findings: []
    };
  }

  return {
    assets_scanned: 10,
    threats_found: 3,
    status: "THREATS_FOUND",

    findings: [
      {
        asset: "Machine-1",
        attack_type: "PORT_SCAN",
        source_ip: "192.168.1.101",
      },

      {
        asset: "Machine-2",
        attack_type: "BRUTE_FORCE",
        source_ip: "192.168.1.102",
      },

      {
        asset: "Machine-3",
        attack_type: "MALWARE",
        source_ip: "192.168.1.103",
      },
    ],
  };
};

module.exports = { scanEnvironment };