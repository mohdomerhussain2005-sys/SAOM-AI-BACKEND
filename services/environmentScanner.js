const Asset = require("../models/Asset");

const scanEnvironment = async (simulateThreats = true) => {

  const assets = await Asset.find();

  if (!simulateThreats) {
    return {
      assets_scanned: assets.length,
      threats_found: 0,
      status: "SECURE",
      findings: []
    };
  }

  const attackTypes = [
    "PORT_SCAN",
    "BRUTE_FORCE",
    "MALWARE",
    "RANSOMWARE"
  ];

  const findings = [];

  assets.forEach((asset, index) => {

    // Simulate some assets being safe
    if (index % 2 === 0) return;

    findings.push({
      asset_id: asset._id,

      hostname: asset.hostname,

      department: asset.department,

      owner: asset.owner,

      source_ip: asset.ip_address,

      attack_type:
        attackTypes[index % attackTypes.length],
    });

  });

  return {

    assets_scanned: assets.length,

    threats_found: findings.length,

    status:
      findings.length > 0
        ? "THREATS_FOUND"
        : "SECURE",

    findings,

  };

};

module.exports = { scanEnvironment };