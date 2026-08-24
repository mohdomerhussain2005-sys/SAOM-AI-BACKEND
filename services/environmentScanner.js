// const Asset = require("../models/Asset");

// const scanEnvironment = async (simulateThreats = true) => {

//   const assets = await Asset.find();

//   if (!simulateThreats) {
//     return {
//       assets_scanned: assets.length,
//       threats_found: 0,
//       status: "SECURE",
//       findings: []
//     };
//   }

//   const attackTypes = [
//     "PORT_SCAN",
//     "BRUTE_FORCE",
//     "MALWARE",
//     "RANSOMWARE"
//   ];

//   const findings = [];

//   assets.forEach((asset, index) => {

//     // Simulate some assets being safe
//     if (index % 2 === 0) return;

//     findings.push({
//       asset_id: asset._id,

//       hostname: asset.hostname,

//       department: asset.department,

//       owner: asset.owner,

//       source_ip: asset.ip_address,

//       attack_type:
//         attackTypes[index % attackTypes.length],
//     });

//   });

//   return {

//     assets_scanned: assets.length,

//     threats_found: findings.length,

//     status:
//       findings.length > 0
//         ? "THREATS_FOUND"
//         : "SECURE",

//     findings,

//   };

// };

// module.exports = { scanEnvironment };
const Asset = require("../models/Asset");

const scanEnvironment = async (simulateThreats = true) => {
  const assets = await Asset.find();

  if (!simulateThreats) {
    return {
      assets_scanned: assets.length,
      threats_found: 0,
      status: "SECURE",
      findings: [],
    };
  }

  const findings = [];

  /*
   * ------------------------------------------------------------
   * SAOM-AI CONTROLLED MULTI-ASSET ATTACK SIMULATION
   * ------------------------------------------------------------
   *
   * The scanner now models:
   *
   * SOURCE → DESTINATION
   *
   * This is the foundation for:
   * - cross-asset correlation
   * - lateral movement detection
   * - attack-chain reconstruction
   * - attacker backtracking
   *
   * We are still simulating attacks at this stage.
   */

  if (assets.length >= 4) {
    const employee = assets.find(
      (asset) => asset.hostname === "VM-EMP-01"
    );

    const server = assets.find(
      (asset) => asset.hostname === "VM-SRV-01"
    );

    const database = assets.find(
      (asset) => asset.hostname === "VM-DB-01"
    );

    /*
     * ----------------------------------------------------------
     * Stage 1 — External attacker → Employee workstation
     * ----------------------------------------------------------
     */

    if (employee) {
      findings.push({
        event_id: `ATTACK-${Date.now()}-01`,

        source_type: "EXTERNAL",

        source_ip: "203.0.113.50",

        destination_asset_id: employee._id,

        destination_hostname: employee.hostname,

        destination_ip: employee.ip_address,

        attack_type: "BRUTE_FORCE",

        attack_stage: "INITIAL_ACCESS",

        description:
          "External source generated repeated authentication attempts against the employee workstation.",

        asset_id: employee._id,

        hostname: employee.hostname,

        department: employee.department,

        owner: employee.owner,

        /*
         * Backward compatibility:
         * The existing scanner/alert pipeline still expects
         * these fields.
         */
        source_asset_id: null,
      });
    }

    /*
     * ----------------------------------------------------------
     * Stage 2 — Employee workstation → Application server
     * ----------------------------------------------------------
     */

    if (employee && server) {
      findings.push({
        event_id: `ATTACK-${Date.now()}-02`,

        source_type: "INTERNAL",

        source_ip: employee.ip_address,

        source_asset_id: employee._id,

        source_hostname: employee.hostname,

        destination_asset_id: server._id,

        destination_hostname: server.hostname,

        destination_ip: server.ip_address,

        attack_type: "PORT_SCAN",

        attack_stage: "DISCOVERY",

        description:
          "Compromised employee workstation performed suspicious network discovery against the application server.",

        asset_id: server._id,

        hostname: server.hostname,

        department: server.department,

        owner: server.owner,
      });
    }

    /*
     * ----------------------------------------------------------
     * Stage 3 — Application server → Database server
     * ----------------------------------------------------------
     */

    if (server && database) {
      findings.push({
        event_id: `ATTACK-${Date.now()}-03`,

        source_type: "INTERNAL",

        source_ip: server.ip_address,

        source_asset_id: server._id,

        source_hostname: server.hostname,

        destination_asset_id: database._id,

        destination_hostname: database.hostname,

        destination_ip: database.ip_address,

        attack_type: "MALWARE",

        attack_stage: "LATERAL_MOVEMENT",

        description:
          "Suspicious activity originating from the application server targeted the database server.",

        asset_id: database._id,

        hostname: database.hostname,

        department: database.department,

        owner: database.owner,
      });
    }
  }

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

module.exports = {
  scanEnvironment,
};