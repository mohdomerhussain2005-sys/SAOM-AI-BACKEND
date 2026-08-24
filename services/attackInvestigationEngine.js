const { backtrackAttack } = require("./attackBacktrackEngine");
const { lookupIP } = require("./geoIntelligence");

async function investigateAttack(targetAssetId) {
  // --------------------------------------------------
  // 1. Reconstruct the attack path
  // --------------------------------------------------

  const backtrackResult =
    await backtrackAttack(targetAssetId);

  if (
    !backtrackResult.success ||
    !backtrackResult.attack_origin
  ) {
    return {
      success: false,
      message: "Unable to reconstruct attack origin.",
      backtrack: backtrackResult,
    };
  }

  // --------------------------------------------------
  // 2. Get the external attacker's source IP
  // --------------------------------------------------

  const attackerIP =
    backtrackResult.attack_origin.ip;

  // --------------------------------------------------
  // 3. Enrich the attacker IP with Geo intelligence
  // --------------------------------------------------

  const geoInfo =
    await lookupIP(attackerIP);

  // --------------------------------------------------
  // 4. Combine everything into one investigation
  // --------------------------------------------------

  return {
    success: true,

    target: backtrackResult.final_target,

    attack_origin: {
      ip: attackerIP,

      country:
        geoInfo.country || "Unknown",

      city:
        geoInfo.city || "Unknown",

      region:
        geoInfo.region || "Unknown",

      latitude:
        geoInfo.latitude ?? null,

      longitude:
        geoInfo.longitude ?? null,

      asn:
        geoInfo.asn || null,

      organization:
        geoInfo.organization || null,
    },

    attack_path:
      backtrackResult.attack_path,

    total_steps:
      backtrackResult.total_steps,
  };
}

module.exports = {
  investigateAttack,
};