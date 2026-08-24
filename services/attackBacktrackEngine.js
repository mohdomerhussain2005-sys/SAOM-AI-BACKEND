const Alert = require("../models/Alert");

/**
 * Reconstruct the attack path leading to a target asset.
 *
 * Example:
 *
 * External IP
 *     ↓
 * VM-EMP-01
 *     ↓
 * VM-SRV-01
 *     ↓
 * VM-DB-01
 */

async function backtrackAttack(targetAssetId) {
  const alerts = await Alert.find({
    status: { $ne: "Resolved" },
  })
    .sort({ detected_at: 1 })
    .lean();

  if (!alerts.length) {
    return {
      success: true,
      target_asset_id: targetAssetId,
      attack_path: [],
      total_steps: 0,
      message: "No active attack events found.",
    };
  }

  const path = [];

  let currentAssetId = targetAssetId;

  const visitedAssets = new Set();

  /*
   * Work backwards:
   *
   * TARGET
   *   ↑
   * SOURCE
   *
   * until we reach an external source.
   */

  while (currentAssetId) {
    if (visitedAssets.has(String(currentAssetId))) {
      break;
    }

    visitedAssets.add(String(currentAssetId));

    const previousAlert = alerts
      .filter(
        (alert) =>
          alert.destination_asset_id &&
          String(alert.destination_asset_id) ===
            String(currentAssetId)
      )
      .sort(
        (a, b) =>
          new Date(b.detected_at) -
          new Date(a.detected_at)
      )[0];

    if (!previousAlert) {
      break;
    }

    path.unshift({
      event_id: previousAlert.event_id,

      attack_type: previousAlert.attack_type,

      attack_stage: previousAlert.attack_stage,

      source: {
        ip: previousAlert.source_ip,

        asset_id:
          previousAlert.source_asset_id,

        hostname:
          previousAlert.source_hostname,
      },

      destination: {
        ip:
          previousAlert.destination_ip,

        asset_id:
          previousAlert.destination_asset_id,

        hostname:
          previousAlert.destination_hostname,
      },

      detected_at:
        previousAlert.detected_at,
    });

    /*
     * If the source is an internal asset,
     * continue backwards from that asset.
     *
     * If there is no source asset, we've
     * reached the external origin.
     */

    if (previousAlert.source_asset_id) {
      currentAssetId =
        previousAlert.source_asset_id;
    } else {
      break;
    }
  }

  return {
    success: true,

    target_asset_id:
      targetAssetId,

    total_steps:
      path.length,

    attack_path:
      path,

    attack_origin:
      path.length > 0
        ? path[0].source
        : null,

    final_target:
      path.length > 0
        ? path[path.length - 1].destination
        : null,
  };
}

module.exports = {
  backtrackAttack,
};