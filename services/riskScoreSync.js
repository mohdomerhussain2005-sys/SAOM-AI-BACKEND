/*****************************************************************
 * SAOM-AI
 * Risk Score Synchronization Service
 *
 * Keeps the singleton RiskScore snapshot aligned with live Alert
 * records. RiskScore is treated as a derived snapshot, not as a
 * manually incremented counter, so it cannot drift from alert status.
 *****************************************************************/

const Alert = require("../models/Alert");
const RiskScore = require("../models/RiskScore");

async function syncRiskScoreWithAlerts() {
  console.log("===== RiskScore Sync Started =====");
  const snapshot = await calculateRiskSnapshotFromAlerts();
  console.log(snapshot);

  return await RiskScore.findOneAndUpdate(
    {},
    {
      $set: {
        score: snapshot.organization_risk_score,
        level: snapshot.risk_level,
        active_alerts: snapshot.active_alerts,
        logs_processed: snapshot.total_alerts,
        updated_at: new Date(),
      },
    },
    {
      new: true,
      upsert: true,
      sort: { updated_at: -1 },
      setDefaultsOnInsert: true,
    }
  );
}

async function calculateRiskSnapshotFromAlerts() {
  const [summary = {}] = await Alert.aggregate([
    {
      $group: {
        _id: null,
        total_alerts: { $sum: 1 },
        active_alerts: {
          $sum: {
            $cond: [{ $ne: ["$status", "Resolved"] }, 1, 0],
          },
        },
        resolved_alerts: {
          $sum: {
            $cond: [{ $eq: ["$status", "Resolved"] }, 1, 0],
          },
        },
        active_risk_total: {
          $sum: {
            $cond: [
              { $ne: ["$status", "Resolved"] },
              { $ifNull: ["$risk_score", 0] },
              0,
            ],
          },
        },
      },
    },
  ]);

  const activeAlerts = Number(summary.active_alerts || 0);
  const totalAlerts = Number(summary.total_alerts || 0);
  const resolvedAlerts = Number(summary.resolved_alerts || 0);
  const activeRiskTotal = Number(summary.active_risk_total || 0);
  const organizationRiskScore =
    activeAlerts === 0 ? 0 : roundScore(activeRiskTotal / activeAlerts);

  return {
    active_alerts: activeAlerts,
    resolved_alerts: resolvedAlerts,
    total_alerts: totalAlerts,
    organization_risk_score: organizationRiskScore,
    risk_level: calculateRiskLevel(organizationRiskScore),
  };
}

function calculateRiskLevel(score) {
  if (score >= 90) {
    return "Critical";
  }

  if (score >= 70) {
    return "High";
  }

  if (score >= 40) {
    return "Medium";
  }

  return "Low";
}

function roundScore(value) {
  return Math.max(0, Math.min(100, Math.round(value)));
}

module.exports = {
  calculateRiskSnapshotFromAlerts,
  syncRiskScoreWithAlerts,
};
