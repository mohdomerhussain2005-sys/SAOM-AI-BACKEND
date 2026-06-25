const authMiddleware = require("../middleware/authMiddleware");
const express = require("express");
const router = express.Router();

const Alert = require("../models/Alert");
const RiskScore = require("../models/RiskScore");

/**
 * GET ALL ALERTS
 * GET /api/alerts
 */
router.get("/", authMiddleware, async (req, res) => {
    try {

        const alerts = await Alert.find()
            .sort({ detected_at: -1 });

        res.status(200).json({
            success: true,
            count: alerts.length,
            alerts
        });

    } catch (error) {

        console.error(error);

        res.status(500).json({
            success: false,
            message: "Failed to fetch alerts"
        });

    }
});


/**
 * RESOLVE ALERT
 * PUT /api/alerts/:id/resolve
 */
router.put("/:id/resolve", async (req, res) => {
    try {

        const alert = await Alert.findById(req.params.id);

        if (!alert) {
            return res.status(404).json({
                success: false,
                message: "Alert not found"
            });
        }

        if (alert.status === "Resolved") {
            return res.status(400).json({
                success: false,
                message: "Alert already resolved"
            });
        }

        // Update alert status
        alert.status = "Resolved";
        await alert.save();

        // Update Risk Score
        const risk = await RiskScore.findOne();

        if (risk) {
            risk.active_alerts = Math.max(
                0,
                risk.active_alerts - 1
            );

            await risk.save();
        }

        res.status(200).json({
            success: true,
            message: "Alert resolved successfully",
            alert,
            risk
        });

    } catch (error) {

        console.error(error);

        res.status(500).json({
            success: false,
            message: "Failed to resolve alert"
        });

    }
});

module.exports = router;