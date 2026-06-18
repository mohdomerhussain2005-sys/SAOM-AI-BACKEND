const authMiddleware = require("../middleware/authMiddleware");
const express = require("express");
const router = express.Router();

const Alert = require("../models/Alert");

/**
 * GET ALL ALERTS
 * /api/alerts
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

module.exports = router;