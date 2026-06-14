const express = require("express");
const router = express.Router();

const Alert = require("../models/Alert");

/**
 * GET ATTACK TIMELINE
 * GET /api/timeline
 */
router.get("/", async (req, res) => {
    try {

        const alerts = await Alert.find();

        const timeline = [];

        for (let hour = 0; hour < 24; hour++) {

            const count = alerts.filter(alert => {

                const alertHour =
                    new Date(alert.detected_at).getHours();

                return alertHour === hour;

            }).length;

            timeline.push({
                hour: `${hour}:00`,
                attacks: count
            });
        }

        res.status(200).json({
            success: true,
            timeline
        });

    } catch (error) {

        console.error(error);

        res.status(500).json({
            success: false,
            message: "Failed to fetch timeline"
        });
    }
});

module.exports = router;