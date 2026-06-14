/*****************************************************************
 * SAOM-AI
 * models/RiskScore.js
 *
 * Risk Score Schema
 *****************************************************************/

const mongoose = require("mongoose");

const RiskScoreSchema = new mongoose.Schema(
    {
        /**
         * Current Risk Score
         */
        score: {
            type: Number,
            required: true,
            default: 0
        },

        /**
         * Risk Level
         */
        level: {
            type: String,
            enum: ["Low", "Medium", "High", "Critical"],
            default: "Low"
        },

        /**
         * Number of Active Alerts
         */
        active_alerts: {
            type: Number,
            default: 0
        },

        /**
         * Total Logs Processed
         */
        logs_processed: {
            type: Number,
            default: 0
        },

        /**
         * Last Updated
         */
        updated_at: {
            type: Date,
            default: Date.now
        }
    },
    {
        versionKey: false
    }
);

module.exports = mongoose.model("RiskScore", RiskScoreSchema);