/*****************************************************************
 * SAOM-AI
 * models/Alert.js
 *
 * Threat Alert Schema
 *
 * Stores:
 * - Threat information
 * - Attack type
 * - Severity
 * - Risk score
 * - Source IP
 * - Geo location
 * - Detection timestamp
 *****************************************************************/

const mongoose = require("mongoose");

const AlertSchema = new mongoose.Schema(
    {
        /**
         * Alert Title
         */
        title: {
            type: String,
            required: true
        },

        /**
         * Alert Description
         */
        description: {
            type: String,
            required: true
        },

        /**
         * Attack Type
         *
         * Examples:
         * - Port Scan
         * - Brute Force
         * - Malware
         * - DDoS
         */
        attack_type: {
            type: String,
            required: true
        },

        /**
         * Severity Level
         */
        severity: {
            type: String,
            enum: ["Low", "Medium", "High", "Critical"],
            default: "Low"
        },

        /**
         * Risk Score
         */
        risk_score: {
            type: Number,
            default: 0
        },

        /**
         * Source IP
         */
        source_ip: {
            type: String,
            required: true
        },

        /**
         * Geo Location
         */
        country: {
            type: String,
            default: "Unknown"
        },

        city: {
            type: String,
            default: "Unknown"
        },

        lat: {
            type: Number,
            default: 0
        },

        lng: {
            type: Number,
            default: 0
        },

        /**
         * Detection Status
         */
        status: {
            type: String,
            enum: ["Open", "Investigating", "Resolved"],
            default: "Open"
        },

        /**
         * Timestamp
         */
        detected_at: {
            type: Date,
            default: Date.now
        }
    },
    {
        versionKey: false
    }
);

module.exports = mongoose.model("Alert", AlertSchema);