/*****************************************************************
 * SAOM-AI
 * models/Log.js
 *
 * Security Log Schema
 *****************************************************************/

const mongoose = require("mongoose");

const LogSchema = new mongoose.Schema(
    {
        /**
         * Event Type
         */
        event_type: {
            type: String,
            required: true
        },

        /**
         * Source IP
         */
        source_ip: {
            type: String,
            required: true
        },

        /**
         * Destination IP
         */
        destination_ip: {
            type: String,
            default: null
        },

        /**
         * Port
         */
        port: {
            type: Number,
            default: null
        },

        /**
         * Protocol
         */
        protocol: {
            type: String,
            default: "TCP"
        },

        /**
         * Raw Log Data
         */
        raw_log: {
            type: String,
            required: true
        },

        /**
         * Timestamp
         */
        timestamp: {
            type: Date,
            default: Date.now
        }
    },
    {
        versionKey: false
    }
);

module.exports = mongoose.model("Log", LogSchema);