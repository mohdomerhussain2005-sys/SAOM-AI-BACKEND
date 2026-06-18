/*****************************************************************
 * SAOM-AI
 * models/User.js
 *
 * User Schema
 *
 * Stores:
 * - User account details
 * - Login credentials
 * - Organization information
 * - Clearance level
 *****************************************************************/

const mongoose = require("mongoose");

/**
 * User Schema
 */
const UserSchema = new mongoose.Schema(
    {
        /**
         * Full Name
         */
        full_name: {
            type: String,
            required: true,
            trim: true
        },

        /**
         * Organization Name
         */
        organization: {
            type: String,
            required: true,
            trim: true
        },

        /**
         * Email Address
         */
        email: {
            type: String,
            required: true,
            unique: true,
            lowercase: true,
            trim: true
        },

        /**
         * Hashed Password
         */
        hashed_password: {
            type: String,
            required: true
        },

        /**
         * Security Clearance
         *
         * analyst
         * admin
         */
        clearance_level: {
            type: String,
            enum: ["analyst", "admin"],
            default: "analyst"
        },

        /**
         * Account Creation Time
         */
        created_at: {
            type: Date,
            default: Date.now
        },

        /**
         * Email Verification Status
         */
        verified: {
            type: Boolean,
            default: false
        }
    },
    {
        versionKey: false
    }
);

/**
 * Export User Model
 */
module.exports = mongoose.model("User", UserSchema);