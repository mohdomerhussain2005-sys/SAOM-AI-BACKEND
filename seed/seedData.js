const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
require("dotenv").config();

const connectDB = require("../config/db");

const User = require("../models/User");
const Alert = require("../models/Alert");
const Log = require("../models/Log");

const countries = [
    { country: "United States", city: "New York", lat: 40.7128, lng: -74.0060 },
    { country: "India", city: "Hyderabad", lat: 17.3850, lng: 78.4867 },
    { country: "Germany", city: "Berlin", lat: 52.5200, lng: 13.4050 },
    { country: "Russia", city: "Moscow", lat: 55.7558, lng: 37.6173 },
    { country: "China", city: "Beijing", lat: 39.9042, lng: 116.4074 },
    { country: "Brazil", city: "Rio", lat: -22.9068, lng: -43.1729 },
    { country: "United Kingdom", city: "London", lat: 51.5074, lng: -0.1278 },
    { country: "Japan", city: "Tokyo", lat: 35.6762, lng: 139.6503 },
    { country: "Australia", city: "Sydney", lat: -33.8688, lng: 151.2093 },
    { country: "Canada", city: "Toronto", lat: 43.6532, lng: -79.3832 }
];

const attackTypes = [
    "Port Scan",
    "Brute Force",
    "DDoS",
    "SQL Injection",
    "Malware",
    "Exfiltration"
];

const severities = [
    "Low",
    "Medium",
    "High",
    "Critical"
];

function randomIP() {
    return `${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`;
}

async function seedData() {

    try {

        await connectDB();

        console.log("Cleaning collections...");

        await User.deleteMany({});
        await Alert.deleteMany({});
        await Log.deleteMany({});

        console.log("Creating users...");

        const adminPassword = await bcrypt.hash("Admin@123", 10);
        const analystPassword = await bcrypt.hash("Analyst@123", 10);

        await User.create({
            full_name: "SOC Administrator",
            organization: "SentinelAI",
            email: "admin@sentinelai.com",
            hashed_password: adminPassword,
            clearance_level: "admin"
        });

        await User.create({
            full_name: "Security Analyst",
            organization: "SentinelAI",
            email: "analyst@sentinelai.com",
            hashed_password: analystPassword,
            clearance_level: "analyst"
        });

        console.log("Creating alerts...");

        const alerts = [];

        for (let i = 0; i < 500; i++) {

            const location =
                countries[Math.floor(Math.random() * countries.length)];

            const attack =
                attackTypes[Math.floor(Math.random() * attackTypes.length)];

            const severity =
                severities[Math.floor(Math.random() * severities.length)];

            alerts.push({
                title: `${attack} Detected`,
                description: `${attack} activity identified by SentinelAI`,
                attack_type: attack,
                severity,
                risk_score: Math.floor(Math.random() * 100) + 1,
                source_ip: randomIP(),
                country: location.country,
                city: location.city,
                lat: location.lat,
                lng: location.lng,
                status: "Open",
                detected_at: new Date(
                    Date.now() -
                    Math.floor(Math.random() * 24 * 60 * 60 * 1000)
                )
            });
        }

        await Alert.insertMany(alerts);

        console.log("Creating logs...");

        const logs = [];

        for (let i = 0; i < 1000; i++) {

            logs.push({
                event_type: attackTypes[
                    Math.floor(Math.random() * attackTypes.length)
                ],
                source_ip: randomIP(),
                destination_ip: randomIP(),
                port: Math.floor(Math.random() * 65535),
                protocol: "TCP",
                raw_log: "Simulated security event",
                timestamp: new Date()
            });
        }

        await Log.insertMany(logs);

        console.log("==================================");
        console.log("SEED COMPLETE");
        console.log("Users: 2");
        console.log("Alerts: 500");
        console.log("Logs: 1000");
        console.log("==================================");

        process.exit();

    } catch (error) {

        console.error(error);
        process.exit(1);
    }
}

seedData();