require("dotenv").config();

const mongoose = require("mongoose");
const connectDB = require("./config/db");
const Asset = require("./models/Asset");

const assets = [
  {
    hostname: "VM-EMP-01",
    ip_address: "192.168.1.101",
    operating_system: "Windows 11",
    department: "IT",
    owner: "Employee Workstation",
    asset_role: "Employee Workstation",
    network_zone: "User LAN",
    vm_name: "VMware-EMP-01",
    status: "Online",
    risk_level: "Low",
  },

  {
    hostname: "VM-SRV-01",
    ip_address: "192.168.1.102",
    operating_system: "Ubuntu Server",
    department: "IT",
    owner: "Application Server",
    asset_role: "Application Server",
    network_zone: "Server LAN",
    vm_name: "VMware-SRV-01",
    status: "Online",
    risk_level: "Low",
  },

  {
    hostname: "VM-DB-01",
    ip_address: "192.168.1.103",
    operating_system: "Ubuntu Server",
    department: "Database",
    owner: "Database Server",
    asset_role: "Database Server",
    network_zone: "Database LAN",
    vm_name: "VMware-DB-01",
    status: "Online",
    risk_level: "Low",
  },

  {
    hostname: "VM-SEC-01",
    ip_address: "192.168.1.104",
    operating_system: "Ubuntu Server",
    department: "Security",
    owner: "Security Server",
    asset_role: "Security Server",
    network_zone: "Security LAN",
    vm_name: "VMware-SEC-01",
    status: "Online",
    risk_level: "Low",
  },
];

async function seedAssets() {
  try {
    await connectDB();

    console.log("\nSeeding SAOM-AI infrastructure assets...\n");

    // Remove only our development VM assets
    await Asset.deleteMany({
      hostname: {
        $in: [
          "VM-EMP-01",
          "VM-SRV-01",
          "VM-DB-01",
          "VM-SEC-01",
        ],
      },
    });

    const createdAssets = await Asset.insertMany(assets);

    console.log("====================================");
    console.log("SAOM-AI ASSET TOPOLOGY");
    console.log("====================================");

    createdAssets.forEach((asset) => {
      console.log(
        `${asset.hostname} | ${asset.ip_address} | ${asset.asset_role} | ${asset.network_zone}`
      );
    });

    console.log("====================================");
    console.log(`Created ${createdAssets.length} assets.`);
    console.log("====================================\n");

    await mongoose.connection.close();

  } catch (error) {
    console.error("\nAsset seeding failed:");
    console.error(error);

    process.exit(1);
  }
}

seedAssets();