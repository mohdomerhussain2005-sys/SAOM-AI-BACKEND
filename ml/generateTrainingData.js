const fs = require("fs");
const path = require("path");

const { generateDataset } = require("../services/datasetGenerator");

const dataset = generateDataset(5000);

const outputPath = path.join(__dirname, "training_data.json");

fs.writeFileSync(
  outputPath,
  JSON.stringify(dataset, null, 2)
);

console.log(`Generated ${dataset.length} training samples.`);
console.log(`Saved to: ${outputPath}`);