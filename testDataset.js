const { generateDataset } = require("./services/datasetGenerator");

const dataset = generateDataset(20);

console.log("Generated Dataset:");
console.log(JSON.stringify(dataset, null, 2));