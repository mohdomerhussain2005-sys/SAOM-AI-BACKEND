const https = require("https");

function isPrivateOrInvalidIP(ip) {
  if (!ip) return true;

  // IPv4 private/reserved ranges
  const privateRanges = [
    /^10\./,
    /^127\./,
    /^192\.168\./,
    /^169\.254\./,
    /^172\.(1[6-9]|2\d|3[0-1])\./,
    /^0\./,
    /^224\./,
    /^255\./,
  ];

  return privateRanges.some((range) => range.test(ip));
}

function lookupIP(ip) {
  return new Promise((resolve, reject) => {
    if (isPrivateOrInvalidIP(ip)) {
      return resolve({
        ip,
        public: false,
        country: "Private/Unknown",
        city: "Private Network",
        region: "Unknown",
        latitude: null,
        longitude: null,
        asn: null,
        organization: null,
      });
    }

    const url = `https://ipapi.co/${encodeURIComponent(ip)}/json/`;

    https
      .get(
        url,
        {
          headers: {
            "User-Agent": "SAOM-AI/1.0",
          },
        },
        (response) => {
          let data = "";

          response.on("data", (chunk) => {
            data += chunk;
          });

          response.on("end", () => {
            try {
              const result = JSON.parse(data);

              if (result.error) {
                return resolve({
                  ip,
                  public: true,
                  country: "Unknown",
                  city: "Unknown",
                  region: "Unknown",
                  latitude: null,
                  longitude: null,
                  asn: null,
                  organization: null,
                });
              }

              resolve({
                ip: result.ip || ip,
                public: true,

                country:
                  result.country_name || "Unknown",

                city:
                  result.city || "Unknown",

                region:
                  result.region || "Unknown",

                latitude:
                  result.latitude ?? null,

                longitude:
                  result.longitude ?? null,

                asn:
                  result.asn || null,

                organization:
                  result.org || null,
              });
            } catch (error) {
              reject(error);
            }
          });
        }
      )
      .on("error", reject);
  });
}

module.exports = {
  lookupIP,
  isPrivateOrInvalidIP,
};