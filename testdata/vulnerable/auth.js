const token = jwt.sign(payload, key, { algorithm: "ES256" });
const suite = "ECDHE-RSA-AES128-GCM-SHA256";
