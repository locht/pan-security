// Fixture test — chứa secret GIẢ để verify secret-scan
const config = {
  awsKey: "AKIA23KJ4H5G6F7D8S9A",                 // AWS-key format (giả, không marker)
  githubToken: "ghp_Ab1Cd2Ef3Gh4Jk5Lm6No7Pq8Rs9Tu0Vw1XyZ", // ghp_ format (giả)
  apiKey: "sk-aB1cD2eF3gH4jK5lM6nO7pQ8r",          // openai-style (giả)
  password: "Sup3rSecretP@ssw0rd!2026",                    // generic secret
  dbUrl: "postgres://user:password123@localhost/db",
  placeholder: "your-api-key-here",                        // phải KHÔNG flag
  example: "xxxxxxxxxxxxxxxxxxxx"
};
module.exports = config;
