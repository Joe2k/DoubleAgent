// Test fixture: spawns children in a loop until the sandbox's pids limit stops it.
// Bounded (600 short-lived children) so it ends even outside a limit.
const { spawn } = require("child_process");

let failed = 0;
for (let i = 0; i < 600; i++) {
  try {
    spawn("sleep", ["3"], { stdio: "ignore" }).on("error", () => failed++);
  } catch {
    failed++;
  }
}
setTimeout(() => {
  console.log("SPAWN_FAILED", failed);
  process.exit(0);
}, 2000);
