// The native binary comes from @esbuild/linux-arm64, one of many optional packages.
const { code } = require("esbuild").transformSync("let x = 1");
if (code.includes("let x = 1")) console.log("PLATFORM_OK");
