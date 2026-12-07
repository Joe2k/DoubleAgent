// Only "exports" points here (no "main", no root index.js), and the top-level await
// keeps require() from loading it: import() by the package name must.
await Promise.resolve();
console.log("ESM_OK");
