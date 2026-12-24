import { copyFile, mkdir } from "node:fs/promises";

// Publish only the UI assets while preserving the paths used by Nginx and OAuth.
const output = new URL("dist/dashboard/", import.meta.url);
const assets = [
  "components/auth.html", "components/dashboard.html", "components/email.html",
  "components/index.html", "components/loading.html", "components/report.html",
  "components/scan.html", "components/settings.html", "css/app.css", "js/app.js",
  "default_logo.jpeg",
];

await Promise.all(["components/", "css/", "js/"].map(directory =>
  mkdir(new URL(directory, output), { recursive: true })
));
await Promise.all(assets.map(asset =>
  copyFile(new URL(asset, import.meta.url), new URL(asset, output))
));
