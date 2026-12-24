import { spawn } from "node:child_process";
import { cp, mkdir, rm } from "node:fs/promises";
import { join, resolve } from "node:path";

const rootDir = process.cwd();
const extensionRoot = join(rootDir, "extensions", "vault-chrome");
const esbuildBin = join(rootDir, "node_modules", ".bin", process.platform === "win32" ? "esbuild.cmd" : "esbuild");

const outDir = parseOutDir(process.argv.slice(2)) ?? join(extensionRoot, "dist");

await rm(outDir, { recursive: true, force: true });
await mkdir(outDir, { recursive: true });

await bundleEntrypoints(outDir);

for (const file of ["manifest.json", "popup.html", "popup.css", "options.html", "options.css"]) {
  await cp(join(extensionRoot, file), join(outDir, file));
}
await cp(join(extensionRoot, "icons"), join(outDir, "icons"), { recursive: true });

console.log(`Built Open Connector Vault Chrome extension -> ${outDir}`);

function parseOutDir(args: string[]): string | undefined {
  const index = args.indexOf("--out");
  if (index >= 0 && args[index + 1]) {
    return resolve(rootDir, args[index + 1]);
  }
  return undefined;
}

function bundleEntrypoints(targetDir: string): Promise<void> {
  const entrypoints = [
    join(extensionRoot, "src", "background.ts"),
    join(extensionRoot, "src", "content.ts"),
    join(extensionRoot, "src", "popup.ts"),
    join(extensionRoot, "src", "options.ts"),
  ];

  return new Promise((resolvePromise, rejectPromise) => {
    const outputChunks: Buffer[] = [];
    const child = spawn(
      esbuildBin,
      [
        ...entrypoints,
        "--bundle",
        "--format=esm",
        "--target=chrome120",
        "--platform=browser",
        `--outdir=${targetDir}`,
        "--log-level=warning",
      ],
      {
        cwd: rootDir,
        stdio: ["ignore", "pipe", "pipe"],
      },
    );

    child.stdout.on("data", (chunk: Buffer) => outputChunks.push(chunk));
    child.stderr.on("data", (chunk: Buffer) => outputChunks.push(chunk));
    child.on("error", rejectPromise);
    child.on("close", (code) => {
      const output = Buffer.concat(outputChunks).toString().trim();
      if (output) {
        process.stderr.write(`${output}\n`);
      }
      if (code !== 0) {
        rejectPromise(new Error(`esbuild exited with code ${code ?? 1}`));
        return;
      }
      resolvePromise();
    });
  });
}
