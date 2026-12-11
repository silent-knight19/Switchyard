#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';

const DEFAULT_CACHE_DIR = '.cache/models/all-MiniLM-L6-v2';

const MODEL_FILES = [
  {
    relativePath: 'onnx/model.onnx',
    url: 'https://huggingface.co/Xenova/all-MiniLM-L6-v2/resolve/751bff37182d3f1213fa05d7196b954e230abad9/onnx/model.onnx',
    sha256: '759c3cd2b7fe7e93933ad23c4c9181b7396442a2ed746ec7c1d46192c469c46e',
  },
  {
    relativePath: 'tokenizer.json',
    url: 'https://huggingface.co/Xenova/all-MiniLM-L6-v2/resolve/751bff37182d3f1213fa05d7196b954e230abad9/tokenizer.json',
    sha256: 'da0e79933b9ed51798a3ae27893d3c5fa4a201126cef75586296df9b4d2c62a0',
  },
  {
    relativePath: 'tokenizer_config.json',
    url: 'https://huggingface.co/Xenova/all-MiniLM-L6-v2/resolve/751bff37182d3f1213fa05d7196b954e230abad9/tokenizer_config.json',
    sha256: '9261e7d79b44c8195c1cada2b453e55b00aeb81e907a6664974b4d7776172ab3',
  },
];

function sha256Hex(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

async function isValidExisting(filePath, expectedSha256) {
  try {
    const existing = await readFile(filePath);
    return sha256Hex(existing) === expectedSha256;
  } catch {
    return false;
  }
}

async function main() {
  const targetDir = path.resolve(process.env.SWITCHYARD_EMBEDDING_MODEL_DIR || DEFAULT_CACHE_DIR);

  for (const file of MODEL_FILES) {
    const outPath = path.join(targetDir, file.relativePath);
    await mkdir(path.dirname(outPath), { recursive: true });

    if (await isValidExisting(outPath, file.sha256)) {
      console.log(`verified (cached): ${file.relativePath}`);
      continue;
    }

    console.log(`downloading: ${file.url}`);
    const response = await fetch(file.url);
    if (!response.ok) {
      throw new Error(`Failed to download ${file.url}: HTTP ${response.status}`);
    }

    const buffer = Buffer.from(await response.arrayBuffer());
    const actualSha256 = sha256Hex(buffer);
    if (actualSha256 !== file.sha256) {
      throw new Error(
        `SHA-256 mismatch for ${file.relativePath}: expected ${file.sha256}, got ${actualSha256}`,
      );
    }

    await writeFile(outPath, buffer);
    console.log(`verified & saved: ${file.relativePath}`);
  }

  console.log(`Model ready in ${targetDir}`);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
