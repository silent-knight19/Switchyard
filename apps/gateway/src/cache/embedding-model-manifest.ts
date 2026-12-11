import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';

export interface EmbeddingModelFile {
  readonly relativePath: string;
  readonly url: string;
  readonly sha256: string;
}

export interface EmbeddingModelManifest {
  readonly modelId: string;
  readonly license: string;
  readonly dimensions: 384;
  readonly maxTokens: number;
  readonly pooling: 'mean';
  readonly normalize: 'l2';
  readonly defaultCacheDir: string;
  readonly files: readonly EmbeddingModelFile[];
}

export const EMBEDDING_MODEL_MANIFEST: EmbeddingModelManifest = {
  modelId: 'Xenova/all-MiniLM-L6-v2',
  license: 'Apache-2.0',
  dimensions: 384,
  maxTokens: 256,
  pooling: 'mean',
  normalize: 'l2',
  defaultCacheDir: '.cache/models/all-MiniLM-L6-v2',
  files: [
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
  ],
};

export function resolveModelDir(modelDir?: string): string {
  if (modelDir && modelDir.trim().length > 0) {
    return path.resolve(modelDir);
  }
  const envDir = process.env.SWITCHYARD_EMBEDDING_MODEL_DIR;
  if (envDir && envDir.trim().length > 0) {
    return path.resolve(envDir);
  }
  return path.resolve(process.cwd(), EMBEDDING_MODEL_MANIFEST.defaultCacheDir);
}

export async function verifyModelFiles(
  modelDir: string,
  manifest: EmbeddingModelManifest = EMBEDDING_MODEL_MANIFEST,
): Promise<{ ok: boolean; missing: string[]; mismatched: string[] }> {
  const missing: string[] = [];
  const mismatched: string[] = [];

  for (const file of manifest.files) {
    const fullPath = path.join(modelDir, file.relativePath);
    try {
      const data = await readFile(fullPath);
      const actual = createHash('sha256').update(data).digest('hex');
      if (actual !== file.sha256) {
        mismatched.push(file.relativePath);
      }
    } catch {
      missing.push(file.relativePath);
    }
  }

  return {
    ok: missing.length === 0 && mismatched.length === 0,
    missing,
    mismatched,
  };
}
