import { readFileSync } from 'node:fs';
import path from 'node:path';
import { parentPort, workerData } from 'node:worker_threads';
import { Tokenizer } from '@huggingface/tokenizers';
import * as ort from 'onnxruntime-node';

interface WorkerInitData {
  modelDir: string;
  dimensions: number;
  maxTokens: number;
}

interface EmbedRequest {
  id: number;
  text: string;
  maxTokens: number;
}

const initData = workerData as WorkerInitData;
const DIMENSIONS = initData?.dimensions ?? 384;

let session: ort.InferenceSession | null = null;
let tokenizer: Tokenizer | null = null;

function meanPoolAndNormalize(
  hiddenState: Float32Array,
  attentionMask: number[],
  seqLen: number,
  dimensions: number,
): Float32Array {
  const pooled = new Float32Array(dimensions);
  let maskSum = 0;

  for (let t = 0; t < seqLen; t++) {
    if (attentionMask[t] === 0) continue;
    maskSum += 1;
    const offset = t * dimensions;
    for (let d = 0; d < dimensions; d++) {
      pooled[d] = (pooled[d] ?? 0) + (hiddenState[offset + d] ?? 0);
    }
  }

  const denom = maskSum > 0 ? maskSum : 1;
  let normSq = 0;
  for (let d = 0; d < dimensions; d++) {
    const val = pooled[d]! / denom;
    pooled[d] = val;
    normSq += val * val;
  }

  const norm = Math.sqrt(normSq);
  if (norm > 0) {
    for (let d = 0; d < dimensions; d++) {
      pooled[d] = pooled[d]! / norm;
    }
  }

  return pooled;
}

async function init(): Promise<void> {
  const modelPath = path.join(initData.modelDir, 'onnx', 'model.onnx');
  const tokenizerPath = path.join(initData.modelDir, 'tokenizer.json');
  const tokenizerConfigPath = path.join(initData.modelDir, 'tokenizer_config.json');

  const tokenizerJson = JSON.parse(readFileSync(tokenizerPath, 'utf8')) as object;
  const tokenizerConfig = JSON.parse(readFileSync(tokenizerConfigPath, 'utf8')) as object;

  tokenizer = new Tokenizer(tokenizerJson, tokenizerConfig);
  session = await ort.InferenceSession.create(modelPath, {
    executionProviders: ['cpu'],
  });
}

async function embed(req: EmbedRequest): Promise<Float32Array> {
  if (!session || !tokenizer) {
    throw new Error('Embedding worker not initialized');
  }

  const encoded = tokenizer.encode(req.text, { return_token_type_ids: true });
  const maxLen = Math.min(encoded.ids.length, req.maxTokens);

  const inputIds = new BigInt64Array(maxLen);
  const attentionMask = new BigInt64Array(maxLen);
  const tokenTypeIds = new BigInt64Array(maxLen);
  const maskNumbers = new Array<number>(maxLen);

  for (let i = 0; i < maxLen; i++) {
    inputIds[i] = BigInt(encoded.ids[i] ?? 0);
    const mask = encoded.attention_mask[i] ?? 1;
    attentionMask[i] = BigInt(mask);
    maskNumbers[i] = mask;
    tokenTypeIds[i] = BigInt(encoded.token_type_ids?.[i] ?? 0);
  }

  const feeds: Record<string, ort.Tensor> = {
    input_ids: new ort.Tensor('int64', inputIds, [1, maxLen]),
    attention_mask: new ort.Tensor('int64', attentionMask, [1, maxLen]),
    token_type_ids: new ort.Tensor('int64', tokenTypeIds, [1, maxLen]),
  };

  const outputs = await session.run(feeds);
  const outputTensor = outputs.last_hidden_state ?? Object.values(outputs)[0];
  if (!outputTensor) {
    throw new Error('ONNX session returned no output tensor');
  }

  const data = outputTensor.data as Float32Array;
  const result = meanPoolAndNormalize(data, maskNumbers, maxLen, DIMENSIONS);

  if (result.length !== DIMENSIONS) {
    throw new Error(`Unexpected embedding dimension: ${result.length}`);
  }
  for (let i = 0; i < result.length; i++) {
    if (!Number.isFinite(result[i])) {
      throw new Error('Embedding contains non-finite value');
    }
  }

  return result;
}

if (parentPort) {
  init()
    .then(() => {
      parentPort?.postMessage({ type: 'ready' });
    })
    .catch((err: unknown) => {
      const message = err instanceof Error ? err.message : 'Worker initialization failed';
      parentPort?.postMessage({ type: 'init_error', error: message });
    });

  parentPort.on('message', (msg: EmbedRequest | { type: 'shutdown' }) => {
    if ('type' in msg && msg.type === 'shutdown') {
      void session?.release().finally(() => {
        process.exit(0);
      });
      return;
    }
    const req = msg as EmbedRequest;
    embed(req)
      .then((embedding) => {
        parentPort?.postMessage(
          { type: 'result', id: req.id, ok: true, embedding },
          [embedding.buffer as ArrayBuffer],
        );
      })
      .catch((err: unknown) => {
        const message = err instanceof Error ? err.message : 'Embedding inference failed';
        parentPort?.postMessage({ type: 'result', id: req.id, ok: false, error: message });
      });
  });
}
