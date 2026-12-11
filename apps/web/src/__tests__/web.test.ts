import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { GET } from '../app/health/ready/route';
import HomePage from '../app/page';
import { ControlPlaneApp } from '../components/ControlPlaneApp';

describe('apps/web: Control Plane Web Runtime', () => {
  it('1. Root route HomePage renders ControlPlaneApp shell', () => {
    const page = HomePage();
    expect(page).toBeDefined();
    expect(page.type).toBe(ControlPlaneApp);
  });

  it('2. /health/ready returns status ready, service web, and valid ISO timestamp', async () => {
    const response = await GET();
    expect(response.status).toBe(200);

    const body = (await response.json()) as {
      status: string;
      service: string;
      timestamp: string;
      dependencies?: unknown;
    };

    expect(body.status).toBe('ready');
    expect(body.service).toBe('web');
    expect(new Date(body.timestamp).toISOString()).toBe(body.timestamp);

    expect(body.dependencies).toBeUndefined();
    expect(JSON.stringify(body)).not.toContain('database');
    expect(JSON.stringify(body)).not.toContain('redis');
    expect(JSON.stringify(body)).not.toContain('gateway');
  });

  it('3. Verifies no sensitive credentials, KEKs, provider secrets, or browser storage in web source', () => {
    const srcDir = path.resolve(__dirname, '..');
    const readDirRecursive = (dir: string): string[] => {
      let results: string[] = [];
      const list = fs.readdirSync(dir);
      for (const file of list) {
        const fullPath = path.join(dir, file);
        const stat = fs.statSync(fullPath);
        if (stat.isDirectory()) {
          if (!file.startsWith('.') && file !== 'node_modules' && file !== '__tests__') {
            results = results.concat(readDirRecursive(fullPath));
          }
        } else if (
          file.endsWith('.ts') ||
          file.endsWith('.tsx') ||
          file.endsWith('.js') ||
          file.endsWith('.mjs')
        ) {
          results.push(fullPath);
        }
      }
      return results;
    };

    const files = readDirRecursive(srcDir);
    expect(files.length).toBeGreaterThan(0);

    const forbiddenPatterns = [
      /sk-[a-zA-Z0-9]{20,}/,
      /MASTER_KEK/,
      /switchyard_dev_password/,
      /switchyard_app_password/,
      /POSTGRES_PASSWORD/,
      /REDIS_PASSWORD/,
      /localStorage/,
      /sessionStorage/,
    ];

    for (const file of files) {
      const content = fs.readFileSync(file, 'utf8');
      for (const pattern of forbiddenPatterns) {
        expect(content).not.toMatch(pattern);
      }
    }
  });

  it('4. next.config.mjs configures same-origin /api/* rewrites to gateway', async () => {
    const configMod = (await import('../../next.config.mjs')) as {
      default: {
        rewrites?: () => Promise<Array<{ source: string; destination: string }>>;
      };
    };
    expect(typeof configMod.default.rewrites).toBe('function');
    const rewrites = await configMod.default.rewrites!();
    expect(rewrites).toEqual([
      {
        source: '/api/:path*',
        destination: 'http://127.0.0.1:3000/api/:path*',
      },
    ]);
  });
});
