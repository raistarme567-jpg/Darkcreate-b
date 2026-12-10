import type { Request, Response } from 'express';

/**
 * POST /api/heavy-project/chunk-plan
 * Returns non-blocking streaming chunk configuration for 2GB–3GB up to 10GB–12GB+ projects
 * so large builds and exports execute smoothly without blocking the main UI thread.
 */
export function handleHeavyProjectChunkPlan(req: Request, res: Response): void {
  try {
    const scaleTier =
      typeof req.body?.scaleTier === 'string' ? req.body.scaleTier : 'heavy_2gb_3gb';
    const virtualSizeGb =
      scaleTier === 'titan_10gb_12gb'
        ? 12.4
        : scaleTier === 'ultra_6gb_8gb'
          ? 7.2
          : scaleTier === 'heavy_2gb_3gb'
            ? 2.8
            : 0.5;
    const chunkSizeMb =
      scaleTier === 'titan_10gb_12gb'
        ? 256
        : scaleTier === 'ultra_6gb_8gb'
          ? 128
          : scaleTier === 'heavy_2gb_3gb'
            ? 64
            : 16;
    const totalChunks = Math.max(8, Math.ceil((virtualSizeGb * 1024) / chunkSizeMb));

    res.json({
      ok: true,
      scaleTier,
      virtualSizeGb,
      chunkSizeMb,
      totalChunks,
      frameBudgetMs: 6,
      targetFps: 60,
      onDemandStreaming: true,
      generatedAt: new Date().toISOString(),
    });
  } catch (err) {
    res.status(500).json({
      ok: false,
      error: err instanceof Error ? err.message : 'Unable to compute heavy project chunk plan.',
    });
  }
}
