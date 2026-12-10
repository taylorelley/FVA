/**
 * Harness configuration (.fva/config.json).
 *
 * The model is reached through any OpenAI-compatible endpoint set here
 * (vLLM, Ollama, LiteLLM); nothing calls a hosted service at runtime
 * (BUILD_BRIEF.md non-negotiable 4). Budgets cap time and model spend
 * (design-spec.md section 5: budgets made visible).
 */
import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";

export interface ModelConfig {
  /** OpenAI-compatible base URL, e.g. http://localhost:8000/v1 */
  baseUrl: string;
  /** Model id as the endpoint knows it. */
  model: string;
  /** Env var holding the API key (endpoints that need none: set ""). */
  apiKeyEnv: string;
}

export interface BudgetConfig {
  /** Wall-clock cap for one prove run, seconds. */
  maxTimeSecs: number;
  /** Cap on model calls per run. */
  maxModelCalls: number;
}

export interface HarnessConfig {
  model: ModelConfig;
  budget: BudgetConfig;
  /** Path to the fva-mcp binary (CLI twin of the tool layer). */
  fvaMcp: string;
}

export const DEFAULT_CONFIG: HarnessConfig = {
  model: { baseUrl: "http://localhost:11434/v1", model: "llama3.1", apiKeyEnv: "" },
  budget: { maxTimeSecs: 3600, maxModelCalls: 50 },
  fvaMcp: "fva-mcp",
};

export function configPath(root: string): string {
  return join(root, ".fva", "config.json");
}

export function loadConfig(root: string): HarnessConfig {
  const p = configPath(root);
  if (!existsSync(p)) return DEFAULT_CONFIG;
  const raw = JSON.parse(readFileSync(p, "utf-8")) as Partial<HarnessConfig>;
  return {
    model: { ...DEFAULT_CONFIG.model, ...raw.model },
    budget: { ...DEFAULT_CONFIG.budget, ...raw.budget },
    fvaMcp: raw.fvaMcp ?? DEFAULT_CONFIG.fvaMcp,
  };
}
