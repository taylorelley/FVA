/**
 * The model layer: any OpenAI-compatible endpoint (vLLM, Ollama,
 * LiteLLM) through pi-ai's createProvider, and the recorded/stubbed faux
 * provider for tests (BUILD_BRIEF.md section 7: e2e tests never need a
 * network model). Model output is always a PROPOSAL — it never becomes a
 * verdict (non-negotiable 1).
 */
import {
  createModels,
  createProvider,
  envApiKeyAuth,
  fauxProvider,
  type Model,
} from "@earendil-works/pi-ai";
import { openAICompletionsApi } from "@earendil-works/pi-ai/api/openai-completions.lazy";
import { Agent } from "@earendil-works/pi-agent-core";
import type { ModelConfig } from "./config.js";

export interface HarnessModel {
  /** One-shot completion through a pi-agent-core Agent. */
  ask(system: string, user: string): Promise<string>;
  /** Set when the model is a recorded stub. */
  faux?: ReturnType<typeof fauxProvider>;
}

/** The real endpoint: OpenAI-compatible, configured in .fva/config.json. */
export function setupModel(cfg: ModelConfig): HarnessModel {
  const model: Model<"openai-completions"> = {
    id: cfg.model,
    name: cfg.model,
    api: "openai-completions",
    provider: "fva-endpoint",
    baseUrl: cfg.baseUrl,
    reasoning: false,
    input: ["text"],
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
    contextWindow: 32000,
    maxTokens: 8192,
  };
  const auth = cfg.apiKeyEnv
    ? envApiKeyAuth("FVA model endpoint", [cfg.apiKeyEnv])
    : // Keyless local server (the common self-hosted case): configured
      // with no credential.
      {
        apiKey: {
          name: "FVA model endpoint",
          resolve: async () => ({ auth: {} }),
        },
      };
  const provider = createProvider({
    id: "fva-endpoint",
    name: "FVA model endpoint",
    baseUrl: cfg.baseUrl,
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    auth: auth as any,
    models: [model],
    api: openAICompletionsApi(),
  });
  const models = createModels();
  models.setProvider(provider);
  return { ...agentHelper(models, model) };
}

/** The test stub: scripted responses through pi-ai's faux provider. */
export function setupFauxModel(
  responses: Parameters<ReturnType<typeof fauxProvider>["setResponses"]>[0],
): HarnessModel {
  const faux = fauxProvider();
  const models = createModels();
  models.setProvider(faux.provider);
  faux.setResponses(responses);
  return {
    ...agentHelper(models, faux.getModel()),
    faux,
  };
}

function agentHelper(
  models: ReturnType<typeof createModels>,
  model: Model<string>,
): Pick<HarnessModel, "ask"> {
  return {
    async ask(system: string, user: string): Promise<string> {
      // A fresh Agent per call keeps the ledger the only state; the model
      // proposes, the harness decides.
      const agent = new Agent({
        initialState: { systemPrompt: system, model },
        streamFn: models.streamSimple.bind(models),
      });
      await agent.prompt(user);
      await agent.waitForIdle();
      // The last assistant message's text blocks.
      for (const m of [...agent.state.messages].reverse()) {
        if ((m as { role?: string }).role !== "assistant") continue;
        const content = (m as { content?: unknown }).content;
        if (typeof content === "string") return content;
        if (Array.isArray(content)) {
          const text = content
            .map((b) =>
              b && typeof b === "object" && (b as { type?: string }).type === "text"
                ? String((b as { text?: string }).text ?? "")
                : "",
            )
            .join("");
          if (text.trim()) return text;
        }
      }
      return "";
    },
  };
}
