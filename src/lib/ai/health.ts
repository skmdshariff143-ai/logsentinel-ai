import { getConfiguredAiEngine, type ConfiguredAiInfo } from './config';

export interface AiHealthStatus {
  configuredEngine: ConfiguredAiInfo['engine'];
  model: string | null;
  providers: ConfiguredAiInfo['providers'];
  statusLabel: string;
}

/** Configuration only: never contacts a provider, so a configured key is not proof that the provider is reachable. */
export function checkAiHealth(): AiHealthStatus {
  const { engine, model, providers } = getConfiguredAiEngine();
  const ai =
    engine === 'offline'
      ? 'no AI key configured'
      : `${engine === 'gemini' ? 'Gemini' : 'Groq'} key configured (reachability not checked)`;
  return { configuredEngine: engine, model, providers, statusLabel: `local engine ready · ${ai}` };
}
