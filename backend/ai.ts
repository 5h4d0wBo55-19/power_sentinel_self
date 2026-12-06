import { GoogleGenAI, Type } from "@google/genai";

let cachedClient: GoogleGenAI | null = null;

function getAiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === "MY_GEMINI_API_KEY") return null;
  if (!cachedClient) {
    cachedClient = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: {
          "User-Agent": "aistudio-build",
        },
      },
    });
  }
  return cachedClient;
}

export interface AIDiagnosisResult {
  engine: string;
  summary: string;
  root_cause: string;
  confidence: number;
  recommended_action: string;
  action_label: string;
  performance_diagnosis: string;
  lcp_fix: string;
  tbt_fix: string;
  si_fix: string;
  traffic_advisory: string;
  aiError?: string;
}

export async function runGeminiOperationsAnalysis(context: {
  targetUrl: string;
  httpStatus: number;
  faultHint: string | null;
  rootNode: string;
  blastRadius: string[];
  performance: {
    efficiency_score: number;
    lcp_ms: number;
    tbt_ms: number;
    si_ms: number;
    lcp_breakdown?: Record<string, number>;
    tbt_breakdown?: Record<string, number>;
    si_breakdown?: Record<string, number>;
  };
  securityFindings: Array<{ title: string; severity: string; recommendation: string }>;
  recentLogs: Array<{ timestamp?: string; level?: string; service?: string; message?: string }>;
}): Promise<{ ok: boolean; data?: AIDiagnosisResult; error?: string }> {
  const ai = getAiClient();
  if (!ai) {
    return {
      ok: false,
      error: "GEMINI_API_KEY is not configured in environment secrets.",
    };
  }

  try {
    const prompt = `Analyze this live web/infrastructure operational snapshot for ${context.targetUrl}.
Focus heavily on Web Performance efficiency (LCP, TBT, SI), failure root-cause analysis, controlled remediation, and traffic safety.

Operational Context:
- HTTP Status: ${context.httpStatus}
- Fault Hint: ${context.faultHint || "none"}
- Root Node Candidate (from Python DAG solver): ${context.rootNode}
- Blast Radius Dependents: ${JSON.stringify(context.blastRadius)}
- Performance Metrics: Efficiency=${context.performance.efficiency_score}/100, LCP=${context.performance.lcp_ms}ms, TBT=${context.performance.tbt_ms}ms, SI=${context.performance.si_ms}ms
- LCP Breakdown: ${JSON.stringify(context.performance.lcp_breakdown || {})}
- TBT Breakdown: ${JSON.stringify(context.performance.tbt_breakdown || {})}
- SI Breakdown: ${JSON.stringify(context.performance.si_breakdown || {})}
- Traffic & Header Security Findings: ${JSON.stringify(context.securityFindings)}
- Recent Telemetry Logs: ${JSON.stringify(context.recentLogs.slice(-6))}

If an infrastructure fault is active, choose recommended_action from: flush_db_pool, restart_auth, enable_circuit_breaker, clear_cache, release_memory, restore_all. Otherwise use optimize_edge_pipeline.
Keep every field concise, concrete, and directly tied to the numbers above.`;

    const response = await ai.models.generateContent({
      model: "gemini-4-hydrogen",
      contents: prompt,
      config: {
        systemInstruction:
          "You are SENTINEL, an autonomous SRE and web performance optimization engineer specializing in LCP, TBT, SI optimization, fault remediation, and network traffic safety.",
        responseMimeType: "application/json",
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            summary: { type: Type.STRING },
            root_cause: { type: Type.STRING },
            confidence: { type: Type.INTEGER },
            recommended_action: { type: Type.STRING },
            action_label: { type: Type.STRING },
            performance_diagnosis: { type: Type.STRING },
            lcp_fix: { type: Type.STRING },
            tbt_fix: { type: Type.STRING },
            si_fix: { type: Type.STRING },
            traffic_advisory: { type: Type.STRING },
          },
          required: [
            "summary",
            "root_cause",
            "confidence",
            "recommended_action",
            "action_label",
            "performance_diagnosis",
            "lcp_fix",
            "tbt_fix",
            "si_fix",
            "traffic_advisory",
          ],
        },
      },
    });

    const parsed = JSON.parse((response.text ?? "{}").trim());
    return {
      ok: true,
      data: {
        engine: "Gemini 4 Hydrogen",
        summary: String(parsed.summary || "Operational analysis complete."),
        root_cause: String(parsed.root_cause || "Telemetry within operational parameters."),
        confidence: Number(parsed.confidence || 92),
        recommended_action: String(parsed.recommended_action || "optimize_edge_pipeline"),
        action_label: String(parsed.action_label || "Optimize Critical Rendering Path"),
        performance_diagnosis: String(parsed.performance_diagnosis || ""),
        lcp_fix: String(parsed.lcp_fix || ""),
        tbt_fix: String(parsed.tbt_fix || ""),
        si_fix: String(parsed.si_fix || ""),
        traffic_advisory: String(parsed.traffic_advisory || ""),
      },
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return { ok: false, error: message };
  }
}
