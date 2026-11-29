import { connection } from "next/server";
import { checkAiHealth } from "@/lib/ai/health";

export async function GET() {
  await connection(); // read env and live health probe at request time, not build time
  const ai = await checkAiHealth();
  return Response.json({
    status: "ok",
    providers: ai.providers,
    ai,
  });
}
