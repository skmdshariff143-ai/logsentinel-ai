import { connection } from "next/server";
import { checkAiHealth } from "@/lib/ai/health";

export async function GET() {
  await connection(); // read env at request time, not build time
  const ai = checkAiHealth();
  return Response.json({
    status: "ok",
    providers: ai.providers,
    ai,
  });
}
