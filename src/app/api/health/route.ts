import { connection } from "next/server";

export async function GET() {
  await connection(); // read env at request time, not build time
  return Response.json({
    status: "ok",
    providers: {
      gemini: Boolean(process.env.GEMINI_API_KEY),
      groq: Boolean(process.env.GROQ_API_KEY),
    },
  });
}
