/**
 * Vercel Serverless Function: /api/analyze
 * Proxies text, screenshot, or audio scam checks to Google Gemini 2.5 Flash
 * using the server-side GEMINI_API_KEY environment variable so no secret key
 * is ever exposed in public GitHub code or client-side JavaScript.
 */

const GEMINI_ENDPOINT =
  "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent";

module.exports = async function handler(req, res) {
  if (req.method === "GET") {
    return res.status(200).json({
      configured: Boolean((process.env.GEMINI_API_KEY || "").trim()),
    });
  }

  if (req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }

  const apiKey = (process.env.GEMINI_API_KEY || "").trim();
  if (!apiKey) {
    return res.status(503).json({
      error: "GEMINI_API_KEY_NOT_CONFIGURED",
      message: "Add GEMINI_API_KEY in Vercel Project Settings -> Environment Variables.",
    });
  }

  try {
    const body = typeof req.body === "string" ? JSON.parse(req.body || "{}") : req.body || {};
    const text = typeof body.text === "string" ? body.text.trim() : "";
    const image = body.image && body.image.base64Data ? body.image : null;
    const audio = body.audio && body.audio.base64Data ? body.audio : null;
    const language = typeof body.language === "string" ? body.language : "en-IN";
    const uiLanguage = body.uiLanguage === "hi" ? "hi" : "en";

    if (!text && !image && !audio) {
      return res.status(400).json({ error: "No text, image, or audio provided" });
    }

    const outputLangInstruction =
      uiLanguage === "hi"
        ? "Write calmSummary, scamType, realityCheck, hangUpScript, whatToDo (3 steps), and tactics in clear, simple, reassuring Hindi (Devanagari) suitable for elderly Indian parents."
        : "Write calmSummary, scamType, realityCheck, hangUpScript, whatToDo (3 steps), and tactics in clear, simple, reassuring Indian English suitable for elderly Indian parents.";

    const replyLangHint =
      language === "hi-IN" || uiLanguage === "hi"
        ? "Write aiScammerReply in firm, clear Hindi (Devanagari) so it can be spoken aloud on speakerphone to stop the scammer."
        : "Write aiScammerReply in firm, clear, authoritative Indian English so it can be spoken aloud on speakerphone to stop the scammer.";

    const prompt = `You are CalmShield, a protective AI helping elderly Indian parents and panicked citizens identify scams at "The Hook" stage (Digital Arrest, Fake Mumbai Police/CBI/ED/NCB, FedEx/DHL Parcel Drugs Scam, Bank KYC Freeze, RBI Safe Account, TRAI SIM Deactivation, Electricity/Challan Disconnect, Fake Relative AI Voice-Clone Emergency, Telegram/Task Investment Scam, QR/UPI "Receive Money" Trap, OTP/Screen-Share phishing, fake arrest warrants).

${outputLangInstruction}
CRITICAL ACCURACY RULES FOR INDIAN CONTEXT:
1. Genuine ride-hailing or delivery/service OTP requests (e.g., Rapido, Uber, Ola, Swiggy Instamart, Blinkit, Zepto, BigBasket, Zomato, Amazon, Flipkart, BlueDart, Indane/HP/BharatGas, or technician asking for a ride/delivery/order completion OTP, with NO bank/KYC/police threat, NO phishing link/.apk, and NO money transfer demand) MUST be marked "SAFE" (riskScore 0-15), with a helpful reminder to confirm the rider/order in the official app and never share bank/UPI OTPs.
2. Official bank SMS notifications ("Your OTP is 123456. Do not share OTP with anyone") or normal courier/bank visits with no threats MUST also be marked "SAFE" (0-15).
3. Only mark an OTP request as "SUSPICIOUS" or "HIGH RISK SCAM" if it involves bank/card/UPI/KYC/SIM/refund/cashback/prize claims, account freeze/arrest threats, urgency pressure, remote screen-sharing apps (AnyDesk/TeamViewer), .apk files, or suspicious links.
4. Catch subtle psychological traps such as "scan QR / enter UPI PIN to receive money", "your electricity will be cut tonight", "TRAI disconnecting your SIM in 2 hours", "your son/daughter was arrested, send bail secretly", or "earn daily on Telegram tasks".
${image ? "An image (screenshot / notice) is attached. Inspect it carefully for fake police warrants, forged CBI/ED letterheads, phishing URLs/QR codes, or bank KYC scams." : ""}
${audio ? "Recorded call audio is attached. Transcribe what the speaker said in extractedSnippet and evaluate it for Indian scam tactics." : ""}

Return ONLY valid JSON with these exact keys:
{
  "riskLevel": "HIGH RISK SCAM" | "SUSPICIOUS" | "SAFE",
  "riskScore": number (0 to 100),
  "confidenceLabel": "Very High Confidence" | "High Confidence" | "Moderate",
  "aiHookStage": "Stage 1: Initial Contact" | "Stage 2: The Hook (Fear & Panic)" | "Stage 3: Extraction (Money / OTP)" | "Safe / Normal Interaction",
  "callerIntent": string (1 clear sentence explaining what the sender/caller is actually trying to get the user to do),
  "scamType": string (concise scam category or "Safe / Normal Message"),
  "tactics": string[] (1 to 5 clear tags),
  "manipulationScores": {
    "authority": number (0 to 100, fake police/bank/government pressure),
    "isolation": number (0 to 100, video-call lock/secrecy/don't tell family),
    "urgency": number (0 to 100, countdown/arrest threat/immediate money or OTP push)
  },
  "suspiciousArtifacts": string[] (any suspicious URLs, .apk filenames, shortened links, or UPI IDs spotted; empty array if none),
  "matchedRedFlags": string[] (exact short suspicious phrases seen in the text/image/audio, empty array if SAFE),
  "extractedSnippet": string (short plain-text summary or transcript read from the image/audio, empty string if only text was sent),
  "calmSummary": string (1-2 calm, reassuring sentences for an elderly user),
  "hangUpScript": string (one short bold quoted sentence the victim can say before hanging up, or empty string if SAFE),
  "aiScammerReply": string (2 short, firm, authoritative sentences that the AI itself can speak aloud on speakerphone to the scammer if the victim freezes/goes blank, warning them the call is recorded and being reported to 1930 cybercrime helpline; empty string if SAFE. ${replyLangHint}),
  "realityCheck": string (1-2 bold factual sentences debunking the specific scam claim),
  "whatToDo": string[] (exactly 3 short, direct, reassuring action steps in plain language)
}

${text ? `Message / Call Transcript:\n"""\n${text}\n"""` : "Analyze the attached media."}`;

    const parts = [{ text: prompt }];
    if (image) {
      parts.push({
        inlineData: {
          mimeType: image.mimeType || "image/jpeg",
          data: image.base64Data,
        },
      });
    }
    if (audio) {
      parts.push({
        inlineData: {
          mimeType: (audio.mimeType || "audio/webm").split(";")[0],
          data: audio.base64Data,
        },
      });
    }

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 18000);

    try {
      const upstream = await fetch(
        `${GEMINI_ENDPOINT}?key=${encodeURIComponent(apiKey)}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          signal: controller.signal,
          body: JSON.stringify({
            contents: [{ parts }],
            generationConfig: {
              temperature: 0.05,
              responseMimeType: "application/json",
            },
          }),
        }
      );

      if (!upstream.ok) {
        const errBody = await upstream.text();
        return res.status(502).json({
          error: `Gemini upstream error ${upstream.status}`,
          details: errBody.slice(0, 300),
        });
      }

      const data = await upstream.json();
      const rawContent = data?.candidates?.[0]?.content?.parts?.[0]?.text;
      if (!rawContent) {
        return res.status(502).json({ error: "Empty Gemini response" });
      }

      const cleaned = rawContent
        .replace(/^```json\s*/i, "")
        .replace(/^```\s*/i, "")
        .replace(/\s*```$/i, "")
        .trim();

      const parsed = JSON.parse(cleaned);
      return res.status(200).json(parsed);
    } finally {
      clearTimeout(timeoutId);
    }
  } catch (err) {
    return res.status(500).json({
      error: "Server analysis failed",
      message: err && err.message ? err.message : "Unknown error",
    });
  }
};
