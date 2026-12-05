# CalmShield — Real-Time Digital Arrest & Panic-Call Interceptor

## Problem Statement
Built for **PromptWars Bengaluru (Fraud Shield: Fighting AI-Powered Scams)** by Google for Developers, Hack2Skill, and Quad AI.

CalmShield targets **Stage 2: The Hook** — the critical moment when scammers use fear, fake police/CBI authority, artificial urgency, and isolation to force victims into transferring money. It is specifically built for elderly parents, non-tech-savvy users, and people under sudden panic.

## Key Features
- **Live Call Listener (Web Speech API):** Listens to speakerphone calls in real time and flags scam scripts immediately.
- **Screenshot & Fake Warrant Scanner (Gemini Vision):** Users can upload suspicious WhatsApp messages, fake arrest warrants, or CBI notices for instant multimodal scam analysis.
- **Calm Voice Alert (Speech Synthesis):** Automatically speaks a clear, authoritative warning when a high-risk scam is detected so panicked users don't have to read small text.
- **Live Red-Flag Highlighter:** Highlights exact scam phrases (e.g., *"digital arrest"*, *"RBI safe account"*, *"stay on video call"*) directly inside the transcript.
- **Anti-Panic Action Card & "Say This & Hang Up" Script:** Gives zero-jargon reality checks and a ready-to-read line to safely end the call.
- **1-Click Emergency Actions:** Direct dial to India's National Cybercrime Helpline (**1930**), pre-filled WhatsApp Family Alert, and a 1-click formal report generator ready to paste on **cybercrime.gov.in**.
- **Senior Mode & Family Safety Log:** Extra-large text toggle for elderly users and a local history of recent scam checks.
- **Instant Offline Fallback + One-Click Demos:** Works smoothly out of the box with 3 built-in Indian scam scenarios (Fake Mumbai Police, FedEx Parcel Scam, Bank KYC Freeze), with optional Gemini 2.5 Flash API integration via Settings.

## Tech Stack
- HTML5, Tailwind CSS, Vanilla JavaScript
- Google Gemini API (`gemini-2.5-flash`) + Smart Rule-Based Offline Fallback
- Browser Web Speech API (Speech Recognition & Speech Synthesis)

## Live Demo
[Paste your Vercel link here after deployment]

