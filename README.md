# CalmShield — Real-Time Digital Arrest & Panic-Call Interceptor

## Problem Statement
Built for **PromptWars Bengaluru (Fraud Shield: Fighting AI-Powered Scams)** by Google for Developers, Hack2Skill, and Quad AI.

CalmShield targets **Stage 2: The Hook** — the critical moment when scammers use fear, fake police/CBI authority, artificial urgency, and isolation to force victims into transferring money. It is specifically built for elderly parents, non-tech-savvy users, and people under sudden panic.

## Key Features
- **Live Call Listener (Web Speech API):** Listens to speakerphone calls in real time (English, Hinglish & Hindi) and flags scam scripts immediately as words are spoken.
- **Hands-Free AI Scammer Responder:** If a panicked user freezes ("goes blank"), AI automatically speaks an authoritative warning back to the scammer on speakerphone (and pauses the mic so it never self-loops).
- **Psychological Manipulation Breakdown:** Visualizes 3 scam-hook dimensions — *Fear & Fake Authority Pressure*, *Secrecy & Isolation Trap*, and *Urgency & Money/OTP Push* (0–100%).
- **Screenshot & Fake Warrant Scanner (Gemini Vision):** Upload suspicious WhatsApp notices, fake arrest warrants, or CBI letters for instant multimodal analysis via a secure Vercel `/api/analyze` serverless proxy.
- **Link, APK & UPI Trap Detector:** Automatically spots dangerous `.apk` files, shortened phishing URLs, and suspicious UPI IDs inside messages.
- **Family Guardian SOS & Anti-Deepfake Safe-Word:** Save a trusted family WhatsApp/call number for 1-tap direct SOS plus a secret Family Safe-Word to defeat AI voice-cloning scams.
- **Bilingual Accessibility (`English` / `हिन्दी`) + Senior Mode:** Instant 1-tap Hindi/English UI + voice alerts, extra-large Senior Mode text, live red-flag `<mark>` highlighting, and **"Say This & Hang Up"** script.
- **1-Click Cybercrime Evidence & Safety Log:** Direct dial to **1930**, 1-click formal report copy for **cybercrime.gov.in**, local 5-check safety log, and 3 one-click live demos.

## Tech Stack
- HTML5, Tailwind CSS, Vanilla JavaScript
- Vercel Serverless Function (`/api/analyze`) + Google Gemini API (`gemini-2.5-flash`) + Context-Aware Offline Shield
- Browser Web Speech API (Speech Recognition & Speech Synthesis)

## Live Demo
https://calmsheild.vercel.app/

