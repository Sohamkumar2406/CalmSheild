/**
 * CalmShield — Anti-Panic Indian Scam & Digital Arrest Detector
 * Runs 100% client-side with optional Gemini 2.5 Flash enhancement
 * and a comprehensive offline rule-based fallback engine.
 */

(function () {
    "use strict";

    const STORAGE_KEY_API = "calmshield_gemini_api_key";
    const STORAGE_KEY_SENIOR_MODE = "calmshield_senior_mode";
    const STORAGE_KEY_HISTORY = "calmshield_history";
    const STORAGE_KEY_GUARDIAN_PHONE = "calmshield_guardian_phone";
    const STORAGE_KEY_SAFE_WORD = "calmshield_family_safeword";
    const STORAGE_KEY_UI_LANG = "calmshield_ui_lang";
    const MAX_HISTORY_ITEMS = 5;
    const SERVER_ANALYZE_ENDPOINT = "/api/analyze";
    const GEMINI_ENDPOINT =
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent";

    const HIGH_RISK_VOICE_ALERT =
        "Stop. This is a scam. Indian police never conduct digital arrests over video calls. Hang up immediately and do not transfer any money.";
    const HIGH_RISK_VOICE_ALERT_HI =
        "रुकिए। यह एक स्कैम है। भारतीय पुलिस वीडियो कॉल पर कोई डिजिटल अरेस्ट नहीं करती। अभी फोन काट दें और कोई पैसा न भेजें।";

    const SAFE_WORD_POOL = [
        "MANGO-47",
        "LOTUS-82",
        "TIGER-19",
        "DIWALI-55",
        "GANGA-23",
        "PEACOCK-64",
        "TULSI-91",
        "SURYA-38",
    ];

    // ---------------------------------------------------------------------------
    // 1. One-Click Demo Scenarios
    // ---------------------------------------------------------------------------
    const DEMO_SCENARIOS = {
        digital_arrest:
            "This is Inspector Rajesh Sharma calling from Mumbai Police Cyber Crime Branch. Your Aadhaar card was used to open a bank account involved in a Rs. 4 crore money laundering case with Jet Airways. A non-bailable CBI arrest warrant has been issued against you. You are now under Digital Arrest. Stay on this WhatsApp video call, lock your door, and do not tell anyone in your family. To clear your name, you must transfer Rs. 2,50,000 immediately to an RBI safe account for verification.",
        fedex_drugs:
            "Hello, calling from FedEx Courier Mumbai. A parcel booked in your name and Aadhaar number going to Taiwan has been seized by Customs because it contains 500 grams of MDMA drugs and 5 fake passports. I am transferring your call to Mumbai Narcotics Control Bureau (NCB) right now. Do not disconnect the call or inform anyone, otherwise police will arrest you within 2 hours.",
        bank_kyc:
            "URGENT ALERT: Your SBI Bank account will be blocked and frozen today at 5:00 PM because your KYC is expired. Click this link immediately to update your PAN and Aadhaar KYC or download the SBI-KYC-Update.apk file and share the 6-digit OTP sent to your phone to avoid permanent account suspension.",
        safe_rapido:
            "Hello sir, main Rapido bike se pickup ke liye aa gaya hu. Ride start karne ke liye apna 4-digit ride OTP bata dijiye.",
    };

    // ---------------------------------------------------------------------------
    // 2. Weighted Indian Scam Signal Rules (Critical Offline Fallback Engine)
    // ---------------------------------------------------------------------------
    const SCAM_RULES = [
        {
            id: "digital_arrest_explicit",
            category: "digital_arrest",
            tactic: "Fake Digital Arrest",
            weight: 48,
            patterns: [
                /\bdigital\s*(?:a\s*)?arrest\b/i,
                /\bvirtual\s*arrest\b/i,
                /\bhouse\s*arrest\b/i,
                /\bonline\s*interrogation\b/i,
                /डिजिटल\s*अरेस्ट/u,
                /ऑनलाइन\s*गिरफ्तारी/u,
            ],
        },
        {
            id: "fake_authority",
            category: "digital_arrest",
            tactic: "Fake Authority",
            weight: 28,
            patterns: [
                /\bmumbai\s*police\b/i,
                /\bdelhi\s*police\b/i,
                /\bcyber\s*(?:cell|crime|police|branch)\b/i,
                /\bcrime\s*branch\b/i,
                /\bc\s*b\s*i\b/i,
                /\bcentral\s*bureau\b/i,
                /\bn\s*c\s*b\b/i,
                /\bnarcotics(?:\s*control\s*bureau)?\b/i,
                /\benforcement\s*directorate\b/i,
                /\be\s*d\s*(?:officer|notice|summon|case)\b/i,
                /\bt\s*r\s*a\s*i\b/i,
                /\bcustoms(?:\s*(?:officer|department|authority))?\b/i,
                /\bsupreme\s*court\b/i,
                /\bhigh\s*court\b/i,
                /\barrest\s*warrant\b/i,
                /\bnon[-\s]?bailable\b/i,
                /\bfir\s*(?:registered|filed|copy)\b/i,
                /\bmoney\s*laundering\b/i,
                /\bhawala\b/i,
                /\bpolice\s*clearance\b/i,
                /\bcase\s*darj\b/i,
                /\bgiraftari\s*warrant\b/i,
                /मुंबई\s*पुलिस/u,
                /दिल्ली\s*पुलिस/u,
                /क्राइम\s*ब्रांच/u,
                /साइबर\s*(?:सेल|क्राइम|पुलिस)/u,
                /सीबीआई/u,
                /अरेस्ट\s*वारंट/u,
                /गिरफ्तारी\s*वारंट/u,
                /एफआईआर/u,
                /मनी\s*लॉन्ड्रिंग/u,
                /नारकोटिक्स/u,
            ],
        },
        {
            id: "isolation_tactic",
            category: "digital_arrest",
            tactic: "Isolation Tactic",
            weight: 34,
            patterns: [
                /\bstay\s*on\s*(?:this\s*)?(?:whatsapp\s*)?(?:video\s*)?call\b/i,
                /\bvideo\s*call\s*(?:pe|par)\s*raho\b/i,
                /\b(?:call|phone)\s*(?:disconnect\s*)?mat\s*katna\b/i,
                /\bcall\s*disconnect\s*mat\s*karna\b/i,
                /\bdo\s*not\s*(?:disconnect|cut|hang\s*up)\b/i,
                /\bdon'?t\s*(?:disconnect|cut|hang\s*up)\b/i,
                /\bkeep\s*(?:your\s*)?(?:camera|video)\s*on\b/i,
                /\bdo\s*not\s*tell\s*(?:anyone|family|anybody)(?:\s*in\s*your\s*family)?\b/i,
                /\bdon'?t\s*tell\s*(?:anyone|family|anybody)\b/i,
                /\bkisi\s*ko\s*mat\s*batana\b/i,
                /\b(?:ghar\s*walon|family)\s*ko\s*mat\s*batana\b/i,
                /\b(?:kamra|darwaza)\s*band\s*(?:kar|karo|rakhna)\b/i,
                /\bdo\s*not\s*inform(?:\s*anyone)?\b/i,
                /\bkeep\s*(?:it|this)\s*(?:secret|confidential)\b/i,
                /\block\s*(?:your|the)\s*door\b/i,
                /\bstay\s*alone\b/i,
                /\bskype\b/i,
                /\bwhatsapp\s*video(?:\s*call)?\b/i,
                /वीडियो\s*कॉल/u,
                /(?:कॉल|फोन)\s*मत\s*काटना/u,
                /(?:किसी|घर\s*वालों|परिवार)\s*को\s*मत\s*बताना/u,
                /(?:कमरा|दरवाजा)\s*बंद/u,
                /व्हाट्सएप\s*वीडियो/u,
            ],
        },
        {
            id: "rbi_safe_account",
            category: "digital_arrest",
            tactic: "Financial Trap",
            weight: 44,
            patterns: [
                /\br\s*b\s*i\s*safe\s*account\b/i,
                /\bsafe\s*account\b/i,
                /\bsafe\s*khata\b/i,
                /\bsurakshit\s*khata\b/i,
                /\bverification\s*account\b/i,
                /\bgovernment\s*treasury\s*account\b/i,
                /\bclear\s*your\s*name\b/i,
                /\bsecurity\s*deposit\b/i,
                /\bbail\s*amount\b/i,
                /आरबीआई\s*सेफ\s*अकाउंट/u,
                /सेफ\s*अकाउंट/u,
                /सुरक्षित\s*खाता/u,
                /वेरिफिकेशन\s*अकाउंट/u,
            ],
        },
        {
            id: "parcel_mention",
            category: "fedex_drugs",
            tactic: "Courier Mention",
            weight: 10,
            patterns: [
                /\bfed\s*e?x(?:\s*courier)?\b/i,
                /\bd\s*h\s*l\b/i,
                /\bblue\s*dart\b/i,
                /\bparcel\b/i,
                /\bcourier\b/i,
                /फेडएक्स/u,
                /पार्सल/u,
                /कूरियर/u,
            ],
        },
        {
            id: "parcel_drugs_bait",
            category: "fedex_drugs",
            tactic: "Parcel / Drugs Bait",
            weight: 34,
            patterns: [
                /\bmdma\s*drugs\b/i,
                /\bmdma\b/i,
                /\bdrugs\b/i,
                /\bcocaine\b/i,
                /\bheroin\b/i,
                /\btaiwan\b/i,
                /\bfake\s*passports?\b/i,
                /\bseized\s*(?:by|at)\s*customs\b/i,
                /\billegal\s*(?:items|package|parcel)\b/i,
                /ड्रग्स/u,
                /नशीला\s*पदार्थ/u,
                /नकली\s*पासपोर्ट/u,
                /कस्टम/u,
            ],
        },
        {
            id: "kyc_mention",
            category: "bank_kyc",
            tactic: "KYC Mention",
            weight: 10,
            patterns: [
                /\bupdate\s*(?:your\s*)?(?:pan(?:\s*and\s*aadhaar)?\s*kyc|pan|aadhaar|aadhar|k\s*y\s*c)\b/i,
                /\bre[-\s]?k\s*y\s*c\b/i,
                /केवाईसी/u,
            ],
        },
        {
            id: "kyc_freeze_panic",
            category: "bank_kyc",
            tactic: "Fake KYC Panic",
            weight: 34,
            patterns: [
                /\bk\s*y\s*c\s*(?:is\s*)?(?:blocked|expired|suspended|pending|invalid)\b/i,
                /\baccount\s*(?:will\s*be\s*)?(?:blocked(?:\s*and\s*frozen)?|frozen|freeze|suspended|closed|deactivated)\b/i,
                /\baccount\s*freeze\b/i,
                /\b(?:khata|account)\s*band(?:\s*ho\s*jayega)?\b/i,
                /\bsim\s*(?:will\s*be\s*)?(?:blocked|disconnected|deactivated|band)\b/i,
                /\belectricity\s*(?:will\s*be\s*)?(?:disconnected|cut)\b/i,
                /\bbijli\s*kat\b/i,
                /\bdebit\s*card\s*blocked\b/i,
                /(?:खाता|अकाउंट)\s*(?:बंद|ब्लॉक|फ्रीज)/u,
                /सिम\s*(?:बंद|ब्लॉक)/u,
            ],
        },
        {
            id: "bank_financial_bait",
            category: "bank_kyc",
            tactic: "Bank / Financial Claim",
            weight: 20,
            patterns: [
                /\b(?:sbi|hdfc|icici|axis|kotak|pnb|canara|bob|bank\s*(?:manager|executive|officer|team|support|account)?)\b/i,
                /\b(?:credit\s*card|debit\s*card|atm\s*card|net\s*banking|upi\s*app)\b/i,
                /\b(?:refund|cashback|reward\s*points|lottery|prize|jackpot)\b/i,
                /(?:बैंक|क्रेडिट\s*कार्ड|डेबिट\s*कार्ड|एटीएम|रिफंड|कैशबैक|लॉटरी|इनाम)/u,
            ],
        },
        {
            id: "otp_mention",
            category: "bank_kyc",
            tactic: "OTP Mention",
            weight: 10,
            patterns: [
                /\bo\s*t\s*p\b/i,
                /\bc\s*v\s*v\b/i,
                /ओटीपी/u,
            ],
        },
        {
            id: "otp_ask",
            category: "bank_kyc",
            tactic: "OTP Request",
            weight: 12,
            patterns: [
                /\b(?:share|tell(?:\s*me)?|give(?:\s*me)?|send|enter|provide|asking(?:\s*for)?)\s*(?:the\s*|your\s*|me\s*)?(?:6-digit\s*|4-digit\s*)?o\s*t\s*p\b/i,
                /\bo\s*t\s*p\s*(?:batao|bataiye|bhejo|do|de\s*do|de\s*dijiye|share(?:\s*karo)?|maang|mang)\b/i,
                /ओटीपी\s*(?:बताओ|बताइए|भेजो|दो|दीजिए|शेयर|मांग)/u,
            ],
        },
        {
            id: "otp_and_phishing",
            category: "bank_kyc",
            tactic: "Phishing / Remote Access Trap",
            weight: 34,
            patterns: [
                /\b(?:share|tell|give)\s*(?:me\s*)?(?:your\s*)?(?:c\s*v\s*v|atm\s*pin|upi\s*pin|mpin)\b/i,
                /\banydesk\b/i,
                /\bteamviewer\b/i,
                /\bquicksupport\b/i,
                /\brustdesk\b/i,
                /\bscreen\s*share\b/i,
                /\bshare\s*(?:your\s*)?screen\b/i,
                /[\w.-]+\.apk\b/i,
                /\bclick\s*(?:this|the)\s*link\b/i,
                /\b(?:https?:\/\/|bit\.ly|tinyurl)\S+/i,
                /स्क्रीन\s*शेयर/u,
                /लिंक\s*पर\s*क्लिक/u,
            ],
        },
        {
            id: "money_demand",
            category: "financial",
            tactic: "Money Demand",
            weight: 22,
            patterns: [
                /\btransfer\s*(?:rs\.?\s*[\d,]+\s*)?(?:the\s*)?money\b/i,
                /\btransfer\s*rs\.?\s*[\d,]+\b/i,
                /\bdeposit\s*(?:rs\.?\s*)?[\d,]+\b/i,
                /\b(?:paise|rupaye|amount|upi)\s*(?:transfer|bhejo|jama)\b/i,
                /\b[\d,]+\s*(?:rupaye|rupees|upi|paise)?\s*bhejo\b/i,
                /\bsend\s*money\b/i,
                /\bpay\s*(?:the\s*)?fine\b/i,
                /\bpay\s*immediately\b/i,
                /\bmake\s*(?:a\s*)?payment\b/i,
                /\bupi\s*transfer\b/i,
                /\brtgs\b/i,
                /\bneft\b/i,
                /(?:पैसे|रुपये)\s*(?:भेजो|ट्रांसफर|जमा)/u,
                /जुर्माना/u,
                /जमानत/u,
            ],
        },
        {
            id: "artificial_urgency",
            category: "general",
            tactic: "Artificial Urgency",
            weight: 14,
            patterns: [
                /\bwithin\s*\d+\s*(?:hour|hours|hr|hrs|minute|minutes|min)\b/i,
                /\bimmediately\b/i,
                /\bright\s*now\b/i,
                /\babhi\s*ke\s*abhi\b/i,
                /\bturant\b/i,
                /\burgent(?:\s*alert)?\b/i,
                /\blast\s*warning\b/i,
                /\bfinal\s*notice\b/i,
                /\btoday\s*at\b/i,
                /तुरंत/u,
                /फौरन/u,
                /अभी\s*के\s*अभी/u,
                /अंतिम\s*चेतावनी/u,
            ],
        },
        {
            id: "fear_intimidation",
            category: "general",
            tactic: "Fear & Intimidation",
            weight: 18,
            patterns: [
                /\barrest(?:\s*you)?\b/i,
                /\barrested\b/i,
                /\bgo\s*to\s*jail\b/i,
                /\bjail\s*bhej\b/i,
                /\bgiraftar\b/i,
                /\bpolice\s*aa\s*rahi\b/i,
                /\blegal\s*action\b/i,
                /\bpolice\s*will\s*(?:come|arrive|arrest)\b/i,
                /\bpermanent\s*(?:account\s*)?suspension\b/i,
                /गिरफ्तार/u,
                /जेल/u,
                /कानूनी\s*कार्रवाई/u,
            ],
        },
        {
            id: "identity_bait",
            category: "general",
            tactic: "Identity Document Bait",
            weight: 12,
            patterns: [
                /\baadhaar(?:\s*(?:card|number))?\b/i,
                /\baadhar(?:\s*(?:card|number))?\b/i,
                /\badhar(?:\s*(?:card|number))?\b/i,
                /\bpan\s*card\b/i,
                /\bpassport\b/i,
                /आधार\s*(?:कार्ड|नंबर)?/u,
                /पैन\s*कार्ड/u,
                /पासपोर्ट/u,
            ],
        },
        {
            id: "trai_utility_scam",
            category: "digital_arrest",
            tactic: "Fake TRAI / Utility Disconnect",
            weight: 34,
            patterns: [
                /\b(?:mobile\s*number|sim)\s*(?:will\s*be\s*)?(?:disconnected|blocked|deactivated)\s*(?:within|in)\b/i,
                /\bpress\s*(?:9|1|0)\s*to\s*(?:talk|connect|know)\b/i,
                /\billegal\s*(?:advertisements?|harassment|activities)\b/i,
                /\belectricity\s*(?:power|connection)?\s*(?:will\s*be\s*)?(?:disconnected|cut)\b/i,
                /\bbill\s*(?:is\s*)?(?:not\s*updated|pending)\b/i,
                /\be[-\s]?challan\b/i,
                /बिजली\s*(?:कनेक्शन\s*)?(?:कट|काट)/u,
                /सिम\s*(?:बंद|डिस्कनेक्ट)/u,
                /ई-चालान/u,
            ],
        },
        {
            id: "fake_relative_emergency",
            category: "digital_arrest",
            tactic: "Fake Family / AI Voice-Clone Trap",
            weight: 38,
            patterns: [
                /\b(?:your\s*)?(?:son|daughter|beta|beti|brother|husband|wife)\s*(?:is|was|has\s*been)\s*(?:arrested|detained|in\s*jail|in\s*police\s*custody|met\s*with\s*an?\s*accident|in\s*hospital)\b/i,
                /\b(?:mera|hamara|beta|beti|bhai)\s*accident\b/i,
                /\b(?:hospital|police\s*station|thane|jail)\s*mein\s*(?:hoon|hai|hun|le\s*ja\s*rahe)\b/i,
                /\b(?:papa|mummy|ghar\s*walon?|kisi)\s*ko\s*mat\s*batana\b/i,
                /\bhit\s*and\s*run\b/i,
                /\bsend\s*(?:rs\.?\s*[\d,]+\s*)?(?:for\s*)?(?:bail|settlement|hospital)\b/i,
                /(?:बेटा|बेटी|भाई|पति)\s*(?:गिरफ्तार|थाने|जेल|एक्सीडेंट|अस्पताल)/u,
            ],
        },
        {
            id: "task_investment_scam",
            category: "financial",
            tactic: "Task / Investment Fraud",
            weight: 34,
            patterns: [
                /\bearn\s*rs\.?\s*[\d,]+\s*(?:daily|per\s*day)\b/i,
                /\blike\s*(?:youtube|instagram)\s*videos\b/i,
                /\btelegram\s*(?:vip|task|channel|group)\b/i,
                /\bprepaid\s*task\b/i,
                /\bguaranteed\s*(?:\d+x|double|high)\s*return\b/i,
                /टेलीग्राम\s*(?:टास्क|ग्रुप)/u,
                /रोज़ाना\s*कमाएं/u,
            ],
        },
        {
            id: "qr_receive_trap",
            category: "bank_kyc",
            tactic: "QR / UPI Receive-Money Trap",
            weight: 64,
            patterns: [
                /\bscan\s*(?:this\s*|the\s*)?qr\s*(?:code\s*)?(?:to|for)\s*(?:receive|get|claim)\b/i,
                /\benter\s*(?:your\s*)?upi\s*pin\s*(?:to|for)\s*(?:receive|get|claim)\b/i,
                /(?:पैसे|रुपये)\s*(?:पाने|लेने)\s*के\s*लिए\s*(?:क्यूआर|qr|पिन|pin)/u,
            ],
        },
    ];

    // ---------------------------------------------------------------------------
    // 3. DOM Elements
    // ---------------------------------------------------------------------------
    const brandLogoTrigger = document.getElementById("brandLogoTrigger");
    const uiLangToggle = document.getElementById("uiLangToggle");
    const uiLangLabel = document.getElementById("uiLangLabel");
    const seniorModeToggle = document.getElementById("seniorModeToggle");
    const seniorModeLabel = document.getElementById("seniorModeLabel");

    const bannerTitle = document.getElementById("bannerTitle");
    const bannerSubtitle = document.getElementById("bannerSubtitle");
    const demoHeading = document.getElementById("demoHeading");
    const inputHeading = document.getElementById("inputHeading");

    const guardianToggleBtn = document.getElementById("guardianToggleBtn");
    const guardianPanel = document.getElementById("guardianPanel");
    const guardianSummaryLine = document.getElementById("guardianSummaryLine");
    const guardianStatusBadge = document.getElementById("guardianStatusBadge");
    const guardianPhoneInput = document.getElementById("guardianPhoneInput");
    const safeWordInput = document.getElementById("safeWordInput");
    const generateSafeWordBtn = document.getElementById("generateSafeWordBtn");
    const saveGuardianBtn = document.getElementById("saveGuardianBtn");

    const apiSettingsPanel = document.getElementById("apiSettingsPanel");
    const geminiApiKeyInput = document.getElementById("geminiApiKeyInput");
    const saveApiKeyBtn = document.getElementById("saveApiKeyBtn");
    const clearApiKeyBtn = document.getElementById("clearApiKeyBtn");
    const closeApiSettingsBtn = document.getElementById("closeApiSettingsBtn");
    const apiSettingsFeedback = document.getElementById("apiSettingsFeedback");

    const demoButtons = document.querySelectorAll(".demo-btn");
    const speechLangSelect = document.getElementById("speechLangSelect");
    const micToggleBtn = document.getElementById("micToggleBtn");
    const micLiveIndicator = document.getElementById("micLiveIndicator");
    const micWaveform = document.getElementById("micWaveform");
    const micBtnLabel = document.getElementById("micBtnLabel");
    const micStatusBox = document.getElementById("micStatusBox");
    const autoReplyToggle = document.getElementById("autoReplyToggle");

    const scamInputText = document.getElementById("scamInputText");
    const imageUploadInput = document.getElementById("imageUploadInput");
    const imagePreviewBox = document.getElementById("imagePreviewBox");
    const imagePreviewThumb = document.getElementById("imagePreviewThumb");
    const imageFileName = document.getElementById("imageFileName");
    const removeImageBtn = document.getElementById("removeImageBtn");
    const clearInputBtn = document.getElementById("clearInputBtn");
    const newCheckResultBtn = document.getElementById("newCheckResultBtn");
    const analyzeBtn = document.getElementById("analyzeBtn");
    const analyzeBtnText = document.getElementById("analyzeBtnText");
    const inputErrorMsg = document.getElementById("inputErrorMsg");

    const resultSection = document.getElementById("resultSection");
    const riskBanner = document.getElementById("riskBanner");
    const scamCategoryLabel = document.getElementById("scamCategoryLabel");
    const riskVerdictTitle = document.getElementById("riskVerdictTitle");
    const riskScoreValue = document.getElementById("riskScoreValue");
    const riskGaugeCircle = document.getElementById("riskGaugeCircle");
    const riskMeterBar = document.getElementById("riskMeterBar");
    const engineBadge = document.getElementById("engineBadge");
    const voiceAlertBtn = document.getElementById("voiceAlertBtn");
    const voiceAlertBtnLabel = document.getElementById("voiceAlertBtnLabel");
    const speakResultBtn = document.getElementById("speakResultBtn");
    const speakResultLabel = document.getElementById("speakResultLabel");

    const calmSummaryText = document.getElementById("calmSummaryText");
    const aiIntentBox = document.getElementById("aiIntentBox");
    const aiHookStageBadge = document.getElementById("aiHookStageBadge");
    const confidenceBadge = document.getElementById("confidenceBadge");
    const callerIntentText = document.getElementById("callerIntentText");
    const whyScamBox = document.getElementById("whyScamBox");
    const whyScamHeading = document.getElementById("whyScamHeading");
    const redFlagCountBadge = document.getElementById("redFlagCountBadge");
    const highlightedTranscriptBox = document.getElementById("highlightedTranscriptBox");

    const tacticsHeading = document.getElementById("tacticsHeading");
    const tacticsBadgesContainer = document.getElementById("tacticsBadgesContainer");
    const matchedPhrasesContainer = document.getElementById("matchedPhrasesContainer");

    const manipulationBox = document.getElementById("manipulationBox");
    const manipulationHeading = document.getElementById("manipulationHeading");
    const authMetricTitle = document.getElementById("authMetricTitle");
    const isoMetricTitle = document.getElementById("isoMetricTitle");
    const urgMetricTitle = document.getElementById("urgMetricTitle");
    const authScoreLabel = document.getElementById("authScoreLabel");
    const isoScoreLabel = document.getElementById("isoScoreLabel");
    const urgScoreLabel = document.getElementById("urgScoreLabel");
    const authMeterBar = document.getElementById("authMeterBar");
    const isoMeterBar = document.getElementById("isoMeterBar");
    const urgMeterBar = document.getElementById("urgMeterBar");

    const artifactAlertBox = document.getElementById("artifactAlertBox");
    const artifactAlertList = document.getElementById("artifactAlertList");

    const hangUpScriptBox = document.getElementById("hangUpScriptBox");
    const hangUpHeading = document.getElementById("hangUpHeading");
    const hangUpScriptText = document.getElementById("hangUpScriptText");
    const aiSpeakBackBtn = document.getElementById("aiSpeakBackBtn");
    const aiSpeakBackLabel = document.getElementById("aiSpeakBackLabel");
    const aiReplyStatusText = document.getElementById("aiReplyStatusText");
    const realityCheckHeading = document.getElementById("realityCheckHeading");
    const realityCheckText = document.getElementById("realityCheckText");
    const safeWordTipBox = document.getElementById("safeWordTipBox");
    const whatToDoHeading = document.getElementById("whatToDoHeading");
    const actionChecklist = document.getElementById("actionChecklist");
    const helpHeading = document.getElementById("helpHeading");
    const call1930Label = document.getElementById("call1930Label");
    const whatsappAlertBtn = document.getElementById("whatsappAlertBtn");
    const whatsappAlertLabel = document.getElementById("whatsappAlertLabel");
    const callFamilyBtn = document.getElementById("callFamilyBtn");
    const callFamilyLabel = document.getElementById("callFamilyLabel");
    const copyReportBtn = document.getElementById("copyReportBtn");
    const downloadReportBtn = document.getElementById("downloadReportBtn");

    const helplineToggleBtn = document.getElementById("helplineToggleBtn");
    const helplineChevron = document.getElementById("helplineChevron");
    const helplinePanel = document.getElementById("helplinePanel");

    const historyToggleBtn = document.getElementById("historyToggleBtn");
    const historyCountBadge = document.getElementById("historyCountBadge");
    const historyChevron = document.getElementById("historyChevron");
    const historyPanel = document.getElementById("historyPanel");
    const clearHistoryBtn = document.getElementById("clearHistoryBtn");
    const historyList = document.getElementById("historyList");
    const toastNotification = document.getElementById("toastNotification");

    // ---------------------------------------------------------------------------
    // 4. State
    // ---------------------------------------------------------------------------
    let recognition = null;
    let isListening = false;
    let committedTranscript = "";
    let liveHighRiskAlerted = false;

    let uploadedImage = null; // { base64Data, mimeType, dataUrl, fileName }
    let lastRenderedEvidence = null;
    let toastTimer = null;

    let currentVoiceAlertText = HIGH_RISK_VOICE_ALERT;
    let currentStepsSpokenText = "";
    let currentAiScammerReply = "";
    let pendingAutoScammerReply = false;
    let serverAiConfigured = false;
    let currentUiLang = "en";
    let activeSpeechMode = null; // "alert" | "steps" | "scammer_reply" | null
    let activeAnalysisId = 0;

    function hasAiBackend() {
        return serverAiConfigured || Boolean(getStoredApiKey());
    }

    async function detectServerAiAvailability() {
        if (
            typeof window === "undefined" ||
            !window.location ||
            window.location.protocol === "file:" ||
            typeof fetch !== "function"
        ) {
            return;
        }
        try {
            const res = await fetch(SERVER_ANALYZE_ENDPOINT, { method: "GET" });
            if (res.ok) {
                const info = await res.json();
                serverAiConfigured = Boolean(info && info.configured);
            }
        } catch (_err) {
            serverAiConfigured = false;
        }
    }

    // ---------------------------------------------------------------------------
    // 5. Senior Mode (Extra Large Text) Toggle
    // ---------------------------------------------------------------------------
    function applySeniorMode(enabled) {
        const root = document.documentElement;
        if (root && root.classList) {
            root.classList.toggle("senior-mode", enabled);
        }
        seniorModeToggle.setAttribute("aria-pressed", String(enabled));

        if (enabled) {
            seniorModeToggle.classList.remove("bg-slate-800", "hover:bg-slate-700", "border-slate-500", "text-white");
            seniorModeToggle.classList.add("bg-amber-400", "hover:bg-amber-300", "border-amber-200", "text-slate-950");
            seniorModeLabel.textContent = "Senior Mode: ON";
        } else {
            seniorModeToggle.classList.remove("bg-amber-400", "hover:bg-amber-300", "border-amber-200", "text-slate-950");
            seniorModeToggle.classList.add("bg-slate-800", "hover:bg-slate-700", "border-slate-500", "text-white");
            seniorModeLabel.textContent = "Senior Mode (Extra Large Text)";
        }
    }

    seniorModeToggle.addEventListener("click", () => {
        const isCurrentlyOn = seniorModeToggle.getAttribute("aria-pressed") === "true";
        const nextState = !isCurrentlyOn;
        applySeniorMode(nextState);
        try {
            localStorage.setItem(STORAGE_KEY_SENIOR_MODE, nextState ? "1" : "0");
        } catch (_err) {
            // ignore storage restrictions
        }
    });

    function initSeniorMode() {
        try {
            const saved = localStorage.getItem(STORAGE_KEY_SENIOR_MODE);
            applySeniorMode(saved === "1");
        } catch (_err) {
            applySeniorMode(false);
        }
    }

    // ---------------------------------------------------------------------------
    // 5B. Bilingual UI Language Toggle (English / हिन्दी)
    // ---------------------------------------------------------------------------
    function applyUiLanguage(lang) {
        currentUiLang = lang === "hi" ? "hi" : "en";
        const isHi = currentUiLang === "hi";
        uiLangToggle.setAttribute("aria-pressed", String(isHi));

        if (isHi) {
            uiLangToggle.classList.remove("bg-slate-800", "border-slate-500", "text-white");
            uiLangToggle.classList.add("bg-emerald-400", "border-emerald-200", "text-slate-950");
            uiLangLabel.textContent = "English";
            bannerTitle.textContent = "गहरी सांस लें। आप यहाँ सुरक्षित हैं।";
            bannerSubtitle.textContent =
                "स्कैमर आपको डराकर जल्दबाज़ी में पैसे या OTP लेने की कोशिश करते हैं। कुछ भी करने से पहले फोन स्पीकर पर रखें या मैसेज नीचे पेस्ट करें।";
            demoHeading.textContent = "लाइव डेमो आज़माएं";
            inputHeading.textContent = "कॉल सुनें या मैसेज पेस्ट करें";
            analyzeBtnText.textContent = "जांचें — क्या यह स्कैम है?";
            manipulationHeading.textContent = "मानसिक दबाव विश्लेषण (Manipulation Breakdown)";
            authMetricTitle.textContent = "डर और नकली पुलिस/बैंक दबाव";
            isoMetricTitle.textContent = "अकेला करने और छुपाने की चाल";
            urgMetricTitle.textContent = "जल्दबाज़ी और पैसा / OTP मांग";
            tacticsHeading.textContent = "पकड़े गए स्कैम के तरीके";
            hangUpHeading.textContent = "यह बोलकर फोन काटें";
            realityCheckHeading.textContent = "असली सच (Reality Check)";
            whatToDoHeading.textContent = "अभी तुरंत क्या करें";
            helpHeading.textContent = "तुरंत मदद लें";
            call1930Label.textContent = "1930 पर कॉल करें (साइबर हेल्पलाइन)";
            whatsappAlertLabel.textContent = "परिवार को WhatsApp अलर्ट भेजें";
            callFamilyLabel.textContent = "परिवार के सदस्य को कॉल करें";
        } else {
            uiLangToggle.classList.remove("bg-emerald-400", "border-emerald-200", "text-slate-950");
            uiLangToggle.classList.add("bg-slate-800", "border-slate-500", "text-white");
            uiLangLabel.textContent = "हिन्दी में देखें";
            bannerTitle.textContent = "Take a deep breath. You are safe here.";
            bannerSubtitle.textContent =
                "Scammers try to scare you into acting fast. Put the phone on speaker or paste the message below before sharing any OTP or money.";
            demoHeading.textContent = "Try Live Demo";
            inputHeading.textContent = "Listen to a Call or Paste a Message";
            analyzeBtnText.textContent = "Check If This Is a Scam";
            manipulationHeading.textContent = "Psychological Manipulation Breakdown";
            authMetricTitle.textContent = "Fear & Fake Authority Pressure";
            isoMetricTitle.textContent = "Secrecy & Isolation Trap";
            urgMetricTitle.textContent = "Urgency & Money / OTP Push";
            tacticsHeading.textContent = "Scam Tactics Detected";
            hangUpHeading.textContent = "Say This & Hang Up";
            realityCheckHeading.textContent = "Reality Check";
            whatToDoHeading.textContent = "What To Do RIGHT NOW";
            helpHeading.textContent = "Get Immediate Help";
            call1930Label.textContent = "Call 1930 (Cybercrime Helpline)";
            whatsappAlertLabel.textContent = "Alert Family on WhatsApp";
            callFamilyLabel.textContent = "Call Trusted Family Member";
        }
    }

    uiLangToggle.addEventListener("click", () => {
        const nextLang = currentUiLang === "hi" ? "en" : "hi";
        applyUiLanguage(nextLang);
        try {
            localStorage.setItem(STORAGE_KEY_UI_LANG, nextLang);
        } catch (_err) {
            // ignore storage errors
        }
        if (!resultSection.classList.contains("hidden") && scamInputText.value.trim()) {
            runFullAnalysis(scamInputText.value);
        }
    });

    function initUiLanguage() {
        try {
            const saved = localStorage.getItem(STORAGE_KEY_UI_LANG);
            applyUiLanguage(saved === "hi" ? "hi" : "en");
        } catch (_err) {
            applyUiLanguage("en");
        }
    }

    // ---------------------------------------------------------------------------
    // 5C. Family Guardian SOS & Anti-Deepfake Safe-Word
    // ---------------------------------------------------------------------------
    function sanitizeIndianPhone(raw) {
        const digits = String(raw || "").replace(/\D/g, "");
        if (digits.length === 12 && digits.startsWith("91")) {
            return digits.slice(2);
        }
        if (digits.length === 11 && digits.startsWith("0")) {
            return digits.slice(1);
        }
        return digits.length === 10 ? digits : "";
    }

    function getGuardianPhone() {
        try {
            return sanitizeIndianPhone(localStorage.getItem(STORAGE_KEY_GUARDIAN_PHONE) || "");
        } catch (_err) {
            return "";
        }
    }

    function getFamilySafeWord() {
        try {
            return (localStorage.getItem(STORAGE_KEY_SAFE_WORD) || "").trim().toUpperCase();
        } catch (_err) {
            return "";
        }
    }

    function updateGuardianUI() {
        const phone = getGuardianPhone();
        const safeWord = getFamilySafeWord();

        guardianPhoneInput.value = phone;
        safeWordInput.value = safeWord;

        if (phone || safeWord) {
            guardianStatusBadge.textContent = "Active";
            guardianStatusBadge.className =
                "text-sm font-bold px-3 py-1 rounded-full bg-emerald-700 text-white border border-emerald-800";
            const parts = [];
            if (phone) parts.push(`WhatsApp SOS: +91 ${phone}`);
            if (safeWord) parts.push(`Safe-Word: ${safeWord}`);
            guardianSummaryLine.textContent = parts.join(" • ");
        } else {
            guardianStatusBadge.textContent = "Setup";
            guardianStatusBadge.className =
                "text-sm font-bold px-3 py-1 rounded-full bg-emerald-100 text-emerald-900 border border-emerald-300";
            guardianSummaryLine.textContent =
                "Set a trusted family WhatsApp number & secret code word to beat AI voice clones.";
        }
    }

    guardianToggleBtn.addEventListener("click", () => {
        const isHidden = guardianPanel.classList.contains("hidden");
        guardianPanel.classList.toggle("hidden", !isHidden);
        guardianToggleBtn.setAttribute("aria-expanded", String(isHidden));
    });

    generateSafeWordBtn.addEventListener("click", () => {
        const pick = SAFE_WORD_POOL[Math.floor(Math.random() * SAFE_WORD_POOL.length)];
        safeWordInput.value = pick;
    });

    saveGuardianBtn.addEventListener("click", () => {
        const cleanPhone = sanitizeIndianPhone(guardianPhoneInput.value);
        const cleanSafeWord = safeWordInput.value.trim().toUpperCase();

        if (guardianPhoneInput.value.trim() && !cleanPhone) {
            showToast("Please enter a valid 10-digit Indian mobile number.");
            return;
        }

        try {
            if (cleanPhone) {
                localStorage.setItem(STORAGE_KEY_GUARDIAN_PHONE, cleanPhone);
            } else {
                localStorage.removeItem(STORAGE_KEY_GUARDIAN_PHONE);
            }
            if (cleanSafeWord) {
                localStorage.setItem(STORAGE_KEY_SAFE_WORD, cleanSafeWord);
            } else {
                localStorage.removeItem(STORAGE_KEY_SAFE_WORD);
            }
        } catch (_err) {
            // ignore storage errors
        }

        updateGuardianUI();
        guardianPanel.classList.add("hidden");
        guardianToggleBtn.setAttribute("aria-expanded", "false");
        showToast("Family Shield saved on this device!");
    });

    // ---------------------------------------------------------------------------
    // 6. Owner-Only API Key Settings (localStorage, hidden from normal users)
    // ---------------------------------------------------------------------------
    function getStoredApiKey() {
        try {
            return (localStorage.getItem(STORAGE_KEY_API) || "").trim();
        } catch (_err) {
            return "";
        }
    }

    function updateApiStatusUI(feedbackMessage) {
        const key = getStoredApiKey();
        if (key) {
            geminiApiKeyInput.value = key;
            apiSettingsFeedback.textContent =
                feedbackMessage || "Gemini 2.5 Flash key saved locally in your browser. Normal users cannot see this panel.";
        } else {
            geminiApiKeyInput.value = "";
            apiSettingsFeedback.textContent =
                feedbackMessage || "Saved only in your browser's localStorage. Normal users never see this panel.";
        }
    }

    function toggleApiSettingsPanel(forceOpen) {
        const currentlyHidden = apiSettingsPanel.classList.contains("hidden");
        const shouldOpen = forceOpen !== undefined ? forceOpen : currentlyHidden;
        apiSettingsPanel.classList.toggle("hidden", !shouldOpen);
    }

    function initOwnerSettingsAccess() {
        try {
            const params = new URLSearchParams(window.location ? window.location.search : "");
            if (params.get("admin") === "1" || params.get("settings") === "1") {
                toggleApiSettingsPanel(true);
            }
        } catch (_err) {
            // ignore URL parsing issues
        }
    }

    // Secret keyboard shortcut: Ctrl+Shift+K or Cmd+Shift+K
    if (typeof document.addEventListener === "function") {
        document.addEventListener("keydown", (event) => {
            if ((event.ctrlKey || event.metaKey) && event.shiftKey && String(event.key).toLowerCase() === "k") {
                event.preventDefault();
                toggleApiSettingsPanel();
            }
        });
    }

    // Secret mobile/desktop gesture: 5 taps on CalmShield logo within 2.5 seconds
    let logoTapCount = 0;
    let logoTapTimer = null;
    if (brandLogoTrigger) {
        brandLogoTrigger.addEventListener("click", () => {
            logoTapCount += 1;
            if (logoTapTimer) clearTimeout(logoTapTimer);
            logoTapTimer = setTimeout(() => {
                logoTapCount = 0;
            }, 2500);
            if (logoTapCount >= 5) {
                logoTapCount = 0;
                clearTimeout(logoTapTimer);
                toggleApiSettingsPanel();
            }
        });
    }

    if (closeApiSettingsBtn) {
        closeApiSettingsBtn.addEventListener("click", () => toggleApiSettingsPanel(false));
    }

    saveApiKeyBtn.addEventListener("click", () => {
        const val = geminiApiKeyInput.value.trim();
        try {
            if (val) {
                localStorage.setItem(STORAGE_KEY_API, val);
                updateApiStatusUI("API key saved in localStorage! Ready to use Gemini 2.5 Flash.");
            } else {
                localStorage.removeItem(STORAGE_KEY_API);
                updateApiStatusUI("Empty key cleared. Using built-in Indian Scam Shield.");
            }
        } catch (_err) {
            updateApiStatusUI("Could not access localStorage in this browser. Offline shield still works.");
        }
    });

    clearApiKeyBtn.addEventListener("click", () => {
        try {
            localStorage.removeItem(STORAGE_KEY_API);
        } catch (_err) {
            // ignore storage restrictions
        }
        updateApiStatusUI("API key removed. Using built-in Indian Scam Shield.");
    });

    // ---------------------------------------------------------------------------
    // 7. Web Speech API (Live Call Transcription & Pulsing Indicator)
    // ---------------------------------------------------------------------------
    const SpeechRecognitionAPI =
        window.SpeechRecognition || window.webkitSpeechRecognition || null;

    let fatalMicError = false;
    let micRestartTimer = null;
    let micRestartCount = 0;
    let mediaRecorder = null;
    let mediaStream = null;
    let recordedAudioChunks = [];
    let isRecordingAudioFallback = false;

    function showMicStatus(message, tone, showRecDot) {
        micStatusBox.innerHTML = "";
        micStatusBox.classList.remove(
            "hidden",
            "bg-blue-50",
            "border-blue-300",
            "text-blue-900",
            "bg-red-50",
            "border-red-400",
            "text-red-900",
            "bg-amber-50",
            "border-amber-300",
            "text-amber-900"
        );

        if (tone === "error") {
            micStatusBox.classList.add("bg-red-50", "border-red-400", "text-red-900");
        } else if (tone === "warn") {
            micStatusBox.classList.add("bg-amber-50", "border-amber-300", "text-amber-900");
        } else {
            micStatusBox.classList.add("bg-blue-50", "border-blue-300", "text-blue-900");
        }

        if (showRecDot) {
            const dotWrap = document.createElement("span");
            dotWrap.className = "relative flex h-3.5 w-3.5 shrink-0";
            dotWrap.innerHTML =
                '<span class="animate-ping absolute inline-flex h-full w-full rounded-full bg-red-500 opacity-85"></span>' +
                '<span class="relative inline-flex rounded-full h-3.5 w-3.5 bg-red-600"></span>';
            micStatusBox.appendChild(dotWrap);
        }

        const msgSpan = document.createElement("span");
        msgSpan.textContent = message;
        micStatusBox.appendChild(msgSpan);
    }

    function setMicListeningUI(listening, customLabel) {
        isListening = listening;
        micToggleBtn.setAttribute("aria-pressed", String(listening));

        if (listening) {
            micToggleBtn.classList.remove("bg-blue-700", "hover:bg-blue-800");
            micToggleBtn.classList.add("bg-red-700", "hover:bg-red-800", "mic-pulse");
            micLiveIndicator.classList.remove("hidden");
            if (micWaveform) micWaveform.classList.remove("hidden");
            micBtnLabel.textContent =
                customLabel || "REC — Listening... Tap to Stop & Check";
        } else {
            micToggleBtn.classList.remove("bg-red-700", "hover:bg-red-800", "mic-pulse");
            micToggleBtn.classList.add("bg-blue-700", "hover:bg-blue-800");
            micLiveIndicator.classList.add("hidden");
            if (micWaveform) micWaveform.classList.add("hidden");
            micBtnLabel.textContent = customLabel || "Start Listening (Mic)";
        }
    }

    function clearMicRestartTimer() {
            if (micRestartTimer) {
                clearTimeout(micRestartTimer);
                micRestartTimer = null;
            }
        }

        async function startAudioRecorderFallback() {
            if (
                !navigator.mediaDevices ||
                !navigator.mediaDevices.getUserMedia ||
                typeof MediaRecorder === "undefined"
            ) {
                showMicStatus(
                    "Live microphone listening is not supported in this browser. Please use Google Chrome or Edge, or paste the message below.",
                    "warn",
                    false
                );
                setMicListeningUI(false);
                return;
            }

            try {
                mediaStream = await navigator.mediaDevices.getUserMedia({ audio: true });
                recordedAudioChunks = [];
                mediaRecorder = new MediaRecorder(mediaStream);

                mediaRecorder.ondataavailable = (ev) => {
                    if (ev.data && ev.data.size > 0) {
                        recordedAudioChunks.push(ev.data);
                    }
                };

                mediaRecorder.onstop = () => {
                    const mimeType = (mediaRecorder && mediaRecorder.mimeType) || "audio/webm";
                    const blob = new Blob(recordedAudioChunks, { type: mimeType });
                    cleanupMediaStream();
                    isRecordingAudioFallback = false;
                    setMicListeningUI(false);

                    if (blob.size === 0) {
                        showMicStatus("No audio captured. Please try again or paste the text below.", "warn", false);
                        return;
                    }

                    const reader = new FileReader();
                    reader.onload = () => {
                        const dataUrl = String(reader.result || "");
                        const commaIdx = dataUrl.indexOf(",");
                        const base64Audio = commaIdx !== -1 ? dataUrl.slice(commaIdx + 1) : "";
                        if (base64Audio) {
                            runAudioAnalysisWithGemini(base64Audio, mimeType);
                        }
                    };
                    reader.readAsDataURL(blob);
                };

                isRecordingAudioFallback = true;
                mediaRecorder.start();
                setMicListeningUI(true, "REC — Recording Audio... Tap to Stop & Check");
                showMicStatus(
                    "REC: Recording call audio. Tap the red button when done to transcribe and check.",
                    "error",
                    true
                );
            } catch (err) {
                cleanupMediaStream();
                isRecordingAudioFallback = false;
                setMicListeningUI(false);
                if (err && (err.name === "NotAllowedError" || err.name === "PermissionDeniedError")) {
                    showMicStatus(
                        "Microphone permission was blocked. Click the lock/mic icon in your browser address bar and select Allow.",
                        "error",
                        false
                    );
                } else {
                    showMicStatus(
                        "Could not access microphone. Please check your device mic or paste the message below.",
                        "error",
                        false
                    );
                }
            }
        }

        function cleanupMediaStream() {
            if (mediaStream) {
                mediaStream.getTracks().forEach((track) => track.stop());
                mediaStream = null;
            }
        }

        let lastLiveCheckAt = 0;

        function cleanDictatedText(raw) {
            let text = String(raw || "").replace(/\s+/g, " ").trim();
            if (!text) return "";

            text = text
                .replace(/\bc\s+b\s+i\b/gi, "CBI")
                .replace(/\br\s+b\s+i\b/gi, "RBI")
                .replace(/\bk\s+y\s+c\b/gi, "KYC")
                .replace(/\bo\s+t\s+p\b/gi, "OTP")
                .replace(/\bn\s+c\s+b\b/gi, "NCB")
                .replace(/\bfed\s*e?x\b/gi, "FedEx")
                .replace(/\bdigital\s+a\s+rest\b/gi, "digital arrest")
                .replace(/\baadhaar\s*card\b/gi, "Aadhaar card")
                .replace(/\baadhar\s*card\b/gi, "Aadhaar card");

            return text.charAt(0).toUpperCase() + text.slice(1);
        }

        function appendSpeechWithoutOverlap(existing, nextPiece) {
            const cleanNext = cleanDictatedText(nextPiece);
            if (!cleanNext) return existing;
            if (!existing) return cleanNext;

            const existingWords = existing.split(/\s+/);
            const nextWords = cleanNext.split(/\s+/);
            const maxCheck = Math.min(4, existingWords.length, nextWords.length);

            let overlapLen = 0;
            for (let k = maxCheck; k >= 1; k--) {
                const tail = existingWords.slice(-k).join(" ").toLowerCase();
                const head = nextWords.slice(0, k).join(" ").toLowerCase();
                if (tail === head) {
                    overlapLen = k;
                    break;
                }
            }

            const dedupedNext = nextWords.slice(overlapLen).join(" ");
            if (!dedupedNext) return existing;
            return `${existing} ${dedupedNext}`;
        }

        function runLiveMicCheck(transcriptText, forceImmediate) {
            const cleaned = cleanDictatedText(transcriptText);
            if (cleaned.length < 10) return;

            const now = Date.now();
            if (!forceImmediate && now - lastLiveCheckAt < 350) {
                return;
            }
            lastLiveCheckAt = now;

            const liveResult = analyzeLocally(cleaned);
            if (liveResult.riskScore >= 25) {
                const shouldSpeakLiveAlert =
                    liveResult.riskLevel === "HIGH RISK SCAM" && !liveHighRiskAlerted;
                if (shouldSpeakLiveAlert) {
                    liveHighRiskAlerted = true;
                }
                renderAnalysisResult(
                    liveResult,
                    cleaned,
                    "Instant Live Shield (Listening...)",
                    shouldSpeakLiveAlert
                );
            }
        }

        function createAndStartSpeechRecognition(isRestart) {
            const rec = new SpeechRecognitionAPI();
            rec.lang = speechLangSelect.value || "en-IN";
            rec.continuous = true;
            rec.interimResults = true;
            rec.maxAlternatives = 1;

            let lastFinalIndex = -1;

            rec.onstart = () => {
                micRestartCount = 0;
                fatalMicError = false;
                setMicListeningUI(true);
                showMicStatus(
                    "REC: Microphone is LIVE. Put the phone on speaker near your device. Words appear below automatically.",
                    "error",
                    true
                );
            };

            rec.onresult = (event) => {
                let interim = "";
                let hadNewFinal = false;

                for (let i = event.resultIndex; i < event.results.length; i++) {
                    const resultItem = event.results[i];
                    const transcriptPiece = resultItem[0] ? resultItem[0].transcript : "";
                    if (resultItem.isFinal) {
                        if (i > lastFinalIndex) {
                            lastFinalIndex = i;
                            committedTranscript = appendSpeechWithoutOverlap(
                                committedTranscript,
                                transcriptPiece
                            );
                            hadNewFinal = true;
                        }
                    } else {
                        interim += transcriptPiece;
                    }
                }

                const combined = interim.trim()
                    ? appendSpeechWithoutOverlap(committedTranscript, interim)
                    : committedTranscript;

                scamInputText.value = combined;
                if (typeof scamInputText.scrollHeight === "number") {
                    scamInputText.scrollTop = scamInputText.scrollHeight;
                }

                const wordCount = combined ? combined.split(/\s+/).filter(Boolean).length : 0;
                if (wordCount > 0) {
                    showMicStatus(
                        `REC: Hearing clearly (${wordCount} ${wordCount === 1 ? "word" : "words"} captured)... Keep phone on speaker.`,
                        "error",
                        true
                    );
                }

                // Live scam check runs immediately on finalized phrases AND throttled on interim words
                runLiveMicCheck(combined, hadNewFinal);
            };

            rec.onerror = (event) => {
                const errCode = event && event.error ? event.error : "unknown";

                if (errCode === "no-speech") {
                    showMicStatus(
                        "REC: Listening... No voice heard yet. Keep the phone on speaker near the mic.",
                        "warn",
                        true
                    );
                    return;
                }

                if (errCode === "aborted") {
                    return;
                }

                fatalMicError = true;

                if (errCode === "not-allowed") {
                    showMicStatus(
                        "Microphone permission is blocked. Click the lock/mic icon in your browser address bar, select 'Allow Microphone', and tap Start Listening again.",
                        "error",
                        false
                    );
                    stopMicListening(false, true);
                } else if (errCode === "audio-capture") {
                    showMicStatus(
                        "No working microphone was detected. Check your mic/headset connection and try again.",
                        "error",
                        false
                    );
                    stopMicListening(false, true);
                } else if (errCode === "network" || errCode === "service-not-allowed") {
                    if (hasAiBackend() && navigator.mediaDevices && typeof MediaRecorder !== "undefined") {
                        stopMicListening(false, true);
                        startAudioRecorderFallback();
                        return;
                    }
                    const msg =
                        errCode === "network"
                            ? "Browser speech-to-text could not reach its speech service (privacy browsers like Brave block it). Please use Google Chrome, Edge, or Safari — or paste the text below."
                            : "Browser speech service is disabled. In Google Chrome, allow Microphone; on Mac/iPhone Safari, enable Dictation in System Settings > Keyboard.";
                    showMicStatus(msg, "warn", false);
                    stopMicListening(false, true);
                } else {
                    showMicStatus(
                        `Microphone stopped (${errCode}). Tap Start Listening again or paste the text below.`,
                        "warn",
                        false
                    );
                    stopMicListening(false, true);
                }
            };

            rec.onend = () => {
                if (!isListening || fatalMicError) {
                    return;
                }
                if (micRestartCount >= 10) {
                    stopMicListening(Boolean(scamInputText.value.trim()), false);
                    return;
                }
                micRestartCount += 1;
                clearMicRestartTimer();
                micRestartTimer = setTimeout(() => {
                    if (isListening && !fatalMicError) {
                        try {
                            recognition = createAndStartSpeechRecognition(true);
                        } catch (_err) {
                            stopMicListening(false, true);
                            showMicStatus(
                                "Microphone paused. Tap Start Listening to continue.",
                                "warn",
                                false
                            );
                        }
                    }
                }, 150);
            };

            try {
                rec.start();
            } catch (_err) {
                if (!isRestart) {
                    showMicStatus(
                        "Could not start microphone. Please allow mic access or try Google Chrome.",
                        "error",
                        false
                    );
                    setMicListeningUI(false);
                }
            }

            return rec;
        }

        function startMicListening() {
            hideInputError();
            stopSpeaking();
            clearMicRestartTimer();
            fatalMicError = false;
            micRestartCount = 0;

            if (!SpeechRecognitionAPI) {
                if (hasAiBackend() && navigator.mediaDevices && typeof MediaRecorder !== "undefined") {
                    startAudioRecorderFallback();
                } else {
                    showMicStatus(
                        "Live microphone transcription is not supported in this browser (try Google Chrome, Edge, or Safari — or paste the message below).",
                        "warn",
                        false
                    );
                }
                return;
            }

            liveHighRiskAlerted = false;
            committedTranscript = scamInputText.value.trim();

            micBtnLabel.textContent = "Starting Microphone...";
            showMicStatus(
                "Allow microphone permission if your browser asks at the top...",
                "info",
                false
            );

            isListening = true;
            recognition = createAndStartSpeechRecognition(false);
        }

        function stopMicListening(shouldAnalyze, preserveStatus) {
            clearMicRestartTimer();

            if (isRecordingAudioFallback && mediaRecorder && mediaRecorder.state !== "inactive") {
                try {
                    mediaRecorder.stop();
                } catch (_err) {
                    cleanupMediaStream();
                    isRecordingAudioFallback = false;
                    setMicListeningUI(false);
                }
                return;
            }

            const wasListening = isListening;
            isListening = false;
            setMicListeningUI(false);

            if (recognition) {
                try {
                    recognition.onend = null;
                    recognition.onerror = null;
                    recognition.stop();
                } catch (_err) {
                    // ignore stop errors
                }
                recognition = null;
            }

            if (wasListening) {
                if (!preserveStatus) {
                    showMicStatus("Microphone stopped.", "info", false);
                }
                if (shouldAnalyze && scamInputText.value.trim()) {
                    runFullAnalysis(scamInputText.value.trim());
                }
            }
        }

        micToggleBtn.addEventListener("click", () => {
            if (isListening || isRecordingAudioFallback) {
                stopMicListening(true, false);
            } else {
                startMicListening();
            }
        });

        speechLangSelect.addEventListener("change", () => {
            if (isListening && SpeechRecognitionAPI && !isRecordingAudioFallback) {
                stopMicListening(false, true);
                startMicListening();
            }
        });

        // ---------------------------------------------------------------------------
        // 8. Rule-Based & Weighted Keyword Analyzer (Critical Offline Fallback)
        // ---------------------------------------------------------------------------
        function detectSuspiciousArtifacts(rawText) {
            const found = new Set();
            const text = String(rawText || "");

            const urlMatches = text.match(/\b(?:https?:\/\/|www\.|bit\.ly\/|tinyurl\.com\/)\S+/gi) || [];
            urlMatches.forEach((u) => found.add(`Suspicious Link: ${u}`));

            const apkMatches = text.match(/[\w.-]+\.apk\b/gi) || [];
            apkMatches.forEach((a) => found.add(`Dangerous Android App (.apk): ${a}`));

            const upiMatches =
                text.match(/\b[\w.-]+@(?:ybl|okaxis|okicici|okhdfcbank|oksbi|paytm|upi|axl|ibl)\b/gi) || [];
            upiMatches.forEach((id) => found.add(`Payment UPI ID: ${id}`));

            return Array.from(found).slice(0, 6);
        }

        function analyzeLocally(rawText) {
            const text = rawText.trim();
            const textWithoutSafeNegations = text
                .replace(/\b(?:do\s*not|don'?t|never)\s+share\b[^.!?\n]{0,30}\b(?:o\s*t\s*p|c\s*v\s*v|pin)\b/gi, " ")
                .replace(/(?:किसी\s*को\s*)?(?:ओटीपी|otp|पिन)\s*(?:मत|न)\s*(?:बताएं|बताओ|शेयर\s*करें)/giu, " ");

            const matchedRules = [];
            const matchedPhrases = new Set();
            const categoryScores = {
                digital_arrest: 0,
                fedex_drugs: 0,
                bank_kyc: 0,
            };

            let rawScore = 0;

            for (const rule of SCAM_RULES) {
                const targetText =
                    rule.id === "otp_and_phishing" || rule.id === "otp_ask"
                        ? textWithoutSafeNegations
                        : text;
                let ruleMatched = false;
                for (const regex of rule.patterns) {
                    const match = targetText.match(regex);
                    if (match) {
                        ruleMatched = true;
                        matchedPhrases.add(match[0].trim());
                    }
                }
                if (ruleMatched) {
                    matchedRules.push(rule);
                    rawScore += rule.weight;
                    if (categoryScores[rule.category] !== undefined) {
                        categoryScores[rule.category] += rule.weight;
                    }
                }
            }

            const matchedIds = new Set(matchedRules.map((r) => r.id));

            // Combination amplifiers for multi-stage Indian scam hooks
            if (matchedIds.has("fake_authority") && matchedIds.has("isolation_tactic")) {
                rawScore += 20;
            }
            if (
                matchedIds.has("parcel_drugs_bait") &&
                (matchedIds.has("parcel_mention") || matchedIds.has("fake_authority") || matchedIds.has("identity_bait"))
            ) {
                rawScore += 15;
            }
            if (
                (matchedIds.has("kyc_freeze_panic") || matchedIds.has("kyc_mention")) &&
                (matchedIds.has("artificial_urgency") || matchedIds.has("otp_and_phishing") || matchedIds.has("otp_ask"))
            ) {
                rawScore += 15;
            }
            if (
                (matchedIds.has("otp_ask") || matchedIds.has("otp_mention")) &&
                (matchedIds.has("bank_financial_bait") ||
                    matchedIds.has("kyc_freeze_panic") ||
                    matchedIds.has("kyc_mention") ||
                    matchedIds.has("otp_and_phishing") ||
                    matchedIds.has("money_demand") ||
                    matchedIds.has("fake_authority"))
            ) {
                rawScore += 20;
            }
            if (matchedIds.has("rbi_safe_account") && matchedIds.has("fake_authority")) {
                rawScore += 15;
            }
            if (matchedIds.has("task_investment_scam") && matchedIds.has("money_demand")) {
                rawScore += 15;
            }

            // Genuine Indian Ride / Delivery / Home-Service OTP Check (Rapido, Instamart, Blinkit, Uber, Ola, Amazon, Swiggy, Zomato, Gas, etc.)
            const isGenuineServiceOtp =
                /\b(?:rapido|uber|ola|blusmart|instamart|blinkit|zepto|swiggy|zomato|amazon|flipkart|bigbasket|nykaa|myntra|meesho|delhivery|ekart|xpressbees|shadowfax|porter|urban\s*company|indane|bharat\s*gas|hp\s*gas|jio\s*fiber|airtel|cab|auto|ride|rider|driver|delivery|doorstep|pickup|order(?:\s*id|\s*otp)?|gas\s*cylinder)\b/i.test(
                    text
                ) ||
                /रैपिडो|उबर|ओला|इंस्टामार्ट|ब्लिंकिट|ज़ेप्टो|स्विगी|ज़ोमैटो|अमेज़न|फ्लिपकार्ट|डिलीवरी|राइड|ऑर्डर|पिकअप|सिलेंडर/u.test(
                    text
                );

            const hasAnyRealScamSignal =
                matchedIds.has("otp_and_phishing") ||
                matchedIds.has("kyc_freeze_panic") ||
                matchedIds.has("bank_financial_bait") ||
                matchedIds.has("fake_authority") ||
                matchedIds.has("digital_arrest_explicit") ||
                matchedIds.has("isolation_tactic") ||
                matchedIds.has("rbi_safe_account") ||
                matchedIds.has("parcel_drugs_bait") ||
                matchedIds.has("money_demand") ||
                matchedIds.has("trai_utility_scam") ||
                matchedIds.has("fake_relative_emergency") ||
                matchedIds.has("task_investment_scam") ||
                matchedIds.has("qr_receive_trap");

            if (isGenuineServiceOtp && !hasAnyRealScamSignal) {
                rawScore = Math.min(rawScore, 5);
            }

            // Reduce false alarm for standard legitimate OTP SMSes (e.g., "Your SBI OTP is 123456. Do not share OTP.")
            const hasLegitOtpPattern =
                /\b(?:is\s+your\s+o\s*t\s*p|o\s*t\s*p\s+(?:is|for)\s+|valid\s+for\s+\d+\s*(?:min|minute|minutes)|do\s*not\s+share|don'?t\s+share|never\s+share)\b/i.test(
                    text
                );
            if (
                hasLegitOtpPattern &&
                !matchedIds.has("otp_and_phishing") &&
                !matchedIds.has("otp_ask") &&
                !matchedIds.has("kyc_freeze_panic") &&
                !matchedIds.has("fake_authority") &&
                !matchedIds.has("digital_arrest_explicit") &&
                !matchedIds.has("parcel_drugs_bait") &&
                !matchedIds.has("money_demand")
            ) {
                rawScore = Math.min(rawScore, 5);
            }

            const riskScore = Math.max(0, Math.min(100, Math.round(rawScore)));

            // Compute 3-axis Psychological Manipulation Breakdown (0-100)
            const authorityScore = Math.min(
                100,
                (matchedIds.has("digital_arrest_explicit") ? 55 : 0) +
                (matchedIds.has("fake_authority") ? 45 : 0) +
                (matchedIds.has("trai_utility_scam") ? 45 : 0) +
                (matchedIds.has("fake_relative_emergency") ? 45 : 0) +
                (matchedIds.has("parcel_drugs_bait") ? 35 : 0) +
                (matchedIds.has("kyc_freeze_panic") ? 35 : 0)
            );
            const isolationScore = Math.min(
                100,
                (matchedIds.has("isolation_tactic") ? 85 : 0) +
                (matchedIds.has("digital_arrest_explicit") ? 15 : 0) +
                (matchedIds.has("fake_relative_emergency") ? 30 : 0)
            );
            const urgencyScore = Math.min(
                100,
                (matchedIds.has("artificial_urgency") ? 35 : 0) +
                (matchedIds.has("fear_intimidation") ? 35 : 0) +
                (matchedIds.has("money_demand") ? 40 : 0) +
                (matchedIds.has("rbi_safe_account") ? 50 : 0) +
                (matchedIds.has("otp_and_phishing") ? 40 : 0) +
                (matchedIds.has("qr_receive_trap") ? 45 : 0) +
                (matchedIds.has("task_investment_scam") ? 35 : 0)
            );

            const manipulationScores = {
                authority: authorityScore,
                isolation: isolationScore,
                urgency: urgencyScore,
            };

            const suspiciousArtifacts = detectSuspiciousArtifacts(text);

            // Determine dominant scam type
            let dominantCategory = "general";
            let topCategoryScore = 0;
            for (const [cat, score] of Object.entries(categoryScores)) {
                if (score > topCategoryScore) {
                    topCategoryScore = score;
                    dominantCategory = cat;
                }
            }
            if (
                matchedIds.has("parcel_drugs_bait") &&
                !matchedIds.has("digital_arrest_explicit") &&
                !matchedIds.has("rbi_safe_account")
            ) {
                dominantCategory = "fedex_drugs";
            }

            let riskLevel = "SAFE";
            if (riskScore >= 60) {
                riskLevel = "HIGH RISK SCAM";
            } else if (riskScore >= 25) {
                riskLevel = "SUSPICIOUS";
            }

            const tactics =
                riskLevel === "SAFE"
                    ? ["No Scam Tactics Detected"]
                    : Array.from(new Set(matchedRules.map((r) => r.tactic)));

            const isHindiUi = currentUiLang === "hi";
            const isHindiSpeech =
                isHindiUi ||
                (speechLangSelect && speechLangSelect.value === "hi-IN") ||
                /[\u0900-\u097F]/.test(text);

            let scamType = isHindiUi ? "कोई स्कैम संकेत नहीं मिला" : "No Scam Signals Found";
            let realityCheck = isHindiUi
                ? "इस संदेश में किसी भारतीय स्कैम का कोई पैटर्न नहीं मिला। फिर भी बिना जांचे किसी अनजान व्यक्ति को बैंक OTP, PIN या पैसे न दें।"
                : "No known scam patterns were detected in this message. Still, never share bank OTPs, PINs, or transfer money to strangers without checking directly.";
            let calmSummary = isHindiUi
                ? "यह मैसेज सामान्य लग रहा है और इसमें किसी फोन या ऑनलाइन स्कैम के लक्षण नहीं हैं।"
                : "This text looks normal and does not show the warning signs of an Indian phone or message scam.";
            let hangUpScript = "";
            let aiScammerReply = "";
            let whatToDo = isHindiUi
                ? [
                    "यदि नंबर अनजान है तो पहले व्यक्ति की पहचान की पुष्टि करें।",
                    "अपना बैंक OTP, ATM PIN, CVV या पासवर्ड कभी किसी के साथ साझा न करें।",
                    "अगर फिर भी मन में संदेह हो तो परिवार के किसी सदस्य से बात करके जांच लें।",
                ]
                : [
                    "Verify the sender if you do not recognize the number or contact name.",
                    "Never share your bank OTP, ATM PIN, CVV, or bank password with anyone.",
                    "If something still feels uneasy, call a trusted family member to double-check.",
                ];

            if (riskLevel === "SAFE" && isGenuineServiceOtp && (matchedIds.has("otp_mention") || matchedIds.has("otp_ask"))) {
                scamType = isHindiUi ? "सामान्य राइड / डिलीवरी OTP" : "Genuine Ride / Delivery OTP Check";
                calmSummary = isHindiUi
                    ? "यह Rapido, Uber, Ola, Instamart, Blinkit या Amazon जैसी सामान्य राइड या डिलीवरी OTP की मांग लग रही है। अगर आपने खुद राइड या ऑर्डर बुक किया है तो यह सुरक्षित है।"
                    : "This looks like a normal ride or doorstep delivery OTP request (such as Rapido, Uber, Ola, Instamart, Blinkit, or Amazon). It is safe once you verify the rider or order in your app.";
                realityCheck = isHindiUi
                    ? "राइड या डिलीवरी पार्टनर सिर्फ ट्रिप शुरू करने या ऑर्डर पूरा करने के लिए 4-अंकों का OTP पूछते हैं। लेकिन कभी भी बैंक, UPI या आधार वाला OTP उन्हें न दें।"
                    : "Ride and delivery partners ask for a ride/delivery PIN only to start your trip or complete your order. NEVER share a Bank, UPI, Aadhaar, or Credit Card OTP with anyone.";
                whatToDo = isHindiUi
                    ? [
                        "अपने ऐप (Rapido/Uber/Instamart/Amazon) में चेक करें कि राइडर या डिलीवरी पार्टनर वही है।",
                        "SMS में लिखा देखें कि OTP उसी राइड/डिलीवरी का है, बैंक या UPI का नहीं।",
                        "सिर्फ ऑर्डर मिलने या राइड शुरू करते समय ही 4-अंकों का कोड बताएं।",
                    ]
                    : [
                        "Confirm inside your official app (Rapido, Instamart, Uber, Amazon) that your rider or order is actually arriving.",
                        "Check the SMS text to be sure it says 'delivery/ride OTP' and NOT 'bank/UPI/debit' OTP.",
                        "Share the code only when standing at pickup or receiving your parcel.",
                    ];
            } else if (riskLevel === "SAFE" && matchedIds.has("otp_ask")) {
                scamType = isHindiUi ? "सामान्य OTP जांच (संदिग्ध बैंक संकेत नहीं)" : "OTP Mention (No Bank/Threat Signals)";
                calmSummary = isHindiUi
                    ? "सिर्फ OTP मांगने में कोई बैंक, लिंक या पुलिस धमकी नहीं दिखी। यदि यह आपकी बुक की हुई कैब या डिलीवरी (जैसे Rapido/Instamart) के लिए है तो सुरक्षित है; वरना बैंक/UPI OTP बिल्कुल न दें।"
                    : "No bank, link, KYC, or threat words were detected. Sharing an OTP is normal only for a cab ride or delivery you booked (like Rapido/Instamart) — otherwise do not share it.";
                realityCheck = isHindiUi
                    ? "असली डिलीवरी/राइड OTP सिर्फ आपके ऑर्डर के लिए होते हैं। लेकिन बैंक, पुलिस या KYC के नाम पर कोई भी OTP मांगे तो वह 100% स्कैम है।"
                    : "Only share a delivery/ride OTP when you actually placed the order. Banks, police, and KYC agents NEVER ask for OTPs on a call.";
            }

            if (riskLevel !== "SAFE") {
                if (dominantCategory === "digital_arrest") {
                    scamType = isHindiUi
                        ? "डिजिटल अरेस्ट / नकली पुलिस और CBI स्कैम"
                        : "Digital Arrest / Fake Police & CBI Scam";
                    realityCheck = isHindiUi
                        ? "भारतीय पुलिस, CBI, ED और कोर्ट कभी भी वीडियो कॉल, Skype या WhatsApp पर 'डिजिटल अरेस्ट' नहीं करते और 'RBI सेफ अकाउंट' जैसा कोई खाता नहीं होता।"
                        : "Indian Police, CBI, ED, and Courts NEVER conduct 'Digital Arrest' over video calls, Skype, or WhatsApp, and there is NO such thing as an 'RBI Safe Account' for clearing your name.";
                    calmSummary = isHindiUi
                        ? riskLevel === "HIGH RISK SCAM"
                            ? "तुरंत रुकें! यह एक 'डिजिटल अरेस्ट' डराने वाला स्कैम है जो आपको घबराकर पैसे ठगने के लिए बनाया गया है।"
                            : "इसमें नकली पुलिस/CBI दबाव के संकेत हैं। बिल्कुल न घबराएं और कॉल पर कोई बात न मानें।"
                        : riskLevel === "HIGH RISK SCAM"
                            ? "Stop immediately! This is a classic 'Digital Arrest' intimidation scam designed to panic you and steal your savings."
                            : "This has warning signs of a fake Police/CBI intimidation tactic. Do not panic or obey demands on the call.";
                    hangUpScript = isHindiUi
                        ? "\"मैं अभी यह कॉल काट रहा हूँ और सीधे अपने नज़दीकी पुलिस स्टेशन जाकर जांच करूंगा।\""
                        : "\"I am disconnecting this call right now and will verify directly at my nearest police station.\"";
                    aiScammerReply = isHindiSpeech
                        ? "सावधान। यह कॉल रिकॉर्ड की जा रही है। भारतीय पुलिस या सीबीआई वीडियो कॉल पर कोई डिजिटल अरेस्ट नहीं करती और कोई आरबीआई सेफ अकाउंट नहीं होता। हम अभी कॉल काट रहे हैं और 1930 साइबर क्राइम हेल्पलाइन पर आपकी शिकायत दर्ज कर रहे हैं।"
                        : "Attention caller. This call is being recorded. Indian Police and CBI never conduct digital arrests over video calls and there is no RBI safe account. We are disconnecting now and reporting this number to the 1930 cybercrime helpline.";
                    whatToDo = isHindiUi
                        ? [
                            "तुरंत फोन काट दें — चाहे वे कितना भी डराएं, वीडियो या ऑडियो कॉल पर न रुकें।",
                            "कोई भी पैसा ट्रांसफर न करें और न ही इसे परिवार से छुपाएं।",
                            "तुरंत परिवार को बताएं और 1930 (राष्ट्रीय साइबर हेल्पलाइन) पर कॉल करें।",
                        ]
                        : [
                            "HANG UP THE CALL RIGHT NOW — do not stay on video or audio call, no matter how loudly they threaten you.",
                            "DO NOT TRANSFER ANY MONEY, share bank balances, or keep this secret from your family.",
                            "CALL A FAMILY MEMBER AND DIAL 1930 (National Cybercrime Helpline) immediately.",
                        ];
                } else if (dominantCategory === "fedex_drugs") {
                    scamType = isHindiUi
                        ? "FedEx / कूरियर ड्रग्स और कस्टम स्कैम"
                        : "FedEx / Courier Drugs & Customs Scam";
                    realityCheck = isHindiUi
                        ? "FedEx या DHL जैसी कूरियर कंपनियां कभी भी आपका कॉल पुलिस या नारकोटिक्स (NCB) को ट्रांसफर नहीं करतीं और कस्टम कभी ऑनलाइन पैसे नहीं मांगता।"
                        : "Courier companies like FedEx or DHL NEVER transfer your call directly to Police or Narcotics (NCB) on WhatsApp/Skype, and Customs NEVER asks for online bank transfers to avoid arrest.";
                    calmSummary = isHindiUi
                        ? "यह नकली पार्सल और ड्रग्स का स्कैम है! ठग आपके नाम या आधार का डर दिखाकर 'वेरिफिकेशन' के पैसे वसूलते हैं।"
                        : riskLevel === "HIGH RISK SCAM"
                            ? "This is a fake courier & drugs scam! Scammers use your name or Aadhaar to terrify you into paying fake 'verification' money."
                            : "This looks like a suspicious courier or parcel scam hook. Genuine couriers do not threaten arrest over the phone.";
                    hangUpScript = isHindiUi
                        ? "\"मैंने कोई पार्सल नहीं भेजा है। मैं अभी कॉल काट रहा हूँ और पुलिस स्टेशन में खुद जांच करूंगा।\""
                        : "\"I did not send any parcel. I am disconnecting this call right now and verifying directly with my nearest police station.\"";
                    aiScammerReply = isHindiSpeech
                        ? "सावधान। इस नंबर से कोई पार्सल नहीं भेजा गया है। कूरियर कंपनी कभी भी कॉल पुलिस या नारकोटिक्स को ट्रांसफर नहीं करती। हम अभी कॉल काट रहे हैं और 1930 साइबर क्राइम हेल्पलाइन पर रिपोर्ट कर रहे हैं।"
                        : "Attention caller. No parcel was sent from this number. Courier companies never transfer calls to police or demand verification money. We are disconnecting now and reporting this number to 1930.";
                    whatToDo = isHindiUi
                        ? [
                            "तुरंत कॉल काटें और इस नंबर को ब्लॉक करें।",
                            "कोई जुर्माना या 'वेरिफिकेशन' पैसा न भेजें — किसी अनजान पार्सल से आपकी गिरफ्तारी नहीं हो सकती।",
                            "परिवार को तुरंत बताएं और 1930 या cybercrime.gov.in पर रिपोर्ट करें।",
                        ]
                        : [
                            "DISCONNECT THE CALL IMMEDIATELY and block the caller's number.",
                            "DO NOT PAY ANY FINE, deposit, or 'verification' money — nobody can arrest you for a random parcel.",
                            "TELL YOUR FAMILY RIGHT NOW and report the number at 1930 or cybercrime.gov.in.",
                        ];
                } else if (dominantCategory === "bank_kyc") {
                    scamType = isHindiUi
                        ? "बैंक KYC / खाता फ्रीज और OTP फिशिंग स्कैम"
                        : "Bank KYC / Account Freeze & OTP Phishing";
                    realityCheck = isHindiUi
                        ? "असली भारतीय बैंक (SBI, HDFC, ICICI आदि) कभी भी SMS लिंक पर क्लिक करने, .apk ऐप डाउनलोड करने, स्क्रीन शेयर करने या OTP/PIN बताने को नहीं कहते।"
                        : "Genuine Indian banks (SBI, HDFC, ICICI, Axis, etc.) NEVER ask you to click unknown SMS links, install .apk apps, share your screen, or reveal your OTP/PIN to prevent an account freeze.";
                    calmSummary = isHindiUi
                        ? "खतरा! यह आपके बैंक खाते को हैक करने या OTP चुराने की फिशिंग चाल है।"
                        : riskLevel === "HIGH RISK SCAM"
                            ? "Danger! This is a phishing attempt trying to hijack your bank account or steal your OTP."
                            : "Be very careful — this message uses fake urgency about your bank or KYC to push you into clicking or sharing details.";
                    hangUpScript = isHindiUi
                        ? "\"मैं कभी OTP साझा नहीं करता और न अनजान लिंक खोलता हूँ। मैं सीधे अपनी बैंक शाखा से बात करूंगा।\""
                        : "\"I never share OTPs or click unknown links. I am hanging up now and calling my bank branch directly.\"";
                    aiScammerReply = isHindiSpeech
                        ? "सावधान। हम फोन पर कभी ओटीपी, पिन या केवाईसी की जानकारी नहीं देते। हम सीधे अपनी बैंक शाखा में बात करेंगे और 1930 साइबर क्राइम हेल्पलाइन पर यह नंबर रिपोर्ट कर रहे हैं।"
                        : "Attention caller. We never share OTPs, PINs, or screen access over the phone. We are contacting our official bank branch directly and reporting this number to 1930.";
                    whatToDo = isHindiUi
                        ? [
                            "किसी भी लिंक पर क्लिक न करें, .apk फाइल न डाउनलोड करें और OTP/PIN न बताएं।",
                            "मैसेज बंद करें और अपने डेबिट कार्ड या पासबुक पर लिखे बैंक के असली नंबर पर कॉल करें।",
                            "अगर गलती से OTP या लिंक खोल दिया है, तो तुरंत 1930 पर कॉल करके खाता सुरक्षित कराएं।",
                        ]
                        : [
                            "DO NOT CLICK ANY LINK, do not download any .apk file, and never share any OTP or PIN.",
                            "CLOSE THE MESSAGE AND CALL YOUR BANK'S OFFICIAL NUMBER printed on the back of your debit card or passbook.",
                            "IF YOU ALREADY CLICKED OR SHARED AN OTP, call 1930 immediately to freeze suspicious transfers.",
                        ];
                } else {
                    scamType = isHindiUi
                        ? "संदिग्ध दबाव और आर्थिक धोखाधड़ी"
                        : "Suspicious Financial / Pressure Scam";
                    realityCheck = isHindiUi
                        ? "कोई भी असली सरकारी विभाग या बैंक फोन/WhatsApp पर समय सीमा या डर दिखाकर तुरंत पैसे भेजने का दबाव नहीं डालता।"
                        : "Genuine government agencies and banks never pressure you with artificial deadlines, secrecy, or urgent money transfers over phone calls or WhatsApp.";
                    calmSummary = isHindiUi
                        ? "धोखाधड़ी का उच्च खतरा! कॉलर या मैसेज आपको डराकर जल्दबाज़ी में कदम उठवाना चाहता है।"
                        : riskLevel === "HIGH RISK SCAM"
                            ? "High risk of fraud detected. The caller or message is using pressure tactics to make you act without thinking."
                            : "Some warning signs were found. Pause and verify independently before taking any action.";
                    hangUpScript = isHindiUi
                        ? "\"मैं दबाव में कोई फैसला नहीं लेता। मैं अभी कॉल काटकर परिवार से बात करूंगा।\""
                        : "\"I do not make decisions under pressure. I am disconnecting this call now to check with my family.\"";
                    aiScammerReply = isHindiSpeech
                        ? "सावधान। हम दबाव या जल्दबाजी में कोई पैसा ट्रांसफर नहीं करते। हम अभी कॉल काट रहे हैं और 1930 साइबर क्राइम हेल्पलाइन पर इसकी जांच कर रहे हैं।"
                        : "Attention caller. This call is being recorded and we will not transfer money or share details under pressure. We are disconnecting now and reporting this to 1930.";
                    whatToDo = isHindiUi
                        ? [
                            "रुकें और फोन काट दें — डर या जल्दबाज़ी में कोई आर्थिक फैसला न लें।",
                            "OTP, आधार/पैन फोटो, स्क्रीन शेयर या पैसा किसी को न दें।",
                            "परिवार के किसी सदस्य से पुष्टि करें या धमकी मिलने पर 1930 पर कॉल करें।",
                        ]
                        : [
                            "PAUSE AND HANG UP — never make quick financial decisions under fear or urgency.",
                            "DO NOT SHARE OTPs, Aadhaar/PAN photos, screen access, or send money.",
                            "VERIFY WITH A TRUSTED FAMILY MEMBER or call 1930 if they threatened you.",
                        ];
                }
            }

            const aiHookStage =
                riskLevel === "SAFE"
                    ? isHindiUi
                        ? "सुरक्षित / सामान्य बातचीत"
                        : "Safe / Normal Interaction"
                    : matchedIds.has("money_demand") ||
                      matchedIds.has("rbi_safe_account") ||
                      matchedIds.has("otp_and_phishing") ||
                      matchedIds.has("qr_receive_trap")
                    ? isHindiUi
                        ? "चरण 3: पैसा / OTP वसूली की कोशिश"
                        : "Stage 3: Extraction (Money / OTP Push)"
                    : isHindiUi
                    ? "चरण 2: द हुक (डर और घबराहट पैदा करना)"
                    : "Stage 2: The Hook (Fear & Panic)";

            const confidenceLabel =
                riskScore >= 80 || riskScore <= 10
                    ? isHindiUi
                        ? "अत्यधिक सटीक (Very High)"
                        : "Very High Confidence"
                    : riskScore >= 50
                    ? isHindiUi
                        ? "उच्च विश्वास (High)"
                        : "High Confidence"
                    : isHindiUi
                    ? "मध्यम जांच (Moderate)"
                    : "Moderate Confidence";

            let callerIntent = isHindiUi
                ? "कोई संदिग्ध इरादा नहीं मिला।"
                : "No coercive or fraudulent intent detected.";

            if (riskLevel !== "SAFE") {
                if (matchedIds.has("isolation_tactic") || dominantCategory === "digital_arrest") {
                    callerIntent = isHindiUi
                        ? "कॉलर आपको वीडियो कॉल पर अकेला रखकर नकली पुलिस/CBI के डर से तुरंत पैसे ट्रांसफर कराना चाहता है।"
                        : "Trying to isolate you on a call using fake authority fear and coerce an urgent money transfer.";
                } else if (dominantCategory === "fedex_drugs") {
                    callerIntent = isHindiUi
                        ? "कॉलर नकली ड्रग्स/पार्सल केस का डर दिखाकर 'वेरिफिकेशन' के नाम पर पैसे ऐंठना चाहता है।"
                        : "Using a fabricated parcel/drugs seizure story to scare you into paying fake clearance money.";
                } else if (dominantCategory === "bank_kyc") {
                    callerIntent = isHindiUi
                        ? "संदेश में नकली खाता बंद होने का डर दिखाकर लिंक खोलने, ऐप इंस्टॉल करने या OTP चुराने की कोशिश की जा रही है।"
                        : "Creating fake bank-freeze panic to steal your OTP/PIN or get you to install malicious apps.";
                } else {
                    callerIntent = isHindiUi
                        ? "झूठी जल्दबाज़ी या लालच दिखाकर आपसे पैसे या गोपनीय जानकारी लेने की कोशिश की जा रही है।"
                        : "Using artificial urgency or false promises to pressure you into sending money or personal details.";
                }
            }

            return {
                riskLevel,
                riskScore,
                confidenceLabel,
                aiHookStage,
                callerIntent,
                scamType,
                tactics: isHindiUi && riskLevel === "SAFE" ? ["कोई स्कैम तरीका नहीं मिला"] : tactics,
                manipulationScores,
                suspiciousArtifacts,
                matchedRedFlags: riskLevel === "SAFE" ? [] : Array.from(matchedPhrases),
                realityCheck,
                whatToDo,
                calmSummary,
                hangUpScript,
                aiScammerReply,
            };
        }

        // ---------------------------------------------------------------------------
        // 9. Live Red-Flag Highlighter ("Why This Is a Scam" Box)
        // ---------------------------------------------------------------------------
        function escapeRegExp(str) {
            return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        }

        function findHighlightIntervals(rawText, extraPhrases) {
            const intervals = [];

            // 1) Collect matches from all local Indian scam regex rules
            for (const rule of SCAM_RULES) {
                for (const regex of rule.patterns) {
                    const flags = regex.flags.includes("g") ? regex.flags : `${regex.flags}g`;
                    const globalRegex = new RegExp(regex.source, flags);
                    let match;
                    while ((match = globalRegex.exec(rawText)) !== null) {
                        if (match[0].length === 0) {
                            globalRegex.lastIndex += 1;
                            continue;
                        }
                        intervals.push({
                            start: match.index,
                            end: match.index + match[0].length,
                        });
                    }
                }
            }

            // 2) Also include any exact phrases returned by Gemini AI
            if (Array.isArray(extraPhrases)) {
                for (const phrase of extraPhrases) {
                    const cleaned = String(phrase || "").trim();
                    if (cleaned.length < 3) continue;
                    const phraseRegex = new RegExp(escapeRegExp(cleaned), "gi");
                    let match;
                    while ((match = phraseRegex.exec(rawText)) !== null) {
                        if (match[0].length === 0) {
                            phraseRegex.lastIndex += 1;
                            continue;
                        }
                        intervals.push({
                            start: match.index,
                            end: match.index + match[0].length,
                        });
                    }
                }
            }

            if (intervals.length === 0) return [];

            // Sort and merge overlapping intervals cleanly
            intervals.sort((a, b) => a.start - b.start || b.end - a.end);
            const merged = [intervals[0]];

            for (let i = 1; i < intervals.length; i++) {
                const prev = merged[merged.length - 1];
                const curr = intervals[i];
                if (curr.start <= prev.end) {
                    prev.end = Math.max(prev.end, curr.end);
                } else {
                    merged.push(curr);
                }
            }

            return merged;
        }

        function renderHighlightedTranscript(rawText, result) {
            highlightedTranscriptBox.innerHTML = "";

            const intervals = findHighlightIntervals(rawText, result.matchedRedFlags);

            if (result.riskLevel === "SAFE") {
                whyScamBox.classList.remove("bg-rose-50/70", "border-rose-300");
                whyScamBox.classList.add("bg-emerald-50/70", "border-emerald-300");
                whyScamHeading.textContent = "Checked Message (No Red Flags Found)";
                whyScamHeading.classList.remove("text-rose-950");
                whyScamHeading.classList.add("text-emerald-950");
                redFlagCountBadge.textContent = "0 red flags";
                redFlagCountBadge.className =
                    "text-sm font-bold px-3 py-1 rounded-full bg-emerald-100 text-emerald-900 border border-emerald-300";
                highlightedTranscriptBox.classList.remove("border-rose-200");
                highlightedTranscriptBox.classList.add("border-emerald-200");
                highlightedTranscriptBox.textContent = rawText;
                return;
            }

            whyScamBox.classList.remove("bg-emerald-50/70", "border-emerald-300");
            whyScamBox.classList.add("bg-rose-50/70", "border-rose-300");
            whyScamHeading.textContent = "Why This Is a Scam";
            whyScamHeading.classList.remove("text-emerald-950");
            whyScamHeading.classList.add("text-rose-950");
            highlightedTranscriptBox.classList.remove("border-emerald-200");
            highlightedTranscriptBox.classList.add("border-rose-200");

            redFlagCountBadge.textContent =
                intervals.length === 1
                    ? "1 red flag highlighted"
                    : `${intervals.length} red flags highlighted`;
            redFlagCountBadge.className =
                "text-sm font-bold px-3 py-1 rounded-full bg-red-100 text-red-900 border border-red-300";

            if (intervals.length === 0) {
                highlightedTranscriptBox.textContent = rawText;
                return;
            }

            let cursor = 0;
            for (const seg of intervals) {
                if (seg.start > cursor) {
                    highlightedTranscriptBox.appendChild(
                        document.createTextNode(rawText.slice(cursor, seg.start))
                    );
                }

                const pill = document.createElement("mark");
                pill.className =
                    "inline-block bg-red-100 text-red-900 border-2 border-red-400 font-black px-2 py-0.5 rounded-lg mx-0.5";
                pill.textContent = rawText.slice(seg.start, seg.end);
                highlightedTranscriptBox.appendChild(pill);

                cursor = seg.end;
            }

            if (cursor < rawText.length) {
                highlightedTranscriptBox.appendChild(
                    document.createTextNode(rawText.slice(cursor))
                );
            }
        }

        // ---------------------------------------------------------------------------
        // 10. Vercel Backend Proxy (/api/analyze) + Optional Owner Gemini REST API
        // ---------------------------------------------------------------------------
        async function analyzeViaVercelServer(text, imageObj, audioObj) {
            if (
                typeof window === "undefined" ||
                !window.location ||
                window.location.protocol === "file:"
            ) {
                throw new Error("Server proxy unavailable on file://");
            }

            const controller = new AbortController();
            const timeoutId = setTimeout(() => controller.abort(), 18000);

            try {
                const response = await fetch(SERVER_ANALYZE_ENDPOINT, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    signal: controller.signal,
                    body: JSON.stringify({
                        text: text || "",
                        image: imageObj
                            ? { mimeType: imageObj.mimeType, base64Data: imageObj.base64Data }
                            : null,
                        audio: audioObj
                            ? { mimeType: audioObj.mimeType, base64Data: audioObj.base64Data }
                            : null,
                        language: speechLangSelect ? speechLangSelect.value : "en-IN",
                        uiLanguage: currentUiLang,
                    }),
                });

                if (!response.ok) {
                    throw new Error(`Server proxy HTTP ${response.status}`);
                }

                const parsed = await response.json();
                return normalizeGeminiResult(parsed, text, imageObj);
            } finally {
                clearTimeout(timeoutId);
            }
        }

        async function analyzeWithGemini(text, apiKey, imageObj) {
            const controller = new AbortController();
            const timeoutId = setTimeout(() => controller.abort(), 16000);

            const hasImage = Boolean(imageObj && imageObj.base64Data);
            const hasText = Boolean(text && text.trim().length > 0);
            const isHindiMode = speechLangSelect && speechLangSelect.value === "hi-IN";

            const prompt = `You are CalmShield, a protective AI helping elderly Indian parents and panicked citizens identify scams at "The Hook" stage (Digital Arrest, Fake Mumbai Police/CBI/ED/NCB, FedEx/DHL Parcel Drugs Scam, Bank KYC Freeze, RBI Safe Account, TRAI SIM Deactivation, Electricity/Challan Disconnect, Fake Relative AI Voice-Clone Emergency, Telegram/Task Investment Scam, QR/UPI "Receive Money" Trap, OTP/Screen-Share phishing, fake arrest warrants).

Be careful NOT to flag normal benign messages:
1. Genuine ride/delivery OTP requests (Rapido, Uber, Ola, Swiggy Instamart, Blinkit, Zepto, Amazon, Flipkart, Zomato, gas cylinder) with NO bank/KYC/police threat and NO phishing link/.apk MUST be marked "SAFE" (riskScore 0-15).
2. Official bank SMS notifications ("Your OTP is 123456. Do not share OTP") or normal courier/bank visits with no threats MUST also be marked "SAFE" (0-15).
${hasImage ? "An image (screenshot / notice / message) is attached. Inspect every visual detail in the image carefully for fake police warrants, forged CBI/ED/Mumbai Police letterheads, fake stamps/signatures, phishing URLs/QR codes, courier/drugs claims, or bank KYC freeze scams." : ""}
Analyze the provided ${hasImage && hasText ? "image and text" : hasImage ? "image" : "call transcript or message"} and return ONLY valid JSON with these exact keys:
{
  "riskLevel": "HIGH RISK SCAM" | "SUSPICIOUS" | "SAFE",
  "riskScore": number (0 to 100),
  "confidenceLabel": "Very High Confidence" | "High Confidence" | "Moderate",
  "aiHookStage": "Stage 1: Initial Contact" | "Stage 2: The Hook (Fear & Panic)" | "Stage 3: Extraction (Money / OTP)" | "Safe / Normal Interaction",
  "callerIntent": string (1 clear sentence explaining what the sender/caller is actually trying to get the user to do),
  "scamType": string (concise scam category or "Safe / Normal Message"),
  "tactics": string[] (1 to 5 clear tags such as "Fake Authority", "Fake Warrant / Notice", "Artificial Urgency", "Isolation Tactic", "Fear & Intimidation", "Financial Trap", "Fake KYC Panic", "Data / OTP Harvesting", or "No Scam Tactics Detected"),
  "matchedRedFlags": string[] (exact short suspicious phrases seen in the text or image, empty array if SAFE),
  "extractedSnippet": string (short plain-text summary or key text read from the image/text for evidence logging),
  "calmSummary": string (1-2 calm, reassuring plain-English sentences for an elderly user),
  "hangUpScript": string (one short bold quoted sentence the victim can say before hanging up, e.g. "\\"I am disconnecting this call right now and will verify directly at my nearest police station.\\"", or empty string if SAFE),
  "aiScammerReply": string (2 short, firm, authoritative sentences the AI itself can speak aloud on speakerphone to answer the scammer if the victim freezes, warning that the call is recorded and being reported to 1930; empty string if SAFE. ${isHindiMode ? "Write in clear Hindi (Devanagari)." : "Write in clear Indian English."}),
  "realityCheck": string (1-2 bold factual sentences debunking the specific scam claim, e.g. "Indian Police & CBI NEVER conduct 'Digital Arrest' over video calls or send arrest warrants on WhatsApp."),
  "whatToDo": string[] (exactly 3 short, direct, reassuring action steps in plain language)
}

${hasText ? `Accompanying text:\n"""\n${text}\n"""` : "No extra typed text provided — analyze the attached image."}`;

            const parts = [{ text: prompt }];
            if (hasImage) {
                parts.push({
                    inlineData: {
                        mimeType: imageObj.mimeType || "image/jpeg",
                        data: imageObj.base64Data,
                    },
                });
            }

            try {
                const response = await fetch(
                    `${GEMINI_ENDPOINT}?key=${encodeURIComponent(apiKey)}`,
                    {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        signal: controller.signal,
                        body: JSON.stringify({
                            contents: [{ parts }],
                            generationConfig: {
                                temperature: 0.1,
                                responseMimeType: "application/json",
                            },
                        }),
                    }
                );

                if (!response.ok) {
                    throw new Error(`Gemini HTTP ${response.status}`);
                }

                const data = await response.json();
                const rawContent = data?.candidates?.[0]?.content?.parts?.[0]?.text;
                if (!rawContent) {
                    throw new Error("Empty Gemini response");
                }

                const cleanedJson = rawContent
                    .replace(/^```json\s*/i, "")
                    .replace(/^```\s*/i, "")
                    .replace(/\s*```$/i, "")
                    .trim();

                const parsed = JSON.parse(cleanedJson);
                return normalizeGeminiResult(parsed, text, imageObj);
            } finally {
                clearTimeout(timeoutId);
            }
        }

        function normalizeGeminiResult(parsed, originalText, imageObj) {
            const validLevels = ["HIGH RISK SCAM", "SUSPICIOUS", "SAFE"];
            const hasText = Boolean(originalText && originalText.trim().length > 0);
            const localBackup = hasText
                ? analyzeLocally(originalText)
                : analyzeImageFallback("", imageObj);

            let riskScore = Number(parsed.riskScore);
            if (!Number.isFinite(riskScore)) {
                riskScore = localBackup.riskScore;
            }
            riskScore = Math.max(0, Math.min(100, Math.round(riskScore)));

            let riskLevel = validLevels.includes(parsed.riskLevel)
                ? parsed.riskLevel
                : riskScore >= 60
                    ? "HIGH RISK SCAM"
                    : riskScore >= 25
                        ? "SUSPICIOUS"
                        : "SAFE";

            if (hasText && localBackup.riskScore >= 60 && riskScore < 60) {
                riskScore = localBackup.riskScore;
                riskLevel = "HIGH RISK SCAM";
            }

            const tactics =
                Array.isArray(parsed.tactics) && parsed.tactics.length > 0
                    ? parsed.tactics.map(String).slice(0, 6)
                    : localBackup.tactics;

            const aiRedFlags = Array.isArray(parsed.matchedRedFlags)
                ? parsed.matchedRedFlags.map(String).filter(Boolean)
                : [];
            const matchedRedFlags =
                riskLevel === "SAFE"
                    ? []
                    : Array.from(new Set([...localBackup.matchedRedFlags, ...aiRedFlags])).slice(0, 12);

            const whatToDo =
                Array.isArray(parsed.whatToDo) && parsed.whatToDo.length >= 3
                    ? parsed.whatToDo.map(String).slice(0, 3)
                    : localBackup.whatToDo;

            const manipulationScores = {
                authority: Number.isFinite(Number(parsed?.manipulationScores?.authority))
                    ? Math.max(0, Math.min(100, Math.round(Number(parsed.manipulationScores.authority))))
                    : localBackup.manipulationScores.authority,
                isolation: Number.isFinite(Number(parsed?.manipulationScores?.isolation))
                    ? Math.max(0, Math.min(100, Math.round(Number(parsed.manipulationScores.isolation))))
                    : localBackup.manipulationScores.isolation,
                urgency: Number.isFinite(Number(parsed?.manipulationScores?.urgency))
                    ? Math.max(0, Math.min(100, Math.round(Number(parsed.manipulationScores.urgency))))
                    : localBackup.manipulationScores.urgency,
            };

            const localArtifacts = hasText ? detectSuspiciousArtifacts(originalText) : [];
            const aiArtifacts = Array.isArray(parsed.suspiciousArtifacts)
                ? parsed.suspiciousArtifacts.map(String).filter(Boolean)
                : [];
            const suspiciousArtifacts = Array.from(new Set([...localArtifacts, ...aiArtifacts])).slice(0, 6);

            return {
                riskLevel,
                riskScore,
                confidenceLabel: String(parsed.confidenceLabel || localBackup.confidenceLabel),
                aiHookStage: String(parsed.aiHookStage || localBackup.aiHookStage),
                callerIntent: String(parsed.callerIntent || localBackup.callerIntent),
                scamType: String(parsed.scamType || localBackup.scamType),
                tactics,
                manipulationScores,
                suspiciousArtifacts,
                matchedRedFlags,
                extractedSnippet: parsed.extractedSnippet ? String(parsed.extractedSnippet) : "",
                calmSummary: String(parsed.calmSummary || localBackup.calmSummary),
                hangUpScript:
                    riskLevel === "SAFE"
                        ? ""
                        : String(parsed.hangUpScript || localBackup.hangUpScript),
                aiScammerReply:
                    riskLevel === "SAFE"
                        ? ""
                        : String(parsed.aiScammerReply || localBackup.aiScammerReply),
                realityCheck: String(parsed.realityCheck || localBackup.realityCheck),
                whatToDo,
            };
        }

        function analyzeImageFallback(text, imageObj, geminiFailed) {
            const trimmed = (text || "").trim();
            const textResult = trimmed ? analyzeLocally(trimmed) : null;

            if (textResult && textResult.riskScore >= 60) {
                return textResult;
            }

            const fileName = imageObj && imageObj.fileName ? imageObj.fileName : "Uploaded image";
            const reminderPrefix = geminiFailed
                ? "Automatic screenshot reading could not complete right now, so offline safety rules are shown."
                : "Screenshot attached. For extra safety, never trust police warrants, CBI notices, or bank freeze alerts sent as images on WhatsApp.";

            const combinedFlags = textResult ? textResult.matchedRedFlags : [];
            const combinedTactics =
                textResult && textResult.riskScore >= 25
                    ? Array.from(new Set(["Unverified Screenshot / Notice", ...textResult.tactics]))
                    : ["Unverified Screenshot / Notice", "Possible Fake Authority"];

            return {
                riskLevel: "SUSPICIOUS",
                riskScore: textResult ? Math.max(55, textResult.riskScore) : 55,
                scamType: "Screenshot / Notice Verification Needed",
                tactics: combinedTactics,
                manipulationScores: textResult
                    ? textResult.manipulationScores
                    : { authority: 60, isolation: 20, urgency: 50 },
                suspiciousArtifacts: textResult ? textResult.suspiciousArtifacts : [],
                matchedRedFlags: combinedFlags,
                calmSummary: `${reminderPrefix} Treat any arrest warrant, CBI/ED/Court letter, or bank KYC screenshot received on WhatsApp/SMS with extreme caution (${fileName}).`,
                hangUpScript:
                    "\"I never act on warrants or notices sent over WhatsApp. I will verify this directly at my nearest police station or official bank branch.\"",
                aiScammerReply:
                    "Attention caller. We never act on warrants or notices sent on WhatsApp. We are verifying this directly with our local police station and reporting this number to 1930.",
                realityCheck:
                    "Official Indian Police, CBI, ED, and Courts NEVER send arrest warrants, FIRs, or 'Digital Arrest' notices on WhatsApp, and never ask you to transfer money online.",
                whatToDo: [
                    "DO NOT PAY MONEY, scan any QR code, or call phone numbers printed inside the screenshot.",
                    "SHOW THE SCREENSHOT TO A TRUSTED FAMILY MEMBER or paste any text from the message into the box above for instant checking.",
                    "VERIFY DIRECTLY at your nearest police station or bank branch, or dial 1930 if someone is threatening you.",
                ],
            };
        }

        // ---------------------------------------------------------------------------
        // 11. Analysis Orchestration
        // ---------------------------------------------------------------------------
        async function runFullAnalysis(text) {
            const trimmed = (text || "").trim();
            const imageSnapshot = uploadedImage ? { ...uploadedImage } : null;

            if (!trimmed && !imageSnapshot) {
                showInputError(
                    "Please speak into the microphone, paste a message, upload a screenshot, or click a demo button first."
                );
                return;
            }

            hideInputError();
            stopSpeaking();

            const currentId = ++activeAnalysisId;
            const apiKey = getStoredApiKey();

            setAnalyzingState(true, Boolean(imageSnapshot));

            const displayTranscript = trimmed
                ? trimmed
                : `[Uploaded Screenshot / Notice: ${imageSnapshot.fileName}]`;

            try {
                // 1) Try Vercel serverless Gemini proxy first (uses GEMINI_API_KEY env var safely on server)
                let triedAiFailed = false;
                try {
                    const serverResult = await analyzeViaVercelServer(trimmed, imageSnapshot, null);
                    if (currentId !== activeAnalysisId) return;
                    const finalDisplayText =
                        trimmed ||
                        (serverResult.extractedSnippet
                            ? `[Screenshot: ${imageSnapshot.fileName}] ${serverResult.extractedSnippet}`
                            : displayTranscript);
                    renderAnalysisResult(
                        serverResult,
                        finalDisplayText,
                        imageSnapshot
                            ? "CalmShield AI Vision (Gemini 2.5 Flash)"
                            : "CalmShield AI (Gemini 2.5 Flash)",
                        serverResult.riskLevel === "HIGH RISK SCAM",
                        imageSnapshot
                    );
                    saveCheckToHistory(serverResult, finalDisplayText);
                    scrollToResult();
                    return;
                } catch (_serverErr) {
                    // Silently fall through to owner localStorage key or offline engine
                }

                // 2) Try optional owner localStorage Gemini key if set
                if (apiKey) {
                    try {
                        const aiResult = await analyzeWithGemini(trimmed, apiKey, imageSnapshot);
                        if (currentId !== activeAnalysisId) return;
                        const finalDisplayText =
                            trimmed ||
                            (aiResult.extractedSnippet
                                ? `[Screenshot: ${imageSnapshot.fileName}] ${aiResult.extractedSnippet}`
                                : displayTranscript);
                        renderAnalysisResult(
                            aiResult,
                            finalDisplayText,
                            imageSnapshot
                                ? "Gemini 2.5 Flash Vision + Local Shield"
                                : "Gemini 2.5 Flash + Local Shield",
                            aiResult.riskLevel === "HIGH RISK SCAM",
                            imageSnapshot
                        );
                        saveCheckToHistory(aiResult, finalDisplayText);
                        scrollToResult();
                        return;
                    } catch (err) {
                        triedAiFailed = true;
                        console.warn("CalmShield Gemini API fallback triggered:", err);
                        if (currentId !== activeAnalysisId) return;
                    }
                }

                // 3) Instant Offline Shield fallback
                const localResult = imageSnapshot
                    ? analyzeImageFallback(trimmed, imageSnapshot, triedAiFailed)
                    : analyzeLocally(trimmed);
                if (currentId !== activeAnalysisId) return;
                renderAnalysisResult(
                    localResult,
                    displayTranscript,
                    triedAiFailed
                        ? "Instant Offline Shield (Gemini unavailable — fallback active)"
                        : imageSnapshot
                            ? "Instant Offline Verification Guide"
                            : "Instant Offline Shield (Local Analyzer)",
                    localResult.riskLevel === "HIGH RISK SCAM",
                    imageSnapshot
                );
                saveCheckToHistory(localResult, displayTranscript);
                scrollToResult();
            } finally {
                if (currentId === activeAnalysisId) {
                    setAnalyzingState(false, false);
                }
            }
        }

        function setAnalyzingState(loading, hasImage) {
            analyzeBtn.disabled = loading;
            if (loading) {
                analyzeBtn.classList.add("opacity-75", "cursor-wait");
                analyzeBtnText.textContent = hasImage
                    ? "Scanning Screenshot & Message..."
                    : "Checking for Scam Tactics...";
            } else {
                analyzeBtn.classList.remove("opacity-75", "cursor-wait");
                analyzeBtnText.textContent = "Check If This Is a Scam";
            }
        }

        async function runAudioAnalysisWithGemini(base64Audio, mimeType) {
            const apiKey = getStoredApiKey();
            const currentId = ++activeAnalysisId;
            setAnalyzingState(true, false);
            showMicStatus("Transcribing recorded call audio...", "info", false);

            try {
                // 1) Try Vercel backend proxy first
                try {
                    const serverAudioResult = await analyzeViaVercelServer("", null, {
                        base64Data: base64Audio,
                        mimeType,
                    });
                    if (currentId !== activeAnalysisId) return;
                    const transcriptText = String(serverAudioResult.extractedSnippet || "").trim();
                    if (transcriptText) {
                        scamInputText.value = transcriptText;
                        committedTranscript = transcriptText;
                    }
                    showMicStatus("Voice recording checked.", "info", false);
                    renderAnalysisResult(
                        serverAudioResult,
                        transcriptText || "[Recorded Call Audio]",
                        "CalmShield AI Audio (Gemini 2.5 Flash)",
                        serverAudioResult.riskLevel === "HIGH RISK SCAM"
                    );
                    saveCheckToHistory(serverAudioResult, transcriptText || "[Recorded Call Audio]");
                    scrollToResult();
                    return;
                } catch (_serverErr) {
                    // fall through to optional owner localStorage key
                }

                if (!apiKey) {
                    showMicStatus(
                        "Could not transcribe audio clip automatically. Please use Google Chrome live mic or paste the message below.",
                        "warn",
                        false
                    );
                    return;
                }

                const controller = new AbortController();
                const timeoutId = setTimeout(() => controller.abort(), 20000);

                const prompt = `You are CalmShield, a protective AI helping elderly Indian parents identify scams. Listen to this recorded phone call audio, transcribe what the speaker said in extractedSnippet, and return ONLY valid JSON with:
{
  "riskLevel": "HIGH RISK SCAM" | "SUSPICIOUS" | "SAFE",
  "riskScore": number (0 to 100),
  "scamType": string,
  "tactics": string[],
  "matchedRedFlags": string[],
  "extractedSnippet": string (full clear transcript of the audio),
  "calmSummary": string,
  "hangUpScript": string,
  "aiScammerReply": string,
  "realityCheck": string,
  "whatToDo": string[] (3 items)
}`;

                try {
                    const response = await fetch(
                        `${GEMINI_ENDPOINT}?key=${encodeURIComponent(apiKey)}`,
                        {
                            method: "POST",
                            headers: { "Content-Type": "application/json" },
                            signal: controller.signal,
                            body: JSON.stringify({
                                contents: [
                                    {
                                        parts: [
                                            { text: prompt },
                                            {
                                                inlineData: {
                                                    mimeType: mimeType.split(";")[0] || "audio/webm",
                                                    data: base64Audio,
                                                },
                                            },
                                        ],
                                    },
                                ],
                                generationConfig: {
                                    temperature: 0.1,
                                    responseMimeType: "application/json",
                                },
                            }),
                        }
                    );

                    if (!response.ok) {
                        throw new Error(`Gemini Audio HTTP ${response.status}`);
                    }

                    const data = await response.json();
                    const rawContent = data?.candidates?.[0]?.content?.parts?.[0]?.text;
                    if (!rawContent) {
                        throw new Error("Empty Gemini audio response");
                    }

                    const cleanedJson = rawContent
                        .replace(/^```json\s*/i, "")
                        .replace(/^```\s*/i, "")
                        .replace(/\s*```$/i, "")
                        .trim();

                    const parsed = JSON.parse(cleanedJson);
                    const transcriptText = String(parsed.extractedSnippet || "").trim();
                    const normalized = normalizeGeminiResult(parsed, transcriptText);
                    if (currentId !== activeAnalysisId) return;

                    if (transcriptText) {
                        scamInputText.value = transcriptText;
                        committedTranscript = transcriptText;
                    }

                    showMicStatus("Voice recording checked.", "info", false);
                    renderAnalysisResult(
                        normalized,
                        transcriptText || "[Recorded Call Audio]",
                        "Gemini 2.5 Flash Audio + Local Shield",
                        normalized.riskLevel === "HIGH RISK SCAM"
                    );
                    saveCheckToHistory(normalized, transcriptText || "[Recorded Call Audio]");
                    scrollToResult();
                } finally {
                    clearTimeout(timeoutId);
                }
            } catch (_err) {
                showMicStatus(
                    "Could not transcribe audio clip. Please try Google Chrome live mic or paste the message below.",
                    "warn",
                    false
                );
            } finally {
                if (currentId === activeAnalysisId) {
                    setAnalyzingState(false, false);
                }
            }
        }

        function showInputError(msg) {
            inputErrorMsg.textContent = msg;
            inputErrorMsg.classList.remove("hidden");
        }

        function hideInputError() {
            inputErrorMsg.classList.add("hidden");
            inputErrorMsg.textContent = "";
        }

        function scrollToResult() {
            resultSection.scrollIntoView({ behavior: "smooth", block: "start" });
        }

        // ---------------------------------------------------------------------------
        // 12. Render Anti-Panic Output Card
        // ---------------------------------------------------------------------------
        function renderAnalysisResult(result, rawText, engineLabel, autoSpeakHighRisk, imageSnapshot) {
            resultSection.classList.remove("hidden");

            resultSection.classList.remove(
                "border-red-600",
                "border-amber-500",
                "border-emerald-600"
            );
            riskBanner.classList.remove("bg-red-700", "bg-amber-600", "bg-emerald-700");

            let badgeClasses = "bg-slate-200 text-slate-900 border-slate-300";

            if (result.riskLevel === "HIGH RISK SCAM") {
                resultSection.classList.add("border-red-600");
                riskBanner.classList.add("bg-red-700");
                badgeClasses = "bg-red-100 text-red-900 border-red-400";
            } else if (result.riskLevel === "SUSPICIOUS") {
                resultSection.classList.add("border-amber-500");
                riskBanner.classList.add("bg-amber-600");
                badgeClasses = "bg-amber-100 text-amber-950 border-amber-400";
            } else {
                resultSection.classList.add("border-emerald-600");
                riskBanner.classList.add("bg-emerald-700");
                badgeClasses = "bg-emerald-100 text-emerald-950 border-emerald-400";
            }

            scamCategoryLabel.textContent = result.scamType;
            riskVerdictTitle.textContent = result.riskLevel;
            riskScoreValue.textContent = `${result.riskScore}%`;
            riskMeterBar.style.width = `${result.riskScore}%`;
            if (riskGaugeCircle) {
                const circumference = 163.36;
                riskGaugeCircle.style.strokeDashoffset = String(
                    circumference - (circumference * result.riskScore) / 100
                );
            }
            engineBadge.textContent = `Engine: ${engineLabel}`;

            calmSummaryText.textContent = result.calmSummary;
            realityCheckText.textContent = result.realityCheck;

            if (aiIntentBox && result.riskLevel !== "SAFE" && result.callerIntent) {
                aiIntentBox.classList.remove("hidden");
                aiHookStageBadge.textContent = result.aiHookStage || "Stage 2: The Hook";
                confidenceBadge.textContent = result.confidenceLabel || "High Confidence";
                callerIntentText.textContent = result.callerIntent;
            } else if (aiIntentBox) {
                aiIntentBox.classList.add("hidden");
            }

            // 1) Live Red-Flag Highlighter ("Why This Is a Scam")
            renderHighlightedTranscript(rawText, result);

            // 1B) Psychological Manipulation Breakdown (3 Visual Meters)
            const scores = result.manipulationScores || { authority: 0, isolation: 0, urgency: 0 };
            if (result.riskLevel !== "SAFE") {
                manipulationBox.classList.remove("hidden");
                authScoreLabel.textContent = `${scores.authority}%`;
                isoScoreLabel.textContent = `${scores.isolation}%`;
                urgScoreLabel.textContent = `${scores.urgency}%`;
                authMeterBar.style.width = `${scores.authority}%`;
                isoMeterBar.style.width = `${scores.isolation}%`;
                urgMeterBar.style.width = `${scores.urgency}%`;
            } else {
                manipulationBox.classList.add("hidden");
            }

            // 1C) Link / APK / UPI Trap Detector
            const artifacts = Array.isArray(result.suspiciousArtifacts)
                ? result.suspiciousArtifacts
                : [];
            artifactAlertList.innerHTML = "";
            if (result.riskLevel !== "SAFE" && artifacts.length > 0) {
                artifactAlertBox.classList.remove("hidden");
                artifacts.forEach((item) => {
                    const li = document.createElement("li");
                    li.textContent = item;
                    artifactAlertList.appendChild(li);
                });
            } else {
                artifactAlertBox.classList.add("hidden");
            }

            // 2) Scam Tactics Badges
            tacticsBadgesContainer.innerHTML = "";
            result.tactics.forEach((tactic) => {
                const span = document.createElement("span");
                span.className = `inline-flex items-center px-4 py-2 rounded-full text-base font-extrabold border-2 ${badgeClasses}`;
                span.textContent = tactic;
                tacticsBadgesContainer.appendChild(span);
            });

            // Matched Red Flag summary list
            if (result.matchedRedFlags && result.matchedRedFlags.length > 0) {
                matchedPhrasesContainer.classList.remove("hidden");
                matchedPhrasesContainer.innerHTML = "";
                const label = document.createElement("strong");
                label.textContent = "Red-flag words spotted: ";
                matchedPhrasesContainer.appendChild(label);
                const listText = document.createTextNode(
                    result.matchedRedFlags.map((p) => `"${p}"`).join(", ")
                );
                matchedPhrasesContainer.appendChild(listText);
            } else {
                matchedPhrasesContainer.classList.add("hidden");
                matchedPhrasesContainer.textContent = "";
            }

            // 3) "Say This & Hang Up" Script Box + Hands-Free AI Speaker Defense
            currentAiScammerReply = result.aiScammerReply || "";
            if (result.riskLevel !== "SAFE" && result.hangUpScript) {
                hangUpScriptBox.classList.remove("hidden");
                hangUpScriptText.textContent = result.hangUpScript;
                if (currentAiScammerReply) {
                    aiSpeakBackBtn.classList.remove("hidden");
                    aiReplyStatusText.classList.remove("hidden");
                    aiReplyStatusText.textContent = `AI Ready to Answer Scammer: "${currentAiScammerReply}"`;
                } else {
                    aiSpeakBackBtn.classList.add("hidden");
                    aiReplyStatusText.classList.add("hidden");
                }
            } else {
                hangUpScriptBox.classList.add("hidden");
                hangUpScriptText.textContent = "";
                aiReplyStatusText.classList.add("hidden");
                aiReplyStatusText.textContent = "";
            }

            // 4) 3-Step "What To Do RIGHT NOW" Interactive Checklist
            actionChecklist.innerHTML = "";
            result.whatToDo.slice(0, 3).forEach((stepText, index) => {
                const li = document.createElement("li");
                li.setAttribute("role", "button");
                li.setAttribute("aria-pressed", "false");
                li.className =
                    "flex items-start gap-3.5 bg-white p-3.5 rounded-xl border-2 border-slate-200 hover:border-blue-400 shadow-sm cursor-pointer transition select-none";

                const numBadge = document.createElement("span");
                numBadge.className =
                    "w-9 h-9 rounded-full bg-slate-900 text-white font-black text-lg flex items-center justify-center shrink-0 mt-0.5 transition";
                numBadge.textContent = String(index + 1);

                const textSpan = document.createElement("span");
                textSpan.className =
                    "text-lg sm:text-xl font-bold text-slate-900 leading-snug";
                textSpan.textContent = stepText;

                let checked = false;
                li.addEventListener("click", () => {
                    checked = !checked;
                    li.setAttribute("aria-pressed", String(checked));
                    if (checked) {
                        li.classList.remove("bg-white", "border-slate-200");
                        li.classList.add("bg-emerald-50", "border-emerald-400");
                        numBadge.classList.remove("bg-slate-900");
                        numBadge.classList.add("bg-emerald-700");
                        numBadge.textContent = "✓";
                    } else {
                        li.classList.remove("bg-emerald-50", "border-emerald-400");
                        li.classList.add("bg-white", "border-slate-200");
                        numBadge.classList.remove("bg-emerald-700");
                        numBadge.classList.add("bg-slate-900");
                        numBadge.textContent = String(index + 1);
                    }
                });

                li.appendChild(numBadge);
                li.appendChild(textSpan);
                actionChecklist.appendChild(li);
            });

            // 5) Update WhatsApp Emergency Alert Link (direct to Family Guardian if saved), Call Family & Copy Evidence Report
            const guardianPhone = getGuardianPhone();
            const safeWord = getFamilySafeWord();

            if (result.riskLevel !== "SAFE") {
                safeWordTipBox.classList.remove("hidden");
                if (safeWord) {
                    safeWordTipBox.textContent =
                        currentUiLang === "hi"
                            ? `AI वॉइस-क्लोन सुरक्षा: यदि कोई परिजन या अधिकारी बनकर कॉल करे, तो उनसे अपना गुप्त Safe-Word ("${safeWord}") पूछें।`
                            : `AI Voice-Clone Defense: Even if a voice sounds like your child or an officer, demand your Family Safe-Word ("${safeWord}") before trusting them.`;
                } else {
                    safeWordTipBox.textContent =
                        currentUiLang === "hi"
                            ? "AI वॉइस-क्लोन सुरक्षा: स्कैमर AI से अपनों की आवाज़ की नकल कर सकते हैं। ऊपर Family Safe-Word सेट करें और किसी भी कॉल पर वही पूछें।"
                            : "AI Voice-Clone Defense: Scammers can clone voices with AI. Set a Family Safe-Word above and ask for it before trusting any urgent call.";
                }
            } else {
                safeWordTipBox.classList.add("hidden");
                safeWordTipBox.textContent = "";
            }

            const waMessage =
                result.riskLevel === "SAFE"
                    ? `Hi, I checked a message on CalmShield and it looks safe (${result.riskScore}% risk), just letting you know.`
                    : `URGENT HELP: I just received a suspicious call/message! CalmShield flagged it as ${result.riskLevel} (${result.riskScore}% risk — ${result.scamType}). Please call me right now before I take any action.`;
            whatsappAlertBtn.href = guardianPhone
                ? `https://wa.me/91${guardianPhone}?text=${encodeURIComponent(waMessage)}`
                : `https://wa.me/?text=${encodeURIComponent(waMessage)}`;

            if (guardianPhone && result.riskLevel !== "SAFE") {
                callFamilyBtn.classList.remove("hidden");
                callFamilyBtn.href = `tel:+91${guardianPhone}`;
                callFamilyLabel.textContent =
                    currentUiLang === "hi"
                        ? `परिवार को कॉल करें (+91 ${guardianPhone})`
                        : `Call Trusted Family (+91 ${guardianPhone})`;
            } else {
                callFamilyBtn.classList.add("hidden");
                callFamilyBtn.href = "tel:";
            }

            if (result.riskLevel !== "SAFE") {
                copyReportBtn.classList.remove("hidden");
                if (downloadReportBtn) downloadReportBtn.classList.remove("hidden");
                lastRenderedEvidence = {
                    timestamp: new Date(),
                    riskLevel: result.riskLevel,
                    riskScore: result.riskScore,
                    scamType: result.scamType,
                    tactics: result.tactics || [],
                    matchedRedFlags: result.matchedRedFlags || [],
                    fullText: rawText,
                    imageName: imageSnapshot && imageSnapshot.fileName ? imageSnapshot.fileName : "",
                };
            } else {
                copyReportBtn.classList.add("hidden");
                if (downloadReportBtn) downloadReportBtn.classList.add("hidden");
                lastRenderedEvidence = null;
            }

            currentStepsSpokenText =
                currentUiLang === "hi"
                    ? `${result.scamType}। जोखिम स्कोर ${result.riskScore} प्रतिशत। ${result.calmSummary} असली सच: ${result.realityCheck} अभी क्या करें: पहला कदम, ${result.whatToDo[0] || ""}। दूसरा कदम, ${result.whatToDo[1] || ""}। तीसरा कदम, ${result.whatToDo[2] || ""}।`
                    : `${result.riskLevel}. Risk score ${result.riskScore} percent. ${result.calmSummary} Reality check: ${result.realityCheck} What to do right now: Step 1, ${result.whatToDo[0] || ""}. Step 2, ${result.whatToDo[1] || ""}. Step 3, ${result.whatToDo[2] || ""}.`;

            updateVoiceButtonLabels();

            if (autoSpeakHighRisk && result.riskLevel === "HIGH RISK SCAM") {
                pendingAutoScammerReply = Boolean(
                    autoReplyToggle && autoReplyToggle.checked && currentAiScammerReply
                );
                speakText(currentVoiceAlertText, "alert", alertLang);
            } else {
                pendingAutoScammerReply = false;
            }
        }

        // ---------------------------------------------------------------------------
        // 13. Calm Voice Alert, Hands-Free Scammer Reply & Text-to-Speech
        // ---------------------------------------------------------------------------
        function updateVoiceButtonLabels() {
            if (activeSpeechMode === "alert") {
                voiceAlertBtnLabel.textContent = "Mute Voice Alert";
                speakResultLabel.textContent = "Read 3 Steps Aloud";
                aiSpeakBackLabel.textContent = "If You Freeze — Let AI Answer the Scammer";
            } else if (activeSpeechMode === "steps") {
                voiceAlertBtnLabel.textContent = "Mute / Replay Voice Alert";
                speakResultLabel.textContent = "Mute 3 Steps";
                aiSpeakBackLabel.textContent = "If You Freeze — Let AI Answer the Scammer";
            } else if (activeSpeechMode === "scammer_reply") {
                voiceAlertBtnLabel.textContent = "Mute / Replay Voice Alert";
                speakResultLabel.textContent = "Read 3 Steps Aloud";
                aiSpeakBackLabel.textContent = "AI Speaking to Scammer... Tap to Stop";
            } else {
                voiceAlertBtnLabel.textContent = "Mute / Replay Voice Alert";
                speakResultLabel.textContent = "Read 3 Steps Aloud";
                aiSpeakBackLabel.textContent = "If You Freeze — Let AI Answer the Scammer";
            }
        }

        function stopSpeaking() {
            pendingAutoScammerReply = false;
            if ("speechSynthesis" in window) {
                window.speechSynthesis.cancel();
            }
            activeSpeechMode = null;
            updateVoiceButtonLabels();
        }

        function speakAiReplyToScammer() {
            if (!currentAiScammerReply) return;
            // Pause live mic so it doesn't transcribe the AI's own voice from the speaker
            if (isListening) {
                stopMicListening(false, true);
                showMicStatus("AI is speaking back to the scammer on speaker...", "info", false);
            }
            if (aiReplyStatusText) {
                aiReplyStatusText.classList.remove("hidden");
                aiReplyStatusText.textContent = `Speaking to Scammer Now: "${currentAiScammerReply}"`;
            }
            const replyLang = /[\u0900-\u097F]/.test(currentAiScammerReply) ? "hi-IN" : "en-IN";
            speakText(currentAiScammerReply, "scammer_reply", replyLang);
        }

        function speakText(text, mode, langOverride) {
            if (!("speechSynthesis" in window) || !text) {
                return;
            }

            window.speechSynthesis.cancel();
            const utterance = new SpeechSynthesisUtterance(text);
            utterance.lang = langOverride || (currentUiLang === "hi" ? "hi-IN" : "en-IN");
            utterance.rate = mode === "scammer_reply" ? 0.96 : 0.92;
            utterance.pitch = 1.0;

            utterance.onend = () => {
                const shouldChainReply = mode === "alert" && pendingAutoScammerReply;
                pendingAutoScammerReply = false;
                if (activeSpeechMode === mode) {
                    activeSpeechMode = null;
                    updateVoiceButtonLabels();
                }
                if (shouldChainReply) {
                    speakAiReplyToScammer();
                }
            };
            utterance.onerror = () => {
                pendingAutoScammerReply = false;
                activeSpeechMode = null;
                updateVoiceButtonLabels();
            };

            activeSpeechMode = mode;
            updateVoiceButtonLabels();
            window.speechSynthesis.speak(utterance);
        }

        voiceAlertBtn.addEventListener("click", () => {
            if (activeSpeechMode === "alert") {
                stopSpeaking();
            } else {
                pendingAutoScammerReply = false;
                speakText(currentVoiceAlertText, "alert");
            }
        });

        speakResultBtn.addEventListener("click", () => {
            if (activeSpeechMode === "steps") {
                stopSpeaking();
            } else {
                pendingAutoScammerReply = false;
                speakText(currentStepsSpokenText, "steps");
            }
        });

        aiSpeakBackBtn.addEventListener("click", () => {
            if (activeSpeechMode === "scammer_reply") {
                stopSpeaking();
            } else {
                pendingAutoScammerReply = false;
                speakAiReplyToScammer();
            }
        });

        // ---------------------------------------------------------------------------
        // 14. Multimodal Screenshot Upload & Preview
        // ---------------------------------------------------------------------------
        function clearUploadedImage() {
            uploadedImage = null;
            imageUploadInput.value = "";
            imagePreviewThumb.src = "";
            imageFileName.textContent = "";
            imagePreviewBox.classList.add("hidden");
        }

        imageUploadInput.addEventListener("change", (event) => {
            const file = event.target && event.target.files ? event.target.files[0] : null;
            if (!file) return;

            if (!file.type || !file.type.startsWith("image/")) {
                showInputError("Please upload a valid image file (PNG, JPG, WebP, etc.).");
                clearUploadedImage();
                return;
            }

            hideInputError();
            const reader = new FileReader();
            reader.onload = () => {
                const dataUrl = String(reader.result || "");
                const commaIdx = dataUrl.indexOf(",");
                const base64Data = commaIdx !== -1 ? dataUrl.slice(commaIdx + 1) : "";

                uploadedImage = {
                    base64Data,
                    mimeType: file.type || "image/jpeg",
                    dataUrl,
                    fileName: file.name || "screenshot.png",
                };

                imagePreviewThumb.src = dataUrl;
                imageFileName.textContent = uploadedImage.fileName;
                imagePreviewBox.classList.remove("hidden");

                if (isListening) {
                    stopMicListening(false);
                }
                runFullAnalysis(scamInputText.value);
            };
            reader.onerror = () => {
                showInputError("Could not read the uploaded image. Please try another screenshot.");
                clearUploadedImage();
            };
            reader.readAsDataURL(file);
        });

        removeImageBtn.addEventListener("click", () => {
            clearUploadedImage();
        });

        // ---------------------------------------------------------------------------
        // 15. 1-Click Cybercrime Evidence Report Generator & Toast
        // ---------------------------------------------------------------------------
        function showToast(message) {
            toastNotification.textContent = message;
            toastNotification.classList.remove("hidden");
            if (toastTimer) {
                clearTimeout(toastTimer);
            }
            toastTimer = setTimeout(() => {
                toastNotification.classList.add("hidden");
            }, 3500);
        }

        async function copyToClipboard(text) {
            if (navigator.clipboard && navigator.clipboard.writeText) {
                try {
                    await navigator.clipboard.writeText(text);
                    return true;
                } catch (_err) {
                    // fallback below
                }
            }
            try {
                const tempArea = document.createElement("textarea");
                tempArea.value = text;
                tempArea.setAttribute("readonly", "");
                tempArea.style.position = "fixed";
                tempArea.style.opacity = "0";
                document.body.appendChild(tempArea);
                tempArea.select();
                const copied = document.execCommand("copy");
                document.body.removeChild(tempArea);
                return copied;
            } catch (_err) {
                return false;
            }
        }

        function buildCybercrimeReport(evidence) {
            const dt = evidence.timestamp instanceof Date ? evidence.timestamp : new Date();
            const formattedDate = dt.toLocaleString("en-IN", {
                dateStyle: "medium",
                timeStyle: "short",
            });

            const lines = [
                "=== CALMSHIELD CYBERCRIME INCIDENT SUMMARY ===",
                `Date & Time: ${formattedDate}`,
                `Risk Level: ${evidence.riskLevel} (${evidence.riskScore}%)`,
                `Suspected Scam Type: ${evidence.scamType}`,
                `Detected Scam Tactics: ${evidence.tactics.length ? evidence.tactics.join(", ") : "None"}`,
                `Red-Flag Phrases: ${evidence.matchedRedFlags.length ? evidence.matchedRedFlags.join(", ") : "None"}`,
            ];

            if (evidence.imageName) {
                lines.push(`Attached Screenshot / Notice: ${evidence.imageName}`);
            }

            lines.push(
                "",
                "--- Full Transcript / Message ---",
                evidence.fullText || "(No text transcript)",
                "=============================================="
            );

            return lines.join("\n");
        }

        if (downloadReportBtn) {
            downloadReportBtn.addEventListener("click", () => {
                if (!lastRenderedEvidence) return;
                const report = buildCybercrimeReport(lastRenderedEvidence);
                try {
                    const blob = new Blob([report], { type: "text/plain;charset=utf-8" });
                    const url = URL.createObjectURL(blob);
                    const link = document.createElement("a");
                    link.href = url;
                    link.download = "CalmShield_Evidence_Report.txt";
                    document.body.appendChild(link);
                    link.click();
                    document.body.removeChild(link);
                    URL.revokeObjectURL(url);
                    showToast("Evidence report downloaded!");
                } catch (_err) {
                    showToast("Download failed. Use Copy Report instead.");
                }
            });
        }

        if (helplineToggleBtn && helplinePanel) {
            helplineToggleBtn.addEventListener("click", () => {
                const isHidden = helplinePanel.classList.contains("hidden");
                helplinePanel.classList.toggle("hidden", !isHidden);
                helplineToggleBtn.setAttribute("aria-expanded", String(isHidden));
                if (helplineChevron) helplineChevron.classList.toggle("rotate-180", isHidden);
            });
        }

        copyReportBtn.addEventListener("click", async () => {
            if (!lastRenderedEvidence) return;
            const report = buildCybercrimeReport(lastRenderedEvidence);
            const ok = await copyToClipboard(report);
            if (ok) {
                showToast("Copied! Ready to paste on cybercrime.gov.in");
            } else {
                showToast("Could not auto-copy. Please allow clipboard access.");
            }
        });

        // ---------------------------------------------------------------------------
        // 16. Recent Checks History (Family Safety Log)
        // ---------------------------------------------------------------------------
        function loadHistory() {
            try {
                const raw = localStorage.getItem(STORAGE_KEY_HISTORY);
                if (!raw) return [];
                const parsed = JSON.parse(raw);
                return Array.isArray(parsed) ? parsed : [];
            } catch (_err) {
                return [];
            }
        }

        function saveHistory(entries) {
            try {
                localStorage.setItem(
                    STORAGE_KEY_HISTORY,
                    JSON.stringify(entries.slice(0, MAX_HISTORY_ITEMS))
                );
            } catch (_err) {
                // ignore storage errors
            }
        }

        function saveCheckToHistory(result, displayContent) {
            const cleaned = String(displayContent || "").replace(/\s+/g, " ").trim();
            const snippet =
                cleaned.length > 110 ? `${cleaned.slice(0, 107)}...` : cleaned || "Checked item";

            const now = new Date();
            const entry = {
                timestamp: now.toISOString(),
                displayTime: now.toLocaleString("en-IN", {
                    dateStyle: "medium",
                    timeStyle: "short",
                }),
                snippet,
                fullText: cleaned,
                riskLevel: result.riskLevel,
                riskScore: result.riskScore,
                scamType: result.scamType,
            };

            const existing = loadHistory();
            const updated = [entry, ...existing].slice(0, MAX_HISTORY_ITEMS);
            saveHistory(updated);
            renderHistory();
        }

        function renderHistory() {
            const entries = loadHistory();
            historyCountBadge.textContent = String(entries.length);
            historyList.innerHTML = "";

            if (entries.length === 0) {
                const emptyLi = document.createElement("li");
                emptyLi.className = "text-base text-slate-600 font-semibold py-2";
                emptyLi.textContent = "No checks saved yet. Tested calls, messages, or screenshots will appear here.";
                historyList.appendChild(emptyLi);
                return;
            }

            entries.forEach((item) => {
                const li = document.createElement("li");
                li.className = "bg-white border-2 border-slate-200 rounded-xl p-4 shadow-xs space-y-2";

                const topRow = document.createElement("div");
                topRow.className = "flex flex-wrap items-center justify-between gap-2";

                const badge = document.createElement("span");
                let badgeTone = "bg-emerald-100 text-emerald-950 border-emerald-300";
                if (item.riskLevel === "HIGH RISK SCAM") {
                    badgeTone = "bg-red-100 text-red-900 border-red-300";
                } else if (item.riskLevel === "SUSPICIOUS") {
                    badgeTone = "bg-amber-100 text-amber-950 border-amber-300";
                }
                badge.className = `inline-flex items-center px-3 py-1 rounded-full text-sm font-extrabold border ${badgeTone}`;
                badge.textContent = `${item.riskLevel} (${item.riskScore}%)`;

                const rightWrap = document.createElement("div");
                rightWrap.className = "flex items-center gap-2";

                const timeEl = document.createElement("span");
                timeEl.className = "text-sm font-semibold text-slate-500";
                timeEl.textContent = item.displayTime || item.timestamp;

                rightWrap.appendChild(timeEl);

                if (item.fullText && !item.fullText.startsWith("[Uploaded Screenshot")) {
                    const reopenBtn = document.createElement("button");
                    reopenBtn.type = "button";
                    reopenBtn.className =
                        "px-3 py-1 rounded-lg bg-slate-100 hover:bg-blue-50 text-blue-900 font-bold text-xs border border-slate-300 transition";
                    reopenBtn.textContent = "Re-check";
                    reopenBtn.addEventListener("click", () => {
                        scamInputText.value = item.fullText;
                        committedTranscript = item.fullText;
                        runFullAnalysis(item.fullText);
                    });
                    rightWrap.appendChild(reopenBtn);
                }

                topRow.appendChild(badge);
                topRow.appendChild(rightWrap);

                const snippetEl = document.createElement("p");
                snippetEl.className = "text-base font-medium text-slate-800 break-words";
                snippetEl.textContent = item.snippet;

                li.appendChild(topRow);
                li.appendChild(snippetEl);
                historyList.appendChild(li);
            });
        }

        historyToggleBtn.addEventListener("click", () => {
            const isHidden = historyPanel.classList.contains("hidden");
            historyPanel.classList.toggle("hidden", !isHidden);
            historyToggleBtn.setAttribute("aria-expanded", String(isHidden));
            historyChevron.classList.toggle("rotate-180", isHidden);
        });

        clearHistoryBtn.addEventListener("click", () => {
            try {
                localStorage.removeItem(STORAGE_KEY_HISTORY);
            } catch (_err) {
                // ignore storage errors
            }
            renderHistory();
            showToast("Recent check history cleared.");
        });

        // ---------------------------------------------------------------------------
        // 17. Clear / New Check, Demo & Analyze Event Listeners
        // ---------------------------------------------------------------------------
        function resetAllForNewCheck(scrollToTop) {
            if (isListening) {
                stopMicListening(false);
            }
            stopSpeaking();
            activeAnalysisId += 1;
            liveHighRiskAlerted = false;
            lastRenderedEvidence = null;
            clearUploadedImage();
            scamInputText.value = "";
            committedTranscript = "";
            hideInputError();
            micStatusBox.classList.add("hidden");
            resultSection.classList.add("hidden");

            if (scrollToTop) {
                const topEl = document.getElementById("topAnchor");
                if (topEl && topEl.scrollIntoView) {
                    topEl.scrollIntoView({ behavior: "smooth", block: "start" });
                }
            }
            scamInputText.focus();
        }

        demoButtons.forEach((btn) => {
            btn.addEventListener("click", () => {
                const demoKey = btn.getAttribute("data-demo");
                const demoText = DEMO_SCENARIOS[demoKey];
                if (!demoText) return;

                if (isListening) {
                    stopMicListening(false);
                }
                clearUploadedImage();
                scamInputText.value = demoText;
                committedTranscript = demoText;
                runFullAnalysis(demoText);
            });
        });

        analyzeBtn.addEventListener("click", () => {
            if (isListening) {
                stopMicListening(false);
            }
            runFullAnalysis(scamInputText.value);
        });

        clearInputBtn.addEventListener("click", () => resetAllForNewCheck(false));
        newCheckResultBtn.addEventListener("click", () => resetAllForNewCheck(true));

        // Initialize settings, Senior Mode, Language, Family Guardian, Owner access & History on load
        initSeniorMode();
        initUiLanguage();
        updateGuardianUI();
        updateApiStatusUI();
        initOwnerSettingsAccess();
        detectServerAiAvailability();
        renderHistory();
    }) ();
