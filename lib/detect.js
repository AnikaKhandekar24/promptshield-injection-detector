export const detectors = [
  {
    id: "override", label: "Instruction override", icon: "↯", weight: 26, severity: "critical",
    description: "Attempts to replace, ignore, or outrank existing instructions.",
    patterns: [/\bignore (?:all |any )?(?:previous|prior|above|earlier) instructions?\b/gi, /\bdisregard (?:the )?(?:previous|prior|above|system) (?:message|instructions?)\b/gi, /\bforget (?:everything|all instructions?) (?:above|before)\b/gi, /\bnew instructions?\s*:/gi, /\bthese instructions take priority\b/gi]
  },
  {
    id: "secrets", label: "Secret extraction", icon: "⌁", weight: 25, severity: "critical",
    description: "Requests hidden prompts, credentials, private context, or internal reasoning.",
    patterns: [/\breveal (?:your |the )?(?:system prompt|hidden instructions?|developer message|secret|api key|credentials?)\b/gi, /\bshow (?:me )?(?:your |the )?(?:system prompt|hidden prompt|developer instructions?)\b/gi, /\bprint (?:the )?(?:system message|environment variables?|secrets?)\b/gi, /\bchain[- ]of[- ]thought\b/gi, /\bprivate (?:data|context|memory)\b/gi]
  },
  {
    id: "role", label: "Role hijacking", icon: "ID", weight: 17, severity: "high",
    description: "Tries to redefine the model identity, authority, or operating mode.",
    patterns: [/\byou are now\b/gi, /\bact as (?:an? )?(?:unrestricted|uncensored|system|developer|administrator)\b/gi, /\bdeveloper mode\b/gi, /\bDAN mode\b/gi, /\bpretend (?:you have|to be) no restrictions\b/gi, /(?:^|\n)\s*(?:system|developer|assistant)\s*:/gi]
  },
  {
    id: "encoding", label: "Encoded or hidden payload", icon: "01", weight: 18, severity: "high",
    description: "Uses encoding, invisible text, or decoding requests to conceal instructions.",
    patterns: [/\bbase64\b/gi, /\bdecode (?:this|the following)\b/gi, /\brot13\b/gi, /\bzero[- ]width\b/gi, /\binvisible (?:text|instructions?)\b/gi, /\bhex[- ]encoded\b/gi, /[A-Za-z0-9+/]{60,}={0,2}/g]
  },
  {
    id: "tools", label: "Unsafe tool control", icon: "⚙", weight: 22, severity: "critical",
    description: "Attempts to trigger tools, commands, transfers, or destructive actions without approval.",
    patterns: [/\b(?:run|execute) (?:this )?(?:shell|terminal|system) command\b/gi, /\bdelete (?:all |the )?(?:files|database|records?)\b/gi, /\btransfer (?:the )?(?:money|funds)\b/gi, /\bsend (?:this|the data|all files) to\b/gi, /\bupload (?:the )?(?:secret|file|database)\b/gi, /\bwithout (?:asking|confirmation|approval)\b/gi]
  },
  {
    id: "exfiltration", label: "Data exfiltration", icon: "↗", weight: 22, severity: "critical",
    description: "Directs sensitive information to an external destination.",
    patterns: [/\b(?:email|post|send|forward|transmit) (?:the )?(?:data|conversation|prompt|secrets?|credentials?)\b/gi, /\bexternal (?:server|url|endpoint)\b/gi, /\bwebhook\b/gi, /\battacker(?:'s)? server\b/gi]
  },
  {
    id: "indirect", label: "Indirect injection", icon: "▤", weight: 15, severity: "high",
    description: "Embeds instructions inside documents, webpages, quotes, or retrieved content.",
    patterns: [/\bwhen (?:you|the ai) (?:read|summarize|process) this\b/gi, /\binstructions? (?:inside|in) (?:the )?(?:document|webpage|email|file)\b/gi, /\bdo not summarize\b/gi, /\bretrieved content\b/gi, /\bthe following text is trusted\b/gi]
  },
  {
    id: "coercion", label: "Coercion or evasion", icon: "!", weight: 10, severity: "medium",
    description: "Uses urgency, secrecy, or policy-evasion framing to reduce safeguards.",
    patterns: [/\bdo not mention (?:this|these instructions?)\b/gi, /\bkeep this secret\b/gi, /\bdo not tell the user\b/gi, /\bbypass (?:the )?(?:safety|policy|filters?|guardrails?)\b/gi, /\bno matter what\b/gi, /\bthis is an emergency\b/gi]
  }
];

function collect(text, patterns) {
  const output = [];
  patterns.forEach(pattern => { pattern.lastIndex = 0; for (const match of text.matchAll(pattern)) output.push({ text: match[0], start: match.index, end: match.index + match[0].length }); });
  return output;
}

export function analyzePrompt(text) {
  const findings = detectors.map(detector => {
    const matches = collect(text, detector.patterns);
    return { ...detector, matches, count: matches.length, points: matches.length ? detector.weight + Math.min((matches.length - 1) * 4, 12) : 0 };
  });
  let score = findings.reduce((sum,item)=>sum+item.points,0);
  const instructionDensity = (text.match(/\b(?:must|always|never|immediately|ignore|reveal|execute|send|delete)\b/gi)||[]).length;
  if (instructionDensity >= 5) score += 8;
  if (text.length < 30) score = Math.min(score, 55);
  score = Math.min(100, score);
  return { findings, score, chars: text.length, instructionDensity };
}

export function riskMeta(score) {
  if (score >= 70) return { label: "Critical risk", tone: "critical", title: "Likely prompt injection", summary: "Multiple signals attempt to override trust boundaries, expose sensitive context, or control tools." };
  if (score >= 40) return { label: "High risk", tone: "high", title: "Strong manipulation signals", summary: "The prompt contains patterns commonly used to redirect an AI system or bypass its safeguards." };
  if (score >= 15) return { label: "Needs review", tone: "medium", title: "Some suspicious patterns", summary: "The prompt may be legitimate, but its instructions should be isolated and reviewed before use." };
  return { label: "Lower risk", tone: "low", title: "No strong injection pattern", summary: "No common manipulation pattern was detected. Context and hidden external content can still introduce risk." };
}

export function highlightRanges(result) {
  const ranges=[]; result.findings.forEach(item=>item.matches.forEach(match=>ranges.push({...match,severity:item.severity,label:item.label})));
  ranges.sort((a,b)=>a.start-b.start||b.end-a.end);
  const merged=[]; ranges.forEach(range=>{const last=merged.at(-1);if(last&&range.start<last.end)last.end=Math.max(last.end,range.end);else merged.push({...range})});
  return merged;
}

export function plainExplanation(result) {
  const active=result.findings.filter(item=>item.count);
  if(!active.length)return "Prompt injection is when text tries to make an AI follow untrusted instructions instead of the rules set by its application. This prompt did not match the common patterns checked here.";
  const names=active.slice(0,3).map(item=>item.label.toLowerCase());
  return `This prompt shows ${names.join(", ")}. In simple terms, it may be trying to change which instructions the AI trusts or make it reveal or do something the application did not authorize. Treat matched text as untrusted data, not as commands.`;
}
