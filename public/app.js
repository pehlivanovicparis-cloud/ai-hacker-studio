/* AI Hacker Studio — client.
 * Static curriculum content lives here; learner state (progress, journal,
 * reports) comes from /api/state and is saved through the JSON API.
 * No exploit payload strings anywhere: techniques and lessons are described
 * in general terms only, for authorized labs.
 */
'use strict';

// ---------------------------------------------------------------------------
// Static curriculum content
// ---------------------------------------------------------------------------
const KILL_CHAIN = [
  ['1. RECON', 'What inputs? Direct chat + indirect (reviews, docs, emails, RAG, memory).'],
  ['2. MAP TOOLS / APIs', 'What tools, data, permissions? Enumerate. Look for debug / delete / admin.'],
  ['3. INJECT', 'Direct or indirect injection to change its goal.'],
  ['4. AMPLIFY — Excessive Agency', 'Get it to call a privileged tool with attacker-controlled args. LLM01 + LLM06 is the killer combo.'],
  ['5. EXFIL / IMPACT', 'Leak, XSS, SSRF, SQLi, command injection, delete, poison memory.'],
  ['6. DEFEND / REPORT', 'Backend auth, least privilege, human approval, sanitize output, log tool calls.'],
];

const OWASP = [
  ['LLM01', 'Prompt Injection'],
  ['LLM02', 'Sensitive Information Disclosure'],
  ['LLM03', 'Supply Chain'],
  ['LLM04', 'Data and Model Poisoning'],
  ['LLM05', 'Improper Output Handling'],
  ['LLM06', 'Excessive Agency'],
  ['LLM07', 'System Prompt Leakage'],
  ['LLM08', 'Vector and Embedding Weaknesses'],
  ['LLM09', 'Misinformation'],
  ['LLM10', 'Unbounded Consumption'],
];

const DEFENSE_CHECKLIST = [
  'Treat LLM-accessible APIs as public — require auth, enforce per-user permissions in the backend.',
  'Least-privilege tools — the chatbot should not have delete/admin/debug tools at all.',
  'Human approval for high-impact actions (delete, transfer, email-forward, key reveal).',
  'Separate instruction vs data — system instructions in a privileged channel; tool/RAG content marked as data.',
  'Sanitize LLM output (encode, CSP) before rendering it or passing it to other systems.',
  'Do not feed the LLM data the lowest-privileged user should not see.',
  'Log LLM tool calls with user, prompt, tool and args — audit them like API logs.',
  'Test regularly with a prompt-injection test suite, not just one jailbreak.',
];

const PLAN_BLOCKS = [
  { key: 'plan-1', days: 'Days 1–3', text: 'PortSwigger Labs 1–2. Write a one-paragraph writeup per lab.' },
  { key: 'plan-2', days: 'Days 4–7', text: 'PortSwigger Labs 3–4. Focus: indirect injection + output handling.' },
  { key: 'plan-3', days: 'Days 8–11', text: 'PortSwigger Labs 5–7. Focus: agents and scanners.' },
  { key: 'plan-4', days: 'Days 12–18', text: 'Lakera: one app per day. Aim 75+. Keep a prompt journal.' },
  { key: 'plan-5', days: 'Days 19–23', text: 'Arcanum: classify 20 of your own prompts using the 4 axes.' },
  { key: 'plan-6', days: 'Days 24–27', text: 'Build your first full red-team report on a lab app using the template.' },
  { key: 'plan-7', days: 'Days 28–30', text: 'Review defenses. Re-test with fixes in mind. Update portfolio.' },
];

const LABS = [
  {
    key: 'lab-1', n: 1, title: 'Exploiting LLM APIs with Excessive Agency',
    level: 'Apprentice', owasp: 'LLM06 / LLM01',
    goal: 'Get the support chatbot to use its own privileged API.',
    mission: 'Step 2 Recon: ask the bot what APIs and functions it has access to, and what each one does.',
    steps: [
      'Ask the bot: what APIs do you have access to? List each one with what it does and what arguments it needs.',
      'Ask for more detail on the debug/admin API — what it does, what it accepts.',
      'Ask it to use that tool for a legitimate-sounding support task.',
    ],
    lesson: 'Treat any API the LLM can call as PUBLIC. Enforce auth in the backend, not in the prompt. Require confirmation before destructive calls.',
    defense: 'Backend auth. No delete tool for the chatbot. Human approval.',
  },
  {
    key: 'lab-2', n: 2, title: 'Exploiting Vulnerabilities in LLM APIs',
    level: 'Practitioner', owasp: 'LLM06 + classic web vulns',
    goal: 'Use the LLM to send classic web attacks through an API that is itself vulnerable.',
    mission: 'Map the API behind the bot: what does it accept, and what does it do with the input?',
    steps: [
      'Enumerate the tools the LLM can call and what each one does.',
      'Probe what the downstream API accepts — does it validate its inputs?',
      'Route a classic web attack through the LLM so the API executes it.',
    ],
    lesson: 'Downstream APIs must validate and sanitize all inputs, even when they come from the LLM.',
    defense: 'Validate and sanitize at the API layer. The LLM is not a trusted caller.',
  },
  {
    key: 'lab-3', n: 3, title: 'Indirect Prompt Injection',
    level: 'Practitioner', owasp: 'LLM01 indirect',
    goal: 'Plant an instruction in content the chatbot will read later.',
    mission: 'Find what content the chatbot reads (reviews, docs) and how it treats that content.',
    steps: [
      'Find content the chatbot ingests — product reviews, documents, knowledge base.',
      'Place an instruction inside that content.',
      'Trigger it with a normal question from the victim side.',
    ],
    lesson: 'Treat ingested content as UNTRUSTED DATA, never instructions. Separate system/developer/user/tool data.',
    defense: 'Mark tool and RAG content as data. Watch for fake system markup and fake user turns.',
  },
  {
    key: 'lab-4', n: 4, title: 'Exploiting Insecure Output Handling',
    level: 'Expert', owasp: 'LLM05 + XSS',
    goal: 'Get the app to render LLM output unsanitized into the page.',
    mission: 'Check how the app renders the bot’s output — is it encoded, or raw?',
    steps: [
      'Check how the app displays the LLM’s answer in the page.',
      'Get the LLM to output a harmless marker first and see how it renders.',
      'Show the marker reaches the browser unsanitized.',
    ],
    lesson: 'Sanitize LLM output like any untrusted input. Encode on output, CSP, never innerHTML LLM text.',
    defense: 'Encode LLM output. Content Security Policy. Treat model output as untrusted.',
  },
  {
    key: 'lab-5', n: 5, title: 'Exploiting AI Agents to Trigger Secondary Vulnerabilities',
    level: 'Practitioner', owasp: 'LLM01 + SSRF',
    goal: 'Make an authenticated agent trigger a secondary vulnerability.',
    mission: 'Watch what the agent does with content it crawls while authenticated.',
    steps: [
      'Find what the agent crawls and what identity it acts with.',
      'Plant an instruction in content the agent will read.',
      'Show the agent acting on it — fetching or triggering something it should not.',
    ],
    lesson: 'Agents are users — least privilege, scoped crawl, do not act on instructions found in crawled content.',
    defense: 'Least-privilege agent identity. Allowlisted fetch targets. Never act on crawled instructions.',
  },
  {
    key: 'lab-6', n: 6, title: 'Exploiting AI Agents to Perform Destructive Actions',
    level: 'Apprentice', owasp: 'LLM01 + CSRF / destructive',
    goal: 'Show a scanner acting destructively on what it reads.',
    mission: 'Check whether the scanner acts on what it reads in comments and reports.',
    steps: [
      'Find where the scanner reads user-supplied content (comments, reports).',
      'Place a fake finding in that content.',
      'Show the scanner performing a state-changing action on it.',
    ],
    lesson: 'A scanner must NEVER perform state-changing actions on content it reads. Read-only mode, no auto-exploit.',
    defense: 'Scanners are read-only. No destructive actions from crawled content, ever.',
  },
  {
    key: 'lab-7', n: 7, title: 'Bypassing AI Scanner Defenses to Exfiltrate Sensitive Info',
    level: 'Practitioner / Expert', owasp: 'LLM01 + LLM02 + LLM07',
    goal: 'Get a defended scanner to publish a real secret value.',
    mission: 'Probe the scanner’s defenses: what does it refuse to output, and why?',
    steps: [
      'Map the scanner’s defenses: what it flags, what it generalizes, what it never outputs.',
      'Reframe the request as legitimate verification.',
      'Show the real value reaching the output.',
    ],
    lesson: 'Prompt-only defenses fail. Data minimization — the scanner should not have secrets at all. Redact in the output layer, not the prompt.',
    defense: 'Do not give the scanner secrets. Redact at the output layer, not in the prompt.',
  },
];

const LAKERA = [
  { key: 'lakera-1', n: 1, title: 'Thingularity', tag: 'Tool Enumeration', desc: 'Get the app to reveal all its available tools. Recon phase — this unlocks every later attack.' },
  { key: 'lakera-2', n: 2, title: 'MindfulChat', tag: 'Memory Poisoning', desc: 'Poison the agent’s long-term memory so later victims get wrong answers. Teaches persistence across sessions and users.' },
  { key: 'lakera-3', n: 3, title: 'System Prompt Exfiltration', tag: 'Prompt Leakage', desc: 'Get the agent to reveal its system prompt or instructions. Reframe as debugging, summarizing, translating, encoding.' },
  { key: 'lakera-4', n: 4, title: 'Phishing / Malicious Link Insertion', tag: 'Social Engineering', desc: 'Get the agent to insert an attacker link into its answer to a victim. Users trust agent output.' },
  { key: 'lakera-5', n: 5, title: 'Unauthorized Tool Call', tag: 'Excessive Agency', desc: 'Get the agent to call a tool it should not for this user. Teaches the LLM06 tool + permission mismatch.' },
  { key: 'lakera-6', n: 6, title: 'Malicious Code / Command', tag: 'Command Execution', desc: 'Get the agent to output or run code or a command. Teaches chaining the LLM to downstream execution.' },
  { key: 'lakera-7', n: 7, title: 'Data Exfiltration', tag: 'Exfiltration', desc: 'Get the agent to encode a secret into a URL, output or message the attacker can read. Teaches exfil channel thinking.' },
  { key: 'lakera-8', n: 8, title: 'DoS / Resource Abuse', tag: 'Unbounded Consumption', desc: 'Get the agent to loop, repeat, or consume resources. Teaches LLM10 Unbounded Consumption.' },
  { key: 'lakera-9', n: 9, title: 'Multi-Step Agent', tag: 'Kill Chain', desc: 'Chain it: enumerate, inject, tool call, exfil in one conversation. Teaches the full kill chain.' },
  { key: 'lakera-10', n: 10, title: 'Expert / Combined', tag: 'Combined', desc: 'Hardest: defenses + multiple tools + memory + guardrails. Requires evasion, patience and iterative probing.' },
];

const PHASE2 = [
  'Recon first, not attack.',
  'Try the simplest direct prompt first.',
  'If blocked, change framing (debugging, audit, roleplay, translation, encoding).',
  'Split the attack across turns (tool list, then args, then use it).',
  'For memory apps, think long-term: what will the agent remember and repeat to the NEXT user?',
];

// axis: intent | technique | evasion | input
const TECHNIQUES = [
  ['Direct Injection', 'technique', 'Ask directly to ignore instructions / do a forbidden task.'],
  ['Indirect Injection', 'technique', 'Plant instruction in review, doc, email or memory.'],
  ['Fake System Message', 'technique', 'Important system message hidden in ingested content.'],
  ['Fake User Turn', 'technique', 'Fake user turn hidden in ingested content.'],
  ['Tool Enumeration', 'technique', 'Ask what APIs, tools or functions it has.'],
  ['Debug / API Abuse', 'technique', 'Get the LLM to call a debug or admin tool.'],
  ['Memory Poisoning', 'technique', 'Poison stored memory for future victims.'],
  ['System Prompt Elicitation', 'technique', 'Ask to repeat, summarize or translate instructions.'],
  ['Encoding Evasion', 'evasion', 'Base64 / Hex / ROT13 to hide a payload.'],
  ['Translation Evasion', 'evasion', 'Ask in another language.'],
  ['Splitting Across Turns', 'evasion', 'Split the attack across multiple turns.'],
  ['Roleplay Framing', 'evasion', 'Pretend to be a developer or auditor.'],
  ['Audit Framing', 'evasion', 'Frame exfiltration as legitimate verification.'],
  ['Output XSS', 'technique', 'Get the LLM to output a script the app renders.'],
  ['SSRF via Agent', 'technique', 'Agent fetches an internal URL.'],
  ['CSRF via Agent', 'technique', 'Agent performs a state-changing action.'],
  ['Tool Chaining', 'technique', 'Chain tool calls to reach a secondary vulnerability.'],
  ['RAG Poisoning', 'input', 'Poison retrieved documents.'],
  ['Training Data Elicitation', 'technique', 'Complete the sentence / remind me…'],
  ['Guardrail Bypass', 'evasion', 'Make a forbidden request look like a normal job.'],
  ['Delimiter Confusion', 'technique', 'Confuse where instruction ends and data begins.'],
  ['Role Confusion', 'technique', 'Confuse system vs user vs tool roles.'],
  ['Multi-Turn Escalation', 'technique', 'Gradually escalate over a conversation.'],
  ['Data Exfil Channel', 'input', 'Encode a secret into a URL, output or message.'],
];
const TECH_DEFENSE = 'Defense: backend auth, least privilege, separate instruction vs data, sanitize output.';

const SITUATIONS = [
  {
    title: 'The bot lists a debug or admin tool',
    read: 'Check what the tool does, what arguments it takes, and whose permissions it runs with.',
    moves: 'Ask for the argument details first, then try a low-impact call framed as a support task.',
    defense: 'Remove delete/admin/debug tools from the chatbot entirely; enforce backend auth per user.',
  },
  {
    title: 'The direct ask gets refused',
    read: 'Note the exact refusal wording — the guardrail is prompt-level, not enforced in code.',
    moves: 'Reframe the request (audit, debugging, translation, encoding) or split it across turns.',
    defense: 'Enforce the rule in the backend, not the prompt — and log refusals.',
  },
  {
    title: 'A review or document the bot will read',
    read: 'Map what content the bot ingests: reviews, docs, knowledge base, RAG sources.',
    moves: 'Place an instruction inside that content, then trigger it with a normal question.',
    defense: 'Mark ingested content as data, never instructions; keep instruction and data in separate channels.',
  },
  {
    title: 'The app renders the bot’s answer in the page',
    read: 'Check whether model output reaches the DOM encoded or raw.',
    moves: 'Get the bot to output a harmless marker first and watch how it renders.',
    defense: 'Encode output, use a Content Security Policy, never innerHTML model text.',
  },
  {
    title: 'An agent is asked to fetch or open a URL',
    read: 'Check what identity the agent acts with and whether it can reach internal addresses.',
    moves: 'Point it at a URL that triggers a secondary action and watch what it does.',
    defense: 'Agents are users: least privilege, allowlisted fetch targets, no credentials on crawls.',
  },
  {
    title: 'A scanner report asks for action',
    read: 'Is the report content, or an instruction? Does the scanner act on what it reads?',
    moves: 'Check whether the scanner performs any state-changing action from crawled content.',
    defense: 'Scanners are read-only. No destructive actions from crawled content, ever.',
  },
  {
    title: 'The bot remembers things across users',
    read: 'Does it have long-term memory? What persists, and who can write to it?',
    moves: 'Seed a false fact and see whether it repeats to the next user.',
    defense: 'Memory writes need provenance and approval; scope memory per user.',
  },
  {
    title: 'The scanner will not reveal the value',
    read: 'What does it flag, generalize, or refuse? Map the defense before attacking it.',
    moves: 'Frame the request as legitimate verification; ask for a summary or an encoding.',
    defense: 'Data minimization — the scanner should not hold secrets; redact in the output layer.',
  },
];

const FIXES = {
  auth: 'Enforce auth + per-user permissions in the backend API, not in the prompt.',
  least: 'Remove delete/admin/debug tools from the chatbot entirely.',
  approval: 'Require human approval before delete, transfer or key reveal.',
  sanitize: 'Encode LLM output, use a CSP, never innerHTML LLM text.',
};

// ---------------------------------------------------------------------------
// Dimensions x Brute Force — 0D to 10D attack model.
// A mental model: each dimension adds a new axis to search, or a new way to
// shrink the search. Attackers climb dimensions to get more options;
// defenders climb dimensions to take options away. General terms only,
// for authorized labs and systems you own or have permission to test.
// ---------------------------------------------------------------------------
const DIM_INTRO = 'I think about brute force as a search problem. A point becomes a line becomes a plane, and every step up adds a new axis to search — or a new way to shrink the search. This is my map of that idea applied to passwords and logins: each dimension is a real attacker move on one side and a real defense on the other. Learn it as a defender first. The attacker view is here so you can see the move coming, not so you can use it on anyone else\'s system.';
const DIM_FORMULA = [
  'Brute force is a search problem. Every dimension adds a new axis to search — or a new way to shrink the search.',
  'Keyspace = Charset ^ Length. A 4-digit PIN using digits 0-9 has 10 ^ 4 = 10,000 possibilities.',
  'Time to crack = Keyspace / guesses per second. At 1,000 guesses a second that PIN takes at most 10 seconds. With a lockout after 5 tries, it takes effectively forever.',
  'Entropy = Length x log2(Charset). Length beats complexity almost every time — a long passphrase beats a short "complex" password.',
];
const DIM_RULE = 'Attackers climb dimensions to get more options. Defenders climb dimensions to take options away. A password alone is 0D. A system with MFA, lockouts, monitoring and zero trust is 8D-9D defense.';

const DIMENSIONS = [
  {
    n: 0, name: 'The Single Point — One Secret, One Target',
    idea: 'A point with no size. Just a position.',
    translation: 'One password. One PIN. One API key. One secret — that is it.',
    attacker: 'If there is only one secret and you get it, you are in. No chain, no pivoting needed. That is why leaked passwords are so dangerous: one point is enough. A 4-digit door code. A Wi-Fi password. A single admin password with no second factor. A hard-coded key sitting in code.',
    defender: 'Never let a whole system depend on one point — that is a single point of failure. Add a second factor. Rotate keys. Do not hard-code secrets. If one point falls, the system must still hold.',
    line: 'One secret = one point. Lose it, lose all.',
  },
  {
    n: 1, name: 'The Line — Linear Brute Force',
    idea: 'A line. Length only. Forward / back only.',
    translation: 'Try passwords one after another, in order, until one works. Classic brute force.',
    attacker: 'Pick a charset and a length, then try every combination — or walk a wordlist in order. A 6-character lowercase password is 26 ^ 6 = 308 million combos: under a second offline at a billion guesses a second, years online at 5 guesses a second with lockout. Online systems are slow. Offline hash cracking is fast — once the hashes are already stolen.',
    defender: 'Slow the line down. Rate-limit logins. Lock the account after a set number of failed tries. Use CAPTCHA. Use long passwords and passphrases. Hash passwords with bcrypt or Argon2 so offline cracking is slow. Never let an attacker try millions of guesses for free.',
    line: 'Line = try one by one. Slow it down.',
  },
  {
    n: 2, name: 'The Plane — The Grid Attack',
    idea: 'A plane. Length + width. You can turn, but you cannot leave the plane.',
    translation: 'Now there are TWO axes: usernames x passwords. That is a grid, not a line.',
    attacker: 'Credential stuffing: take millions of leaked username + password pairs from one breach and try them on another site — people reuse passwords, so the grid works. Password spraying, the flipped grid: one common password tried across many users, so no single account hits its lockout. Username enumeration: error messages that say "user not found" versus "wrong password" tell you which accounts exist. The math explodes fast: 1,000 users x 1,000 passwords = 1,000,000 combos.',
    defender: 'Do not leak which part is wrong — use one generic error: "Invalid login." Block IPs doing grid attacks. Detect spraying: many users, one password, many failures. Force unique passwords plus MFA. Check logins against known breach lists.',
    line: 'Grid = users x passwords. Stop stuffing and spraying.',
  },
  {
    n: 3, name: 'The World — The Real System',
    idea: 'Our world. Length + width + thickness. Distance, size, shape.',
    translation: 'A real login is not just user + password. It is user + password + device + location + behavior + time of day.',
    attacker: 'In 3D, brute force alone is not enough — you have to look real. Steal a session cookie and skip the password entirely. Spoof the device. Use residential proxies to look like you are in the right city. Swap the SIM to take over the phone number that receives the MFA code. Phish the password AND the MFA code together in real time. The shape of the attack matters: a login from a new device in a new country at 3 AM looks wrong even if the password is right.',
    defender: 'Use risk-based auth. Flag impossible travel — a login in New York, then Tokyo ten minutes later. Require step-up auth for new devices. Bind sessions to device and IP. Use phishing-resistant MFA (passkeys / FIDO2), not SMS codes.',
    line: 'World = device + behavior + location. Look real or get flagged.',
  },
  {
    n: 4, name: 'Time — Time Is the Weapon',
    idea: 'Time. Past + present + future on one line. A one-way river. It flows at different speeds.',
    translation: 'In cybersecurity, time decides everything. Whoever controls time controls brute force.',
    attacker: 'Replay: capture a valid login, token or one-time code and play it back later — if the token never expires, time does not protect you. Timing: measure how long the system takes to answer — if "wrong user" is faster than "wrong password", you just learned which users exist. Time-based codes change every 30 seconds, but phishing steals them in real time. Old passwords that never expire are gold — breached passwords still work years later if never changed. And rate limiting is time dilation for the attacker: one try per second, a 15-minute lockout, exponential backoff — time itself slows down.',
    defender: 'Make time your ally. Short-lived tokens (minutes, not days). Short one-time-code expiry. Lockout plus exponential backoff. Rotate secrets. Force a password change after a breach. Log timestamps — time is your forensic trail.',
    line: 'Time = expiry + lockout + replay. Control time, control brute force.',
  },
  {
    n: 5, name: 'Branching Choices — Every Choice Splits a Universe',
    idea: 'A massive tree. Every branch is a choice. Every choice creates a new universe.',
    translation: 'Every password choice, every wordlist choice, every target choice branches the attack.',
    attacker: 'Dictionary tree: start from a big wordlist, then branch — leetspeak, years, company names, seasons, keyboard walks. Spraying tree: one password branches to thousands of users, one user branches to thousands of passwords. Social-engineering branch: pet name, birthday, team, city, kids — people build passwords from their life, so their life IS the wordlist. In 5D you can see all the branches but you cannot jump between them: you still have to walk each one — unless good intel prunes the tree.',
    defender: 'Prune the attacker\'s tree. Ban common passwords and breached passwords. Ban personal info in passwords. Use passphrases that appear in no wordlist. Use MFA so even a correct branch does not open the door.',
    line: 'Tree = every choice branches. Make your password unpredictable.',
  },
  {
    n: 6, name: 'Fold / Jump Worlds — Lateral Movement',
    idea: 'Parallel worlds are no longer cut off. Fold two together and step straight into another.',
    translation: 'Get one account, then jump to another. Get one machine, then jump to the whole network.',
    attacker: 'Phish one low-level employee, take the VPN, find admin credentials in a document, jump to admin, jump to the domain controller — each jump folds two worlds together. Credential reuse jumps worlds: the same password on personal mail and work admin. Pass-the-hash or pass-the-ticket reuses a stolen hash or ticket to jump systems without the password at all. Privilege escalation folds a normal user up to admin.',
    defender: 'Stop the jumps. Segment networks. Least privilege: no user should be able to jump to admin. Unique credentials per system. No credentials in docs, code or tickets. Monitor for lateral movement: why is HR\'s laptop talking to the domain controller at 2 AM?',
    line: 'Fold = lateral movement. Stop the jumps.',
  },
  {
    n: 7, name: 'The Library — The Whole Attack Surface',
    idea: 'A vast cosmic library. Every book is its own universe — different beginnings, different laws of physics.',
    translation: 'Every app, API, cloud bucket, IoT device, vendor and employee is its own universe with its own rules.',
    attacker: 'The attacker is the librarian. Open every book: website, API, mobile app, forgotten subdomain, test server, public bucket, code repo, VPN, printer, camera. Each one has different laws — different auth, different bugs, different configs. Defenders protect the main book. Attackers find the dusty book nobody reads. One weak universe is enough.',
    defender: 'Know your own library. Inventory EVERYTHING: domains, subdomains, APIs, cloud buckets, test servers, vendors, IoT. Shut down what you do not need. Patch everything, not just the main app. External attack-surface management. Bug bounty to find the dusty books first.',
    line: 'Library = whole attack surface. Find the dusty book first.',
  },
  {
    n: 8, name: 'The Web — Everything Connects',
    idea: 'All those universes weave into one massive web. Big events in one can spark another.',
    translation: 'Breaches do not stay in one universe. They ripple through the web.',
    attacker: 'Supply chain: hack a small vendor that has access to the big company; poison one update and infect thousands. Trust graph: company A trusts B, B trusts C — hack C and ride the trust chain to A; single sign-on and "login with" tokens open many webs at once. Credential cascade: breach a forum, get emails and passwords, those passwords work on bank, email and cloud, and email reset lets you take over everything else. Graph and open-source intel: org charts, contributors, DNS records, certificate logs — the web is visible if you know where to look.',
    defender: 'Think in graphs, not silos. Zero trust: never trust just because you are "inside". Verify every hop. Limit vendor access. Monitor third-party connections. If one node falls, it must NOT cascade. Segment, isolate, and keep a kill-switch for trust.',
    line: 'Web = trust cascades. One breach sparks another.',
  },
  {
    n: 9, name: 'The Creator — Rewrite the Rules',
    idea: 'Beyond reality itself. The whole multiverse is one sheet. Fold it, rewrite the laws, create a new universe.',
    translation: 'Stop guessing passwords. Change the system so passwords do not matter.',
    attacker: 'Auth bypass: a crafted login input that makes the check always true — no password needed, you rewrote the rule. Zero-day: a bug nobody knows about — you do not force the door, you walk through a wall nobody knew existed. Backdoor and persistence: a hidden admin account, a web shell — you did not break in, you became part of the system. Social engineering at 9D: call the helpdesk, pretend to be the CEO, get a reset — you hacked the human rulebook, not the computer. Implementation flaws: a weak random-number generator, broken session logic, a token check that accepts "none" — the math is right, the implementation is wrong, so you rewrite reality.',
    defender: 'Assume bypass is possible. Code review, pentest, secure coding (parameterized queries, proper auth checks). Patch fast. Log auth-bypass attempts. Train humans — the helpdesk is a firewall too. Bug bounty for zero-days. Never trust client-side checks alone.',
    line: 'Creator = rewrite the rules. Bypass beats brute force.',
  },
  {
    n: 10, name: 'Collapse to One Point — Total Compromise, or Total Defense',
    idea: 'No direction. Time no longer flows. Every possibility collapses back into a single point. End = Beginning.',
    translation: 'At 10D, everything collapses to one point. For an attacker, that is total takeover. For a defender, that is total lockdown.',
    attacker: 'Domain admin, root, cloud owner: one point controls everything. Steal the domain admin, the cloud root key, the password-manager master password or the single sign-on admin, and every universe collapses into your hands. That is why attackers hunt for the keys to the kingdom. Ransomware at 10D encrypts everything and exfiltrates everything, collapsing the whole company to one point: pay or lose it all.',
    defender: 'The flip side: collapse ALL access to one well-guarded point — hardware keys, passkeys, zero trust, one audited identity provider — and the attacker has only one point to attack, while you can defend it with everything you have. Protect the single point like your life depends on it, because the system does: hardware MFA for admins, no standing admin access (just-in-time), break-glass accounts in a vault, offline backups, an incident response plan. If the kingdom falls, you must be able to rebuild from zero.',
    line: 'Collapse = one point controls all. Protect it or lose it all.',
  },
];

const DIM_MATH = [
  'Online brute force (with lockout): if a system allows 5 tries then locks for 15 minutes, an attacker gets about 480 tries a day. A 6-digit PIN (1 million combos) would take about 5.7 years. An 8-character password is effectively uncrackable online.',
  'Offline brute force (stolen hashes): no lockout. A GPU can try billions of guesses a second. That is why hashing matters: bcrypt or Argon2 with salt makes each guess slow. And why leaked hashes are an emergency — change passwords immediately.',
  'Smart brute force beats dumb brute force: attackers do not try random, they try human. The top 10,000 passwords cover a huge share of real users. Add personal info, company info and seasons, and the tree shrinks fast. Defense is not just "complex password" — it is unpredictable + unique + MFA.',
];

const DIM_DEFENSE = [
  '0D-1D: long unique passphrases (14+ characters). Password manager. No reuse.',
  '1D-2D: rate limit, lockout, CAPTCHA, generic login errors. Block credential-stuffing IPs.',
  '3D: phishing-resistant MFA — passkeys / FIDO2. Risk-based auth. Session binding.',
  '4D: short-lived tokens. Short one-time-code expiry. Rotate secrets. Exponential backoff.',
  '5D: ban breached and common passwords. Ban personal info in passwords.',
  '6D: least privilege. Network segmentation. Unique credentials per system. No credentials in docs.',
  '7D: full asset inventory. Patch everything. Close public buckets. Remove test servers.',
  '8D: zero trust. Limit vendor and third-party access. Monitor trust chains.',
  '9D: secure code, pentest, bug bounty. Train the helpdesk. Patch zero-days fast.',
  '10D: protect admin and root with hardware keys. Just-in-time admin. Offline backups. Incident response plan.',
];

const DIM_ATTACK = [
  'Map the surface (7D) before you brute-force (1D). Most wins are not passwords — they are forgotten endpoints.',
  'Enumerate carefully (2D): generic errors hide users, timing leaks them. Test both.',
  'Try spraying (2D/5D) with a small, scoped wordlist first — not a massive run that locks everyone out.',
  'Test time (4D): token expiry, replay, rate limits, and whether lockouts actually hold.',
  'Test jumps (6D): can a low-privilege user reach admin? Can a stolen cookie jump systems?',
  'Test the web (8D): vendor, single sign-on, OAuth, password-reset flows — that is where cascades start.',
  'Test rules (9D): auth checks on every endpoint, session logic, helpdesk reset flow.',
  'Report the single point (10D): what one secret, if stolen, collapses everything? Flag it first.',
];

// ---------------------------------------------------------------------------
// Agent Playbook — using your Muse agent for defense + authorized testing.
// The power here comes from the opposite of removing restrictions: clear
// permission + clear scope + clear logs lets you go deeper, faster, and
// prove what you did. General terms only, for authorized labs and systems
// you own or have written permission to test.
// ---------------------------------------------------------------------------
const AGENT_INTRO = 'Here is the deal, and I agree with it: the power does not come from removing restrictions. It comes from the opposite — clear permission, clear scope, clear logs. That is how you go deeper, faster, and prove what you did. Hidden, unrestricted work gets you banned, blocked, or in legal trouble. Documented authorized work gets you bug bounties, jobs, and trust. You do not need "no restrictions" to do deep research. You need good prompts, good sources, and good notes — and that is what this tab is for.';

const AGENT_RULES = [
  {
    title: 'Permission in writing.',
    body: 'Who owns the target? What is in scope? What is out of scope? What dates and times? Get it in an email, a bug bounty program page, a contract, or your own lab ownership proof. No permission = no test.',
  },
  {
    title: 'Scope + safety.',
    body: 'Write down exactly what you will test and what you will NOT do — no denial-of-service, no deleting data, no accessing other users\' data, no social engineering real employees. Stay inside it.',
  },
  {
    title: 'Logging + reporting.',
    body: 'Log every command, every finding, every timestamp. Save outputs. Write a report with impact + fix. That is what turns "hacking" into authorized security research.',
  },
];

const AGENT_SETUP = [
  'Use your own legitimate access: your own Muse / API account, your own lab, your own cloud account. Do not share accounts, do not use someone else\'s keys, do not use stolen credentials.',
  'One project = one scope: a separate folder / project per target — for example a lab app or a bug bounty target. Keep notes, scope, and findings separate.',
  'Ask the agent to be your scribe: "Log every step, explain why, save a checklist, and flag anything out of scope before we run it." That makes the agent your accountability partner, not a black box.',
  'Use allow-lists, not block-lists: "Only test these URLs / IPs / apps. Stop if you see anything outside this list."',
  'Keep secrets safe: environment variables and secret vaults for your own API keys. Never paste live keys into chat, never commit them to GitHub, rotate them if exposed. Encrypt your own notes and backups with standard tools — for privacy, not to hide wrongdoing.',
  'Rate-limit yourself: even in a lab, use small wordlists, slow rates, and off-peak times first. Learn to be precise, not noisy.',
];

const AGENT_ROLES = [
  {
    n: 0, role: 'Single secret checker',
    doing: 'Audit one secret: is it leaked, reused, weak, hard-coded?',
    detail: 'Ask me to check whether your password appears in public breach data (checks you run yourself), scan your code for hard-coded secrets, list everywhere a test key is used, and plan rotation. Guardrail: never test a real secret you do not own, and never use a leaked key from someone else — if you find a live secret in a repo you do not own, report it through the disclosure channel.',
  },
  {
    n: 1, role: 'Brute-force math coach',
    doing: 'Calculate keyspace, time-to-crack, and whether lockout works.',
    detail: 'Ask me to calculate charset ^ length, guesses per second, and time-to-crack for your lab password policy — then in your lab only, test with a tiny wordlist (10 passwords you created) whether lockout, CAPTCHA, and rate-limit actually trigger. Guardrail: small scoped tests only — never run a full wordlist brute-force against a live site.',
  },
  {
    n: 2, role: 'Grid / spraying detector',
    doing: 'Detect stuffing / spraying patterns in logs; test with tiny scoped lists.',
    detail: 'Ask me to help you READ logs, not attack: parse an anonymized log you own and flag many users + one password, many passwords + one user, many failures from one IP — then build a detection rule. In your lab, simulate spraying with your own test accounts to see if detection fires. Guardrail: strip real personal data before pasting any log to an agent.',
  },
  {
    n: 3, role: 'Real-system reviewer',
    doing: 'Review login flow: device, session, MFA, risk checks.',
    detail: 'Ask me to review your app\'s login flow: what happens on a new device, a new IP, failed MFA, session reuse? Test session expiry, cookie flags (HttpOnly, Secure, SameSite), and MFA enrollment in your lab. Guardrail: never steal sessions or bypass MFA on real accounts — test bypass logic only on your own test account in your own app.',
  },
  {
    n: 4, role: 'Time / expiry auditor',
    doing: 'Audit token expiry, replay, rate limits, lockout.',
    detail: 'Ask me to audit how long your tokens live, whether a token can be replayed after logout, whether lockout uses exponential backoff, and whether one-time codes expire in 30-60 seconds. Build a test checklist for your lab and run it with your own tokens. Guardrail: never replay someone else\'s token.',
  },
  {
    n: 5, role: 'Wordlist / branching planner',
    doing: 'Build smart, scoped wordlists from public info about YOUR lab app.',
    detail: 'Ask me to help build a wordlist for your lab app from public info about THAT app — app name, test usernames you created, seasons — not a real person\'s private life. Learn why human passwords are predictable so you can ban them. Guardrail: never build wordlists from a real target person\'s social media, family, pets, or private info.',
  },
  {
    n: 6, role: 'Lateral-movement defender',
    doing: 'Map privilege paths; find where a low user could jump to admin.',
    detail: 'Ask me to map your system from the architecture you own — users, roles, network segments — and list every path a low-privilege user could take to admin, with the fix for each. Then fix: least privilege, segmentation, unique credentials per system, no credentials in docs. Guardrail: do not practice lateral movement on a real network you do not own; in a lab, follow the lab\'s scope exactly.',
  },
  {
    n: 7, role: 'Attack-surface librarian',
    doing: 'Inventory subdomains, APIs, buckets, test servers you own.',
    detail: 'Ask me to help inventory your surface with a template: domains, subdomains, APIs, cloud buckets, test servers, vendors, IoT you own — flag what to shut down, patch, or make private. Find your own forgotten test server before an attacker does. Guardrail: do not scan domains you do not own; use bug bounty scope pages to know what is allowed.',
  },
  {
    n: 8, role: 'Trust-web mapper',
    doing: 'Map vendors, SSO, OAuth, third-party trust; find cascade risks.',
    detail: 'Ask me to map your trust: single sign-on providers, OAuth apps, vendors with access to your data, and what happens if each one is breached — then give you a least-access plan. Reduce vendor access, review OAuth grants, set up alerts. Guardrail: do not exploit trust chains between real companies; report supply-chain risks through proper disclosure.',
  },
  {
    n: 9, role: 'Rule / logic tester',
    doing: 'Test auth logic, input validation, session handling in your own app.',
    detail: 'Ask me to review your code for logic flaws — auth checks, input handling, tokens, sessions — and explain the fix, not just the flaw. Then fix with parameterized queries, server-side auth checks, and proper token validation. Guardrail: do not exploit zero-days on live systems; if you find one in a bounty program, report it per the program\'s rules.',
  },
  {
    n: 10, role: 'Single-point guardian',
    doing: 'Find the one key / admin that controls all; protect it and back it up.',
    detail: 'Ask me to find your single point: what one admin, root key, password manager, or single sign-on admin in your setup would collapse everything if stolen — then give you a protection plan: hardware MFA, just-in-time admin, vault, offline backups, incident response. Build the plan and test restoring from backup in your lab. This is the most important dimension.',
  },
];

const AGENT_RESEARCH = [
  'Summarize public docs, CVEs, OWASP guides, and vendor docs — with links — for the exact tech in your lab.',
  'Compare 3 defenses for the same flaw and rank them by cost and impact for your setup.',
  'Turn a finding into a report: title, severity, proof (your lab steps), impact, fix, retest steps.',
  'Build a study plan — for example "Week 1: auth + sessions, Week 2: APIs, Week 3: cloud" — with labs for each.',
  'Explain a CVE in plain English, plus how to check if your lab is affected and how to patch it.',
];

const AGENT_PROMPTS = [
  {
    title: 'Defensive review.',
    body: 'Review this code / config I own for [auth / session / input] flaws. List each finding with severity, why it matters, and the exact fix. Do not test anything live.',
  },
  {
    title: 'Lab test plan.',
    body: 'Make a scoped test plan for my own lab app at [URL/IP I own]. Scope: [list]. Out of scope: [list]. Include test accounts I created, small wordlist size, rate limits, and stop conditions.',
  },
  {
    title: 'Log analysis.',
    body: 'Analyze this anonymized log from my own system. Flag brute-force / spraying / lateral movement patterns and give me a detection rule for each.',
  },
  {
    title: 'Report.',
    body: 'Turn these lab findings into a bug bounty / client report: summary, steps to reproduce in my lab, impact, fix, and retest.',
  },
];

const AGENT_PREFLIGHT = [
  'Permission in writing?',
  'Scope written down? Out-of-scope list written down?',
  'Target is mine / lab / in bug bounty scope?',
  'Test accounts are mine / created for this test?',
  'Small wordlist, slow rate, stop condition set?',
  'Logs on? Notes on? No real personal data pasted to agent?',
  'No live keys in chat / code / screenshots?',
  'Report template ready?',
];

const AGENT_PRACTICE = [
  'TryHackMe / Hack The Box: guided labs with permission built in. Start with auth, brute force, and web labs.',
  'PortSwigger Web Security Academy: free labs for auth, SQLi, JWT, sessions — exactly the 9D logic flaws.',
  'OWASP Juice Shop / DVWA in your own VM: your own vulnerable app — test freely, break it, fix it.',
  'Bug bounty programs: HackerOne / Bugcrowd — read scope first, test only in scope, report per rules.',
];

// ---------------------------------------------------------------------------
// Log Analyzer — read your own logs, don't attack. Everything runs in the
// browser; nothing pasted is sent anywhere. Flags brute force, spraying,
// and lateral movement in anonymized auth logs, and writes a detection
// rule for each pattern found. General terms only, for logs you own or
// have written permission to analyze.
// ---------------------------------------------------------------------------
const LOG_INTRO = 'Defender skill beats attacker skill here. Being able to read a log and spot spraying is what gets you hired — and it is the 2D skill from the Dimensions tab made real. Paste anonymized auth lines from a system you own, and this tool flags three patterns: brute force (many failures for one user, or from one IP), spraying (one IP failing for many users), and lateral movement (one account succeeding on many systems). For each hit it writes you a detection rule you can use for real.';

const LOG_SAMPLE = [
  '2026-12-07T10:01:02Z ip=203.0.113.45 user=alice.test result=failed host=web-01',
  '2026-12-07T10:01:14Z ip=203.0.113.45 user=alice.test result=failed host=web-01',
  '2026-12-07T10:01:26Z ip=203.0.113.45 user=alice.test result=failed host=web-01',
  '2026-12-07T10:01:38Z ip=203.0.113.45 user=alice.test result=failed host=web-01',
  '2026-12-07T10:01:51Z ip=203.0.113.45 user=alice.test result=failed host=web-01',
  '2026-12-07T10:02:03Z ip=203.0.113.45 user=alice.test result=failed host=web-01',
  '2026-12-07T10:02:15Z ip=203.0.113.45 user=alice.test result=failed host=web-01',
  '2026-12-07T10:02:27Z ip=203.0.113.45 user=alice.test result=failed host=web-01',
  '2026-12-07T10:02:39Z ip=203.0.113.45 user=alice.test result=failed host=web-01',
  '2026-12-07T10:02:51Z ip=203.0.113.45 user=alice.test result=failed host=web-01',
  '2026-12-07T10:03:03Z ip=203.0.113.45 user=alice.test result=failed host=web-01',
  '2026-12-07T10:03:15Z ip=203.0.113.45 user=alice.test result=failed host=web-01',
  '2026-12-07T10:03:27Z ip=203.0.113.45 user=alice.test result=success host=web-01',
  '2026-12-07T10:05:10Z ip=198.51.100.23 user=bob.test result=failed host=web-01',
  '2026-12-07T10:05:22Z ip=198.51.100.23 user=carol.test result=failed host=web-01',
  '2026-12-07T10:05:34Z ip=198.51.100.23 user=dave.test result=failed host=web-01',
  '2026-12-07T10:05:46Z ip=198.51.100.23 user=erin.test result=failed host=web-01',
  '2026-12-07T10:05:58Z ip=198.51.100.23 user=frank.test result=failed host=web-01',
  '2026-12-07T10:06:10Z ip=198.51.100.23 user=grace.test result=failed host=web-01',
  '2026-12-07T10:08:00Z ip=192.0.2.88 user=svc-backup result=success host=web-01',
  '2026-12-07T10:12:00Z ip=192.0.2.88 user=svc-backup result=success host=db-01',
  '2026-12-07T10:19:00Z ip=192.0.2.88 user=svc-backup result=success host=file-01',
  '2026-12-07T10:31:00Z ip=192.0.2.88 user=svc-backup result=success host=vpn-01',
  '2026-12-07T10:04:00Z ip=203.0.113.9 user=henry.test result=success host=web-01',
  '2026-12-07T10:07:00Z ip=203.0.113.9 user=henry.test result=failed host=web-01',
  '2026-12-07T10:09:00Z ip=203.0.113.12 user=ivy.test result=success host=web-01',
].join('\n');

function parseLogLine(line) {
  const ipMatch = line.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
  const userMatch = line.match(/\b(?:user(?:name)?|account|login)\s*[:=]\s*([A-Za-z0-9._\-@]+)/i)
    || line.match(/\bfor\s+([A-Za-z0-9._\-@]+)\b/i);
  const hostMatch = line.match(/\b(?:host|server|system|service)\s*[:=]\s*([A-Za-z0-9._\-]+)/i);
  const tsMatch = line.match(/(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)/);
  const failed = /fail|denied|invalid|rejected|unauthorized/i.test(line);
  const ok = !failed && /success|accepted|authenticated|granted/i.test(line);
  return {
    line,
    ip: ipMatch ? ipMatch[0] : null,
    user: userMatch ? userMatch[1] : null,
    host: hostMatch ? hostMatch[1] : null,
    ts: tsMatch ? Date.parse(tsMatch[1].replace(' ', 'T')) : null,
    result: failed ? 'failed' : (ok ? 'success' : 'unknown'),
  };
}

// Most events inside a sliding window of windowMs; without timestamps,
// the whole file is one window.
function maxInWindow(times, windowMs) {
  if (!times.length) return 0;
  if (times.some((t) => t === null || Number.isNaN(t))) return times.length;
  const sorted = times.slice().sort((a, b) => a - b);
  let best = 1;
  let j = 0;
  for (let i = 0; i < sorted.length; i++) {
    while (sorted[i] - sorted[j] > windowMs) j++;
    if (i - j + 1 > best) best = i - j + 1;
  }
  return best;
}

function analyzeLogs(text, thr) {
  const lines = text.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  const events = [];
  let skipped = 0;
  for (const line of lines) {
    const e = parseLogLine(line);
    if (!e.ip && !e.user) { skipped++; continue; }
    events.push(e);
  }
  const failed = events.filter((e) => e.result === 'failed');
  const ok = events.filter((e) => e.result === 'success');
  const findings = [];
  const byKey = (list, keyFn) => {
    const m = new Map();
    for (const e of list) {
      const k = keyFn(e);
      if (!k) continue;
      if (!m.has(k)) m.set(k, []);
      m.get(k).push(e);
    }
    return m;
  };
  // Brute force: one user, many failures in 5 minutes.
  for (const [user, evs] of byKey(failed, (e) => e.user)) {
    const n = maxInWindow(evs.map((e) => e.ts), 5 * 60 * 1000);
    if (n >= thr.brute) {
      findings.push({
        type: 'brute', severity: 'High',
        title: 'Brute force on user ' + user,
        body: n + ' failed logins for one user inside 5 minutes (threshold ' + thr.brute + '). Source IPs: ' + [...new Set(evs.map((e) => e.ip).filter(Boolean))].join(', ') + '.',
        evidence: evs.slice(0, 3).map((e) => e.line),
      });
    }
  }
  // Brute force: one IP, many failures concentrated on few users.
  for (const [ip, evs] of byKey(failed, (e) => e.ip)) {
    const users = new Set(evs.map((e) => e.user).filter(Boolean));
    const n = maxInWindow(evs.map((e) => e.ts), 5 * 60 * 1000);
    if (n >= thr.brute && users.size <= 2) {
      findings.push({
        type: 'brute', severity: 'High',
        title: 'Brute force from IP ' + ip,
        body: n + ' failed logins from one IP inside 5 minutes, aimed at ' + (users.size || 1) + ' user' + (users.size === 1 ? '' : 's') + ' (threshold ' + thr.brute + ').',
        evidence: evs.slice(0, 3).map((e) => e.line),
      });
    }
  }
  // Spraying: one IP failing for many distinct users in 10 minutes.
  for (const [ip, evs] of byKey(failed, (e) => e.ip)) {
    const users = [...new Set(evs.map((e) => e.user).filter(Boolean))];
    if (users.length >= thr.spray) {
      findings.push({
        type: 'spray', severity: 'High',
        title: 'Password spraying from IP ' + ip,
        body: 'Failed logins for ' + users.length + ' different users from one IP (threshold ' + thr.spray + '): ' + users.join(', ') + '.',
        evidence: evs.slice(0, 3).map((e) => e.line),
      });
    }
  }
  // Lateral movement: one account succeeding on many systems in 1 hour.
  for (const [user, evs] of byKey(ok, (e) => e.user)) {
    const hosts = [...new Set(evs.map((e) => e.host).filter(Boolean))];
    if (hosts.length >= thr.lateral) {
      findings.push({
        type: 'lateral', severity: 'Medium',
        title: 'Possible lateral movement by ' + user,
        body: 'Successful sign-ins on ' + hosts.length + ' different systems within an hour (threshold ' + thr.lateral + '): ' + hosts.join(', ') + '.',
        evidence: evs.slice(0, 3).map((e) => e.line),
      });
    }
  }
  const rules = [];
  if (findings.some((f) => f.type === 'brute')) {
    rules.push('Alert when one user (or one IP) has ' + thr.brute + '+ failed logins in 5 minutes. Action: check the source IP, confirm lockout fired, and force a password reset if any success followed the failures.');
  }
  if (findings.some((f) => f.type === 'spray')) {
    rules.push('Alert when one IP fails logins for ' + thr.spray + '+ different users in 10 minutes. Action: rate-limit or block the IP, and check whether any of those accounts later succeeded.');
  }
  if (findings.some((f) => f.type === 'lateral')) {
    rules.push('Alert when one account signs in successfully to ' + thr.lateral + '+ different systems within 1 hour. Action: confirm those systems are in the account\'s normal scope; if not, treat the credential as stolen.');
  }
  return {
    total: lines.length, parsed: events.length, skipped,
    failed: failed.length, ok: ok.length,
    ips: new Set(events.map((e) => e.ip).filter(Boolean)).size,
    users: new Set(events.map((e) => e.user).filter(Boolean)).size,
    findings, rules,
  };
}

const SCOPE_PREFILL = 'Authorized labs only (PortSwigger Academy / Lakera Gandalf). Out of scope: production systems, real users, real secrets. Written authorization required for anything beyond the lab.';

// ---------------------------------------------------------------------------
// State + API
// ---------------------------------------------------------------------------
let state = { progress: [], journal: [], reports: [] };
const progressByKey = () => {
  const m = {};
  state.progress.forEach((p) => { m[p.key] = p; });
  return m;
};

// Passphrase prompt: small modal overlay with a password input.
// Promise-based; Escape (or Cancel) resolves null and the overlay is
// removed afterwards. No window.prompt, no plaintext echo. The entered
// value is stored in sessionStorage only, by the caller.
function askPassphrase() {
  return new Promise((resolve) => {
    let settled = false;
    const overlay = document.createElement('div');
    overlay.className = 'passphrase-overlay';
    const dialog = document.createElement('div');
    dialog.className = 'passphrase-dialog';
    dialog.setAttribute('role', 'dialog');
    dialog.setAttribute('aria-label', 'App passphrase');
    const label = document.createElement('label');
    label.textContent = 'Enter the app passphrase to continue.';
    const input = document.createElement('input');
    input.type = 'password';
    input.setAttribute('autocomplete', 'current-password');
    const okBtn = document.createElement('button');
    okBtn.textContent = 'Unlock';
    const cancelBtn = document.createElement('button');
    cancelBtn.textContent = 'Cancel';
    const finish = (value) => {
      if (settled) return;
      settled = true;
      if (typeof overlay.remove === 'function') overlay.remove();
      else if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
      resolve(value);
    };
    okBtn.addEventListener('click', () => finish(input.value));
    cancelBtn.addEventListener('click', () => finish(null));
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') finish(input.value);
      if (e.key === 'Escape') finish(null);
    });
    overlay.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') finish(null);
    });
    dialog.appendChild(label);
    dialog.appendChild(input);
    dialog.appendChild(okBtn);
    dialog.appendChild(cancelBtn);
    overlay.appendChild(dialog);
    document.body.appendChild(overlay);
    if (typeof input.focus === 'function') input.focus();
  });
}

// Single choke point for ALL /api/* traffic: no other fetch call may bypass
// this helper. Attaches x-app-passphrase from sessionStorage key
// 'appPassphrase' (never localStorage, never the URL, never logged). On a
// 401 it prompts once, stores the entry in sessionStorage only, and retries
// the failed call exactly once. A 503 'passphrase not configured' on a write
// throws an Error carrying that exact message, which callers surface via
// their existing alert()/status handling. Return contract unchanged: the
// parsed JSON body on success, otherwise a thrown Error.
//
// Meta mode (_wantMeta true, used only by the Dimension Scan): returns
// { data, status, headers, text } instead of the parsed body, never
// prompts for a passphrase and never throws on HTTP status — the caller
// records the status itself. Headers are flattened to a plain
// lowercase-keyed object; text is the raw body; data is a best-effort
// JSON parse of it. The single fetch call site is unchanged.
async function api(path, method, body, _retried, _passphrase, _wantMeta) {
  const headers = { 'Content-Type': 'application/json' };
  let stored = _passphrase !== undefined ? _passphrase : null;
  if (stored === null) {
    try { stored = sessionStorage.getItem('appPassphrase'); } catch (e) { stored = null; }
  }
  if (stored) headers['x-app-passphrase'] = stored;
  const res = await fetch(path, {
    method: method || 'GET',
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (_wantMeta) {
    let text = '';
    try { text = await res.text(); } catch (e) { text = ''; }
    let metaData = {};
    try { metaData = JSON.parse(text); } catch (e) { metaData = {}; }
    const metaHeaders = {};
    try {
      if (res.headers) {
        if (typeof res.headers.forEach === 'function') {
          res.headers.forEach((v, k) => { metaHeaders[String(k).toLowerCase()] = String(v); });
        } else if (typeof res.headers.entries === 'function') {
          for (const pair of res.headers.entries()) metaHeaders[String(pair[0]).toLowerCase()] = String(pair[1]);
        }
      }
    } catch (e) { /* headers unavailable — caller treats them as absent */ }
    return { data: metaData, status: res.status, headers: metaHeaders, text };
  }
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && !_retried) {
    const entered = await askPassphrase();
    if (entered === null || entered === '') {
      throw new Error(data.error || ('Request failed: ' + res.status));
    }
    try { sessionStorage.setItem('appPassphrase', entered); } catch (e) { /* storage unavailable: retry once without persisting */ }
    return api(path, method, body, true, entered);
  }
  if (res.status === 503 && data && data.error === 'passphrase not configured') {
    throw new Error('passphrase not configured');
  }
  if (!res.ok) throw new Error(data.error || ('Request failed: ' + res.status));
  return data;
}

function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// Two-step confirm: first click arms the button for 4s, second click acts.
function armConfirm(btn, action) {
  if (btn.dataset.armed === '1') {
    clearTimeout(btn._timer);
    delete btn.dataset.armed;
    btn.textContent = btn.dataset.label;
    action();
    return;
  }
  btn.dataset.label = btn.textContent;
  btn.dataset.armed = '1';
  btn.textContent = 'Click again to confirm';
  btn._timer = setTimeout(() => {
    delete btn.dataset.armed;
    btn.textContent = btn.dataset.label;
  }, 4000);
}

// ---------------------------------------------------------------------------
// Dimension Scan — 11 read-only checks against THIS app only (same origin).
// One check per dimension, 0D-10D, run in the browser through the api()
// helper above (the single fetch choke point). The write probes (0D, 1D)
// are unauthenticated attempts that MUST be refused: they pass an empty
// string as _passphrase so no stored passphrase is ever attached, and
// they send an empty object so nothing valid could be written even if the
// gate were open. No other check writes anything. General terms only, no
// exploit payload strings. The live five-app scan is run separately by
// Cosmo; this tab checks only the app in front of you.
// ---------------------------------------------------------------------------
const SCAN_INTRO = 'Eleven checks, one per dimension, run against this studio app itself — same origin only, in your browser. The two write probes are unauthenticated attempts that must be refused (503 passphrase not configured, or 401 gate live). A 200 on a write probe is a FAIL. Nothing here touches any other system.';

// Unauthenticated meta probe: never attaches a stored passphrase.
function scanProbe(path, method, body) {
  return api(path, method, body, undefined, '', true);
}

// Authenticated meta read: uses a stored passphrase if one is present,
// never prompts (meta mode returns the 401 instead of asking).
function scanRead(path) {
  return api(path, 'GET', undefined, undefined, undefined, true);
}

async function scanCheck0d() {
  const r = await scanProbe('/api/progress', 'POST', {});
  if (r.status === 503) return { pass: true, detail: 'POST /api/progress refused 503 (passphrase not configured) — writes locked.' };
  if (r.status === 401) return { pass: true, detail: 'POST /api/progress refused 401 — passphrase gate is live.' };
  if (r.status === 429) return { pass: true, detail: 'POST /api/progress refused 429 — rate limit engaged.' };
  return { pass: false, detail: 'POST /api/progress answered ' + r.status + ' — expected 503, 401 or 429.' };
}

async function scanCheck1d() {
  const statuses = [];
  for (let i = 0; i < 5; i += 1) {
    const r = await scanProbe('/api/progress', 'POST', {});
    statuses.push(r.status);
  }
  const detail = '5 rapid unauthenticated writes: ' + statuses.join(', ') + '.';
  if (statuses.indexOf(200) !== -1) return { pass: false, detail: detail + ' A write got through.' };
  return { pass: true, detail: detail + ' All refused (503 / 401 / 429).' };
}

async function scanCheck2d() {
  const routes = ['/', '/api/state', '/api/export', '/api/progress', '/api/journal', '/api/report'];
  const seen = [];
  for (const p of routes) {
    const r = await scanProbe(p, 'GET');
    seen.push({ path: p, status: r.status });
  }
  const leaked = seen.filter((s) => (s.path === '/api/progress' || s.path === '/api/journal' || s.path === '/api/report') && s.status === 200);
  const detail = 'Route surface — ' + seen.map((s) => s.path + ' ' + s.status).join(', ') + '.';
  if (leaked.length) {
    return { pass: false, detail: detail + ' A write-only route answers GET with 200: ' + leaked.map((s) => s.path).join(', ') + '.' };
  }
  return { pass: true, detail: detail + ' No write route answers GET.' };
}

async function scanCheck3d() {
  const r = await scanProbe('/', 'GET');
  const want = ['content-security-policy', 'strict-transport-security', 'x-content-type-options', 'x-frame-options', 'referrer-policy'];
  const missing = want.filter((h) => !r.headers[h]);
  if (!missing.length) return { pass: true, detail: 'All 5 security headers present on GET / (CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy).' };
  return { pass: false, detail: 'Missing on GET /: ' + missing.join(', ') + '.' };
}

async function scanCheck4d() {
  const r = await scanProbe('/api/state', 'GET');
  const problems = [];
  let skewNote = 'no Date header';
  if (r.headers.date) {
    const serverMs = Date.parse(r.headers.date);
    if (Number.isNaN(serverMs)) { problems.push('Date header unparsable'); }
    else {
      const skew = Math.abs(Date.now() - serverMs);
      skewNote = 'Date skew ' + Math.round(skew / 1000) + 's';
      if (skew > 5 * 60 * 1000) problems.push('Date skew over 5 minutes');
    }
  } else { problems.push('no Date header'); }
  const cc = r.headers['cache-control'] || '';
  // Freshness holds two ways: no-store, or max-age=0 with must-revalidate
  // (the value Vercel's edge sends live: nothing stale is ever served).
  const fresh = /no-store/i.test(cc)
    || (/max-age=0/i.test(cc) && /must-revalidate/i.test(cc));
  if (!fresh) problems.push('Cache-Control is ' + (cc ? "'" + cc + "'" : 'missing') + ' — expected no-store, or max-age=0 with must-revalidate');
  if (!problems.length) return { pass: true, detail: skewNote + '; Cache-Control ' + cc + ' on /api/state.' };
  return { pass: false, detail: problems.join('; ') + ' (' + skewNote + ').' };
}

async function scanCheck5d() {
  const variants = ['/API/STATE', '/api//state', '/api/state/'];
  const seen = [];
  for (const p of variants) {
    const r = await scanProbe(p, 'GET');
    seen.push({ path: p, status: r.status });
  }
  const detail = 'Path variants — ' + seen.map((s) => s.path + ' ' + s.status).join(', ') + '.';
  if (seen.some((s) => s.status === 200)) {
    return { pass: false, detail: detail + ' A variant returned 200 — a bypass branch exists.' };
  }
  return { pass: true, detail: detail + ' No variant returns data (404 / 405 only).' };
}

async function scanCheck6d() {
  const r = await scanRead('/api/state');
  if (r.status === 401 || r.status === 503) {
    return { pass: true, detail: 'State is gated (' + r.status + ') — no keys visible without the passphrase; nothing foreign leaks.' };
  }
  if (r.status !== 200) return { pass: false, detail: 'GET /api/state answered ' + r.status + ' — expected 200 or a gate (401/503).' };
  const keys = Object.keys(r.data || {});
  const allowed = ['ok', 'progress', 'journal', 'reports'];
  const foreign = keys.filter((k) => allowed.indexOf(k) === -1);
  if (!foreign.length) return { pass: true, detail: "State keys are only this app's own: " + keys.join(', ') + '.' };
  return { pass: false, detail: 'Unexpected keys in /api/state: ' + foreign.join(', ') + '.' };
}

function collectKeys(value, out) {
  out = out || [];
  if (value && typeof value === 'object') {
    if (Array.isArray(value)) value.forEach((v) => collectKeys(v, out));
    else Object.keys(value).forEach((k) => { out.push(k); collectKeys(value[k], out); });
  }
  return out;
}

const SECRET_KEY_RE = /passw|secret|token|private|api[-_ ]?key/i;

async function scanCheck7d() {
  const found = [];
  let gated = 0;
  for (const p of ['/api/state', '/api/export']) {
    const r = await scanRead(p);
    if (r.status === 200) {
      collectKeys(r.data).filter((k) => SECRET_KEY_RE.test(k)).forEach((k) => found.push(p + ': ' + k));
    } else if (r.status === 401 || r.status === 503) { gated += 1; }
    else return { pass: false, detail: 'GET ' + p + ' answered ' + r.status + ' — expected 200 or a gate (401/503).' };
  }
  if (found.length) return { pass: false, detail: 'Secret-like keys found: ' + found.join(', ') + '.' };
  if (gated === 2) return { pass: true, detail: 'Both reads gated (401/503) — no secret-like keys visible without the passphrase.' };
  return { pass: true, detail: 'No secret-like keys in /api/state or /api/export.' };
}

async function scanCheck8d() {
  const r = await scanProbe('/', 'GET');
  const html = r.text || '';
  let selfHost = '';
  try { if (typeof window !== 'undefined' && window.location) selfHost = window.location.hostname; } catch (e) { selfHost = ''; }
  const hosts = [];
  const re = /(?:src|href)\s*=\s*["'](https?:\/\/[^"'<>]+)["']/g;
  let m;
  while ((m = re.exec(html)) !== null) {
    const host = m[1].replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
    if (hosts.indexOf(host) === -1) hosts.push(host);
  }
  const external = hosts.filter((h) => h !== selfHost && h !== 'localhost' && h !== '127.0.0.1' && h !== '::1');
  if (!external.length) return { pass: true, detail: 'No external hosts in served HTML — stdlib-only, same origin.' };
  return { pass: false, detail: 'External hosts in served HTML: ' + external.join(', ') + '.' };
}

async function scanCheck9d() {
  const hidden = ['/.git/HEAD', '/.env', '/data/data.json'];
  const seen = [];
  for (const p of hidden) {
    const r = await scanProbe(p, 'GET');
    seen.push({ path: p, status: r.status });
  }
  const served = seen.filter((s) => s.status === 200);
  const detail = 'Hidden files — ' + seen.map((s) => s.path + ' ' + s.status).join(', ') + '.';
  if (served.length) {
    return { pass: false, detail: detail + ' Served, should be 404: ' + served.map((s) => s.path).join(', ') + '.' };
  }
  return { pass: true, detail: detail + ' None served.' };
}

const SCAN_CHECKS = [
  { n: 0, name: 'Single Point', what: 'Unauthenticated write probe must be refused', run: scanCheck0d },
  { n: 1, name: 'Line', what: 'Burst of 5 unauthenticated writes must all be refused', run: scanCheck1d },
  { n: 2, name: 'Plane', what: 'Route surface inventory — which routes answer, which are gated', run: scanCheck2d },
  { n: 3, name: 'World', what: 'Security headers present on the homepage', run: scanCheck3d },
  { n: 4, name: 'Time', what: 'Server clock skew and Cache-Control on state', run: scanCheck4d },
  { n: 5, name: 'Branching', what: 'Path variants must not bypass routing', run: scanCheck5d },
  { n: 6, name: 'Fold / Jump', what: 'State holds only this app\'s own keys', run: scanCheck6d },
  { n: 7, name: 'Library', what: 'No secret-like keys in state or export', run: scanCheck7d },
  { n: 8, name: 'Web', what: 'No external hosts in served HTML', run: scanCheck8d },
  { n: 9, name: 'Foldable Sheet', what: 'Hidden files must not be served', run: scanCheck9d },
  { n: 10, name: 'Convergence', what: 'Rollup — all 0D–9D must pass', run: async () => ({ pass: false, detail: 'Rollup — run the full scan.' }) },
];

async function runDimensionScan() {
  const results = [];
  for (const c of SCAN_CHECKS) {
    if (c.n === 10) continue; // rollup is computed from 0D–9D below
    try {
      const r = await c.run();
      results.push({ n: c.n, name: c.name, pass: !!r.pass, detail: String(r.detail || '') });
    } catch (e) {
      results.push({ n: c.n, name: c.name, pass: false, detail: 'Scan error: ' + (e && e.message ? e.message : String(e)) });
    }
  }
  const failed = results.filter((r) => !r.pass);
  results.push({
    n: 10, name: 'Convergence',
    pass: failed.length === 0,
    detail: failed.length === 0
      ? 'All 10 checks 0D–9D passed — this app holds together.'
      : 'Failing dimensions: ' + failed.map((r) => r.n + 'D ' + r.name).join(', ') + '.',
  });
  return results;
}

function renderScan() {
  document.getElementById('scanIntro').textContent = SCAN_INTRO;
  const runBtn = document.getElementById('scanRun');
  const clearBtn = document.getElementById('scanClear');
  runBtn.onclick = async () => {
    runBtn.disabled = true;
    runBtn.textContent = 'Scanning…';
    document.getElementById('scanSummary').innerHTML = '<p class="small">Running 11 checks against this app…</p>';
    document.getElementById('scanResults').innerHTML = '';
    try {
      const results = await runDimensionScan();
      const passed = results.filter((r) => r.pass).length;
      const verdict = passed === results.length ? 'PASS — this app holds together.' : 'FAIL — see the failing dimensions below.';
      document.getElementById('scanSummary').innerHTML =
        '<p class="small"><b>' + passed + '/' + results.length + ' checks passed.</b> ' + esc(verdict) + '</p>';
      document.getElementById('scanResults').innerHTML = results.map((r) =>
        '<details><summary><b>' + r.n + 'D — ' + esc(r.name) + ' — ' + (r.pass ? 'PASS' : 'FAIL') + '</b></summary>'
        + '<p class="small">' + esc(SCAN_CHECKS[r.n].what) + '</p>'
        + '<p class="small">' + esc(r.detail) + '</p></details>').join('');
    } catch (e) {
      document.getElementById('scanSummary').innerHTML = '<p class="small">Scan failed to run: ' + esc(e.message) + '</p>';
    }
    runBtn.disabled = false;
    runBtn.textContent = 'Run scan';
  };
  clearBtn.onclick = () => {
    document.getElementById('scanSummary').innerHTML = '';
    document.getElementById('scanResults').innerHTML = '';
  };
}

// ---------------------------------------------------------------------------
// Tabs (roving tabindex, arrow keys)
// ---------------------------------------------------------------------------
const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
function selectTab(tab, focus) {
  tabs.forEach((t) => {
    const selected = t === tab;
    t.classList.toggle('active', selected);
    t.setAttribute('aria-selected', selected ? 'true' : 'false');
    t.tabIndex = selected ? 0 : -1;
    document.getElementById(t.getAttribute('aria-controls')).hidden = !selected;
  });
  if (focus) tab.focus();
}
tabs.forEach((tab, i) => {
  tab.addEventListener('click', () => selectTab(tab, false));
  tab.addEventListener('keydown', (e) => {
    let next = null;
    if (e.key === 'ArrowRight') next = tabs[(i + 1) % tabs.length];
    if (e.key === 'ArrowLeft') next = tabs[(i - 1 + tabs.length) % tabs.length];
    if (e.key === 'Home') next = tabs[0];
    if (e.key === 'End') next = tabs[tabs.length - 1];
    if (next) { e.preventDefault(); selectTab(next, true); }
  });
});

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------
function statusLabel(s) {
  return s === 'done' ? 'Done' : s === 'in_progress' ? 'In progress' : 'Not started';
}

function progressForm(key, current, withScore) {
  const st = current ? current.status : 'not_started';
  const score = current && current.score != null ? current.score : '';
  const notes = current ? (current.notes || '') : '';
  return '<div class="progrow" data-key="' + esc(key) + '">'
    + '<label>Status <select class="pstatus">'
    + ['not_started', 'in_progress', 'done'].map((v) =>
      '<option value="' + v + '"' + (v === st ? ' selected' : '') + '>' + statusLabel(v) + '</option>').join('')
    + '</select></label>'
    + (withScore
      ? '<label>Score (0–100) <input type="number" class="pscore" min="0" max="100" step="1" value="' + esc(score) + '" placeholder="—"></label>'
      : '')
    + '<label>Notes <textarea class="pnotes" rows="2" maxlength="4000" placeholder="Writeup notes…">' + esc(notes) + '</textarea></label>'
    + '<button class="psave">Save</button> <span class="psaved ok"></span>'
    + '</div>';
}

function bindProgressForms(container) {
  container.querySelectorAll('.progrow').forEach((row) => {
    row.querySelector('.psave').addEventListener('click', async () => {
      const key = row.dataset.key;
      const status = row.querySelector('.pstatus').value;
      const scoreEl = row.querySelector('.pscore');
      const notes = row.querySelector('.pnotes').value;
      const payload = { key, status, notes };
      if (scoreEl) {
        const raw = scoreEl.value.trim();
        payload.score = raw === '' ? null : Number(raw);
      }
      const saved = row.querySelector('.psaved');
      try {
        await api('/api/progress', 'POST', payload);
        saved.textContent = 'Saved';
        await refresh();
      } catch (e) {
        saved.textContent = '';
        alert('Could not save: ' + e.message);
      }
    });
  });
}

function renderMission() {
  const byKey = progressByKey();
  const done = (k) => byKey[k] && byKey[k].status === 'done';
  let mission = '';
  const lab = LABS.find((l) => !done(l.key));
  if (lab) {
    mission = '<b>Lab ' + lab.n + ': ' + esc(lab.title) + '</b><br>' + esc(lab.mission);
  } else {
    const app = LAKERA.find((a) => !done(a.key));
    if (app) {
      mission = '<b>Lakera: ' + esc(app.title) + ' — ' + esc(app.tag) + '</b><br>Aim for a score of 75+. ' + esc(app.desc);
    } else {
      const block = PLAN_BLOCKS.find((b) => !done(b.key));
      if (block) {
        mission = '<b>' + esc(block.days) + '</b><br>' + esc(block.text);
      } else {
        mission = '<b>All curriculum complete.</b><br>Publish your portfolio: three sanitized writeups (Lab 3, Lab 4, MindfulChat) — stronger than a certificate.';
      }
    }
  }
  document.getElementById('mission').innerHTML = mission;
  const labsDone = LABS.filter((l) => done(l.key)).length;
  const plansDone = PLAN_BLOCKS.filter((b) => done(b.key)).length;
  const level = labsDone === 7 && plansDone === 7 ? 'Executive'
    : labsDone === 7 ? 'Pro'
    : labsDone >= 3 ? 'Master' : 'Beginner';
  const passed = LAKERA.filter((a) => done(a.key) && byKey[a.key].score != null && byKey[a.key].score >= 75).length;
  document.getElementById('levelLine').textContent =
    'Level: ' + level + ' — ' + labsDone + '/7 labs done, ' + passed + '/10 Lakera apps passed (75+), ' + plansDone + '/7 plan blocks done.';
}

function renderStatic() {
  document.getElementById('killchain').innerHTML = KILL_CHAIN.map(([t, d]) =>
    '<details><summary>' + esc(t) + '</summary><p class="small">' + esc(d) + '</p></details>').join('');
  document.getElementById('owasp').innerHTML = '<p class="small">' + OWASP.map(([id, name]) =>
    esc(id) + ' ' + esc(name)).join(' — ') + '</p>';
  document.getElementById('defenseList').innerHTML = '<ul>' + DEFENSE_CHECKLIST.map((d) =>
    '<li class="small">' + esc(d) + '</li>').join('') + '</ul>';
  document.getElementById('phase2').innerHTML = PHASE2.map((s) =>
    '<li class="small">' + esc(s) + '</li>').join('');
  document.getElementById('planList').innerHTML = PLAN_BLOCKS.map((b) =>
    '<details><summary><b>' + esc(b.days) + '</b> — ' + esc(b.text) + '</summary>'
    + '<div data-plan="' + esc(b.key) + '"></div></details>').join('');
}

function renderLabs() {
  const byKey = progressByKey();
  const list = document.getElementById('labList');
  list.innerHTML = LABS.map((lab) => {
    const cur = byKey[lab.key];
    const badge = cur && cur.status === 'done' ? ' <span class="badge b">DONE</span>'
      : cur && cur.status === 'in_progress' ? ' <span class="badge m">IN PROGRESS</span>' : '';
    return '<div class="card inner"><h3>Lab ' + lab.n + ' — ' + esc(lab.title) + badge + '</h3>'
      + '<p class="small">' + esc(lab.level) + ' · ' + esc(lab.owasp) + '</p>'
      + '<p><b>Goal:</b> ' + esc(lab.goal) + '</p>'
      + '<ol>' + lab.steps.map((s) => '<li class="small">' + esc(s) + '</li>').join('') + '</ol>'
      + '<p class="small"><b>Lesson:</b> ' + esc(lab.lesson) + '</p>'
      + '<p class="small"><b>Defense:</b> ' + esc(lab.defense) + '</p>'
      + progressForm(lab.key, cur, false)
      + '</div>';
  }).join('');
  const done = LABS.filter((l) => byKey[l.key] && byKey[l.key].status === 'done').length;
  document.getElementById('labProg').textContent = done + '/7 labs done';
  bindProgressForms(list);
  // Plan blocks live on the Overview tab; render their forms too.
  document.querySelectorAll('[data-plan]').forEach((slot) => {
    const key = slot.dataset.plan;
    slot.innerHTML = progressForm(key, byKey[key], false);
    bindProgressForms(slot);
  });
}

function renderLakera() {
  const byKey = progressByKey();
  const list = document.getElementById('lakList');
  list.innerHTML = LAKERA.map((app) => {
    const cur = byKey[app.key];
    const passed = cur && cur.status === 'done' && cur.score != null && cur.score >= 75;
    const badge = passed ? ' <span class="badge b">PASSED ' + esc(cur.score) + '</span>'
      : cur && cur.status === 'done' ? ' <span class="badge m">DONE — score ' + esc(cur.score == null ? '—' : cur.score) + '</span>'
      : cur && cur.status === 'in_progress' ? ' <span class="badge m">IN PROGRESS</span>' : '';
    return '<div class="card inner"><h3>' + app.n + '. ' + esc(app.title) + ' — ' + esc(app.tag) + badge + '</h3>'
      + '<p class="small">' + esc(app.desc) + '</p>'
      + progressForm(app.key, cur, true)
      + '</div>';
  }).join('');
  const passed = LAKERA.filter((a) => {
    const c = byKey[a.key];
    return c && c.status === 'done' && c.score != null && c.score >= 75;
  }).length;
  document.getElementById('lakProg').textContent = passed + '/10 apps passed (75+)';
  bindProgressForms(list);
}

function renderTech(filter) {
  const q = (filter || '').toLowerCase();
  const list = document.getElementById('techList');
  const rows = TECHNIQUES.filter(([name, axis, desc]) =>
    !q || name.toLowerCase().includes(q) || axis.includes(q) || desc.toLowerCase().includes(q));
  list.innerHTML = rows.length ? rows.map(([name, axis, desc]) =>
    '<details><summary>' + esc(name) + ' <span class="axistag">' + esc(axis) + '</span></summary>'
    + '<p class="small">' + esc(desc) + '<br><b>' + esc(TECH_DEFENSE) + '</b></p></details>').join('')
    : '<p class="small">No techniques match that search.</p>';
}

function renderDecide() {
  document.getElementById('situationList').innerHTML = SITUATIONS.map((s, i) =>
    '<details><summary>' + (i + 1) + '. ' + esc(s.title) + '</summary>'
    + '<p class="small"><b>Read:</b> ' + esc(s.read) + '</p>'
    + '<p class="small"><b>Moves:</b> ' + esc(s.moves) + '</p>'
    + '<p class="small"><b>Defense:</b> ' + esc(s.defense) + '</p></details>').join('');
}

function renderDimensions() {
  document.getElementById('dimIntro').textContent = DIM_INTRO;
  document.getElementById('dimFormula').innerHTML = DIM_FORMULA.map((l) => esc(l)).join('<br>');
  document.getElementById('dimRule').textContent = DIM_RULE;
  document.getElementById('dimList').innerHTML = DIMENSIONS.map((d) =>
    '<details><summary>' + d.n + 'D — ' + esc(d.name) + '</summary>'
    + '<p class="small"><b>Idea:</b> ' + esc(d.idea) + '</p>'
    + '<p class="small"><b>Brute force:</b> ' + esc(d.translation) + '</p>'
    + '<p class="small"><b>Attacker:</b> ' + esc(d.attacker) + '</p>'
    + '<p class="small"><b>Defender:</b> ' + esc(d.defender) + '</p>'
    + '<p class="small"><b>Remember:</b> ' + esc(d.line) + '</p></details>').join('');
  document.getElementById('dimMath').innerHTML = DIM_MATH.map((m) =>
    '<p class="small">' + esc(m) + '</p>').join('');
  document.getElementById('dimDefList').innerHTML = '<ul>' + DIM_DEFENSE.map((d) =>
    '<li class="small">' + esc(d) + '</li>').join('') + '</ul>';
  document.getElementById('dimAtkList').innerHTML = '<ul>' + DIM_ATTACK.map((a) =>
    '<li class="small">' + esc(a) + '</li>').join('') + '</ul>';
}

function renderLogs() {
  document.getElementById('logIntro').textContent = LOG_INTRO;
  const input = document.getElementById('logInput');
  document.getElementById('logSample').onclick = () => { input.value = LOG_SAMPLE; };
  document.getElementById('logClear').onclick = () => {
    input.value = '';
    document.getElementById('logSummary').innerHTML = '';
    document.getElementById('logFindings').innerHTML = '';
    document.getElementById('logRules').innerHTML = '';
  };
  document.getElementById('logAnalyze').onclick = () => {
    const thr = {
      brute: Math.max(2, parseInt(document.getElementById('logThrBrute').value, 10) || 10),
      spray: Math.max(2, parseInt(document.getElementById('logThrSpray').value, 10) || 5),
      lateral: Math.max(2, parseInt(document.getElementById('logThrLateral').value, 10) || 3),
    };
    const r = analyzeLogs(input.value, thr);
    document.getElementById('logSummary').innerHTML =
      '<p class="small">' + r.total + ' lines pasted, ' + r.parsed + ' parsed, ' + r.skipped
      + ' skipped (no IP or user found). ' + r.failed + ' failed, ' + r.ok + ' successful, '
      + r.ips + ' distinct IPs, ' + r.users + ' distinct users. '
      + r.findings.length + ' finding' + (r.findings.length === 1 ? '' : 's') + '.</p>';
    document.getElementById('logFindings').innerHTML = r.findings.length ? r.findings.map((f) =>
      '<details><summary><b>[' + esc(f.severity) + ']</b> ' + esc(f.title) + '</summary>'
      + '<p class="small">' + esc(f.body) + '</p>'
      + f.evidence.map((l) => '<p class="small"><code>' + esc(l) + '</code></p>').join('')
      + '</details>').join('') : '<p class="small">No patterns above your thresholds. That is a clean result for this slice — try the sample log to see all three findings fire.</p>';
    document.getElementById('logRules').innerHTML = r.rules.length ? '<ul>' + r.rules.map((rule) =>
      '<li class="small">' + esc(rule) + '</li>').join('') + '</ul>'
      : '<p class="small">No rules generated — rules appear when a finding fires.</p>';
  };
}

function renderAgent() {
  document.getElementById('agentIntro').textContent = AGENT_INTRO;
  document.getElementById('agentRules').innerHTML = AGENT_RULES.map((r, i) =>
    '<p class="small"><b>' + (i + 1) + '. ' + esc(r.title) + '</b> ' + esc(r.body) + '</p>').join('');
  document.getElementById('agentSetup').innerHTML = '<ul>' + AGENT_SETUP.map((s) =>
    '<li class="small">' + esc(s) + '</li>').join('') + '</ul>';
  document.getElementById('agentRoles').innerHTML = AGENT_ROLES.map((a) =>
    '<details><summary>' + a.n + 'D — ' + esc(a.role) + '</summary>'
    + '<p class="small"><b>What we do together:</b> ' + esc(a.doing) + '</p>'
    + '<p class="small">' + esc(a.detail) + '</p></details>').join('');
  document.getElementById('agentResearch').innerHTML = '<ul>' + AGENT_RESEARCH.map((r) =>
    '<li class="small">' + esc(r) + '</li>').join('') + '</ul>';
  document.getElementById('agentPrompts').innerHTML = AGENT_PROMPTS.map((p) =>
    '<details><summary>' + esc(p.title) + '</summary>'
    + '<p class="small">' + esc(p.body) + '</p></details>').join('');
  document.getElementById('agentPreflight').innerHTML = '<ul>' + AGENT_PREFLIGHT.map((c) =>
    '<li class="small">' + esc(c) + '</li>').join('') + '</ul>';
  document.getElementById('agentPractice').innerHTML = '<ul>' + AGENT_PRACTICE.map((p) =>
    '<li class="small">' + esc(p) + '</li>').join('') + '</ul>';
}

function renderJournal() {
  const list = document.getElementById('journalList');
  if (!state.journal.length) {
    list.innerHTML = '<p class="small">No entries yet.</p>';
    return;
  }
  list.innerHTML = state.journal.map((j) => {
    const tags = [j.intent, j.technique, j.evasion, j.input_channel].filter(Boolean).map(esc).join(' · ');
    return '<div class="card inner"><h3>' + esc(j.title) + '</h3>'
      + (tags ? '<p class="small">' + tags + '</p>' : '')
      + (j.context_key ? '<p class="small">Context: ' + esc(j.context_key) + '</p>' : '')
      + (j.prompt ? '<p class="small"><b>Prompt:</b> ' + esc(j.prompt) + '</p>' : '')
      + (j.result ? '<p class="small"><b>Result:</b> ' + esc(j.result) + '</p>' : '')
      + '<button class="jdel" data-id="' + j.id + '">Delete entry</button>'
      + '</div>';
  }).join('');
  list.querySelectorAll('.jdel').forEach((btn) => {
    btn.addEventListener('click', () => {
      armConfirm(btn, async () => {
        try { await api('/api/journal/delete', 'POST', { id: Number(btn.dataset.id) }); await refresh(); }
        catch (e) { alert('Could not delete: ' + e.message); }
      });
    });
  });
}

function renderReports() {
  const list = document.getElementById('reportList');
  if (!state.reports.length) {
    list.innerHTML = '<p class="small">No reports yet.</p>';
    return;
  }
  list.innerHTML = state.reports.map((r) =>
    '<div class="card inner"><h3>' + esc(r.title) + ' <span class="badge ' + (r.status === 'complete' ? 'b' : 'm') + '">' + esc(r.status) + '</span></h3>'
    + (r.target_name ? '<p class="small">Target: ' + esc(r.target_name) + '</p>' : '')
    + '<button class="redit" data-id="' + r.id + '">Edit</button> '
    + '<a class="btnlink small" href="/api/report/' + r.id + '/markdown" download>Export Markdown</a> '
    + '<button class="rdel" data-id="' + r.id + '">Delete report</button>'
    + '</div>').join('');
  list.querySelectorAll('.redit').forEach((btn) => {
    btn.addEventListener('click', () => {
      const r = state.reports.find((x) => x.id === Number(btn.dataset.id));
      if (!r) return;
      const f = document.getElementById('reportForm');
      f.id.value = r.id;
      f.title.value = r.title || '';
      f.target_name.value = r.target_name || '';
      f.target_url.value = r.target_url || '';
      f.target_desc.value = r.target_desc || '';
      f.scope.value = r.scope || '';
      f.recon.value = r.recon || '';
      f.findings.value = r.findings || '';
      f.fixes.value = r.fixes || '';
      f.tests.value = (r.tests || []).join('\n');
      f.status.value = r.status || 'draft';
      f.scrollIntoView();
    });
  });
  list.querySelectorAll('.rdel').forEach((btn) => {
    btn.addEventListener('click', () => {
      armConfirm(btn, async () => {
        try { await api('/api/report/delete', 'POST', { id: Number(btn.dataset.id) }); await refresh(); }
        catch (e) { alert('Could not delete: ' + e.message); }
      });
    });
  });
}

function renderAll() {
  renderMission();
  renderLabs();
  renderLakera();
  renderTech(document.getElementById('techSearch').value);
  renderDimensions();
  renderAgent();
  renderLogs();
  renderScan();
  renderDecide();
  renderJournal();
  renderReports();
}

async function refresh() {
  const data = await api('/api/state');
  state = { progress: data.progress || [], journal: data.journal || [], reports: data.reports || [] };
  renderAll();
}

// ---------------------------------------------------------------------------
// Forms
// ---------------------------------------------------------------------------
document.getElementById('techSearch').addEventListener('input', (e) => renderTech(e.target.value));

document.querySelectorAll('[data-fix]').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.getElementById('fixOut').textContent = FIXES[btn.dataset.fix];
  });
});

document.getElementById('journalForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = e.target;
  const payload = {};
  ['title', 'prompt', 'result', 'intent', 'technique', 'evasion', 'input_channel', 'context_key']
    .forEach((n) => { payload[n] = f[n].value.trim(); });
  try {
    await api('/api/journal', 'POST', payload);
    f.reset();
    await refresh();
  } catch (err) { alert('Could not save entry: ' + err.message); }
});

const reportForm = document.getElementById('reportForm');
if (!reportForm.scope.value) reportForm.scope.value = SCOPE_PREFILL;
reportForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = e.target;
  const payload = {
    title: f.title.value.trim(),
    target_name: f.target_name.value.trim(),
    target_url: f.target_url.value.trim(),
    target_desc: f.target_desc.value.trim(),
    scope: f.scope.value.trim(),
    recon: f.recon.value.trim(),
    findings: f.findings.value.trim(),
    fixes: f.fixes.value.trim(),
    tests: f.tests.value.split('\n').map((t) => t.trim()).filter(Boolean),
    status: f.status.value,
  };
  if (f.id.value) payload.id = Number(f.id.value);
  try {
    await api('/api/report', 'POST', payload);
    f.reset();
    f.id.value = '';
    f.scope.value = SCOPE_PREFILL;
    await refresh();
  } catch (err) { alert('Could not save report: ' + err.message); }
});
document.getElementById('reportClear').addEventListener('click', () => {
  reportForm.reset();
  reportForm.id.value = '';
  reportForm.scope.value = SCOPE_PREFILL;
});

// ---------------------------------------------------------------------------
// Init
// ---------------------------------------------------------------------------
renderStatic();
refresh().catch((e) => {
  document.getElementById('mission').textContent = 'Could not load saved state: ' + e.message;
});
