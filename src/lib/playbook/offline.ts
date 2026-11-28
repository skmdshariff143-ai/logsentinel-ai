import { isIP } from 'node:net';
import type { AttackCategory } from '../detection/types';
import type { Playbook, PlaybookInput } from './types';

export const PLACEHOLDER_IP = '<ATTACKER_IP>';

/** Strict IPv4/IPv6 literal check; anything else becomes a placeholder so it can never reach a shell command. */
export function safeIp(ip: string | null | undefined): string {
  return typeof ip === 'string' && /^[0-9a-fA-F:.]+$/.test(ip) && isIP(ip) !== 0 ? ip : PLACEHOLDER_IP;
}

type Spec = Omit<Playbook, 'attack_category' | 'severity' | 'confidence_score' | 'containment_commands'> & { commands: (ip: string) => string[] };

const ipt = (ip: string) => (ip.includes(':') ? 'ip6tables' : 'iptables');
const webBlock = (ip: string) => [
  `sudo ufw deny from ${ip} to any`,
  `sudo ${ipt(ip)} -I INPUT -s ${ip} -j DROP`,
  `echo "deny ${ip};" | sudo tee -a /etc/nginx/conf.d/blocklist.conf`,
  'sudo nginx -t',
  'sudo systemctl reload nginx',
];
const sshBlock = (ip: string) => [
  `sudo fail2ban-client set sshd banip ${ip}`,
  `sudo ufw deny from ${ip} to any port 22`,
  `sudo ${ipt(ip)} -I INPUT -s ${ip} -p tcp --dport 22 -j DROP`,
];

const SPECS: Record<AttackCategory, Spec> = {
  'SQL Injection': {
    mitre_tactic: 'Initial Access',
    mitre_technique_id: 'T1190',
    mitre_technique_name: 'Exploit Public-Facing Application',
    plain_english_explanation:
      'The source tried to smuggle database commands (such as UNION SELECT or an always-true OR condition) into a request parameter. If the application builds SQL by string concatenation, this lets an attacker read, change or delete data. Check the database and application logs for the same IP and confirm the request was rejected or parameterised.',
    commands: webBlock,
    long_term_hardening: [
      'Use parameterised queries / prepared statements for every database call; never concatenate user input into SQL.',
      'Run the application database account with least privilege (no DROP, no access to information_schema where avoidable).',
      'Put a WAF (for example ModSecurity with the OWASP Core Rule Set) in front of the application.',
      'Validate input against allowlists (types, lengths, formats) at the API boundary.',
      'Return generic error pages so SQL errors are never exposed to clients.',
      'Alert on spikes of 500 responses and on SQL keywords in query strings.',
    ],
  },
  'Cross-Site Scripting': {
    mitre_tactic: 'Initial Access',
    mitre_technique_id: 'T1190',
    mitre_technique_name: 'Exploit Public-Facing Application',
    plain_english_explanation:
      'The source sent HTML or JavaScript (script tags, event handlers, javascript: links) inside a request. If the page reflects or stores it without encoding, the code runs in other visitors\' browsers and can steal sessions or perform actions as them. Review whether the reflected value appears unescaped in responses.',
    commands: webBlock,
    long_term_hardening: [
      'Encode output contextually (HTML, attribute, JS, URL) using the framework\'s templating auto-escape.',
      'Set a strict Content-Security-Policy that blocks inline scripts.',
      'Mark session cookies HttpOnly, Secure and SameSite=Lax or Strict.',
      'Sanitise any user-supplied rich text with a maintained library such as DOMPurify.',
      'Add X-Content-Type-Options: nosniff and correct Content-Type headers.',
      'Include XSS payload tests in the CI security suite.',
    ],
  },
  'Path Traversal': {
    mitre_tactic: 'Initial Access',
    mitre_technique_id: 'T1190',
    mitre_technique_name: 'Exploit Public-Facing Application',
    plain_english_explanation:
      'The request used ../ sequences (possibly URL-encoded) or direct system file names such as /etc/passwd to escape the web root and read files the application never meant to serve. Confirm the response status and size: a 200 with a large body means files may have leaked.',
    commands: webBlock,
    long_term_hardening: [
      'Resolve and canonicalise file paths, then verify they stay inside the intended base directory.',
      'Map user input to file identifiers (IDs) instead of accepting file names or paths.',
      'Run the web server as an unprivileged user with read access limited to the web root.',
      'Disable directory listing and remove backup or sample files from the web root.',
      'Normalise and reject encoded traversal sequences at the reverse proxy.',
      'Use a chroot, container or read-only filesystem for the application.',
    ],
  },
  'Command Injection': {
    mitre_tactic: 'Initial Access',
    mitre_technique_id: 'T1190',
    mitre_technique_name: 'Exploit Public-Facing Application',
    plain_english_explanation:
      'The request contained shell metacharacters (; | && backticks $( )) followed by commands such as cat, wget or a reverse shell. If the application passes input to a shell, the attacker can run commands on the server (follow-on technique T1059, Command and Scripting Interpreter). Treat any 200 response as a possible compromise and inspect the host for new processes, outbound connections and files.',
    commands: webBlock,
    long_term_hardening: [
      'Avoid shelling out; use language APIs, and when unavoidable pass arguments as arrays with no shell.',
      'Validate input with strict allowlists before it reaches any process-spawning code.',
      'Run the service under a locked-down account, with seccomp/AppArmor and no outbound internet by default.',
      'Block egress traffic from web servers except to required destinations.',
      'Monitor process execution (auditd/EDR) for shells spawned by the web server.',
      'Patch the framework and dependencies, and scan for known RCE CVEs.',
    ],
  },
  'Brute Force': {
    mitre_tactic: 'Credential Access',
    mitre_technique_id: 'T1110.001',
    mitre_technique_name: 'Brute Force: Password Guessing',
    plain_english_explanation:
      'One address made many failed SSH password attempts in a short time, a typical automated password-guessing attack. The real danger is a success: check for an "Accepted" login from the same IP after the failures, and if one exists, treat that account and host as compromised.',
    commands: sshBlock,
    long_term_hardening: [
      'Disable SSH password authentication (PasswordAuthentication no) and use keys only.',
      'Set PermitRootLogin no and restrict users with AllowUsers or AllowGroups.',
      'Run fail2ban or sshguard with a short findtime and a long bantime.',
      'Require MFA for administrative access, or place SSH behind a VPN or bastion host.',
      'Move SSH off the public internet where possible and restrict source IPs with firewall rules.',
      'Alert when a successful login follows a burst of failures.',
    ],
  },
  'Credential Stuffing': {
    mitre_tactic: 'Credential Access',
    mitre_technique_id: 'T1110.004',
    mitre_technique_name: 'Brute Force: Credential Stuffing',
    plain_english_explanation:
      'One address tried many different usernames, which suggests a list of leaked or common credentials being replayed. Even a single success means a valid account was exposed. Check whether any attempted username exists on the system and whether any of them logged in successfully.',
    commands: sshBlock,
    long_term_hardening: [
      'Enforce MFA on every account, especially remote-access ones.',
      'Disable password logins for SSH and use keys or certificates.',
      'Check user passwords against breached-password lists and force resets for matches.',
      'Rate-limit and ban per source IP and per username with fail2ban.',
      'Remove or lock unused and default accounts (test, oracle, ubuntu, admin).',
      'Alert on one IP touching many distinct usernames.',
    ],
  },
  SSRF: {
    mitre_tactic: 'Initial Access',
    mitre_technique_id: 'T1190',
    mitre_technique_name: 'Exploit Public-Facing Application',
    plain_english_explanation:
      'A request parameter made the server fetch a URL that points at internal infrastructure: a loopback or private address, a gopher/dict/file URL, or the cloud metadata service at 169.254.169.254. If the application follows it, the attacker can reach services that are not exposed to the internet and may steal instance credentials (follow-on technique T1552.005, Cloud Instance Metadata API). Check whether the response was a 200 with a body, and review cloud audit logs for use of the instance role.',
    commands: (ip) => [...webBlock(ip), 'aws ec2 modify-instance-metadata-options --instance-id <INSTANCE_ID> --http-tokens required --http-endpoint enabled'],
    long_term_hardening: [
      'Require IMDSv2 (session tokens) on every instance and set the metadata hop limit to 1.',
      'Apply egress filtering so application servers cannot reach 169.254.169.254, loopback or private ranges unless needed.',
      'Validate outbound URLs against an allowlist of hosts and resolve DNS before connecting, rejecting private results.',
      'Disable unused URL schemes (gopher, dict, file) in the HTTP client and do not follow redirects blindly.',
      'Give instance roles least privilege so a leaked token has little value.',
      'Alert on requests whose URL parameters contain internal IPs or metadata hostnames.',
    ],
  },
  'JWT Abuse': {
    mitre_tactic: 'Defense Evasion',
    mitre_technique_id: 'T1550.001',
    mitre_technique_name: 'Use Alternate Authentication Material: Application Access Token',
    plain_english_explanation:
      'The source presented a forged or manipulated JSON Web Token (an unsigned token with alg "none", or a kid header carrying a path or SQL payload) or repeatedly sent tokens that failed validation. If the service accepts such a token the attacker acts as another user without credentials, which can also enable lateral movement. Confirm the service rejected the token, and review activity for the identity named in the token.',
    commands: webBlock,
    long_term_hardening: [
      'Reject tokens with alg "none" and pin the accepted algorithms server-side; never trust the alg header.',
      'Rotate the signing keys if any forged token was accepted, and invalidate active sessions.',
      'Treat the kid header as untrusted: look it up in an allowlist, never use it in file paths or SQL.',
      'Use short token lifetimes with refresh-token rotation and check issuer, audience and expiry.',
      'Rate-limit authentication failures per IP and alert on bursts of invalid signature or malformed token errors.',
      'Use a maintained JWT library and keep it patched.',
    ],
  },
  'Vulnerability Scanner': {
    mitre_tactic: 'Reconnaissance',
    mitre_technique_id: 'T1595.002',
    mitre_technique_name: 'Active Scanning: Vulnerability Scanning',
    plain_english_explanation:
      'The source is probing for known weaknesses, either with a scanner tool (sqlmap, nikto, nmap, gobuster) in its user-agent or by requesting many sensitive paths such as /.env, /.git and /wp-login.php. Scanning itself rarely harms you but it precedes exploitation, so confirm none of the probed paths returned 200.',
    commands: webBlock,
    long_term_hardening: [
      'Make sure sensitive files (.env, .git, backups) are not deployed in the web root and return 404 or 403.',
      'Rate-limit requests per IP (nginx limit_req) and ban repeated 404 offenders with fail2ban.',
      'Keep CMS, plugins and frameworks patched, because scanners look for known CVEs.',
      'Block known scanner user-agents at the proxy as a low-cost speed bump.',
      'Hide server version banners (server_tokens off).',
      'Run your own authenticated scans regularly so you find issues before attackers do.',
    ],
  },
  'Anomalous Behavior': {
    mitre_tactic: 'Discovery',
    mitre_technique_id: 'T1595',
    mitre_technique_name: 'Active Scanning',
    plain_english_explanation:
      'No known attack signature matched, but the traffic is statistically unusual for this dataset (for example a request burst, a high error rate, or an unusually long or random-looking URL). This is a lead, not a verdict: review the triggers and the surrounding requests from the same IP before blocking.',
    commands: (ip) => [`sudo fail2ban-client set nginx-limit-req banip ${ip}`, `sudo ufw deny from ${ip} to any`],
    long_term_hardening: [
      'Review the listed anomaly triggers and confirm whether the client is legitimate (crawler, monitoring, partner).',
      'Add per-IP rate limiting at the proxy or CDN.',
      'Allowlist known-good heavy clients so they do not alert.',
      'Collect response times and sizes in logs to separate abusive from busy clients.',
      'Tune anomaly thresholds against a week of normal traffic.',
      'Escalate to a signature rule if the pattern is confirmed malicious.',
    ],
  },
  Benign: {
    mitre_tactic: 'None',
    mitre_technique_id: 'N/A',
    mitre_technique_name: 'No ATT&CK technique observed',
    plain_english_explanation:
      'This event matched no attack signature and showed no unusual behaviour. No action is required; it is listed for completeness so you can see it in context with the surrounding traffic.',
    commands: () => ['# No containment required: traffic assessed as benign'],
    long_term_hardening: [
      'Keep log retention long enough to investigate later incidents (90 days or more).',
      'Ship logs to a central store so they cannot be altered on the host.',
      'Review detection rules periodically against new false positives.',
      'Keep dependencies and the OS patched.',
      'Test your alerting with a harmless simulated attack each quarter.',
    ],
  },
};

export function offlinePlaybook(input: PlaybookInput): Playbook {
  const spec = SPECS[input.category] ?? SPECS['Anomalous Behavior'];
  const { commands, ...rest } = spec;
  return {
    attack_category: input.category,
    severity: input.severity,
    confidence_score: Math.max(0, Math.min(100, Math.round(input.riskScore))),
    containment_commands: commands(safeIp(input.ip)),
    ...rest,
  };
}
