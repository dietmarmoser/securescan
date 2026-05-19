import { Finding, Severity, TestSummary, ScanResultData, SEVERITY_WEIGHT } from './types'

export type SupportedLanguage = 'javascript' | 'typescript' | 'python' | 'php' | 'unknown'

function makeId(prefix: string): string {
  return `${prefix}-${Math.random().toString(36).slice(2, 10)}`
}

export function detectLanguage(filename: string): SupportedLanguage {
  const lower = filename.toLowerCase()
  if (lower.endsWith('.js') || lower.endsWith('.jsx') || lower.endsWith('.mjs') || lower.endsWith('.cjs')) return 'javascript'
  if (lower.endsWith('.ts') || lower.endsWith('.tsx')) return 'typescript'
  if (lower.endsWith('.py')) return 'python'
  if (lower.endsWith('.php') || lower.endsWith('.phtml') || lower.endsWith('.php5') || lower.endsWith('.php7')) return 'php'
  return 'unknown'
}

export interface CodeRule {
  id: string
  title: string
  severity: Severity
  owaspCategory: string
  description: string
  remediation: string
  remediationCode: string
  // Sprachen, in denen diese Regel ausgewertet wird
  languages: SupportedLanguage[]
  // Regex, der eine vermutete Schwachstelle anzeigt
  pattern: RegExp
  // Optional: zusätzliche Bedingung pro Treffer (z. B. um false-positives zu reduzieren)
  filter?: (line: string, fullText: string) => boolean
  // Hinweis für PoC
  pocHint: string
}

const ALL_LANGS: SupportedLanguage[] = ['javascript', 'typescript', 'python', 'php']

// ---------------- Rules ----------------

export const CODE_RULES: CodeRule[] = [
  // ---- Hardcoded Secrets ----
  {
    id: 'sec-aws-key',
    title: 'Hardcoded AWS Access Key',
    severity: 'KRITISCH',
    owaspCategory: 'A02:2021 – Cryptographic Failures',
    description: 'Im Quelltext wurde ein AWS Access Key gefunden. Solche Schlüssel landen in der Versionskontrolle und ermöglichen vollständigen Zugriff auf das Cloud-Konto.',
    remediation: 'Verschiebe sämtliche Zugangsdaten in Umgebungsvariablen oder einen Secret-Manager und rotiere kompromittierte Schlüssel sofort.',
    remediationCode: "// .env\nAWS_ACCESS_KEY_ID=...\nAWS_SECRET_ACCESS_KEY=...\n\n// Code\nconst client = new S3Client({ region: 'eu-central-1' });",
    languages: ALL_LANGS,
    pattern: /AKIA[0-9A-Z]{16}/,
    pocHint: 'Der gefundene String entspricht dem AWS Access Key Format. Ein Angreifer mit Lesezugriff auf das Repository könnte diesen direkt verwenden.',
  },
  {
    id: 'sec-private-key',
    title: 'Privater Schlüssel im Quelltext',
    severity: 'KRITISCH',
    owaspCategory: 'A02:2021 – Cryptographic Failures',
    description: 'Ein privater RSA/EC/OpenSSH-Schlüssel ist Teil des Quelltexts. Damit kann jeder mit Repository-Zugriff TLS-Verbindungen entschlüsseln oder Identitäten übernehmen.',
    remediation: 'Entferne private Keys aus dem Repository, rotiere sie und lagere sie in einem Key-Vault. Erzwinge Pre-Commit-Hooks gegen Schlüssel-Leaks.',
    remediationCode: "# .gitignore\n*.pem\n*.key\nid_rsa\n\n// Empfehlung: AWS KMS, HashiCorp Vault, Azure Key Vault.",
    languages: ALL_LANGS,
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/,
    pocHint: 'Der Datei-Inhalt enthält einen PEM-/OpenSSH-Header. Schlüsselmaterial darf niemals im Repository liegen.',
  },
  {
    id: 'sec-generic-secret',
    title: 'Möglicher Hardcoded Secret/API-Key',
    severity: 'HOCH',
    owaspCategory: 'A02:2021 – Cryptographic Failures',
    description: 'Eine Variable mit einem Namen wie api_key, secret, token oder password wurde direkt im Code mit einem nicht-trivialen Wert befüllt.',
    remediation: 'Lade Secrets aus Umgebungsvariablen oder einem Secret-Manager und verbiete Hardcoding per Linter/Pre-Commit-Hook.',
    remediationCode: "// JS\nconst API_KEY = process.env.API_KEY;\n# Python\nimport os; API_KEY = os.environ['API_KEY']",
    languages: ALL_LANGS,
    pattern: /(api[_-]?key|secret|token|passw(?:or)?d|access[_-]?key)\s*[:=]\s*['"]([A-Za-z0-9_\-+/=]{16,})['"]/i,
    filter: (line) => !/process\.env|os\.environ|getenv|getEnv/i.test(line) && !/['"]\s*\+\s*/.test(line),
    pocHint: 'Die Zeile enthält einen langen statischen String, der einem geheimen Key ähnelt.',
  },

  // ---- SQL Injection (String-Konkatenation) ----
  {
    id: 'sql-concat-js',
    title: 'SQL-Query per String-Konkatenation (Node.js)',
    severity: 'KRITISCH',
    owaspCategory: 'A03:2021 – Injection',
    description: 'Eine SQL-Anweisung wird mit Eingabedaten via String-Konkatenation oder Template-Literal zusammengebaut. Das ist die Hauptursache für SQL-Injection.',
    remediation: 'Nutze Prepared Statements / parametrisierte Queries (z. B. pg, mysql2, Prisma) und verbiete String-Konkatenation in SQL.',
    remediationCode: "const { rows } = await pool.query(\n  'SELECT * FROM users WHERE id = $1',\n  [req.query.id]\n);",
    languages: ['javascript', 'typescript'],
    pattern: /(?:query|execute|exec|raw)\s*\(\s*[`'"][^`'"]*(?:SELECT|INSERT|UPDATE|DELETE|UNION)[^`'"]*['"`]\s*\+/i,
    pocHint: 'Die Funktion query/execute/raw erhält ein SQL-Fragment, an das eine Variable konkateniert wird.',
  },
  {
    id: 'sql-template-js',
    title: 'SQL-Query mit Template-Literal-Variable',
    severity: 'HOCH',
    owaspCategory: 'A03:2021 – Injection',
    description: 'Innerhalb einer SQL-Query wird ein Template-Literal mit ${...} verwendet. Wenn der Inhalt aus Benutzereingaben stammt, ist SQL-Injection möglich.',
    remediation: 'Ersetze ${...} durch parametrisierte Platzhalter und übergib Werte separat.',
    remediationCode: "// statt: db.query(`SELECT * FROM users WHERE name='${name}'`)\n// nutze:\ndb.query('SELECT * FROM users WHERE name=$1', [name]);",
    languages: ['javascript', 'typescript'],
    pattern: /(?:query|execute|exec|raw)\s*\(\s*`[^`]*(?:SELECT|INSERT|UPDATE|DELETE|UNION)[^`]*\$\{[^}]+\}[^`]*`/i,
    pocHint: 'Die SQL-Anweisung enthält ein ${...} und damit dynamisch eingesetzte Werte.',
  },
  {
    id: 'sql-format-py',
    title: 'SQL-Query mit String-Formatierung (Python)',
    severity: 'KRITISCH',
    owaspCategory: 'A03:2021 – Injection',
    description: 'Eine SQL-Anweisung wird per f-String, % oder .format() zusammengebaut. Damit ist SQL-Injection wahrscheinlich.',
    remediation: 'Übergib Parameter als Tupel/Liste an cursor.execute("... %s ...", (val,)) oder nutze ein ORM.',
    remediationCode: "cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))",
    languages: ['python'],
    pattern: /(?:execute|executemany)\s*\(\s*(?:f['"]|['"][^'"]*['"]\s*%|['"][^'"]*['"]\.format\()[^)]*(?:SELECT|INSERT|UPDATE|DELETE|UNION)/i,
    pocHint: 'cursor.execute erhält einen f-String oder formatierten String, der ein SELECT/INSERT enthält.',
  },
  {
    id: 'sql-concat-php',
    title: 'SQL-Query per Konkatenation (PHP)',
    severity: 'KRITISCH',
    owaspCategory: 'A03:2021 – Injection',
    description: 'In PHP wird ein SQL-Statement mit „.“ und Variablen aufgebaut oder $_GET/$_POST direkt eingebettet.',
    remediation: 'Verwende PDO/MySQLi mit Prepared Statements und gebundenen Parametern.',
    remediationCode: "$stmt = $pdo->prepare('SELECT * FROM users WHERE id = :id');\n$stmt->execute(['id' => $_GET['id']]);",
    languages: ['php'],
    pattern: /(?:mysql_query|mysqli_query|->query|->exec)\s*\(\s*['"][^'"]*(?:SELECT|INSERT|UPDATE|DELETE|UNION)[^'"]*['"]\s*\.\s*\$/i,
    pocHint: 'Eine SQL-Funktion erhält eine Zeichenkette, die mit einer Variable konkateniert wird.',
  },
  {
    id: 'sql-superglobal-php',
    title: 'Direkte $_GET/$_POST-Verwendung in SQL (PHP)',
    severity: 'KRITISCH',
    owaspCategory: 'A03:2021 – Injection',
    description: 'Werte aus $_GET / $_POST / $_REQUEST werden direkt in eine SQL-Anweisung eingebettet.',
    remediation: 'Sanitisiere Eingaben niemals selbst – nutze immer Prepared Statements mit gebundenen Parametern.',
    remediationCode: "$stmt = $pdo->prepare('SELECT * FROM products WHERE id = :id');\n$stmt->execute(['id' => filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT)]);",
    languages: ['php'],
    pattern: /(?:SELECT|INSERT|UPDATE|DELETE)[^;'"]*\$_(?:GET|POST|REQUEST|COOKIE)\s*\[/i,
    pocHint: 'Eine SQL-Anweisung enthält direkt ein Superglobal aus $_GET/$_POST/$_REQUEST.',
  },

  // ---- Code Execution / eval ----
  {
    id: 'eval-js',
    title: 'Verwendung von eval() / Function() (JS/TS)',
    severity: 'HOCH',
    owaspCategory: 'A03:2021 – Injection',
    description: 'eval() oder new Function(...) führen beliebigen Code aus. Mit Benutzereingaben ist Remote Code Execution möglich.',
    remediation: 'Vermeide eval/Function. Nutze JSON.parse, switch/case oder explizite Function-Maps.',
    remediationCode: "// statt: eval(userInput)\nconst handlers = { add, sub };\nconst fn = handlers[userInput];\nif (fn) fn();",
    languages: ['javascript', 'typescript'],
    pattern: /\b(?:eval|new\s+Function)\s*\(/,
    filter: (line) => !/^\s*\/\//.test(line) && !/eslint-disable/.test(line),
    pocHint: 'eval bzw. new Function wird im Code aufgerufen. Ein Angreifer könnte beliebigen Code injizieren.',
  },
  {
    id: 'eval-py',
    title: 'Verwendung von eval() / exec() (Python)',
    severity: 'HOCH',
    owaspCategory: 'A03:2021 – Injection',
    description: 'eval() und exec() führen beliebigen Python-Code aus. Mit Benutzereingaben ist RCE wahrscheinlich.',
    remediation: 'Ersetze eval/exec durch ast.literal_eval (für Datenliterale) oder explizite Logik. Validiere Input streng.',
    remediationCode: 'import ast\nvalue = ast.literal_eval(user_input)  # erlaubt nur Literale',
    languages: ['python'],
    pattern: /\b(?:eval|exec)\s*\(/,
    filter: (line) => !/^\s*#/.test(line),
    pocHint: 'eval/exec wird mit dynamischem Argument aufgerufen.',
  },
  {
    id: 'eval-php',
    title: 'Verwendung von eval() / system() / shell_exec() (PHP)',
    severity: 'KRITISCH',
    owaspCategory: 'A03:2021 – Injection',
    description: 'Funktionen wie eval, system, shell_exec, passthru, popen oder exec ermöglichen Code- bzw. Command-Execution.',
    remediation: 'Ersetze diese Funktionen durch sichere APIs. Wenn unbedingt nötig, escape Argumente mit escapeshellarg/escapeshellcmd und prüfe streng allow-listed Eingaben.',
    remediationCode: "$safe = escapeshellarg($input);\n// Besser: vollständig vermeiden und auf bibliotheksbasierte Lösungen setzen.",
    languages: ['php'],
    pattern: /\b(?:eval|system|shell_exec|passthru|exec|popen|proc_open)\s*\(/,
    filter: (line) => !/^\s*\/\//.test(line) && !/^\s*#/.test(line),
    pocHint: 'Eine gefährliche PHP-Funktion wird mit dynamischen Daten aufgerufen.',
  },
  {
    id: 'cmd-injection-js',
    title: 'Command Execution via child_process (Node.js)',
    severity: 'HOCH',
    owaspCategory: 'A03:2021 – Injection',
    description: 'child_process.exec / execSync mit dynamischen Strings ermöglicht Command Injection. Bevorzuge execFile mit Argument-Array.',
    remediation: 'Nutze child_process.execFile bzw. spawn mit explizitem Argumente-Array. Niemals Strings konkatenieren.',
    remediationCode: "const { execFile } = require('child_process');\nexecFile('/usr/bin/git', ['log', '-n', '5'], cb);",
    languages: ['javascript', 'typescript'],
    pattern: /child_process[^\n]{0,40}\.(?:exec|execSync)\s*\(\s*[`'"][^`'"]*(?:\$\{|\+)/,
    pocHint: 'exec wird mit einem dynamisch zusammengesetzten Befehl aufgerufen.',
  },

  // ---- Insecure Deserialisierung ----
  {
    id: 'deser-py-pickle',
    title: 'Unsicheres pickle.loads (Python)',
    severity: 'KRITISCH',
    owaspCategory: 'A08:2021 – Software and Data Integrity Failures',
    description: 'pickle.loads kann beliebigen Code ausführen, wenn die Daten von einer nicht vertrauenswürdigen Quelle stammen.',
    remediation: 'Verwende JSON oder protobuf für Datenaustausch. pickle nur für streng kontrollierte interne Daten.',
    remediationCode: 'import json\ndata = json.loads(payload)',
    languages: ['python'],
    pattern: /\bpickle\.loads?\s*\(/,
    pocHint: 'pickle.load(s) deserialisiert beliebige Objekte und kann zur RCE führen, wenn der Input manipuliert wird.',
  },
  {
    id: 'deser-py-yaml',
    title: 'Unsicheres yaml.load ohne SafeLoader',
    severity: 'HOCH',
    owaspCategory: 'A08:2021 – Software and Data Integrity Failures',
    description: 'yaml.load(...) ohne Loader=SafeLoader kann beliebige Python-Objekte instanziieren.',
    remediation: 'Nutze yaml.safe_load(...) oder Loader=yaml.SafeLoader.',
    remediationCode: 'import yaml\ndata = yaml.safe_load(stream)',
    languages: ['python'],
    pattern: /\byaml\.load\s*\([^)]*\)/,
    filter: (line) => !/SafeLoader|safe_load/.test(line),
    pocHint: 'yaml.load wird ohne SafeLoader-Argument verwendet.',
  },
  {
    id: 'deser-php-unserialize',
    title: 'unserialize() auf Benutzereingaben (PHP)',
    severity: 'KRITISCH',
    owaspCategory: 'A08:2021 – Software and Data Integrity Failures',
    description: 'unserialize() auf nicht vertrauenswürdigen Daten ermöglicht Object-Injection und RCE über Magic Methods.',
    remediation: 'Verwende json_decode/json_encode statt unserialize. Falls unverzichtbar, definiere allowed_classes => false.',
    remediationCode: "$data = json_decode($payload, true);",
    languages: ['php'],
    pattern: /\bunserialize\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE|SESSION|FILES)/,
    pocHint: 'unserialize wird direkt auf $_GET/$_POST/... angewendet.',
  },
  {
    id: 'deser-js-vm',
    title: 'Node.js vm.runInNewContext mit dynamischem Code',
    severity: 'HOCH',
    owaspCategory: 'A08:2021 – Software and Data Integrity Failures',
    description: 'vm.runInNewContext / runInThisContext führt beliebigen JS-Code aus. In Verbindung mit Benutzereingaben ist RCE möglich.',
    remediation: 'Vermeide das vm-Modul für Benutzereingaben. Nutze stattdessen ein striktes Domänenmodell oder isolated-vm.',
    remediationCode: '// Bevorzugt: keine dynamische Code-Auswertung\n// Wenn nötig: isolated-vm mit timeouts + Speicher-Limits.',
    languages: ['javascript', 'typescript'],
    pattern: /\bvm\.(?:runInNewContext|runInThisContext|runInContext)\s*\(/,
    pocHint: 'Das vm-Modul wird verwendet, um Code zur Laufzeit auszuführen.',
  },

  // ---- Path Traversal ----
  {
    id: 'path-trav-js',
    title: 'Möglicher Path Traversal (Node.js fs)',
    severity: 'HOCH',
    owaspCategory: 'A01:2021 – Broken Access Control',
    description: 'fs.readFile/writeFile/createReadStream wird mit einem Wert aufgerufen, der direkt aus req.query/body/params kommt – ohne path.resolve gegen ein Basis-Verzeichnis zu prüfen.',
    remediation: 'Erzeuge einen Basis-Pfad und prüfe nach path.resolve, dass der finale Pfad innerhalb dieses Basis-Pfades liegt.',
    remediationCode: "const base = path.resolve('./data');\nconst target = path.resolve(base, req.params.file);\nif (!target.startsWith(base + path.sep)) throw new Error('forbidden');",
    languages: ['javascript', 'typescript'],
    pattern: /fs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream)\s*\(\s*[^,)]*req\.(?:query|body|params)/,
    pocHint: 'Ein Datei-Pfad stammt aus der Anfrage, ohne Validierung gegen ein Basis-Verzeichnis.',
  },
  {
    id: 'path-trav-py',
    title: 'Möglicher Path Traversal (Python open)',
    severity: 'HOCH',
    owaspCategory: 'A01:2021 – Broken Access Control',
    description: 'open(...) erhält einen Pfad, der mit Daten aus request.* zusammengesetzt ist. Damit kann ../-Traversal zu beliebigen Dateien führen.',
    remediation: 'Validiere Dateinamen gegen eine Allow-List und nutze os.path.realpath, um Pfade auf ein Basis-Verzeichnis einzuschränken.',
    remediationCode: "base = os.path.realpath('/var/data')\ntarget = os.path.realpath(os.path.join(base, name))\nassert target.startswith(base + os.sep)",
    languages: ['python'],
    pattern: /open\s*\([^)]*request\.(?:args|form|values|json)/,
    pocHint: 'open() erhält einen aus Request-Daten zusammengesetzten Pfad.',
  },
  {
    id: 'path-trav-php',
    title: 'Möglicher Path Traversal in include/require (PHP)',
    severity: 'KRITISCH',
    owaspCategory: 'A01:2021 – Broken Access Control',
    description: 'include/require mit $_GET/$_POST kann Local File Inclusion und Remote Code Execution ermöglichen.',
    remediation: 'Whitelist erlaubter Dateinamen, niemals Benutzerinput in include/require einsetzen.',
    remediationCode: "$allowed = ['home','about','contact'];\nif (!in_array($page, $allowed, true)) { exit('forbidden'); }\ninclude __DIR__.'/views/'.$page.'.php';",
    languages: ['php'],
    pattern: /\b(?:include|include_once|require|require_once)\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE)/,
    pocHint: 'include/require erhält direkt einen Wert aus $_GET/$_POST.',
  },

  // ---- Schwache Krypto ----
  {
    id: 'crypto-md5',
    title: 'Schwacher Hash-Algorithmus MD5/SHA1',
    severity: 'MITTEL',
    owaspCategory: 'A02:2021 – Cryptographic Failures',
    description: 'MD5 und SHA1 gelten als kryptographisch gebrochen und dürfen nicht für Passwörter, Signaturen oder Integritätsprüfungen verwendet werden.',
    remediation: 'Verwende SHA-256/512 für Hashes und für Passwörter dedizierte Algorithmen wie bcrypt, scrypt oder Argon2.',
    remediationCode: "// JS\nconst hash = crypto.createHash('sha256').update(data).digest('hex');\n// Passwörter\nconst h = await bcrypt.hash(pw, 12);",
    languages: ALL_LANGS,
    pattern: /(?:createHash\s*\(\s*['"](?:md5|sha1)['"]|hashlib\.(?:md5|sha1)\s*\(|md5\s*\(|sha1\s*\()/i,
    filter: (line) => !/sha1[^a-z]?(?:hex)?_check|sha1\.update/.test(line) || true,
    pocHint: 'MD5/SHA1 wird zur Hashing genutzt – mit modernem Hardware-Setup sind Kollisionen praktikabel.',
  },
  {
    id: 'crypto-des',
    title: 'Veralteter Verschlüsselungsalgorithmus DES/RC4/3DES',
    severity: 'HOCH',
    owaspCategory: 'A02:2021 – Cryptographic Failures',
    description: 'DES, 3DES und RC4 gelten als unsicher. Symmetrische Verschlüsselung sollte AES-256-GCM oder ChaCha20-Poly1305 nutzen.',
    remediation: 'Verwende AES-256-GCM mit zufälliger IV und authentifiziertem Modus.',
    remediationCode: "// JS\nconst cipher = crypto.createCipheriv('aes-256-gcm', key, iv);",
    languages: ALL_LANGS,
    pattern: /(?:DES-(?:CBC|ECB)|3DES|RC4|createCipheriv\s*\(\s*['"](?:des|rc4|3des)['"])/i,
    pocHint: 'Im Quelltext werden veraltete Cipher genannt oder erzeugt.',
  },

  // ---- Unsicheres Random ----
  {
    id: 'rand-js',
    title: 'Math.random() für sicherheitsrelevante Werte',
    severity: 'MITTEL',
    owaspCategory: 'A02:2021 – Cryptographic Failures',
    description: 'Math.random() ist nicht kryptographisch sicher und nicht für Tokens, Passwörter oder Session-IDs geeignet.',
    remediation: 'Verwende crypto.randomBytes / crypto.getRandomValues für Tokens.',
    remediationCode: "const token = crypto.randomBytes(32).toString('hex');",
    languages: ['javascript', 'typescript'],
    pattern: /Math\.random\s*\(\s*\)/,
    filter: (_line, fullText) => /(token|password|secret|reset|otp|verifier|nonce|sessionid|session_id)/i.test(fullText),
    pocHint: 'Math.random wird in einer Datei verwendet, deren Kontext auf sicherheitsrelevante Werte (Token/Passwort) hindeutet.',
  },
  {
    id: 'rand-py',
    title: 'random-Modul für sicherheitsrelevante Werte (Python)',
    severity: 'MITTEL',
    owaspCategory: 'A02:2021 – Cryptographic Failures',
    description: 'Das Standard-random-Modul ist nicht kryptographisch sicher.',
    remediation: 'Nutze secrets.token_urlsafe / secrets.choice für sicherheitsrelevante Werte.',
    remediationCode: 'import secrets\ntoken = secrets.token_urlsafe(32)',
    languages: ['python'],
    pattern: /\b(?:random\.(?:random|randint|choice|uniform)|randrange)\s*\(/,
    filter: (_line, fullText) => /(token|password|secret|reset|otp|verifier|nonce|sessionid|session_id)/i.test(fullText),
    pocHint: 'Eine random-Funktion wird in einem Kontext mit Token/Passwort verwendet.',
  },
  {
    id: 'rand-php',
    title: 'rand()/mt_rand() für sicherheitsrelevante Werte',
    severity: 'MITTEL',
    owaspCategory: 'A02:2021 – Cryptographic Failures',
    description: 'rand() und mt_rand() sind nicht kryptographisch sicher und für Tokens ungeeignet.',
    remediation: 'Nutze random_bytes() oder random_int() für sicherheitsrelevante Werte.',
    remediationCode: "$token = bin2hex(random_bytes(32));",
    languages: ['php'],
    pattern: /\b(?:rand|mt_rand)\s*\(/,
    filter: (_line, fullText) => /(token|password|secret|reset|otp|verifier|nonce|session)/i.test(fullText),
    pocHint: 'rand/mt_rand wird in sicherheitsrelevantem Kontext verwendet.',
  },

  // ---- TLS-Verifikation deaktiviert ----
  {
    id: 'tls-disabled',
    title: 'TLS-Verifikation deaktiviert',
    severity: 'HOCH',
    owaspCategory: 'A02:2021 – Cryptographic Failures',
    description: 'Die Validierung von TLS-Zertifikaten wurde abgeschaltet (rejectUnauthorized=false, verify=False, CURLOPT_SSL_VERIFYPEER=false). Damit sind MITM-Angriffe trivial.',
    remediation: 'Aktiviere die Validierung wieder. Wenn nötig, hinterlege selbst ausgestellte CAs explizit – schalte sie nie global ab.',
    remediationCode: '// JS: rejectUnauthorized: true (Default)\n# Python: requests.get(url, verify=True)\n# PHP: CURLOPT_SSL_VERIFYPEER => true',
    languages: ALL_LANGS,
    pattern: /(?:rejectUnauthorized\s*:\s*false|verify\s*=\s*False|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0|FALSE))/,
    pocHint: 'Es wurde eine Konfiguration gefunden, die TLS-Zertifikatsprüfung deaktiviert.',
  },

  // ---- XSS via dangerouslySetInnerHTML / innerHTML ----
  {
    id: 'xss-react-dangerous',
    title: 'dangerouslySetInnerHTML mit dynamischem Inhalt (React)',
    severity: 'HOCH',
    owaspCategory: 'A03:2021 – Injection',
    description: 'dangerouslySetInnerHTML umgeht das automatische Escaping von React. Mit Benutzereingaben drohen XSS-Angriffe.',
    remediation: 'Vermeide dangerouslySetInnerHTML. Wenn HTML rendern unvermeidbar ist, nutze einen Sanitizer wie DOMPurify mit strikter Whitelist.',
    remediationCode: 'import DOMPurify from "dompurify";\n<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />',
    languages: ['javascript', 'typescript'],
    pattern: /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:/,
    pocHint: 'dangerouslySetInnerHTML wird gesetzt – wenn der Wert aus Benutzereingaben kommt, ist XSS möglich.',
  },
  {
    id: 'xss-innerhtml',
    title: 'innerHTML-Zuweisung im Browser-Code',
    severity: 'MITTEL',
    owaspCategory: 'A03:2021 – Injection',
    description: 'element.innerHTML = ... führt eingebettete <script>-Tags zwar nicht aus, aber Event-Handler oder onerror sind weiterhin gefährlich.',
    remediation: 'Setze textContent statt innerHTML, oder nutze einen HTML-Sanitizer.',
    remediationCode: 'el.textContent = userInput;',
    languages: ['javascript', 'typescript'],
    pattern: /\.innerHTML\s*=\s*[^;]+/,
    pocHint: 'innerHTML wird einer Variablen oder einem Funktionsergebnis zugewiesen.',
  },

  // ---- Debug / NODE_TLS_REJECT_UNAUTHORIZED ----
  {
    id: 'debug-mode',
    title: 'Debug-/Development-Modus aktiviert',
    severity: 'NIEDRIG',
    owaspCategory: 'A05:2021 – Security Misconfiguration',
    description: 'Im Code wird ein Debug-Schalter explizit auf true gesetzt (DEBUG=True / app.debug = True).',
    remediation: 'Steuere Debug-Modi ausschließlich über Umgebungsvariablen und stelle sicher, dass sie in Produktion deaktiviert sind.',
    remediationCode: 'DEBUG = os.environ.get("DEBUG", "false").lower() == "true"',
    languages: ['python', 'php', 'javascript', 'typescript'],
    pattern: /(?:DEBUG\s*=\s*True|app\.debug\s*=\s*True|ini_set\s*\(\s*['"]display_errors['"]\s*,\s*['"]?(?:1|on|true)['"]?\s*\))/i,
    pocHint: 'Im Quelltext wird ein Debug-Flag fix aktiviert.',
  },

  // ---- CORS Wildcard ----
  {
    id: 'cors-wildcard',
    title: 'CORS Allow-Origin: *',
    severity: 'MITTEL',
    owaspCategory: 'A05:2021 – Security Misconfiguration',
    description: 'Access-Control-Allow-Origin: * öffnet die API für jede Origin. In Verbindung mit Allow-Credentials ist das ein schwerwiegendes Risiko.',
    remediation: 'Setze eine explizite Allow-List vertrauenswürdiger Origins und prüfe sie pro Anfrage.',
    remediationCode: "// Express\napp.use(cors({ origin: ['https://app.example.com'] }));",
    languages: ALL_LANGS,
    pattern: /Access-Control-Allow-Origin['"\s,:]+\*/,
    pocHint: 'Im Code wird CORS auf * gesetzt.',
  },
]

export interface UploadedFile {
  filename: string
  content: string
}

export interface CodeScanInput {
  files: UploadedFile[]
  // Optionaler Bezeichner (z. B. ZIP-Name oder freier Text)
  label?: string
}

export function analyzeFile(file: UploadedFile): { findings: Finding[]; lines: number; language: SupportedLanguage } {
  const language = detectLanguage(file.filename)
  const findings: Finding[] = []
  if (language === 'unknown') {
    return { findings, lines: file.content.split(/\r?\n/).length, language }
  }

  const lines = file.content.split(/\r?\n/)
  for (const rule of CODE_RULES) {
    if (!rule.languages.includes(language)) continue
    // Ignoriere // eslint-disable / # noqa-Markierungen pro Datei
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i] ?? ''
      if (!line) continue
      // Kommentarzeilen grob filtern (Heuristik – bleibt bewusst zurückhaltend)
      const trimmed = line.trim()
      if (trimmed.startsWith('//') || trimmed.startsWith('#')) {
        if (!/(api|secret|token|password|key|aws|private|cors)/i.test(line)) continue
      }
      if (!rule.pattern.test(line)) continue
      if (rule.filter && !rule.filter(line, file.content)) continue

      // Snippet (3 Zeilen Kontext)
      const start = Math.max(0, i - 1)
      const end = Math.min(lines.length, i + 2)
      const snippet = lines
        .slice(start, end)
        .map((l, idx) => `${String(start + idx + 1).padStart(4, ' ')} | ${l}`)
        .join('\n')

      findings.push({
        id: makeId(rule.id),
        title: rule.title,
        severity: rule.severity,
        owaspCategory: rule.owaspCategory,
        affectedUrl: file.filename,
        affectedParameter: null,
        description: rule.description,
        proofOfConcept: `Datei "${file.filename}", Zeile ${i + 1}: ${rule.pocHint} (theoretisch – kein Exploit ausgeführt).`,
        remediation: rule.remediation,
        remediationCode: rule.remediationCode,
        evidence: line.trim().slice(0, 240),
        filePath: file.filename,
        lineNumber: i + 1,
        codeSnippet: snippet,
        language,
      })
    }
  }

  return { findings, lines: lines.length, language }
}

function primaryLanguage(counts: Record<string, number>): string | null {
  let best: string | null = null
  let max = 0
  for (const [k, v] of Object.entries(counts)) {
    if (v > max) {
      max = v
      best = k
    }
  }
  return best
}

export function computeCodeScore(findings: Finding[]): { totalScore: number; severityCounts: Record<Severity, number> } {
  const severityCounts: Record<Severity, number> = {
    KRITISCH: 0, HOCH: 0, MITTEL: 0, NIEDRIG: 0, INFO: 0,
  }
  let penalty = 0
  for (const f of findings) {
    severityCounts[f.severity] = (severityCounts[f.severity] ?? 0) + 1
    penalty += SEVERITY_WEIGHT[f.severity] ?? 0
  }
  const totalScore = Math.max(0, 100 - penalty)
  return { totalScore, severityCounts }
}

export async function runCodeScan(input: CodeScanInput): Promise<ScanResultData> {
  const start = Date.now()
  const allFindings: Finding[] = []
  const langCounts: Record<string, number> = {}
  let totalLines = 0
  let analyzedFiles = 0
  let skippedFiles = 0
  const ruleHits: Record<string, number> = {}

  for (const file of input.files) {
    const { findings, lines, language } = analyzeFile(file)
    if (language === 'unknown') {
      skippedFiles++
      continue
    }
    analyzedFiles++
    totalLines += lines
    langCounts[language] = (langCounts[language] ?? 0) + lines
    for (const f of findings) {
      allFindings.push(f)
      const ruleKey = f.title
      ruleHits[ruleKey] = (ruleHits[ruleKey] ?? 0) + 1
    }
  }

  const { totalScore, severityCounts } = computeCodeScore(allFindings)

  const summaries: TestSummary[] = [
    {
      name: 'Statische Code-Analyse',
      status: analyzedFiles > 0 ? 'completed' : 'skipped',
      description: `${analyzedFiles} Datei(en) (${totalLines.toLocaleString('de-DE')} Zeilen) analysiert, ${skippedFiles} übersprungen.`,
      findingsCount: allFindings.length,
      durationMs: Date.now() - start,
    },
    {
      name: 'Hardcoded Secrets / Schlüssel',
      status: 'completed',
      description: 'Suche nach AWS-Keys, PEM-Headern und generischen Secret-Variablen.',
      findingsCount: allFindings.filter((f) => f.title.toLowerCase().includes('secret') || f.title.toLowerCase().includes('schlüssel') || f.title.toLowerCase().includes('aws')).length,
    },
    {
      name: 'Injection-Patterns',
      status: 'completed',
      description: 'SQL-Konkatenation, eval/exec, dynamische include/require.',
      findingsCount: allFindings.filter((f) => f.owaspCategory.startsWith('A03')).length,
    },
    {
      name: 'Kryptographische Schwächen',
      status: 'completed',
      description: 'MD5/SHA1, DES/RC4, deaktivierte TLS-Validierung, unsicheres Random.',
      findingsCount: allFindings.filter((f) => f.owaspCategory.startsWith('A02')).length,
    },
    {
      name: 'Path Traversal & Access Control',
      status: 'completed',
      description: 'fs/open/include mit ungeprüften Eingabewerten.',
      findingsCount: allFindings.filter((f) => f.owaspCategory.startsWith('A01')).length,
    },
    {
      name: 'Insecure Deserialisierung',
      status: 'completed',
      description: 'pickle, yaml.load, unserialize, vm-Modul.',
      findingsCount: allFindings.filter((f) => f.owaspCategory.startsWith('A08')).length,
    },
  ]

  return {
    scanType: 'CODE_SCAN',
    url: input.label ?? `Code-Scan (${analyzedFiles} Dateien)`,
    durationMs: Date.now() - start,
    totalScore,
    totalFindings: allFindings.length,
    severityCounts,
    findings: allFindings,
    testSummary: summaries,
    filesScanned: analyzedFiles,
    linesScanned: totalLines,
    language: primaryLanguage(langCounts),
  }
}
